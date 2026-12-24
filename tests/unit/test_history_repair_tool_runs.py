"""`jmo history repair` keeps the record of which scanners ran (#1997).

The repair copied the scans and their findings into a new database, and dropped
`scan_tool_runs` and `scan_metadata` without a word. A comparison goes by the
first of the two: it called nothing resolved after a repair.

A scan keeps its record when a comparison's checks of it did not decline it before the
repair, all of its rows went in, and it reads back the same: the repair asks the
comparison's own reader.
What every test here holds is the measure: a repair never adds a "resolved".

The damage here is written with SQL or by a stand-in for the connection. No test
shows what a disk does to a database. The backups, and the counts in `scans`
(`total_findings` and the severities), are in `test_history_repair_backups.py`.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from dataclasses import replace
from io import StringIO
from pathlib import Path

import pytest

from scripts.core import history_integrity
from scripts.core.diff_engine import DiffEngine, read_stored_scan
from scripts.core.history_db import (
    CREATE_ATTESTATIONS_TABLE,
    CREATE_FINDINGS_TABLE,
    CREATE_SCAN_METADATA_TABLE,
    CREATE_SCAN_TOOL_RUNS_TABLE,
    CREATE_SCANS_TABLE,
    CREATE_SCHEMA_VERSION_TABLE,
    get_connection,
    optimize_database,
)
from scripts.core.history_integrity import recover_database, verify_database_integrity
from scripts.core.scan_timings import OwnConfig, Reason
from tests.scan_records import Scans, failed, finding, ran, skipped

RUNS, METADATA = "scan_tool_runs", "scan_metadata"
# A target can be a URL with a query string. It is in the errors of the stand-in too.
SECRET = "https://example.test/?token=s3cret"


def rows(db: Path, table: str) -> list[str]:
    """Whole rows, with the type of each value: 7 and '7' are two values."""
    with closing(sqlite3.connect(db)) as conn:
        return sorted(map(repr, conn.execute(f"SELECT * FROM {table}")))


def rows_of(db: Path, table: str, scan_id: str) -> list[str]:
    return [row for row in rows(db, table) if scan_id in row]


def damage(db: Path, *statements, loose: str | None = None) -> None:
    """Each statement changes one row. `loose` names a table to build again first,
    without its constraints and without the types of its columns."""
    with closing(sqlite3.connect(db)) as conn, conn:
        if loose:
            columns = [row[1] for row in conn.execute(f"PRAGMA table_info({loose})")]
            conn.execute(f"CREATE TABLE copied AS SELECT * FROM {loose}")
            conn.execute(f"DROP TABLE {loose}")
            conn.execute(f"CREATE TABLE {loose} ({', '.join(columns)})")
            conn.execute(f"INSERT INTO {loose} SELECT * FROM copied")
            conn.execute("DROP TABLE copied")
        for sql, *values in statements:
            assert conn.execute(sql, values).rowcount == 1, sql


@pytest.fixture
def scans(tmp_path: Path) -> Scans:
    """The first scan ran hadolint on two targets and found `gone` in the second
    one, `other`. The later scan ran it on the first target alone, so nobody
    looked for `gone` again. `fixed` was looked for."""
    scans = Scans(tmp_path, "history")
    own = (OwnConfig(".hadolint.yaml", "ignored: DL3008"),)
    timed = replace(ran("shellcheck"), seconds=1.5, exit_code=0, attempts=2)
    scans.add(
        [
            finding("gone", "hadolint", target="other"),
            finding("fixed", "shellcheck"),
            finding("kept", "shellcheck"),
        ],
        {
            "app": [replace(ran("hadolint"), own_config=own), timed],
            "other": [ran("hadolint"), skipped("shellcheck", Reason.NOT_INSTALLED)],
        },
    )
    later = [ran("hadolint"), ran("shellcheck"), failed("trivy", Reason.TIMED_OUT)]
    found = [finding("kept", "shellcheck"), finding("added", "shellcheck")]
    scans.add(found, {"app": later})
    return scans


def stored_texts(db: Path) -> Iterator[str]:
    """Every text or bytes in the tables but SQLite's own, except the ids of the scans
    and words so short that a sentence holds them by chance."""
    with closing(sqlite3.connect(db)) as conn:
        conn.text_factory = lambda raw: raw.decode("utf-8", "replace")
        ids = {row[0] for row in conn.execute("SELECT id FROM scans")}
        names = "SELECT name FROM sqlite_master WHERE type = 'table'"
        for (table,) in conn.execute(names).fetchall():
            if not isinstance(table, str) or table.startswith("sqlite_"):
                continue
            for row in conn.execute(f"SELECT * FROM [{table}]"):
                for value in row:
                    if isinstance(value, bytes):
                        value = value.decode("utf-8", "replace")
                    if isinstance(value, str) and len(value) > 4 and value not in ids:
                        yield value.rstrip("\ufffd")


@pytest.fixture
def repair(caplog):
    """Repair, and hold what is true of every repair here: it succeeds, the result
    counts the rows that are there, each warning has its entry and each entry its
    warning, and neither shows a stored value."""

    def run(db: Path, *, success: bool = True) -> tuple[list[dict], list[str]]:
        caplog.clear()
        with caplog.at_level("WARNING", logger="scripts.core.history_integrity"):
            result = recover_database(db)
        assert (result["success"], not result["errors"]) == (success, success)
        if success:
            assert verify_database_integrity(db)["is_valid"]
            for table in (RUNS, METADATA):
                assert result["rows_recovered"][table] == len(rows(db, table))
        left_out = result["left_out"]
        counts = [
            "" if e["rows"] is None else f" ({e['rows']} row(s))" for e in left_out
        ]
        said = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
        named = [line for line in said if "not carried over" not in line]
        assert named == [
            f"Repair: {e['reason']}{n}" for e, n in zip(left_out, counts, strict=True)
        ]
        for entry in left_out:
            assert set(entry) == {"table", "reason", "rows", "scans"}
            assert entry["table"] in entry["reason"]
            assert all(scan_id in entry["reason"] for scan_id in entry["scans"])
        shown = "\n".join([*said, json.dumps(left_out)])
        backup = Path(result["backup_path"])
        assert [text for text in stored_texts(backup) if text in shown] == []
        assert SECRET not in shown
        return left_out, said

    return run


class _Torn:
    """A connection on which one statement fails, or gives these rows. A query ends in
    the error after its first row, as on a damaged page. SQLite's own message can quote
    a value."""

    def __init__(self, conn: sqlite3.Connection, statement: str, gives=None) -> None:
        self._conn, self._statement, self._gives = conn, statement, gives
        self._began = False

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def execute(self, sql, *args):
        self._began |= sql == "BEGIN"
        if sql != self._statement:
            return self._conn.execute(sql, *args)
        if not sql.startswith("SELECT"):
            raise sqlite3.DatabaseError(f"malformed at {SECRET}")
        return self._gives or _TornRows(self._conn.execute(sql, *args))

    def commit(self):
        # The scans and the findings are stored without a BEGIN of their own.
        if self._statement == "COMMIT" and self._began:
            raise sqlite3.DatabaseError(f"malformed at {SECRET}")
        self._conn.commit()


class _TornRows:
    def __init__(self, cursor: sqlite3.Cursor) -> None:
        self.description, self._cursor = cursor.description, cursor

    def __iter__(self):
        yield self._cursor.fetchone()
        raise sqlite3.DatabaseError(f"malformed at {SECRET}")

    def fetchall(self):
        return list(self)

    def fetchone(self):
        return self.fetchall()[0]


@pytest.fixture
def tear(monkeypatch):
    """The connection of the repair, and of the check after it."""
    real = history_integrity.get_connection

    def stand_in(*how) -> None:
        monkeypatch.setattr(
            history_integrity, "get_connection", lambda path: _Torn(real(path), *how)
        )

    return stand_in


def compared(scans: Scans) -> dict[str, list[str]] | None:
    """The ids that a comparison lists, or None when it declines one of the scans."""
    return compared_by_id(scans.database, *scans.sources)


def compared_by_id(db: Path, first: str, last: str) -> dict[str, list[str]] | None:
    with closing(get_connection(db, read_only=True)) as conn:
        try:
            stored = DiffEngine().compare_stored_scans(
                conn, {"id": first}, {"id": last}
            )
        except Exception:
            return None
    return {
        "resolved": sorted(finding["id"] for finding in stored.diff.resolved),
        "new": sorted(finding["id"] for finding in stored.diff.new),
        "unchecked": sorted(entry.finding["id"] for entry in stored.diff.unchecked),
    }


NOTHING: dict[str, list[str]] = {"resolved": [], "new": [], "unchecked": []}


# --- what is copied ---------------------------------------------------------------


def test_every_row_of_both_tables_is_copied(scans, repair):
    before = {table: rows(scans.database, table) for table in (RUNS, METADATA)}
    assert [len(before[RUNS]), len(before[METADATA])] == [7, 2]
    everything = "".join(before[RUNS])
    assert all(word in everything for word in ("'ran'", "'skipped'", "'failed'"))
    assert ".hadolint.yaml" in everything and "'timed out'" in everything

    assert repair(scans.database) == ([], [])

    assert {table: rows(scans.database, table) for table in before} == before


def test_a_comparison_says_the_same_after_a_repair(scans, repair):
    """What the record is for. Without it, `fixed` was not checked."""
    before = compared(scans)
    assert before == {"resolved": ["fixed"], "new": ["added"], "unchecked": ["gone"]}

    repair(scans.database)

    assert compared(scans) == before


@pytest.mark.parametrize(
    ("lacks", "copied"),
    [
        ([f"DROP TABLE {RUNS}"], [0, 2]),
        ([f"DROP TABLE {METADATA}"], [7, 0]),
        ([f"DROP TABLE {RUNS}", f"DROP TABLE {METADATA}"], [0, 0]),
        ([f"ALTER TABLE {RUNS} DROP COLUMN own_config"], [7, 2]),
    ],
)
def test_an_older_database_is_repaired_without_a_word(scans, repair, lacks, copied):
    """The tables, and then the column, came after the first databases."""
    with closing(sqlite3.connect(scans.database)) as conn:
        for sql in lacks:
            conn.execute(sql)

    assert repair(scans.database) == ([], [])

    assert [len(rows(scans.database, table)) for table in (RUNS, METADATA)] == copied


def test_a_column_that_the_new_table_lacks_is_named(scans, repair):
    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(f"ALTER TABLE {RUNS} ADD COLUMN later TEXT")
        conn.execute(f"ALTER TABLE {METADATA} ADD COLUMN later TEXT")

    left_out, said = repair(scans.database)

    assert left_out == [] and all("not carried over" in line for line in said)
    assert [line.split(": ")[-1] for line in said] == [
        f"{RUNS}.later",
        f"{METADATA}.later",
    ]
    assert len(rows(scans.database, RUNS)) == 7


@pytest.mark.parametrize(
    ("table", "column"),
    [(RUNS, None), (METADATA, None)]
    + [(RUNS, "scan_id"), (METADATA, "scan_id"), (METADATA, "value")],
)
def test_the_name_of_a_table_or_a_column_has_no_case(scans, repair, table, column):
    """As for SQLite, and so for a comparison."""
    before = {name: rows(scans.database, name) for name in (RUNS, METADATA)}
    said_before = compared(scans)
    with closing(sqlite3.connect(scans.database)) as conn:
        what = f"COLUMN {column} TO {column.upper()}" if column else "TO other_name"
        conn.execute(f"ALTER TABLE {table} RENAME {what}")
        if not column:
            conn.execute(f"ALTER TABLE other_name RENAME TO {table.upper()}")
    assert compared(scans) == said_before

    assert repair(scans.database) == ([], [])

    assert {name: rows(scans.database, name) for name in before} == before


@pytest.mark.parametrize(
    ("column", "kept"), [("own_config", 7), ("target", 0), ("seconds", 0)]
)
def test_a_name_that_only_the_comparison_reads_by_case(scans, repair, column, kept):
    """Its reader does not find an `OWN_CONFIG`, so those values stay behind, and it says
    the same. It gets the other columns under the key as it is written."""
    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(f"ALTER TABLE {RUNS} RENAME COLUMN {column} TO {column.upper()}")
    before = compared(scans)

    left_out, _ = repair(scans.database)

    assert sum(entry["rows"] for entry in left_out) == 7 - kept
    assert len(rows(scans.database, RUNS)) == kept
    assert ".hadolint.yaml" not in "".join(rows(scans.database, RUNS))
    if kept:
        assert compared(scans) == before
    assert kept or compared(scans)["resolved"] == []


# --- before: only a scan that a comparison can use keeps its rows -------------------

THE_ROW = "WHERE scan_id = ? AND target = 'other' AND tool = 'hadolint'"
KEPT = "WHERE scan_id = ? AND fingerprint = 'kept'"
# What is done to one row on the scanners, or to one finding. A comparison declines each.
DECLINED = {
    name: (RUNS, f"UPDATE {RUNS} SET {what} {THE_ROW}")
    for name, what in {
        "no-state": f"state = '{SECRET}'",
        "ran-with-a-reason": f"reason = '{SECRET}'",
        "no-target": "target = NULL",
        "blank-target": "target = ' '",
        "own-config-no-json": "own_config = '{'",
        "a-number": "tool = 7",
        "bytes": f"target = CAST('{SECRET}' AS BLOB)",
        "the-id-as-bytes": "scan_id = CAST(scan_id AS BLOB)",
    }.items()
} | {
    name: ("findings", f"UPDATE findings SET {what} {KEPT}")
    for name, what in {
        "finding-id-a-number": "fingerprint = 7",
        "payload-a-number": "raw_finding = 7",
        "payload-as-bytes": "raw_finding = CAST(raw_finding AS BLOB)",
        "payload-too-deep": f"raw_finding = '{'[' * 100_000}'",
    }.items()
}
CLAIMS = (
    "UPDATE findings SET raw_finding = ? WHERE fingerprint = 'added' AND scan_id = ?"
)
DECLINED["twice"] = (RUNS, f"INSERT INTO {RUNS} SELECT * FROM {RUNS} {THE_ROW}")


@pytest.mark.parametrize("name", DECLINED)
def test_a_scan_that_a_comparison_declines_has_no_record_afterwards(
    scans, repair, name
):
    """The comparison goes by the targets of the first scan. With the row on `other`
    left out alone, hadolint would have checked everything it had again, and `gone`
    would read as resolved."""
    first, last = scans.sources
    of_last = rows_of(scans.database, RUNS, last)
    table, change = DECLINED[name]
    damage(scans.database, (change, first), loose=table)
    assert compared(scans) is None
    # A row with the id as bytes is a row of no scan, and is counted apart.
    unmatched = int(name == "the-id-as-bytes")
    held = len(rows(scans.database, RUNS)) - len(of_last) - unmatched

    left_out, said = repair(scans.database)

    assert (left_out[-1]["rows"], left_out[-1]["scans"]) == (held, [first])
    assert f"scan {first} cannot be read as a comparison reads it (" in said[-1]
    assert [entry["rows"] for entry in left_out[:-1]] == [1] * unmatched
    assert rows(scans.database, RUNS) == of_last and len(of_last) == 3
    assert len(rows(scans.database, "findings")) == 5
    after = compared(scans)
    # What stays in the findings, a comparison goes on to decline.
    assert after is None or after["resolved"] == []


@pytest.mark.parametrize("name", ["healthy", *DECLINED])
def test_the_reader_raises_when_the_comparison_does(scans, name):
    """`read_stored_scan` takes the steps of `compare_stored_scans` for one scan."""
    first, last = scans.sources
    if name in DECLINED:
        table, change = DECLINED[name]
        damage(scans.database, (change, first), loose=table)
    with closing(get_connection(scans.database, read_only=True)) as conn:
        read = {}
        for scan_id in scans.sources:
            try:
                read[scan_id] = read_stored_scan(conn, scan_id)
            except Exception as exc:
                read[scan_id] = type(exc)
        for pair in ((first, last), (last, first)):
            try:
                DiffEngine().compare_stored_scans(conn, *({"id": i} for i in pair))
                raised = None
            except Exception as exc:
                raised = type(exc)
            assert raised is (read[first] if name in DECLINED else None)
    assert [len(part) for part in read[last]] == [3, 2, 2]


def test_the_reader_gives_the_holders_that_the_comparison_builds(scans, monkeypatch):
    """`added` claims `kept` here, and is stored after it."""
    first, last = scans.sources
    damage(scans.database, (CLAIMS, '{"context":{"duplicates":[{"id":"kept"}]}}', last))
    built, build = [], DiffEngine._build_identity_lookup

    def watched(self, findings, label):
        built.append(build(self, findings, label)[0])
        return build(self, findings, label)

    monkeypatch.setattr(DiffEngine, "_build_identity_lookup", watched)
    with closing(get_connection(scans.database, read_only=True)) as conn:
        read = [read_stored_scan(conn, scan_id)[2] for scan_id in (first, last)]
        DiffEngine().compare_stored_scans(conn, {"id": first}, {"id": last})

    assert built[2:] == built[:2] == read and len(read[0]) == 3 and len(read[1]) == 2


def test_a_scan_is_asked_about_whatever_rows_it_has(scans, repair):
    """Its only row has the id as bytes, or there is no row at all. A comparison declines
    it all the same, and it is named. The other scan is not: it is healthy, and later it
    has no record to lose when a finding reads back as another."""
    first, last = scans.sources
    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(
            f"DELETE FROM {RUNS} WHERE scan_id = ? AND tool != 'trivy'", (last,)
        )
        conn.commit()
    change = f"UPDATE {RUNS} SET scan_id = CAST(scan_id AS BLOB) WHERE scan_id = ?"
    damage(scans.database, (change, last))
    assert compared(scans) is None

    left_out, said = repair(scans.database)

    assert [(e["rows"], e["scans"]) for e in left_out] == [(1, []), (0, [last])]
    assert f"scan {last} cannot be read as a comparison reads it (" in said[-1]
    assert len(rows(scans.database, RUNS)) == 4 and compared(scans)["resolved"] == []

    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(f"DROP TABLE {RUNS}")
    damage(scans.database, (DECLINED["payload-a-number"][1], first), loose="findings")
    damage(scans.database, (f"UPDATE findings SET tool_version = 7 {KEPT}", last))

    left_out, _ = repair(scans.database)

    assert [(e["rows"], e["scans"]) for e in left_out] == [(0, [first])]


def test_a_scan_that_was_not_asked_about_has_no_record(scans, repair):
    """Its id was a number, which no comparison finds. In the new column it is text, as
    in the rows on its scanners, and it would be believed without having been asked."""
    last, scans.sources[1] = scans.sources[1], "7"
    with closing(sqlite3.connect(scans.database)) as conn:
        for table in (RUNS, METADATA, "findings"):
            conn.execute(f"UPDATE {table} SET scan_id = '7' WHERE scan_id = ?", (last,))
        conn.commit()
    damage(
        scans.database, ("UPDATE scans SET id = 7 WHERE id = ?", last), loose="scans"
    )

    (entry,), (line,) = repair(scans.database)

    assert (entry["rows"], entry["scans"]) == (3, ["7"])
    assert "scan 7 did not have this id as text in the old database" in line
    assert len(rows(scans.database, METADATA)) == 2
    assert compared(scans)["resolved"] == []


def test_an_id_that_was_not_recovered_is_not_shown(scans, repair):
    """A column of `scans` is copied under its exact name, so an `ID` is lost."""
    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute("DELETE FROM findings")
        conn.execute("ALTER TABLE scans RENAME COLUMN id TO ID")
        conn.commit()

    left_out, said = repair(scans.database)

    assert [(e["table"], e["rows"], e["scans"]) for e in left_out] == [
        (RUNS, 7, []),
        (METADATA, 2, []),
    ]
    assert not [line for line in said for scan_id in scans.sources if scan_id in line]


@pytest.mark.parametrize(
    ("table", "column"),
    [("findings", "raw_finding")]
    + [(RUNS, name) for name in ("reason", "seconds", "exit_code", "attempts")],
)
def test_a_column_that_a_comparison_needs_leaves_no_record(
    scans, repair, table, column
):
    """It declines every scan of such a database, and the repair makes the column.
    Only rows that say `ran` are left here: the new table takes each of them."""
    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(f"DELETE FROM {RUNS} WHERE state != 'ran'")
        conn.commit()
    damage(scans.database, loose=table)
    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
    assert compared(scans) is None

    left_out, _ = repair(scans.database)

    assert {(e["rows"], *e["scans"]) for e in left_out} == {
        (3, scans.sources[0]),
        (2, scans.sources[1]),
    }
    assert rows(scans.database, RUNS) == [] and compared(scans)["resolved"] == []


def test_a_repair_that_worked_before_still_works(scans, repair):
    """In a folder that a read-only connection of `history_db` cannot open, and then of
    scans without an id, whose rows on the scanners are rows of no scan."""
    folder = scans.database.parent / "a#b%41"
    folder.mkdir()
    db = scans.database.rename(folder / "history.db")
    before = rows(db, RUNS)

    assert repair(db) == ([], []) and rows(db, RUNS) == before

    columns = "timestamp, timestamp_iso, tools, targets, jmo_version"
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript(
            f"DELETE FROM findings; CREATE TABLE copied AS SELECT {columns} FROM scans; "
            "DROP TABLE scans; CREATE TABLE scans AS SELECT * FROM copied; "
            "DROP TABLE copied"
        )
    result = recover_database(db)

    assert result["success"] and result["rows_recovered"]["scans"] == 2
    assert [entry["rows"] for entry in result["left_out"]] == [7, 2]


# --- in between: all of a scan's rows, or none ----------------------------------------


@pytest.mark.parametrize("which", [0, 1])
def test_one_refused_row_takes_the_others_of_its_scan_with_it(scans, repair, which):
    """A comparison reads a row without `attempts`, and the new table refuses it. Of
    the first scan, the rows without it would have resolved `gone`."""
    refused, other = scans.sources[which], scans.sources[1 - which]
    kept = rows_of(scans.database, RUNS, other)
    held = len(rows_of(scans.database, RUNS, refused))
    target = "other" if which == 0 else "app"
    change = f"UPDATE {RUNS} SET attempts = NULL WHERE scan_id = ? AND target = ? "
    damage(
        scans.database, (change + "AND tool = 'hadolint'", refused, target), loose=RUNS
    )
    assert compared(scans)["resolved"] == ["fixed"]

    (entry,), (line,) = repair(scans.database)

    assert (entry["rows"], entry["scans"]) == (held, [refused])
    assert f"a row of scan {refused} is refused (IntegrityError)" in line
    assert rows(scans.database, RUNS) == kept
    assert compared(scans)["resolved"] == []


@pytest.mark.parametrize("stored", ["a view of values", "a name in bytes"])
def test_a_scan_without_rows_gets_no_insert(scans, repair, monkeypatch, stored):
    """A comparison finds the record, and the repair no table of that name. It said that
    a row was refused, and there was none: the insert had no columns either."""
    with closing(sqlite3.connect(scans.database)) as conn, conn:
        if stored == "a view of values":
            names = [row[1] for row in conn.execute(f"PRAGMA table_info({RUNS})")]
            quoted = " || ', ' || ".join(f"quote({name})" for name in names)
            found = conn.execute(f"SELECT '(' || {quoted} || ')' FROM {RUNS}")
            values = ", ".join(row[0] for row in found)
            conn.execute(f"DROP TABLE {RUNS}")
            conn.execute(f"CREATE VIEW {RUNS} ({', '.join(names)}) AS VALUES {values}")
        else:
            conn.execute("PRAGMA writable_schema = ON")
            change = "UPDATE sqlite_master SET name = CAST(name AS BLOB) WHERE name = ?"
            conn.execute(change, (RUNS,))
    before = {"resolved": ["fixed"], "new": ["added"], "unchecked": ["gone"]}
    assert compared(scans) == before
    # A trace of the connection does not show a statement that SQLite cannot read.
    insert, tried = history_integrity._insert_together, []

    def heard(conn, table, columns, rows):
        tried.append((table, "scan_id" in columns, len(rows)))
        return insert(conn, table, columns, rows)

    monkeypatch.setattr(history_integrity, "_insert_together", heard)

    left_out, said = repair(scans.database)

    assert tried == [(METADATA, True, 1)] * 2
    of_runs = sorted((e["rows"], e["scans"]) for e in left_out if e["table"] == RUNS)
    assert of_runs == sorted((0, [scan_id]) for scan_id in scans.sources)
    assert sum("does not read back the same" in line for line in said) == 2
    assert not any("is refused" in line for line in said)
    others = [e["table"] for e in left_out if e["table"] != RUNS]
    assert others == ["sqlite_master"] * (stored == "a name in bytes")
    assert rows(scans.database, RUNS) == []
    after = before | {"resolved": [], "unchecked": ["fixed", "gone"]}
    assert compared(scans) == after


def test_a_row_too_big_for_the_new_database_is_refused_too(scans, repair, monkeypatch):
    """SQLite's `DataError`, on both tables. It ended the import, and the scans and
    the findings were lost with it."""
    first, last = scans.sources
    of_last = rows_of(scans.database, RUNS, last)
    kept = {table: rows(scans.database, table) for table in ("findings", METADATA)}
    config = json.dumps([{"file": "x" * 3000, "detail": ""}])
    damage(
        scans.database,
        (f"UPDATE {RUNS} SET own_config = ? {THE_ROW}", config, first),
        (f"INSERT INTO {METADATA} VALUES (?, 'big', ?)", first, "x" * 3000),
    )
    connect, init = history_integrity.get_connection, history_integrity.init_database

    def smaller(*args, **kwargs):
        conn = connect(*args, **kwargs)
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2500)
        return conn

    def init_and_limit(path):
        init(path)
        monkeypatch.setattr(history_integrity, "get_connection", smaller)

    monkeypatch.setattr(history_integrity, "init_database", init_and_limit)

    left_out, said = repair(scans.database)

    assert [(e["table"], e["rows"], e["scans"]) for e in left_out] == [
        (RUNS, 4, [first]),
        (METADATA, 1, [first]),
    ]
    assert all("refused (DataError)" in line for line in said)
    assert rows(scans.database, RUNS) == of_last
    assert {table: rows(scans.database, table) for table in kept} == kept


NAMES = "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
OTHER = ("attestations", 0, 0)
RUNS_LOST, METADATA_LOST = (RUNS, 7, 2), (METADATA, 2, 2)
# Every step that the repair has besides those of the scans and the findings: the
# statement or the function that fails, and what is left out then, as the table, the
# rows and the number of scans that are named.
STEPS: dict[str, list[tuple[str, int | None, int]]] = {
    f"SELECT * FROM {RUNS}": [(RUNS, None, 0), OTHER],
    f"SELECT * FROM {METADATA}": [(METADATA, None, 0), OTHER],
    NAMES: [("sqlite_master", None, 0)],
    'SELECT COUNT(*) FROM "attestations"': [("attestations", None, 0)],
    "_fold": [("sqlite_master", None, 0), (RUNS, 7, 0), (METADATA, 2, 0)],
    "sorted": [OTHER, RUNS_LOST],
    "PRAGMA query_only = ON": [OTHER, (RUNS, 4, 1), (RUNS, 3, 1)],
    "SELECT id FROM scans": [OTHER, (RUNS, 7, 0), (METADATA, 2, 0)],
    f"PRAGMA table_info({RUNS})": [OTHER, RUNS_LOST],
    f"PRAGMA table_info({METADATA})": [OTHER, METADATA_LOST],
    "BEGIN": [OTHER, RUNS_LOST, METADATA_LOST],
    "SAVEPOINT together": [OTHER, RUNS_LOST, METADATA_LOST],
    "RELEASE together": [OTHER, RUNS_LOST, METADATA_LOST],
    "_insert_together": [OTHER, RUNS_LOST, METADATA_LOST],
    "_reads_as": [OTHER, RUNS_LOST],
    f"DELETE FROM {RUNS} WHERE scan_id = ?": [OTHER, RUNS_LOST],
    "COMMIT": [OTHER, RUNS_LOST, METADATA_LOST],
}


@pytest.mark.parametrize("step", STEPS)
def test_no_added_step_can_end_a_repair(scans, repair, tear, monkeypatch, step):
    """Whatever fails, the scans and the findings are what a repair makes of the same
    database without the two tables, which is what it did before it copied them."""
    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(CREATE_ATTESTATIONS_TABLE)
    without = Path(shutil.copyfile(scans.database, scans.tmp_path / "without.db"))
    with closing(sqlite3.connect(without)) as conn:
        conn.execute(f"DROP TABLE {RUNS}")
        conn.execute(f"DROP TABLE {METADATA}")
    assert recover_database(without)["success"]
    kept = {table: rows(without, table) for table in ("scans", "findings")}
    assert [len(kept["scans"]), len(kept["findings"])] == [2, 5]

    def fail(*args, **kwargs):
        raise MemoryError(SECRET)

    if step.startswith("DELETE"):
        monkeypatch.setattr(history_integrity, "_reads_as", lambda *args: False)
    if step in ("sorted", "_fold", "_insert_together", "_reads_as"):
        monkeypatch.setattr(history_integrity, step, fail, raising=False)
    else:
        tear(step)

    left_out, said = repair(scans.database)

    assert {table: rows(scans.database, table) for table in kept} == kept
    named = [(e["table"], e["rows"], len(e["scans"])) for e in left_out]
    assert sorted(named) == sorted(STEPS[step])
    kinds = [line for line in said if "Error)" in line]
    assert len(kinds) == len([entry for entry in named if entry != OTHER]) or (
        "COUNT" in step and not kinds
    )
    lost = {table for table, _, _ in named}
    assert len(rows(scans.database, RUNS)) == (0 if RUNS in lost else 7)
    assert len(rows(scans.database, METADATA)) == (0 if METADATA in lost else 2)


def test_a_row_that_cannot_be_taken_back_leaves_the_table_out(scans, repair, tear):
    first, last = scans.sources
    change = f"UPDATE {RUNS} SET attempts = NULL {THE_ROW}"
    damage(scans.database, (change, first), loose=RUNS)
    tear("ROLLBACK TO together")

    (entry,), (line,) = repair(scans.database)

    assert (entry["rows"], sorted(entry["scans"])) == (7, sorted([first, last]))
    assert f"{RUNS} cannot be copied (DatabaseError), so no row of it is" in line
    assert rows(scans.database, RUNS) == []


# --- after: it reads back the same ----------------------------------------------------


@pytest.mark.parametrize(
    ("table", "column", "value", "before", "same"),
    [
        # SQLite makes 3 of it. The row could not be read, and now it could.
        (RUNS, "attempts", "3.0", [], False),
        (RUNS, "seconds", "1.5", ["fixed"], False),
        # The cost: these decide nothing. 3 becomes 3.0.
        (RUNS, "seconds", 3, ["fixed"], False),
        ("findings", "start_line", "3.0", ["fixed"], False),
        ("findings", "tool_version", 7, ["fixed"], False),
        # What stays as it was is copied: a comparison says the same of it. It reads no
        # title.
        (RUNS, "attempts", "abc", [], True),
        (RUNS, "exit_code", b"0", ["fixed"], True),
        (RUNS, "seconds", 3.0, ["fixed"], True),
        ("findings", "start_line", "abc", ["fixed"], True),
        ("findings", "message", SECRET.encode(), ["fixed"], True),
        ("findings", "title", 7, ["fixed"], True),
    ],
)
def test_what_reads_back_as_another_takes_the_record_away(
    scans, repair, table, column, value, before, same
):
    """In the later scan, whose row of shellcheck decides on `fixed`."""
    last = scans.sources[1]
    where = "WHERE scan_id = ? AND tool = 'shellcheck'" if table == RUNS else KEPT
    change = f"UPDATE {table} SET {column} = ? {where}"
    damage(scans.database, (change, value, last), loose=table)
    assert compared(scans)["resolved"] == before

    left_out, said = repair(scans.database)

    assert [(e["rows"], e["scans"]) for e in left_out] == [(3, [last])] * (not same)
    assert all(f"scan {last} does not read back the same" in line for line in said)
    assert len(rows(scans.database, RUNS)) == (7 if same else 4)
    assert len(rows(scans.database, "findings")) == 5
    assert compared(scans)["resolved"] == (before if same else [])


def test_a_scan_that_only_the_new_database_declines(scans, repair, monkeypatch):
    """`repair` holds that the rows recovered are those that are there."""
    first, last = scans.sources
    kept = rows_of(scans.database, RUNS, last)
    read, asked = history_integrity.read_stored_scan, []

    def reader(conn, scan_id):
        asked.append(scan_id)
        if scan_id == first and asked.count(first) == 2:
            raise ValueError(SECRET)
        return read(conn, scan_id)

    monkeypatch.setattr(history_integrity, "read_stored_scan", reader)

    (entry,), (line,) = repair(scans.database)

    assert sorted(asked) == sorted([first, first, last, last])
    assert (entry["rows"], entry["scans"]) == (4, [first])
    assert f"scan {first} does not read back the same" in line
    assert rows(scans.database, RUNS) == kept and len(kept) == 3
    assert compared(scans)["resolved"] == []


def test_every_scan_of_a_healthy_database_keeps_its_rows(tmp_path, repair):
    """Whatever a finding holds, and in whatever order SQLite gives the findings that tie
    in severity and path: without the index they come in another one. No identity is
    claimed twice, so a comparison says the same."""
    nested = {"b": [1, 1.0, True, None, {"\u00fc": ["\u2603", "\U0001f600"]}], "a": {}}
    scans = Scans(tmp_path, "history")
    for number in range(4):
        found = [
            finding("text", "hadolint"),
            finding(
                f"n{number}", "hadolint", raw=nested, message="gr\u00fc\u00df dich"
            ),
            finding("same", "hadolint", raw={"lone": "\ud800"}),
        ]
        scans.add(found, {"app": [ran("hadolint"), ran("shellcheck")]})
    first = scans.sources[0]
    change = "UPDATE findings SET raw_finding = 'no JSON' WHERE fingerprint = 'text' "
    damage(scans.database, (change + "AND scan_id = ?", first))

    def order() -> list[str]:
        with closing(get_connection(scans.database, read_only=True)) as conn:
            return [found["id"] for found in read_stored_scan(conn, first)[1]]

    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(DROP)
    before, given = rows(scans.database, RUNS), order()

    assert repair(scans.database) == ([], [])

    assert rows(scans.database, RUNS) == before and len(before) == 8
    assert order() != given and sorted(order()) == sorted(given)


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


DROP = "DROP INDEX idx_findings_scan_id"


@pytest.mark.parametrize(
    ("more", "payload", "change", "after_scan", "before"),
    [
        (0, {}, DROP, 2, NOTHING),
        # An ordinary database: SQLite takes another index once it has statistics.
        (1000, {}, "ANALYZE", 1, NOTHING),
        # A comparison ends in an error on this score when `a` matches `a`.
        (0, {"cvss": {"score": "n/a"}}, DROP, 2, None),
    ],
)
def test_the_finding_that_holds_an_identity_must_stay(
    tmp_path, repair, more, payload, change, after_scan, before
):
    """The first finding that claims an identity holds it. `z` names `a` as a duplicate
    and ties with it in severity and path, so the plan of the query decides which is
    first, and the new database has another plan. `a` is in both scans, and read as
    resolved when `z` held its id."""
    claim = {"context": {"duplicates": [{"id": "a"}]}}
    rest = [finding(f"n{i}", "hadolint", SEVERITIES[i % 5]) for i in range(more)]
    scans = Scans(tmp_path, "history")
    for z, a in ((claim, payload), ({}, {})):
        found = [finding("z", "hadolint", raw=z), finding("a", "hadolint", raw=a)]
        scans.add([*found, *rest], {"app": [ran("hadolint")]})
        if len(scans.sources) == after_scan:
            with closing(sqlite3.connect(scans.database)) as conn, conn:
                conn.execute(change)
    assert compared(scans) == before

    (entry,), (line,) = repair(scans.database)

    assert (entry["rows"], entry["scans"]) == (1, scans.sources[:1])
    assert "does not read back the same" in line
    assert compared(scans) == NOTHING | {"unchecked": ["a"]}


def _with_extra_before(column: str, value: str) -> str:
    """The findings with a generated column, which `SELECT *` gives and
    `table_info` does not name: each later value goes into the next column."""
    return CREATE_FINDINGS_TABLE.replace(
        f"    {column} TEXT", f"    extra TEXT AS ({value}),\n    {column} TEXT", 1
    )


NOCASE = CREATE_SCAN_TOOL_RUNS_TABLE.replace(
    "scan_id TEXT NOT NULL", "scan_id TEXT NOT NULL COLLATE NOCASE"
)
NOCASE_WITHOUT_KEY = NOCASE.replace(
    "PRIMARY KEY (scan_id, target_type, target, tool),", ""
)
INTEGER_IDS = CREATE_FINDINGS_TABLE.replace(
    "scan_id TEXT NOT NULL", "scan_id INTEGER NOT NULL"
)
AS_BYTES = f"UPDATE {RUNS} SET scan_id = CAST(scan_id AS BLOB) WHERE target = 'other'"
TWO = [("A", "app"), ("B", "app")]
SEVENS = [("A", "app"), ("07", "app"), ("7", "app")]
FIXED = ("A", "fixed", "{}")
MERGED = json.dumps({"context": {"duplicates": [{"id": "fixed"}]}})
# Damage in the shape of the old tables. The rows on the scanners as (scan, target), the
# findings as (scan, id, payload), and what a comparison of A with the last one named in
# `last` says before the repair.
SHAPES: dict[str, dict] = {
    f"{encoding}-with-an-id-as-bytes": {
        "encoding": encoding,
        "runs": [*TWO, ("A", "other")],
        "then": AS_BYTES,
        "before": None,
    }
    for encoding in ("UTF-16le", "UTF-16be")
} | {
    "integer-ids-and-bytes": {
        "findings": INTEGER_IDS,
        "scans": ["A", "07", "7"],
        "runs": SEVENS,
        "found": [FIXED, (7, "fixed", b"{}")],
        "last": "07",
        "before": None,
    },
    "integer-ids": {
        "findings": INTEGER_IDS,
        "scans": ["A", "07", "7"],
        "runs": SEVENS,
        "found": [FIXED, (7, "fixed", "{}")],
        "last": "07",
        "before": NOTHING,
    },
    # No query for the scan '7' finds a finding of the scan 7, until it is text.
    "a-number-in-a-column-without-a-type": {
        "findings": INTEGER_IDS.replace("INTEGER", "", 1),
        "scans": ["A", "7"],
        "runs": [("A", "app"), ("7", "app")],
        "found": [FIXED, (7, "fixed", "{}")],
        "last": "7",
        "before": NOTHING | {"resolved": ["fixed"]},
        "after": NOTHING,
    },
    # A query finds the number for the text, and the repair cannot tell '7' from '07'.
    "integer-ids-of-the-scanner-rows": {
        "table": CREATE_SCAN_TOOL_RUNS_TABLE.replace("scan_id TEXT", "scan_id INTEGER"),
        "scans": ["A", "7"],
        "runs": [("A", "app"), ("7", "app")],
        "last": "7",
        "before": NOTHING | {"resolved": ["fixed"]},
    },
    "nocase-one-row-twice": {
        "table": NOCASE_WITHOUT_KEY,
        "runs": [*TWO, ("a", "app")],
        "before": None,
    },
    "nocase-another-target": {
        "table": NOCASE,
        "runs": [*TWO, ("a", "other")],
        "before": NOTHING | {"unchecked": ["fixed"]},
    },
    "generated-and-bytes": {
        "findings": _with_extra_before("raw_finding", "'{}'"),
        "runs": TWO,
        "found": [FIXED, ("A", "kept", "{}"), ("B", "kept", b"{}")],
        "before": None,
    },
    # Nothing is damaged in these two, and each finding keeps its id. In the first, a
    # finding of hadolint, which failed in B, becomes one of shellcheck, which ran.
    "generated-another-scanner": {
        "findings": _with_extra_before("tool", "'shellcheck'"),
        "runs": TWO,
        "then": f"INSERT INTO {RUNS} (scan_id, target, target_type, tool, state) "
        f"SELECT scan_id, target, target_type, 'shellcheck', 'ran' FROM {RUNS}; "
        f"UPDATE {RUNS} SET state = 'failed', reason = 'timed out' "
        "WHERE scan_id = 'B' AND tool = 'hadolint'",
        "before": NOTHING | {"unchecked": ["fixed"]},
    },
    # Here `fixed` is still open: only the payload says that a merged finding holds it.
    "generated-another-payload": {
        "findings": _with_extra_before("raw_finding", "'{}'"),
        "runs": TWO,
        "found": [FIXED, ("B", "cluster-lead", MERGED)],
        "before": NOTHING,
        "after": NOTHING | {"new": ["cluster-lead"], "unchecked": ["fixed"]},
    },
}


@pytest.mark.parametrize("name", SHAPES)
def test_the_shape_of_an_old_table_hides_nothing(tmp_path, repair, name):
    """Nothing here is a wrong value. An encoding, a collation, a type or a column of
    the old table decides what a query finds, and the new table answers otherwise."""
    shape, db = SHAPES[name], tmp_path / "history.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute(f"PRAGMA encoding = '{shape.get('encoding', 'UTF-8')}'")
        for table in (
            CREATE_SCHEMA_VERSION_TABLE,
            CREATE_SCANS_TABLE,
            CREATE_SCAN_METADATA_TABLE,
            shape.get("findings", CREATE_FINDINGS_TABLE),
            shape.get("table", CREATE_SCAN_TOOL_RUNS_TABLE),
        ):
            conn.execute(table)
        conn.executemany(
            "INSERT INTO scans (id, timestamp, timestamp_iso, tools, targets, "
            "jmo_version) VALUES (?, 1, '', '[]', '[]', '2')",
            [(scan_id,) for scan_id in shape.get("scans", ["A", "B"])],
        )
        conn.executemany(
            f"INSERT INTO {RUNS} (scan_id, target, target_type, tool, state) "
            "VALUES (?, ?, 'repo', 'hadolint', 'ran')",
            shape["runs"],
        )
        conn.executemany(
            "INSERT INTO findings (scan_id, fingerprint, raw_finding, severity, tool, "
            "tool_version, rule_id, path, title, message) "
            "VALUES (?, ?, ?, 'HIGH', 'hadolint', '1', 'r', 'p', 't', 'm')",
            shape.get("found", [FIXED]),
        )
        conn.executescript(shape.get("then", ""))
        conn.commit()
    last = shape.get("last", "B")
    assert compared_by_id(db, "A", last) == shape["before"]

    left_out, _ = repair(db)

    assert [scan_id for entry in left_out for scan_id in entry["scans"]]
    after = NOTHING | {"unchecked": ["fixed"]}
    assert compared_by_id(db, "A", last) == shape.get("after", after)


def _columns() -> list[tuple[str, str]]:
    """Each column of the two tables, from the schema itself. Not here: the scan ids,
    and the severity, which the new table refuses and so ends the repair."""
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute(CREATE_FINDINGS_TABLE)
        conn.execute(CREATE_SCAN_TOOL_RUNS_TABLE)
        return [
            (table, column[1])
            for table in (RUNS, "findings")
            for column in conn.execute(f"PRAGMA table_info({table})")
            if column[1] not in ("scan_id", "severity")
        ]


@pytest.mark.parametrize("value", [7, "3.0", b"3", None], ids=repr)
@pytest.mark.parametrize(("table", "column"), _columns())
def test_a_repair_never_adds_a_resolved(scans, repair, table, column, value):
    """The measure, for a value of each type in each column of the later scan. A finding
    without a value that it must have is refused, which ends the repair as before."""
    last = scans.sources[1]
    row = "tool = 'shellcheck'" if table == RUNS else "fingerprint = 'kept'"
    change = f"UPDATE {table} SET {column} = ? WHERE scan_id = ? AND {row}"
    damage(scans.database, (change, value, last), loose=table)
    before = compared(scans) or NOTHING
    must = ("fingerprint", "tool", "rule_id", "path", "message")
    ends = table == "findings" and value is None and column in must

    left_out, _ = repair(scans.database, success=not ends)

    after = compared(scans) or NOTHING
    assert set(after["resolved"]) <= set(before["resolved"])
    if not ends and not left_out:
        assert after == before and len(rows(scans.database, RUNS)) == 7


@pytest.mark.parametrize("table", [RUNS, METADATA])
def test_a_table_that_cannot_be_read_whole_is_not_copied(scans, repair, table):
    """One entry stands for all of it, though a comparison declines the scan of the row.
    `OperationalError` is the error of a missing table too."""
    other, column = (METADATA, "target") if table == RUNS else (RUNS, "value")
    kept, findings = rows(scans.database, other), rows(scans.database, "findings")
    change = f"UPDATE {table} SET {column} = CAST(? AS TEXT) WHERE rowid = 1"
    damage(scans.database, (change, SECRET.encode() + b"\xff"))

    (entry,), (line,) = repair(scans.database)

    assert (entry["table"], entry["rows"], entry["scans"]) == (table, None, [])
    assert f"{table} cannot be read whole (OperationalError)" in line
    assert rows(scans.database, table) == [] and rows(scans.database, other) == kept
    assert rows(scans.database, "findings") == findings


# --- rows that are left out alone -------------------------------------------------


def test_a_row_of_no_recovered_scan_is_counted_and_not_shown(scans, repair):
    """In the database such a row would fail the check after the repair. The
    comparison never found it."""
    before = {table: rows(scans.database, table) for table in (RUNS, METADATA)}
    row = (
        f"INSERT INTO {RUNS} VALUES (?, 'app', 'repo', 'x', 'ran', NULL, 1, 0, 1, NULL)"
    )
    ids = (SECRET, SECRET.encode(), b"\xff", None, 7)
    damage(scans.database, *((row, scan_id) for scan_id in ids), loose=RUNS)
    row = f"INSERT INTO {METADATA} VALUES (?, 'key', 'value')"
    damage(scans.database, (row, SECRET), (row, 7), loose=METADATA)
    said_before = compared(scans)

    left_out, said = repair(scans.database)

    assert [(e["table"], e["rows"], e["scans"]) for e in left_out] == [
        (RUNS, 5, []),
        (METADATA, 2, []),
    ]
    assert all("rows of no recovered scan are not copied" in line for line in said)
    assert {table: rows(scans.database, table) for table in before} == before
    assert compared(scans) == said_before


def test_metadata_is_left_out_row_by_row(scans, repair):
    """No comparison reads it, so SQLite alone decides on each row, and takes bytes. The
    scans that lost a row are named."""
    before = rows(scans.database, METADATA)
    first, last = scans.sources
    row = f"INSERT INTO {METADATA} VALUES (?, ?, ?)"
    damage(
        scans.database,
        (row, first, "good", "a good one"),
        (row, first, "number", 7),
        (row, last, "bytes", b"some bytes"),
        (row, last, "nothing", None),
        (row, first, "good", SECRET),
        loose=METADATA,
    )

    (entry,), _ = repair(scans.database)

    good = [(first, "good", "a good one"), (first, "number", "7")]
    good.append((last, "bytes", b"some bytes"))
    assert rows(scans.database, METADATA) == sorted([*before, *map(repr, good)])
    assert (entry["table"], entry["rows"]) == (METADATA, 2)
    assert sorted(entry["scans"]) == sorted([first, last])
    assert "are refused (IntegrityError)" in entry["reason"]
    assert len(rows(scans.database, RUNS)) == 7


# --- other tables, and the result -------------------------------------------------


def test_another_table_is_named_and_stays_in_the_backup(scans, repair):
    row = "INSERT INTO attestations (scan_id, attestation_json, created_at) "
    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(CREATE_ATTESTATIONS_TABLE)
        conn.execute('CREATE TABLE "odd ""name" (a)')
        conn.commit()
    damage(scans.database, (f"{row} VALUES (?, '{{}}', 1)", scans.sources[0]))

    left_out, said = repair(scans.database)

    assert [(entry["table"], entry["rows"]) for entry in left_out] == [
        ("attestations", 1),
        ('odd "name', 0),
    ]
    assert len(said) == 2
    backup = scans.database.with_name("history.db.backup")
    assert len(rows(backup, "attestations")) == 1


@pytest.mark.parametrize("stored", [True, False])
def test_a_table_whose_name_is_no_text_is_said(scans, repair, tear, stored):
    """SQLite reads the name from the statement beside it, so the database works. This
    SQLite does not open one where the name is NULL, so a stand-in says that."""
    before = {table: rows(scans.database, table) for table in (RUNS, METADATA)}
    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(CREATE_ATTESTATIONS_TABLE)
        conn.execute("PRAGMA writable_schema = ON")
        change = "UPDATE sqlite_master SET name = CAST(name AS BLOB) WHERE name = ?"
        conn.execute(change, ("attestations" if stored else "",))
        conn.commit()
    if not stored:
        tear(NAMES, [(None,), ("scans",)])

    (entry,), (line,) = repair(scans.database)

    assert (entry["table"], entry["rows"], entry["scans"]) == (
        "sqlite_master",
        None,
        [],
    )
    assert "has a name that cannot be read" in line and "attestations" not in line
    assert {table: rows(scans.database, table) for table in before} == before


def test_a_table_of_sqlites_own_is_no_loss(scans, repair):
    """`jmo history optimize` runs ANALYZE, which leaves `sqlite_stat1`."""
    optimize_database(scans.database)
    assert rows(scans.database, "sqlite_stat1")

    assert repair(scans.database) == ([], [])


def _no_table(db: Path, monkeypatch) -> None:
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("DROP TABLE schema_version")


def _no_new_database(db: Path, monkeypatch) -> None:
    def refuse(path: Path) -> None:
        raise OSError("no room")

    monkeypatch.setattr(history_integrity, "init_database", refuse)


def _refused_finding(db: Path, monkeypatch) -> None:
    change = "UPDATE findings SET severity = 'NO SEVERITY' WHERE rowid = 1"
    damage(db, (change,), loose="findings")


@pytest.mark.parametrize(
    ("why", "collected"),
    [(_no_table, []), (_no_new_database, [2]), (_refused_finding, [2])],
)
def test_a_repair_that_fails_keeps_what_it_has_collected(
    scans, repair, monkeypatch, why, collected
):
    """What was read before it failed. A scanner row, which would have been judged
    later, has no entry. The errors themselves are another matter: they pass on SQLite's
    own words, as before."""
    damage(scans.database, (DECLINED["a-number"][1], scans.sources[0]), loose=RUNS)
    with closing(sqlite3.connect(scans.database)) as conn:
        kinds = f"SELECT count(*) FROM {RUNS} WHERE typeof(tool) = 'integer'"
        assert conn.execute(kinds).fetchone() == (1,)
        conn.execute("CREATE TABLE extra (a)")
        conn.execute("INSERT INTO extra VALUES (?), ('one more text')", (SECRET,))
        conn.commit()
    why(scans.database, monkeypatch)

    left_out, _ = repair(scans.database, success=False)

    assert [entry["rows"] for entry in left_out] == collected


def test_a_repair_without_a_database_has_the_field(tmp_path):
    result = recover_database(tmp_path / "none.db")

    assert result["success"] is False and result["left_out"] == []


# --- the command ------------------------------------------------------------------


@pytest.mark.parametrize("as_json", [False, True])
def test_the_command_says_what_was_left_out_and_exits_0(scans, capsys, tear, as_json):
    first = scans.sources[0]
    damage(scans.database, (DECLINED["a-number"][1], first), loose=RUNS)
    damage(scans.database, (f"INSERT INTO {METADATA} VALUES (?, 'k', 'v')", SECRET))
    with closing(sqlite3.connect(scans.database)) as conn:
        conn.execute(CREATE_ATTESTATIONS_TABLE)
    command = ["history", "repair", "--force", "--history-db", str(scans.database)]

    assert scans.jmo(*command, *["--json"] * as_json) == 0

    out = capsys.readouterr().out
    expected = [("attestations", 0, ""), (RUNS, 4, first), (METADATA, 1, "")]
    if as_json:
        left_out = json.loads(out)["left_out"]
        said = [(e["table"], e["rows"], "".join(e["scans"])) for e in left_out]
        assert said == expected
    else:
        counts, left_out = out.split("\nLeft out:\n")
        assert f"{RUNS:20s}: 3\n" in counts and f"{METADATA:20s}: 2\n" in counts
        for line, (table, n, scan) in zip(left_out.splitlines(), expected, strict=True):
            assert line.startswith("  - ") and line.endswith(f" ({n} row(s))")
            assert table in line and scan in line

    # The repaired database has no such row left, and the command says no more.
    assert scans.jmo(*command, *["--json"] * as_json) == 0
    out = capsys.readouterr().out
    if as_json:
        assert json.loads(out)["left_out"] == []
    else:
        assert "Left out" not in out and out.endswith(f"{METADATA:20s}: 2\n")

    # Of an error, the command shows the kind alone.
    tear("COMMIT")
    assert scans.jmo(*command, *["--json"] * as_json) == 0
    said = capsys.readouterr()
    assert "cannot be copied (DatabaseError)" in said.out
    assert SECRET not in said.out + said.err


def test_the_prompt_says_what_is_carried_and_that_no_backup_is_replaced(
    scans, capsys, monkeypatch
):
    before = scans.database.read_bytes()
    monkeypatch.setattr("sys.stdin", StringIO("n\n"))

    assert scans.jmo("history", "repair", "--history-db", str(scans.database)) == 0

    said = " ".join(capsys.readouterr().out.split())
    name = f"{scans.database}.backup"
    assert f"under the first free name of {name}, {name}.2, ..." in said
    assert "No earlier backup is replaced" in said and "at that path" not in said
    assert "the record of the scanners, the metadata and the schema versions" in said
    assert "any other table but SQLite's own, is left out and reported" in said
    assert "record of a scan's scanners is carried over whole or not at all" in said
    assert scans.database.read_bytes() == before
