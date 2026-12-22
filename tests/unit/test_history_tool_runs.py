#!/usr/bin/env python3
"""`scan_tool_runs`: one row per target and tool, in history (#722).

`scans.duration_seconds` is one number for the whole scan, so "which tool made
my scan slow?" had no answer in JMo's own history. The scan's accounting rows
travel in `.scan_metadata.json` (`tool_runs`), and `store_scan` inserts them in
the same transaction as the scan.

The table is created by `init_database`, which `store_scan` runs on every
store, so a database written before it existed gains it on the next store.
Tested against every historical `scans` shape the suite builds (the 1.1.0
`CHECK (profile ...)` among them), because a table added to a database is only
safe if the database it is added to survives: `findings` and `scan_metadata`
cascade from `scans`, and so does this table.
"""

from __future__ import annotations

import argparse
import json
import logging
import sqlite3
from pathlib import Path

import pytest

from scripts.cli.history_commands import cmd_history_show
from scripts.core import history_db
from scripts.core.history_db import get_connection, get_scan_tool_runs, store_scan
from scripts.core.scan_timings import OwnConfig, Reason, State, ToolRun
from tests.unit.test_history_legacy_scans_columns import (
    LEGACY_SHAPES,
    _build_pre_v2_database,
)

ROWS = [
    ToolRun("trivy", State.RAN, seconds=12.5, exit_code=0, attempts=1, invocations=1),
    ToolRun("hadolint", State.SKIPPED, Reason.NO_DOCKERFILES),
    ToolRun(
        "semgrep",
        State.FAILED,
        Reason.TIMED_OUT,
        seconds=900.0,
        attempts=2,
        invocations=1,
    ),
]


def _results_dir(tmp_path: Path, tool_runs: list | None) -> Path:
    results = tmp_path / "results"
    (results / "summaries").mkdir(parents=True)
    finding = {
        "id": "f1",
        "severity": "HIGH",
        "tool": {"name": "trivy", "version": "0.74.0"},
        "ruleId": "CVE-2024-1",
        "location": {"path": "a.py", "startLine": 1},
        "message": "x",
    }
    (results / "summaries" / "findings.json").write_bytes(
        json.dumps({"findings": [finding]}).encode("utf-8")
    )
    meta: dict = {"tools": [r.tool for r in ROWS], "duration_seconds": 1.0}
    if tool_runs is not None:
        meta["tool_runs"] = tool_runs
    (results / ".scan_metadata.json").write_bytes(json.dumps(meta).encode("utf-8"))
    return results


def _entries(rows=ROWS, target="proj", target_type="repo") -> list[dict]:
    return [{"target": target, "target_type": target_type, **r.to_dict()} for r in rows]


def _stored(db: Path) -> list[tuple]:
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        return con.execute(
            "SELECT target, target_type, tool, state, reason, seconds, exit_code, "
            "attempts FROM scan_tool_runs ORDER BY tool"
        ).fetchall()
    finally:
        con.close()


EXPECTED = [
    ("proj", "repo", "hadolint", "skipped", "no Dockerfiles", 0.0, None, 0),
    ("proj", "repo", "semgrep", "failed", "timed out", 900.0, None, 2),
    ("proj", "repo", "trivy", "ran", None, 12.5, 0, 1),
]


def test_every_row_is_stored_with_the_scan(tmp_path):
    db = tmp_path / "h.db"

    store_scan(_results_dir(tmp_path, _entries()), tools=["trivy"], db_path=db)

    assert _stored(db) == EXPECTED


def test_a_results_dir_from_before_the_rows_stores_none(tmp_path):
    db = tmp_path / "h.db"

    store_scan(_results_dir(tmp_path, None), tools=["trivy"], db_path=db)

    assert _stored(db) == []


def test_an_unreadable_row_is_skipped_and_said_not_fatal(tmp_path, caplog):
    """Losing one row must not lose the scan (the #901 lesson)."""
    db = tmp_path / "h.db"
    entries = _entries()
    entries.append(
        {"target": "proj", "target_type": "repo", "tool": "x", "state": "wrong"}
    )

    with caplog.at_level(logging.WARNING, logger="scripts.core.history_db"):
        store_scan(_results_dir(tmp_path, entries), tools=["trivy"], db_path=db)

    assert _stored(db) == EXPECTED
    assert "unreadable tool_runs row" in caplog.text


BAD = {"target": "https://example.com/shop?customer=PRIVATE", "target_type": "url"}


@pytest.mark.parametrize(
    ("bad", "error"),
    [
        (BAD | {"tool": "zap", "state": "PRIVATE", "detail": "PRIVATE"}, "ValueError"),
        (BAD | {"tool": {"extra": "PRIVATE"}, "state": "ran"}, "ValueError"),
        (BAD | {"tool": "", "state": "ran", "detail": "PRIVATE"}, "ValueError"),
        (BAD | {"tool": "zap", "state": "ran", "seconds": "PRIVATE"}, "ValueError"),
        ({"PRIVATE": "PRIVATE"}, "KeyError"),
        (["PRIVATE"], "TypeError"),
    ],
    ids=["state", "tool", "empty-tool", "seconds", "no-tool", "not-an-object"],
)
def test_the_warning_for_an_unreadable_row_holds_no_value_of_it(
    tmp_path, caplog, bad, error
):
    """A URL can carry a query string, and an error quotes what it could not
    read. A log is shared, so the row is named by its place in the list."""
    db = tmp_path / "h.db"
    entries = _entries()
    entries.insert(1, bad)
    with caplog.at_level(logging.WARNING, logger="scripts.core.history_db"):
        store_scan(_results_dir(tmp_path, entries), tools=["trivy"], db_path=db)
    assert _stored(db) == EXPECTED
    (said,) = [r.getMessage() for r in caplog.records if "tool_runs" in r.getMessage()]
    assert said == f"Skipping unreadable tool_runs row 2 ({error})"


def test_a_repo_and_an_image_of_one_name_keep_a_row_each(tmp_path):
    """The key carries target_type: `app` the repo and `app` the IaC file are
    two targets, and one must not replace the other's row."""
    db = tmp_path / "h.db"
    trivy = [ROWS[0]]
    entries = _entries(trivy, "app", "repo") + _entries(trivy, "app", "iac")

    store_scan(_results_dir(tmp_path, entries), tools=["trivy"], db_path=db)

    assert sorted(r[:3] for r in _stored(db)) == [
        ("app", "iac", "trivy"),
        ("app", "repo", "trivy"),
    ]


def _scan_targets(db: Path, scan_id: str) -> list[str]:
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        (targets,) = con.execute(
            "SELECT targets FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
    finally:
        con.close()
    return json.loads(targets)


def test_the_scan_row_lists_the_targets_its_rows_name(tmp_path):
    """#1321: `scans.targets` listed `individual-repos`' folders, which every
    scan creates and an image scan leaves empty, and named a folder where the
    rows name a target. It is each target the rows name, once, in order."""
    db = tmp_path / "h.db"
    entries = _entries(target="proj") + _entries(
        target="nginx:latest", target_type="image"
    )
    results = _results_dir(tmp_path, entries)
    (results / "individual-repos" / "a-stale-folder").mkdir(parents=True)

    scan_id = store_scan(results, tools=["trivy"], db_path=db)

    assert _scan_targets(db, scan_id) == ["proj", "nginx:latest"]


def test_a_results_dir_from_before_the_rows_names_no_target(tmp_path):
    db = tmp_path / "h.db"
    results = _results_dir(tmp_path, None)
    (results / "individual-repos" / "a-folder").mkdir(parents=True)

    scan_id = store_scan(results, tools=["trivy"], db_path=db)

    assert _scan_targets(db, scan_id) == []


def test_a_repeated_row_keeps_the_scan(tmp_path):
    """Two rows for one key cannot come from a scan (#1303 made names unique),
    but a hand-edited or merged metadata file must not fail the whole store."""
    db = tmp_path / "h.db"
    entries = _entries() + _entries([ROWS[0]])

    scan_id = store_scan(_results_dir(tmp_path, entries), tools=["trivy"], db_path=db)

    assert scan_id
    assert _stored(db) == EXPECTED


def test_deleting_a_scan_deletes_its_rows(tmp_path):
    db = tmp_path / "h.db"
    scan_id = store_scan(
        _results_dir(tmp_path, _entries()), tools=["trivy"], db_path=db
    )

    conn = get_connection(db)
    conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    conn.commit()
    conn.close()

    assert _stored(db) == []


def test_the_state_and_reason_are_checked_by_the_database(tmp_path):
    """A `ran` row with a reason, a skip without one, or a state outside the
    three, is refused. Each case trips exactly one of the two CHECKs."""
    db = tmp_path / "h.db"
    scan_id = store_scan(_results_dir(tmp_path, None), tools=["trivy"], db_path=db)
    conn = get_connection(db)
    for state, reason in (
        ("ran", "timed out"),
        ("skipped", None),
        ("succeeded", "timed out"),
    ):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO scan_tool_runs (scan_id, target, target_type, tool, state, "
                "reason) VALUES (?, 'p', 'repo', 'trivy', ?, ?)",
                (scan_id, state, reason),
            )
    conn.close()


@pytest.mark.parametrize("shape", LEGACY_SHAPES)
def test_a_database_from_before_the_table_gains_it_on_the_next_store(tmp_path, shape):
    """Every historical shape: the table is created, the rows stored, and the
    old scan's findings survive (a rebuild of `scans` would cascade them away)."""
    db = tmp_path / "old.db"
    _build_pre_v2_database(db, shape)
    conn = get_connection(db)
    conn.execute("DROP TABLE scan_tool_runs")  # as every database before Phase 3
    conn.commit()
    tables = {
        r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    conn.close()
    assert "scan_tool_runs" not in tables, "fixture still has the table"

    store_scan(_results_dir(tmp_path, _entries()), tools=["trivy"], db_path=db)

    assert _stored(db) == EXPECTED
    conn = get_connection(db)
    assert (
        conn.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id='old-scan'"
        ).fetchone()[0]
        == 3
    )
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    conn.close()


def _show(db: Path, scan_id: str, *, as_json: bool, capsys) -> tuple[int, str]:
    rc = cmd_history_show(
        argparse.Namespace(db=str(db), scan_id=scan_id, json=as_json, findings=False)
    )
    return rc, capsys.readouterr().out


def test_history_show_prints_each_tools_state_and_seconds(tmp_path, capsys):
    """#722's question, "why is my scan slow", answered from history."""
    db = tmp_path / "h.db"
    scan_id = store_scan(
        _results_dir(tmp_path, _entries()), tools=["trivy"], db_path=db
    )

    rc, out = _show(db, scan_id, as_json=False, capsys=capsys)

    assert rc == 0
    tools = out.split("Tool Runs:\n", 1)[1]
    assert "semgrep" in tools and "900.0s" in tools and "failed:timed out" in tools
    assert "trivy" in tools and "12.5s" in tools
    assert "skipped:no Dockerfiles" in tools
    assert "--json" not in tools, "a note about hidden rows when none were hidden"

    rc, out = _show(db, scan_id, as_json=True, capsys=capsys)
    assert rc == 0
    assert [r["tool"] for r in json.loads(out)["tool_runs"]] == [
        "hadolint",
        "semgrep",
        "trivy",
    ]


def test_history_show_hides_tools_that_do_not_read_the_target(tmp_path, capsys):
    """#1316: every requested tool has a row on every target, so an image
    target showed 12 lines, 10 of them tools that never read images. The text
    view keeps the rows about the target and counts the rest; --json keeps
    every row."""
    db = tmp_path / "h.db"
    repo = [
        ROWS[0],
        ToolRun("zap", State.SKIPPED, Reason.NEEDS_URL),
        ToolRun("nuclei", State.SKIPPED, Reason.NEEDS_URL),
    ]
    url = [
        ToolRun("zap", State.RAN, seconds=18.9, exit_code=0, attempts=1, invocations=1),
        ToolRun("trivy", State.SKIPPED, Reason.NOT_FOR_TARGET),
    ]
    entries = _entries(repo, "proj", "repo") + _entries(url, "https://a.test", "url")
    scan_id = store_scan(_results_dir(tmp_path, entries), tools=["trivy"], db_path=db)

    rc, out = _show(db, scan_id, as_json=False, capsys=capsys)

    assert rc == 0
    lines = out.split("Tool Runs:\n", 1)[1].split("\n\n", 1)[0].splitlines()
    shown = [ln.split()[:2] for ln in lines if not ln.lstrip().startswith("(")]
    assert sorted(shown) == [["https://a.test", "zap"], ["proj", "trivy"]]
    assert not [ln for ln in lines if "needs --url" in ln or "not for this" in ln]
    hidden = [ln for ln in lines if ln.lstrip().startswith("(")]
    assert len(hidden) == 1 and "3 " in hidden[0] and "--json" in hidden[0], lines

    rc, out = _show(db, scan_id, as_json=True, capsys=capsys)
    assert rc == 0
    assert len(json.loads(out)["tool_runs"]) == 5


def test_history_show_reads_a_database_that_has_no_table(tmp_path, capsys):
    """`history show` opens read-only, so it cannot create the table: a
    database no Phase 3 scan has stored into must still show."""
    db = tmp_path / "h.db"
    scan_id = store_scan(_results_dir(tmp_path, None), tools=["trivy"], db_path=db)
    conn = get_connection(db)
    conn.execute("DROP TABLE scan_tool_runs")
    conn.commit()
    conn.close()

    rc, out = _show(db, scan_id, as_json=False, capsys=capsys)

    assert rc == 0
    assert "Tool Runs:" not in out
    assert "Tools:           1 (trivy)" in out, "the scan itself did not show"
    assert get_scan_tool_runs(get_connection(db, read_only=True), scan_id) == []


# --- a target's own config, with its row (#1430) ------------------------------

# `scan_tool_runs` as every database built from b451dc31 (2026-09-26) until
# #1430 has it, frozen here rather than derived from the current DDL: the
# column the next store writes is not in it, and `CREATE TABLE IF NOT EXISTS`
# leaves an existing table as it is (measured: the INSERT then fails "table
# scan_tool_runs has no column named own_config"). The shape never shipped in
# a tag, but every dev database since has it.
TABLE_WITHOUT_OWN_CONFIG = """
CREATE TABLE scan_tool_runs (
    scan_id TEXT NOT NULL,
    target TEXT NOT NULL,
    target_type TEXT NOT NULL,
    tool TEXT NOT NULL,
    state TEXT NOT NULL,
    reason TEXT,
    seconds REAL,
    exit_code INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0,

    PRIMARY KEY (scan_id, target_type, target, tool),
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    CHECK (state IN ('ran', 'skipped', 'failed')),
    CHECK ((state = 'ran') = (reason IS NULL))
);
"""

OSV_TOML = OwnConfig(
    "osv-scanner.toml",
    "1 ignored vulnerability and 0 ignored packages suppress findings",
)
WITH_OWN_CONFIG = [
    ToolRun("osv-scanner", State.RAN, seconds=2.0, own_config=(OSV_TOML,)),
    ROWS[0],
]


def _own_configs(db: Path) -> dict[str, str | None]:
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        return dict(con.execute("SELECT tool, own_config FROM scan_tool_runs"))
    finally:
        con.close()


def _without_the_column(tmp_path: Path) -> tuple[Path, str]:
    """A database whose table predates the column, holding one earlier scan."""
    db = tmp_path / "h.db"
    scan_id = store_scan(
        _results_dir(tmp_path / "earlier", None), tools=["trivy"], db_path=db
    )
    conn = get_connection(db)
    conn.execute("DROP TABLE scan_tool_runs")
    conn.execute(TABLE_WITHOUT_OWN_CONFIG)
    conn.execute(
        "INSERT INTO scan_tool_runs (scan_id, target, target_type, tool, state, "
        "seconds, attempts) VALUES (?, 'proj', 'repo', 'trivy', 'ran', 1.0, 1)",
        (scan_id,),
    )
    conn.commit()
    conn.close()
    return db, scan_id


def test_the_own_config_is_stored_with_its_row_and_read_back(tmp_path):
    """A later comparison in history sees fewer findings; the row says the
    repository asked for it."""
    db = tmp_path / "h.db"

    scan_id = store_scan(
        _results_dir(tmp_path, _entries(WITH_OWN_CONFIG)), tools=["trivy"], db_path=db
    )

    stored = _own_configs(db)
    assert json.loads(stored["osv-scanner"]) == [OSV_TOML._asdict()]
    assert stored["trivy"] is None, "a row with no config file stored one"
    conn = get_connection(db, read_only=True)
    by_tool = {r["tool"]: r for r in get_scan_tool_runs(conn, scan_id)}
    conn.close()
    assert by_tool["osv-scanner"]["own_config"] == [OSV_TOML._asdict()]
    assert by_tool["trivy"]["own_config"] is None


def test_a_table_from_before_the_column_takes_the_next_store_unmigrated(tmp_path):
    """Migrations run only on `jmo history migrate`, and `store_scan` runs
    `init_database` every time: without the column added there, every store
    into a database built since b451dc31 failed. The earlier scan's row
    survives, with no config."""
    db, old_scan = _without_the_column(tmp_path)

    store_scan(
        _results_dir(tmp_path, _entries(WITH_OWN_CONFIG)), tools=["trivy"], db_path=db
    )

    conn = get_connection(db)
    columns = [r[1] for r in conn.execute("PRAGMA table_info(scan_tool_runs)")]
    assert columns.count("own_config") == 1, columns
    earlier = conn.execute(
        "SELECT tool, own_config FROM scan_tool_runs WHERE scan_id = ?", (old_scan,)
    ).fetchall()
    assert [tuple(r) for r in earlier] == [("trivy", None)]
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    conn.close()
    assert json.loads(_own_configs(db)["osv-scanner"]) == [OSV_TOML._asdict()]

    # And the store after that: the column is added once, not again.
    store_scan(
        _results_dir(tmp_path / "again", _entries(WITH_OWN_CONFIG)),
        tools=["trivy"],
        db_path=db,
    )


def test_history_show_reads_a_table_from_before_the_column(tmp_path, capsys):
    """`history show` opens read-only and never runs `init_database`, so it
    meets the old table as it is: the SELECT naming the column raised "no such
    column", which the "no such table" guard did not catch."""
    db, scan_id = _without_the_column(tmp_path)

    rc, out = _show(db, scan_id, as_json=True, capsys=capsys)

    assert rc == 0, out
    (run,) = json.loads(out)["tool_runs"]
    assert run["tool"] == "trivy" and run["own_config"] is None


def test_history_show_names_the_config_under_its_row(tmp_path, capsys):
    db = tmp_path / "h.db"
    scan_id = store_scan(
        _results_dir(tmp_path, _entries(WITH_OWN_CONFIG)), tools=["trivy"], db_path=db
    )

    rc, out = _show(db, scan_id, as_json=False, capsys=capsys)

    assert rc == 0
    lines = out.split("Tool Runs:\n", 1)[1].split("\n\n", 1)[0].splitlines()
    at = next(i for i, ln in enumerate(lines) if "osv-scanner" in ln)
    assert lines[at + 1].strip() == (
        "reads its osv-scanner.toml "
        "(1 ignored vulnerability and 0 ignored packages suppress findings)"
    )
    assert sum("reads its" in ln for ln in lines) == 1, lines

    rc, out = _show(db, scan_id, as_json=True, capsys=capsys)
    by_tool = {r["tool"]: r for r in json.loads(out)["tool_runs"]}
    assert by_tool["osv-scanner"]["own_config"] == [OSV_TOML._asdict()]


def test_a_column_another_store_added_first_is_not_an_error(tmp_path, monkeypatch):
    """Two first stores into one database: both saw no column, the first added
    it, and the second's ALTER raised "duplicate column name", so its scan was
    not recorded (measured with two connections; review of #1430). Here the
    second store's look is replayed against a table that has the column."""
    db = tmp_path / "h.db"
    store_scan(
        _results_dir(tmp_path / "first", _entries()), tools=["trivy"], db_path=db
    )
    monkeypatch.setattr(history_db, "_has_own_config", lambda conn: False)

    store_scan(
        _results_dir(tmp_path, _entries(WITH_OWN_CONFIG)), tools=["trivy"], db_path=db
    )

    assert json.loads(_own_configs(db)["osv-scanner"]) == [OSV_TOML._asdict()]
