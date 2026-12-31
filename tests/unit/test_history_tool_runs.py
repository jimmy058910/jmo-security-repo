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
import itertools
import json
import logging
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from scripts.cli.history_commands import cmd_history_show
from scripts.core import history_db
from scripts.core.history_db import (
    get_connection,
    get_findings_for_scan,
    get_scan_tool_runs,
    store_scan,
)
from scripts.core.scan_timings import (
    FAIL_REASONS,
    SKIP_REASONS,
    OwnConfig,
    Reason,
    State,
    ToolRun,
)
from tests.conftest import median_seconds_with_setup
from tests.scan_records import leave_unfinished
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


def test_an_unreadable_row_leaves_the_scan_without_a_record(tmp_path, caplog):
    """Losing one row must not lose the scan (the #901 lesson). Nor may the
    other rows be stored: a comparison would take them for the whole record,
    and the findings of the lost one's target for resolved (#1979)."""
    db = tmp_path / "h.db"
    entries = _entries()
    entries.append(
        {"target": "proj", "target_type": "repo", "tool": "x", "state": "wrong"}
    )

    with caplog.at_level(logging.WARNING, logger="scripts.core.history_db"):
        scan_id = store_scan(
            _results_dir(tmp_path, entries), tools=["trivy"], db_path=db
        )

    assert _stored(db) == []
    assert _scan_targets(db, scan_id) == ["proj"], "the other rows name it"
    with closing(get_connection(db)) as conn:
        assert [f["fingerprint"] for f in get_findings_for_scan(conn, scan_id)] == [
            "f1"
        ]
    assert "Unreadable tool_runs row" in caplog.text


BAD = {"target": "https://example.com/shop?customer=PRIVATE", "target_type": "url"}
RAN = BAD | ToolRun("zap", State.RAN, seconds=1.5, attempts=1, invocations=1).to_dict()
NO_NAME = {
    "null": None,
    "number": 7,
    "true": True,
    "empty": "",
    "list": ["PRIVATE"],
    "object": {"PRIVATE": 1},
    "blank": " ",
    "tab": "\t",
    "blanks": "   ",
}
# What the reader makes another valid value of, or has a default for: each was
# stored as a different whole row.
CONVERTED = {
    "seconds-text": {"seconds": "12.5"},
    "seconds-null": {"seconds": None},
    "seconds-not-a-number": {"seconds": float("nan")},
    "seconds-true": {"seconds": True},
    "attempts-text": {"attempts": "3"},
    "attempts-fraction": {"attempts": 2.7},
    "attempts-null": {"attempts": None},
    "attempts-true": {"attempts": True},
    "attempts-list": {"attempts": []},
    "invocations-text": {"invocations": "1"},
    "invocations-true": {"invocations": True},
    "exit-code-fraction": {"exit_code": 2.5},
    "exit-code-true": {"exit_code": True},
    "own-config-file-null": {"own_config": [{"file": None, "detail": "PRIVATE"}]},
    "own-config-detail-number": {"own_config": [{"file": "PRIVATE", "detail": 7}]},
    "own-config-object": {"own_config": {}},
    "own-config-empty-text": {"own_config": ""},
}
OUT_OF_RANGE = {
    "seconds-negative": {"seconds": -0.001},
    "seconds-endless": {"seconds": float("inf")},
    "attempts-negative": {"attempts": -1},
    "invocations-negative": {"invocations": -1},
}
# Only a failed row has them.
KEPT = RAN | ToolRun("zap", State.FAILED, Reason.EXIT_CODE, kept_findings=1).to_dict()
BAD_KEPT = {"text": "1", "true": True, "fraction": 1.5, "negative": -1}


@pytest.mark.parametrize(
    ("bad", "error"),
    [
        *[
            pytest.param(RAN | {key: value}, "ValueError", id=f"{key}-{name}")
            for key in ("target", "target_type", "tool")
            for name, value in NO_NAME.items()
        ],
        *[
            pytest.param(RAN | change, "ValueError", id=name)
            for name, change in (CONVERTED | OUT_OF_RANGE).items()
        ],
        *[
            pytest.param(
                KEPT | {"kept_findings": value}, "ValueError", id=f"kept-{name}"
            )
            for name, value in BAD_KEPT.items()
        ],
        *[
            pytest.param(RAN | {"detail": value}, "TypeError", id=f"detail-{name}")
            for name, value in NO_NAME.items()
            if name in ("number", "list", "object")
        ],
        *[
            pytest.param(
                {k: v for k, v in RAN.items() if k != key}, error, id=f"no-{key}"
            )
            for key, error in (
                ("target", "KeyError"),
                ("target_type", "KeyError"),
                ("seconds", "ValueError"),
                ("attempts", "ValueError"),
            )
        ],
        pytest.param(RAN | {"exit_code": "0"}, "TypeError", id="exit-code-text"),
        # The first row says that trivy ran there.
        pytest.param(
            _entries([ToolRun("trivy", State.FAILED, Reason.TIMED_OUT)])[0],
            "ValueError",
            id="another-row-for-a-scanner",
        ),
        pytest.param(RAN | {"state": "PRIVATE"}, "ValueError", id="state"),
        pytest.param(RAN | {"seconds": "PRIVATE"}, "ValueError", id="seconds"),
        pytest.param({"PRIVATE": "PRIVATE"}, "KeyError", id="no-tool"),
        pytest.param(["PRIVATE"], "TypeError", id="not-an-object"),
        # Each of these ended the store of the whole scan: the reader raised
        # what nothing caught, or SQLite refused the value.
        pytest.param(
            RAN | {"attempts": float("inf")}, "OverflowError", id="endless-attempts"
        ),
        pytest.param(RAN | {"seconds": 10**400}, "OverflowError", id="huge-seconds"),
        pytest.param(RAN | {"exit_code": {"PRIVATE": 1}}, "TypeError", id="exit-code"),
        pytest.param(RAN | {"exit_code": 2**70}, "OverflowError", id="huge-exit-code"),
        pytest.param(RAN | {"attempts": 2**70}, "OverflowError", id="huge-attempts"),
        pytest.param(
            RAN | {"target": "PRIVATE\udcff"},
            "UnicodeEncodeError",
            id="target-not-utf8",
        ),
    ],
)
def test_the_warning_for_an_unreadable_row_holds_no_value_of_it(
    tmp_path, caplog, bad, error
):
    """A URL can carry a query string, and an error quotes what it could not
    read. A log is shared, so the row is named by its place in the list."""
    db = tmp_path / "h.db"
    entries = _entries()
    entries.insert(1, bad)
    entries.append([])
    with caplog.at_level(logging.DEBUG):
        scan_id = store_scan(
            _results_dir(tmp_path, entries), tools=["trivy"], db_path=db
        )
    assert _stored(db) == []
    assert _scan_targets(db, scan_id) == ["proj"]
    (said,) = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert said == (
        f"Unreadable tool_runs row 2 ({error}), 5 (TypeError): which scanners ran is "
        "not stored for this scan, and a comparison lists its unmatched findings as "
        "not checked"
    )
    assert "PRIVATE" not in caplog.text


@pytest.mark.parametrize(
    "change", [{"invocations": 2}, {"kept_findings": 2}, {"detail": "PRIVATE"}], ids=str
)
def test_two_rows_that_differ_where_the_table_has_no_column(tmp_path, caplog, change):
    db = tmp_path / "h.db"
    kept = ToolRun("zap", State.FAILED, Reason.EXIT_CODE, detail="a", kept_findings=1)
    entry = _entries([kept])[0]
    results = _results_dir(tmp_path, [entry, entry, entry | change])
    with caplog.at_level(logging.DEBUG):
        scan_id = store_scan(results, tools=["zap"], db_path=db)
    assert (_stored(db), _scan_targets(db, scan_id)) == ([], ["proj"])
    assert "Unreadable tool_runs row 3 (ValueError): which" in caplog.text
    assert "PRIVATE" not in caplog.text


def test_a_key_twice_is_named_beside_a_row_and_never_quoted(tmp_path, caplog):
    db = tmp_path / "h.db"
    results = _results_dir(tmp_path, [*_entries(), {}])
    path = results / ".scan_metadata.json"
    text = path.read_text(encoding="utf-8")
    twice = text.replace("{", '{"PRIVATE": {"a": "PRIVATE"}, "PRIVATE": 1, ', 1)
    path.write_text(twice, encoding="utf-8")
    with caplog.at_level(logging.DEBUG):
        scan_id = store_scan(results, tools=["trivy"], db_path=db)
    assert (_stored(db), _scan_targets(db, scan_id)) == ([], ["proj"])
    (said,) = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert said.startswith(
        "Unreadable tool_runs row 4 (KeyError); A key written twice in "
        ".scan_metadata.json: which scanners ran is not stored for this scan"
    )
    assert "PRIVATE" not in caplog.text


TWICE = '{"PRIVATE": "a", "PRIVATE": "b"}'


@pytest.mark.parametrize(
    "key,value",
    [
        # No list, so it holds no row that would be named.
        ("tool_runs", TWICE),
        ("tool_runs", f'{{"tool": {TWICE}}}'),
        # An ordinary key, and one in a list.
        ("target_count", TWICE),
        ("target_count", f'{{"a": [1, {TWICE}]}}'),
    ],
)
def test_a_key_twice_inside_another_value_is_said(tmp_path, caplog, key, value):
    db = tmp_path / "h.db"
    results = _results_dir(tmp_path, _entries())
    path = results / ".scan_metadata.json"
    meta = json.loads(path.read_text(encoding="utf-8")) | {key: "<value>"}
    text = json.dumps(meta).replace('"<value>"', value)
    path.write_text(text, encoding="utf-8")
    with caplog.at_level(logging.DEBUG):
        store_scan(results, tools=["trivy"], db_path=db)
    assert _stored(db) == []
    (said,) = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert said.startswith(
        "A key written twice in .scan_metadata.json: which scanners ran is not stored"
    )
    assert "PRIVATE" not in caplog.text


@pytest.mark.parametrize("value", [None, 7, "text", {"tool": "trivy"}], ids=str)
def test_a_value_that_is_no_list_of_rows_is_not_said(tmp_path, caplog, value):
    """The control: it holds no row, and nothing in it stands twice."""
    db = tmp_path / "h.db"
    store_scan(_results_dir(tmp_path, value), tools=["trivy"], db_path=db)
    assert _stored(db) == [] and not caplog.records


def test_every_row_that_a_scan_writes_is_stored(tmp_path, caplog):
    """One row refused by mistake would take the whole record with it: each
    outcome a scanner can have, as `.scan_metadata.json` holds it."""
    db = tmp_path / "h.db"
    config = (OwnConfig(".gitleaks.toml", "allows 2 paths"),)
    rows = [
        ToolRun("ran", State.RAN, None, 1.23456, 0, 1, 2, "said", None, config),
        ToolRun("ran-alone", State.RAN),
        *[ToolRun(f"skipped-{r}", State.SKIPPED, r) for r in SKIP_REASONS],
        *[ToolRun(f"failed-{r}", State.FAILED, r, 900, -9, 3) for r in FAIL_REASONS],
        ToolRun("kept", State.FAILED, Reason.EXIT_CODE, 0.1, 1, kept_findings=0),
        ToolRun("no-config", State.RAN, own_config=()),
    ]
    entries = _entries(rows) + [RAN]
    # A scan writes three decimals. More are no damage: the reader keeps them.
    entries.append(RAN | {"tool": "exact", "seconds": 1.23456})
    # A row of a results directory from before these keys.
    old = _entries([ToolRun("old", State.RAN)])[0]
    for key in ("own_config", "kept_findings", "detail"):
        del old[key]
    with caplog.at_level(logging.WARNING):
        store_scan(_results_dir(tmp_path, [*entries, old]), tools=["t"], db_path=db)
    assert not [r for r in caplog.records if "tool_runs" in r.getMessage()]
    stored = {row[2]: row[5] for row in _stored(db)}
    assert len(stored) == len(rows) + 3
    assert (stored["ran"], stored["exact"]) == (1.235, 1.23456)


@pytest.mark.parametrize("exit_code", [None, 0, -9, 2**63 - 1, 0.0, 2.0, -9.0])
def test_an_exit_code_that_a_process_can_have_is_stored(tmp_path, exit_code):
    db = tmp_path / "h.db"
    entries = _entries()
    entries[0]["exit_code"] = exit_code
    store_scan(_results_dir(tmp_path, entries), tools=["trivy"], db_path=db)
    stored = [row[6] for row in _stored(db)]
    assert stored == [None, None, exit_code] and not isinstance(stored[2], float)


def _written(tmp_path, key: str, *values: str) -> Path:
    """A results directory with one row on zap for each text of a number."""
    rows = [KEPT | {key: f"<{i}>"} for i in range(len(values))]
    results = _results_dir(tmp_path, rows)
    path = results / ".scan_metadata.json"
    text = path.read_text(encoding="utf-8")
    for i, value in enumerate(values):
        text = text.replace(f'"<{i}>"', value)
    path.write_text(text, encoding="utf-8")
    return results


WHOLE = ("exit_code", "attempts", "invocations", "kept_findings")
NOT_WHOLE = [
    "1.0000000000000001",
    "1e-400",
    "9223372036854775808.0",
    "1e1000000",
    "1e99999999999999999999",
    "Infinity",
]


@pytest.mark.parametrize("key", WHOLE)
@pytest.mark.parametrize("text", NOT_WHOLE)
def test_a_count_that_is_no_whole_number_as_written(tmp_path, caplog, key, text):
    db = tmp_path / "h.db"
    results = _written(tmp_path, key, text)
    with caplog.at_level(logging.WARNING):
        store_scan(results, tools=["zap"], db_path=db)
    assert _stored(db) == [] and "Unreadable tool_runs row 1 (" in caplog.text


def test_a_short_text_of_a_long_number_does_not_hold_the_store_up(tmp_path):
    """`int()` of this one takes many seconds; the store takes a few hundredths."""
    results = _written(tmp_path, "attempts", "1e1000000")
    databases = (tmp_path / f"{i}.db" for i in itertools.count())
    seconds = median_seconds_with_setup(
        lambda: next(databases),
        lambda db: store_scan(results, tools=["zap"], db_path=db),
        samples=3,
    )
    assert seconds < 5


@pytest.mark.parametrize("text", ["-1e-400", "1e999", "NaN", "-0.001"])
def test_seconds_are_a_number_that_is_not_below_zero_as_written(tmp_path, caplog, text):
    db = tmp_path / "h.db"
    store_scan(_written(tmp_path, "seconds", text), tools=["zap"], db_path=db)
    assert _stored(db) == [] and "row 1 (ValueError): " in caplog.text


@pytest.mark.parametrize("key", [*WHOLE, "seconds"])
def test_two_rows_are_compared_as_they_are_written(tmp_path, caplog, key):
    """A float holds neither of the last two apart from the other."""
    db = tmp_path / "h.db"
    store_scan(_written(tmp_path, key, "2", "2.0", "2e0"), tools=["zap"], db_path=db)
    assert len(_stored(db)) == 1 and not caplog.records
    (tmp_path / "again").mkdir()
    apart = _written(tmp_path / "again", key, f"{2**53}", f"{2**53 + 1}.0")
    store_scan(apart, tools=["zap"], db_path=db)
    assert len(_stored(db)) == 1 and "row 2 (ValueError): " in caplog.text


@pytest.mark.parametrize(
    ("text", "seconds"),
    [
        ("12.5", 12.5),
        ("3", 3.0),
        ("9" * 401, None),
        ("1e999", None),
        ("-1e-400", None),
        ("Infinity", None),
        ("1e99999999999999999999", None),
        ('1, "duration_seconds": ' + "9" * 401, None),
    ],
    ids=lambda value: str(value)[:24],
)
@pytest.mark.parametrize("unfinished", [False, True])
def test_a_duration_that_is_no_number_of_seconds_keeps_the_scan(
    tmp_path, text, seconds, unfinished
):
    db = tmp_path / "h.db"
    results = _results_dir(tmp_path, _entries())
    path = results / ".scan_metadata.json"
    was = path.read_text(encoding="utf-8")
    path.write_text(was.replace('seconds": 1.0', f'seconds": {text}', 1), "utf-8")
    if unfinished:
        leave_unfinished(results)
    scan_id = store_scan(results, tools=["trivy"], db_path=db)
    with closing(get_connection(db)) as conn:
        (stored,) = conn.execute("SELECT duration_seconds FROM scans").fetchone()
        assert len(get_findings_for_scan(conn, scan_id)) == 1
    assert stored == seconds
    assert len(_stored(db)) == (0 if unfinished or "duration" in text else 3)


def test_no_warning_of_a_finding_left_behind_quotes_one(tmp_path, caplog):
    """The tool's name is told as before; no id is, nor anything else."""
    db = tmp_path / "h.db"
    results = _results_dir(tmp_path, _entries())
    bad = [
        {"id": ["PRIVATE"], "tool": "zap", "message": "PRIVATE"},
        {"id": "PRIVATE\udcff", "tool": {"name": ["PRIVATE"]}},
        {"id": "kept", "tool": {"name": "trivy"}},
        {"id": "cluster-kept", "tool": None},
        "PRIVATE",
    ]
    path = results / "summaries" / "findings.json"
    path.write_text(json.dumps({"findings": bad}), encoding="utf-8")
    with caplog.at_level(logging.DEBUG):
        scan_id = store_scan(results, tools=["trivy"], db_path=db)
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    no_id, repeat, record = warnings
    assert "2 finding(s) had no id" in no_id and "unknown=1, zap=1" in no_id
    assert "1 finding(s) repeated an id" in repeat and "unknown=1" in repeat
    assert record == (
        f"Scan {scan_id}: 4 of its findings were not stored, so it is stored without a "
        "record of which scanners ran, and no comparison calls a finding resolved by it"
    )
    assert (_stored(db), _scan_targets(db, scan_id)) == ([], ["proj"])
    assert "PRIVATE" not in caplog.text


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
    # What the reader does not know is no difference between two rows.
    entries.append(entries[0] | {"of a later version": 1})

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
