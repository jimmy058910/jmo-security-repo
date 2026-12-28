"""The scan phase writes one accounting row per requested tool (#722, #1227).

`ToolRunner` has always timed and classified every invocation, and every scan
job reduced that to a dict of booleans; a tool that never reached `ToolRunner`
had no row at all. Schema 3 of `scan-timings.json` is the rows: every requested
tool, `ran`, `skipped:<reason>` or `failed:<reason>`, with its seconds.

Two properties matter more than the schema itself:

* **Nothing captured from the tool's own streams may be written.** `stdout` on
  a secret scanner's result is the secrets it found. A row has no field that
  could hold it, and a test builds one from such a result to prove it.
* **`no_output` is not folded into a coarser outcome.** An accepted return code
  with nothing written is the #700 bug class; it keeps a reason of its own.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import fields
from pathlib import Path

import pytest

from scripts.cli.scan_jobs.tool_loop import _row_from_results
from scripts.cli.scan_session import ScanSession
from scripts.core.history_db import _read_metadata, _scan_tool_runs
from scripts.core.scan_timings import (
    FAIL_REASONS,
    SCAN_TIMINGS_FILENAME,
    SCAN_TIMINGS_SCHEMA_VERSION,
    SKIP_REASONS,
    OwnConfig,
    Reason,
    State,
    ToolRun,
    read_scan_root,
    read_scan_timings,
    write_scan_timings,
)
from scripts.core.tool_descriptors import DESCRIPTORS
from scripts.core.tool_runner import ToolResult

EXPECTED_TOP_LEVEL_KEYS = {
    "schema_version",
    "target",
    "target_type",
    "wall_seconds",
    # Schema 2 (#824): a target abandoned before any tool ran is otherwise
    # indistinguishable from one whose tools all applied elsewhere.
    "outcome",
    "error",
    "tools",
    # Schema 3, before any release (#1332): the directory a tree's tools
    # scanned, which the report makes paths relative to.
    "root",
}
EXPECTED_ROW_KEYS = {
    "tool",
    "state",
    "reason",
    "seconds",
    "exit_code",
    "attempts",
    "invocations",
    "detail",
    # Schema 4 (#1369): what a failed row's runs that worked still found.
    "kept_findings",
    # Schema 5 (#1430): the target's own config files the tool read.
    "own_config",
    # Schema 6 (#1985): what the tool said it did not check in the files it read.
    "left_out",
}


def _write(tmp_path: Path, rows: list[ToolRun], **kwargs) -> dict:
    params = {"target": "demo", "target_type": "repo", "wall_seconds": 1.0, **kwargs}
    path = write_scan_timings(tmp_path, {r.tool: r for r in rows}, **params)
    return json.loads(path.read_bytes())


def test_writes_the_file_beside_the_tool_outputs(tmp_path: Path) -> None:
    """Consumers find it by name inside `individual-<type>s/<target>/`."""
    path = write_scan_timings(
        tmp_path,
        {"trivy": ToolRun("trivy", State.RAN, seconds=3.5)},
        target="demo",
        target_type="repo",
        wall_seconds=3.6,
    )

    assert path == tmp_path / SCAN_TIMINGS_FILENAME
    assert path.exists(), "write_scan_timings returned a path it did not create"


def test_top_level_keys_are_pinned_to_the_producer(tmp_path: Path) -> None:
    """A removed key breaks a consumer as badly as a renamed one, and an added
    key is a schema change that should be a conscious edit here."""
    doc = _write(tmp_path, [ToolRun("trivy", State.RAN)])

    assert set(doc) == EXPECTED_TOP_LEVEL_KEYS
    assert doc["schema_version"] == SCAN_TIMINGS_SCHEMA_VERSION
    assert doc["target"] == "demo"
    assert doc["target_type"] == "repo"


def test_row_keys_are_pinned(tmp_path: Path) -> None:
    doc = _write(tmp_path, [ToolRun("trivy", State.RAN)])

    assert set(doc["tools"][0]) == EXPECTED_ROW_KEYS


def test_schema_version_is_pinned_to_a_literal() -> None:
    """The version is only useful if it moves when the shape does. Version 3
    (v2.0.0 Phase 3) replaced ToolRunner's result fields with the row; 4 added
    the row's `kept_findings`; 5 its `own_config`; 6 its `left_out`."""
    assert SCAN_TIMINGS_SCHEMA_VERSION == 6
    assert len(EXPECTED_TOP_LEVEL_KEYS) == 8
    assert len(EXPECTED_ROW_KEYS) == 11


def test_the_upgrade_guide_names_the_version() -> None:
    """Its heading, its sentence and its table said 4 after the version was 5, and the
    field that version 5 added was not in the table (#2039)."""
    guide = Path(__file__).resolve().parents[2] / "UPGRADE.md"
    text = guide.read_text(encoding="utf-8")
    section = re.search(
        r"^### Every tool gets a row: `scan-timings\.json` v(\d+)$(.*?)^### ",
        text,
        re.MULTILINE | re.DOTALL,
    )
    assert section
    sentence = re.search(r"is at `schema_version` (\d+)\.", section[2])
    head = re.search(r"^\| v2 \| v(\d+) \|$", section[2], re.MULTILINE)
    assert sentence and head
    named = {int(version) for version in (section[1], sentence[1], head[1])}
    assert named == {SCAN_TIMINGS_SCHEMA_VERSION}
    added = set(re.findall(r"^\| \(none\) \| `(\w+)`", section[2], re.MULTILINE))
    assert added == {"kept_findings", "own_config", "left_out"} <= EXPECTED_ROW_KEYS


def test_a_row_round_trips(tmp_path: Path) -> None:
    row = ToolRun(
        "semgrep",
        State.FAILED,
        Reason.EXIT_CODE,
        seconds=12.5,
        exit_code=7,
        attempts=2,
        invocations=1,
        detail="Return code 7 not in (0, 1, 2)",
    )

    doc = _write(tmp_path, [row])

    assert ToolRun.from_dict(doc["tools"][0]) == row
    assert doc["tools"][0]["state"] == "failed"
    assert doc["tools"][0]["reason"] == "unaccepted exit code"


def test_a_rows_own_config_round_trips(tmp_path: Path) -> None:
    """#1430: the files of the target's own that the tool read travel with
    its row, each with what it says, so a reader without the console log can
    tell "clean" from "told to look away"."""
    row = ToolRun(
        "osv-scanner",
        State.RAN,
        own_config=(
            OwnConfig("osv-scanner.toml", "1 ignored vulnerability suppress findings"),
            OwnConfig("api/osv-scanner.toml", "it ignores no vulnerability"),
        ),
    )

    doc = _write(tmp_path, [row])

    assert doc["tools"][0]["own_config"] == [
        {
            "file": "osv-scanner.toml",
            "detail": "1 ignored vulnerability suppress findings",
        },
        {"file": "api/osv-scanner.toml", "detail": "it ignores no vulnerability"},
    ]
    assert ToolRun.from_dict(doc["tools"][0]) == row


def test_a_row_without_own_config_says_null_and_an_older_row_reads_as_none(
    tmp_path: Path,
) -> None:
    """Absent means no file was read: null on the row, never an empty list a
    reader could take for "looked and found none" on a tool that does not
    look. A row written before schema 5 has no key and reads the same."""
    doc = _write(tmp_path, [ToolRun("trivy", State.RAN)])

    assert doc["tools"][0]["own_config"] is None
    older = {k: v for k, v in doc["tools"][0].items() if k != "own_config"}
    assert ToolRun.from_dict(older).own_config is None


def test_what_a_row_left_out_round_trips_and_an_older_row_reads_as_none(
    tmp_path: Path,
) -> None:
    """#1985: a `ran` row that did not check everything says what. Null, never an
    empty list, when the tool said nothing of the kind, and a row written before
    schema 6 has no key and reads the same."""
    # Imported here, so that the rest of the file runs on a tree without it.
    from scripts.core.scan_timings import LeftOut

    entries = (
        LeftOut("libsignal@6.0.0", "package-lock.json", "it was installed from git"),
        LeftOut("a git dependency", "web/yarn.lock", "the scanner does not say which"),
    )
    row = ToolRun("osv-scanner", State.RAN, left_out=entries)

    doc = _write(tmp_path, [row, ToolRun("trivy", State.RAN)])

    written, without = doc["tools"]
    assert written["left_out"] == [
        {
            "item": "libsignal@6.0.0",
            "file": "package-lock.json",
            "reason": "it was installed from git",
        },
        {
            "item": "a git dependency",
            "file": "web/yarn.lock",
            "reason": "the scanner does not say which",
        },
    ]
    assert ToolRun.from_dict(written) == row
    assert without["left_out"] is None
    older = {k: v for k, v in without.items() if k != "left_out"}
    assert ToolRun.from_dict(older) == ToolRun("trivy", State.RAN)


@pytest.mark.parametrize("tool", [None, "", 7, {"extra": "PRIVATE"}])
def test_a_row_that_names_no_tool_is_refused(tool):
    """`str(None)` made a scanner named "None" of it, which ran. The readers put
    the error in a warning, so it does not quote the value."""
    row = ToolRun("trivy", State.RAN).to_dict() | {"tool": tool}
    with pytest.raises(ValueError, match="names no tool$"):
        ToolRun.from_dict(row)


def test_no_reader_takes_a_row_that_names_no_tool(tmp_path, caplog):
    """The report and the history, each with its own words. The history then has
    no record of the scan's scanners at all. A resumed scan does not go on
    without the row: it scans the target again (#2000)."""
    good = ToolRun("trivy", State.RAN).to_dict()
    bad = good | {"tool": None}
    folder = tmp_path / "individual-repos" / "app"
    folder.mkdir(parents=True)
    write_scan_timings(folder, {}, target="app", target_type="repo", wall_seconds=1.0)
    path = folder / SCAN_TIMINGS_FILENAME
    document = json.loads(path.read_text(encoding="utf-8")) | {"tools": [good, bad]}
    path.write_text(json.dumps(document), encoding="utf-8")
    said: list[str] = []
    timings = read_scan_timings(folder, lambda text, *args: said.append(text % args))
    assert timings is not None and timings.rows is not None
    assert [row.tool for row in timings.rows] == ["trivy"]
    assert len(said) == 1 and "is ignored" in said[0]

    where = {"target": "app", "target_type": "repo"}
    (tmp_path / ".scan_metadata.json").write_text(
        json.dumps({"tool_runs": [good | where, bad | where]}), encoding="utf-8"
    )
    assert _scan_tool_runs(tmp_path, _read_metadata(tmp_path)) == ([], ["app"])
    assert "Unreadable tool_runs row 2 (ValueError): which scanners" in caplog.text

    session = ScanSession.from_dict(
        {
            "session_id": "s",
            "config_hash": "c",
            "targets": {
                "repo:app": {
                    "target_id": "app",
                    "target_type": "repo",
                    "completed": True,
                    "rows": {"trivy": good, "None": bad},
                }
            },
        }
    )
    assert not session.is_target_completed("repo", "app")
    assert session.completed_rows("repo", "app") is None
    assert "Session row for app/None unreadable" in caplog.text


def test_never_serializes_tool_stdout_or_stderr(tmp_path: Path) -> None:
    """trufflehog's stdout is a list of live credentials, and this artifact is
    pasted into issues. A row built from such a result must not carry it."""
    assert not {f.name for f in fields(ToolRun)} & {"stdout", "stderr"}

    result = ToolResult(
        tool="trufflehog",
        status="success",
        returncode=0,
        duration=4.0,
        stdout='{"Raw": "AKIA_SECRET_FROM_STDOUT"}',
        stderr="stderr-content-marker",
    )
    row = _row_from_results(
        DESCRIPTORS["trufflehog"], [result], 1, tmp_path, lambda *a: None
    )
    doc_text = json.dumps(_write(tmp_path, [row]))

    assert "AKIA_SECRET_FROM_STDOUT" not in doc_text
    assert "stderr-content-marker" not in doc_text


@pytest.mark.parametrize(
    ("result", "label"),
    [
        (ToolResult(tool="checkov", status="success"), "ran"),
        (
            ToolResult(tool="checkov", status="no_output", returncode=0),
            "failed:no output",
        ),
        (
            ToolResult(tool="checkov", status="error", returncode=3, failure="crash"),
            "failed:unaccepted exit code",
        ),
        (
            ToolResult(
                tool="checkov",
                status="retry_exhausted",
                timed_out=True,
                failure="timeout",
            ),
            "failed:timed out",
        ),
        (
            ToolResult(tool="checkov", status="error", failure="missing_tool"),
            "failed:not found at run time",
        ),
        (
            ToolResult(tool="checkov", status="error", failure="system_error"),
            "failed:could not be run",
        ),
    ],
)
def test_every_tool_runner_outcome_keeps_its_own_reason(
    tmp_path, result, label
) -> None:
    """None is folded into another: `no_output` is how checkov's broken
    Windows wrapper was graded a success across a whole benchmark."""
    row = _row_from_results(
        DESCRIPTORS["checkov"], [result], 1, tmp_path, lambda *a: None
    )

    assert row.label == label


def test_the_reason_sets_are_closed_and_cover_every_reason() -> None:
    """A reason that is recorded and never printed is the trap that removed a
    third NOT_ATTEMPTED_* reason in Phase 2; every Reason is one of the two."""
    assert set(Reason) == SKIP_REASONS | FAIL_REASONS
    assert {Reason.NOT_INSTALLED} == SKIP_REASONS & FAIL_REASONS


def test_records_wall_seconds_apart_from_the_sum_of_durations(tmp_path: Path) -> None:
    """Tools run concurrently, so per-tool seconds sum to more than the elapsed
    time; both are kept because they answer different questions."""
    doc = _write(
        tmp_path,
        [
            ToolRun("trivy", State.RAN, seconds=30.0),
            ToolRun("semgrep", State.RAN, seconds=45.0),
        ],
        wall_seconds=48.0,
    )

    assert doc["wall_seconds"] == 48.0
    assert sum(t["seconds"] for t in doc["tools"]) == 75.0


def test_empty_row_set_still_writes_a_file(tmp_path: Path) -> None:
    doc = _write(tmp_path, [], wall_seconds=0.0)

    assert doc["tools"] == []


def test_an_unwritable_directory_does_not_abort_the_scan(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """This runs after every tool has finished; raising would discard a
    completed scan to protect a timing file. Logged, not swallowed."""
    missing = tmp_path / "does" / "not" / "exist"

    with caplog.at_level(logging.WARNING, logger="scripts.core.scan_timings"):
        path = write_scan_timings(
            missing,
            {"trivy": ToolRun("trivy", State.RAN)},
            target="demo",
            target_type="repo",
            wall_seconds=1.0,
        )

    assert path is None, "an unwritable destination must report no file written"
    assert SCAN_TIMINGS_FILENAME in caplog.text


def test_the_file_is_written_with_lf_endings(tmp_path: Path) -> None:
    """write_bytes, not write_text, which emits CRLF on Windows."""
    path = write_scan_timings(
        tmp_path,
        {"trivy": ToolRun("trivy", State.RAN)},
        target="d",
        target_type="repo",
        wall_seconds=0,
    )

    assert b"\r\n" not in path.read_bytes()


# --- the root a scan recorded (#1332), read by the report and the adapters ----------


def test_the_recorded_root_round_trips(tmp_path: Path) -> None:
    root = str(tmp_path / "repo")
    _write(tmp_path, [], root=root)

    assert read_scan_root(tmp_path / SCAN_TIMINGS_FILENAME) == root


@pytest.mark.parametrize("document", [None, b'{"root": null}', b'{"target": "x"}'])
def test_a_scan_that_recorded_no_root_is_not_a_damaged_file(
    tmp_path: Path, caplog, document
) -> None:
    """An image, a URL, an IaC file and a cluster have no tree, so `root` is
    null; a missing file is a results directory from elsewhere. Neither is
    worth a warning on every report."""
    path = tmp_path / SCAN_TIMINGS_FILENAME
    if document is not None:
        path.write_bytes(document)

    with caplog.at_level(logging.WARNING):
        assert read_scan_root(path) is None

    assert caplog.records == []


@pytest.mark.parametrize(
    "document",
    [
        b"not json",
        b"",
        b"[]",
        b'"/a/root"',
        b'{"root": 7}',
        b'{"root": ""}',
        b'{"root": ["/a"]}',
        b"\xff\xfe\x00",
        b'{"root": "\xe9"}',
    ],
)
def test_a_damaged_file_is_no_root_and_is_named_in_a_warning(
    tmp_path: Path, caplog, document: bytes
) -> None:
    """Dropped silently, a file that is there and cannot be read is a missing
    root nobody can explain: paths that keep the host's directory and findings
    with no code context. The last two are not UTF-8, which `json.loads` raises
    on as a `UnicodeDecodeError`: a `ValueError`, not a `JSONDecodeError`."""
    path = tmp_path / SCAN_TIMINGS_FILENAME
    path.write_bytes(document)

    with caplog.at_level(logging.WARNING):
        assert read_scan_root(path) is None

    assert [str(path) in r.getMessage() for r in caplog.records] == [True]
    assert caplog.records[0].levelno == logging.WARNING


def test_a_timings_file_that_is_a_directory_is_named_too(
    tmp_path: Path, caplog
) -> None:
    path = tmp_path / SCAN_TIMINGS_FILENAME
    path.mkdir()

    with caplog.at_level(logging.WARNING):
        assert read_scan_root(path) is None

    assert [str(path) in r.getMessage() for r in caplog.records] == [True]
