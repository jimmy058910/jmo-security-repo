"""What a scan leaves for `jmo diff` to read, for the tests that build one by hand.

`jmo diff` calls a finding resolved only when the second scan's own record says
that every scanner that reported it checked its target again (#1979). So two
bare `findings.json` files resolve nothing. A real scan's findings name their
target, and its results directory records what each scanner did there. This
module writes both, through the product's own writers, so the shape cannot
drift from what a scan writes.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts.core.history_db import CREATE_SCAN_TOOL_RUNS_TABLE
from scripts.core.normalize_and_report import TARGET_FOLDERS
from scripts.core.scan_timings import Reason, State, ToolRun, write_scan_timings

TARGET = {"type": "repo", "name": "app"}


class _EveryScannerChecked:
    """The record of a second scan whose scanners all checked every target, for
    a test about matching that calls the comparison itself."""

    def not_checked(self, finding: Mapping[str, Any]) -> list[Any]:
        return []


EVERY_SCANNER_CHECKED = _EveryScannerChecked()


def ran(tool: str, *, invocations: int = 1, detail: str | None = None) -> ToolRun:
    return ToolRun(tool, State.RAN, invocations=invocations, detail=detail)


def skipped(tool: str, reason: Reason, *, detail: str | None = None) -> ToolRun:
    return ToolRun(tool, State.SKIPPED, reason, detail=detail)


def failed(
    tool: str, reason: Reason, *, detail: str | None = None, kept: int | None = None
) -> ToolRun:
    return ToolRun(tool, State.FAILED, reason, detail=detail, kept_findings=kept)


def write_target(
    results_dir: Path,
    rows: Iterable[ToolRun],
    *,
    kind: str = "repo",
    name: str = "app",
    label: str | None = None,
) -> Path:
    """One target's folder with its `scan-timings.json`; returns the folder."""
    folder = results_dir / TARGET_FOLDERS[kind] / name
    folder.mkdir(parents=True, exist_ok=True)
    written = write_scan_timings(
        folder,
        {row.tool: row for row in rows},
        target=label or name,
        target_type=kind,
        wall_seconds=1.0,
    )
    assert written is not None
    return folder


def write_metadata(
    results_dir: Path,
    targets: Mapping[Any, Iterable[ToolRun]] | Sequence[tuple[Any, Iterable[ToolRun]]],
) -> None:
    """The `.scan_metadata.json` of a scan of these targets. A key is the label
    of a repository, or `(type, label)`; pairs can name one target twice.

    `cmd_scan` builds this document inline. `test_scan_target_names.py` holds
    this one against what it writes.
    """
    pairs = list(targets.items() if isinstance(targets, Mapping) else targets)
    runs = []
    for key, rows in pairs:
        kind, label = ("repo", key) if isinstance(key, str) else key
        runs += [
            {"target": label, "target_type": kind, **row.to_dict()} for row in rows
        ]
    document = {
        "tools": sorted({run["tool"] for run in runs}),
        "timestamp": "2026-12-22T00:00:00+00:00",
        "target_count": len(pairs),
        "duration_seconds": 1.0,
        "tool_runs": runs,
        "repo_paths": [],
    }
    (results_dir / ".scan_metadata.json").write_text(
        json.dumps(document), encoding="utf-8"
    )


def write_findings(results_dir: Path, findings: Sequence[Mapping[str, Any]]) -> None:
    summaries = results_dir / "summaries"
    summaries.mkdir(parents=True, exist_ok=True)
    (summaries / "findings.json").write_text(
        json.dumps({"meta": {}, "findings": list(findings)}), encoding="utf-8"
    )


def write_scan(
    results_dir: Path,
    findings: Sequence[Mapping[str, Any]],
    targets: Mapping[str, Sequence[ToolRun]],
) -> Path:
    """A results directory as `jmo scan` leaves one: its findings, and each
    repository's rows in both of the places a scan writes them."""
    write_findings(results_dir, findings)
    for name, rows in targets.items():
        write_target(results_dir, rows, name=name)
    write_metadata(results_dir, targets)
    return results_dir


def leave_unfinished(results_dir: Path) -> None:
    """The checkpoint a scan keeps while it runs, which a stopped one leaves."""
    from scripts.cli.scan_session import SESSION_FILE, ScanSession, save_session

    session = ScanSession(session_id="s", config_hash="c", started_at=0.0, pid=1)
    save_session(session, results_dir / SESSION_FILE)
    assert (results_dir / SESSION_FILE).is_file()


def as_scanned(baseline_dir: Path, current_dir: Path) -> None:
    """Turn two bare `findings.json` folders into what two real scans leave: the
    baseline's findings name their target, and the current scan ran every tool
    that reported one there."""
    path = baseline_dir / "summaries" / "findings.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    findings = document["findings"] if isinstance(document, dict) else document
    for finding in findings:
        finding["target"] = TARGET
    path.write_text(json.dumps(document), encoding="utf-8")
    write_target(current_dir, [ran(tool) for tool in _tools_of(findings)])


def _tools_of(findings: Iterable[Mapping[str, Any]]) -> list[str]:
    return sorted({finding["tool"]["name"] for finding in findings})


def record_tool_runs(conn: sqlite3.Connection, scan_ids: Iterable[str]) -> None:
    """Give scans inserted by hand the rows `store_scan` writes: every tool that
    has a finding in any of them ran on one repository in each."""
    conn.execute(CREATE_SCAN_TOOL_RUNS_TABLE)
    tools = [row[0] for row in conn.execute("SELECT DISTINCT tool FROM findings")]
    conn.executemany(
        "INSERT INTO scan_tool_runs (scan_id, target, target_type, tool, state) "
        "VALUES (?, 'app', 'repo', ?, 'ran')",
        [(scan_id, tool) for scan_id in scan_ids for tool in tools],
    )
    conn.commit()
