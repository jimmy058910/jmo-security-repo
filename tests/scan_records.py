"""What a scan leaves for a comparison to read, for the tests that build one by hand.

`jmo diff` calls a finding resolved only when the second scan's own record says
that every scanner that reported it checked its target again (#1979). So two
bare `findings.json` files resolve nothing. A real scan's findings name their
target, and its results directory records what each scanner did there. This
module writes both, through the product's own writers, so the shape cannot
drift from what a scan writes. The issue's own scans are here too, for the tests
of every command that compares two.
"""

from __future__ import annotations

import json
import sqlite3
import sys
import time
from collections.abc import Iterable, Mapping, Sequence
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scripts.core.history_db import CREATE_SCAN_TOOL_RUNS_TABLE, store_scan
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
    folders: Mapping[tuple[str, str], str] | None = None,
) -> None:
    """The `.scan_metadata.json` of a scan of these targets. A key is the label
    of a repository, or `(type, label)`; pairs can name one target twice.

    `folders` gives a target's results folder, such as `individual-web/h.test`. A
    repository's is named after its label. When one of another kind has none,
    `target_folders` is left out, as a scan does that does not know a folder.

    `cmd_scan` builds this document inline. `test_scan_target_names.py` holds
    this one against what it writes.
    """
    pairs = list(targets.items() if isinstance(targets, Mapping) else targets)
    runs = []
    written = set()
    for key, rows in pairs:
        kind, label = ("repo", key) if isinstance(key, str) else key
        named_after_it = f"{TARGET_FOLDERS[kind]}/{label}" if kind == "repo" else ""
        written.add((folders or {}).get((kind, label), named_after_it))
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
    if all(written):
        document["target_folders"] = sorted(written)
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


def record_tool_runs(
    conn: sqlite3.Connection,
    scan_ids: Iterable[str] | None = None,
    *,
    tools: Iterable[str] = (),
) -> None:
    """Give scans that a test inserted by hand, or stored from a bare
    `findings.json`, the rows a real scan has: every tool that has a finding in
    any of them, and each of `tools`, ran on one repository in each. Every scan
    of the database without `scan_ids`."""
    conn.execute(CREATE_SCAN_TOOL_RUNS_TABLE)
    if scan_ids is None:
        scan_ids = [row[0] for row in conn.execute("SELECT id FROM scans")]
    found = {row[0] for row in conn.execute("SELECT DISTINCT tool FROM findings")}
    conn.executemany(
        "INSERT INTO scan_tool_runs (scan_id, target, target_type, tool, state) "
        "VALUES (?, 'app', 'repo', ?, 'ran')",
        [(scan_id, tool) for scan_id in scan_ids for tool in sorted({*found, *tools})],
    )
    conn.commit()


# --- the scans of #1979 ----------------------------------------------------------

# What a row says of a failure beyond its reason: it can hold a path or a tool's
# own error text, and stays in the results directory.
DETAIL = "/home/someone/private: hadolint said something of its own"


def finding(fid, tool, severity="MEDIUM", target="app", **extra):
    return {
        "schemaVersion": "1.2.0",
        "id": fid,
        "ruleId": f"RULE-{fid}",
        "severity": severity,
        "message": f"message of {fid}",
        "tool": {"name": tool, "version": "1.0"},
        "location": {"path": "Dockerfile", "startLine": 1},
        "target": {"type": "repo", "name": target},
        "raw": {"code": fid},
        **extra,
    }


HADOLINT = [
    finding("h1", "hadolint", "HIGH"),
    finding("h2", "hadolint"),
    finding("h3", "hadolint", "LOW"),
]
SHELLCHECK = [finding("s1", "shellcheck", "LOW")]
BOTH_RAN = [ran("hadolint"), ran("shellcheck")]
FAILED = failed("hadolint", Reason.EXIT_CODE, detail=DETAIL)

# The issue's scans 2, 3 and 4: the second scan's rows, and what the first's
# three hadolint findings are then.
SECOND_SCANS = {
    "failed": (
        [FAILED, ran("shellcheck")],
        {"tool": "hadolint", "state": "failed", "reason": "unaccepted exit code"},
    ),
    "not-installed": (
        [
            skipped("hadolint", Reason.NOT_INSTALLED, detail=DETAIL),
            ran("shellcheck"),
        ],
        {"tool": "hadolint", "state": "skipped", "reason": "not installed"},
    ),
    "not-requested": (
        [ran("shellcheck")],
        {"tool": "hadolint", "state": None, "reason": "not requested"},
    ),
}


class Scans:
    """Two scans, compared from their folders or from the history database."""

    def __init__(self, tmp_path: Path, mode: str) -> None:
        self.tmp_path = tmp_path
        self.mode = mode
        self.sources: list[str] = []

    def add(self, findings, targets, *, stopped=None) -> None:
        """`stopped` holds the rows of a later scan into the same directory that
        did not finish: it wrote its timing files, and left its checkpoint
        beside the metadata of the scan before it."""
        folder = self.tmp_path / f"scan{len(self.sources) + 1}"
        write_scan(folder, findings, targets)
        if stopped is not None:
            for name, rows in stopped.items():
                write_target(folder, rows, name=name)
            leave_unfinished(folder)
        if self.mode == "folders":
            self.sources.append(str(folder))
            return
        tools = sorted({row.tool for rows in targets.values() for row in rows})
        self.sources.append(store_scan(folder, tools, db_path=self.database))
        self._set_time(len(self.sources))

    @property
    def database(self) -> Path:
        return self.tmp_path / "history.db"

    def _set_time(self, number: int) -> None:
        """An hour between scans. A stored time is whole seconds, and two scans
        of one second have no order in a window."""
        at = int(time.time()) - 86400 + number * 3600
        iso = datetime.fromtimestamp(at, tz=UTC).isoformat()
        with closing(sqlite3.connect(self.database)) as conn, conn:
            conn.execute(
                "UPDATE scans SET timestamp = ?, timestamp_iso = ? WHERE id = ?",
                (at, iso, self.sources[-1]),
            )

    def diff(self, *flags: str) -> int:
        if self.mode == "folders":
            chosen = self.sources
        else:
            first, second = self.sources
            chosen = ["--scan", first, "--scan", second]
            chosen += ["--history-db", str(self.database)]
        from scripts.cli.diff_commands import cmd_diff
        from scripts.cli.jmo import parse_args

        saved, sys.argv = sys.argv, ["jmo", "diff", *chosen, *flags]
        try:
            args = parse_args()
        finally:
            sys.argv = saved
        return cmd_diff(args)

    @staticmethod
    def jmo(*argv: str) -> int:
        """A command as a user types it."""
        from scripts.cli.jmo import main

        saved, sys.argv = sys.argv, ["jmo", *argv]
        try:
            return main()
        finally:
            sys.argv = saved

    def json(self, capsys, *flags: str) -> dict:
        capsys.readouterr()
        assert self.diff("--format", "json", *flags) == 0
        return json.loads(capsys.readouterr().out)


def the_issues_scans(scans: Scans, second="failed") -> Scans:
    scans.add(HADOLINT + SHELLCHECK, {"app": BOTH_RAN})
    scans.add(SHELLCHECK, {"app": SECOND_SCANS[second][0]})
    return scans


def forget_tool_runs(scans: Scans, which: int) -> None:
    """A scan stored before the database had the rows."""
    conn = sqlite3.connect(scans.database)
    with conn:
        conn.execute(
            "DELETE FROM scan_tool_runs WHERE scan_id = ?", (scans.sources[which],)
        )
    conn.close()
