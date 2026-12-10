"""J09: a missing tool is visible, not a silent pass.

docs/CLI_REFERENCE.md, Exit Codes: a scan exits 1 "if no tool ran successfully on
one of its targets, which includes a scan with none installed". docs/TOOLS.md,
What a scan records: the row of a tool that is missing is failed, not installed.

docs/USER_GUIDE.md, Pre-Scan Tool Checks: when nobody can answer, a scan installs
the tools it is missing. This row is about a tool that stays missing, so its four
scans pass `--no-install`, which that section says keeps the missing tool's row as
failed, not installed.

JMo's built-in checks need no install. Where they have something to read, a tool
did run, and the documents let the scan exit 0 with every other tool missing. So
the exit code is judged on a project they do not read: a Dockerfile and a
workflow. Exit 1 has other causes, so the same scan is also run with the tool
installed, and must exit 0.

On a project the built-in checks do read, only what the scan says is judged: the
missing tool's row, and its name. docs/TOOLS.md says that the line of such a
partial target "names what failed". So one line must name the target and the
tool. The line that says which tools were requested names no target. The
documents give no log level, so none is required.

This row needs the scanners to be missing. `jmo` cannot see any the host has:
see `Run.host_path`.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.policies import names, said
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

WORKFLOW = """\
on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - run: echo built
"""
OUTPUT = ("--results-dir", "results", "--no-store-history")


@pytest.mark.row("J09")
def test_a_missing_tool_is_visible(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    def project(name: str) -> Path:
        place = folder / name
        workflows = place / "project" / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "build.yml").write_bytes(WORKFLOW.encode())
        (place / "project" / "Dockerfile").write_bytes(b"FROM scratch\n")
        return place

    def expect_recorded(place: Path, command: Command, *beside: str) -> None:
        """zizmor is missing, and the scan says so in its record, and in a line
        of its output that also has the words in `beside`."""
        key = place.name
        metadata = place / "results" / ".scan_metadata.json"
        row.keep(f"{key}-scan-metadata.json", metadata)
        with row.reading(f"{key}/results/.scan_metadata.json"):
            runs = json.loads(metadata.read_text(encoding="utf-8"))["tool_runs"]
            got = [[r["state"], r["reason"]] for r in runs if r["tool"] == "zizmor"]
        if got != [["failed", "not installed"]]:
            row.problem(
                f"{key}-not-recorded",
                f"zizmor is not installed, and its row says {got}",
                detail=got,
                command=command,
            )
        words = ("zizmor", *beside)
        if not any(all(names(one.text, w) for w in words) for one in said(command)):
            row.problem(
                f"{key}-unnamed",
                f"{key}: no line of the scan's output names {' and '.join(words)}",
                detail=list(words),
                command=command,
            )

    scans = {
        "named": ("scan", "--repo", "project", "--tools", "zizmor"),
        "default": ("scan", "--repo", "project"),
        "ci": ("ci", "--repo", "project", "--fail-on", "CRITICAL"),
    }
    for key, args in scans.items():
        place = project(key)
        done = jmo(
            *args, *OUTPUT, "--no-install", cwd=place, home=folder / "empty-home"
        )
        if row.expect_exit(done, 1, f"{key}-exit"):
            expect_recorded(place, done)

    place = project("partial")
    (place / "project" / "app.ts").write_bytes(b"export const answer = 42;\n")
    args = ("scan", "--repo", "project", "--tools", "zizmor,jmo-native")
    done = jmo(*args, *OUTPUT, "--no-install", cwd=place, home=folder / "empty-home")
    expect_recorded(place, done, "project")  # the target's name

    run.need_tool("zizmor")
    control = jmo(*scans["named"], *OUTPUT, cwd=project("control"), home=run.tools.home)
    row.expect_exit(control, 0, "named-control")
