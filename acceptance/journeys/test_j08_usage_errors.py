"""J08: usage errors exit 2.

docs/CLI_REFERENCE.md, Exit Codes: naming something that does not exist, or a
path that does not exist, is a usage error, and nothing was checked.

A command line that JMo does not accept exits 2 as well, so after an option is
renamed every case here would exit 2 for that reason. Each bad command is
therefore run next to the same command with a value that exists, which must exit
0. The bad value is then the only difference between them, and what gave the 2.

The other two checks are on the bad command:

  its output names the bad value. The documents promise this in no general
  words. They show it, in the example beside this rule:
  "ERROR  Policy not found: does-not-exist".

  a scan writes no results. The documents say a scan with no usable target
  writes none, and that a command with a usage error did not run.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

# key: (the command, a value that exists, one that does not)
CASES = {
    "bad-repo": (
        ("scan", "--repo", "VALUE", "--tools", "jmo-native"),
        "project",
        "no-such-folder",
    ),
    "bad-tool": (
        ("scan", "--repo", "project", "--tools", "VALUE"),
        "jmo-native",
        "no-such-tool",
    ),
    "dry-run-unknown-tool": (
        ("tools", "install", "--dry-run", "VALUE"),
        "zizmor",
        "no-such-tool",
    ),
}


def with_value(command: tuple[str, ...], value: str, results: str) -> list[str]:
    args = [value if arg == "VALUE" else arg for arg in command]
    if command[0] == "scan":
        args += ["--results-dir", results, "--no-store-history"]
    return args


@pytest.mark.row("J08")
def test_each_usage_error_exits_2(
    run: Run,
    row: RowRecord,
    folder: Path,
    jmo: Callable[..., Command],
    script_runner: Any,
) -> None:
    # A scan of a folder with no file in it runs no tool, and exits 1.
    (folder / "project").mkdir()
    (folder / "project" / "app.ts").write_bytes(b"export const answer = 42;\n")
    for key, (command, good, bad) in CASES.items():
        control = jmo(*with_value(command, good, f"{key}-control"))
        row.expect_exit(control, 0, f"{key}-control")

        results = f"{key}-results"
        done = row.run_script(
            script_runner,
            ["jmo", *with_value(command, bad, results)],
            cwd=folder,
            env=run.env(folder / "home"),
        )
        if not row.expect_exit(done, 2, key):
            continue
        if bad not in done.stdout + done.stderr:
            row.problem(
                f"{key}-unnamed",
                f"`{' '.join(done.argv)}` exited 2 without naming {bad}",
            )
        written = sorted(
            path.relative_to(folder).as_posix()
            for path in (folder / results).rglob("*")
            if path.is_file()
        )
        if written:
            row.problem(
                f"{key}-wrote-results",
                f"`{' '.join(done.argv)}` exited 2 and still wrote {written[0]}",
                detail=written,
            )
