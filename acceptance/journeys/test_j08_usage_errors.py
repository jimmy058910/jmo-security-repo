"""J08: usage errors exit 2.

docs/CLI_REFERENCE.md, Exit Codes: naming something that does not exist, or a
path that does not exist, is a usage error, and nothing was checked.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

SCAN_OPTIONS = ("--results-dir", "results", "--no-store-history")
USAGE_ERRORS = {
    "bad-repo": ("scan", "--repo", "no-such-folder", "--tools", "jmo-native"),
    "bad-tool": ("scan", "--repo", "project", "--tools", "no-such-tool"),
    "dry-run-unknown-tool": ("tools", "install", "--dry-run", "no-such-tool"),
}


@pytest.mark.row("J08")
def test_each_usage_error_exits_2(
    run: Run, row: RowRecord, folder: Path, script_runner: Any
) -> None:
    run.need_jmo()
    (folder / "project").mkdir()
    for key, args in USAGE_ERRORS.items():
        options = SCAN_OPTIONS if args[0] == "scan" else ()
        done = row.run_script(
            script_runner,
            ["jmo", *args, *options],
            cwd=folder,
            env=run.env(folder / "home"),
        )
        row.expect_exit(done, 2, key)
