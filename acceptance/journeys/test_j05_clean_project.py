"""J05: the clean project stays clean.

Upstream's own test wants no finding there. The differences accepted so far are
in exceptions.toml, each with its reason. Any other finding fails the row. An
exception JMo no longer needs does not, since no finding is what upstream wants.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jmo_gate.process import Command
from jmo_gate.record import Finding, RowRecord


@pytest.mark.row("J05")
def test_the_clean_project_has_only_the_recorded_findings(
    row: RowRecord,
    jmo: Callable[..., Command],
    project: Callable[[str], Path],
    findings: Callable[[str, str], set[Finding]],
    exceptions: list[dict[str, Any]],
) -> None:
    project("clean")
    scan = jmo(
        *("scan", "--repo", "clean", "--tools", "jmo-native"),
        *("--results-dir", "results", "--no-store-history"),
    )
    if not row.expect_exit(scan, 0, "scan-exit"):
        return
    found = findings("results", "jmo-native")
    allowed = {
        Finding(e["rule"], e["file"], e["line"])
        for e in exceptions
        if e["project"] == "clean"
    }

    for site in sorted(found - allowed):
        row.problem(
            "unexpected-finding",
            f"{site.rule} is reported at {site.file}:{site.line} in the clean project",
            detail=list(site),
        )
    unused = sorted(allowed - found)
    if unused:
        row.keep("exceptions-no-longer-needed.txt", f"{unused}\n")
