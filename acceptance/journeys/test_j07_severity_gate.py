"""J07: the severity gate fails on findings and passes when clean.

docs/CLI_REFERENCE.md, Exit Codes: 1 for findings at or above `--fail-on`, 0
when there are none. But 1 also means a runtime error, so the failing leg must
have findings. The passing leg must have run its check and found nothing.

JMo reports one accepted finding on Vibeproof's clean project, so the gate is
right to exit 1 there. This clean leg therefore leaves out the files
exceptions.toml names, and what is left has no finding.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jmo_gate.process import Command
from jmo_gate.record import Finding, RowRecord


@pytest.mark.row("J07")
def test_the_gate_fails_on_findings_and_passes_when_clean(
    row: RowRecord,
    jmo: Callable[..., Command],
    project: Callable[[str], Path],
    findings: Callable[[str, str], set[Finding]],
    exceptions: list[dict[str, Any]],
) -> None:
    project("vulnerable")
    clean = project("clean")
    for name in {e["file"] for e in exceptions if e["project"] == "clean"}:
        (clean / name).unlink()

    for name, code in (("vulnerable", 1), ("clean", 0)):
        results = f"results-{name}"
        gate = jmo(
            *("ci", "--repo", name, "--tools", "jmo-native", "--fail-on", "INFO"),
            *("--results-dir", results, "--no-store-history"),
        )
        row.expect_exit(gate, code, f"{name}-exit")
        found = findings(results, "jmo-native")
        if bool(found) != (name == "vulnerable"):
            row.problem(
                f"{name}-findings",
                f"the {name} project has {len(found)} findings, so its exit "
                "code says nothing about the gate",
                detail=sorted(map(list, found)),
            )
