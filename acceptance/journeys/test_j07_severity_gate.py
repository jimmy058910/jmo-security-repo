"""J07: the severity gate fails on findings and passes when clean.

docs/CLI_REFERENCE.md, Exit Codes: 1 for findings at or above `--fail-on`, and 0
when there are none. But 1 also means a runtime error, so an exit 1 on a project
with findings does not show that the gate caused it.

JMo's documents name no line of output that only the severity gate writes. They
do say how it decides. docs/USER_GUIDE.md: "Severity order is CRITICAL > HIGH >
MEDIUM > LOW > INFO. Thresholds gate at and above the chosen level." So the
failing project is judged twice:

  --fail-on INFO       exits 1, since every finding is at or above INFO
  --fail-on CRITICAL   exits 0, since none of those findings is CRITICAL

Only the threshold differs, so an error that comes with having findings fails the
second run. An error that comes only when the gate fails does not, so each run
must also end without a traceback. An error like that, which JMo catches and turns
into exit 1, would still pass this row.

JMo reports one accepted finding on Vibeproof's clean project, so the gate is
right to exit 1 there. The clean run therefore leaves out the files
exceptions.toml names. It must have run its check and found nothing.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jmo_gate.process import Command
from jmo_gate.record import Blocked, RowRecord


@pytest.mark.row("J07")
def test_the_gate_fails_on_findings_and_passes_when_clean(
    row: RowRecord,
    jmo: Callable[..., Command],
    project: Callable[[str], Path],
    report: Callable[[str, str], list[dict[str, Any]]],
    exceptions: list[dict[str, Any]],
) -> None:
    project("vulnerable")
    clean = project("clean")
    for name in {e["file"] for e in exceptions if e["project"] == "clean"}:
        (clean / name).unlink()

    def severities(key: str, name: str, level: str, code: int) -> list[str]:
        """Run the gate, expect `code`, and return each finding's severity."""
        results = f"results-{key}"
        gate = jmo(
            *("ci", "--repo", name, "--tools", "jmo-native", "--fail-on", level),
            *("--results-dir", results, "--no-store-history"),
        )
        row.expect_exit(gate, code, f"{key}-exit")
        found = report(results, "jmo-native")
        with row.reading(f"{results}/summaries/findings.json"):
            return sorted(str(f["severity"]) for f in found)

    failing = severities("vulnerable", "vulnerable", "INFO", 1)
    if not failing:
        row.problem(
            "vulnerable-findings",
            "the vulnerable project has no findings, so its exit code says "
            "nothing about the gate",
        )
    no_control = "CRITICAL" in failing
    if not no_control:
        below = severities("below-threshold", "vulnerable", "CRITICAL", 0)
        if below != failing:
            row.problem(
                "below-threshold-findings",
                "the same project gave other findings under another threshold, "
                "so the two exit codes cannot be compared",
                detail={"INFO": failing, "CRITICAL": below},
            )
    passing = severities("clean", "clean", "INFO", 0)
    if passing:
        row.problem(
            "clean-findings",
            f"the clean project has {len(passing)} findings, so its exit code "
            "says nothing about the gate",
            detail=passing,
        )
    if no_control:
        raise Blocked(
            "no-higher-threshold",
            "the vulnerable project has a CRITICAL finding, so no threshold is "
            "above all its findings: this journey needs another project",
        )
