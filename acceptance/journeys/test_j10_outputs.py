"""J10: with no jmo.yml, JSON, SARIF and the dashboard are all written and valid.

README.md, Output Formats, lists all three files. docs/USER_GUIDE.md says SARIF
2.1.0 is enabled by default. The scan is of Vibeproof's vulnerable project, so
there is something to write.

  findings.json   each finding is checked against the schema JMo publishes,
                  docs/schemas/common_finding.v1.json at the candidate commit.
                  It describes one finding, not the whole file
  findings.sarif  is checked against OASIS's own SARIF 2.1.0 schema, which is in
                  this folder, and must hold results
  dashboard.html  must not be empty
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jmo_gate.process import Command
from jmo_gate.product import FINDING_SCHEMA, Run
from jmo_gate.record import RowRecord
from jsonschema.exceptions import SchemaError
from jsonschema.validators import validator_for
from referencing.exceptions import Unresolvable


def broken_rules(schema: dict[str, Any], documents: list[Any]) -> list[str]:
    """Which of the schema's rules these documents break. A rule's place in the
    schema is the same on every run, unlike the values that break it."""
    validator = validator_for(schema)(schema)
    found = (error for item in documents for error in validator.iter_errors(item))
    return sorted({"/".join(map(str, error.absolute_schema_path)) for error in found})


@pytest.mark.row("J10")
def test_the_default_outputs_are_written_and_valid(
    run: Run,
    row: RowRecord,
    folder: Path,
    jmo: Callable[..., Command],
    project: Callable[[str], Path],
    report: Callable[[str, str], list[dict[str, Any]]],
) -> None:
    project("vulnerable")
    scan = jmo(
        *("scan", "--repo", "vulnerable", "--tools", "jmo-native"),
        *("--results-dir", "results", "--no-store-history"),
    )
    if not row.expect_exit(scan, 0, "scan-exit"):
        return
    summaries = folder / "results" / "summaries"

    def check(name: str, schema: dict[str, Any], documents: list[Any]) -> None:
        broken = broken_rules(schema, documents)
        if broken:
            row.problem(
                f"{name}-invalid",
                f"{name} breaks {len(broken)} rules of its schema: {broken[0]}",
                detail=broken,
            )

    sarif = summaries / "findings.sarif"
    row.keep("findings.sarif", sarif)
    if not sarif.is_file():
        row.problem("sarif-missing", "findings.sarif was not written")
    else:
        with row.reading("findings.sarif"):
            log = json.loads(sarif.read_text(encoding="utf-8"))
            results = [r for one in log["runs"] for r in one["results"]]
        check("sarif", run.inputs.sarif_schema, [log])
        if not results:
            row.problem("sarif-empty", "findings.sarif holds no result")

    dashboard = summaries / "dashboard.html"
    if not dashboard.is_file():
        row.problem("dashboard-missing", "dashboard.html was not written")
    elif not dashboard.read_bytes().strip():
        row.problem("dashboard-empty", "dashboard.html is empty")

    findings = report("results", "jmo-native")
    if not findings:
        row.problem("json-empty", "findings.json holds no finding")
    with row.reading(FINDING_SCHEMA):
        schema = json.loads(run.build.committed[FINDING_SCHEMA])
    try:
        validator_for(schema).check_schema(schema)
        check("json", schema, findings)
    except (SchemaError, Unresolvable) as exc:
        kind = type(exc).__name__
        row.problem(
            "schema-unusable",
            f"{FINDING_SCHEMA} is not a usable schema ({kind})",
            detail=kind,
        )
