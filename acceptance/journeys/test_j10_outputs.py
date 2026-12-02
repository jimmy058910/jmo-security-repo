"""J10: with no jmo.yml, JSON, SARIF and the dashboard are all written and valid.

README.md, Output Formats, lists all three files. docs/USER_GUIDE.md says SARIF
2.1.0 is enabled by default. The scan is of Vibeproof's vulnerable project, so
there is something to write.

  findings.json   each finding is checked against the schema JMo publishes,
                  docs/schemas/common_finding.v1.json. It describes one finding,
                  not the whole file. The gate pins its content. With any other
                  content the row is `blocked` before anything else is judged,
                  because the candidate would be choosing its own schema
  findings.sarif  is checked against OASIS's own SARIF 2.1.0 schema, which is in
                  this folder. README.md calls these files formats of the same
                  findings, so it must have the rule, the file and the line of
                  each finding in findings.json, and no other results
  dashboard.html  must not be empty
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jmo_gate.inputs import FINDING_SCHEMA_SHA256
from jmo_gate.process import Command
from jmo_gate.product import FINDING_SCHEMA, Run
from jmo_gate.record import Blocked, RowRecord
from jsonschema.validators import validator_for

Site = tuple[str, str, int]  # (rule, file, line), with 0 for no line


def broken_rules(schema: dict[str, Any], documents: list[Any]) -> list[str]:
    """Which of the schema's rules these documents break. A rule's place in the
    schema is the same on every run, unlike the values that break it."""
    validator = validator_for(schema)(schema)
    found = (error for item in documents for error in validator.iter_errors(item))
    return sorted({"/".join(map(str, error.absolute_schema_path)) for error in found})


def json_site(finding: dict[str, Any]) -> Site:
    place = finding["location"]
    return str(finding["ruleId"]), str(place["path"]), int(place.get("startLine") or 0)


def sarif_site(result: dict[str, Any]) -> Site:
    """SARIF lines start at 1, so a result with no line has no region."""
    place = result["locations"][0]["physicalLocation"]
    line = place.get("region", {}).get("startLine") or 0
    return str(result["ruleId"]), str(place["artifactLocation"]["uri"]), int(line)


@pytest.mark.row("J10")
def test_the_default_outputs_are_written_and_valid(
    run: Run,
    row: RowRecord,
    folder: Path,
    jmo: Callable[..., Command],
    project: Callable[[str], Path],
    report: Callable[[str, str], list[dict[str, Any]]],
) -> None:
    schema_text = run.build.committed.get(FINDING_SCHEMA, "")
    digest = hashlib.sha256(schema_text.encode()).hexdigest()
    if digest != FINDING_SCHEMA_SHA256:
        raise Blocked(
            "schema-changed",
            f"{FINDING_SCHEMA} is not the one the gate pins: review the change, "
            "then update FINDING_SCHEMA_SHA256 in jmo_gate/inputs.py",
            detail={"pinned": FINDING_SCHEMA_SHA256, "got": digest},
        )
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

    dashboard = summaries / "dashboard.html"
    if not dashboard.is_file():
        row.problem("dashboard-missing", "dashboard.html was not written")
    elif not dashboard.read_bytes().strip():
        row.problem("dashboard-empty", "dashboard.html is empty")

    sarif = summaries / "findings.sarif"
    row.keep("findings.sarif", sarif)
    in_sarif: Counter[Site] | None = None
    if not sarif.is_file():
        row.problem("sarif-missing", "findings.sarif was not written")
    else:
        with row.reading("findings.sarif"):
            log = json.loads(sarif.read_text(encoding="utf-8"))
            results = [r for one in log["runs"] for r in one["results"]]
            in_sarif = Counter(map(sarif_site, results))
        check("sarif", run.inputs.sarif_schema, [log])
        if not results:
            row.problem("sarif-empty", "findings.sarif holds no result")

    findings = report("results", "jmo-native")
    if not findings:
        row.problem("json-empty", "findings.json holds no finding")
    check("json", json.loads(schema_text), findings)
    with row.reading("findings.json"):
        in_json = Counter(map(json_site, findings))
    if in_sarif is not None and in_sarif != in_json:
        only = {
            "only_in_json": sorted(map(list, (in_json - in_sarif).elements())),
            "only_in_sarif": sorted(map(list, (in_sarif - in_json).elements())),
        }
        row.problem(
            "sarif-differs",
            f"findings.json has {in_json.total()} findings and findings.sarif has "
            f"{in_sarif.total()}. {len(only['only_in_json'])} are only in the first "
            f"and {len(only['only_in_sarif'])} only in the second",
            detail=only,
        )
