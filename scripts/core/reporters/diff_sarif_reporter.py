"""SARIF 2.1.0 Reporter for Security Scan Diff Results.

Generates SARIF (Static Analysis Results Interchange Format) output for
integration with GitHub Code Scanning, GitLab SAST, and other platforms.

Output Format:
    - **DIFF.sarif**: SARIF 2.1.0 compliant JSON with baseline comparison states

SARIF Diff Representation:
    SARIF uses baselineState to represent diff categories:
    - **New findings**: baselineState = "new"
    - **Resolved findings**: baselineState = "absent" + suppressions
    - **Modified findings**: baselineState = "updated" + change details
    - **Not-checked findings**: baselineState = "unchanged", the reason in the
      message. Never "absent": a consumer closes an absent alert, and nothing
      looked for this one. These are the only "unchanged" results written.

v1.0.0 Metadata:
    Run properties include diff context:
    - baseline/current source info (path, timestamp)
    - statistics (totals, net change, trend)
    - JMo Security tool information

SARIF Schema:
    {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "JMo Security Diff",
                    "version": "1.0.0",
                    "semanticVersion": "1.0.0"
                }
            },
            "properties": {
                "baseline": {...},
                "current": {...},
                "statistics": {...}
            },
            "results": [
                {
                    "ruleId": "CWE-79",
                    "level": "error",
                    "baselineState": "new",
                    "message": {"text": "XSS vulnerability (NEW in current scan)"},
                    "locations": [...]
                }
            ]
        }]
    }

Severity Mapping:
    CommonFinding severity -> SARIF level:
    - CRITICAL, HIGH -> "error"
    - MEDIUM -> "warning"
    - LOW, INFO -> "note"

Platform Integration:
    - GitHub Code Scanning: Upload via `gh code-scanning upload-sarif`
    - GitLab SAST: Add to artifacts in .gitlab-ci.yml
    - Azure DevOps: Use SARIF SAST Scans extension

Usage:
    >>> from scripts.core.reporters.diff_sarif_reporter import write_sarif_diff
    >>> from scripts.core.diff_engine import DiffEngine
    >>>
    >>> # Run diff engine
    >>> engine = DiffEngine()
    >>> diff = engine.compare(baseline_findings, current_findings)
    >>>
    >>> # Generate SARIF report
    >>> write_sarif_diff(diff, Path("results/summaries/DIFF.sarif"))
    >>>
    >>> # Upload to GitHub
    >>> # gh code-scanning upload-sarif -r owner/repo -f DIFF.sarif

Functions:
    write_sarif_diff: Generate SARIF 2.1.0 diff report

See Also:
    - https://sarifweb.azurewebsites.net/ for SARIF specification
    - diff_json_reporter.py for native JMo JSON format
    - diff_html_reporter.py for interactive HTML visualization
"""

import json
import logging
from pathlib import Path
from typing import Any

from scripts.core.diff_engine import DiffResult
from scripts.core.jmo_version import get_jmo_version
from scripts.core.reporters.atomic_write import atomic_write_text
from scripts.core.reporters.sarif_reporter import _as_sarif_line, _as_sarif_uri
from scripts.core.scan_record import reasons_text

logger = logging.getLogger(__name__)

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"


def write_sarif_diff(diff: DiffResult, out_path: Path) -> None:
    """
    Write diff in SARIF 2.1.0 format for code scanning platforms.

    Args:
        diff: DiffResult object from DiffEngine
        out_path: Output file path for SARIF JSON

    SARIF Diff Representation:
    - New findings: baselineState = "new"
    - Resolved findings: baselineState = "absent" + suppressions
    - Modified findings: baselineState = "updated" + change details
    - Not-checked findings: baselineState = "unchanged", no suppression
    """
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "JMo Security Diff",
                        # A GitHub Security upload records driver.version as
                        # the tool that produced the results; hardcoding it
                        # attributed every diff to 1.0.0.
                        "version": get_jmo_version(),
                        "informationUri": "https://jmotools.com",
                        "semanticVersion": get_jmo_version(),
                    }
                },
                "properties": {
                    "baseline": {
                        "source_type": diff.baseline_source.source_type,
                        "path": diff.baseline_source.path,
                        "timestamp": diff.baseline_source.timestamp,
                        "total_findings": diff.baseline_source.total_findings,
                    },
                    "current": {
                        "source_type": diff.current_source.source_type,
                        "path": diff.current_source.path,
                        "timestamp": diff.current_source.timestamp,
                        "total_findings": diff.current_source.total_findings,
                    },
                    "statistics": diff.statistics,
                },
                "results": [],
            }
        ],
    }

    # Add new findings (baselineState: "new")
    for finding in diff.new:
        sarif["runs"][0]["results"].append(  # type: ignore[index]  # SARIF schema structure is guaranteed
            {
                "ruleId": _or_unknown(finding.get("ruleId")),
                "level": _map_severity_to_sarif(finding.get("severity")),  # type: ignore[arg-type]  # Dict.get returns Optional but _map handles None
                "message": {
                    "text": f"{finding.get('message', '')} (NEW in current scan)"
                },
                "locations": [_convert_location_to_sarif(finding.get("location"))],  # type: ignore[arg-type]  # Dict.get returns Optional but _convert handles None
                "baselineState": "new",
                "properties": {
                    "diff_category": "new",
                    "baseline_scan": diff.baseline_source.path,
                    "current_scan": diff.current_source.path,
                    "tool": finding.get("tool", {}),
                },
            }
        )

    # Add resolved findings (baselineState: "absent", suppressed)
    for finding in diff.resolved:
        sarif["runs"][0]["results"].append(  # type: ignore[index]  # SARIF schema structure is guaranteed
            {
                "ruleId": _or_unknown(finding.get("ruleId")),
                "level": _map_severity_to_sarif(finding.get("severity")),  # type: ignore[arg-type]  # Dict.get returns Optional but _map handles None
                "message": {
                    "text": f"{finding.get('message', '')} (RESOLVED since baseline)"
                },
                "locations": [_convert_location_to_sarif(finding.get("location"))],  # type: ignore[arg-type]  # Dict.get returns Optional but _convert handles None
                "baselineState": "absent",
                "suppressions": [
                    {
                        "kind": "inSource",
                        "status": "accepted",
                        "justification": "Resolved in current scan",
                    }
                ],
                "properties": {
                    "diff_category": "resolved",
                    "tool": finding.get("tool", {}),
                },
            }
        )

    # Add not-checked findings (baselineState: "unchanged", not suppressed): the
    # alert stays open, and the text says why it is here.
    for unchecked in diff.unchecked:
        finding = unchecked.finding
        reasons = reasons_text(unchecked.not_checked)
        sarif["runs"][0]["results"].append(  # type: ignore[index]  # SARIF schema structure is guaranteed
            {
                "ruleId": _or_unknown(finding.get("ruleId")),
                "level": _map_severity_to_sarif(finding.get("severity")),  # type: ignore[arg-type]  # Dict.get returns Optional but _map handles None
                "message": {
                    "text": f"{finding.get('message', '')} (NOT CHECKED in current scan: {reasons})"
                },
                "locations": [_convert_location_to_sarif(finding.get("location"))],  # type: ignore[arg-type]  # Dict.get returns Optional but _convert handles None
                "baselineState": "unchanged",
                "properties": {
                    "diff_category": "unchecked",
                    "tool": finding.get("tool", {}),
                },
            }
        )

    # Add modified findings (baselineState: "updated")
    for mod in diff.modified:
        # Build change description
        change_desc = ", ".join(
            (
                f"{k}: {v[0]} → {v[1]}"
                if isinstance(v, list) and len(v) == 2
                else f"{k}: {v}"
            )
            for k, v in mod.changes.items()
        )

        sarif["runs"][0]["results"].append(  # type: ignore[index]  # SARIF schema structure is guaranteed
            {
                "ruleId": _or_unknown(mod.current.get("ruleId")),
                "level": _map_severity_to_sarif(mod.current.get("severity")),  # type: ignore[arg-type]  # Dict.get returns Optional but _map handles None
                "message": {
                    "text": f"{mod.current.get('message', '')} (MODIFIED: {change_desc})"
                },
                "locations": [_convert_location_to_sarif(mod.current.get("location"))],  # type: ignore[arg-type]  # Dict.get returns Optional but _convert handles None
                "baselineState": "updated",
                "properties": {
                    "diff_category": "modified",
                    "changes": mod.changes,
                    "risk_delta": mod.risk_delta,
                    "baseline_severity": mod.baseline.get("severity"),
                    "current_severity": mod.current.get("severity"),
                    "tool": mod.current.get("tool", {}),
                },
            }
        )

    # Write to file
    out_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(out_path, json.dumps(sarif, indent=2, ensure_ascii=False))


def _map_severity_to_sarif(severity: str) -> str:
    """
    Map CommonFinding severity to SARIF level.

    Args:
        severity: CRITICAL, HIGH, MEDIUM, LOW, INFO

    Returns:
        SARIF level: error, warning, or note
    """
    sev = (severity or "INFO").upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def _or_unknown(value: Any) -> Any:
    """A rule id, which SARIF requires, or `unknown` for null."""
    return "unknown" if value is None else value


def _convert_location_to_sarif(location: dict[str, Any]) -> dict[str, Any]:
    """
    Convert CommonFinding location to a SARIF location.

    SARIF lines and columns start at 1, and one that does not makes the whole
    document invalid. Many findings have no line (a package, an image, a URL):
    the adapters say 0, the history database null. They get no `region`.

    Args:
        location: CommonFinding location dict

    Returns:
        SARIF location object
    """
    location = location or {}
    physical: dict[str, Any] = {
        "artifactLocation": {"uri": _as_sarif_uri(location.get("path"))}
    }
    start_line = _as_sarif_line(location.get("startLine"))
    if start_line is not None:
        region = {"startLine": start_line}
        end_line = _as_sarif_line(location.get("endLine"))
        if end_line is not None and end_line >= start_line:
            region["endLine"] = end_line
        for key in ("startColumn", "endColumn"):
            column = _as_sarif_line(location.get(key))
            if column is not None:
                region[key] = column
        physical["region"] = region
    return {"physicalLocation": physical}
