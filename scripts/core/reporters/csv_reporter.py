#!/usr/bin/env python3
"""CSV reporter for CommonFindings: Enterprise-friendly Excel export.

Supports configurable columns for different use cases:
- Default: priority, severity, ruleId, target, path, line, message, tool
- Full: All fields including compliance, EPSS, KEV
- Minimal: severity, ruleId, path, message (for quick triage)
"""

from __future__ import annotations

import csv
from io import StringIO
from pathlib import Path
from typing import Any

from scripts.core.reporters.atomic_write import atomic_write_text
from scripts.core.suppress import Suppression

DEFAULT_COLUMNS = [
    "priority",
    "kev",
    "epss",
    "severity",
    "ruleId",
    "target",  # #1309: the scan target the path is relative to
    "path",
    "line",
    "message",
    "tool",
    "detected_by",  # v1.0.0: Cross-tool consensus
    "triaged",
]

COMPLIANCE_COLUMNS = [
    "compliance_owasp",
    "compliance_cwe",
    "compliance_cis",
    "compliance_nist",
    "compliance_pci",
    "compliance_attack",
]

FULL_COLUMNS = DEFAULT_COLUMNS + COMPLIANCE_COLUMNS


def write_csv(
    findings: list[dict[str, Any]],
    out_path: str | Path,
    columns: list[str] | None = None,
    include_header: bool = True,
    suppressions: dict[str, Suppression] | None = None,
) -> None:
    """Write findings to CSV file.

    Args:
        findings: List of CommonFinding dictionaries
        out_path: Output file path
        columns: Column list (defaults to DEFAULT_COLUMNS)
        include_header: Include CSV header row
        suppressions: Suppression rules for triage status (optional)

    Example:
        >>> findings = load_findings("results/findings.json")
        >>> write_csv(findings, "results/findings.csv")
        >>> # Custom columns
        >>> write_csv(findings, "results/brief.csv", columns=["severity", "ruleId", "path"])
        >>> # With suppressions for triage status
        >>> suppressions = load_suppressions("jmo.suppress.yml")
        >>> write_csv(findings, "results/findings.csv", suppressions=suppressions)
    """
    cols = columns or DEFAULT_COLUMNS
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)

    buf = StringIO(newline="")
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL)

    if include_header:
        writer.writerow(cols)

    for finding in findings:
        row = _extract_row(finding, cols, suppressions=suppressions)
        writer.writerow(row)

    atomic_write_text(p, buf.getvalue(), newline="")


def _extract_row(
    finding: dict[str, Any],
    columns: list[str],
    suppressions: dict[str, Suppression] | None = None,
) -> list[str]:
    """Extract CSV row from finding based on column spec.

    Args:
        finding: CommonFinding dictionary
        columns: List of column names to extract
        suppressions: Suppression rules for triage status lookup

    Returns:
        List of string values for the CSV row
    """
    row = []
    for col in columns:
        if col == "priority":
            priority_data = finding.get("priority", {})
            if isinstance(priority_data, dict):
                row.append(f"{priority_data.get('priority', 0):.1f}")
            else:
                row.append("0.0")
        elif col == "kev":
            priority_data = finding.get("priority", {})
            if isinstance(priority_data, dict):
                is_kev = priority_data.get("is_kev", False)
                row.append("YES" if is_kev else "NO")
            else:
                row.append("NO")
        elif col == "epss":
            priority_data = finding.get("priority", {})
            if isinstance(priority_data, dict):
                epss = priority_data.get("epss")
                row.append(f"{epss * 100:.2f}%" if epss else "")
            else:
                row.append("")
        elif col == "severity":
            row.append(finding.get("severity", "INFO"))
        elif col == "ruleId":
            row.append(finding.get("ruleId", ""))
        elif col == "target":
            target = finding.get("target")
            row.append(str(target.get("name", "")) if isinstance(target, dict) else "")
        elif col == "path":
            location = finding.get("location", {})
            if isinstance(location, dict):
                row.append(location.get("path", ""))
            else:
                row.append("")
        elif col == "line":
            location = finding.get("location", {})
            if isinstance(location, dict):
                start_line = location.get("startLine", 0)
                row.append(str(start_line))
            else:
                row.append("0")
        elif col == "message":
            # Escape newlines and quotes for CSV
            msg = finding.get("message", "")
            # Replace newlines with spaces for single-line CSV cells
            msg = msg.replace("\n", " ").replace("\r", "")
            row.append(msg)
        elif col == "tool":
            tool_info = finding.get("tool", {})
            if isinstance(tool_info, dict):
                row.append(tool_info.get("name", ""))
            else:
                row.append("")
        elif col == "detected_by":
            # v1.0.0: Cross-tool consensus - show comma-separated tool names
            detected_by = finding.get("detected_by", [])
            if detected_by and len(detected_by) > 1:
                # Consensus finding - show all detecting tools
                tool_names = [t.get("name", "unknown") for t in detected_by]
                row.append(", ".join(tool_names))
            else:
                # Single tool finding - show the tool from tool field
                tool_info = finding.get("tool", {})
                if isinstance(tool_info, dict):
                    row.append(tool_info.get("name", ""))
                else:
                    row.append("")
        elif col == "triaged":
            # YES means: a suppression rule matches this finding but is no
            # longer active -- it was triaged, and that decision has EXPIRED.
            #
            # The column previously asked whether an *active* rule matched,
            # which can never be true here (#857). Two independent reasons:
            # `cmd_report` filters actively-suppressed findings out before
            # `write_csv` is called, and the lookup was `suppressions.get(id)`,
            # so the path/ruleId/severity/line selectors could not be found
            # either. Measured on a real scan: 242 rows, NO for all 242.
            # "Expired" is the one meaning that is both reachable and useful --
            # it surfaces accepted risk whose acceptance has lapsed.
            triaged = "NO"
            for suppression in (suppressions or {}).values():
                if suppression.matches(finding) and not suppression.is_active():
                    triaged = "YES"
                    break
            row.append(triaged)
        elif col == "compliance_owasp":
            compliance = finding.get("compliance", {})
            if isinstance(compliance, dict):
                owasp = compliance.get("owaspTop10_2021", [])
                row.append(", ".join(owasp) if owasp else "")
            else:
                row.append("")
        elif col == "compliance_cwe":
            compliance = finding.get("compliance", {})
            if isinstance(compliance, dict):
                cwe = compliance.get("cweTop25_2024", [])
                if cwe:
                    # Extract CWE IDs from dicts
                    cwe_ids = [c["id"] if isinstance(c, dict) else str(c) for c in cwe]
                    row.append(", ".join(cwe_ids))
                else:
                    row.append("")
            else:
                row.append("")
        elif col == "compliance_cis":
            compliance = finding.get("compliance", {})
            if isinstance(compliance, dict):
                cis = compliance.get("cisControlsV8_1", [])
                if cis:
                    # Extract control IDs
                    controls = [
                        c["control"] if isinstance(c, dict) else str(c) for c in cis
                    ]
                    row.append(", ".join(controls))
                else:
                    row.append("")
            else:
                row.append("")
        elif col == "compliance_nist":
            compliance = finding.get("compliance", {})
            if isinstance(compliance, dict):
                nist = compliance.get("nistCsf2_0", [])
                if nist:
                    # Extract subcategories
                    subcats = [
                        n["subcategory"] if isinstance(n, dict) else str(n)
                        for n in nist
                    ]
                    row.append(", ".join(subcats))
                else:
                    row.append("")
            else:
                row.append("")
        elif col == "compliance_pci":
            compliance = finding.get("compliance", {})
            if isinstance(compliance, dict):
                pci = compliance.get("pciDss4_0", [])
                if pci:
                    # Extract requirements
                    reqs = [
                        p["requirement"] if isinstance(p, dict) else str(p) for p in pci
                    ]
                    row.append(", ".join(reqs))
                else:
                    row.append("")
            else:
                row.append("")
        elif col == "compliance_attack":
            compliance = finding.get("compliance", {})
            if isinstance(compliance, dict):
                attack = compliance.get("mitreAttack", [])
                if attack:
                    # Extract technique IDs
                    techniques = [
                        a["technique"] if isinstance(a, dict) else str(a)
                        for a in attack
                    ]
                    row.append(", ".join(techniques))
                else:
                    row.append("")
            else:
                row.append("")
        else:
            # Fallback: direct field access
            value = finding.get(col, "")
            row.append(str(value))

    return row
