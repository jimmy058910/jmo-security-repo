"""Markdown reporter for diff results (GitHub/GitLab PR comments)."""

from collections import defaultdict
from io import StringIO
from pathlib import Path
from typing import Any

from scripts.core.diff_engine import DiffResult
from scripts.core.jmo_version import get_jmo_version
from scripts.core.reporters.atomic_write import atomic_write_text
from scripts.core.reporters.markdown_text import code_block, code_span, html_code
from scripts.core.scan_record import reasons_text

# Emoji mapping for severities
SEVERITY_EMOJIS = {
    "CRITICAL": "🔴",
    "HIGH": "🔴",
    "MEDIUM": "🟡",
    "LOW": "🟢",
    "INFO": "ℹ️",
}

# Severity order for grouping
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Written for a finding without a severity in the list of those not checked
NO_SEVERITY = "unknown severity"


def write_markdown_diff(diff: DiffResult, out_path: Path) -> None:
    """
    Write human-readable Markdown report for PR comments.

    Args:
        diff: DiffResult object from DiffEngine
        out_path: Output file path for Markdown

    Output format:
        # 🔍 Security Diff Report
        ## 📊 Summary
        ## ⚠️ New Findings
        ## ❔ Not Checked Findings
        ## ✅ Resolved Findings
        ## 🔄 Modified Findings
    """
    md = StringIO()

    # Header
    _write_header(md, diff)

    # Summary table
    _write_summary(md, diff)

    # New findings (detailed, grouped by severity)
    if diff.new:
        _write_new_findings(md, diff)

    # Not-checked findings (summary, grouped by reason)
    if diff.unchecked:
        _write_unchecked_findings(md, diff)

    # Resolved findings (summary)
    if diff.resolved:
        _write_resolved_findings(md, diff)

    # Modified findings
    if diff.modified:
        _write_modified_findings(md, diff)

    # Footer
    _write_footer(md)

    # Write to file (always UTF-8 for cross-platform emoji support)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(out_path, md.getvalue())


def _write_header(md: StringIO, diff: DiffResult) -> None:
    """Write report header with metadata."""
    md.write("# 🔍 Security Diff Report\n\n")

    baseline_date = diff.baseline_source.timestamp[:10]
    current_date = diff.current_source.timestamp[:10]

    md.write(
        f"**Baseline:** {code_span(diff.baseline_source.path)} ({code_span(baseline_date)})\n"
    )
    md.write(
        f"**Current:** {code_span(diff.current_source.path)} ({code_span(current_date)})\n\n"
    )
    md.write("---\n\n")


def _write_summary(md: StringIO, diff: DiffResult) -> None:
    """Write summary statistics table."""
    md.write("## 📊 Summary\n\n")
    md.write("| Metric | Count | Change |\n")
    md.write("|--------|-------|--------|\n")

    stats = diff.statistics
    trend_emoji = {
        "improving": "✅",
        "worsening": "🔴",
        "stable": "➖",
    }.get(stats["trend"], "➖")

    md.write(
        f"| **New Findings** | {stats['total_new']} | 🔴 +{stats['total_new']} |\n"
    )
    md.write(
        f"| **Resolved Findings** | {stats['total_resolved']} | ✅ -{stats['total_resolved']} |\n"
    )
    unchecked = stats.get("total_unchecked", 0)
    md.write(f"| **Not Checked Findings** | {unchecked} | ❔ {unchecked} |\n")
    md.write(
        f"| **Modified Findings** | {stats['total_modified']} | ⚠️ {stats['total_modified']} |\n"
    )

    net_sign = "+" if stats["net_change"] > 0 else ""
    md.write(
        f"| **Net Change** | {net_sign}{stats['net_change']} | {trend_emoji} {stats['trend'].capitalize()} |\n\n"
    )

    # Severity breakdown for new findings
    if stats.get("new_by_severity"):
        md.write("### New Findings by Severity\n")
        for sev in SEVERITY_ORDER:
            count = stats["new_by_severity"].get(sev, 0)
            if count > 0:
                emoji = SEVERITY_EMOJIS.get(sev, "❓")
                md.write(f"- {emoji} **{sev}**: {count}\n")
        md.write("\n")

    md.write("---\n\n")


def _write_new_findings(md: StringIO, diff: DiffResult) -> None:
    """Write new findings section (detailed, grouped by severity)."""
    stats = diff.statistics
    md.write(f"## ⚠️ New Findings ({stats['total_new']})\n\n")

    # Group by severity
    by_severity = _group_by_severity(diff.new)

    for severity in SEVERITY_ORDER:
        findings = by_severity.get(severity, [])
        if not findings:
            continue

        emoji = SEVERITY_EMOJIS.get(severity, "❓")
        md.write(f"### {emoji} {severity} ({len(findings)})\n\n")

        for finding in findings:
            _write_finding_details(md, finding)

        md.write("\n")

    md.write("---\n\n")


def _write_unchecked_findings(md: StringIO, diff: DiffResult) -> None:
    """Write the findings the current scan did not check, grouped by reason."""
    md.write(f"## ❔ Not Checked Findings ({len(diff.unchecked)})\n\n")
    md.write(
        "The baseline has these findings and the current scan does not, but a "
        "scanner that reported them did not check their target again, so they "
        "are not counted as resolved.\n\n"
    )

    by_reason: dict[str, list[dict]] = defaultdict(list)
    for unchecked in diff.unchecked:
        reason = reasons_text(unchecked.not_checked)
        by_reason[reason].append(unchecked.finding)

    def rank(finding: dict) -> int:
        # A severity this reporter does not know goes last, and stays listed.
        severity = str(finding.get("severity"))
        known = severity in SEVERITY_ORDER
        return SEVERITY_ORDER.index(severity) if known else len(SEVERITY_ORDER)

    for reason, findings in by_reason.items():
        md.write(f"### {code_span(reason)} ({len(findings)})\n\n")
        for finding in sorted(findings, key=rank):
            location = finding.get("location") or {}
            path = location.get("path", "unknown")
            line = location.get("startLine", "?")
            rule_id = finding.get("ruleId", "unknown")
            tool_name = (finding.get("tool") or {}).get("name", "unknown")
            message = str(finding.get("message") or "")[:80]
            severity = finding.get("severity") or NO_SEVERITY
            emoji = SEVERITY_EMOJIS.get(severity, "❓")

            md.write(
                f"- {emoji} {_severity(severity)} {code_span(message)} in {code_span(f'{path}:{line}')} ({code_span(tool_name)}, {code_span(rule_id)})\n"
            )

        md.write("\n")

    md.write("---\n\n")


def _write_resolved_findings(md: StringIO, diff: DiffResult) -> None:
    """Write resolved findings section (summary)."""
    stats = diff.statistics
    md.write(f"## ✅ Resolved Findings ({stats['total_resolved']})\n\n")

    # Group by severity
    by_severity = _group_by_severity(diff.resolved)

    for severity in SEVERITY_ORDER:
        findings = by_severity.get(severity, [])
        if not findings:
            continue

        emoji = SEVERITY_EMOJIS.get(severity, "❓")
        md.write(f"### {emoji} {severity} ({len(findings)})\n\n")

        for finding in findings:
            location = finding.get("location", {})
            path = location.get("path", "unknown")
            line = location.get("startLine", "?")
            rule_id = finding.get("ruleId", "unknown")
            tool_name = (finding.get("tool") or {}).get("name", "unknown")
            message = finding.get("message", "")[:80]

            md.write(
                f"- ✅ {code_span(message)} in {code_span(f'{path}:{line}')} ({code_span(tool_name)}, {code_span(rule_id)})\n"
            )

        md.write("\n")

    md.write("---\n\n")


def _write_modified_findings(md: StringIO, diff: DiffResult) -> None:
    """Write modified findings section with before/after comparison."""
    stats = diff.statistics
    md.write(f"## 🔄 Modified Findings ({stats['total_modified']})\n\n")

    for mod in diff.modified:
        # Determine primary change type
        if "severity" in mod.changes:
            old_sev, new_sev = mod.changes["severity"]
            md.write(
                f"### ⚠️ Severity Upgraded: {_severity(old_sev)} → {_severity(new_sev)}\n\n"
            )
        elif "priority" in mod.changes:
            old_pri, new_pri = mod.changes["priority"]
            md.write(f"### ⚠️ Priority Changed: {old_pri:.1f} → {new_pri:.1f}\n\n")
        elif "compliance_added" in mod.changes:
            added = mod.changes["compliance_added"]
            md.write(f"### 📋 Compliance Frameworks Added: {len(added)}\n\n")
        else:
            md.write("### 🔄 Metadata Changed\n\n")

        # Finding details
        current = mod.current
        location = current.get("location", {})
        path = location.get("path", "unknown")
        line = location.get("startLine", "?")
        rule_id = current.get("ruleId", "unknown")

        md.write(f"**Rule:** {code_span(rule_id)}\n")
        md.write(f"**File:** {code_span(f'{path}:{line}')}\n\n")

        # Changes summary
        md.write("**What changed:**\n")
        for change_type, change_value in mod.changes.items():
            if change_type == "severity":
                old, new = change_value
                md.write(
                    f"- **Severity:** {_severity(old)} → **{_severity(new)}** (⚠️ {mod.risk_delta})\n"
                )
            elif change_type == "priority":
                old, new = change_value
                md.write(
                    f"- **Priority:** {old:.1f} → {new:.1f} (⚠️ {mod.risk_delta})\n"
                )
            elif change_type == "compliance_added":
                md.write(f"- **Compliance:** +{len(change_value)} framework mappings\n")
            elif change_type == "cwe":
                old, new = change_value
                md.write(f"- **CWE:** {code_span(old)} → {code_span(new)}\n")
            elif change_type == "message":
                old, new = change_value
                md.write(f"- **Message:** Changed ({len(old)} → {len(new)} chars)\n")

        md.write("\n")

    md.write("---\n\n")


def _write_finding_details(md: StringIO, finding: dict) -> None:
    """Write detailed finding information in collapsible details block."""
    location = finding.get("location", {})
    path = location.get("path", "unknown")
    line = location.get("startLine", "?")
    rule_id = finding.get("ruleId", "unknown")
    message = finding.get("message", "")
    tool = finding.get("tool") or {}
    tool_name = tool.get("name", "unknown")
    tool_version = tool.get("version", "")

    # Collapsible details
    md.write("<details>\n")
    md.write(f"<summary>{html_code(message[:100]) or '(no message)'}</summary>\n\n")

    md.write(f"**Rule:** {code_span(rule_id)}\n")
    md.write(f"**File:** {code_span(f'{path}:{line}')}\n")
    md.write(f"**Tool:** {code_span(f'{tool_name} v{tool_version}')}\n\n")

    md.write("**Message:**\n")
    md.write(f"{code_block(message) or '\n'}")

    # Remediation if available
    remediation = finding.get("remediation")
    if remediation:
        md.write("**Remediation:**\n")
        md.write(f"{code_block(remediation) or '\n'}")

    # Compliance frameworks if available
    compliance = finding.get("compliance", {})
    if compliance:
        md.write("**Compliance:**\n")
        if compliance.get("owaspTop10_2021"):
            owasp = compliance["owaspTop10_2021"]
            md.write(f"- OWASP Top 10 2021: {', '.join(map(code_span, owasp))}\n")
        if compliance.get("cweTop25_2024"):
            cwe_items = compliance["cweTop25_2024"]
            if cwe_items:
                cwe_id = (
                    cwe_items[0].get("cweId", "")
                    if isinstance(cwe_items[0], dict)
                    else ""
                )
                rank = (
                    cwe_items[0].get("rank", "")
                    if isinstance(cwe_items[0], dict)
                    else ""
                )
                if cwe_id:
                    md.write(
                        f"- CWE Top 25 2024: {code_span(cwe_id)}, Rank #{code_span(rank)}\n"
                    )
        md.write("\n")

    md.write("</details>\n\n")


def _write_footer(md: StringIO) -> None:
    """Write report footer."""
    md.write(f"**Generated by JMo Security v{get_jmo_version()}**\n")


def _severity(value: Any) -> str:
    """One of the five severities or NO_SEVERITY as it is, any other value as code."""
    known = value in SEVERITY_ORDER or value == NO_SEVERITY
    return str(value) if known else code_span(value)


def _group_by_severity(findings: list[dict]) -> dict[str, list[dict]]:
    """Group findings by severity level."""
    grouped: dict[str, list[dict]] = defaultdict(list)
    for finding in findings:
        severity = finding.get("severity", "INFO")
        grouped[severity].append(finding)
    return dict(grouped)
