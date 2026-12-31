"""Tests for Markdown diff reporter."""

import html
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.core.compliance_mapper import enrich_finding_with_compliance
from scripts.core.diff_engine import (
    DiffEngine,
    DiffResult,
    DiffSource,
    ModifiedFinding,
)
from scripts.core.jmo_version import get_jmo_version
from scripts.core.reporters.diff_md_reporter import write_markdown_diff
from tests.scan_records import EVERY_SCANNER_CHECKED, finding, ran, write_scan


@pytest.fixture
def sample_diff_result():
    """Create sample DiffResult for testing."""
    baseline_source = DiffSource(
        source_type="directory",
        path="baseline-results/",
        timestamp="2025-11-04T10:00:00Z",
        total_findings=150,
    )

    current_source = DiffSource(
        source_type="directory",
        path="current-results/",
        timestamp="2025-11-05T10:00:00Z",
        total_findings=142,
    )

    new_findings = [
        {
            "schemaVersion": "1.2.0",
            "id": "abc123def456",
            "severity": "CRITICAL",
            "ruleId": "CWE-89",
            "tool": {"name": "semgrep", "version": "1.50.0"},
            "location": {"path": "src/db.py", "startLine": 89},
            "message": "SQL injection vulnerability detected",
            "remediation": "Use parameterized queries",
            "compliance": {
                "owaspTop10_2021": ["A03:2021"],
                "cweTop25_2024": [{"id": "CWE-89", "rank": 3, "category": "Injection"}],
            },
        },
        {
            "schemaVersion": "1.2.0",
            "id": "xyz789abc123",
            "severity": "HIGH",
            "ruleId": "G101",
            "tool": {"name": "trufflehog", "version": "3.70.0"},
            "location": {"path": "src/auth.py", "startLine": 42},
            "message": "Hardcoded secret detected",
        },
        {
            "schemaVersion": "1.2.0",
            "id": "medium123",
            "severity": "MEDIUM",
            "ruleId": "CWE-79",
            "tool": {"name": "semgrep", "version": "1.50.0"},
            "location": {"path": "src/views.py", "startLine": 120},
            "message": "XSS vulnerability",
        },
    ]

    resolved_findings = [
        {
            "schemaVersion": "1.2.0",
            "id": "old123def456",
            "severity": "HIGH",
            "ruleId": "CWE-79",
            "tool": {"name": "semgrep", "version": "1.50.0"},
            "location": {"path": "src/views.py", "startLine": 150},
            "message": "XSS vulnerability in template",
        },
        {
            "schemaVersion": "1.2.0",
            "id": "old456",
            "severity": "MEDIUM",
            "ruleId": "CWE-200",
            "tool": {"name": "trivy", "version": "0.68.0"},
            "location": {"path": "src/info.py", "startLine": 15},
            "message": "Information disclosure",
        },
    ]

    modified_findings = [
        ModifiedFinding(
            fingerprint="def456abc123",
            changes={"severity": ["MEDIUM", "HIGH"], "priority": [45.2, 78.9]},
            baseline={
                "schemaVersion": "1.2.0",
                "id": "def456abc123",
                "severity": "MEDIUM",
                "ruleId": "G101",
                "location": {"path": "auth/session.py", "startLine": 89},
                "message": "Hardcoded password",
            },
            current={
                "schemaVersion": "1.2.0",
                "id": "def456abc123",
                "severity": "HIGH",
                "ruleId": "G101",
                "location": {"path": "auth/session.py", "startLine": 89},
                "message": "Hardcoded password",
            },
            risk_delta="worsened",
        )
    ]

    statistics = {
        "total_new": 3,
        "total_resolved": 2,
        "total_unchanged": 130,
        "total_modified": 1,
        "net_change": 1,
        "trend": "worsening",
        "new_by_severity": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1},
        "resolved_by_severity": {"HIGH": 1, "MEDIUM": 1},
        "modifications_by_type": {"severity": 1, "priority": 1},
    }

    return DiffResult(
        new=new_findings,
        resolved=resolved_findings,
        unchanged=[],
        modified=modified_findings,
        baseline_source=baseline_source,
        current_source=current_source,
        statistics=statistics,
    )


def test_markdown_header(tmp_path, sample_diff_result):
    """Test Markdown report header."""
    out_path = tmp_path / "diff.md"
    write_markdown_diff(sample_diff_result, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Check header elements
    assert "# 🔍 Security Diff Report" in content
    assert "**Baseline:** `baseline-results/` (`2025-11-04`)\n" in content
    assert "**Current:** `current-results/` (`2025-11-05`)\n" in content


def test_markdown_summary_table(tmp_path, sample_diff_result):
    """Test summary statistics table."""
    out_path = tmp_path / "diff.md"
    write_markdown_diff(sample_diff_result, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Check summary section
    assert "## 📊 Summary" in content
    assert "| Metric | Count | Change |" in content
    assert "| **New Findings** | 3 | 🔴 +3 |" in content
    assert "| **Resolved Findings** | 2 | ✅ -2 |" in content
    assert "| **Modified Findings** | 1 | ⚠️ 1 |" in content
    assert "| **Net Change** | +1 | 🔴 Worsening |" in content


def test_markdown_severity_breakdown(tmp_path, sample_diff_result):
    """Test new findings severity breakdown."""
    out_path = tmp_path / "diff.md"
    write_markdown_diff(sample_diff_result, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Check severity breakdown
    assert "### New Findings by Severity" in content
    assert "- 🔴 **CRITICAL**: 1" in content
    assert "- 🔴 **HIGH**: 1" in content
    assert "- 🟡 **MEDIUM**: 1" in content


def test_markdown_new_findings_section(tmp_path, sample_diff_result):
    """Test new findings detailed section."""
    out_path = tmp_path / "diff.md"
    write_markdown_diff(sample_diff_result, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Check new findings section
    assert "## ⚠️ New Findings (3)" in content
    assert "### 🔴 CRITICAL (1)" in content
    assert "### 🔴 HIGH (1)" in content
    assert "### 🟡 MEDIUM (1)" in content

    # Check collapsible details
    assert "<details>" in content
    assert (
        "<summary><code>SQL injection vulnerability detected</code></summary>"
        in content
    )
    assert "**Rule:** `CWE-89`" in content
    assert "**File:** `src/db.py:89`" in content
    assert "**Tool:** `semgrep v1.50.0`" in content


def test_markdown_remediation(tmp_path, sample_diff_result):
    """Test remediation section in findings."""
    out_path = tmp_path / "diff.md"
    write_markdown_diff(sample_diff_result, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Check remediation present
    assert "**Remediation:**" in content
    assert "Use parameterized queries" in content


def test_markdown_compliance(tmp_path, sample_diff_result):
    """Test compliance frameworks section."""
    out_path = tmp_path / "diff.md"
    write_markdown_diff(sample_diff_result, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Check compliance frameworks
    assert "**Compliance:**" in content
    assert "OWASP Top 10 2021: `A03:2021`" in content
    assert "CWE Top 25 2024: `CWE-89`, Rank #`3`" in content


def test_markdown_resolved_findings(tmp_path, sample_diff_result):
    """Test resolved findings section."""
    out_path = tmp_path / "diff.md"
    write_markdown_diff(sample_diff_result, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Check resolved section
    assert "## ✅ Resolved Findings (2)" in content
    assert "### 🔴 HIGH (1)" in content
    assert "### 🟡 MEDIUM (1)" in content
    assert "✅ `XSS vulnerability in template` in `src/views.py:150`" in content
    assert "(`semgrep`, `CWE-79`)" in content


@pytest.mark.parametrize("section", ["new", "resolved"])
def test_markdown_null_tool_reads_as_no_tool(tmp_path, sample_diff_result, section):
    """`tool` can be null in a `findings.json`, and ended the report (#1979)."""
    out_path = tmp_path / "diff.md"
    finding = getattr(sample_diff_result, section)[0]
    del finding["tool"]
    write_markdown_diff(sample_diff_result, out_path)
    without = out_path.read_bytes()
    assert b"unknown" in without

    finding["tool"] = None
    write_markdown_diff(sample_diff_result, out_path)
    assert out_path.read_bytes() == without


def test_markdown_modified_findings(tmp_path, sample_diff_result):
    """Test modified findings section."""
    out_path = tmp_path / "diff.md"
    write_markdown_diff(sample_diff_result, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Check modified section
    assert "## 🔄 Modified Findings (1)" in content
    assert "### ⚠️ Severity Upgraded: MEDIUM → HIGH" in content
    assert "**Rule:** `G101`" in content
    assert "**File:** `auth/session.py:89`" in content
    assert "**What changed:**" in content
    assert "- **Severity:** MEDIUM → **HIGH** (⚠️ worsened)" in content
    assert "- **Priority:** 45.2 → 78.9 (⚠️ worsened)" in content


def test_markdown_footer(tmp_path, sample_diff_result):
    """The footer reports the running version, not a frozen literal.

    It said "v1.0.0" for every release since v1.0.1, because the string was
    hardcoded. Asserting the resolved version rather than a literal means the
    test cannot go stale the way the code did.
    """
    out_path = tmp_path / "diff.md"
    write_markdown_diff(sample_diff_result, out_path)

    content = out_path.read_text(encoding="utf-8")

    assert f"**Generated by JMo Security v{get_jmo_version()}**" in content


def test_markdown_empty_sections(tmp_path):
    """Test Markdown with empty new/resolved/modified sections."""
    baseline_source = DiffSource(
        source_type="directory",
        path="baseline/",
        timestamp="2025-11-04T10:00:00Z",
        total_findings=100,
    )

    current_source = DiffSource(
        source_type="directory",
        path="current/",
        timestamp="2025-11-05T10:00:00Z",
        total_findings=100,
    )

    diff = DiffResult(
        new=[],
        resolved=[],
        unchanged=[],
        modified=[],
        baseline_source=baseline_source,
        current_source=current_source,
        statistics={
            "total_new": 0,
            "total_resolved": 0,
            "total_unchanged": 100,
            "total_modified": 0,
            "net_change": 0,
            "trend": "stable",
            "new_by_severity": {},
            "resolved_by_severity": {},
            "modifications_by_type": {},
        },
    )

    out_path = tmp_path / "empty-diff.md"
    write_markdown_diff(diff, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Should have header and summary but no findings sections
    assert "# 🔍 Security Diff Report" in content
    assert "## 📊 Summary" in content
    assert "| **Net Change** | 0 | ➖ Stable |" in content

    # No findings sections
    assert "## ⚠️ New Findings" not in content
    assert "## ✅ Resolved Findings" not in content
    assert "## 🔄 Modified Findings" not in content


def test_markdown_improving_trend(tmp_path):
    """Test Markdown with improving trend."""
    baseline_source = DiffSource(
        source_type="directory",
        path="baseline/",
        timestamp="2025-11-04T10:00:00Z",
        total_findings=120,
    )

    current_source = DiffSource(
        source_type="directory",
        path="current/",
        timestamp="2025-11-05T10:00:00Z",
        total_findings=100,
    )

    resolved = [
        {
            "id": "resolved1",
            "severity": "HIGH",
            "ruleId": "CWE-79",
            "tool": {"name": "semgrep"},
            "location": {"path": "test.py", "startLine": 10},
            "message": "Fixed vulnerability",
        }
        for _ in range(20)
    ]

    diff = DiffResult(
        new=[],
        resolved=resolved,
        unchanged=[],
        modified=[],
        baseline_source=baseline_source,
        current_source=current_source,
        statistics={
            "total_new": 0,
            "total_resolved": 20,
            "total_unchanged": 100,
            "total_modified": 0,
            "net_change": -20,
            "trend": "improving",
            "new_by_severity": {},
            "resolved_by_severity": {"HIGH": 20},
            "modifications_by_type": {},
        },
    )

    out_path = tmp_path / "improving-diff.md"
    write_markdown_diff(diff, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Check improving trend indicator
    assert "| **Net Change** | -20 | ✅ Improving |" in content


def test_markdown_unicode_handling(tmp_path):
    """Test Markdown handles Unicode characters correctly."""
    baseline_source = DiffSource(
        source_type="directory",
        path="baseline/",
        timestamp="2025-11-04T10:00:00Z",
        total_findings=0,
    )

    current_source = DiffSource(
        source_type="directory",
        path="current/",
        timestamp="2025-11-05T10:00:00Z",
        total_findings=1,
    )

    new_findings = [
        {
            "id": "unicode123",
            "severity": "HIGH",
            "ruleId": "CWE-79",
            "tool": {"name": "semgrep", "version": "1.50.0"},
            "location": {"path": "test/файл.py", "startLine": 10},
            "message": "XSS vulnerability: 你好 🚨 مرحبا",
        }
    ]

    diff = DiffResult(
        new=new_findings,
        resolved=[],
        unchanged=[],
        modified=[],
        baseline_source=baseline_source,
        current_source=current_source,
        statistics={
            "total_new": 1,
            "total_resolved": 0,
            "total_unchanged": 0,
            "total_modified": 0,
            "net_change": 1,
            "trend": "worsening",
            "new_by_severity": {"HIGH": 1},
            "resolved_by_severity": {},
            "modifications_by_type": {},
        },
    )

    out_path = tmp_path / "unicode-diff.md"
    write_markdown_diff(diff, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Verify Unicode preserved
    assert "你好" in content
    assert "🚨" in content
    assert "مرحبا" in content
    assert "файл.py" in content


def test_markdown_creates_parent_directory(tmp_path):
    """Test that parent directories are created if they don't exist."""
    out_path = tmp_path / "nested" / "dir" / "diff.md"

    baseline_source = DiffSource(
        source_type="directory",
        path="baseline/",
        timestamp="2025-11-04T10:00:00Z",
        total_findings=0,
    )

    current_source = DiffSource(
        source_type="directory",
        path="current/",
        timestamp="2025-11-05T10:00:00Z",
        total_findings=0,
    )

    diff = DiffResult(
        new=[],
        resolved=[],
        unchanged=[],
        modified=[],
        baseline_source=baseline_source,
        current_source=current_source,
        statistics={
            "total_new": 0,
            "total_resolved": 0,
            "total_unchanged": 0,
            "total_modified": 0,
            "net_change": 0,
            "trend": "stable",
            "new_by_severity": {},
            "resolved_by_severity": {},
            "modifications_by_type": {},
        },
    )

    # Should create parent directories
    write_markdown_diff(diff, out_path)

    assert out_path.exists()
    assert out_path.parent.exists()


def test_markdown_modification_types(tmp_path):
    """Test different modification types are formatted correctly."""
    baseline_source = DiffSource(
        source_type="directory",
        path="baseline/",
        timestamp="2025-11-04T10:00:00Z",
        total_findings=3,
    )

    current_source = DiffSource(
        source_type="directory",
        path="current/",
        timestamp="2025-11-05T10:00:00Z",
        total_findings=3,
    )

    modified_findings = [
        ModifiedFinding(
            fingerprint="fp1",
            changes={
                "compliance_added": ["owaspTop10_2021:A03:2021", "cweTop25_2024:CWE-79"]
            },
            baseline={
                "id": "fp1",
                "location": {"path": "test1.py", "startLine": 10},
                "ruleId": "R1",
            },
            current={
                "id": "fp1",
                "location": {"path": "test1.py", "startLine": 10},
                "ruleId": "R1",
            },
            risk_delta="unchanged",
        ),
        ModifiedFinding(
            fingerprint="fp2",
            changes={"cwe": ["CWE-79", "CWE-89"]},
            baseline={
                "id": "fp2",
                "location": {"path": "test2.py", "startLine": 20},
                "ruleId": "R2",
            },
            current={
                "id": "fp2",
                "location": {"path": "test2.py", "startLine": 20},
                "ruleId": "R2",
            },
            risk_delta="worsened",
        ),
        ModifiedFinding(
            fingerprint="fp3",
            changes={"message": ["Old message" * 10, "New message" * 15]},
            baseline={
                "id": "fp3",
                "location": {"path": "test3.py", "startLine": 30},
                "ruleId": "R3",
            },
            current={
                "id": "fp3",
                "location": {"path": "test3.py", "startLine": 30},
                "ruleId": "R3",
            },
            risk_delta="unchanged",
        ),
    ]

    diff = DiffResult(
        new=[],
        resolved=[],
        unchanged=[],
        modified=modified_findings,
        baseline_source=baseline_source,
        current_source=current_source,
        statistics={
            "total_new": 0,
            "total_resolved": 0,
            "total_unchanged": 0,
            "total_modified": 3,
            "net_change": 0,
            "trend": "stable",
            "new_by_severity": {},
            "resolved_by_severity": {},
            "modifications_by_type": {"compliance_added": 1, "cwe": 1, "message": 1},
        },
    )

    out_path = tmp_path / "mod-types-diff.md"
    write_markdown_diff(diff, out_path)

    content = out_path.read_text(encoding="utf-8")

    # Check different modification type headers
    assert "### 📋 Compliance Frameworks Added: 2" in content
    assert "### 🔄 Metadata Changed" in content

    # Check change details
    assert "- **Compliance:** +2 framework mappings" in content
    assert "- **CWE:** `CWE-79` → `CWE-89`" in content
    assert "- **Message:** Changed" in content


def _report(tmp_path, *, baseline=(), current=(), modified=()):
    """The report on two lists of findings, and on changes made by hand."""
    source = DiffSource("directory", "results", "2026-12-23T10:00:00Z", 1)
    diff = DiffEngine()._compare_findings(
        list(baseline), list(current), source, source, EVERY_SCANNER_CHECKED
    )
    diff.modified.extend(modified)
    out_path = tmp_path / "diff.md"
    write_markdown_diff(diff, out_path)
    return out_path.read_text(encoding="utf-8")


def _section(report, title):
    """The lines of one section, from the line below its heading."""
    (section,) = re.findall(
        rf"^## \S+ {title} \(\d+\)\n(.*?)^---$", report, re.MULTILINE | re.DOTALL
    )
    return section.split("\n")


def _remediation(text):
    """What the report writes for a remediation of this text."""
    block = "".join(f"    {line}\n" for line in text.split("\n"))
    return f"\n**Remediation:**\n\n{block}\n"


UP, DOWN = " (⚠️ worsened)", " (✅ improved)"


@pytest.mark.parametrize(
    "changes,expected",
    [
        pytest.param(
            {"severity": ["MEDIUM", "HIGH"], "priority": [50, 70]},
            [
                "### ⚠️ Severity Upgraded: MEDIUM → HIGH",
                f"- **Severity:** MEDIUM → **HIGH**{UP}",
                f"- **Priority:** 50.0 → 70.0{UP}",
            ],
            id="severity-rose",
        ),
        pytest.param(
            {"severity": ["CRITICAL", "INFO"], "priority": [90.0, 10.0]},
            [
                "### ✅ Severity Downgraded: CRITICAL → INFO",
                f"- **Severity:** CRITICAL → **INFO**{DOWN}",
                f"- **Priority:** 90.0 → 10.0{DOWN}",
            ],
            id="severity-fell",
        ),
        pytest.param(
            {"severity": ["LOW", "MEDIUM"], "priority": [90.0, 30.0]},
            [
                "### ⚠️ Severity Upgraded: LOW → MEDIUM",
                f"- **Severity:** LOW → **MEDIUM**{UP}",
                f"- **Priority:** 90.0 → 30.0{DOWN}",
            ],
            id="severity-rose-and-priority-fell",
        ),
        pytest.param(
            {"severity": ["HIGH", "SEVERE"], "priority": [70, 0]},
            [
                "### 🔄 Severity Changed: HIGH → `SEVERE`",
                "- **Severity:** HIGH → **`SEVERE`**",
                "- **Priority:** 70.0 → 0.0",
            ],
            id="to-an-unknown-severity",
        ),
        pytest.param(
            {"severity": ["SEVERE", "HIGH"], "priority": [0, 70]},
            [
                "### 🔄 Severity Changed: `SEVERE` → HIGH",
                "- **Severity:** `SEVERE` → **HIGH**",
                "- **Priority:** 0.0 → 70.0",
            ],
            id="from-an-unknown-severity",
        ),
        pytest.param(
            {"severity": ["HIGH", "HIGH"], "priority": [30.0, 90.0]},
            [
                "### 🔄 Severity Changed: HIGH → HIGH",
                "- **Severity:** HIGH → **HIGH**",
                f"- **Priority:** 30.0 → 90.0{UP}",
            ],
            id="same-severity",
        ),
        pytest.param(
            {"priority": [30.0, 90.0]},
            [
                "### ⚠️ Priority Changed: 30.0 → 90.0",
                f"- **Priority:** 30.0 → 90.0{UP}",
            ],
            id="priority-rose",
        ),
        pytest.param(
            {"priority": [90.0, 30.0]},
            [
                "### ✅ Priority Changed: 90.0 → 30.0",
                f"- **Priority:** 90.0 → 30.0{DOWN}",
            ],
            id="priority-fell",
        ),
    ],
)
def test_a_modified_finding_says_which_way_each_value_went(tmp_path, changes, expected):
    """The heading and each line go by their own two values, and the priority line has
    no word beside a severity that is not one of the five. The finding's one word for
    both, its `risk_delta`, is not in the report."""
    change = ModifiedFinding("fp", changes, {}, finding("fp", "trivy"), "the delta")
    report = _report(tmp_path, modified=[change])

    lines = _section(report, "Modified Findings")
    assert [x for x in lines if x.startswith(("### ", "- "))] == expected
    assert "the delta" not in report


def test_the_cwe_top_25_line_reads_what_jmo_writes(tmp_path):
    """The entry comes from the product's own enrichment, not from this test."""
    new = finding("new", "opengrep", risk={"cwe": ["CWE-79"]})
    report = _report(tmp_path, current=[enrich_finding_with_compliance(new)])

    assert "\n- CWE Top 25 2024: `CWE-79`, Rank #`1`\n" in report


def test_the_cwe_top_25_line_does_not_read_cweid(tmp_path):
    """JMo does not write that name, so an entry with it and no `id` gives no line."""
    entry = {"cweId": "CWE-79", "rank": 1}
    new = finding("new", "opengrep", compliance={"cweTop25_2024": [entry]})
    report = _report(tmp_path, current=[new])

    assert "**Compliance:**\n\n</details>\n" in report
    assert "CWE" not in report


FOUR_PARTS = """\
Use a parameterized query.

Fix:
cursor.execute(
    "SELECT 1 WHERE id = ?",

    (user_id,))

Steps:
1. Change the call
2. Run the tests

References:
https://example.test/a
https://example.test/b"""


@pytest.mark.parametrize(
    "remediation,shown",
    [
        pytest.param(
            {
                "references": ["https://example.test/a", "https://example.test/b"],
                "steps": ["Change the call", "Run the tests"],
                "fix": 'cursor.execute(\n    "SELECT 1 WHERE id = ?",\n\n    (user_id,))',
                "summary": "Use a parameterized query.",
            },
            FOUR_PARTS,
            id="all-four-parts",
        ),
        pytest.param({"steps": ["a", "b"]}, "Steps:\n1. a\n2. b", id="only-steps"),
        pytest.param(
            {"zone": "z", "fix": "f\n", "area": {"é": [1, None]}, "steps": ["s"]},
            'Fix:\nf\n\nSteps:\n1. s\n\nzone: z\n\narea: {"é": [1, null]}',
            id="keys-the-schema-does-not-name",
        ),
        pytest.param(
            {"steps": "one text", "references": "https://example.test/a"},
            "Steps:\n1. one text\n\nReferences:\nhttps://example.test/a",
            id="lists-that-are-a-text",
        ),
        pytest.param(
            {"summary": {"text": "ü"}, "fix": ["a"], "steps": [2, {"do": "x"}]},
            '{"text": "ü"}\n\nFix:\n["a"]\n\nSteps:\n1. 2\n2. {"do": "x"}',
            id="values-of-another-type",
        ),
        pytest.param(
            {"summary": "s", "fix": "", "steps": [], "references": None, "x": ""},
            "s",
            id="empty-parts",
        ),
        pytest.param({"summary": 0, "x": False}, "0\n\nx: false", id="not-empty"),
        # As before: a text to the character, and any other value in its text form.
        pytest.param("Use x.\n\n  1. y\n", "Use x.\n\n  1. y", id="a-text"),
        pytest.param(["a", None], "['a', None]", id="a-list"),
        pytest.param(5, "5", id="a-number"),
    ],
)
def test_a_remediation_is_one_block_of_text(tmp_path, remediation, shown):
    """An object is written as its parts, each but the summary behind a label, and no
    object or list in it in Python's form. The last three cases are no objects."""
    new = finding("new", "opengrep", remediation=remediation)
    report = _report(tmp_path, current=[new])

    assert f"{_remediation(shown)}</details>\n" in report


@pytest.mark.parametrize("remediation", [{}, {"summary": "", "steps": []}, ""])
def test_a_remediation_that_says_nothing_has_no_label(tmp_path, remediation):
    new = finding("new", "opengrep", remediation=remediation)
    assert "Remediation" not in _report(tmp_path, current=[new])


SEVERITIES = ["severe", 5, "CRITICAL", None, "weird|sev", "INFO", "", "SEVERE"]


@pytest.mark.parametrize(
    "side,title", [("current", "New Findings"), ("baseline", "Resolved Findings")]
)
def test_every_counted_finding_is_listed(tmp_path, side, title):
    """Also one whose severity is not one of the five, and the counts of the groups
    add up to the number in the section's heading."""
    findings = [finding(f"f{n}", "own", sev) for n, sev in enumerate(SEVERITIES)]
    findings.append(finding("f8", "own"))
    del findings[-1]["severity"]
    report = _report(tmp_path, **{side: findings})

    groups = [
        ("🔴", "CRITICAL", 1),
        ("ℹ️", "INFO", 2),
        ("❓", "unknown severity", 2),
        ("❓", "`5`", 1),
        ("❓", "`SEVERE`", 1),
        ("❓", "`severe`", 1),
        ("❓", "`weird|sev`", 1),
    ]
    assert sum(count for _, _, count in groups) == len(findings)
    assert re.findall(rf"^## \S+ {title} \((\d+)\)$", report, re.MULTILINE) == ["9"]
    lines = _section(report, title)
    headings = [f"### {emoji} {name} ({count})" for emoji, name, count in groups]
    assert [line for line in lines if line.startswith("### ")] == headings
    start = "<summary><code>" if side == "current" else "- ✅ `"
    items = [line for line in lines if line.startswith(start)]
    ids = [x for line in items for x in re.findall(r"message of (f\d)", line)]
    assert ids == ["f2", "f5", "f8", "f3", "f6", "f1", "f7", "f0", "f4"]

    summary = report.partition("### New Findings by Severity\n")[2].partition("\n\n")[0]
    if side == "current":
        listed = [f"- {emoji} **{name}**: {count}" for emoji, name, count in groups]
        assert summary.split("\n") == listed


@pytest.mark.parametrize("side", ["current", "baseline"])
def test_a_finding_of_an_unknown_severity_has_the_lines_of_any_other(tmp_path, side):
    known, unknown = (
        _report(tmp_path, **{side: [finding("a", "own", severity)]})
        for severity in ("CRITICAL", "SEVERE")
    )
    for before, after in (
        ("❓ `SEVERE`", "🔴 CRITICAL"),
        ("❓ **`SEVERE`", "🔴 **CRITICAL"),
    ):
        unknown = unknown.replace(before, after)
    assert unknown == known


@pytest.mark.parametrize(
    "extra,title,place,item",
    [
        pytest.param(
            {"message": None}, "(no message)", "`Dockerfile:1`", "", id="null-message"
        ),
        pytest.param(
            {"location": None},
            "<code>message of x</code>",
            "`unknown:?`",
            "`message of x`",
            id="null-location",
        ),
    ],
)
@pytest.mark.parametrize("section", ["new", "resolved", "modified"])
def test_a_finding_with_a_null_message_or_location_is_listed(
    tmp_path, section, extra, title, place, item
):
    """The value reads as a missing one. The modified findings show no message."""
    high, low = (finding("x", "own", severity, **extra) for severity in ("HIGH", "LOW"))
    if section == "new":
        lines = f"<summary>{title}</summary>\n\n**Rule:** `RULE-x`\n**File:** {place}\n"
        assert lines in _report(tmp_path, current=[high])
    elif section == "resolved":
        line = f"\n- ✅ {item} in {place} (`own`, `RULE-x`)\n"
        assert line in _report(tmp_path, baseline=[high])
    else:
        lines = f": HIGH → LOW\n\n**Rule:** `RULE-x`\n**File:** {place}\n"
        assert lines in _report(tmp_path, baseline=[high], current=[low])


@pytest.mark.parametrize("severity", ["HIGH", "SEVERE"])
@pytest.mark.parametrize(
    "message,shown",
    [(5, "5"), (0, "0"), (False, "false"), ([], "[]"), ({}, "{}"), (["ü"], '["ü"]')],
    ids=["5", "0", "false", "empty-list", "empty-object", "list"],
)
@pytest.mark.parametrize("side", ["current", "baseline"])
def test_a_message_that_is_no_text_is_written_as_json(
    tmp_path, side, message, shown, severity
):
    """In the title and the block of a new finding, and in the line of a resolved one."""
    odd = finding("x", "own", severity, message=message)
    report = _report(tmp_path, **{side: [odd]})

    if side == "current":
        title = f"<summary><code>{html.escape(shown)}</code></summary>\n"
        assert title in report
        assert f"\n**Message:**\n\n    {shown}\n\n</details>\n" in report
    else:
        line = f"- ✅ `{shown}` in `Dockerfile:1` (`own`, `RULE-x`)"
        assert line in _section(report, "Resolved Findings")


def _jmo_diff(tmp_path, before, after):
    """What `jmo diff --format md` writes in a child process, on the folders that two
    scans leave."""
    for name, findings in (("before", before), ("after", after)):
        write_scan(tmp_path / name, findings, {"app": [ran("own")]})
    home = tmp_path / "home"
    home.mkdir()
    done = subprocess.run(
        [*(sys.executable, "-m", "scripts.cli.jmo"), "diff", "before", "after"]
        + ["--format", "md"],
        cwd=tmp_path,
        env={
            **os.environ,
            "PYTHONPATH": str(Path(__file__).resolve().parents[2]),
            "HOME": str(home),
            "USERPROFILE": str(home),
        },
        capture_output=True,
        timeout=50,  # below the 60 s that Windows CI gives a test
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.decode("utf-8")


LONE = "\udcff"  # half of a surrogate pair, which UTF-8 cannot encode


@pytest.mark.parametrize(
    "section,severity,extra,shown",
    [
        pytest.param(
            *("New", "SEVERE", {"message": None}),
            "<summary>(no message)</summary>",
            id="new-null-message",
        ),
        pytest.param(
            *("Resolved", "SEVERE", {"message": None}),
            "- ✅  in `Dockerfile:1` (`own`, `RULE-x`)",
            id="resolved-null-message",
        ),
        pytest.param(
            *("New", "SEVERE", {"location": None}),
            "**File:** `unknown:?`",
            id="new-null-location",
        ),
        pytest.param(
            *("Resolved", "SEVERE", {"location": None}),
            "- ✅ `message of x` in `unknown:?` (`own`, `RULE-x`)",
            id="resolved-null-location",
        ),
        pytest.param(
            *("New", "HIGH", {"remediation": {"fix": LONE, "steps": ["x"]}}),
            "    \\udcff",
            id="lone-surrogate-in-an-object",
        ),
        pytest.param(
            *("New", "HIGH", {"remediation": f"é 🚨{LONE}"}),
            "    é 🚨\\udcff",
            id="lone-surrogate-in-a-text",
        ),
        pytest.param(
            *("New", LONE, {}),
            "### ❓ `\\udcff` (1)",
            id="new-lone-surrogate-as-severity",
        ),
        pytest.param(
            *("Resolved", LONE, {}),
            "### ❓ `\\udcff` (1)",
            id="resolved-lone-surrogate-as-severity",
        ),
    ],
)
def test_no_such_value_ends_jmo_diff(tmp_path, section, severity, extra, shown):
    """The command exits 0, and the finding stands in its list."""
    odd = [finding("x", "own", severity, **extra)]
    before, after = ([], odd) if section == "New" else (odd, [])
    lines = _section(_jmo_diff(tmp_path, before, after), f"{section} Findings")

    assert shown in lines
    assert len([line for line in lines if "`RULE-x`" in line]) == 1


def test_jmo_diff_writes_the_report_of_two_scans(tmp_path):
    """Through the real command: one comparison with each of the four faults of #2038."""
    remediation = {"summary": "Quote it.", "fix": 'rm "$x"', "steps": ["Edit", "Test"]}
    extra = {"remediation": remediation, "risk": {"cwe": ["CWE-89"]}}
    before = [
        *(finding("fell", "own", "CRITICAL"), finding("odd", "own", "HIGH")),
        finding("gone", "own", None),
    ]
    after = [
        *(finding("fell", "own", "LOW"), finding("odd", "own", "SEVERE")),
        enrich_finding_with_compliance(finding("new", "own", "SEVERE", **extra)),
    ]
    report = _jmo_diff(tmp_path, before, after)

    assert "- ❓ **`SEVERE`**: 1\n" in report
    assert "### ❓ `SEVERE` (1)" in _section(report, "New Findings")
    text = 'Quote it.\n\nFix:\nrm "$x"\n\nSteps:\n1. Edit\n2. Test'
    assert f"{_remediation(text)}**Compliance:**\n" in report
    assert "- CWE Top 25 2024: `CWE-89`, Rank #`3`\n" in report
    gone = "- ✅ `message of gone` in `Dockerfile:1` (`own`, `RULE-gone`)"
    resolved = _section(report, "Resolved Findings")
    assert [x for x in resolved if x] == ["### ❓ unknown severity (1)", gone]
    lines = _section(report, "Modified Findings")
    assert [x for x in lines if x.startswith(("### ", "- "))] == [
        "### ✅ Severity Downgraded: CRITICAL → LOW",
        f"- **Severity:** CRITICAL → **LOW**{DOWN}",
        f"- **Priority:** 90.0 → 30.0{DOWN}",
        "### 🔄 Severity Changed: HIGH → `SEVERE`",
        "- **Severity:** HIGH → **`SEVERE`**",
        "- **Priority:** 70.0 → 0.0",
    ]
