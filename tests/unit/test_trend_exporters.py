#!/usr/bin/env python3
"""
Tests for trend analysis exporters.

Phase 5: Export & Integration testing (25 tests total)
"""

from __future__ import annotations

import ast
import contextlib
import csv
import io
import json
import re
from pathlib import Path

import pytest

from scripts.cli.trend_formatters import format_html_report
from scripts.core.trend_analyzer import TrendAnalyzer, validate_trend_significance
from scripts.core.trend_exporters import (
    export_for_dashboard,
    export_to_csv,
    export_to_grafana,
    export_to_prometheus,
)

# ============================================================================
# Test Fixtures
# ============================================================================


@pytest.fixture
def sample_analysis():
    """Sample trend analysis data for testing exporters."""
    return {
        "metadata": {
            "branch": "main",
            "scan_count": 10,
            "scan_ids": [f"scan-{i}" for i in range(1, 11)],
            "date_range": {
                "start": "2025-01-01T00:00:00Z",
                "end": "2025-01-10T00:00:00Z",
            },
            "analysis_timestamp": "2025-01-10T12:00:00Z",
        },
        "scans": [],
        "severity_trends": {
            "by_severity": {
                "CRITICAL": [10, 9, 8, 7, 6, 5, 4, 3, 2, 1],
                "HIGH": [20, 18, 16, 14, 12, 10, 9, 8, 7, 6],
                "MEDIUM": [30, 28, 26, 24, 22, 20, 19, 18, 17, 16],
                "LOW": [20] * 10,
                "INFO": [15] * 10,
            },
            "total": [95, 88, 81, 74, 67, 60, 57, 54, 51, 48],
            "timestamps": [f"2025-01-{i:02d}T00:00:00Z" for i in range(1, 11)],
        },
        "improvement_metrics": {
            "net_change": -47,
            "resolved": 65,
            "introduced": 18,
            # Five different numbers, none of them 0, so that a swapped or a
            # missing one shows.
            "percentage_change": -49.5,
            "critical_change": -9,
            "high_change": -14,
            "medium_change": -13,
            "low_change": 2,
            "info_change": 1,
        },
        "security_score": {
            "current_score": 85.0,
            "grade": "B",
            "trend": "improving",
            "historical_scores": [68, 70, 72, 75, 78, 80, 82, 83, 84, 85],
        },
        "regressions": [
            {
                "scan_id": "scan-4",
                "timestamp": "2025-01-04T00:00:00Z",
                "severity": "HIGH",
                "previous_count": 10,
                "current_count": 15,
                "increase": 5,
            },
        ],
        "insights": [
            {
                "category": "security_posture",
                "severity": "INFO",
                "priority": "HIGH",
                "icon": "✅",
                "message": "Security posture improving",
                "details": "CRITICAL findings reduced by 90%",
                "recommended_action": "Continue current remediation efforts",
            },
        ],
        "top_rules": [
            {"count": 25, "severity": "HIGH", "rule_id": "semgrep-hardcoded-secret"},
            {"count": 20, "severity": "MEDIUM", "rule_id": "bandit-B101"},
            {"count": 15, "severity": "LOW", "rule_id": "trivy-CVE-2024-1234"},
        ],
    }


@pytest.fixture
def empty_analysis():
    """Empty analysis data for edge case testing."""
    return {
        "metadata": {"branch": "main", "scan_count": 0},
        "severity_trends": {},
        "improvement_metrics": {},
        "security_score": {},
        "regressions": [],
        "insights": [],
        "top_rules": [],
    }


# ============================================================================
# CSV Export Tests (5 tests)
# ============================================================================


def test_export_to_csv(sample_analysis, tmp_path):
    """Test CSV export creates valid file."""
    output_path = tmp_path / "trends.csv"
    export_to_csv(sample_analysis, output_path)

    assert output_path.exists()
    assert output_path.stat().st_size > 0


def test_csv_format_valid(sample_analysis, tmp_path):
    """Test CSV format is valid and parseable."""
    output_path = tmp_path / "trends.csv"
    export_to_csv(sample_analysis, output_path)

    with open(output_path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        rows = list(reader)

    # Check header
    assert rows[0] == [
        "Timestamp",
        "Scan ID",
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "INFO",
        "Total",
        "Security Score",
        "Score Trend",
        "Remediation Rate",
    ]

    # Check data rows
    assert len(rows) == 11  # Header + 10 scans


def test_csv_excel_compatible(sample_analysis, tmp_path):
    """Test CSV is compatible with Excel (no special chars that break parsing)."""
    output_path = tmp_path / "trends.csv"
    export_to_csv(sample_analysis, output_path)

    with open(output_path, newline="", encoding="utf-8") as f:
        content = f.read()

    # Should not contain problematic characters
    assert "\x00" not in content  # Null bytes
    assert content.count(",") > 0  # Has comma separators


def test_csv_unicode_handling(tmp_path):
    """Test CSV handles unicode characters in data.

    The scan ID comes from analysis["scans"], not metadata["scan_ids"].
    This fixture used to supply the latter -- a key TrendAnalyzer has never
    emitted -- so it asserted that a value reached the CSV by a route no
    real payload can take, while every real export left the column blank
    (#918).
    """
    analysis = {
        "metadata": {
            "branch": "main",
            "analysis_timestamp": "2025-01-01T00:00:00Z",
        },
        "scans": [{"id": "scan-émoji-🔥"}],
        "severity_trends": {
            "by_severity": {
                "CRITICAL": [1],
                "HIGH": [2],
                "MEDIUM": [3],
                "LOW": [4],
                "INFO": [5],
            },
            "timestamps": ["2025-01-01T00:00:00Z"],
        },
        "security_score": {"trend": "improving"},
        "improvement_metrics": {"net_change": -5},
    }

    output_path = tmp_path / "trends.csv"
    export_to_csv(analysis, output_path)

    assert output_path.exists()
    content = output_path.read_text(encoding="utf-8")
    assert "scan-émoji-🔥" in content
    # This analysis holds no score, and the export makes up none.
    (row,) = csv.DictReader(io.StringIO(content))
    assert row["Security Score"] == ""


@pytest.mark.parametrize(
    ("scores", "column"),
    [
        ([82.5549, 97], ["82.5549", "97", ""]),
        ((82.5549, 97), ["82.5549", "97", ""]),
        ("97", ["", "", ""]),
        (97, ["", "", ""]),
        (None, ["", "", ""]),
        ({0: 97}, ["", "", ""]),
        ([82.5, 97], ["82.5", "97", ""]),
    ],
    ids=["list", "tuple", "text", "number", "none", "mapping", "one decimal"],
)
def test_csv_writes_each_score_as_given(scores, column, tmp_path):
    """A caller's own analysis: no rounding, and no score where it has none."""
    analysis = {
        "severity_trends": {"by_severity": {"CRITICAL": [1, 1, 1]}},
        "security_score": {"historical_scores": scores},
    }

    output_path = tmp_path / "trends.csv"
    export_to_csv(analysis, output_path)

    with open(output_path, newline="", encoding="utf-8") as f:
        assert [row["Security Score"] for row in csv.DictReader(f)] == column


def test_csv_empty_report(empty_analysis, tmp_path):
    """Test CSV export handles empty analysis gracefully."""
    output_path = tmp_path / "trends.csv"
    export_to_csv(empty_analysis, output_path)

    assert output_path.exists()

    with open(output_path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        rows = list(reader)

    # Should still have header
    assert len(rows) >= 1
    assert "Timestamp" in rows[0]


# ============================================================================
# Prometheus Export Tests (5 tests)
# ============================================================================


def test_export_to_prometheus(sample_analysis, tmp_path):
    """Test Prometheus export creates valid file."""
    output_path = tmp_path / "metrics.prom"
    export_to_prometheus(sample_analysis, output_path)

    assert output_path.exists()
    assert output_path.stat().st_size > 0


def test_prometheus_format_valid(sample_analysis, tmp_path):
    """Test Prometheus format follows text exposition format."""
    output_path = tmp_path / "metrics.prom"
    export_to_prometheus(sample_analysis, output_path)

    content = output_path.read_text()

    # Check for required Prometheus format elements
    assert "# HELP jmo_security_findings" in content
    assert "# TYPE jmo_security_findings gauge" in content
    assert 'jmo_security_findings{severity="critical"}' in content
    assert "# HELP jmo_security_score" in content
    assert "# TYPE jmo_security_score gauge" in content


def test_prometheus_metric_names(sample_analysis, tmp_path):
    """Test all expected Prometheus metrics are present."""
    output_path = tmp_path / "metrics.prom"
    export_to_prometheus(sample_analysis, output_path)

    content = output_path.read_text()

    expected_metrics = [
        "jmo_security_findings",
        "jmo_security_score",
        "jmo_remediation_rate",
        "jmo_introduction_rate",
        "jmo_net_remediation",
        "jmo_scan_count",
    ]

    for metric in expected_metrics:
        assert metric in content, f"Missing metric: {metric}"


def test_prometheus_tool_metrics(sample_analysis, tmp_path):
    """Test per-tool metrics are generated correctly."""
    output_path = tmp_path / "metrics.prom"
    export_to_prometheus(sample_analysis, output_path)

    content = output_path.read_text()

    # Should include top rules as metrics
    assert "jmo_rule_findings" in content
    assert 'rule="semgrep_hardcoded_secret"' in content  # Sanitized name
    assert "25" in content  # Count for top rule


def test_prometheus_empty_tools(empty_analysis, tmp_path):
    """Test Prometheus export handles empty data gracefully."""
    output_path = tmp_path / "metrics.prom"
    export_to_prometheus(empty_analysis, output_path)

    assert output_path.exists()
    content = output_path.read_text()

    # Should have "no data" message
    assert "No trend data available" in content


# ============================================================================
# Grafana Export Tests (5 tests)
# ============================================================================


def test_export_to_grafana(sample_analysis, tmp_path):
    """Test Grafana export creates valid file."""
    output_path = tmp_path / "dashboard.json"
    export_to_grafana(sample_analysis, output_path)

    assert output_path.exists()
    assert output_path.stat().st_size > 0


def test_grafana_dashboard_structure(sample_analysis, tmp_path):
    """Test Grafana dashboard has correct JSON structure."""
    output_path = tmp_path / "dashboard.json"
    export_to_grafana(sample_analysis, output_path)

    with open(output_path, encoding="utf-8") as f:
        dashboard = json.load(f)

    assert "dashboard" in dashboard
    assert "panels" in dashboard["dashboard"]
    assert isinstance(dashboard["dashboard"]["panels"], list)

    # Grafana keys a dashboard by uid on import; a drifted uid silently creates a
    # second dashboard instead of updating this one.
    assert dashboard["dashboard"]["uid"] == "jmo-security-trends"

    # export_to_grafana documents exactly six panels; pin the count so the
    # per-panel loop below cannot go vacuous on an empty list.
    panels = dashboard["dashboard"]["panels"]
    assert len(panels) == 6, [p.get("title") for p in panels]

    # Every panel must be independently renderable: a unique id (Grafana
    # discards duplicates on import), a title, a layout box and a query.
    panel_ids = [p["id"] for p in panels]
    assert len(panel_ids) == len(set(panel_ids)), f"duplicate panel ids: {panel_ids}"
    for panel in panels:
        assert panel["title"], f"panel {panel['id']} has no title"
        assert set(panel["gridPos"]) == {"h", "w", "x", "y"}, panel["gridPos"]
        assert panel["targets"], f"panel {panel['id']} has no query targets"


def test_grafana_panel_configuration(sample_analysis, tmp_path):
    """Test Grafana panels are configured correctly."""
    output_path = tmp_path / "dashboard.json"
    export_to_grafana(sample_analysis, output_path)

    with open(output_path, encoding="utf-8") as f:
        dashboard = json.load(f)

    panels = dashboard["dashboard"]["panels"]

    # Check for expected panel types
    panel_types = [p["type"] for p in panels]
    assert "gauge" in panel_types  # Security score gauge
    assert "timeseries" in panel_types  # Severity timeline
    assert "stat" in panel_types  # Remediation/net stats
    assert "bargauge" in panel_types  # Top rules


def test_grafana_threshold_configuration(sample_analysis, tmp_path):
    """Test Grafana thresholds are configured properly."""
    output_path = tmp_path / "dashboard.json"
    export_to_grafana(sample_analysis, output_path)

    with open(output_path, encoding="utf-8") as f:
        dashboard = json.load(f)

    # Find security score gauge panel
    gauge_panels = [p for p in dashboard["dashboard"]["panels"] if p["type"] == "gauge"]
    assert len(gauge_panels) > 0

    gauge = gauge_panels[0]
    thresholds = gauge["fieldConfig"]["defaults"]["thresholds"]["steps"]

    # Should have color-coded thresholds
    assert len(thresholds) == 5
    assert any(t["color"] == "red" for t in thresholds)
    assert any(t["color"] == "green" for t in thresholds)


def test_grafana_gauge_has_the_scale_and_the_grades_of_the_score(
    sample_analysis, tmp_path
):
    """The score goes from 0 to 100. The gauge ended at 10 and was dark green from 9 on,
    so a score of 9, which is an F, looked like the best there is (#2039)."""
    output_path = tmp_path / "dashboard.json"
    export_to_grafana(sample_analysis, output_path)
    panels = json.loads(output_path.read_text(encoding="utf-8"))["dashboard"]["panels"]
    (gauge,) = [panel for panel in panels if panel["title"] == "Security Score"]
    defaults = gauge["fieldConfig"]["defaults"]

    def scored(points: int) -> dict:
        """What the analyzer makes of a scan that loses the points to 100."""
        scan = {"critical_count": 0, "high_count": 0, "medium_count": 100 - points}
        return TrendAnalyzer(tmp_path / "none.db")._calculate_security_score([scan])

    assert scored(100)["current_score"] == defaults["max"] == 100
    assert scored(0)["current_score"] == defaults["min"] == 0

    steps = defaults["thresholds"]["steps"]
    # The same grade on both sides of a bound would be a step that says nothing.
    sides = [
        (scored(step["value"] - 1)["grade"], scored(step["value"])["grade"])
        for step in steps[1:]
    ]
    assert sides == [("F", "D"), ("D", "C"), ("C", "B"), ("B", "A")]
    assert [step["color"] for step in steps] == [
        "red",
        "orange",
        "yellow",
        "green",
        "dark-green",
    ]
    assert steps[0]["value"] == 0


def test_grafana_json_valid(sample_analysis, tmp_path):
    """Test Grafana dashboard is valid JSON."""
    output_path = tmp_path / "dashboard.json"
    export_to_grafana(sample_analysis, output_path)

    with open(output_path, encoding="utf-8") as f:
        dashboard = json.load(f)  # Should not raise

    # Verify basic structure
    assert dashboard["dashboard"]["title"] == "JMo Security Trends"
    assert dashboard["dashboard"]["uid"] == "jmo-security-trends"
    assert "security" in dashboard["dashboard"]["tags"]


# ============================================================================
# Dashboard Export Tests (5 tests)
# ============================================================================


def test_export_for_dashboard(sample_analysis, tmp_path):
    """Test dashboard export creates valid file."""
    output_path = tmp_path / "dashboard-data.json"
    export_for_dashboard(sample_analysis, output_path)

    assert output_path.exists()
    assert output_path.stat().st_size > 0


def test_dashboard_json_schema(sample_analysis, tmp_path):
    """Test dashboard JSON has expected schema."""
    output_path = tmp_path / "dashboard-data.json"
    export_for_dashboard(sample_analysis, output_path)

    with open(output_path, encoding="utf-8") as f:
        data = json.load(f)

    # Check required fields
    assert "version" in data
    assert "generated_at" in data
    assert "security_score" in data
    assert "score_trend" in data
    assert "metadata" in data
    assert "severity_trends" in data
    assert "insights" in data
    assert "regressions" in data
    assert "improvement_metrics" in data


def test_dashboard_statistical_data(sample_analysis, tmp_path):
    """Test dashboard includes statistical data."""
    output_path = tmp_path / "dashboard-data.json"
    export_for_dashboard(sample_analysis, output_path)

    with open(output_path, encoding="utf-8") as f:
        data = json.load(f)

    # Check severity trends structure
    severity_trends = data["severity_trends"]
    assert "by_severity" in severity_trends
    assert "total" in severity_trends
    assert "timestamps" in severity_trends

    # Check improvement metrics
    improvement = data["improvement_metrics"]
    assert "net_change" in improvement
    assert "resolved" in improvement
    assert "introduced" in improvement
    assert improvement["percent_change"] == -49.5
    assert improvement["by_severity"] == {
        "CRITICAL": -9,
        "HIGH": -14,
        "MEDIUM": -13,
        "LOW": 2,
        "INFO": 1,
    }

    assert data["regressions"] == [
        {"severity": "HIGH", "current_value": 15, "previous_value": 10}
    ]


def test_dashboard_export_accepts_the_shape_the_analyzer_emits(
    sample_analysis, tmp_path
) -> None:
    """`_generate_insights` returns list[str], and always has.

    Every fixture in this file declared seven-key dicts instead, and
    `test_dashboard_insight_structure` asserted all seven -- certifying a
    contract nothing implements. `export_for_dashboard` and
    `format_html_report` were the two consumers that read the structure, so
    both raised `AttributeError: 'str' object has no attribute 'get'` on
    every real payload, and `jmo trends analyze --export-html` had never
    once produced a file. See #910.
    """
    analysis = dict(sample_analysis)
    analysis["insights"] = [
        "✅ Security posture is IMPROVING: 12 fewer findings (30.0% reduction)",
        "⚠️  CRITICAL findings increased by 2",
    ]

    output_path = tmp_path / "dashboard-data.json"
    export_for_dashboard(analysis, output_path)

    with open(output_path, encoding="utf-8") as f:
        data = json.load(f)

    assert len(data["insights"]) == 2
    assert data["insights"][0]["message"].startswith("✅ Security posture")
    # The keys the dashboard reads are present, just empty where a plain
    # string carries no value for them.
    assert set(data["insights"][0]) >= {"message", "priority", "icon"}


def test_html_report_accepts_the_shape_the_analyzer_emits(sample_analysis) -> None:
    """The same mismatch, on the only path a CLI flag can reach (#910)."""
    analysis = dict(sample_analysis)
    analysis["insights"] = ["✅ posture improving", "⚠️  regressions found"]

    html = format_html_report(analysis)

    assert "posture improving" in html
    assert "regressions found" in html


def test_dashboard_insight_structure(sample_analysis, tmp_path):
    """Test dashboard insights are structured correctly.

    Was asserting against `sample_analysis`'s hand-built seven-key-dict
    insights fixture -- a shape `TrendAnalyzer._generate_insights` never
    emits (it returns `list[str]`, and always has: `trend_analyzer.py:552`).
    `test_dashboard_export_accepts_the_shape_the_analyzer_emits` above already
    proves the real `list[str]` shape survives export; this test now checks
    the complementary half of the same contract: `export_for_dashboard`
    always emits all seven keys in its output regardless of input shape (each
    is `i.get(key, "")` with an explicit default), but for a plain-string
    insight only `message` carries real content -- the other six are
    genuinely empty, not merely differently-valued, because a bare string has
    no category/severity/priority/icon/details/recommended_action to give.
    See #916 and #910.
    """
    analysis = dict(sample_analysis)
    analysis["insights"] = ["✅ Security posture is IMPROVING: 12 fewer findings"]

    output_path = tmp_path / "dashboard-data.json"
    export_for_dashboard(analysis, output_path)

    with open(output_path, encoding="utf-8") as f:
        data = json.load(f)

    insights = data["insights"]
    assert len(insights) > 0

    # Check first insight structure
    insight = insights[0]
    assert "category" in insight
    assert "severity" in insight
    assert "priority" in insight
    assert "icon" in insight
    assert "message" in insight
    assert "details" in insight
    assert "recommended_action" in insight

    # The values, not just the keys: a plain string only fills `message`.
    assert insight["message"] == "✅ Security posture is IMPROVING: 12 fewer findings"
    assert insight["category"] == ""
    assert insight["severity"] == ""
    assert insight["priority"] == ""
    assert insight["icon"] == ""
    assert insight["details"] == ""
    assert insight["recommended_action"] == ""


def test_dashboard_normalization_included(sample_analysis, tmp_path):
    """Test dashboard includes metadata and normalization."""
    output_path = tmp_path / "dashboard-data.json"
    export_for_dashboard(sample_analysis, output_path)

    with open(output_path, encoding="utf-8") as f:
        data = json.load(f)

    # Check metadata
    metadata = data["metadata"]
    assert "branch" in metadata
    assert "scan_count" in metadata
    assert "date_range" in metadata

    # Check score data
    assert data["security_score"] == 85.0
    assert data["score_trend"] == "improving"
    assert data["score_grade"] == "B"


# ============================================================================
# Integration Tests (5 tests)
# ============================================================================


def test_multi_format_export(sample_analysis, tmp_path):
    """Test exporting to all formats from same analysis."""
    csv_path = tmp_path / "trends.csv"
    prom_path = tmp_path / "metrics.prom"
    grafana_path = tmp_path / "dashboard.json"
    dashboard_path = tmp_path / "dashboard-data.json"

    export_to_csv(sample_analysis, csv_path)
    export_to_prometheus(sample_analysis, prom_path)
    export_to_grafana(sample_analysis, grafana_path)
    export_for_dashboard(sample_analysis, dashboard_path)

    assert csv_path.exists()
    assert prom_path.exists()
    assert grafana_path.exists()
    assert dashboard_path.exists()

    # Verify all files have content
    assert csv_path.stat().st_size > 100
    assert prom_path.stat().st_size > 100
    assert grafana_path.stat().st_size > 100
    assert dashboard_path.stat().st_size > 100


def test_csv_import_to_excel(sample_analysis, tmp_path):
    """Test CSV can be read back and parsed (Excel compatibility)."""
    output_path = tmp_path / "trends.csv"
    export_to_csv(sample_analysis, output_path)

    # Read back CSV
    with open(output_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    # Verify data integrity
    assert len(rows) == 10
    assert rows[0]["Timestamp"].startswith("2025-01-")
    assert int(rows[0]["CRITICAL"]) == 10
    assert int(rows[-1]["CRITICAL"]) == 1
    scores = sample_analysis["security_score"]["historical_scores"]
    assert [row["Security Score"] for row in rows] == [str(s) for s in scores]


def test_prometheus_scraping_compatible(sample_analysis, tmp_path):
    """Test Prometheus metrics file format is scrape-compatible."""
    output_path = tmp_path / "metrics.prom"
    export_to_prometheus(sample_analysis, output_path)

    content = output_path.read_text()

    # Verify Prometheus text format requirements
    lines = content.strip().split("\n")

    # Should have HELP and TYPE lines
    help_lines = [line for line in lines if line.startswith("# HELP")]
    type_lines = [line for line in lines if line.startswith("# TYPE")]

    # A scraper rejects a family it has no TYPE for, and the family names are the
    # exporter's public contract with every downstream dashboard and alert rule.
    # "At least one of each" cannot see a dropped or renamed declaration.
    help_names = [line.split()[2] for line in help_lines]
    type_names = [line.split()[2] for line in type_lines]

    assert help_names == type_names, f"HELP/TYPE disagree: {help_names} vs {type_names}"
    assert set(help_names) == {
        "jmo_security_findings",
        "jmo_security_score",
        "jmo_remediation_rate",
        "jmo_introduction_rate",
        "jmo_net_remediation",
        "jmo_findings_unchecked",
        "jmo_trend_comparable",
        "jmo_scan_count",
        "jmo_rule_findings",
    }
    # Every declared type must be one Prometheus understands.
    declared_types = {line.split()[3] for line in type_lines}
    assert declared_types <= {
        "counter",
        "gauge",
        "histogram",
        "summary",
    }, declared_types

    # Metric lines should not have # prefix
    metric_lines = [line for line in lines if not line.startswith("#") and line.strip()]
    assert len(metric_lines) > 0

    # Each metric line should have format: metric_name{labels} value
    for line in metric_lines:
        assert " " in line  # Space between metric and value
        parts = line.split()
        assert len(parts) >= 2  # metric + value


def test_dashboard_data_consumption(sample_analysis, tmp_path):
    """Test dashboard JSON can be consumed by frontend."""
    output_path = tmp_path / "dashboard-data.json"
    export_for_dashboard(sample_analysis, output_path)

    # Simulate frontend consumption
    with open(output_path, encoding="utf-8") as f:
        data = json.load(f)

    # Frontend would need these fields
    assert data["version"] == "1.0.0"
    assert isinstance(data["security_score"], (int, float))
    assert isinstance(data["insights"], list)

    # The frontend draws one line per severity. A dict that is merely a dict
    # carries no series at all, so pin which series must be there.
    by_severity = data["severity_trends"]["by_severity"]
    assert set(by_severity) == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

    # Should have usable timestamps
    timestamps = data["severity_trends"]["timestamps"]
    assert len(timestamps) > 0
    assert "T" in timestamps[0]  # ISO format

    # Every series is plotted against that shared axis, so a series of a
    # different length renders misaligned rather than failing loudly.
    for severity, series in by_severity.items():
        assert len(series) == len(timestamps), (
            f"{severity} has {len(series)} points for {len(timestamps)} timestamps"
        )


def test_all_exports_handle_empty_data(empty_analysis, tmp_path):
    """Test all exporters handle empty analysis gracefully."""
    csv_path = tmp_path / "trends.csv"
    prom_path = tmp_path / "metrics.prom"
    grafana_path = tmp_path / "dashboard.json"
    dashboard_path = tmp_path / "dashboard-data.json"

    # Should not crash on empty data
    export_to_csv(empty_analysis, csv_path)
    export_to_prometheus(empty_analysis, prom_path)
    export_to_grafana(empty_analysis, grafana_path)
    export_for_dashboard(empty_analysis, dashboard_path)

    # All files should exist (even if minimal)
    assert csv_path.exists()
    assert prom_path.exists()
    assert grafana_path.exists()
    assert dashboard_path.exists()


# ============================================================================
# The examples of docs/API_REFERENCE.md
# ============================================================================


def _blocks(heading: str, start: str) -> list[str]:
    """The Python blocks of one section that start with these characters."""
    docs = Path(__file__).resolve().parents[2] / "docs"
    text = (docs / "API_REFERENCE.md").read_text(encoding="utf-8")
    section = text.partition(f"\n{heading}\n")[2]
    section = re.split(r"^(?:#{2,4} |---$)", section, maxsplit=1, flags=re.MULTILINE)[0]
    blocks = re.findall(r"^```python\n(.*?)^```$", section, re.MULTILINE | re.DOTALL)
    return [block for block in blocks if block.startswith(start)]


def _printed(example: str) -> list[str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(
            compile(example, "docs/API_REFERENCE.md", "exec"), {"__name__": "__main__"}
        )
    return out.getvalue().splitlines()


@pytest.mark.parametrize(
    "heading", ["#### `mann_kendall_test()`", "#### `validate_trend_significance()`"]
)
def test_the_trend_test_examples_print_what_their_comments_say(heading):
    """The second called the function with `tau` and `p_value`, which it does not take,
    and read a `strength` that it does not return (#2039)."""
    (example,) = _blocks(heading, "from scripts.")
    said = re.findall(r"^print\(.*\) +# (.*)$", example, re.MULTILINE)
    printed = [line.rpartition(": ")[2] for line in _printed(example)]
    assert len(said) == len(printed) >= 4
    for comment, value in zip(said, printed, strict=True):
        if re.fullmatch(r"-?[\d.]+", comment):
            assert float(value) == float(comment)
        else:
            assert value == comment.strip('"')


def test_the_guide_shows_what_validate_trend_significance_returns():
    """A second block showed another shape, with a `strength` (#2039)."""
    (shown,) = _blocks("#### `validate_trend_significance()`", "{")
    # `{...}` stands for an entry that is left out.
    entry = ast.literal_eval(shown.replace("{...}", "None"))["CRITICAL"]
    returned = validate_trend_significance({"CRITICAL": [3, 2, 1]})["CRITICAL"]
    assert set(entry) == set(returned)


def test_the_statistical_validation_example_runs():
    (example,) = _blocks("### Example 4: Statistical Validation", "from scripts.")
    imported = example.partition("\n")[0].partition(" import ")[2].split(", ")
    assert [name for name in imported if example.count(name) == 1] == [], "unused"
    assert _printed(example) == [
        "Metric: API Security Score",
        "  Trend: increasing",
        "  Kendall's Tau: 1.000",
        "  p-value: 0.0001",
        "  Significant: True",
        "  Confidence: high",
    ]
