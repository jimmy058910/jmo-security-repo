#!/usr/bin/env python3
"""
Trend analysis export functionality.

Supports multiple export formats:
- CSV: For Excel and BI tools
- Prometheus: Time-series metrics
- Grafana: Dashboard JSON
- Dashboard: React dashboard optimized format
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from scripts.core.history_db import SEVERITIES
from scripts.core.trend_analyzer import normalize_insight


def export_to_csv(analysis: dict[str, Any], output_path: Path) -> None:
    """
    Export trend report to CSV for Excel/BI tools.

    Args:
        analysis: Analysis dict from TrendAnalyzer.analyze_trends()
        output_path: Path where CSV file will be written

    CSV Schema:
        Timestamp, Scan ID, CRITICAL, HIGH, MEDIUM, LOW, INFO,
        Total, Security Score, Score Trend, Remediation Rate

    Security Score is the scan's score from 0 to 100, as `jmo trends score`
    shows it: row i holds analysis["security_score"]["historical_scores"][i]
    as given. The cell is empty when the analysis holds no score for the row,
    and in every row when `historical_scores` is not a list or a tuple.
    """
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)

        # Header
        writer.writerow(
            [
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
        )

        # Extract data from analysis dict
        severity_trends = analysis.get("severity_trends", {})
        by_severity = severity_trends.get("by_severity", {})
        timestamps = severity_trends.get("timestamps", [])
        # The scan IDs live in analysis["scans"], not in metadata. Reading
        # metadata["scan_ids"] -- a key nothing emits -- left the "Scan ID"
        # column blank in every CSV this has ever produced.
        scan_ids = [s.get("id", "") for s in analysis.get("scans", [])]

        security_score = analysis.get("security_score", {})
        score_trend = security_score.get("trend", "")
        scores = security_score.get("historical_scores")
        if not isinstance(scores, (list, tuple)):
            scores = []

        improvement = analysis.get("improvement_metrics", {})
        # Resolved findings per step from one scan to the next, as the
        # Prometheus export does. The size of the net change is not it: new
        # findings read as remediation there. A message says that the first and
        # the last scan could not be compared, and then there is no rate.
        resolved = improvement.get("resolved", 0)
        steps = max(len(timestamps) - 1, 1)
        remediation_rate = "" if "message" in improvement else f"{resolved / steps:.2f}"

        # Build timeline data
        critical = by_severity.get("CRITICAL", [])
        high = by_severity.get("HIGH", [])
        medium = by_severity.get("MEDIUM", [])
        low = by_severity.get("LOW", [])
        info = by_severity.get("INFO", [])

        # Ensure all lists have same length
        max_len = max(
            len(critical), len(high), len(medium), len(low), len(info), len(timestamps)
        )

        for i in range(max_len):
            crit_count = critical[i] if i < len(critical) else 0
            high_count = high[i] if i < len(high) else 0
            med_count = medium[i] if i < len(medium) else 0
            low_count = low[i] if i < len(low) else 0
            info_count = info[i] if i < len(info) else 0
            total = crit_count + high_count + med_count + low_count + info_count

            timestamp = timestamps[i] if i < len(timestamps) else ""
            scan_id = scan_ids[i] if i < len(scan_ids) else ""

            scan_score = scores[i] if i < len(scores) else ""

            # Only include trend and remediation rate for latest scan
            is_latest = i == max_len - 1

            writer.writerow(
                [
                    timestamp,
                    scan_id,
                    crit_count,
                    high_count,
                    med_count,
                    low_count,
                    info_count,
                    total,
                    scan_score,
                    score_trend if is_latest else "",
                    remediation_rate if is_latest else "",
                ]
            )


def export_to_prometheus(analysis: dict[str, Any], output_path: Path) -> None:
    """
    Export as Prometheus metrics format.

    Args:
        analysis: Analysis dict from TrendAnalyzer.analyze_trends()
        output_path: Path where Prometheus metrics will be written

    Output Format:
        Prometheus text exposition format with gauge metrics for:
        - Security findings by severity
        - Security score (raw and normalized)
        - Remediation metrics
        - Per-tool findings
    """
    # Extract latest severity counts
    severity_trends = analysis.get("severity_trends", {})
    by_severity = severity_trends.get("by_severity", {})

    if not by_severity:
        # Write empty metrics if no data
        output_path.write_text("# No trend data available\n", encoding="utf-8")
        return

    # Get latest counts (last value in each severity list)
    critical = by_severity.get("CRITICAL", [])
    high = by_severity.get("HIGH", [])
    medium = by_severity.get("MEDIUM", [])
    low = by_severity.get("LOW", [])
    info = by_severity.get("INFO", [])

    latest_critical = critical[-1] if critical else 0
    latest_high = high[-1] if high else 0
    latest_medium = medium[-1] if medium else 0
    latest_low = low[-1] if low else 0
    latest_info = info[-1] if info else 0

    # Extract metrics
    security_score = analysis.get("security_score", {})
    current_score = security_score.get("current_score", 0.0)

    metadata = analysis.get("metadata", {})
    scan_count = metadata.get("scan_count", 0)

    improvement = analysis.get("improvement_metrics", {})
    net_change = improvement.get("net_change", 0)
    resolved = improvement.get("resolved", 0)
    introduced = improvement.get("introduced", 0)
    unchecked = improvement.get("unchecked", 0)
    # Without it, a 0 of the metrics above cannot be told from "not compared".
    trend = improvement.get("trend", "insufficient_data")
    comparable = int(trend != "insufficient_data")

    # Per step from one scan to the next, whatever the days between them
    timestamps = severity_trends.get("timestamps", [])
    steps = max(len(timestamps) - 1, 1)
    remediation_rate = resolved / steps
    introduction_rate = introduced / steps

    metrics = f"""# HELP jmo_security_findings Total security findings by severity
# TYPE jmo_security_findings gauge
jmo_security_findings{{severity="critical"}} {latest_critical}
jmo_security_findings{{severity="high"}} {latest_high}
jmo_security_findings{{severity="medium"}} {latest_medium}
jmo_security_findings{{severity="low"}} {latest_low}
jmo_security_findings{{severity="info"}} {latest_info}

# HELP jmo_security_score Security posture score (0-100)
# TYPE jmo_security_score gauge
jmo_security_score {current_score}

# HELP jmo_remediation_rate Findings resolved per step from one scan to the next, from the first scan to the last
# TYPE jmo_remediation_rate gauge
jmo_remediation_rate {remediation_rate:.2f}

# HELP jmo_introduction_rate Findings introduced per step from one scan to the next, from the first scan to the last
# TYPE jmo_introduction_rate gauge
jmo_introduction_rate {introduction_rate:.2f}

# HELP jmo_net_remediation Change in the number of findings from the first scan to the last, findings not checked counted as still open; below 0 when findings fell
# TYPE jmo_net_remediation gauge
jmo_net_remediation {net_change}

# HELP jmo_findings_unchecked Findings of the first scan not checked in the last
# TYPE jmo_findings_unchecked gauge
jmo_findings_unchecked {unchecked}

# HELP jmo_trend_comparable Whether the first and the last scan were compared (1) or could not be (0)
# TYPE jmo_trend_comparable gauge
jmo_trend_comparable {comparable}

# HELP jmo_scan_count Total scans analyzed
# TYPE jmo_scan_count counter
jmo_scan_count {scan_count}
"""

    # Add per-tool metrics if available
    top_rules = analysis.get("top_rules", [])
    if top_rules:
        metrics += "\n# HELP jmo_rule_findings Findings per rule\n"
        metrics += "# TYPE jmo_rule_findings gauge\n"
        for rule in top_rules[:10]:  # Limit to top 10 rules
            rule_id = rule.get("rule_id", "unknown")
            count = rule.get("count", 0)
            # Sanitize rule ID for Prometheus (replace - and . with _)
            safe_rule = rule_id.replace("-", "_").replace(".", "_")
            metrics += f'jmo_rule_findings{{rule="{safe_rule}"}} {count}\n'

    output_path.write_text(metrics, encoding="utf-8")


def _compared(metric: str) -> list[dict[str, Any]]:
    """The Grafana target for a number of the first-to-last comparison. A window
    that cannot be compared has no value there, and `instant` keeps an older one
    of the dashboard's time range away."""
    expr = f"{metric} and (jmo_trend_comparable == 1)"
    return [{"expr": expr, "instant": True, "refId": "A"}]


def export_to_grafana(analysis: dict[str, Any], output_path: Path) -> None:
    """
    Export as Grafana dashboard JSON.

    Args:
        analysis: Analysis dict from TrendAnalyzer.analyze_trends()
        output_path: Path where Grafana dashboard JSON will be written

    Output:
        Grafana dashboard JSON with panels for:
        - Security score gauge
        - Severity timeline chart
        - Remediation rate stat
        - Net remediation stat
        - Not checked stat
        - Top rules bar gauge
    """
    dashboard = {
        "dashboard": {
            "title": "JMo Security Trends",
            "uid": "jmo-security-trends",
            "tags": ["security", "jmo"],
            "timezone": "utc",
            "schemaVersion": 38,
            "version": 1,
            "panels": [
                {
                    "id": 1,
                    "title": "Security Score",
                    "type": "gauge",
                    "gridPos": {"h": 8, "w": 12, "x": 0, "y": 0},
                    "targets": [{"expr": "jmo_security_score", "refId": "A"}],
                    "options": {
                        "showThresholdLabels": False,
                        "showThresholdMarkers": True,
                    },
                    "fieldConfig": {
                        "defaults": {
                            "min": 0,
                            "max": 100,
                            # The bounds of the grades F, D, C, B and A in
                            # TrendAnalyzer._calculate_security_score.
                            "thresholds": {
                                "mode": "absolute",
                                "steps": [
                                    {"value": 0, "color": "red"},
                                    {"value": 60, "color": "orange"},
                                    {"value": 70, "color": "yellow"},
                                    {"value": 80, "color": "green"},
                                    {"value": 90, "color": "dark-green"},
                                ],
                            },
                        }
                    },
                },
                {
                    "id": 2,
                    "title": "Severity Timeline",
                    "type": "timeseries",
                    "gridPos": {"h": 8, "w": 12, "x": 12, "y": 0},
                    "targets": [
                        {
                            "expr": 'jmo_security_findings{severity="critical"}',
                            "refId": "A",
                            "legendFormat": "CRITICAL",
                        },
                        {
                            "expr": 'jmo_security_findings{severity="high"}',
                            "refId": "B",
                            "legendFormat": "HIGH",
                        },
                        {
                            "expr": 'jmo_security_findings{severity="medium"}',
                            "refId": "C",
                            "legendFormat": "MEDIUM",
                        },
                    ],
                    "fieldConfig": {
                        "defaults": {
                            "custom": {"lineInterpolation": "smooth", "fillOpacity": 10}
                        },
                        "overrides": [
                            {
                                "matcher": {"id": "byName", "options": "CRITICAL"},
                                "properties": [
                                    {
                                        "id": "color",
                                        "value": {
                                            "mode": "fixed",
                                            "fixedColor": "red",
                                        },
                                    }
                                ],
                            },
                            {
                                "matcher": {"id": "byName", "options": "HIGH"},
                                "properties": [
                                    {
                                        "id": "color",
                                        "value": {
                                            "mode": "fixed",
                                            "fixedColor": "orange",
                                        },
                                    }
                                ],
                            },
                        ],
                    },
                },
                {
                    "id": 3,
                    "title": "Remediation Rate",
                    "type": "stat",
                    "gridPos": {"h": 4, "w": 6, "x": 0, "y": 8},
                    "targets": _compared("jmo_remediation_rate"),
                    "options": {
                        "textMode": "value_and_name",
                        "colorMode": "background",
                    },
                    "fieldConfig": {
                        "defaults": {
                            "unit": "findings/scan",
                            "decimals": 2,
                            "noValue": "cannot compare",
                            "thresholds": {
                                "mode": "absolute",
                                "steps": [
                                    {"value": None, "color": "blue"},
                                    {"value": 0, "color": "red"},
                                    {"value": 1, "color": "yellow"},
                                    {"value": 5, "color": "green"},
                                ],
                            },
                        }
                    },
                },
                {
                    "id": 4,
                    "title": "Net Remediation",
                    "type": "stat",
                    "gridPos": {"h": 4, "w": 6, "x": 6, "y": 8},
                    # The gauge is below 0 when findings fell, and that is what
                    # this panel is green for.
                    "targets": _compared("(-jmo_net_remediation)"),
                    "options": {
                        "textMode": "value_and_name",
                        "colorMode": "background",
                    },
                    "fieldConfig": {
                        "defaults": {
                            "unit": "findings",
                            "noValue": "cannot compare",
                            # No blue step for "no value" below these, as the
                            # two others have: a large rise in findings would
                            # be blue too.
                            "thresholds": {
                                "mode": "absolute",
                                "steps": [
                                    {"value": -20, "color": "red"},
                                    {"value": 0, "color": "yellow"},
                                    {"value": 20, "color": "green"},
                                ],
                            },
                        }
                    },
                },
                {
                    "id": 6,
                    "title": "Not Checked",
                    "type": "stat",
                    "gridPos": {"h": 4, "w": 12, "x": 0, "y": 12},
                    "targets": _compared("jmo_findings_unchecked"),
                    "options": {
                        "textMode": "value_and_name",
                        "colorMode": "background",
                    },
                    "fieldConfig": {
                        "defaults": {
                            "unit": "findings",
                            "noValue": "cannot compare",
                            "thresholds": {
                                "mode": "absolute",
                                "steps": [
                                    {"value": None, "color": "blue"},
                                    {"value": 0, "color": "green"},
                                    {"value": 1, "color": "yellow"},
                                ],
                            },
                        }
                    },
                },
                {
                    "id": 5,
                    "title": "Top Rules",
                    "type": "bargauge",
                    "gridPos": {"h": 8, "w": 12, "x": 12, "y": 8},
                    "targets": [
                        {
                            "expr": "jmo_rule_findings",
                            "refId": "A",
                            "legendFormat": "{{rule}}",
                        }
                    ],
                    "options": {"orientation": "horizontal", "displayMode": "gradient"},
                },
            ],
        },
        "overwrite": True,
    }

    output_path.write_text(json.dumps(dashboard, indent=2), encoding="utf-8")


def export_for_dashboard(analysis: dict[str, Any], output_path: Path) -> None:
    """
    Export trend data optimized for React dashboard consumption.

    Args:
        analysis: Analysis dict from TrendAnalyzer.analyze_trends()
        output_path: Path where dashboard JSON will be written

    Output:
        Compact JSON format with:
        - Version metadata
        - Security score
        - Timeline data (severity trends over time)
        - Insights and regressions
        - Remediation metrics
    """
    metadata = analysis.get("metadata", {})
    security_score = analysis.get("security_score", {})
    severity_trends = analysis.get("severity_trends", {})
    insights = analysis.get("insights", [])
    regressions = analysis.get("regressions", [])
    improvement = analysis.get("improvement_metrics", {})

    dashboard_data = {
        "version": "1.0.0",
        "generated_at": metadata.get("analysis_timestamp", ""),
        "security_score": security_score.get("current_score", 0.0),
        "score_trend": security_score.get("trend", ""),
        "score_grade": security_score.get("grade", ""),
        "metadata": {
            "branch": metadata.get("branch", ""),
            "scan_count": metadata.get("scan_count", 0),
            "date_range": metadata.get("date_range", {}),
        },
        "severity_trends": {
            "by_severity": severity_trends.get("by_severity", {}),
            "total": severity_trends.get("total", []),
            "timestamps": severity_trends.get("timestamps", []),
        },
        "insights": [
            {
                "category": i.get("category", ""),
                "severity": i.get("severity", ""),
                "priority": i.get("priority", ""),
                "icon": i.get("icon", ""),
                "message": i.get("message", ""),
                "details": i.get("details", ""),
                "recommended_action": i.get("recommended_action", ""),
            }
            for i in map(normalize_insight, insights)
        ],
        "regressions": [
            {
                "severity": r.get("severity", ""),
                "current_value": r.get("current_count", 0),
                "previous_value": r.get("previous_count", 0),
            }
            for r in regressions
        ],
        "improvement_metrics": {
            "trend": improvement.get("trend", "insufficient_data"),
            **{k: improvement[k] for k in ("message", "counted") if k in improvement},
            "net_change": improvement.get("net_change", 0),
            "resolved": improvement.get("resolved", 0),
            "introduced": improvement.get("introduced", 0),
            "unchecked": improvement.get("unchecked", 0),
            "unchecked_reasons": improvement.get("unchecked_reasons", []),
            "percent_change": improvement.get("percentage_change", 0.0),
            "by_severity": {
                severity: improvement.get(f"{severity.lower()}_change", 0)
                for severity in SEVERITIES
            },
        },
        "top_rules": analysis.get("top_rules", [])[:10],  # Top 10 rules
    }

    output_path.write_text(
        json.dumps(dashboard_data, indent=2, default=str), encoding="utf-8"
    )
