#!/usr/bin/env python3
"""
Trend Analysis Engine for JMo Security.

This module provides advanced trend analysis capabilities including:
- Statistical validation (Mann-Kendall test)
- Regression detection with confidence scoring
- Security posture scoring
- Automated insight generation

Phase 1-2 Implementation: Core analyzer + statistical validation
"""

from __future__ import annotations

import logging
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scripts.core.history_db import (
    DEFAULT_DB_PATH,
    compute_window_change,
    get_connection,
    get_scan_by_id,
    list_scans,
    read_top_rules,
)

logger = logging.getLogger(__name__)

#: Window used when neither --days nor --last is given.
DEFAULT_WINDOW_DAYS = 30

#: Above this many scans in one window, warn rather than silently truncate.
LARGE_RESULT_WARN_THRESHOLD = 1000


def normalize_insight(insight: Any) -> dict[str, Any]:
    """Render one insight as a mapping, whatever shape it arrived in.

    ``TrendAnalyzer._generate_insights`` returns ``list[str]`` and always
    has. Two consumers -- the HTML report and the dashboard export --
    read ``insight.get(...)`` and so raised ``AttributeError`` on every
    real payload. Both are routed through here rather than each growing
    its own isinstance check.

    A mapping is passed through untouched, so a caller that does supply
    structured insights keeps its fields.
    """
    if isinstance(insight, dict):
        return insight
    return {"message": str(insight)}


def _describe_filters(
    branch: str | None,
    days: int | None,
    scan_ids: list[str] | None,
    last_n: int | None,
    all_time: bool,
) -> str:
    """Render the filters that were actually applied, for an empty result.

    "No scans found" is unactionable when the user set none of the filters
    that excluded everything -- which is the case for the default invocation,
    where an implicit branch and an implicit window do all the work.
    """
    if scan_ids:
        return f"{len(scan_ids)} explicit scan id(s)"
    parts = [f"branch={branch!r}" if branch else "all branches"]
    if last_n is not None:
        parts.append(f"last {last_n} scans")
    elif all_time:
        parts.append("all time")
    else:
        parts.append(f"last {days if days is not None else DEFAULT_WINDOW_DAYS} days")
    return ", ".join(parts)


# ============================================================================
# Phase 1: Core Trend Analyzer
# ============================================================================


class TrendAnalyzer:
    """
    Core trend analysis engine.

    Provides:
    - Severity trend calculation
    - Improvement metrics
    - Top rules analysis
    - Regression detection
    - Security posture scoring
    """

    def __init__(self, db_path: Path = DEFAULT_DB_PATH):
        """
        Initialize trend analyzer.

        Args:
            db_path: Path to SQLite history database
        """
        self.db_path = db_path
        self.conn: sqlite3.Connection | None = None

    def __enter__(self):
        """Context manager entry.

        Read-only: nothing in this class executes a write or commits, and a
        writable connection sets `journal_mode`, which is persistent -- so
        merely analysing trends rewrote the database header and changed the
        file's checksum (#894). `jmo trends` reached here even after its own
        connection was made read-only, because this is a second one.

        Conditional on the file existing so a caller that does not pre-check
        still gets today's behaviour: a read-only connection cannot create a
        database, and every `jmo trends` command checks first.
        """
        self.conn = get_connection(self.db_path, read_only=Path(self.db_path).exists())
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        if self.conn:
            self.conn.close()

    def analyze_trends(
        self,
        branch: str | None = None,
        days: int | None = None,
        scan_ids: list[str] | None = None,
        last_n: int | None = None,
        all_time: bool = False,
    ) -> dict[str, Any]:
        """
        Analyze security trends over time.

        Args:
            branch: Git branch to analyze. None (the default) analyses every
                branch. A branch filter cannot match a scan whose branch is
                stored NULL, so defaulting to a branch name hides every scan
                whose target repository could not be determined.
            days: Number of days to analyze
            scan_ids: Specific scan IDs to analyze
            last_n: Last N scans to analyze
            all_time: Analyze every scan, however old. It takes no days, scan_ids
                or last_n beside it. With none of the four, the window is the last
                DEFAULT_WINDOW_DAYS days.

        Returns:
            Dictionary with comprehensive trend analysis:
            {
                "metadata": {...},
                "scans": [...],
                "severity_trends": {...},
                "improvement_metrics": {...},
                "top_rules": [...],
                "regressions": [...],
                "insights": [...]
            }
        """
        if not self.conn:
            raise RuntimeError("TrendAnalyzer not initialized. Use context manager.")

        # 1. Get scans based on filters
        scans = self._get_scans(branch, days, scan_ids, last_n, all_time)

        if not scans:
            return {
                "metadata": {
                    "branch": branch,
                    "scan_count": 0,
                    "status": "no_data",
                    "message": (
                        f"No scans found for the specified criteria "
                        f"({_describe_filters(branch, days, scan_ids, last_n, all_time)})"
                    ),
                    "filters": {
                        "branch": branch,
                        "days": days,
                        "last_n": last_n,
                        "scan_ids": scan_ids,
                    },
                },
                "scans": [],
            }

        # 2. Calculate severity trends
        severity_trends = self._calculate_severity_trends(scans)

        # 3. Compute improvement metrics
        improvement_metrics = self._compute_improvement_metrics(scans)

        # 4. Get top rules
        top_rules = self._get_top_rules(scans)

        # 5. Detect regressions
        regressions = self._detect_regressions(scans)

        # 6. Generate automated insights
        insights = self._generate_insights(
            scans, severity_trends, improvement_metrics, regressions
        )

        # 7. Calculate security posture score
        security_score = self._calculate_security_score(scans)

        # With explicit scan IDs the branch filter is not applied, so echoing
        # the requested branch back would describe data that was never filtered
        # by it. Report the branches the selected scans actually carry.
        if scan_ids:
            observed = sorted(
                {s.get("branch") for s in scans}, key=lambda b: (b is None, b)
            )
            reported_branch = observed[0] if len(observed) == 1 else observed
        else:
            reported_branch = branch

        return {
            "metadata": {
                "branch": reported_branch,
                "scan_count": len(scans),
                "date_range": {
                    "start": scans[0]["timestamp_iso"],
                    "end": scans[-1]["timestamp_iso"],
                },
                "analysis_timestamp": datetime.now(UTC).isoformat(),
            },
            "scans": [
                {
                    "id": s["id"],
                    "timestamp": s["timestamp_iso"],
                    "total_findings": s["total_findings"],
                    "critical_count": s["critical_count"],
                    "high_count": s["high_count"],
                    "medium_count": s["medium_count"],
                    "low_count": s["low_count"],
                    "info_count": s["info_count"],
                }
                for s in scans
            ],
            "severity_trends": severity_trends,
            "improvement_metrics": improvement_metrics,
            "top_rules": top_rules,
            "regressions": regressions,
            "insights": insights,
            "security_score": security_score,
        }

    def _get_scans(
        self,
        branch: str | None,
        days: int | None,
        scan_ids: list[str] | None,
        last_n: int | None,
        all_time: bool = False,
    ) -> list[dict[str, Any]]:
        """
        Get scans based on filters, oldest first. Scans of one second are in the
        order in which they were stored.

        Priority order:
        1. scan_ids (explicit scan list)
        2. last_n (last N scans)
        3. days (last N days)
        4. Default to last 30 days

        `all_time` takes every scan. Beside one of the first three it is an error,
        because one of the two would be ignored.

        `last_n` and `days` are tested against None rather than truthiness, so
        an explicit 0 is rejected as invalid instead of being indistinguishable
        from an omitted flag.

        Raises:
            ValueError: If last_n or days is not >= 1, or all_time is given with
                scan_ids, last_n or days.
        """
        if all_time and (days, scan_ids, last_n) != (None, None, None):
            raise ValueError(
                "all_time cannot be combined with days, scan_ids or last_n"
            )
        if last_n is not None and last_n < 1:
            raise ValueError(f"--last must be >= 1, got {last_n}")
        if days is not None and days < 1:
            raise ValueError(f"--days must be >= 1, got {days}")

        if scan_ids:
            # Get specific scans by ID. Two ids can name one scan, whole and
            # short, and one scan is no window.
            named = set()
            for scan_id in scan_ids:
                scan = get_scan_by_id(self.conn, scan_id)  # type: ignore[arg-type]  # Connection validated in __enter__
                if scan:
                    named.add(scan["id"])
            placeholders = ",".join("?" * len(named))
            # Security: placeholders are "?" characters, values are parameterized
            rows = self.conn.execute(  # type: ignore[union-attr]  # Connection validated in __enter__
                f"""
                SELECT * FROM scans
                WHERE id IN ({placeholders})
                ORDER BY timestamp ASC, rowid ASC
                """,  # nosec B608 - only placeholders are formatted
                list(named),
            )
            return [dict(row) for row in rows]

        # Use list_scans with appropriate filters
        if last_n is not None:
            scans = list_scans(self.conn, branch=branch, limit=last_n)  # type: ignore[arg-type]  # Connection validated in __enter__
            # Oldest first, for regression detection. Reversed and not sorted by
            # time: a sort would leave the scans of one second newest first.
            scans.reverse()
            return scans

        # A time window returns every scan inside it. It previously carried a
        # hardcoded limit of 1000, which made --days 365 and --days 3650 return
        # byte-identical results on a 2214-scan database and reported the
        # truncation point as the window's start date.
        window_days = days if days is not None else DEFAULT_WINDOW_DAYS
        since = None if all_time else int(time.time()) - (window_days * 86400)
        scans = list_scans(self.conn, branch=branch, since=since, limit=None)  # type: ignore[arg-type]  # Connection validated in __enter__
        if len(scans) > LARGE_RESULT_WARN_THRESHOLD:
            logger.warning(
                "Analysing %d scans over %s; this may be slow. "
                "Narrow the window with --days or --last, or filter with --branch.",
                len(scans),
                "all time" if all_time else f"{window_days} days",
            )
        # Oldest first, as above
        scans.reverse()
        return scans

    def _calculate_severity_trends(self, scans: list[dict[str, Any]]) -> dict[str, Any]:
        """
        Calculate severity trends over time.

        Returns:
            {
                "by_severity": {
                    "CRITICAL": [counts over time],
                    "HIGH": [...],
                    ...
                },
                "total": [total counts over time],
                "timestamps": [ISO timestamps]
            }
        """
        return {
            "by_severity": {
                "CRITICAL": [s["critical_count"] for s in scans],
                "HIGH": [s["high_count"] for s in scans],
                "MEDIUM": [s["medium_count"] for s in scans],
                "LOW": [s["low_count"] for s in scans],
                "INFO": [s["info_count"] for s in scans],
            },
            "total": [s["total_findings"] for s in scans],
            "timestamps": [s["timestamp_iso"] for s in scans],
        }

    def _compute_improvement_metrics(
        self, scans: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """
        Compute improvement metrics comparing first and last scan.

        Every change counts a finding that the last scan did not check as still
        open (`compute_window_change`), and `trend` and `percentage_change` are
        computed from those changes.

        Returns:
            {
                "trend": "improving" | "degrading" | "stable" | "insufficient_data",
                "total_change": int,
                "net_change": int (the same number),
                "resolved": int,
                "introduced": int,
                "unchecked": int,
                "critical_change": int,
                "high_change": int,
                "medium_change": int,
                "low_change": int,
                "info_change": int,
                "unchecked_by_severity": {"CRITICAL": int, ...},
                "unchecked_reasons": [{"tool", "reason", "findings"}, ...],
                "percentage_change": float,
                "confidence": "low" | "medium" | "high",
                "scan_count": int,
                "counted": False (only when "resolved" and "introduced" are no
                    counts, and 0),
                "message": str (only with "insufficient_data": why)
            }
        """
        change = compute_window_change(self.conn, scans)
        total_change = change["total_change"]

        # Determine trend (focus on CRITICAL and HIGH)
        weighted_change = (
            (change["critical_change"] * 10)
            + (change["high_change"] * 3)
            + total_change
        )

        # Confidence based on scan count
        if len(scans) >= 10:
            confidence = "high"
        elif len(scans) >= 5:
            confidence = "medium"
        else:
            confidence = "low"

        if "message" in change:
            trend, confidence = "insufficient_data", "low"
        elif weighted_change < -5:
            trend = "improving"
        elif weighted_change > 5:
            trend = "degrading"
        else:
            trend = "stable"

        return {
            "trend": trend,
            # An alias for `total_change`, which the reports and exports read.
            "net_change": total_change,
            **change,
            "confidence": confidence,
            "scan_count": len(scans),
        }

    def _get_top_rules(
        self, scans: list[dict[str, Any]], limit: int = 10
    ) -> list[dict[str, Any]]:
        """
        Get top rules across all scans.

        Returns:
            [
                {
                    "rule_id": str,
                    "severity": str,
                    "count": int,
                    "tool": str (most common tool)
                },
                ...
            ]
        """
        scan_ids = [s["id"] for s in scans]
        if not scan_ids:
            return []

        placeholders = ",".join("?" * len(scan_ids))
        # Security: placeholders are "?" characters, scan_ids from internal DB query
        rows = read_top_rules(
            self.conn,  # type: ignore[arg-type]  # Connection validated in __enter__
            f"""
            SELECT CAST(rule_id AS TEXT) as rule_id, severity, tool, COUNT(*) as count
            FROM findings
            WHERE scan_id IN ({placeholders})
            GROUP BY rule_id, severity, tool
            ORDER BY count DESC
            LIMIT ?
            """,  # nosec B608 - placeholders are "?" characters, values are parameterized
            scan_ids + [limit],
        )

        return [
            {
                "rule_id": row[0],
                "severity": row[1],
                "tool": row[2],
                "count": row[3],
            }
            for row in rows
        ]

    def _detect_regressions(self, scans: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        Detect regressions (severity increases) between consecutive scans.

        Returns:
            [
                {
                    "scan_id": str,
                    "timestamp": str,
                    "severity": "CRITICAL" | "HIGH",
                    "previous_count": int,
                    "current_count": int,
                    "increase": int
                },
                ...
            ]
        """
        if len(scans) < 2:
            return []

        regressions = []

        for i in range(1, len(scans)):
            prev_scan = scans[i - 1]
            curr_scan = scans[i]

            # Check CRITICAL regressions
            if curr_scan["critical_count"] > prev_scan["critical_count"]:
                regressions.append(
                    {
                        "scan_id": curr_scan["id"],
                        "timestamp": curr_scan["timestamp_iso"],
                        "severity": "CRITICAL",
                        "previous_count": prev_scan["critical_count"],
                        "current_count": curr_scan["critical_count"],
                        "increase": curr_scan["critical_count"]
                        - prev_scan["critical_count"],
                    }
                )

            # Check HIGH regressions (only if increase >= 3)
            high_increase = curr_scan["high_count"] - prev_scan["high_count"]
            if high_increase >= 3:
                regressions.append(
                    {
                        "scan_id": curr_scan["id"],
                        "timestamp": curr_scan["timestamp_iso"],
                        "severity": "HIGH",
                        "previous_count": prev_scan["high_count"],
                        "current_count": curr_scan["high_count"],
                        "increase": high_increase,
                    }
                )

        return regressions

    def _generate_insights(
        self,
        scans: list[dict[str, Any]],
        severity_trends: dict[str, Any],
        improvement_metrics: dict[str, Any],
        regressions: list[dict[str, Any]],
    ) -> list[str]:
        """
        Generate automated insights from trend data.

        Returns:
            List of human-readable insight strings
        """
        insights = []

        if len(scans) < 2:
            insights.append("ℹ️  Need at least 2 scans to generate meaningful insights")
            return insights

        # Insight 1: Overall trend. The trend weighs CRITICAL and HIGH findings,
        # so it can differ from the direction of the total: then the sentence
        # says what each of them did, and claims no fall of a total that rose.
        trend = improvement_metrics["trend"]
        total_change = improvement_metrics["total_change"]
        pct_change = improvement_metrics["percentage_change"]
        signed = f"{total_change:+d} ({pct_change:+.1f}%)"

        if trend == "improving" and total_change < 0:
            insights.append(
                f"✅ Security posture is IMPROVING: {abs(total_change)} fewer findings ({abs(pct_change):.1f}% reduction)"
            )
        elif trend == "improving":
            insights.append(
                "✅ Security posture is IMPROVING by severity: CRITICAL or HIGH "
                f"findings went down, while the total changed by {signed}"
            )
        elif trend == "degrading" and total_change > 0:
            insights.append(
                f"⚠️  Security posture is DEGRADING: {total_change} more findings ({pct_change:.1f}% increase)"
            )
        elif trend == "degrading":
            insights.append(
                "⚠️  Security posture is DEGRADING by severity: CRITICAL or HIGH "
                f"findings went up, while the total changed by {signed}"
            )
        elif trend == "insufficient_data":
            insights.append(f"❓ No trend: {improvement_metrics['message']}")
        else:
            insights.append(
                f"➡️  Security posture is STABLE: {total_change:+d} findings change"
            )

        unchecked = improvement_metrics.get("unchecked", 0)
        if unchecked:
            scanners = dict.fromkeys(
                r["tool"] for r in improvement_metrics["unchecked_reasons"]
            )
            insights.append(
                f"❔ {unchecked} finding(s) of the first scan not checked in the "
                f"last: {', '.join(scanners)}"
            )

        # Insight 2: Critical/High specific
        critical_change = improvement_metrics["critical_change"]
        high_change = improvement_metrics["high_change"]

        if critical_change < 0:
            insights.append(f"🎯 CRITICAL findings reduced by {abs(critical_change)}")
        elif critical_change > 0:
            insights.append(f"🚨 CRITICAL findings increased by {critical_change}")

        if high_change < -3:
            insights.append(f"📉 HIGH findings reduced by {abs(high_change)}")
        elif high_change > 3:
            insights.append(f"📈 HIGH findings increased by {high_change}")

        # Insight 3: Regressions
        if regressions:
            critical_regressions = [
                r for r in regressions if r["severity"] == "CRITICAL"
            ]
            if critical_regressions:
                insights.append(
                    f"⛔ {len(critical_regressions)} CRITICAL regression(s) detected"
                )

        # Insight 4: Scan frequency
        if len(scans) >= 5:
            first_ts = datetime.fromisoformat(
                scans[0]["timestamp_iso"].replace("Z", "+00:00")
            )
            last_ts = datetime.fromisoformat(
                scans[-1]["timestamp_iso"].replace("Z", "+00:00")
            )
            days_span = (last_ts - first_ts).days
            if days_span > 0:
                scans_per_week = (len(scans) / days_span) * 7
                if scans_per_week >= 3:
                    insights.append(
                        f"🔄 Good scan cadence: {scans_per_week:.1f} scans/week"
                    )
                elif scans_per_week < 1:
                    insights.append(
                        f"⏰ Low scan frequency: {scans_per_week:.1f} scans/week (increase recommended)"
                    )

        return insights

    def _calculate_security_score(self, scans: list[dict[str, Any]]) -> dict[str, Any]:
        """
        Calculate security posture score (0-100) based on latest scan.

        Scoring formula:
        - Start with 100
        - Deduct 10 points per CRITICAL
        - Deduct 3 points per HIGH
        - Deduct 1 point per MEDIUM
        - Minimum score: 0

        Returns:
            {
                "current_score": int (0-100),
                "historical_scores": [scores over time],
                "grade": "A" | "B" | "C" | "D" | "F",
                "trend": "improving" | "degrading" | "stable"
            }
        """
        if not scans:
            return {
                "current_score": 0,
                "historical_scores": [],
                "grade": "F",
                "trend": "insufficient_data",
            }

        # Calculate scores for all scans
        scores = []
        for scan in scans:
            score = 100
            score -= scan["critical_count"] * 10
            score -= scan["high_count"] * 3
            score -= scan["medium_count"] * 1
            score = max(0, score)  # Floor at 0
            scores.append(score)

        current_score = scores[-1]

        # Grade based on current score
        if current_score >= 90:
            grade = "A"
        elif current_score >= 80:
            grade = "B"
        elif current_score >= 70:
            grade = "C"
        elif current_score >= 60:
            grade = "D"
        else:
            grade = "F"

        # Score trend
        if len(scores) >= 2:
            score_change = scores[-1] - scores[0]
            if score_change > 5:
                score_trend = "improving"
            elif score_change < -5:
                score_trend = "degrading"
            else:
                score_trend = "stable"
        else:
            score_trend = "insufficient_data"

        return {
            "current_score": current_score,
            "historical_scores": scores,
            "grade": grade,
            "trend": score_trend,
        }


# ============================================================================
# Phase 2: Statistical Validation
# ============================================================================


def mann_kendall_test(data: list[float]) -> tuple[str, float, float]:
    """
    Perform Mann-Kendall trend test for statistical validation.

    The Mann-Kendall test is a non-parametric test for monotonic trends.
    It's robust to outliers and doesn't assume normal distribution.

    Args:
        data: Time series data (e.g., severity counts over time)

    Returns:
        Tuple of (trend, tau, p_value):
        - trend: "increasing", "decreasing", "no trend"
        - tau: Kendall's tau statistic (-1 to 1)
        - p_value: Statistical significance (0 to 1)

    Statistical Interpretation:
        - p_value < 0.05: Statistically significant trend
        - p_value >= 0.05: No significant trend (could be noise)
        - tau > 0: Increasing trend
        - tau < 0: Decreasing trend
        - |tau| close to 1: Strong trend
        - |tau| close to 0: Weak trend

    Example:
        >>> data = [10, 8, 6, 5, 3, 2]  # Decreasing severity counts
        >>> trend, tau, p_value = mann_kendall_test(data)
        >>> print(f"{trend}, tau={tau:.3f}, p={p_value:.3f}")
        decreasing, tau=-1.000, p=0.003
    """
    import math

    n = len(data)

    if n < 3:
        # Need at least 3 data points for meaningful test
        return "insufficient_data", 0.0, 1.0

    # Step 1: Calculate S statistic
    s = 0
    for i in range(n - 1):
        for j in range(i + 1, n):
            if data[j] > data[i]:
                s += 1
            elif data[j] < data[i]:
                s -= 1
            # else: data[j] == data[i], no change to s

    # Step 2: Calculate variance of S
    # Var(S) = n(n-1)(2n+5) / 18
    var_s = (n * (n - 1) * (2 * n + 5)) / 18

    # Step 3: Calculate standardized test statistic Z
    if s > 0:
        z = (s - 1) / math.sqrt(var_s)
    elif s < 0:
        z = (s + 1) / math.sqrt(var_s)
    else:
        z = 0.0

    # Step 4: Calculate Kendall's tau
    # tau = S / (n*(n-1)/2)
    tau = s / (n * (n - 1) / 2)

    # Step 5: Calculate p-value from Z (two-tailed test)
    # Using standard normal cumulative distribution approximation
    p_value = 2 * (1 - _standard_normal_cdf(abs(z)))

    # Step 6: Determine trend at alpha=0.05 significance level
    if p_value < 0.05:
        if tau > 0:
            trend = "increasing"
        else:
            trend = "decreasing"
    else:
        trend = "no_trend"

    return trend, tau, p_value


def _standard_normal_cdf(x: float) -> float:
    """
    Approximate cumulative distribution function for standard normal.

    Uses error function approximation (accurate to ~1e-7).

    Args:
        x: Input value

    Returns:
        P(X <= x) where X ~ N(0, 1)
    """
    import math

    return (1.0 + math.erf(x / math.sqrt(2.0))) / 2.0


def validate_trend_significance(
    severity_trends: dict[str, list[int]],
) -> dict[str, dict[str, Any]]:
    """
    Validate statistical significance of severity trends using Mann-Kendall test.

    Args:
        severity_trends: Dictionary of severity -> counts over time

    Returns:
        Dictionary mapping severity -> test results:
        {
            "CRITICAL": {
                "trend": "increasing" | "decreasing" | "no_trend",
                "tau": float,
                "p_value": float,
                "significant": bool,
                "confidence": "high" | "medium" | "low"
            },
            ...
        }
    """
    results = {}

    for severity, counts in severity_trends.items():
        if severity == "timestamps":
            continue

        trend, tau, p_value = mann_kendall_test(counts)  # type: ignore[arg-type]  # Counts list validated by dict iteration

        # Determine confidence level
        if p_value < 0.01:
            confidence = "high"
        elif p_value < 0.05:
            confidence = "medium"
        else:
            confidence = "low"

        results[severity] = {
            "trend": trend,
            "tau": round(tau, 3),
            "p_value": round(p_value, 4),
            "significant": p_value < 0.05,
            "confidence": confidence,
        }

    return results


# ============================================================================
# Utility Functions
# ============================================================================


def format_trend_summary(analysis: dict[str, Any], verbose: bool = False) -> str:
    """
    Format trend analysis as human-readable text.

    Args:
        analysis: Output from TrendAnalyzer.analyze_trends()
        verbose: Include detailed statistics

    Returns:
        Formatted string suitable for terminal output
    """
    lines = []

    # Header
    metadata = analysis["metadata"]
    lines.append("\n" + "=" * 70)
    lines.append(f"📊 Security Trend Analysis: {metadata.get('branch', 'N/A')}")
    lines.append("=" * 70)
    lines.append("")

    # Metadata
    lines.append(f"Scans analyzed:   {metadata['scan_count']}")
    if "date_range" in metadata:
        dr = metadata["date_range"]
        lines.append(f"Date range:       {dr['start'][:10]} to {dr['end'][:10]}")
    lines.append("")

    # Improvement metrics
    metrics = analysis.get("improvement_metrics", {})
    trend = metrics.get("trend", "unknown")
    total_change = metrics.get("total_change", 0)
    pct_change = metrics.get("percentage_change", 0.0)
    confidence = metrics.get("confidence", "low")

    trend_icon = {
        "improving": "📈 ✅",
        "degrading": "📉 ⚠️",
        "stable": "➡️  🔵",
        "insufficient_data": "❓",
    }.get(trend, "❓")

    lines.append(f"Trend:            {trend_icon} {trend.upper()}")
    if trend == "insufficient_data":
        # A change of 0 is no finding here: nothing could be compared.
        lines.append(f"                  {metrics['message']}")
        lines.append(f"Confidence:       {confidence.upper()}")
    else:
        lines.append(
            f"Total change:     {total_change:+d} findings ({pct_change:+.1f}%)"
        )
        lines.append(f"Confidence:       {confidence.upper()}")
        lines.append(f"CRITICAL change:  {metrics.get('critical_change', 0):+d}")
        lines.append(f"HIGH change:      {metrics.get('high_change', 0):+d}")
    if metrics.get("unchecked"):
        lines.append(f"Not checked:      {metrics['unchecked']}")
    lines.append("")

    # Security score
    if "security_score" in analysis:
        score_data = analysis["security_score"]
        score = score_data["current_score"]
        grade = score_data["grade"]
        score_trend = score_data["trend"]

        lines.append(f"Security Score:   {score}/100 (Grade: {grade})")
        lines.append(f"Score Trend:      {score_trend.upper()}")
        lines.append("")

    # Regressions
    regressions = analysis.get("regressions", [])
    if regressions:
        lines.append(f"⚠️  Regressions Detected: {len(regressions)}")
        for reg in regressions[:5]:
            lines.append(
                f"  - {reg['severity']:8s} {reg['timestamp'][:10]}: "
                f"{reg['previous_count']} → {reg['current_count']} (+{reg['increase']})"
            )
        if len(regressions) > 5:
            lines.append(f"  ... and {len(regressions) - 5} more")
        lines.append("")

    # Insights
    insights = analysis.get("insights", [])
    if insights:
        lines.append("💡 Automated Insights:")
        for insight in insights:
            lines.append(f"  {insight}")
        lines.append("")

    # Top rules (verbose mode)
    if verbose:
        top_rules = analysis.get("top_rules", [])
        if top_rules:
            lines.append("Top Rules:")
            for i, rule in enumerate(top_rules[:10], 1):
                lines.append(
                    f"  {i:2d}. {rule['rule_id']:30s} {rule['severity']:8s} (x{rule['count']})"
                )
            lines.append("")

    return "\n".join(lines)
