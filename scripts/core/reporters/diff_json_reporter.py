"""JSON Reporter for Security Scan Diff Results.

Generates machine-readable JSON output comparing two security scans,
identifying new, resolved, and modified findings between baseline and current,
and the ones the current scan did not check.

Output Format:
    - **DIFF.json**: Structured JSON with comprehensive diff metadata,
      statistics, and categorized findings (new/resolved/modified/unchecked)

v1.0.0 Metadata Wrapper Schema:
    {
        "meta": {
            "diff_version": "1.0.0",
            "jmo_version": "1.0.0",
            "timestamp": "2025-11-05T10:30:00Z",
            "baseline": {
                "source_type": "directory",
                "path": "results-baseline/",
                "timestamp": "2025-11-01T10:00:00Z",
                "total_findings": 42
            },
            "current": {
                "source_type": "directory",
                "path": "results-current/",
                "timestamp": "2025-11-05T10:00:00Z",
                "total_findings": 38
            }
        },
        "statistics": {
            "total_new": 5,
            "total_resolved": 9,
            "total_modified": 3,
            "net_change": -4,
            "trend": "improving",
            "total_unchecked": 1,
            "unchecked_by_severity": {"HIGH": 1, ...}
        },
        "new_findings": [...],
        "resolved_findings": [...],
        "modified_findings": [
            {
                "fingerprint": "abc123",
                "changes": {"severity": ["HIGH", "MEDIUM"]},
                "risk_delta": -1,
                "baseline": {...},
                "current": {...}
            }
        ],
        "unchecked_findings": [
            {
                ...,  # the baseline finding, as resolved_findings gives one
                "not_checked": [
                    {"tool": "hadolint", "state": "failed", "reason": "timed out"}
                ]
            }
        ]
    }

Usage:
    >>> from scripts.core.reporters.diff_json_reporter import write_json_diff
    >>> from scripts.core.diff_engine import DiffEngine
    >>>
    >>> # Run diff engine
    >>> engine = DiffEngine()
    >>> diff = engine.compare(baseline_findings, current_findings)
    >>>
    >>> # Generate JSON report
    >>> write_json_diff(diff, Path("results/summaries/DIFF.json"))

Functions:
    build_json_diff: The document itself, which `jmo diff` also prints on stdout
    write_json_diff: Generate JSON diff report with v1.0.0 metadata wrapper

See Also:
    - scripts/core/diff_engine.py for DiffResult dataclass
    - diff_html_reporter.py for HTML visualization
    - diff_sarif_reporter.py for SARIF format (GitHub/GitLab integration)
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scripts.core.diff_engine import DiffResult
from scripts.core.jmo_version import get_jmo_version
from scripts.core.reporters.atomic_write import atomic_write_text


def _get_jmo_version() -> str:
    """Get the JMo Security version.

    Delegates to the shared resolver so all four diff artifacts report the same
    string. Reading `pyproject.toml` alone was correct only in a source
    checkout: a wheel does not ship it, so every installed user got the
    hardcoded fallback.
    """
    return get_jmo_version()


def build_json_diff(diff: DiffResult) -> dict[str, Any]:
    """
    Build the JSON document for a diff, for a file and for stdout alike.

    Args:
        diff: DiffResult object from DiffEngine

    Schema:
        {
          "meta": {
            "diff_version": "1.0.0",
            "jmo_version": "1.0.0",
            "timestamp": "2025-11-05T10:30:00Z",
            "baseline": {...},
            "current": {...}
          },
          "statistics": {...},
          "new_findings": [...],
          "resolved_findings": [...],
          "modified_findings": [...],
          "unchecked_findings": [...]
        }
    """
    return {
        "meta": {
            "diff_version": "1.0.0",
            "jmo_version": _get_jmo_version(),
            "timestamp": datetime.now(UTC).isoformat(),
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
        },
        "statistics": diff.statistics,
        "new_findings": diff.new,
        "resolved_findings": diff.resolved,
        "modified_findings": [
            {
                "fingerprint": m.fingerprint,
                "changes": m.changes,
                "risk_delta": m.risk_delta,
                "baseline": m.baseline,
                "current": m.current,
            }
            for m in diff.modified
        ],
        "unchecked_findings": [u.to_dict() for u in diff.unchecked],
    }


def write_json_diff(diff: DiffResult, out_path: Path) -> None:
    """
    Write diff result to JSON file with v1.0.0 metadata wrapper schema.

    Args:
        diff: DiffResult object from DiffEngine
        out_path: Output file path for JSON
    """
    output = build_json_diff(diff)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(out_path, json.dumps(output, indent=2, ensure_ascii=False) + "\n")
