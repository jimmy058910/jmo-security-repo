#!/usr/bin/env python3
"""Policy-as-Code Reporter for JMo Security.

Evaluates security findings against Open Policy Agent (OPA) Rego policies
and generates policy compliance reports in multiple formats.

Output Formats:
    - **POLICY_REPORT.md**: Detailed Markdown report with policy evaluation results,
      violations grouped by policy, and warnings summary
    - **policy-results.json**: Machine-readable JSON with schema version, policy
      results, violations, warnings, and metadata
    - **POLICY_SUMMARY.md**: Concise summary for inclusion in main SUMMARY.md

v1.0.0 Metadata Wrapper:
    JSON output includes standardized metadata wrapper:
    {
        "schemaVersion": "1.0.0",
        "complianceNotice": "Framework tags are a reference ...",
        "policies": [
            {
                "name": "no-critical-in-prod",
                "passed": false,
                "violations": [...],
                "warnings": [...],
                "message": "3 CRITICAL findings in production code",
                "metadata": {...}
            }
        ]
    }

Policy Discovery:
    Policies are loaded from two directories (user policies override builtin):
    1. Builtin: `builtin_policies_dir()` -- policies/builtin/ in a checkout,
       scripts/core/policies/builtin/ in an installed wheel
    2. User: ~/.jmo/policies/ (custom user policies)

    A user policy that cannot be read has no result. The built-in one of its
    name is not evaluated instead.

Rego Policy Interface:
    Policies must define:
    - `violations[msg]`: Findings that violate the policy
    - `warnings[msg]`: Non-blocking warnings
    - `metadata`: Policy metadata (name, description, severity)

Usage:
    >>> from scripts.core.reporters.policy_reporter import (
    ...     evaluate_policies,
    ...     write_policy_report,
    ...     write_policy_json,
    ...     write_policy_summary_md,
    ... )
    >>> # Evaluate findings against policies
    >>> results = evaluate_policies(
    ...     findings,
    ...     policy_names=["zero-secrets", "owasp-top-10"],
    ... )
    >>> # Generate reports
    >>> write_policy_report(results, Path("results/summaries/POLICY_REPORT.md"))
    >>> write_policy_json(results, Path("results/summaries/policy-results.json"))

Functions:
    evaluate_policies: Evaluate findings against Rego policies
    write_policy_report: Generate detailed Markdown report
    write_policy_json: Generate machine-readable JSON output
    write_policy_summary_md: Generate concise summary for SUMMARY.md

See Also:
    - docs/POLICY_AS_CODE.md for policy authoring guide
    - scripts/core/policy_engine.py for OPA integration
    - policies/builtin/*.rego for the built-in policy definitions

Author: JMo Security
License: MIT
"""

import json
import logging
from pathlib import Path
from typing import Any

from scripts.core.exceptions import PolicyUnreadableException
from scripts.core.policy_engine import (
    PolicyEngine,
    PolicyResult,
    UserPolicies,
    builtin_policies_dir,
    user_policies_dir,
)
from scripts.core.reporters.atomic_write import atomic_write_text
from scripts.core.reporters.compliance_reporter import FRAMEWORK_TAGS_NOTICE

logger = logging.getLogger(__name__)


def evaluate_policies(
    findings: list[dict[str, Any]],
    policy_names: list[str],
    builtin_dir: Path | None = None,
    user_dir: Path | None = None,
    *,
    failures: dict[str, str] | None = None,
    timeout: float = 30,
) -> dict[str, PolicyResult]:
    """
    Evaluate findings against specified policies.

    Args:
        findings: List of CommonFinding dictionaries
        policy_names: List of policy names to evaluate (without .rego extension)
        builtin_dir: Path to builtin policies directory (default:
            `builtin_policies_dir()`, which works from a wheel and a checkout)
        user_dir: Path to user policies directory (default: ~/.jmo/policies)
        failures: If given, filled with policy name -> why it has no result
            (not found, the user's policy of that name cannot be read, or its
            evaluation raised). A caller that enforces the verdict needs the
            reason: a policy with no result did not pass.
        timeout: Seconds each evaluation may take: `policy.opa.timeout`,
            which the loader keeps from 1 to 3600 (#1791)

    Returns:
        Dict mapping policy name to PolicyResult
    """
    if builtin_dir is None:
        builtin_dir = builtin_policies_dir()
    if user_dir is None:
        user_dir = user_policies_dir()

    # Discover all available policies
    policies = {}
    if builtin_dir.exists():
        for policy_file in builtin_dir.glob("*.rego"):
            policies[policy_file.stem] = policy_file
    user_policies = UserPolicies(user_dir)
    policies.update(user_policies.files)  # User policies override builtin

    # Find each requested policy, and only then OPA. OPA may be in ~/.jmo too,
    # and when that cannot be read, "OPA not installed" is not the reason.
    found: dict[str, Path] = {}
    for policy_name in policy_names:
        try:
            user_policy = user_policies.find(policy_name)
        except PolicyUnreadableException as e:
            # Not the built-in one instead: the user replaced it. Per policy,
            # so a policy that did run keeps its result.
            logger.error(f"Failed to evaluate policy '{policy_name}': {e}")
            if failures is not None:
                failures[policy_name] = str(e)
            continue

        if user_policy is None and policy_name not in policies:
            logger.warning(
                f"Policy '{policy_name}' not found. Available: {', '.join(sorted(policies.keys()))}"
            )
            if failures is not None:
                failures[policy_name] = (
                    f"no such policy in {builtin_dir} or {user_dir} "
                    f"(available: {', '.join(sorted(policies)) or 'none'})"
                )
            continue

        found[policy_name] = user_policy or policies[policy_name]

    # Evaluate each policy found
    results: dict[str, PolicyResult] = {}
    if not found:
        return results
    # At the default, built with no argument, as before #1791: the tests'
    # stand-ins for the engine take none.
    engine = PolicyEngine() if timeout == 30 else PolicyEngine(timeout=timeout)
    for policy_name, policy_path in found.items():
        try:
            logger.info(f"Evaluating policy: {policy_name}")
            result = engine.evaluate(findings, policy_path)
            results[policy_name] = result
        except (
            Exception
        ) as e:  # Acceptable: individual policy failure — skip and continue with others
            logger.error(f"Failed to evaluate policy '{policy_name}': {e}")
            if failures is not None:
                failures[policy_name] = f"evaluation failed ({e})"
            continue

    return results


def write_policy_report(
    policy_results: dict[str, PolicyResult], output_path: Path
) -> None:
    """
    Write policy evaluation results to Markdown report.

    Args:
        policy_results: Dict mapping policy name to PolicyResult
        output_path: Path to output markdown file
    """
    if not policy_results:
        logger.info("No policy results to write")
        return

    lines = []
    lines.append("# Policy-as-Code Evaluation Report")
    lines.append("")
    lines.append(f"Evaluated {len(policy_results)} policies against security findings.")
    lines.append("")
    lines.append(FRAMEWORK_TAGS_NOTICE)
    lines.append("")

    # Summary table
    lines.append("## Summary")
    lines.append("")
    lines.append("| Policy | Status | Violations | Warnings | Message |")
    lines.append("|--------|--------|-----------|----------|---------|")

    for policy_name, result in sorted(policy_results.items()):
        status = "✅ PASSED" if result.passed else "❌ FAILED"
        violations = result.violation_count
        warnings = len(result.warnings)
        message = result.message.replace("|", "\\|")  # Escape pipes for markdown
        lines.append(
            f"| {policy_name} | {status} | {violations} | {warnings} | {message} |"
        )

    lines.append("")

    # Detailed violations by policy
    for policy_name, result in sorted(policy_results.items()):
        if not result.violations and not result.warnings:
            continue

        lines.append(f"## {policy_name}")
        lines.append("")

        if result.violations:
            lines.append(f"### Violations ({result.violation_count})")
            lines.append("")
            for i, violation in enumerate(result.violations, 1):
                lines.append(f"#### Violation {i}")
                lines.append("")
                lines.append("```json")
                lines.append(json.dumps(violation, indent=2))
                lines.append("```")
                lines.append("")

        if result.warnings:
            lines.append(f"### Warnings ({len(result.warnings)})")
            lines.append("")
            for warning in result.warnings:
                lines.append(f"- {warning}")
            lines.append("")

    # Write to file
    atomic_write_text(output_path, "\n".join(lines))
    logger.info(f"Wrote policy report: {output_path}")


def write_policy_json(
    policy_results: dict[str, PolicyResult], output_path: Path
) -> None:
    """
    Write policy evaluation results to JSON file.

    Args:
        policy_results: Dict mapping policy name to PolicyResult
        output_path: Path to output JSON file
    """
    if not policy_results:
        logger.info("No policy results to write")
        return

    data: dict[str, Any] = {
        "schemaVersion": "1.0.0",
        "complianceNotice": FRAMEWORK_TAGS_NOTICE,
        "policies": [],
    }

    for policy_name, result in sorted(policy_results.items()):
        data["policies"].append(
            {
                "name": policy_name,
                "passed": result.passed,
                "violations": result.violations,
                "warnings": result.warnings,
                "message": result.message,
                "metadata": result.metadata,
            }
        )

    atomic_write_text(output_path, json.dumps(data, indent=2))
    logger.info(f"Wrote policy JSON: {output_path}")


def write_policy_summary_md(
    policy_results: dict[str, PolicyResult], output_path: Path
) -> None:
    """
    Write concise policy summary for inclusion in main SUMMARY.md.

    Args:
        policy_results: Dict mapping policy name to PolicyResult
        output_path: Path to output markdown file
    """
    if not policy_results:
        return

    lines = []
    lines.append("## Policy Evaluation")
    lines.append("")

    passed = sum(1 for r in policy_results.values() if r.passed)
    failed = len(policy_results) - passed
    total_violations = sum(r.violation_count for r in policy_results.values())

    if failed == 0:
        lines.append(f"✅ **All {len(policy_results)} policies passed** (0 violations)")
    else:
        lines.append(
            f"❌ **{failed}/{len(policy_results)} policies failed** ({total_violations} violations)"
        )

    lines.append("")
    lines.append("| Policy | Status | Violations |")
    lines.append("|--------|--------|-----------|")

    for policy_name, result in sorted(policy_results.items()):
        status = "✅" if result.passed else "❌"
        lines.append(f"| {policy_name} | {status} | {result.violation_count} |")

    lines.append("")
    lines.append("See [POLICY_REPORT.md](POLICY_REPORT.md) for details.")
    lines.append("")

    atomic_write_text(output_path, "\n".join(lines))
    logger.info(f"Wrote policy summary: {output_path}")
