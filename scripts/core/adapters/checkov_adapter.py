#!/usr/bin/env python3
"""
Checkov adapter - Maps Checkov JSON output to CommonFinding schema.

Plugin Architecture (v0.9.0):
- Uses @adapter_plugin decorator for auto-discovery
- Inherits from AdapterPlugin base class
- Returns Finding objects (not dicts)
- Auto-loaded by plugin registry

v2.0.0 Update (v1.0.0 Feature #1):
- Added CI/CD pipeline security scanning support
- Detects: GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Bitbucket, Argo
- Tags findings as 'cicd-security' or 'iac' based on check_type

Tool Version: 3.2.477+
Output Format: JSON with results.failed_checks[]
Exit Codes: 0 (clean), 1 (findings)

Supported Frameworks:
- IaC: Terraform, CloudFormation, Kubernetes, Helm, Dockerfile
- CI/CD: GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Bitbucket, Argo
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, ClassVar

from scripts.core.adapters.common import (
    is_list_of_objects,
    safe_load_json_file,
    wrong_form,
)
from scripts.core.common_finding import fingerprint, normalize_severity
from scripts.core.plugin_api import (
    AdapterPlugin,
    Finding,
    PluginMetadata,
    adapter_plugin,
)

# Configure logging
logger = logging.getLogger(__name__)


@adapter_plugin(
    PluginMetadata(
        name="checkov",
        version="2.0.0",
        author="JMo Security",
        description="Adapter for Checkov IaC and CI/CD security scanner",
        tool_name="checkov",
        schema_version="1.2.0",
        output_format="json",
        exit_codes={0: "clean", 1: "findings"},
    )
)
class CheckovAdapter(AdapterPlugin):
    """Adapter for Checkov IaC and CI/CD security scanner (plugin architecture).

    v2.0.0 Features:
    - IaC scanning: Terraform, CloudFormation, Kubernetes, Helm, Dockerfile
    - CI/CD scanning: GitHub Actions, GitLab CI, CircleCI, Azure Pipelines,
      Bitbucket Pipelines, Argo Workflows

    Findings are automatically tagged as 'cicd-security' or 'iac' based on the
    check_type field in Checkov output.
    """

    # CI/CD framework check_types (from Checkov output)
    CICD_FRAMEWORKS: ClassVar[set[str]] = {
        "github_actions",
        "gitlab_ci",
        "circleci_pipelines",
        "azure_pipelines",
        "bitbucket_pipelines",
        "argo_workflows",
    }

    @property
    def metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return self.__class__._plugin_metadata  # type: ignore[attr-defined,no-any-return]  # Dynamically attached by @adapter_plugin decorator

    def parse(self, output_path: Path) -> list[Finding]:
        """Parse tool output and return normalized findings.

        Args:
            output_path: Path to checkov.json output file

        Returns:
            List of Finding objects following CommonFinding schema v1.2.0
        """
        # Delegate to internal function that returns dicts
        findings_dicts = _load_checkov_internal(output_path)

        # Convert dicts to Finding objects
        findings = []
        for f_dict in findings_dicts:
            finding = Finding(
                schemaVersion=f_dict.get("schemaVersion", "1.2.0"),
                id=f_dict.get("id", ""),
                ruleId=f_dict.get("ruleId", ""),
                severity=f_dict.get("severity", "INFO"),
                tool=f_dict.get("tool", {}),
                location=f_dict.get("location", {}),
                message=f_dict.get("message", ""),
                title=f_dict.get("title"),
                description=f_dict.get("description"),
                remediation=f_dict.get("remediation"),
                references=f_dict.get("references", []),
                tags=f_dict.get("tags", []),
                cvss=f_dict.get("cvss"),
                risk=f_dict.get("risk"),
                compliance=f_dict.get("compliance"),
                context=f_dict.get("context"),
                raw=f_dict.get("raw"),
            )
            findings.append(finding)

        return findings


def _load_checkov_internal(path: str | Path) -> list[dict[str, Any]]:
    """Internal function to parse Checkov JSON output.

    v2.0.0: Added CI/CD detection via check_type field.

    Args:
        path: Path to checkov.json output file

    Returns:
        List of dicts (converted to Finding objects by parse() method)
    """
    raw = safe_load_json_file(path, default=None)

    # checkov emits a LIST of per-framework reports whenever it detects more
    # than one framework, and a bare dict when it detects exactly one. The list
    # form is the normal case for any real repository: terragoat produces
    # `[terraform, dockerfile, secrets, github_actions]`.
    #
    # This used to be `if not isinstance(data, dict): return []`, so every
    # multi-framework scan was discarded in silence. Measured on
    # bridgecrewio/terragoat: 3.3 MB of checkov output holding 477 failed checks
    # (terraform 467, dockerfile 2, secrets 5, github_actions 3) normalized to
    # **0** findings. checkov ran, wrote its output, and reported success.
    if isinstance(raw, dict):
        reports: list[Any] = [raw]
    elif isinstance(raw, list):
        reports = raw
    else:
        return []

    if not all(_is_report(report) for report in reports):
        wrong_form(
            path,
            "one report or a list of them, each with a `results.failed_checks` list "
            "of objects, or with a `resource_count` and no `results`",
        )

    out: list[dict[str, Any]] = []
    for report in reports:
        if isinstance(report, dict):
            out.extend(_parse_checkov_report(report))
    return out


def _is_report(report: Any) -> bool:
    """Whether an entry has the form of a checkov report: ``results.failed_checks``
    is a list of objects. One that has no ``results`` at all is taken for a report on
    which checkov found nothing to check when it has its counts."""
    if not isinstance(report, dict):
        return False
    if "results" not in report:
        return "resource_count" in report
    results = report["results"]
    return isinstance(results, dict) and is_list_of_objects(
        results.get("failed_checks")
    )


def _parse_checkov_report(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse one checkov framework report into finding dicts.

    A report is one entry of checkov's output list, or the whole document when
    checkov detected a single framework. Each carries its own ``check_type``,
    which drives CI/CD tagging.
    """
    out: list[dict[str, Any]] = []

    # Extract check_type for CI/CD detection (v2.0.0)
    check_type = data.get("check_type", "").lower()

    # CI/CD framework check_types
    CICD_FRAMEWORKS = {
        "github_actions",
        "gitlab_ci",
        "circleci_pipelines",
        "azure_pipelines",
        "bitbucket_pipelines",
        "argo_workflows",
    }

    # Determine if this is a CI/CD scan
    is_cicd = check_type in CICD_FRAMEWORKS

    # Handle structure: {"results":{"failed_checks":[...]}}
    results = data.get("results") if isinstance(data, dict) else None
    failed = results.get("failed_checks") if isinstance(results, dict) else None
    if isinstance(failed, list):
        for it in failed:
            if not isinstance(it, dict):
                continue
            rid = str(it.get("check_id") or it.get("check_name") or "CHECKOV")
            file_path = str(it.get("file_path") or it.get("repo_file_path") or "")
            # Line number may be provided as a list range, a scalar, or invalid; default to 0 on errors
            line_val = it.get("file_line_range")
            line = 0
            # The resource's last line: a trivy finding on one container sits
            # inside it, and dedup can only see that with both ends (#1354).
            end_line: int | None = None
            try:
                if isinstance(line_val, list) and line_val:
                    line = int(line_val[0])
                    if len(line_val) > 1 and int(line_val[-1]) >= line:
                        end_line = int(line_val[-1])
                elif isinstance(line_val, (int, str)):
                    line = int(line_val)
                else:
                    line = 0
            except (ValueError, TypeError) as e:
                # Line number parsing failed - default to 0
                logger.debug(f"Failed to parse line number in checkov output: {e}")
                line = 0
            msg = str(it.get("check_name") or it.get("check_id") or "Policy failure")
            sev = normalize_severity(it.get("severity") or "MEDIUM")
            fid = fingerprint("checkov", rid, file_path, line, msg)

            # Tag based on check_type (v2.0.0)
            if is_cicd:
                tags = ["cicd-security", "policy"]
            else:
                tags = ["iac", "policy"]

            finding = {
                "schemaVersion": "1.2.0",
                "id": fid,
                "ruleId": rid,
                "title": rid,
                "message": msg,
                "description": str(it.get("guideline") or msg),
                "severity": sev,
                "tool": {
                    "name": "checkov",
                    "version": str(data.get("checkov_version") or "unknown"),
                },
                "location": {
                    "path": file_path,
                    "startLine": line,
                    **({"endLine": end_line} if end_line is not None else {}),
                },
                "remediation": str(it.get("guideline") or "Review policy guidance"),
                "tags": tags,  # Updated with CI/CD detection
                "raw": it,
            }
            out.append(finding)
    return out
