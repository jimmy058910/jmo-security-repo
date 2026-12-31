#!/usr/bin/env python3
"""SARIF 2.1.0 reporter with enriched metadata.

Generates SARIF (Static Analysis Results Interchange Format) output
with code snippets, fix suggestions, and taxonomy mappings where available.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from scripts.core.jmo_version import get_jmo_version
from scripts.core.reporters.atomic_write import atomic_write_text

# Configure logging
logger = logging.getLogger(__name__)

SARIF_VERSION = "2.1.0"

# The schema URI written into every document. The previous value,
# `https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json`,
# returns HTTP 403 -- it is the retired SchemaStore host, so any consumer that
# resolved `$schema` to validate the document got an error page.
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

# SARIF requires `correlationGuid` to be a GUID. JMo's finding ids are 16-char
# fingerprints, and clustering rewrites them to `cluster-<fp>` (#847), so the
# value must be checked rather than assumed.
_GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}"
    r"-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)


def _as_message_text(value: Any, default: str) -> str:
    """Coerce a value into a SARIF `multiformatMessageString.text`.

    SARIF requires a string. Several adapters put a **dict** in `remediation`
    (`{"fix": ..., "steps": [...]}`), which produced a schema-invalid document.
    """
    if isinstance(value, str) and value:
        return value
    if isinstance(value, dict):
        parts: list[str] = []
        fix = value.get("fix")
        if isinstance(fix, str) and fix.strip():
            parts.append(f"Suggested fix: {fix.strip()}")
        steps = value.get("steps")
        if isinstance(steps, list):
            parts.extend(str(s) for s in steps if s)
        if parts:
            return "\n".join(parts)
    return default


def _as_sarif_line(value: Any) -> int | None:
    """Return `value` as a SARIF line number, or None if it is not one.

    SARIF constrains `region.startLine`/`endLine` to `minimum: 1`, so 0, None,
    negatives and non-numeric values must be omitted rather than emitted.
    """
    if isinstance(value, bool):  # bool is an int subclass; not a line number
        return None
    if isinstance(value, int):
        return value if value >= 1 else None
    if isinstance(value, str):
        try:
            n = int(value.strip())
        except ValueError:
            return None
        return n if n >= 1 else None
    return None


def _as_sarif_uri(path: Any) -> str:
    """Return a finding's `location.path` as a SARIF `artifactLocation.uri`.

    SARIF requires a URI reference (RFC 3986), and a path is not one. GitHub
    refused a whole file for `alpine:3.20 (alpine 3.20.10)`, whose first colon
    ends a scheme, for a `%` that begins no escape and for an empty address.

    Decoding the address once gives the path back. A finding without a path has
    the address `unknown`.
    """
    # `quote` also keeps letters, digits and `-._~`. The report must not stop at a
    # lone surrogate, from a file name that is not UTF-8, nor at a number that a
    # damaged tool output has for a path.
    uri = quote(str(path or "unknown"), safe="/!$&'()*+,;=:@", errors="surrogatepass")
    if uri.startswith("/"):  # `//srv/x` would name a host
        uri = "%2F" + uri[1:]
    first, slash, rest = uri.partition("/")
    return first.replace(":", "%3A") + slash + rest


_CWE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def _cwe_ids(finding: dict[str, Any]) -> list[str]:
    """Each CWE a finding names, as `CWE-<n>`, once, in order: its `CWE-` tags,
    then `risk.cwe` (a string or a list)."""
    cwe = (finding.get("risk") or {}).get("cwe") or []
    named = [
        *(t for t in finding.get("tags", []) if str(t).upper().startswith("CWE-")),
        *([cwe] if isinstance(cwe, str) else cwe),
    ]
    ids: list[str] = []
    for value in named:
        match = _CWE.match(str(value).strip())
        if match and f"CWE-{match.group(1)}" not in ids:
            ids.append(f"CWE-{match.group(1)}")
    return ids


def to_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Convert normalized findings to SARIF 2.1.0 format.

    Args:
        findings: List of CommonFinding dictionaries

    Returns:
        SARIF document as dict
    """
    rules: dict[str, dict[str, Any]] = {}
    results = []

    for idx, f in enumerate(findings):
        # Skip None or invalid findings (can happen with filtering)
        if not f or not isinstance(f, dict):
            logger.warning("Skipping invalid finding at index %d: %s", idx, type(f))
            continue
        rule_id = f.get("ruleId", "rule")

        # Enhanced rule metadata
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": f.get("title") or rule_id,
                "shortDescription": {"text": f.get("message", "")},
                "fullDescription": {"text": f.get("description", "")},
                "help": {
                    "text": _as_message_text(
                        f.get("remediation"), "See rule documentation"
                    ),
                    "markdown": _as_message_text(
                        f.get("remediation"), "See rule documentation"
                    ),
                },
                "properties": {
                    "tags": f.get("tags", []),
                    "precision": "high",
                },
            },
        )

        # Build location with optional snippet.
        #
        # SARIF constrains `region.startLine` to `minimum: 1`. Defaulting a
        # missing line to 0 made the document schema-invalid for every finding
        # that has no line number -- 93 of 242 on a real scan. A region is
        # optional, so omit what is not known rather than inventing line 0.
        physical: dict[str, Any] = {
            "artifactLocation": {
                "uri": _as_sarif_uri(f.get("location", {}).get("path"))
            },
        }
        region: dict[str, Any] = {}

        start_line = _as_sarif_line(f.get("location", {}).get("startLine"))
        if start_line is not None:
            region["startLine"] = start_line

        # End line if available (SARIF also requires endLine >= 1)
        end_line = _as_sarif_line(f.get("location", {}).get("endLine"))
        if end_line is not None and start_line is not None:
            region["endLine"] = max(end_line, start_line)

        # Add code snippet if available in context
        context = f.get("context") if f else None
        if context and isinstance(context, dict) and context.get("snippet"):
            region["snippet"] = {"text": str(context["snippet"])}

        if region:
            physical["region"] = region
        location_obj = {"physicalLocation": physical}

        result = {
            "ruleId": rule_id,
            "message": {"text": f.get("message", "")},
            "level": _severity_to_level(f.get("severity")),
            "locations": [location_obj],
        }

        # The scan target the uri is relative to (#1309). In `properties`, not
        # in the uri: a prefix would make the uri a path no checkout has.
        if isinstance(f.get("target"), dict):
            result.setdefault("properties", {})["target"] = f["target"]

        # Add remediation guidance if available.
        #
        # This used to emit `result.fixes`, but a SARIF `fix` REQUIRES
        # `artifactChanges` -- an array of concrete, machine-applicable text
        # replacements. JMo's `remediation` is prose ("Use environment
        # variables or a secrets manager"), so every fix object it produced was
        # schema-invalid: 239 errors on a 242-finding scan. Synthesising an
        # artifactChange would mean inventing a replacement JMo does not have.
        # The prose goes in `properties` instead, which SARIF leaves free-form,
        # and it is still carried by `rules[].help.text` as before.
        remediation_text = _as_message_text(f.get("remediation"), "")
        if remediation_text:
            result.setdefault("properties", {})["remediation"] = remediation_text

        # CWE/OWASP/CVE taxa from the tags, and every CWE from `risk.cwe`, where
        # the adapters put it (often with its title: "CWE-78: Improper ...").
        # Read from tags alone, no opengrep result carried a CWE (Phase 6, F7).
        taxa = [{"id": cwe, "toolComponent": {"name": "CWE"}} for cwe in _cwe_ids(f)]
        for tag in f.get("tags", []):
            tag_str = str(tag).upper()
            if tag_str.startswith("CWE-"):
                continue  # in _cwe_ids
            elif tag_str.startswith("OWASP-"):
                taxa.append(
                    {
                        "id": tag_str,
                        "toolComponent": {"name": "OWASP"},
                    }
                )
            elif tag_str.startswith("CVE-"):
                taxa.append(
                    {
                        "id": tag_str,
                        "toolComponent": {"name": "CVE"},
                    }
                )
        if taxa:
            result["taxa"] = taxa

        # Add CVSS score if present
        if f.get("cvss"):
            if "properties" not in result:
                result["properties"] = {}
            result["properties"]["cvss"] = f["cvss"]

        # v1.0.0: Add cross-tool consensus information
        detected_by = f.get("detected_by", [])
        if detected_by and len(detected_by) > 1:
            if "properties" not in result:
                result["properties"] = {}
            # Add consensus metadata
            result["properties"]["consensus"] = {
                "detectedByCount": len(detected_by),
                "tools": [
                    {"name": t.get("name", "unknown"), "version": t.get("version", "")}
                    for t in detected_by
                ],
            }
            # Add correlation IDs for cross-tool tracking.
            #
            # SARIF constrains `correlationGuid` to a GUID. JMo ids are 16-char
            # fingerprints, and clustering rewrites them to `cluster-<fp>`
            # (#847), so emitting one unconditionally made the document
            # invalid. Keep the id -- it is what correlates findings across
            # JMo's own artifacts -- but under a free-form property unless it
            # really is a GUID.
            finding_id = f.get("id", "")
            if isinstance(finding_id, str) and _GUID_RE.match(finding_id):
                result["correlationGuid"] = finding_id
            elif finding_id:
                result.setdefault("properties", {})["jmoFindingId"] = str(finding_id)

        results.append(result)

    tool = {
        "driver": {
            "name": "jmo-security",
            "informationUri": "https://github.com/jimmy058910/jmo-security-repo",
            # The shared resolver, not pyproject.toml beside the source: a wheel
            # installation has no pyproject.toml above the package, so it said 1.0.2.
            "version": get_jmo_version(),
            "rules": list(rules.values()),
        }
    }

    return {
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA_URI,
        "runs": [{"tool": tool, "results": results}],
    }


def _severity_to_level(sev: str | None) -> str:
    """Map severity to SARIF level.

    Args:
        sev: Severity string (CRITICAL, HIGH, MEDIUM, LOW, INFO)

    Returns:
        SARIF level: error, warning, or note
    """
    s = (sev or "INFO").upper()
    if s in ("CRITICAL", "HIGH"):
        return "error"
    if s == "MEDIUM":
        return "warning"
    return "note"


def write_sarif(findings: list[dict[str, Any]], out_path: str | Path) -> None:
    """Write findings to SARIF 2.1.0 JSON file.

    Args:
        findings: List of normalized findings
        out_path: Output file path
    """
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    # Filter out None or invalid findings before converting to SARIF
    valid_findings = [f for f in findings if f and isinstance(f, dict)]
    sarif = to_sarif(valid_findings)
    atomic_write_text(p, json.dumps(sarif, indent=2))
