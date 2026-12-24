#!/usr/bin/env python3
"""
CommonFinding helpers: severity mapping and fingerprinting.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
from collections.abc import Iterable
from enum import Enum
from typing import Any

# Configure logging
logger = logging.getLogger(__name__)

# Fingerprinting constants
FINGERPRINT_LENGTH = 16  # Hex chars for stable, readable IDs
MESSAGE_SNIPPET_LENGTH = 120  # Chars to include in fingerprint calculation

# Keys `secret_digest` for this process only: a digest that escaped the report
# phase could not be compared with any other run's, or guessed from a
# dictionary of likely secrets.
_SECRET_DIGEST_KEY = os.urandom(32)


def secret_digest(secret: str) -> str:
    """A keyed digest of ``secret``, for telling whether two records hold the
    same one without holding it.

    A secret in the working tree is in git history too, and each secret
    scanner reports it once per mode; the report phase pairs the two by this
    digest (v2.0.0 Phase 3, G1). The adapters compute it and the report phase
    removes it before anything is written.
    """
    return hmac.new(_SECRET_DIGEST_KEY, secret.encode("utf-8"), "sha256").hexdigest()


class Severity(str, Enum):
    """Security finding severity levels (ordered by criticality).

    Inherits from str for JSON serialization compatibility and comparisons.
    """

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @classmethod
    def from_string(cls, value: str | None) -> Severity:
        """Parse severity from string with fallback to INFO.

        Args:
            value: Raw severity string from tool output

        Returns:
            Severity enum member (defaults to INFO if unknown)
        """
        if not value:
            return cls.INFO

        v = str(value).strip().upper()

        # Try direct match
        try:
            return cls(v)
        except ValueError:
            pass

        # Map common variants
        mapping = {
            "ERROR": cls.HIGH,
            "WARN": cls.MEDIUM,
            "WARNING": cls.MEDIUM,
            "CRIT": cls.CRITICAL,
            "MED": cls.MEDIUM,
            # Common aliases used by various tools
            "INFORMATIONAL": cls.INFO,
            "INFORMATION": cls.INFO,
            "NOTE": cls.LOW,
            "STYLE": cls.INFO,
        }
        return mapping.get(v, cls.INFO)

    def __lt__(self, other: object) -> bool:
        """Enable severity comparisons: CRITICAL > HIGH > MEDIUM > LOW > INFO."""
        if not isinstance(other, Severity):
            return NotImplemented
        order = [
            Severity.INFO,
            Severity.LOW,
            Severity.MEDIUM,
            Severity.HIGH,
            Severity.CRITICAL,
        ]
        return order.index(self) < order.index(other)

    def __le__(self, other: object) -> bool:
        return self < other or self == other

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return not self <= other

    def __ge__(self, other: object) -> bool:
        return self > other or self == other


# Backward compatibility: expose severity order as list of strings
SEVERITY_ORDER = [s.value for s in Severity]


# Tool-specific severity mappings for centralized normalization
# Each key is a tool name, value is a dict mapping tool-specific severity -> CommonFinding severity
TOOL_SEVERITY_MAPPINGS: dict[str, dict[str, str]] = {
    "zap": {
        "informational": "INFO",
        "low": "LOW",
        "medium": "MEDIUM",
        "high": "HIGH",
        "critical": "CRITICAL",
    },
    "opengrep": {
        "error": "HIGH",
        "warning": "MEDIUM",
        "info": "LOW",
    },
    "nuclei": {
        "info": "INFO",
        "low": "LOW",
        "medium": "MEDIUM",
        "high": "HIGH",
        "critical": "CRITICAL",
        "unknown": "INFO",
    },
    "shellcheck": {
        "error": "HIGH",
        "warning": "MEDIUM",
        "info": "LOW",
        "style": "INFO",
    },
}


def map_tool_severity(tool_name: str, severity: str) -> str:
    """Map tool-specific severity to CommonFinding severity.

    This function provides centralized severity mapping for all security tools,
    eliminating duplicated mapping logic across adapters.

    Args:
        tool_name: Name of the security tool (e.g., "zap", "opengrep", "nuclei")
        severity: Tool-specific severity string

    Returns:
        Normalized severity string: CRITICAL, HIGH, MEDIUM, LOW, or INFO

    Examples:
        >>> map_tool_severity("zap", "informational")
        'INFO'
        >>> map_tool_severity("opengrep", "ERROR")
        'HIGH'
        >>> map_tool_severity("nuclei", "critical")
        'CRITICAL'
        >>> map_tool_severity("unknown_tool", "high")
        'HIGH'
    """
    if not severity:
        return "INFO"

    severity_lower = str(severity).strip().lower()

    # Look up tool-specific mapping first
    tool_map = TOOL_SEVERITY_MAPPINGS.get(tool_name.lower(), {})
    if tool_map:
        normalized = tool_map.get(severity_lower)
        if normalized:
            return normalized

    # Fall back to generic normalize_severity for unmapped values
    return normalize_severity(severity)


def normalize_severity(value: str | None) -> str:
    """Normalize severity string to standard levels.

    Returns string value of Severity enum for backward compatibility with existing code.

    Args:
        value: Raw severity string from tool output

    Returns:
        Normalized severity string: CRITICAL, HIGH, MEDIUM, LOW, or INFO
    """
    return Severity.from_string(value).value


# CVSS versions in preference order, most preferred first, by the prefix of a
# finding's `cvss.version` ("3.x", "3.1" and "3.0" are all v3; "4.0" is v4). A
# version not listed, or none at all (SARIF's bare `security-severity` score),
# sorts last. v3.x outranks v4.0 outranks v2.0 (#1356), because the priority
# tier (#1243) and stored history are calibrated on v3 and a v4 base score is
# not on the same scale as a v3 one, whatever their numbers say.
CVSS_VERSION_PREFERENCE: tuple[str, ...] = ("3", "4", "2")


def _cvss_preference(cvss: dict[str, Any]) -> tuple[int, float]:
    """Sort key for `preferred_cvss`: higher is preferred."""
    version = str(cvss.get("version") or "")
    rank = next(
        (
            len(CVSS_VERSION_PREFERENCE) - i
            for i, prefix in enumerate(CVSS_VERSION_PREFERENCE)
            if version.startswith(prefix)
        ),
        0,
    )
    score = cvss.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return rank, -1.0
    return rank, float(score)


def preferred_cvss(candidates: Iterable[Any]) -> dict[str, Any] | None:
    """The one CVSS a finding should carry, of several on offer, or ``None``.

    The single home of JMo's CVSS preference (#1356): a v3.x score outranks a
    v4.0 one, which outranks a v2.0 one, whatever the numbers, and
    within one version the higher score wins; a candidate with no version (or
    one not in `CVSS_VERSION_PREFERENCE`) sorts after every versioned one, and
    a missing score after every scored one. A candidate is chosen whole, so
    its score and vector stay a pair. On a tie the earlier candidate is kept,
    so pass them in a deterministic order. Anything that is not a non-empty
    dict is skipped.

    A consensus finding takes its CVSS from here across all its members
    (#1355); the trivy adapter routes its own per-vulnerability selection
    through this same function (#1356), so the two cannot disagree.
    The SARIF importer's `security-severity` score never carries a version
    (measured on osv-scanner: neither `rules[].properties` nor `help`/
    `fullDescription` state one in a structured field), so it has nothing to
    prefer among and does not call this function.
    """
    best: dict[str, Any] | None = None
    best_key: tuple[int, float] | None = None
    for cvss in candidates:
        if not isinstance(cvss, dict) or not cvss:
            continue
        key = _cvss_preference(cvss)
        if best_key is None or key > best_key:
            best, best_key = cvss, key
    return best


def package_of(dependency: Any) -> str | None:
    """``name@version`` of a dependency finding's package, or ``None``.

    The component `fingerprint(package=)` appends, built in one place so the
    adapters and the report phase's re-keying (`_normalize_paths_and_ids`)
    cannot spell it two ways. ``dependency`` is a finding's `dependency`
    object; anything without a non-empty ``name`` and ``version`` is not one.
    """
    if not isinstance(dependency, dict):
        return None
    name, version = dependency.get("name"), dependency.get("version")
    if isinstance(name, str) and name and isinstance(version, str) and version:
        return f"{name}@{version}"
    return None


def named_advisories(finding: dict[str, Any]) -> list[str]:
    """Every id a finding names its advisory by, as written and each once: its
    ``ruleId``, then its dependency's ``aliases`` in their order. What is not
    text is no id."""
    dependency = finding.get("dependency")
    aliases = dependency.get("aliases") if isinstance(dependency, dict) else None
    ids = [finding.get("ruleId"), *(aliases if isinstance(aliases, list) else [])]
    return list(dict.fromkeys(i for i in ids if isinstance(i, str) and i))


def malicious_package_id(finding: dict[str, Any]) -> str | None:
    """The first id that says the finding's package is malware, or ``None`` (#1984).

    OSV starts such an id with ``MAL-``, in capitals. Only the id decides: a
    title or a text that speaks of malware does not.
    """
    ids = named_advisories(finding)
    return next((i for i in ids if i.startswith("MAL-")), None)


def fingerprint(
    tool: str,
    rule_id: str | None,
    path: str | None,
    start_line: int | None,
    message: str | None,
    start_column: int | None = None,
    commit: str | None = None,
    package: str | None = None,
) -> str:
    """Generate stable fingerprint ID for deduplication.

    Uses SHA256 hash of: tool|ruleId|path|line|message_snippet, with
    ``|column`` appended **only** when ``start_column`` is supplied. So every
    five-argument call hashes exactly as it did before the column existed, and
    an adapter that knows its columns (shellcheck, the SARIF importer) opts in
    to keep two findings on one line apart -- #1242 measured two different
    secrets at columns 82 and 116 collapsing to one id, and deduplication
    dropping the second.

    ``|@commit`` is appended the same way, by a secret scanner's record from
    git history (v2.0.0 Phase 3, G1): a key rotated in place leaves the old
    one in history at the new one's file and line, and without the commit the
    two share an id and deduplication drops one. The message cannot carry it:
    only its first 120 characters are hashed, and gitleaks puts the commit
    after the path.

    ``|pkg:name@version`` is appended the same way, by a dependency scanner
    (#1346; `package_of` builds it): a dependency finding has no line, so
    two installed versions of one package with one advisory differ in
    nothing else the key holds when the tool's message names no version --
    trivy's is the advisory title, and its 47 findings on a real lockfile
    collapsed to 38.

    Args:
        tool: Tool name (e.g., "trufflehog", "opengrep")
        rule_id: Rule or vulnerability ID
        path: File path where finding occurred
        start_line: Line number (0 if not applicable)
        message: Finding message or description
        start_column: Column number when the tool reports one; ``None`` (the
            default) leaves the five-component form untouched. ``0`` is a
            column, not an absence.
        commit: The commit a record from git history names; ``None`` for
            everything else.
        package: ``name@version`` of a dependency finding's package
            (`package_of`); ``None`` for everything else.

    Returns:
        Hex string of length FINGERPRINT_LENGTH for stable deduplication
    """
    snippet = (message or "").strip()[:MESSAGE_SNIPPET_LENGTH]
    base = f"{tool}|{rule_id or ''}|{path or ''}|{start_line or 0}|{snippet}"
    if start_column is not None:
        base = f"{base}|{start_column}"
    if commit:
        base = f"{base}|@{commit}"
    if package:
        base = f"{base}|pkg:{package}"
    return hashlib.sha256(base.encode("utf-8")).hexdigest()[:FINGERPRINT_LENGTH]


def target_id(adapter_id: str, target_type: str, target_name: str) -> str:
    """A finding's id in a report: the adapter's id, scoped to its target (#1309).

    ``fingerprint`` hashes what the finding is: tool, rule, scan-root-relative
    path, line, message. The same file in two repositories of one scan hashes
    alike, so deduplication kept the first and deleted the second. The report
    phase knows which target an output came from and the adapter does not, so
    it derives the id here, from the adapter's own, for every finding. It cannot
    recompute an adapter's id from the finding's fields (zap and nuclei hash a
    URL, not ``location.path``), and a third-party adapter would never be
    passed a new keyword argument.

    ``target_type`` is the scan's word for the kind of target (``repo``,
    ``image``, ``iac``, ``url``, ``gitlab``, ``k8s``) and ``target_name`` the
    name of its results folder, so renaming a checkout changes every id in it.

    Same format as `fingerprint`: hex SHA256, FINGERPRINT_LENGTH characters.
    """
    base = f"{adapter_id}|target:{target_type}:{target_name}"
    return hashlib.sha256(base.encode("utf-8")).hexdigest()[:FINGERPRINT_LENGTH]


def extract_code_snippet(
    file_path: str,
    start_line: int,
    context_lines: int = 2,
) -> dict[str, Any] | None:
    """Extract code snippet around a specific line for context.

    Args:
        file_path: Path to source file
        start_line: Line number where finding occurred (1-indexed)
        context_lines: Number of context lines before and after (default: 2)

    Returns:
        Dictionary with snippet, startLine, endLine, language or None if file not readable
    """
    from pathlib import Path

    try:
        p = Path(file_path)
        if not p.exists() or not p.is_file():
            return None

        # Read file lines
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        if not lines:
            return None

        # Calculate snippet bounds (convert to 0-indexed)
        line_idx = max(0, start_line - 1)
        snippet_start = max(0, line_idx - context_lines)
        snippet_end = min(len(lines), line_idx + context_lines + 1)

        # Extract snippet
        snippet_lines = lines[snippet_start:snippet_end]
        snippet = "\n".join(
            f"{i + snippet_start + 1}: {line}" for i, line in enumerate(snippet_lines)
        )

        # Infer language from extension
        ext_map = {
            ".py": "python",
            ".js": "javascript",
            ".ts": "typescript",
            ".go": "go",
            ".rs": "rust",
            ".java": "java",
            ".c": "c",
            ".cpp": "cpp",
            ".rb": "ruby",
            ".php": "php",
            ".sh": "bash",
            ".yaml": "yaml",
            ".yml": "yaml",
            ".json": "json",
            ".xml": "xml",
            ".html": "html",
            ".css": "css",
            ".sql": "sql",
            ".dockerfile": "dockerfile",
            ".tf": "terraform",
        }
        language = ext_map.get(p.suffix.lower(), "text")
        if p.name.lower() == "dockerfile":
            language = "dockerfile"

        return {
            "snippet": snippet,
            "startLine": snippet_start + 1,  # 1-indexed
            "endLine": snippet_end,  # 1-indexed (exclusive)
            "language": language,
        }
    except (OSError, UnicodeDecodeError, IndexError) as e:
        # File read errors, encoding issues, or line indexing errors
        logger.debug(f"Failed to read code snippet from {file_path}:{start_line}: {e}")
        return None
    except Exception as e:  # Acceptable: code snippet extraction is best-effort
        logger.debug(
            f"Unexpected error reading code snippet from {file_path}:{start_line}: {e}"
        )
        return None
