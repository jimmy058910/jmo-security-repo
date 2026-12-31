"""
Centralized input validation module for JMo Security.

This module provides security-focused validation helpers for:
- File paths (path traversal prevention)
- Tool names (valid scanner names only)
- Version strings (URL injection prevention)
- CLI arguments (general input sanitization)

Security Philosophy:
- Defense in depth: Multiple validation layers
- Fail-secure: Reject invalid input rather than sanitize
- Allowlist over blocklist: Validate against known-good patterns

Created as part of S2 Input Validation Sweep.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from scripts.core.tool_registry import ToolRegistry

logger = logging.getLogger(__name__)


# =============================================================================
# Version Validation
# =============================================================================

# Regex for validating version strings (security: prevent URL injection)
# Accepts: 1.0.0, v1.0.0, 1.0.0-rc1, 1.0.0+build123, 1.0.0-alpha.1
# Rejects: ../etc/passwd, 1.0.0?malicious, 1.0.0#anchor
VERSION_PATTERN = re.compile(
    r"^v?[0-9]+(\.[0-9]+)*(-[a-zA-Z0-9]+(\.[a-zA-Z0-9]+)*)?(\+[a-zA-Z0-9]+)?$"
)

# Characters that could enable URL/path injection in version strings
DANGEROUS_VERSION_CHARS = [
    "../",
    "..\\",
    "?",
    "#",
    "&",
    ";",
    "|",
    "$",
    "`",
    "\n",
    "\r",
    "\x00",
]


def validate_version(version: str, tool_name: str = "unknown") -> bool:
    """
    Validate version string format to prevent URL/path injection.

    Security: Version strings are interpolated into download URLs.
    Malicious versions like "../" could cause path traversal or URL injection.

    Args:
        version: Version string to validate
        tool_name: Tool name for error logging

    Returns:
        True if version is valid, False otherwise

    Examples:
        >>> validate_version("1.0.0", "trivy")
        True
        >>> validate_version("v1.2.3-rc1", "opengrep")
        True
        >>> validate_version("../etc/passwd", "malicious")
        False
        >>> validate_version("1.0.0?evil=true", "malicious")
        False
    """
    if not version:
        logger.error(f"Empty version string for tool {tool_name}")
        return False

    if not VERSION_PATTERN.match(version):
        logger.error(
            f"Invalid version format for {tool_name}: '{version}'. "
            f"Version must be semver-like (e.g., '1.0.0', 'v1.2.3-rc1')"
        )
        return False

    # Additional security checks for dangerous characters
    for char in DANGEROUS_VERSION_CHARS:
        if char in version:
            logger.error(
                f"Dangerous character '{char}' in version for {tool_name}: '{version}'"
            )
            return False

    return True


# =============================================================================
# Path Validation
# =============================================================================

# Characters that should never appear in path components
# Includes shell metacharacters to prevent command injection
DANGEROUS_PATH_CHARS = [
    "<",
    ">",
    "|",
    "?",
    "*",
    '"',  # Windows dangerous chars
    "\x00",
    "\n",
    "\r",  # Control characters
    ";",
    "&",
    "$",
    "`",
    "'",  # Shell metacharacters
    "(",
    ")",
    "{",
    "}",  # Shell grouping
]


def validate_path_safe(path: Path | str, context: str = "path") -> bool:
    """
    Validate that a path doesn't contain traversal sequences or dangerous characters.

    This is a DETECTION function - it returns False for dangerous paths
    rather than attempting to sanitize them.

    Args:
        path: Path to validate (Path or string)
        context: Description of path usage for logging

    Returns:
        True if path is safe, False if potentially dangerous

    Examples:
        >>> validate_path_safe(Path("/valid/path"), "repo")
        True
        >>> validate_path_safe("../../../etc/passwd", "user input")
        False
        >>> validate_path_safe("normal/path", "config")
        True
    """
    path_str = str(path)

    # Check for traversal sequences
    if ".." in path_str:
        logger.warning(f"Path traversal detected in {context}: '{path_str}'")
        return False

    # Check for null bytes (can bypass security checks)
    if "\x00" in path_str:
        logger.warning(f"Null byte in {context}: '{path_str}'")
        return False

    # Check for dangerous characters
    for char in DANGEROUS_PATH_CHARS:
        if char in path_str:
            logger.warning(f"Dangerous character '{char}' in {context}: '{path_str}'")
            return False

    return True


def validate_path_within_base(path: Path, base_dir: Path) -> bool:
    """
    Validate that a path is within the expected base directory.

    Security: Prevents path traversal attacks by ensuring resolved path
    stays within the allowed directory.

    Args:
        path: Path to validate
        base_dir: Base directory that path must be within

    Returns:
        True if path is within base_dir, False otherwise

    Examples:
        >>> validate_path_within_base(Path("/app/results/repo1"), Path("/app/results"))
        True
        >>> validate_path_within_base(Path("/app/results/../etc"), Path("/app/results"))
        False
    """
    try:
        resolved_path = path.resolve()
        resolved_base = base_dir.resolve()

        # Use is_relative_to (Python 3.9+) or try/except for older versions
        try:
            resolved_path.relative_to(resolved_base)
            return True
        except ValueError:
            logger.warning(
                f"Path '{path}' resolves outside base directory '{base_dir}'"
            )
            return False
    except (OSError, ValueError) as e:
        logger.warning(f"Path validation failed: {e}")
        return False


def sanitize_path_component(component: str) -> str:
    """
    Sanitize a single path component (filename or directory name).

    This removes or replaces dangerous characters to create a safe
    filename. Use this when you need to CREATE a path component from
    user input.

    Args:
        component: Raw path component to sanitize

    Returns:
        Sanitized component safe for use in paths

    Examples:
        >>> sanitize_path_component("normal-repo")
        'normal-repo'
        >>> sanitize_path_component("../../../etc/passwd")
        '______etc_passwd'
        >>> sanitize_path_component("nginx:latest")
        'nginx_latest'
    """
    if not component:
        return "unknown"

    result = component

    # Replace path separators
    result = result.replace("/", "_")
    result = result.replace("\\", "_")

    # Replace Windows dangerous characters
    for char in ["<", ">", ":", '"', "|", "?", "*"]:
        result = result.replace(char, "_")

    # Replace control characters
    result = re.sub(r"[\x00-\x1f\x7f]", "_", result)

    # Handle traversal sequences
    while ".." in result:
        result = result.replace("..", "_")

    # Strip leading dots (hidden files)
    while result.startswith("."):
        result = result[1:]

    # Fallback for empty result
    if not result or not result.strip():
        return "unknown"

    return result


# =============================================================================
# Tool Name Validation
# =============================================================================

# Pattern for valid tool names (alphanumeric, hyphens, underscores, plus signs)
TOOL_NAME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9_+-]*$")


def validate_tool_name(tool_name: str, registry: ToolRegistry | None = None) -> bool:
    """
    Validate tool name format and optionally check against registry.

    Args:
        tool_name: Tool name to validate
        registry: Optional ToolRegistry to verify tool exists

    Returns:
        True if tool name is valid, False otherwise

    Examples:
        >>> validate_tool_name("trivy")
        True
        >>> validate_tool_name("osv-scanner")
        True
        >>> validate_tool_name("; rm -rf /")
        False
    """
    if not tool_name:
        logger.error("Empty tool name")
        return False

    # Check format
    if not TOOL_NAME_PATTERN.match(tool_name):
        logger.error(
            f"Invalid tool name format: '{tool_name}'. "
            f"Tool names must start with a letter and contain only "
            f"alphanumeric characters, hyphens, underscores, or plus signs."
        )
        return False

    # Length check (reasonable bounds)
    if len(tool_name) > 50:
        logger.error(f"Tool name too long: '{tool_name}' ({len(tool_name)} chars)")
        return False

    # Check against registry if provided
    if registry is not None:
        if registry.get_tool(tool_name) is None:
            logger.warning(f"Unknown tool: '{tool_name}' (not in registry)")
            # This is a warning, not an error - allow unknown tools
            # but log for visibility

    return True


# =============================================================================
# Cron Expression Validation
# =============================================================================

# Pattern for cron schedule expressions
# Format: minute hour day-of-month month day-of-week
# Each field can be: number, *, range (1-5), step (*/5, 1-10/2), list (1,2,3)
# Pattern breakdown:
#   - \*(/[0-9]+)?           : * or */N (every N)
#   - [0-9]+(-[0-9]+)?(/[0-9]+)?  : number, or range, with optional step
CRON_FIELD_PATTERN = r"(\*(/[0-9]+)?|[0-9]+(-[0-9]+)?(/[0-9]+)?)(,(\*(/[0-9]+)?|[0-9]+(-[0-9]+)?(/[0-9]+)?))*"

# POSIX cron defines three-letter names for the month and day-of-week fields,
# and GitHub Actions, Vixie cron and croniter all accept them. The numeric-only
# pattern above rejected them, so `jmo schedule create --cron "0 2 * * MON"`
# succeeded and `jmo schedule install` then refused the schedule it had just
# written -- this validator was the only thing in the stack saying no (#927).
#
# The names are spelled out rather than matched as [A-Za-z]{3} on purpose: an
# explicit alternation cannot admit a three-letter word that is not a real
# month or weekday, so widening the format check does not widen what reaches
# the shell. Names are legal ONLY in these two fields -- minute, hour and
# day-of-month stay numeric, exactly as cron requires.
CRON_MONTH_NAMES = "JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC"
CRON_DOW_NAMES = "SUN|MON|TUE|WED|THU|FRI|SAT"


def _cron_named_field_pattern(names: str) -> str:
    """Build a field pattern accepting numbers or ``names``, in ranges and lists."""
    term = rf"(\*(/[0-9]+)?|([0-9]+|{names})(-([0-9]+|{names}))?(/[0-9]+)?)"
    return rf"{term}(,{term})*"


CRON_MONTH_FIELD_PATTERN = _cron_named_field_pattern(CRON_MONTH_NAMES)
CRON_DOW_FIELD_PATTERN = _cron_named_field_pattern(CRON_DOW_NAMES)

CRON_SCHEDULE_PATTERN = re.compile(
    rf"^{CRON_FIELD_PATTERN}\s+{CRON_FIELD_PATTERN}\s+{CRON_FIELD_PATTERN}\s+"
    rf"{CRON_MONTH_FIELD_PATTERN}\s+{CRON_DOW_FIELD_PATTERN}$",
    re.IGNORECASE,
)

# Characters that should never appear in cron expressions
DANGEROUS_CRON_CHARS = [";", "|", "&", "$", "`", "(", ")", "{", "}", "<", ">", "'", '"']


def validate_cron_expression(cron_expr: str) -> bool:
    """
    Validate cron schedule expression format.

    Security: Cron expressions are used in command construction.
    Validate format to prevent injection attacks.

    Args:
        cron_expr: Cron expression to validate (5 fields)

    Returns:
        True if expression is valid, False otherwise

    Examples:
        >>> validate_cron_expression("0 2 * * *")
        True
        >>> validate_cron_expression("*/15 * * * *")
        True
        >>> validate_cron_expression("0 2 * * *; rm -rf /")
        False
    """
    if not cron_expr:
        logger.error("Empty cron expression")
        return False

    # Check for dangerous characters
    for char in DANGEROUS_CRON_CHARS:
        if char in cron_expr:
            logger.error(
                f"Dangerous character '{char}' in cron expression: '{cron_expr}'"
            )
            return False

    # Check for command injection patterns
    if "\n" in cron_expr or "\r" in cron_expr:
        logger.error(f"Newline in cron expression: '{cron_expr}'")
        return False

    # Validate cron format
    if not CRON_SCHEDULE_PATTERN.match(cron_expr.strip()):
        logger.error(
            f"Invalid cron format: '{cron_expr}'. "
            f"Expected 5-field cron expression (e.g., '0 2 * * *')"
        )
        return False

    return True


# =============================================================================
# URL Validation
# =============================================================================

# Pattern for valid URLs (http/https only)
URL_PATTERN = re.compile(
    r"^https?://"  # http:// or https://
    r"[a-zA-Z0-9]"  # Domain starts with alphanumeric
    r"[a-zA-Z0-9\-\.]*"  # Domain body
    r"[a-zA-Z0-9]"  # Domain ends with alphanumeric
    r"(:\d{1,5})?"  # Optional port
    r"(/[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]*)?$"  # Path and query
)


def validate_url(url: str) -> bool:
    """
    Validate URL format for DAST scanning.

    Security: Only allow http/https URLs to prevent file:// or other
    protocol injection attacks.

    Args:
        url: URL to validate

    Returns:
        True if URL is valid http/https URL, False otherwise

    Examples:
        >>> validate_url("https://example.com")
        True
        >>> validate_url("http://localhost:8080/api")
        True
        >>> validate_url("file:///etc/passwd")
        False
        >>> validate_url("javascript:alert(1)")
        False
    """
    if not url:
        logger.error("Empty URL")
        return False

    # Must start with http:// or https://
    if not url.startswith("http://") and not url.startswith("https://"):
        logger.error(f"Invalid URL protocol: '{url}' (only http/https allowed)")
        return False

    # Check for dangerous injection patterns
    dangerous_patterns = ["javascript:", "data:", "file:", "ftp:", "\\n", "\\r"]
    for pattern in dangerous_patterns:
        if pattern.lower() in url.lower():
            logger.error(f"Dangerous pattern in URL: '{url}'")
            return False

    # Basic URL format validation
    if not URL_PATTERN.match(url):
        logger.error(f"Invalid URL format: '{url}'")
        return False

    # The pattern takes any five digits, and a port TCP has not made the
    # first reader to ask for it raise (zap's plan failed every tool).
    try:
        _ = urlsplit(url).port  # raises ValueError for a port out of range
    except ValueError:
        logger.error(f"Invalid port in URL: '{url}'")
        return False

    return True


# =============================================================================
# Schedule Name Validation
# =============================================================================

# Pattern for valid schedule names
SCHEDULE_NAME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,63}\Z")


def validate_schedule_name(name: str) -> bool:
    """
    Validate schedule name for cron installation.

    Security: Schedule names are used in cron comments and markers.
    Invalid characters could enable cron injection.

    Args:
        name: Schedule name to validate

    Returns:
        True if name is valid, False otherwise

    Examples:
        >>> validate_schedule_name("nightly-deep")
        True
        >>> validate_schedule_name("weekly_balanced")
        True
        >>> validate_schedule_name("evil; rm -rf /")
        False
    """
    if not name:
        logger.error("Empty schedule name")
        return False

    if not SCHEDULE_NAME_PATTERN.match(name):
        logger.error(
            f"Invalid schedule name: '{name}'. "
            f"Schedule names must start with a letter, be 1-64 characters, "
            f"and contain only alphanumeric characters, hyphens, or underscores."
        )
        return False

    return True


# =============================================================================
# Container Image Validation
# =============================================================================

# Docker's grammar for an image reference (distribution's `reference`
# package): what a `docker pull`, a `FROM` or an `image:` must be for Docker to
# accept it. `[registry[:port]/]repository[:tag][@digest]`. JMo's rule for the
# first component (#1405): a registry only when it holds `.` or `:` or is
# exactly `localhost`; anything else is a repository path, which is lower case.
# Match it whole, with `fullmatch`.
_PATH_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_DOMAIN_COMPONENT = r"(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])"
_REGISTRY = (
    r"(?:localhost(?::[0-9]+)?"
    rf"|{_DOMAIN_COMPONENT}(?:\.{_DOMAIN_COMPONENT})+(?::[0-9]+)?"
    rf"|{_DOMAIN_COMPONENT}:[0-9]+)/"
)
IMAGE_REFERENCE_PATTERN = re.compile(
    rf"(?:{_REGISTRY})?{_PATH_COMPONENT}(?:/{_PATH_COMPONENT})*"
    r"(?::\w[\w.-]{0,127})?"
    r"(?:@[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*:[0-9a-fA-F]{32,})?",
    re.ASCII,
)


def validate_container_image(image: str) -> bool:
    """
    Validate container image reference format.

    The repository path must be lower case, as Docker requires, so `MyApp:1`
    and `ghcr.io/Org/app` are refused: by `--image`, `--images-file` and
    scheduled scans alike. So is `Org/app`, by JMo's rule (#1405) that a first
    component is a registry only when it holds `.` or `:` or is `localhost`;
    Docker would read `Org` as a registry host.

    Args:
        image: Container image reference to validate

    Returns:
        True if image reference is valid, False otherwise

    Examples:
        >>> validate_container_image("nginx:latest")
        True
        >>> validate_container_image("ghcr.io/owner/repo:v1.2.3")
        True
        >>> validate_container_image("registry.example.com:5000/team/app:1.2")
        True
        >>> validate_container_image("; rm -rf /")
        False
    """
    problem = image_reference_problem(image)
    if problem is not None:
        logger.error(problem)
        return False
    return True


def image_reference_problem(image: str) -> str | None:
    """Why `validate_container_image` refuses `image`, or None when it does
    not, without logging: for a caller that reports the refusal itself."""
    if not image:
        return "Empty container image reference"

    # Check for dangerous characters
    dangerous_chars = [
        ";",
        "|",
        "&",
        "$",
        "`",
        "(",
        ")",
        "{",
        "}",
        "<",
        ">",
        "'",
        '"',
        " ",
    ]
    for char in dangerous_chars:
        if char in image:
            return f"Dangerous character '{char}' in image reference: '{image}'"

    # Length check
    if len(image) > 255:
        return f"Image reference too long: '{image}' ({len(image)} chars)"

    # Basic format validation
    if not IMAGE_REFERENCE_PATTERN.fullmatch(image):
        return f"Invalid container image format: '{image}'"

    return None


# =============================================================================
# GitLab URL Validation
# =============================================================================

GITLAB_DEFAULT_URL = "https://gitlab.com"
_URL_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://")
# `git@host:group/project`: the address git's ssh transport takes, which is not
# a URL and not a host name with a port (`host:8443` has no `@` before the colon).
_SCP_ADDRESS = re.compile(r"[^/:@\s]+@[^/:\s]+:")
# No GitLab base URL holds these, and urllib, curl and git do not agree on what
# they end or hide: whitespace and control characters (urllib drops some), a
# backslash (read as a slash by some parsers), and `?` and `#` (end the authority,
# and swallow the `/<project>.git` appended to the base).
_URL_UNSAFE = re.compile(r"[\s\x00-\x1f\x7f\\?#]")
_GITLAB_URL_HAS_AT_SIGN = (
    "the GitLab URL has an @ before its host, which git takes to end the user "
    "name; credentials go in --gitlab-token or GITLAB_TOKEN, not in the URL"
)


def gitlab_clone_base(raw: str | None) -> str:
    """The URL a GitLab project is cloned from, as `<base>/<full_path>.git`.

    Whatever the user typed is the host: nothing here substitutes another one.
    A value with no scheme is a host name (`gitlab.example.com`, with a port or
    a sub-path if the instance has one) and is cloned over https. Nothing or
    whitespace is the documented default, gitlab.com. An `http://` or `https://`
    URL is kept as it was written, with its scheme in lower case.

    The two forms then go through one check, the URL that would be cloned: it
    must parse, with scheme http or https, a host, no `@` before the host and a
    valid port, no `%` in the host or port, and the host must not be `http` or
    `https`, with or without a root dot (a scheme mistyped as `https/host`,
    `https:/host` or `https./host` would otherwise be a host called `https`).

    Raises:
        ValueError: The value names a transport the scan does not clone over
            (`ssh://`, `git@host:path`, `ftp://`, ...), no host, or a host that
            another reader of the URL would not take it to name (a user or `@`
            before it, a backslash, whitespace, `?`, `#`, a scheme word, a `%`
            escape). The message is the reason the target is abandoned. It
            never repeats the value, which may carry credentials the user typed
            into it; the token is passed by `--gitlab-token`, not here.
    """
    url = (raw or "").strip()
    if not url:
        return GITLAB_DEFAULT_URL
    if _URL_UNSAFE.search(url):
        raise ValueError(
            "the GitLab URL has whitespace, a backslash, ? or # in it, which "
            "git and the URL parser read differently"
        )
    if "://" in url:
        scheme = _URL_SCHEME.match(url)
        if scheme is None:
            raise ValueError("the GitLab URL has an unrecognisable scheme")
        name = scheme.group(1).lower()
        if name not in ("http", "https"):
            raise ValueError(
                f"unsupported GitLab URL scheme {name}:// "
                "(use http://, https:// or a bare host name)"
            )
        base = name + url[len(name) :]
    elif _SCP_ADDRESS.match(url):
        raise ValueError(
            "unsupported GitLab URL form user@host:path "
            "(use http://, https:// or a bare host name)"
        )
    elif "@" in url:
        raise ValueError(_GITLAB_URL_HAS_AT_SIGN)
    elif url.startswith("/"):
        raise ValueError("the GitLab URL does not start with a host name")
    else:
        base = f"https://{url}"
    base = base.rstrip("/")
    try:
        parts = urlsplit(base)
        _ = parts.port  # raises ValueError for a port out of range
    except ValueError:
        raise ValueError("the GitLab URL is not a valid URL") from None
    if "@" in parts.netloc:
        raise ValueError(_GITLAB_URL_HAS_AT_SIGN)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("the GitLab URL names no host")
    # `rstrip(".")`: a DNS name may end in a root dot, so `https.` is `https`.
    if parts.hostname.rstrip(".") in ("http", "https"):
        raise ValueError(
            "the GitLab URL's host is a scheme word (http or https): a scheme "
            "was mistyped, as in https:/host or https//host"
        )
    if "%" in parts.netloc:
        raise ValueError(
            "the GitLab URL has a % escape in its host or port: no GitLab host "
            "is written with one, and a client may decode it to another host"
        )
    if parts.netloc.endswith(":"):
        raise ValueError("the GitLab URL has a ':' with no port after it")
    return base


# =============================================================================
# Integer Range Validation
# =============================================================================


def validate_positive_int(
    value: int | str, name: str, max_value: int = 2**31 - 1
) -> bool:
    """
    Validate positive integer value within bounds.

    Args:
        value: Value to validate (int or string representation)
        name: Parameter name for error messages
        max_value: Maximum allowed value (default: INT32_MAX)

    Returns:
        True if value is valid positive integer within bounds

    Examples:
        >>> validate_positive_int(600, "timeout")
        True
        >>> validate_positive_int(-1, "timeout")
        False
        >>> validate_positive_int(999999999999, "timeout")
        False
    """
    try:
        int_value = int(value)
    except (ValueError, TypeError):
        logger.error(f"Invalid integer for {name}: '{value}'")
        return False

    if int_value < 1:
        logger.error(f"{name} must be positive, got {int_value}")
        return False

    if int_value > max_value:
        logger.error(f"{name} too large: {int_value} (max: {max_value})")
        return False

    return True


def validate_non_negative_int(
    value: int | str, name: str, max_value: int = 2**31 - 1
) -> bool:
    """
    Validate non-negative integer value within bounds.

    Args:
        value: Value to validate
        name: Parameter name for error messages
        max_value: Maximum allowed value

    Returns:
        True if value is valid non-negative integer within bounds
    """
    try:
        int_value = int(value)
    except (ValueError, TypeError):
        logger.error(f"Invalid integer for {name}: '{value}'")
        return False

    if int_value < 0:
        logger.error(f"{name} must be non-negative, got {int_value}")
        return False

    if int_value > max_value:
        logger.error(f"{name} too large: {int_value} (max: {max_value})")
        return False

    return True


# =============================================================================
# Output Sanitization (Subprocess Output Security)
# =============================================================================

# Patterns to redact from subprocess output to prevent information leakage
# Each tuple is (regex_pattern, replacement, flags)
# ORDER MATTERS: More specific patterns should come before generic ones
OUTPUT_SANITIZATION_PATTERNS: list[tuple[str, str, int]] = [
    # SSH private key content indicators (RSA, DSA, EC, OPENSSH, etc.)
    # MUST come first - before generic "key:" pattern can break the header
    (
        r"-----BEGIN\s+(?:[A-Z]+\s+)*PRIVATE\s+KEY-----.*?-----END\s+(?:[A-Z]+\s+)*PRIVATE\s+KEY-----",
        "***PRIVATE KEY REDACTED***",
        re.DOTALL,
    ),
    # GitHub tokens (ghp_, gho_, ghu_, ghs_, ghr_) - specific patterns first
    (r"gh[pousr]_[a-zA-Z0-9]{36,}", "***GITHUB_TOKEN_REDACTED***", 0),
    # GitLab tokens (glpat-)
    (r"glpat-[a-zA-Z0-9\-_]{20,}", "***GITLAB_TOKEN_REDACTED***", 0),
    # AWS access key IDs
    (r"AKIA[0-9A-Z]{16}", "***AWS_KEY_REDACTED***", 0),
    # Bearer tokens in headers
    (r"Bearer\s+\S+", "Bearer ***REDACTED***", re.IGNORECASE),
    # Basic auth in URLs (user:pass@host)
    (r"(https?://)[^:]+:[^@]+@", r"\1***:***@", re.IGNORECASE),
    # API keys and tokens (common patterns: hex strings of specific lengths)
    (
        r"(['\"]?(?:api[_-]?key|access[_-]?token|secret[_-]?key)['\"]?\s*[:=]\s*['\"]?)[a-zA-Z0-9_\-]{20,}",
        r"\1***REDACTED***",
        re.IGNORECASE,
    ),
    # Tokens, keys, passwords, secrets with assignment (generic - comes after specific)
    # Only match when followed by value characters (not just whitespace/newline)
    (
        r"(token|password|secret|credential|auth)[=:]\s*\S+",
        r"\1=***REDACTED***",
        re.IGNORECASE,
    ),
    # Home directory paths on Unix (Linux/macOS)
    (r"/home/[^/\s:]+", "/home/***USER***", 0),
    (r"/Users/[^/\s:]+", "/Users/***USER***", 0),
    # Home directory paths on Windows
    (r"C:\\Users\\[^\\]+", r"C:\\Users\\***USER***", re.IGNORECASE),
    (r"C:/Users/[^/]+", "C:/Users/***USER***", re.IGNORECASE),
    # Windows user profile via environment variable patterns
    (r"%USERPROFILE%", "***USERPROFILE***", re.IGNORECASE),
    # Generic long hex strings that might be secrets (40+ chars)
    (
        r"(['\"]?(?:secret|token|key|password)['\"]?\s*[:=]\s*['\"]?)[a-fA-F0-9]{40,}",
        r"\1***REDACTED***",
        re.IGNORECASE,
    ),
]


def sanitize_subprocess_output(output: str, max_length: int = 500) -> str:
    """
    Sanitize subprocess output to remove sensitive information.

    This function redacts sensitive data from subprocess output before it's
    logged or included in error messages. It prevents information leakage of:
    - User home directory paths
    - Tokens, passwords, API keys
    - Authentication credentials
    - Private key content

    Security Note:
        This is a defense-in-depth measure. It should not be relied upon as
        the sole protection against credential exposure. Prefer not capturing
        sensitive data in the first place.

    Args:
        output: Raw subprocess output string (stdout or stderr)
        max_length: Maximum length of returned string (default: 500)

    Returns:
        Sanitized output with sensitive information redacted and truncated

    Examples:
        >>> sanitize_subprocess_output("Error: /home/jimmy/project/file.py not found")
        'Error: /home/***USER***/project/file.py not found'

        >>> sanitize_subprocess_output("token=ghp_abc123xyz")
        'token=***REDACTED***'

        >>> sanitize_subprocess_output("Failed to connect to https://user:pass@api.example.com")
        'Failed to connect to https://***:***@api.example.com'
    """
    if not output:
        return ""

    result = output

    # Apply all sanitization patterns
    for pattern, replacement, flags in OUTPUT_SANITIZATION_PATTERNS:
        try:
            result = re.sub(pattern, replacement, result, flags=flags)
        except re.error as e:
            # Log regex errors but continue with other patterns
            logger.debug(f"Regex error in sanitization pattern: {e}")
            continue

    # Truncate to max length
    if len(result) > max_length:
        result = result[:max_length] + "... [truncated]"

    return result


def sanitize_error_message(error_msg: str) -> str:
    """
    Sanitize an error message for safe logging or user display.

    Similar to sanitize_subprocess_output but specifically for error messages.
    Uses a shorter max length (200 chars) suitable for log messages.

    Args:
        error_msg: Error message to sanitize

    Returns:
        Sanitized error message

    Examples:
        >>> sanitize_error_message("pip install failed: /home/jimmy/.cache/pip error")
        'pip install failed: /home/***USER***/.cache/pip error'
    """
    return sanitize_subprocess_output(error_msg, max_length=200)


def sanitize_url_for_logging(url: str) -> str:
    """
    Sanitize a URL for safe logging, removing credentials.

    Specifically handles URL credential patterns more carefully than
    the general sanitization function.

    Args:
        url: URL that may contain credentials

    Returns:
        URL with credentials redacted

    Examples:
        >>> sanitize_url_for_logging("https://oauth2:glpat-xxx@gitlab.com/repo.git")
        'https://***:***@gitlab.com/repo.git'

        >>> sanitize_url_for_logging("https://user:password@github.com/repo.git")
        'https://***:***@github.com/repo.git'

        >>> sanitize_url_for_logging("https://github.com/repo.git")
        'https://github.com/repo.git'
    """
    if not url:
        return ""

    # Pattern for credentials in URL: protocol://user:pass@host
    result = re.sub(
        r"(https?://)[^:/@]+:[^@]+@", r"\1***:***@", url, flags=re.IGNORECASE
    )

    # Also catch token patterns in query strings
    result = re.sub(
        r"([?&](?:token|key|secret|password|auth)[=])[^&]+",
        r"\1***REDACTED***",
        result,
        flags=re.IGNORECASE,
    )

    return result
