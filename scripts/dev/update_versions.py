#!/usr/bin/env python3
"""
Update tool versions across Dockerfile, install_tools.sh, and versions.yaml.

This script provides automated version management for all external security tools
used by JMo Security Suite. It serves as Layer 4 of the 5-layer version management
system described in ROADMAP.md #14.

Usage:
  # Validate all versions exist upstream BEFORE building (RECOMMENDED)
  python3 scripts/dev/update_versions.py --validate

  # Check for latest versions of all tools (exits 0 even if outdated, and 3 if
  # the latest version of a tool could not be looked up)
  python3 scripts/dev/update_versions.py --check-latest

  # Opt into strict gating: exit 1 if outdated tools are found
  python3 scripts/dev/update_versions.py --check-latest --fail-if-outdated

  # Emit JSON manifest with semver bump classification (for auto-PR automation)
  python3 scripts/dev/update_versions.py --classify

  # Update specific tool
  python3 scripts/dev/update_versions.py --tool trivy --version 0.68.0

  # Sync the Dockerfile from versions.yaml (the workflows read it at run time,
  # through scripts/dev/tool_pins.py, so --sync fails if one carries a copy)
  python3 scripts/dev/update_versions.py --sync

  # Generate version consistency report
  python3 scripts/dev/update_versions.py --report

  # Check for outdated tools and create GitHub issues
  python3 scripts/dev/update_versions.py --check-outdated --create-issues

Requirements:
  - PyYAML: pip install pyyaml
  - packaging: pip install packaging (for semver bump classification)
  - GitHub CLI (gh) for --create-issues
  - Internet connection for GitHub API access

Exit codes:
  0: Success (outdated tools are informational, not an error — use
     --fail-if-outdated for strict CI gating)
  1: Validation errors OR strict-gating triggered OR real operational failure
  2: Missing dependencies
  3: --check-latest or --update-all could not look up the latest version of at
     least one tool; the last line names each. It goes before the 1 of
     --fail-if-outdated. --update-all has updated the other tools.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML not installed. Run: pip install pyyaml", file=sys.stderr)
    sys.exit(2)

try:
    from packaging.version import InvalidVersion, Version
except ImportError:
    print("ERROR: packaging not installed. Run: pip install packaging", file=sys.stderr)
    sys.exit(2)

# Paths
REPO_ROOT = Path(__file__).parent.parent.parent

# Run directly (`python scripts/dev/update_versions.py`) and sys.path[0] is
# scripts/dev, not the repo root - so scripts.core is not importable without
# this. Same bootstrap as scripts/dev/check_doc_links.py.
if __package__ in (None, ""):  # pragma: no cover - only on direct execution
    sys.path.insert(0, str(REPO_ROOT))

from scripts.core.unicode_utils import harden_console_streams  # noqa: E402

# The variable stem of each pin, where `key.upper()` does not produce it. It
# lives with the reader the workflows run, so the Dockerfile and the workflows
# cannot name a pin two ways.
from scripts.dev.tool_pins import VERSION_VAR_ALIASES  # noqa: E402

VERSIONS_YAML = REPO_ROOT / "versions.yaml"

# Registry entries deliberately not pinned in the image, so
# having no match is correct rather than a defect. The manual-install tools
# that needed this left in v2.0.0; every remaining entry ships in the image.
UNPINNED_BY_DESIGN: set[str] = set()

DOCKERFILE = REPO_ROOT / "Dockerfile"
INSTALL_TOOLS = REPO_ROOT / "scripts" / "dev" / "install_tools.sh"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
ACTIONS_DIR = REPO_ROOT / ".github" / "actions"

# The exit code for a lookup that failed. release.yml and maintenance.yml read it.
EXIT_LOOKUP_FAILED = 3

# ANSI colors
BLUE = "\033[0;34m"
GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
RED = "\033[0;31m"
NC = "\033[0m"  # No Color


def log(msg: str) -> None:
    """Print info message."""
    print(f"{BLUE}[update]{NC} {msg}")


def ok(msg: str) -> None:
    """Print success message."""
    print(f"{GREEN}[ok]{NC} {msg}")


def warn(msg: str) -> None:
    """Print warning message."""
    print(f"{YELLOW}[warn]{NC} {msg}")


def err(msg: str) -> None:
    """Print error message."""
    print(f"{RED}[err]{NC} {msg}", file=sys.stderr)


def _normalize_version(v: str) -> str:
    """Strip leading `v`, trailing `-stable`/`-static`, and similar decorations."""
    v = v.strip()
    if v.lower().startswith("v"):
        v = v[1:]
    # akto uses "mini-testing-1.53.7" — take the last numeric-looking chunk.
    parts = re.split(r"[-_/]", v)
    for part in reversed(parts):
        if re.match(r"^\d+(\.\d+)*", part):
            return part
    return v


def classify_bump(current: str, latest: str) -> str:
    """
    Classify the semver bump level between two versions.

    Returns one of: "patch", "minor", "major", "unknown".

    Rules:
    - No change → "patch" (safe default).
    - Unparseable version → "unknown" (e.g. non-semver tags).
    - 0.x → anything (or anything → 0.x): "major". Per semver, 0.x is
      pre-release and any bump may be breaking, so auto-merge is unsafe.
    - Prefix loss during normalization (e.g. akto `mini-testing-1.53.7` → `1.98.0`)
      is treated as "unknown" — the rebranding context is lost.
    - Else: compare major/minor/patch triples.

    Callers should treat "unknown" and "major" as risky (require human review);
    "patch" and "minor" are auto-merge candidates (with contract-test gating).
    """
    if current == latest:
        return "patch"
    normalized_current = _normalize_version(current)
    normalized_latest = _normalize_version(latest)
    # Detect lossy normalization (prefix/suffix discarded).
    if normalized_current != current.strip().lstrip("v").lstrip("V"):
        return "unknown"
    if normalized_latest != latest.strip().lstrip("v").lstrip("V"):
        return "unknown"
    try:
        cur = Version(normalized_current)
        new = Version(normalized_latest)
    except InvalidVersion:
        return "unknown"
    # 0.x is pre-1.0 territory where any change may be breaking.
    if cur.major == 0 or new.major == 0:
        return "major"
    if new.major != cur.major:
        return "major"
    if new.minor != cur.minor:
        return "minor"
    return "patch"


# Cumulative bump-level inclusion. --level=minor means "include patch and minor".
# "unknown" is only included under the explicit --level=all opt-in, because
# synthetic version transitions (falco 0.0.0 -> 0.43.1, akto mini-testing-X -> 1.Y)
# are the riskiest class and must not auto-merge.
_LEVEL_INCLUDES: dict[str, frozenset[str]] = {
    "patch": frozenset({"patch"}),
    "minor": frozenset({"patch", "minor"}),
    "major": frozenset({"patch", "minor", "major"}),
    "all": frozenset({"patch", "minor", "major", "unknown"}),
}


def _lookup_critical(tool: str, versions: dict) -> bool:
    """Return the critical flag for a tool from versions.yaml."""
    for category in ("python_tools", "binary_tools", "special_tools"):
        if tool in versions.get(category, {}):
            return bool(versions[category][tool].get("critical", False))
    return False


def _select_tools_for_update(
    results: dict[str, tuple[str, str, bool]],
    versions: dict,
    critical_only: bool,
    level: str,
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str, str]]]:
    """
    Pick which outdated tools to update based on critical_only + bump level.

    Args:
        results: mapping from tool name to (current, latest, is_outdated)
                 as emitted by check_latest_versions().
        versions: parsed versions.yaml (for critical-flag lookup).
        critical_only: if True, skip tools where critical is False.
        level: one of _LEVEL_INCLUDES keys ("patch", "minor", "major", "all").

    Returns:
        (to_update, skipped) where
          to_update = [(tool, current, latest), ...]
          skipped   = [(tool, current, latest, reason), ...]
    """
    if level not in _LEVEL_INCLUDES:
        raise ValueError(
            f"Unknown bump level {level!r}; expected one of {sorted(_LEVEL_INCLUDES)}"
        )
    allowed_levels = _LEVEL_INCLUDES[level]

    to_update: list[tuple[str, str, str]] = []
    skipped: list[tuple[str, str, str, str]] = []

    for tool, (current, latest, is_outdated) in results.items():
        if not is_outdated:
            continue
        if critical_only and not _lookup_critical(tool, versions):
            skipped.append((tool, current, latest, "non-critical"))
            continue
        bump_level = classify_bump(current, latest)
        if bump_level not in allowed_levels:
            skipped.append((tool, current, latest, f"level={bump_level}"))
            continue
        to_update.append((tool, current, latest))

    return to_update, skipped


def load_versions() -> dict:
    """Load versions.yaml."""
    if not VERSIONS_YAML.exists():
        err(f"versions.yaml not found at {VERSIONS_YAML}")
        sys.exit(1)

    with open(VERSIONS_YAML, encoding="utf-8") as f:
        data: dict[Any, Any] = yaml.safe_load(f) or {}
        return data


def save_versions(data: dict) -> None:
    """Write versions.yaml without losing its comments (#1052).

    PyYAML has no comment model, so the old `yaml.dump` round-trip deleted
    every comment on every run: 12 lines recording #935's fix and why yara
    must not track `github_repo`, restored by hand three times across Phases
    9 and 11. The file's own contract is "never hand-edit this", so the only
    sanctioned write path was the one destroying the reasoning, invisibly, in
    a diff that also carried the intended bump.

    The updater changes two things -- `version:` values and the head of
    `version_history` -- and both are patched into the existing text. The
    patched text is parsed back and compared with `data`; if they differ,
    the change is one this writer does not model, and it falls back to a full
    dump and says how many comment lines that costs.

    This used to prepend a content-free "Automated version update" row
    (`tools_updated: []`) on top of the real row `update_tool_version` had
    just written, one per call. The callers write their own rows; this does
    not add one.
    """
    original = (
        VERSIONS_YAML.read_text(encoding="utf-8") if VERSIONS_YAML.exists() else None
    )
    text = _patch_versions_text(original, data) if original is not None else None
    if text is None:
        if original is not None:
            lost = sum(
                1 for line in original.splitlines() if line.lstrip().startswith("#")
            )
            if lost:
                warn(
                    "versions.yaml changed in a way the comment-preserving writer "
                    f"does not model; rewriting it in full drops {lost} comment "
                    "line(s). Restore them from git before committing."
                )
        text = yaml.dump(data, default_flow_style=False, sort_keys=False)

    # newline="\n" forces LF on all platforms; without it Windows text-mode
    # writes emit CRLF for every line, producing a full-file false diff (#555).
    with open(VERSIONS_YAML, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


_TOOL_SECTIONS = ("python_tools", "binary_tools", "special_tools")


def _patch_versions_text(original: str, data: dict) -> str | None:
    """`original` with `data`'s version bumps and new history rows patched in.

    Returns None when `data` differs from the file in any other way (a tool
    added or removed, a history row edited in place, any other key changed),
    so the caller can fall back to a full dump rather than write something
    that does not say what was asked.
    """
    try:
        on_disk = yaml.safe_load(original) or {}
    except yaml.YAMLError:
        return None
    lines = original.split("\n")

    # 1. `version:` lines, one per tool whose version moved.
    for section in _TOOL_SECTIONS:
        for tool, entry in (data.get(section) or {}).items():
            old = (on_disk.get(section) or {}).get(tool)
            if old is None or not isinstance(entry, dict):
                return None
            if entry.get("version") == old.get("version"):
                continue
            idx = _version_line(lines, section, tool)
            if idx is None:
                return None
            indent = lines[idx][: len(lines[idx]) - len(lines[idx].lstrip())]
            rendered = yaml.dump(
                {"version": entry["version"]}, default_flow_style=False
            ).strip()
            lines[idx] = f"{indent}{rendered}"

    # 2. `version_history`: rows are prepended, never edited in place.
    new_hist = list(data.get("version_history") or [])
    old_hist = list(on_disk.get("version_history") or [])
    added = len(new_hist) - len(old_hist)
    if added < 0 or new_hist[added:] != old_hist:
        return None
    if added:
        head = _top_level_line(lines, "version_history")
        if head is None:
            return None
        rendered_rows = (
            yaml.dump(
                new_hist[:added],
                default_flow_style=False,
                sort_keys=False,
                allow_unicode=True,
            )
            .rstrip("\n")
            .split("\n")
        )
        lines[head] = "version_history:"  # it may have been `version_history: []`
        lines[head + 1 : head + 1] = rendered_rows

    patched = "\n".join(lines)
    try:
        if yaml.safe_load(patched) != data:
            return None
    except yaml.YAMLError:
        return None
    return patched


def _top_level_line(lines: list[str], key: str) -> int | None:
    for i, line in enumerate(lines):
        if line.rstrip() == f"{key}:" or line.startswith(f"{key}: "):
            return i
    return None


def _version_line(lines: list[str], section: str, tool: str) -> int | None:
    """Index of the `version:` line inside `section` -> `tool`'s mapping.

    Name matching is by string equality, not regex: tool names carry `+`
    (`afl++`) and `-` (`dependency-check`).
    """
    start = _top_level_line(lines, section)
    if start is None:
        return None
    tool_idx: int | None = None
    for i in range(start + 1, len(lines)):
        line = lines[i]
        if line and not line.startswith(" ") and not line.startswith("#"):
            break  # the next top-level key
        if line.startswith("  ") and not line.startswith("   "):
            if line.strip() == f"{tool}:":
                tool_idx = i
                break
    if tool_idx is None:
        return None
    for i in range(tool_idx + 1, len(lines)):
        line = lines[i]
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and not line.startswith("    "):
            return None  # left the tool's mapping without finding `version:`
        if line.startswith("    version:"):
            return i
    return None


def get_latest_github_release(repo: str) -> str | None:
    """Get latest release version from GitHub using gh CLI."""
    try:
        result = subprocess.run(
            ["gh", "api", f"repos/{repo}/releases/latest"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        data = json.loads(result.stdout)
        tag = data.get("tag_name", "")
        # Strip 'v' prefix if present
        version: str = str(tag).lstrip("v") if tag else ""
        return version or None
    except (subprocess.CalledProcessError, json.JSONDecodeError, FileNotFoundError):
        return None


def get_latest_pypi_version(package: str) -> str | None:
    """Get latest version from PyPI."""
    try:
        result = subprocess.run(
            ["pip", "index", "versions", package],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        # Parse output: "package (X.Y.Z)"
        match = re.search(r"\(([0-9.]+)\)", result.stdout.split("\n")[0])
        return match.group(1) if match else None
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


# "I could not check" is not "it does not exist".
#
# All three checkers below used to shell out to an external CLI and return
# `False` from `except FileNotFoundError`, so a missing tool was reported as a
# missing *release* -- a false failure indistinguishable from a real one. That
# is the fail-closed twin of #939's fail-open gate, and on Windows it fired
# every time: `subprocess.run(["npm", ...])` with shell=False cannot resolve
# `npm.CMD` (Windows does not apply PATHEXT to a bare name in list form), so the
# npm check had never once succeeded there. Same shape as the recorded ".exe
# omission made scanners inert" trap. (npm's only tool, cdxgen, left in v2.0.0.)
#
# PyPI is now queried over plain HTTP, which needs no CLI at all and removes the
# dependency on a `pip` that a uv-created venv does not ship.
# GitHub keeps `gh` because it carries the auth that avoids anonymous rate
# limits, but reports UNKNOWN rather than False when `gh` is absent.
EXISTS = "exists"
ABSENT = "absent"
UNKNOWN = "unknown"


def _registry_json(url: str) -> dict | None:
    """GET *url* as JSON, or None if it could not be fetched.

    None means "could not check" -- distinct from a 404, which is an answer.
    """
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # nosec B310
            data = json.loads(response.read().decode("utf-8"))
            return data if isinstance(data, dict) else {}
    except urllib.error.HTTPError as exc:
        return {} if exc.code == 404 else None
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None


def check_github_release_exists(repo: str, version: str) -> str:
    """Whether a GitHub release exists: EXISTS, ABSENT or UNKNOWN."""
    try:
        # Try both with and without 'v' prefix
        for tag in [f"v{version}", version]:
            result = subprocess.run(
                ["gh", "api", f"repos/{repo}/releases/tags/{tag}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            if result.returncode == 0:
                return EXISTS
        return ABSENT
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return UNKNOWN


def check_pypi_version_exists(package: str, version: str) -> str:
    """Whether a PyPI release exists: EXISTS, ABSENT or UNKNOWN."""
    data = _registry_json(f"https://pypi.org/pypi/{urllib.parse.quote(package)}/json")
    if data is None:
        return UNKNOWN
    return EXISTS if version in (data.get("releases") or {}) else ABSENT


def _validate_one(tool: str, info: dict) -> tuple[str, str]:
    """Classify one versions.yaml entry as passed / failed.

    Dispatches on **which package field the entry carries**, not on which
    section it lives in. The section is about how a tool is installed; the
    registry to ask is a property of the package. Conflating the two is what
    once sent cdxgen's scoped npm name to PyPI, where it could never be found.

    Returns:
        (bucket, message) where bucket is "passed" or "failed".
    """
    version = str(info["version"])

    def _report(state: str, registry: str, package: str) -> tuple[str, str]:
        if state == EXISTS:
            return "passed", f"{tool}: {version} (exists on {registry})"
        if state == UNKNOWN:
            # Failed, not passed. A check that could not run has not passed --
            # the same rule #939 applies to `jmo build`'s gate. The message
            # says which, so a network outage is not mistaken for a bad pin.
            return (
                "failed",
                f"{tool}: {version} COULD NOT CHECK on {registry} ({package})",
            )
        return "failed", f"{tool}: {version} NOT FOUND on {registry} ({package})"

    pypi_package = info.get("pypi_package")
    if pypi_package:
        return _report(
            check_pypi_version_exists(pypi_package, version), "PyPI", pypi_package
        )

    github_repo = info.get("github_repo")
    if github_repo:
        return _report(
            check_github_release_exists(github_repo, version), "GitHub", github_repo
        )

    return "passed", f"{tool}: {version} (skipped - manual validation required)"


def validate_all_versions() -> tuple[list[str], list[str]]:
    """
    Validate that all versions in versions.yaml exist upstream.

    Returns:
        (passed, failed).
    """
    versions = load_versions()
    passed: list[str] = []
    failed: list[str] = []
    buckets = {"passed": passed, "failed": failed}

    for section in ("python_tools", "binary_tools", "special_tools"):
        entries = versions.get(section) or {}
        if not entries:
            continue
        log(f"Validating {section.replace('_', ' ')}...")
        for tool, info in entries.items():
            bucket, message = _validate_one(tool, info)
            (err if bucket == "failed" else ok)(message)
            buckets[bucket].append(tool)

    return passed, failed


def _check_tool(
    tool: str,
    info: dict,
    results: dict[str, tuple[str, str, bool]],
    failed: list[str],
) -> None:
    """
    Look up one tool's latest version, print its line, and record the outcome.

    The field an entry carries decides where to look, not its section, in the
    order of `_validate_one`. The registry makes both fields optional. An entry
    with neither (no key, null or empty) gets a warning and is not recorded.
    Reading `github_repo` for a whole section ended the run on the first entry
    without it, with the tools after it unchecked.
    """
    current = info["version"]
    pypi_package = info.get("pypi_package")
    github_repo = info.get("github_repo")
    if pypi_package:
        latest = get_latest_pypi_version(pypi_package)
    elif github_repo:
        latest = get_latest_github_release(github_repo)
    else:
        warn(f"{tool}: no pypi_package or github_repo to check against")
        return
    if latest:
        is_outdated = current != latest
        results[tool] = (current, latest, is_outdated)
        if is_outdated:
            warn(f"{tool}: {current} → {latest} (UPDATE AVAILABLE)")
        else:
            ok(f"{tool}: {current} (latest)")
    else:
        warn(f"{tool}: Failed to check latest version")
        failed.append(tool)


def check_latest_versions() -> tuple[dict[str, tuple[str, str, bool]], list[str]]:
    """
    Check for latest versions of all tools.

    Returns:
        (results, failed): a dict mapping tool name to (current_version,
        latest_version, is_outdated), and the tools whose latest version could
        not be looked up. A tool with no source to look up is in neither.
    """
    versions = load_versions()
    results: dict[str, tuple[str, str, bool]] = {}
    failed: list[str] = []

    log("Checking latest versions for Python tools...")
    for tool, info in versions.get("python_tools", {}).items():
        _check_tool(tool, info, results, failed)

    log("Checking latest versions for binary tools...")
    for tool, info in versions.get("binary_tools", {}).items():
        _check_tool(tool, info, results, failed)

    log("Checking latest versions for special tools...")
    for tool, info in versions.get("special_tools", {}).items():
        _check_tool(tool, info, results, failed)

    return results, failed


def _name_failed_lookups(failed: list[str]) -> None:
    """Name the tools nothing is known about, in one line.

    On stdout, like the lines about each tool: written to a file together, stderr
    would come first there, and this has to be the last line.
    """
    warn(
        f"Could not look up the latest version of {len(failed)} tool(s): "
        + ", ".join(failed)
    )


def _print_classification_json() -> int:
    """
    Emit a JSON manifest of all tools with their semver bump classification.

    Output shape (to stdout, one blob — machine-readable for auto-PR workflows):

        {
          "hadolint": {"current": "2.15.0",   "latest": "2.15.1", "level": "patch",   "critical": false},
          "opengrep": {"current": "1.31.0",   "latest": "1.32.0", "level": "minor",   "critical": true},
          "trivy":    {"current": "0.74.0",   "latest": "1.0.0",  "level": "major",   "critical": true},
          "zap":      {"current": "2.17.0",   "latest": "w2026-09-01", "level": "unknown", "critical": true}
        }

    Bump levels "patch" and "minor" are typically safe to auto-merge (with
    contract-test gating). "major" and "unknown" should open a tracking issue
    for human review — adapter output schemas frequently break across majors.

    Returns exit code 0 on success, non-zero only on genuine errors (missing
    deps, unreadable versions.yaml). Outdated-ness is not an error.
    """
    versions = load_versions()
    # The checks report progress with print(). Send it to stderr so stdout is
    # the JSON alone: maintenance.yml writes stdout to classify_before.json.
    with contextlib.redirect_stdout(sys.stderr):
        results, _ = check_latest_versions()
    manifest: dict[str, dict[str, Any]] = {}

    for tool, (current, latest, _is_outdated) in results.items():
        critical = False
        for category in ("python_tools", "binary_tools", "special_tools"):
            if tool in versions.get(category, {}):
                critical = bool(versions[category][tool].get("critical", False))
                break
        manifest[tool] = {
            "current": current,
            "latest": latest,
            "level": classify_bump(current, latest),
            "critical": critical,
        }

    # Stable key order for deterministic diffing / testing.
    ordered = {k: manifest[k] for k in sorted(manifest)}
    print(json.dumps(ordered, indent=2))
    return 0


def _print_sha256_to_pin(
    tool: str, old_version: str, version: str, repo: str | None
) -> None:
    """Say which release files of `tool` need a sha256 in PINNED_SHA256 before
    `jmo tools install` accepts this version. Nothing for a tool with no pins,
    or when the pins are this version's already.

    It only prints: a hash is worth pinning after someone has looked at the
    release, and until then the unit test on the pins fails.
    """
    try:  # not at the top: it needs requests, and --help only PyYAML and packaging
        from scripts.core.install_config import PINNED_SHA256
    except ImportError as e:
        warn(f"{tool}: could not read whether JMo pins its sha256 values: {e}")
        return

    def whole(number: str) -> re.Pattern[str]:
        """`number` as the whole version in a file name: v0.11.0.linux.x86_64"""
        return re.compile(rf"(?<=v){re.escape(number)}(?=\.[a-z])")

    pinned = PINNED_SHA256.get(tool, {})
    if all(whole(version).search(name) for name in pinned):
        return
    warn(
        f"{tool}: `jmo tools install` refuses {version} until PINNED_SHA256 "
        "(scripts/core/install_config.py) holds the sha256 of its release files."
    )
    print("  Download each file, run sha256sum on it, compare the value with the")
    print("  digest GitHub shows for it, and replace the entries of the old version.")
    for name in pinned if repo else ():
        # Pins of a still older version do not hold the old one: no address then.
        new_name, moved = whole(old_version).subn(lambda _: version, name)
        if moved:
            print(
                f"    https://github.com/{repo}/releases/download/v{version}/{new_name}"
            )


def update_tool_version(tool: str, new_version: str) -> bool:
    """Update a specific tool's version in versions.yaml."""
    versions = load_versions()
    updated = False

    # Check all tool categories
    for category in ["python_tools", "binary_tools", "special_tools"]:
        if tool in versions.get(category, {}):
            old_version = versions[category][tool]["version"]
            versions[category][tool]["version"] = new_version

            # Update version history
            if "version_history" not in versions:
                versions["version_history"] = []

            versions["version_history"].insert(
                0,
                {
                    "date": datetime.now(UTC).strftime("%Y-%m-%d"),
                    "action": f"Updated {tool}",
                    "tools_updated": [
                        {
                            "tool": tool,
                            "old_version": old_version,
                            "new_version": new_version,
                        }
                    ],
                    "updated_by": "update_versions.py",
                    "notes": "Manual update via --tool flag",
                },
            )

            save_versions(versions)
            ok(f"Updated {tool}: {old_version} → {new_version}")
            _print_sha256_to_pin(
                tool,
                old_version,
                new_version,
                versions[category][tool].get("github_repo"),
            )
            updated = True
            break

    if not updated:
        err(f"Tool '{tool}' not found in versions.yaml")
        return False

    return True


# A version literal in a step that downloads a registry tool's release: how a
# short alias (`v="3.94.3"`) or an inline URL carries a pin no name gives away.
_DOTTED_VERSION = re.compile(r"(?<![\w.])v?[0-9]+\.[0-9]+\.[0-9]+(?![\w.])")


def _workflow_files() -> list[Path]:
    """The workflows and local actions, every file that runs a step in CI."""
    files = sorted(WORKFLOWS_DIR.glob("*.y*ml")) if WORKFLOWS_DIR.exists() else []
    if ACTIONS_DIR.exists():
        files += sorted(ACTIONS_DIR.glob("*/action.y*ml"))
    return files


def _step_texts(node: Any, path: str = "") -> Iterator[tuple[str, str]]:
    """Yield `(location, text)` for every mapping that holds a `run` or `env`.

    The text is the `env` entries as `NAME: value` lines plus the `run` script
    without its comment lines, so a comment that cites an old version is not a pin.
    """
    if isinstance(node, dict):
        lines = []
        env = node.get("env")
        if isinstance(env, dict):
            lines += [f"{key}: {value}" for key, value in env.items()]
        run = node.get("run")
        if isinstance(run, str):
            lines += [ln for ln in run.splitlines() if not ln.lstrip().startswith("#")]
        if lines:
            where = path or "top level"
            name = node.get("name") if path else None
            yield (f"{where} ({name})" if name else where), "\n".join(lines)
        for key, value in node.items():
            yield from _step_texts(value, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        for i, item in enumerate(node):
            yield from _step_texts(item, f"{path}[{i}]")


def find_workflow_literal_pins(
    versions: dict[str, Any], files: list[Path] | None = None
) -> list[str]:
    """Every copy of a versions.yaml pin in a workflow or local action.

    The workflows read their pins at run time through `scripts/dev/tool_pins.py`,
    because the weekly tool-update job may not push `.github/workflows/` and so
    can never move a copy (#1470). Three shapes are caught: a variable named for
    the tool (`TRIVY_VERSION: "0.74.0"`, `TRIVY_VERSION=0.74.0`), a pip pin
    (`checkov==3.3.30`), and any version literal in a step that downloads a
    registry tool's GitHub release. Returns one `file: location: text` per copy.
    """
    named: list[str] = []
    downloads: list[str] = []
    for section in ("python_tools", "binary_tools", "special_tools"):
        for tool, info in (versions.get(section) or {}).items():
            stem = VERSION_VAR_ALIASES.get(tool, tool.upper())
            named.append(rf"\b{re.escape(stem)}_VERSION\s*[:=]\s*[\"']?v?[0-9][\w.]*")
            pkg = info.get("pypi_package")
            if isinstance(pkg, str) and pkg:
                named.append(rf"(?<![\w.-]){re.escape(pkg)}==[0-9][\w.]*")
            repo = info.get("github_repo")
            if isinstance(repo, str) and repo:
                downloads.append(f"github.com/{repo}/releases/download/")
    named_pin = re.compile("|".join(named)) if named else None

    copies: list[str] = []
    for wf in files if files is not None else _workflow_files():
        try:
            shown = wf.relative_to(REPO_ROOT).as_posix()
        except ValueError:
            shown = wf.name
        doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        for where, text in _step_texts(doc):
            hits = [m.group(0) for m in named_pin.finditer(text)] if named_pin else []
            if any(url in text for url in downloads):
                # A literal a named hit already shows is the same copy.
                hits += [
                    v
                    for v in _DOTTED_VERSION.findall(text)
                    if not any(v in hit for hit in hits)
                ]
            copies += [f"{shown}: {where}: {hit}" for hit in dict.fromkeys(hits)]
    return copies


#: A Dockerfile's two pin shapes, as `sync_dockerfiles` rewrites them.
_DOCKERFILE_VERSION_VAR = re.compile(r'\b([A-Z][A-Z0-9_]*)_VERSION="[^"]*"')
_DOCKERFILE_PIP_PIN = re.compile(r"(?<![\w.-])([A-Za-z0-9][A-Za-z0-9._-]*)==[0-9]")
# A pip extra, `jmo-security[yara]`: the bracket names extras of the package
# before it, so a word inside it is not a tool installed by name.
_PIP_EXTRAS = re.compile(r"(?<=[\w.-])\[[\w.,\s-]*\]")


def find_dropped_tools(
    dockerfile_text: str, version_map: dict[str, tuple[str, str | None, str]]
) -> list[str]:
    """What the Dockerfile installs that versions.yaml does not list (#1563).

    `--sync` rewrites the pin of each tool versions.yaml lists and looks at
    nothing else, so a tool dropped there and left in the Dockerfile read
    "already in sync". Three shapes a leftover takes: a `<TOOL>_VERSION`
    download no entry maps to, a pip `package==X` no entry's `pypi_package`
    names, and a removed tool (`REMOVED_TOOLS`) named as a word of its own on
    a line that is not a comment, as apt's `yara` was (`yara-x` and
    `yara-rules` are other words).
    """
    from scripts.core.tool_descriptors import REMOVED_TOOLS

    stems = {stem for stem, _, _ in version_map.values()}
    packages = {pkg for _, pkg, _ in version_map.values() if pkg}
    removed = [
        (tool, re.compile(rf"(?<![\w./-]){re.escape(tool)}(?![\w-])"))
        for tool in sorted(REMOVED_TOOLS)
    ]
    found: list[str] = []
    for line in dockerfile_text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        found += [
            f"{m[1]}_VERSION"
            for m in _DOCKERFILE_VERSION_VAR.finditer(line)
            if m[1] not in stems
        ]
        found += [
            f"{m[1]}=="
            for m in _DOCKERFILE_PIP_PIN.finditer(line)
            if m[1] not in packages
        ]
        bare = _PIP_EXTRAS.sub("", line)
        found += [tool for tool, pattern in removed if pattern.search(bare)]
    return sorted(set(found))


def sync_dockerfiles(dry_run: bool = False) -> bool:
    """Sync the Dockerfile with versions.yaml, and refuse a pin copied into a workflow.

    The Dockerfile carries shell-style `TOOL_VERSION="X.Y.Z"` pins and pip
    `package==X.Y.Z` pins; both are rewritten here.

    The workflows carry no pins: they read versions.yaml at run time through
    `scripts/dev/tool_pins.py`. They used to hold copies that this function
    rewrote, but the weekly tool-update job may not push `.github/workflows/`,
    so its PR left every workflow-pinned bump behind until someone pushed the
    edit by hand (#1470). A copy that comes back fails this function, in dry-run
    and write mode alike, and is never rewritten.
    """
    versions = load_versions()
    all_success = True
    changes_needed = False

    log(
        "Syncing the Dockerfile with versions.yaml..."
        + (" (dry-run)" if dry_run else "")
    )

    # Build version mapping.
    #
    # Every entry carries BOTH pin styles it might appear as, because deriving
    # the name from the registry key silently misses anything that does not
    # uppercase cleanly onto its pin. That is how `prowler` shipped 18 minor
    # versions stale in three images while --sync printed "already in sync"
    # (#797), and how `osv-scanner`'s pin went stale before it (#702).
    #
    # `pypi_package` is read from versions.yaml rather than a hardcoded list:
    # the correct names (`yara-python` among them) were already in the
    # registry, they just were not being used.
    version_map: dict[str, tuple[str, str | None, str]] = {}

    for section in ("python_tools", "binary_tools", "special_tools"):
        for tool, info in (versions.get(section) or {}).items():
            var_stem = VERSION_VAR_ALIASES.get(tool, tool.upper())
            pkg = info.get("pypi_package")
            pkg = pkg if isinstance(pkg, str) and pkg else None
            version_map[tool] = (var_stem, pkg, info["version"])

    # Which registry entries were found in at least one file. An entry that
    # matches nothing is the failure this function used to report as success.
    matched: set[str] = set()

    # Update the Dockerfile
    for dockerfile_path in [DOCKERFILE]:
        if not dockerfile_path.exists():
            warn(f"{dockerfile_path.name} not found, skipping")
            continue

        content = dockerfile_path.read_text(encoding="utf-8")
        original_content = content

        dropped = find_dropped_tools(content, version_map)
        if dropped:
            err(
                f"{dockerfile_path.name} installs {len(dropped)} thing(s) "
                "versions.yaml does not list, so --sync can never update them: "
                + ", ".join(dropped)
            )
            err(
                "Remove each from the Dockerfile, or add its tool back to "
                "versions.yaml (#1563)."
            )
            all_success = False

        # Replace version variables
        for tool, (var_stem, pkg, version) in version_map.items():
            # Pattern: TOOL_VERSION="X.Y.Z"
            # re.subn counts *matches*, not edits, so an already-correct pin
            # still registers as covered.
            pattern = rf'{re.escape(var_stem)}_VERSION="[0-9.]+"'
            content, n = re.subn(pattern, f'{var_stem}_VERSION="{version}"', content)
            if n:
                matched.add(tool)

            if not pkg:
                continue

            # The pip pin style, `package==X.Y.Z` (checkov, ...), has
            # to be reachable too, or --sync reports success over a stale pin.
            # Package names come from versions.yaml's `pypi_package`, not a
            # hardcoded list -- that list named 4 of 8 python_tools, which is
            # how prowler drifted 18 versions unnoticed (#797).
            pattern = rf"{re.escape(pkg)}==[0-9][0-9.]*"
            content, n = re.subn(pattern, f"{pkg}=={version}", content)
            if n:
                matched.add(tool)

        if content != original_content:
            changes_needed = True
            if dry_run:
                warn(f"{dockerfile_path.name} needs updates (dry-run, not writing)")
            else:
                # newline="\n": keep LF on Windows (see #555).
                dockerfile_path.write_text(content, encoding="utf-8", newline="\n")
                ok(f"Updated {dockerfile_path.name}")
        else:
            ok(f"{dockerfile_path.name} already in sync")

    # The workflows read their pins from versions.yaml at run time, so --sync
    # writes none of them. A copy in one is a pin the weekly job cannot move.
    copies = find_workflow_literal_pins(versions)
    if copies:
        err(
            f"{len(copies)} tool pin(s) hard-coded under .github/; read them "
            "from versions.yaml with scripts/dev/tool_pins.py instead (#1470):"
        )
        for copy in copies:
            err(f"  {copy}")
        all_success = False

    # A registry entry that matched nothing anywhere is the failure this
    # function used to report as success. Reporting "already in sync" while a
    # pin is stale is the actual defect behind #702 and #797 -- the name
    # mapping was only what hid it.
    unreachable = sorted(set(version_map) - matched - UNPINNED_BY_DESIGN)
    if unreachable:
        err(
            f"{len(unreachable)} versions.yaml entr(ies) match no pin in the "
            "Dockerfile, so --sync can never update them: " + ", ".join(unreachable)
        )
        err(
            "Add the pin, add a VERSION_VAR_ALIASES entry, or list the tool in "
            "UNPINNED_BY_DESIGN if it is deliberately not shipped."
        )
        all_success = False

    if dry_run and changes_needed:
        err("The Dockerfile is out of sync with versions.yaml")
        return False

    return all_success


def generate_report() -> None:
    """Generate version consistency report."""
    versions = load_versions()

    print("\n" + "=" * 80)
    print("JMo Security Suite - Version Consistency Report")
    print("=" * 80 + "\n")

    print("Python Tools:")
    print("-" * 80)
    for tool, info in versions.get("python_tools", {}).items():
        critical = "🔴 CRITICAL" if info.get("critical") else "⚪ Normal"
        print(f"  {tool:15s} v{info['version']:12s} {critical}")
        print(f"                → {info['description']}")

    print("\nBinary Tools:")
    print("-" * 80)
    for tool, info in versions.get("binary_tools", {}).items():
        critical = "🔴 CRITICAL" if info.get("critical") else "⚪ Normal"
        print(f"  {tool:15s} v{info['version']:12s} {critical}")
        print(f"                → {info['description']}")

    print("\nSpecial Tools:")
    print("-" * 80)
    for tool, info in versions.get("special_tools", {}).items():
        critical = "🔴 CRITICAL" if info.get("critical") else "⚪ Normal"
        print(f"  {tool:15s} v{info['version']:12s} {critical}")
        print(f"                → {info['description']}")

    print("\nDocker Base Images:")
    print("-" * 80)
    for img, info in versions.get("docker_images", {}).items():
        print(f"  {img:15s} v{info['version']:12s}")
        print(f"                → {info['description']}")

    print("\n" + "=" * 80 + "\n")


def _close_superseded_version_issues(tool_names: list[str]) -> None:
    """
    Close existing open version update issues for the given tools.

    Prevents weekly duplicate accumulation by closing old issues before
    creating new ones. Matches issues by title pattern and 'dependencies' label.
    """
    import json as _json

    try:
        result = subprocess.run(
            [
                "gh",
                "issue",
                "list",
                "--state",
                "open",
                "--label",
                "dependencies",
                "--limit",
                "200",
                "--json",
                "number,title",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        existing_issues = _json.loads(result.stdout)
    except (subprocess.CalledProcessError, _json.JSONDecodeError):
        warn("Could not query existing issues; skipping dedup")
        return

    for tool in tool_names:
        # Match both "Update <tool> to v..." and "[CRITICAL] Update <tool> to v..."
        matching = [
            issue for issue in existing_issues if f"Update {tool} to " in issue["title"]
        ]
        if not matching:
            continue

        for issue in matching:
            try:
                subprocess.run(
                    [
                        "gh",
                        "issue",
                        "close",
                        str(issue["number"]),
                        "--comment",
                        "Superseded by newer version check. Closing stale issue.",
                    ],
                    check=True,
                    capture_output=True,
                )
                log(f"  Closed superseded issue #{issue['number']}: {issue['title']}")
            except subprocess.CalledProcessError:
                warn(f"  Failed to close issue #{issue['number']}")


def check_outdated_and_create_issues(
    create_issues: bool = False,
) -> tuple[int, list[str]]:
    """
    Check for outdated tools and optionally create GitHub issues.

    Returns:
        (number of outdated tools found, tools that could not be looked up)
    """
    versions = load_versions()
    results, failed_lookups = check_latest_versions()

    outdated_critical = []
    outdated_normal = []

    # Categorize outdated tools
    for tool, (current, latest, is_outdated) in results.items():
        if not is_outdated:
            continue

        # Check if tool is critical
        is_critical = False
        for category in ["python_tools", "binary_tools", "special_tools"]:
            if tool in versions.get(category, {}):
                is_critical = versions[category][tool].get("critical", False)
                break

        if is_critical:
            outdated_critical.append((tool, current, latest))
        else:
            outdated_normal.append((tool, current, latest))

    # Print summary
    if outdated_critical:
        warn(f"Found {len(outdated_critical)} outdated CRITICAL tools:")
        for tool, current, latest in outdated_critical:
            warn(f"  - {tool}: {current} → {latest}")

    if outdated_normal:
        log(f"Found {len(outdated_normal)} outdated non-critical tools:")
        for tool, current, latest in outdated_normal:
            log(f"  - {tool}: {current} → {latest}")

    # Create GitHub issues if requested
    if create_issues and (outdated_critical or outdated_normal):
        log("Closing superseded version update issues before creating new ones...")
        _close_superseded_version_issues(
            [t for t, _, _ in outdated_critical] + [t for t, _, _ in outdated_normal]
        )
        log("Creating GitHub issues for outdated tools...")

        for tool, current, latest in outdated_critical:
            title = f"[CRITICAL] Update {tool} to v{latest}"
            body = f"""## Summary

Critical security tool **{tool}** is outdated and should be updated immediately.

- **Current version:** {current}
- **Latest version:** {latest}
- **Priority:** 🔴 CRITICAL
- **Update window:** 7 days (per update policy)

## Action Required

```bash
python3 scripts/dev/update_versions.py --tool {tool} --version {latest}
python3 scripts/dev/update_versions.py --sync
```

## Related

- ROADMAP.md #14: Tool Version Consistency
- Issue #46: Automated Dependency Management

---
*Automated issue created by version checker (scripts/dev/update_versions.py)*
"""
            try:
                subprocess.run(
                    [
                        "gh",
                        "issue",
                        "create",
                        "--title",
                        title,
                        "--body",
                        body,
                        "--label",
                        "dependencies,critical",
                    ],
                    check=True,
                    capture_output=True,
                )
                ok(f"Created issue: {title}")
            except subprocess.CalledProcessError:
                warn(f"Failed to create issue for {tool}")

        for tool, current, latest in outdated_normal:
            title = f"Update {tool} to v{latest}"
            body = f"""## Summary

Security tool **{tool}** has a newer version available.

- **Current version:** {current}
- **Latest version:** {latest}
- **Priority:** ⚪ Normal
- **Update window:** Monthly (per update policy)

## Action Required

```bash
python3 scripts/dev/update_versions.py --tool {tool} --version {latest}
python3 scripts/dev/update_versions.py --sync
```

## Related

- ROADMAP.md #14: Tool Version Consistency
- Issue #46: Automated Dependency Management

---
*Automated issue created by version checker (scripts/dev/update_versions.py)*
"""
            try:
                subprocess.run(
                    [
                        "gh",
                        "issue",
                        "create",
                        "--title",
                        title,
                        "--body",
                        body,
                        "--label",
                        "dependencies",
                    ],
                    check=True,
                    capture_output=True,
                )
                ok(f"Created issue: {title}")
            except subprocess.CalledProcessError:
                warn(f"Failed to create issue for {tool}")

    # Manual tools are counted as outdated (messaging/`--fail-if-outdated`
    # stay honest) even though no issue is filed for them.
    return len(outdated_critical) + len(outdated_normal), failed_lookups


def update_all_tools(
    critical_only: bool = False,
    level: str = "all",
    dry_run: bool = False,
) -> tuple[int, list[str]]:
    """
    Update tools to their latest versions, optionally filtered by bump level.

    Args:
        critical_only: If True, only update tools marked as critical.
        level: Cumulative bump-level filter — "patch", "minor", "major", or
               "all". "minor" includes patch+minor; "major" includes
               patch+minor+major; "all" includes everything including
               "unknown" (synthetic version transitions). Default "all"
               preserves the pre-existing behaviour of this script.
        dry_run: If True, report what would change without writing
                 versions.yaml. Useful for verification and maintainer preview.

    Returns:
        (number of tools updated, tools that could not be looked up). The second
        list's tools keep their versions; the others are updated all the same.
    """
    log("Checking for tool updates...")
    results, failed_lookups = check_latest_versions()
    versions = load_versions()

    to_update, skipped_tools = _select_tools_for_update(
        results, versions, critical_only=critical_only, level=level
    )

    updated_tools: list[tuple[str, str, str]] = []
    failed_tools: list[tuple[str, str, str]] = []

    action_verb = "Would update" if dry_run else "Updating"
    for tool, current, latest in to_update:
        log(f"{action_verb} {tool}: {current} → {latest}")
        if dry_run:
            updated_tools.append((tool, current, latest))
            continue
        if update_tool_version(tool, latest):
            updated_tools.append((tool, current, latest))
            ok(f"✓ {tool} updated successfully")
        else:
            failed_tools.append((tool, current, latest))
            warn(f"✗ {tool} update failed")

    # Print summary
    print()
    if updated_tools:
        summary_verb = "Would update" if dry_run else "Successfully updated"
        ok(f"{summary_verb} {len(updated_tools)} tool(s):")
        for tool, old, new in updated_tools:
            print(f"  • {tool}: {old} → {new}")

    if failed_tools:
        warn(f"Failed to update {len(failed_tools)} tool(s):")
        for tool, old, new in failed_tools:
            print(f"  • {tool}: {old} → {new}")

    if skipped_tools:
        log(f"Skipped {len(skipped_tools)} tool(s):")
        for tool, old, new, reason in skipped_tools:
            print(f"  • {tool}: {old} → {new} ({reason})")

    print()
    if updated_tools:
        if dry_run:
            log(
                "Dry run — versions.yaml was NOT modified. Re-run without --dry-run to apply."
            )
            return 0, failed_lookups
        log("Next steps:")
        print("  1. Run: python3 scripts/dev/update_versions.py --sync")
        print("  2. Test: make docker-build")
        print("  3. Commit: git add versions.yaml Dockerfile*")
        print('  4. Commit: git commit -m "deps(tools): update all to latest"')
        return len(updated_tools), failed_lookups
    elif failed_tools:
        err("Some tool updates failed. Fix errors and retry.")
        return 1, failed_lookups
    else:
        if not failed_lookups:
            ok("All tools are already up-to-date!")
        return 0, failed_lookups


def main() -> int:
    """Main entry point."""
    # This script prints non-ASCII on 39 lines -- the `->` arrow in the
    # "UPDATE AVAILABLE" warning among them -- through bare `print()`. On a
    # cp1252 console that raised UnicodeEncodeError and killed the command with
    # exit 1, and only ever *when a tool needed updating*: with everything
    # current, `--check-latest` never formats an arrow and exits 0. So the
    # documented, "NEVER manually edit versions" path failed exactly when it had
    # something to say. Harden the stream rather than the 39 call sites, per
    # .claude/rules/windows-encoding.rules.md; it is a no-op on UTF-8.
    harden_console_streams()

    parser = argparse.ArgumentParser(
        description="Manage tool versions for JMo Security Suite",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--check-latest",
        action="store_true",
        help="Check for latest versions of all tools",
    )
    group.add_argument(
        "--tool", type=str, help="Tool name to update (requires --version)"
    )
    group.add_argument(
        "--sync",
        action="store_true",
        help="Sync the Dockerfile with versions.yaml; fails if a workflow hard-codes a pin",
    )
    group.add_argument(
        "--report", action="store_true", help="Generate version consistency report"
    )
    group.add_argument(
        "--check-outdated",
        action="store_true",
        help="Check for outdated tools (use with --create-issues)",
    )
    group.add_argument(
        "--update-all",
        action="store_true",
        help="Update ALL tools to latest versions automatically",
    )
    group.add_argument(
        "--validate",
        action="store_true",
        help="Validate all versions exist upstream (GitHub, PyPI) before Docker build",
    )
    group.add_argument(
        "--classify",
        action="store_true",
        help="Emit JSON manifest of all tools with current, latest, semver bump level, and critical flag",
    )

    parser.add_argument("--version", type=str, help="Version to set (used with --tool)")
    parser.add_argument(
        "--create-issues",
        action="store_true",
        help="Create GitHub issues for outdated tools (used with --check-outdated)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Check for changes without writing files (used with --sync or "
            "--update-all). With --update-all, prints which bumps would be "
            "applied without modifying versions.yaml."
        ),
    )
    parser.add_argument(
        "--critical-only",
        action="store_true",
        help="Only update critical tools (used with --update-all)",
    )
    parser.add_argument(
        "--level",
        choices=["patch", "minor", "major", "all"],
        default="all",
        help=(
            "Cumulative bump-level filter for --update-all. 'patch' updates "
            "patch bumps only; 'minor' includes patch+minor; 'major' includes "
            "patch+minor+major (still excludes 'unknown'); 'all' includes "
            "everything. Default: all. Used with --update-all."
        ),
    )
    parser.add_argument(
        "--fail-if-outdated",
        action="store_true",
        help=(
            "Exit 1 when outdated tools are found (used with --check-latest or "
            "--check-outdated). Default: exit 0 — outdated is informational, not "
            "an error. Opt into strict gating with this flag."
        ),
    )

    args = parser.parse_args()

    # Validate arguments
    if args.tool and not args.version:
        err("--tool requires --version")
        return 1

    if args.create_issues and not args.check_outdated:
        err("--create-issues requires --check-outdated")
        return 1

    if args.level != "all" and not args.update_all:
        err("--level requires --update-all")
        return 1

    # Execute commands
    try:
        if args.check_latest:
            results, failed = check_latest_versions()
            outdated = sum(1 for _, _, is_outdated in results.values() if is_outdated)
            if outdated > 0:
                warn(f"{outdated} tool(s) have updates available")
            if failed:
                _name_failed_lookups(failed)
                return EXIT_LOOKUP_FAILED
            if outdated > 0:
                return 1 if args.fail_if_outdated else 0
            ok("All tools are up to date")
            return 0

        elif args.classify:
            return _print_classification_json()

        elif args.tool:
            if update_tool_version(args.tool, args.version):
                log("Run --sync to apply changes to Dockerfiles")
                return 0
            return 1

        elif args.sync:
            if sync_dockerfiles(dry_run=args.dry_run):
                if args.dry_run:
                    ok("All Dockerfiles in sync (dry-run check passed)")
                else:
                    ok("All Dockerfiles synced")
                return 0
            return 1

        elif args.report:
            generate_report()
            return 0

        elif args.check_outdated:
            count, failed = check_outdated_and_create_issues(args.create_issues)
            if count > 0:
                warn(f"{count} outdated tool(s) found")
            elif not failed:
                ok("All tools are up to date")
            if failed:
                _name_failed_lookups(failed)
            return 1 if count > 0 and args.fail_if_outdated else 0

        elif args.update_all:
            updated_count, failed = update_all_tools(
                critical_only=args.critical_only,
                level=args.level,
                dry_run=args.dry_run,
            )
            if updated_count > 0 and not args.dry_run:
                log(
                    "Don't forget to run: python3 scripts/dev/update_versions.py --sync"
                )
            if failed:
                _name_failed_lookups(failed)
                return EXIT_LOOKUP_FAILED
            return 0

        elif args.validate:
            log("Validating all tool versions exist upstream...")
            passed, failed = validate_all_versions()
            print()
            log(f"Validation complete: {len(passed)} passed, {len(failed)} failed")
            if failed:
                err(f"Failed tools: {', '.join(failed)}")
                err("Fix these versions before building Docker images")
                return 1
            else:
                ok("All versions validated successfully - safe to build")
                return 0

    except Exception as e:
        err(f"Unexpected error: {e}")
        import traceback

        traceback.print_exc()
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
