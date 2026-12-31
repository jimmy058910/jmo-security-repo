"""
Scan orchestration for JMo Security.

This module provides the ScanOrchestrator class for discovering scan targets,
filtering repositories, and coordinating multi-target scans.

Created as part of PHASE 1 refactoring to extract orchestration logic from cmd_scan().

Security: Uses centralized validation from scripts.core.validation for
URL and container image validation to prevent injection attacks.
"""

from __future__ import annotations

import codecs
import fnmatch
import hashlib
import json
import logging
import os
import re
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from scripts.cli.path_sanitizers import _sanitize_path_component
from scripts.cli.scan_session import ScanSession, TargetIdentity
from scripts.core.config import RetryConfig
from scripts.core.scan_timings import (
    OFF_TARGET_REASONS,
    OUTCOME_FAILED_BEFORE_TOOLS,
    TARGET_FOLDERS,
    Reason,
    State,
    ToolRun,
    write_scan_timings,
)
from scripts.core.stat_probe import probe_exists, probe_is_dir, probe_is_file
from scripts.core.tool_registry import TOOL_SCAN_TYPES
from scripts.core.validation import validate_container_image, validate_url

logger = logging.getLogger(__name__)


def _user_path(value: str) -> Path:
    """Build a ``Path`` from user-supplied text, expanding a leading ``~``.

    ``Path("~/repos")`` is a relative path whose first component is the single
    character ``~``. Nothing in the scan layer expanded it, so a schedule
    created with ``--repos-dir ~/repos`` scanned a directory of that literal
    name relative to the cwd -- which does not exist, so the run reported
    nothing to scan and no error (#926).

    The cron backend cannot fix this for us: ``cron_installer`` passes the
    value through ``shlex.quote``, and a *quoted* tilde is not expanded by the
    shell either. Un-quoting would reintroduce the shell injection that
    quoting closed, so the expansion belongs here -- in the process that
    actually has a home directory, independent of how the command was quoted.

    Applied to every path-valued target flag rather than only ``--repos-dir``:
    a user who types ``~`` means their home directory whichever flag they typed
    it on, and a per-flag rule is how the next one of these gets filed.
    """
    return Path(value).expanduser()


def _unreadable(exc: OSError | UnicodeDecodeError, offset: int = 0) -> str:
    """Rejection text for a target the process was not allowed to inspect.

    The ownership sentence is attached only to ``PermissionError``: a user
    reading "cannot be read" against a path they can see in their own shell has
    no way to guess that the *container's* uid is what could not see it, and
    re-types the path instead of fixing the mount. Anything else keeps the bare
    errno text, because inventing a cause is worse than reporting one.

    A list file that is not UTF-8 (one a Windows editor saved as UTF-16) names
    its first bad byte instead: there is no errno, and the fix is to re-save
    the file, not to look at its permissions (#1175). `offset` is how many
    bytes were dropped before decoding (a byte-order mark), so the position
    is the byte's place in the file.
    """
    if isinstance(exc, UnicodeDecodeError):
        return (
            f"cannot be read: not valid UTF-8 (byte 0x{exc.object[exc.start]:02x} "
            f"at position {exc.start + offset}); save it as UTF-8"
        )
    detail = exc.strerror or type(exc).__name__
    if isinstance(exc, PermissionError):
        return (
            f"cannot be read: {detail}. If this is a container bind mount, the "
            f"published images run as uid 1000 and cannot read a path owned by "
            f"another uid"
        )
    return f"cannot be read: {detail}"


def _probe(check: Callable[[Path], bool], path: Path, missing: str) -> str | None:
    """Run one filesystem check on `path`, answering why it is unusable.

    ``check`` is one of ``stat_probe``'s, never a ``Path`` method. On a path the
    process may not stat, ``Path.exists()`` raises on Python 3.12 and 3.13:
    discovery did not catch it, so a target in a directory owned by another uid
    was a traceback and exit 1 in the v1.1.0 image (#1163). On 3.14 it returns
    ``False``, so the same target was said not to exist (#1747).

    Returns ``None`` when the target is usable, else the reason to reject it.
    Chaining with ``or`` therefore stops at the first real problem::

        _probe(probe_exists, base, "directory does not exist") or _probe(
            probe_is_dir, base, "is not a directory"
        )
    """
    try:
        return None if check(path) else missing
    except OSError as exc:
        return _unreadable(exc)


def _probe_children(base: Path) -> tuple[list[Path], str | None]:
    """Subdirectories of ``base``, or why they could not be listed.

    ``iterdir()`` and the check on each entry are further syscalls that fail
    independently of the checks that got us here: a directory can be stattable
    and not listable, or listable and not searchable (mode 0o400). In the
    second, 3.14's ``is_dir()`` is ``False`` for every entry, so the directory
    was said to hold none (#1747).
    """
    try:
        return [p for p in base.iterdir() if probe_is_dir(p)], None
    except OSError as exc:
        return [], _unreadable(exc)


def _read_lines(path: Path) -> tuple[list[str], str | None]:
    """Lines of a user-supplied list file, or why it could not be read.

    ``exists()`` answering True does not promise ``open()`` will work: a
    traversable directory holding a mode-000 file gives exactly that split.
    Nor does a readable file promise UTF-8 (#1175).

    A leading byte-order mark is dropped, which PowerShell 5.1's
    `Out-File -Encoding utf8` and Notepad's "UTF-8 with BOM" write: kept, it
    was glued to the first entry, and an existing path was refused as missing
    (#1485). Dropped here rather than by `utf-8-sig`, so a bad byte after it
    is still named at its place in the file.
    """
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return [], _unreadable(exc)
    mark = len(codecs.BOM_UTF8) if raw.startswith(codecs.BOM_UTF8) else 0
    try:
        return raw[mark:].decode("utf-8").splitlines(), None
    except UnicodeDecodeError as exc:
        return [], _unreadable(exc, offset=mark)


# Terraform's own names for the local state file and its backup.
_TERRAFORM_STATE_SUFFIXES = (".tfstate", ".tfstate.backup")


def _is_terraform_state(path: Path) -> bool:
    """Whether ``path`` is Terraform state, which no tool JMo runs reads.

    The tools that read an IaC file read no resources from a state file, so
    its scan ended clean. A path is state by its name (it ends in ``.tfstate``
    or ``.tfstate.backup``, case-folded), whatever the path is, or by its
    content: a regular file whose whole content, UTF-8 with a byte-order mark
    allowed, is a JSON object holding both ``lineage`` and ``serial`` at its
    top level, whatever their values. A plan in JSON and what
    ``terraform show -json`` prints hold neither key, and still reach the tools.

    The name decides before anything is read. Only a regular file is read, so
    a folder, a pipe or a device is never opened. A file whose content cannot
    be read or parsed, even one too large to read into memory, is not state by
    its content, and the tools run on it as before: this never raises.
    """
    if path.name.casefold().endswith(_TERRAFORM_STATE_SUFFIXES):
        return True
    try:
        if not probe_is_file(path):
            return False
        document = json.loads(path.read_bytes().decode("utf-8-sig"))
    except (OSError, ValueError, RecursionError, MemoryError):
        # ValueError holds a decode error, a JSON error, and an integer too
        # long to convert.
        return False
    return isinstance(document, dict) and "lineage" in document and "serial" in document


def _detect_msys_path_mangling(path_str: str) -> bool:
    """
    Detect if a path has been mangled by Git Bash's MSYS layer on Windows.

    When running Docker commands from Git Bash on Windows, the MSYS layer
    automatically converts Unix-style paths (like /scan/repo) to Windows paths
    (like C:/Program Files/Git/scan/repo). This breaks Docker volume mounts.

    Args:
        path_str: The path string to check

    Returns:
        True if the path appears to be MSYS-mangled, False otherwise
    """
    if not path_str:
        return False

    # Pattern: Windows drive letter followed by path containing "Program Files/Git"
    # This is the telltale sign of MSYS path conversion
    msys_pattern = r"^[A-Za-z]:[/\\].*Program Files[/\\]Git"
    if re.match(msys_pattern, path_str):
        return True

    # Also detect any Windows path inside a Docker Linux container. Only on a
    # platform that is not Windows: on native Windows every path has a drive
    # letter, and the variable alone refused them all (#1558).
    if os.environ.get("DOCKER_CONTAINER") == "1" and sys.platform != "win32":
        # Windows drive letter pattern: C:/ or D:\
        if re.match(r"^[A-Za-z]:[/\\]", path_str):
            return True

    return False


def _warn_msys_path_mangling(path_str: str) -> None:
    """
    Print a helpful warning about MSYS path mangling with solutions.

    Args:
        path_str: The mangled path that was detected
    """
    warning = f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║ ⚠️  MSYS PATH CONVERSION DETECTED                                             ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ The path '{path_str[:50]}...'
║ appears to have been converted by Git Bash's MSYS layer.
║
║ This happens when running Docker from Git Bash on Windows.
║ The path /scan/... was converted to a Windows path.
║
║ SOLUTIONS:
║
║ 1. Set environment variable (recommended):
║    MSYS_NO_PATHCONV=1 docker run ...
║
║ 2. Use PowerShell or CMD instead of Git Bash
║
║ 3. Use double-slash prefix:
║    docker run ... --repo //scan/repo
║
║ Example:
║    MSYS_NO_PATHCONV=1 docker run --rm -v "C:\\Projects\\myrepo:/scan" \\
║      ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan
╚══════════════════════════════════════════════════════════════════════════════╝
"""
    sys.stderr.write(warning)


@dataclass
class ScanTargets:
    """
    Container for all discovered scan targets across 6 target types.

    Attributes:
        repos: List of repository paths (local Git repos)
        images: List of container image names (Docker/OCI)
        iac_files: List of (type, path) tuples for IaC files
        urls: List of web URLs for DAST scanning
        gitlab_repos: List of GitLab repository info dicts
        k8s_resources: List of Kubernetes resource info dicts
    """

    repos: list[Path] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    iac_files: list[tuple[str, Path]] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    gitlab_repos: list[dict[str, str]] = field(default_factory=list)
    k8s_resources: list[dict[str, str]] = field(default_factory=list)
    # Targets the caller asked for that discovery refused, with the reason.
    # Without this, a mistyped path was indistinguishable from asking for
    # nothing: both produced an empty ScanTargets and the same message.
    rejected: list[str] = field(default_factory=list)
    # Each repository's results folder, parallel to `repos` and unique in the
    # scan (#1303). Filled by `discover_targets`; see `repo_result_names`.
    repo_names: list[str] = field(default_factory=list)
    # Whether `--repos-dir` listed the repositories, so that the user named none
    # of them. One flag for all: discovery takes them from one option (#2000).
    repos_listed: bool = False
    # A URL target -> the OpenAPI definition zap imports and attacks it with:
    # `--url` paired with `--api-spec` (#1331).
    api_specs: dict[str, str] = field(default_factory=dict)

    def total_count(self) -> int:
        """Return total number of scan targets across all types."""
        return (
            len(self.repos)
            + len(self.images)
            + len(self.iac_files)
            + len(self.urls)
            + len(self.gitlab_repos)
            + len(self.k8s_resources)
        )

    def is_empty(self) -> bool:
        """Check if no targets were discovered."""
        return self.total_count() == 0

    def summary(self) -> str:
        """Generate human-readable summary of targets."""
        return (
            f"{len(self.repos)} repos, "
            f"{len(self.images)} images, "
            f"{len(self.iac_files)} IaC files, "
            f"{len(self.urls)} URLs, "
            f"{len(self.gitlab_repos)} GitLab repos, "
            f"{len(self.k8s_resources)} K8s resources"
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "repos": [str(r) for r in self.repos],
            "images": self.images,
            "iac_files": [(t, str(p)) for t, p in self.iac_files],
            "urls": self.urls,
            "api_specs": self.api_specs,
            "gitlab_repos": self.gitlab_repos,
            "k8s_resources": self.k8s_resources,
            "total_count": self.total_count(),
        }


@dataclass
class ScanConfig:
    """
    Scan configuration extracted from CLI arguments and config file.

    Attributes:
        tools: List of tool names to run
        results_dir: Base directory for scan results
        timeout: Tool timeout in seconds
        retries: Number of retry attempts
        max_workers: Maximum parallel workers (None = auto)
        include_patterns: Repository name patterns to include
        exclude_patterns: Repository name patterns to exclude
        allow_missing_tools: Allow scan to continue if tools missing
    """

    tools: list[str]
    results_dir: Path
    timeout: int = 600
    retries: int | RetryConfig = 0
    max_workers: int | None = None
    include_patterns: list[str] = field(default_factory=list)
    exclude_patterns: list[str] = field(default_factory=list)
    allow_missing_tools: bool = False
    # True when `tools` came from `--tools` or `jmo.yml`, not the matrix
    # default: only a tool someone named is worth a warning when no target in
    # the scan is one it reads (#1279).
    explicit_tools: bool = False
    # The most memory, in MB, the scan's tool runs hold at once; None: the
    # default (`default_memory_budget_mb`), read when the scan starts.
    memory_budget_mb: int | None = None

    def __post_init__(self):
        """Validate configuration after initialization."""
        if not self.tools:
            raise ValueError("At least one tool must be specified")
        if self.timeout <= 0:
            raise ValueError(f"Timeout must be positive, got {self.timeout}")
        if isinstance(self.retries, int) and self.retries < 0:
            raise ValueError(f"Retries must be non-negative, got {self.retries}")
        if self.max_workers is not None and self.max_workers < 1:
            raise ValueError(f"max_workers must be >= 1, got {self.max_workers}")
        if self.memory_budget_mb is not None and self.memory_budget_mb < 1:
            raise ValueError(
                f"memory_budget_mb must be >= 1, got {self.memory_budget_mb}"
            )


# How one target's scan ended, derived from its accounting rows. Named
# constants rather than bare strings so a typo at a comparison site is a
# NameError instead of a silently false branch.
TARGET_OK = "ok"
TARGET_PARTIAL = "partial"
TARGET_FAILED = "failed"
# Every tool that reads this kind of target was skipped: not installed under
# `--allow-missing-tools`, or nothing of its kind in the tree. Distinct from
# FAILED, which means tools ran and produced nothing. It must not redden the
# run, and it must still be said out loud, because an empty stub from a secret
# scanner that never ran satisfies a zero-secrets policy (#825).
TARGET_NOT_ATTEMPTED = "not-attempted"


def classify_target_outcome(rows: Mapping[str, ToolRun] | None) -> str:
    """Classify one target's scan from its rows.

    Returns ``TARGET_OK`` if every tool that ran counts, ``TARGET_PARTIAL`` if
    some failed, ``TARGET_FAILED`` if all did or if no requested tool reads
    this kind of target, and ``TARGET_NOT_ATTEMPTED`` if every tool that reads
    it was skipped.

    **No rows, or only off-target rows, is ``TARGET_FAILED``, not vacuous
    success**: the target contributed nothing. ``all([])`` being True is the
    reading that would render it a clean scan (#809).

    A skipped tool gets no vote. Counting it as a failure would make a target
    where one tool ran cleanly and two were not installed a partial failure.

    A failed row with a run that worked (its ``kept_findings`` is a count, 0
    included) contributed what that run found, so its target is partial:
    counted as nothing, a target whose report held 292 findings read as having
    contributed none (#1369). Not "found something": then a clean lockfile
    beside a truncated one failed the scan and a vulnerable one passed it.
    """
    if not rows:
        return TARGET_FAILED
    in_scope = [r for r in rows.values() if r.reason not in OFF_TARGET_REASONS]
    if not in_scope:
        return TARGET_FAILED
    ran = sum(r.state is State.RAN for r in in_scope)
    failed = sum(r.state is State.FAILED for r in in_scope)
    if not ran and not failed:
        return TARGET_NOT_ATTEMPTED
    if not failed:
        return TARGET_OK
    worked = any(r.kept_findings is not None for r in in_scope)
    return TARGET_PARTIAL if ran or worked else TARGET_FAILED


@dataclass(frozen=True)
class TargetSummary:
    """What the progress lines say about one finished target."""

    outcome: str
    failed: list[str]  # tools that failed
    not_installed: list[str]  # skipped because not installed
    skipped: list[str]  # "tool (reason)" for every other in-scope skip
    # What a failed tool still contributed, and what failed (#1369).
    kept: list[str]


def summarize_target(rows: Mapping[str, ToolRun] | None) -> TargetSummary:
    """The outcome and the tool lists both progress trackers print."""
    rows = rows or {}
    return TargetSummary(
        outcome=classify_target_outcome(rows),
        failed=sorted(r.tool for r in rows.values() if r.state is State.FAILED),
        # The adapter's count, before the report de-duplicates: the report can
        # hold fewer (304 counted, 292 reported on NodeGoat).
        kept=sorted(
            f"{r.tool} kept {r.kept_findings} finding(s) from its runs that "
            f"worked, counted before de-duplication (failed: {r.detail or r.reason})"
            for r in rows.values()
            if r.kept_findings is not None
        ),
        not_installed=sorted(
            r.tool
            for r in rows.values()
            if r.state is State.SKIPPED and r.reason is Reason.NOT_INSTALLED
        ),
        skipped=sorted(
            f"{r.tool} ({r.reason})"
            for r in rows.values()
            if r.state is State.SKIPPED and r.reason not in OFF_TARGET_REASONS
        ),
    )


def unique_names(names: list[str], prefixes: list[str] | None = None) -> list[str]:
    """Make each results folder name unique within one target type's folder.

    Two targets sharing a folder are scanned concurrently into it, and the last
    writer's findings stand for both (#1303, #1312). A name that collides,
    case-insensitively as Windows does, takes its prefix when there is one
    (``alice__app``), and a numeric suffix settles a collision that survives
    that. A name that does not collide is unchanged.
    """
    counts: dict[str, int] = {}
    for name in names:
        counts[name.casefold()] = counts.get(name.casefold(), 0) + 1
    unique: list[str] = []
    used: set[str] = set()
    for i, name in enumerate(names):
        if prefixes is not None and counts[name.casefold()] > 1:
            name = f"{prefixes[i]}__{name}"
        candidate, n = name, 2
        while candidate.casefold() in used:
            candidate = f"{name}-{n}"
            n += 1
        used.add(candidate.casefold())
        unique.append(candidate)
    return unique


def repo_result_names(repos: list[Path]) -> list[str]:
    """Each repository's results folder, unique within the scan (#1303).

    Results land in ``individual-repos/<name>``, and two repositories with one
    folder name (``~/work/app`` and ``~/oss/app``, or two forks cloned from a
    TSV) shared one folder. A collision takes the parent's name as its prefix
    (``alice__app``, ``bob__app``). The name is also the repository's name in
    every accounting record.
    """
    # `Path(".").name` is "", which sanitized to "unknown" (#1315). `abspath`,
    # not `resolve`: a symlinked repository keeps the name it was given.
    paths = [Path(os.path.abspath(repo)) for repo in repos]
    return unique_names(
        [_sanitize_path_component(p.name) for p in paths],
        [_sanitize_path_component(p.parent.name) for p in paths],
    )


def _source(*what: str) -> str:
    """The digest of what a target is. JSON keeps the fields apart, and its
    ASCII escapes an argument that is not valid UTF-8, which would raise."""
    return hashlib.sha256(json.dumps(what).encode("ascii")).hexdigest()


def _place(path: Path) -> str:
    """Where a path leads to. Raises OSError, naming `path`, when the system does
    not say. `strict`: without it a link that could not be read stays in the path
    as it is, and `link/../app` becomes the `app` beside the link (#2000)."""
    try:
        return os.path.realpath(path, strict=True)
    except OSError as exc:
        exc.filename = str(path)
        raise


def _path_source(path: Path) -> str:
    """The digest of the place a path leads to, which is what is scanned.
    `normcase`: `c:\\x` and `C:\\x` are one on Windows. Of its bytes: two paths can
    decode to one text under two encodings (#2000). Raises as `_place` does."""
    return _source(os.fsencode(os.path.normcase(_place(path))).hex())


def identify_targets(
    targets: ScanTargets, *, comparing: bool = False
) -> list[TargetIdentity]:
    """Each target's session id, what it is, and its results folder, unique
    within its type (#1312), type by type in the order of `targets`.

    The one place that gives out folders. `scan_all` scans into these, and the
    session stores them: a resumed scan skips a completed target by its id, so
    were its folder another target's by then, its output would be gone and its
    rows would still say `ran` (#2000).

    `comparing` is for the comparison with a stopped scan: there a path whose
    place the system does not say raises OSError. Elsewhere it must not stop the
    scan: the target's source is then "", which equals nothing.
    """
    from scripts.cli.scan_jobs.gitlab_scanner import _gitlab_out_dir
    from scripts.cli.scan_jobs.iac_scanner import iac_target_name
    from scripts.cli.scan_jobs.k8s_scanner import k8s_name_and_folder
    from scripts.cli.scan_jobs.url_scanner import url_folder_name

    def path_source(path: Path) -> str:
        try:
            return _path_source(path)
        except OSError:
            if comparing:
                raise
            return ""

    def spec_source(spec: str) -> str:
        """The definition `zap` is given for a URL: an address, or none, is its
        text, and a file is the bytes of its path, as `_path_source` says. The
        path is not resolved, so the system is asked nothing."""
        if not spec or spec.startswith(("http://", "https://")):
            return spec
        return os.fsencode(os.path.normcase(spec)).hex()

    repo_names = targets.repo_names or repo_result_names(targets.repos)
    image_folders = unique_names(
        [_sanitize_path_component(image) for image in targets.images]
    )
    # One file per IaC flag, so a shared stem is two types: `k8s__main`.
    iac_folders = unique_names(
        [_sanitize_path_component(path.stem) for _, path in targets.iac_files],
        [iac_type for iac_type, _ in targets.iac_files],
    )
    url_folders = unique_names([url_folder_name(url) for url in targets.urls])

    found = [
        # A repository's id is its folder, not its path (#1303).
        TargetIdentity("repo", name, path_source(repo), name)
        for repo, name in zip(targets.repos, repo_names, strict=True)
    ]
    found += [
        TargetIdentity("image", image, _source(image), folder)
        for image, folder in zip(targets.images, image_folders, strict=True)
    ]
    found += [
        # The name its job records, so a scanner that raises is recorded under
        # the name success would have used (#1315).
        TargetIdentity("iac", iac_target_name(kind, path), path_source(path), folder)
        for (kind, path), folder in zip(targets.iac_files, iac_folders, strict=True)
    ]
    for url, folder in zip(targets.urls, url_folders, strict=True):
        source = _source(url, spec_source(targets.api_specs.get(url, "")))
        found.append(TargetIdentity("url", url, source, folder))
    for info in targets.gitlab_repos:
        full_path = info.get("full_path", "unknown")
        source = _source(info.get("url", ""), full_path)
        folder = str(_gitlab_out_dir(Path(), full_path))
        found.append(TargetIdentity("gitlab", full_path, source, folder))
    for info in targets.k8s_resources:
        ctx, ns = info.get("context", "unknown"), info.get("namespace", "unknown")
        name, folder = k8s_name_and_folder(ctx, ns)
        found.append(TargetIdentity("k8s", name, _source(ctx, ns), folder))
    return found


def without_new_results_dir(
    targets: ScanTargets, results_dir: Path, session: ScanSession
) -> tuple[ScanTargets, list[Path]]:
    """`targets` for a scan that resumes `session`, and what was left out: each
    repository that `--repos-dir` listed and that is the results directory or
    holds it, unless the stopped scan had one of its place or of its name.

    `--repos-dir` lists every subfolder, and the stopped scan made its results
    directory after it had listed them, so `--repos-dir X --results-dir
    X/results` has one repository more when the same command resumes (#2000). A
    repository the user named is never left out: it is a target like any other.
    Raises as `_place` does.
    """
    if not targets.repos_listed:
        return targets, []
    results = Path(_place(results_dir))
    # Two sets: a folder can have the name that is another one's digest. By its
    # name alone stays one that leads elsewhere now, or whose place the stopped
    # scan did not know, and the comparison says so of it.
    stopped = [t for t in session.targets.values() if t.target_type == "repo"]
    places = {t.source for t in stopped if t.source}
    names = {t.target_id for t in stopped}
    left_out = [
        repo
        for repo, name in zip(targets.repos, targets.repo_names, strict=True)
        if results.is_relative_to(_place(repo))
        and _path_source(repo) not in places
        and name not in names
    ]
    if not left_out:
        return targets, []
    kept = [repo for repo in targets.repos if repo not in left_out]
    return replace(targets, repos=kept, repo_names=repo_result_names(kept)), left_out


def _run_timed(scan_job, *args: Any, **kwargs: Any) -> tuple[str, dict, float, bool]:
    """Run one scan job and return its result plus the seconds it took, and
    whether a stop had been asked for by the time it ended.

    Timed **inside the worker**, not around ``future.result()``: with more
    targets than workers a future sits queued, and charging that wait to the
    target would report a scheduling backlog as a slow scan. ``perf_counter``
    rather than ``time.time`` because the latter is coarser than the former on
    Windows (~15 ms vs ~1 ms) and a fast target would round to zero.

    The stop is asked about here for the same reason: a target that ended before
    Ctrl-C can wait for its result to be read until after it. A stop is
    noted before anything is killed, so a job that ends without one lost nothing
    to it.
    """
    from scripts.core.tool_runner import stop_requested

    started = time.perf_counter()
    name, statuses = scan_job(*args, **kwargs)
    return name, statuses, time.perf_counter() - started, stop_requested()


def _record_raised_scan(
    out_dir: Path,
    target_id: str,
    target_type: str,
    rows: Mapping[str, ToolRun],
    error: str,
) -> None:
    """Write the timings of a target whose scanner raised, to its own folder.

    A scanner that raises before `run_tools` writes no `scan-timings.json`, so
    a results directory reused from an earlier scan keeps that scan's timings
    and outputs together, and the report takes them for this scan's (#1518).
    The failed rows replace them: no tool `ran`, so none of the folder's
    outputs is read.

    `out_dir` is the folder the job writes, which is not `target_id` for an
    image, IaC file, URL, GitLab project or cluster. Like `_abandon`, it makes
    the folder, which a scanner that raised may not have. Never raises: this
    runs inside an `except`, and a diagnostic must not replace the target's own
    failure or end the scan.
    """
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        write_scan_timings(
            out_dir,
            rows,
            target=target_id,
            target_type=target_type,
            wall_seconds=0.0,
            outcome=OUTCOME_FAILED_BEFORE_TOOLS,
            error=error,
        )
    except Exception:
        logger.warning(
            "Could not record the failed scan of %s %s in %s: the report may "
            "read an earlier scan's output there",
            target_type,
            target_id,
            out_dir,
            exc_info=True,
        )


def tools_read_by(targets: ScanTargets, tools: list[str]) -> list[str]:
    """The `tools` that read a target type `targets` holds, in their order.
    A tool outside it runs nowhere in this scan: its rows say `skipped`, and
    startup asks it nothing (#1581). Against the types present together, not
    each alone: nuclei reads no repository, but runs when the scan also has a
    URL."""
    read: set[str] = set()
    for target_type, present in (
        ("repo", targets.repos),
        ("image", targets.images),
        ("iac", targets.iac_files),
        ("url", targets.urls),
        ("gitlab", targets.gitlab_repos),
        ("k8s", targets.k8s_resources),
    ):
        if present:
            read.update(TOOL_SCAN_TYPES[target_type])
    return [t for t in tools if t in read]


class ScanOrchestrator:
    """
    Orchestrate multi-target security scans.

    This class handles:
    1. Target discovery (repos, images, IaC, URLs, GitLab, K8s)
    2. Repository filtering (include/exclude patterns)
    3. Results directory setup
    4. Target validation

    Example:
        >>> orchestrator = ScanOrchestrator(config)
        >>> targets = orchestrator.discover_targets(args)
        >>> print(targets.summary())
        "5 repos, 2 images, 1 IaC files, 0 URLs, 0 GitLab repos, 0 K8s resources"
        >>> orchestrator.setup_results_directories(targets)
    """

    def __init__(self, config: ScanConfig):
        """
        Initialize ScanOrchestrator.

        Args:
            config: Scan configuration
        """
        self.config = config
        # Initialized here, not in discover_targets, because the _discover_*
        # methods are also called directly (7 tests do exactly that) and must
        # not depend on state their usual caller happens to set first.
        self._rejected: list[str] = []
        self._repos_listed = False
        self._api_specs: dict[str, str] = {}

    def discover_targets(self, args) -> ScanTargets:
        """
        Discover all scan targets from CLI arguments.

        Args:
            args: Parsed CLI arguments (from argparse)

        Returns:
            ScanTargets with all discovered targets
        """
        targets = ScanTargets()
        # Reset per call - discover_targets may run more than once per process
        # (the wizard and `jmo ci` both build orchestrators).
        self._rejected = []
        self._repos_listed = False
        self._api_specs = {}

        # Discover repositories
        targets.repos = self._discover_repos(args)

        # Discover container images
        targets.images = self._discover_images(args)

        # Discover IaC files
        targets.iac_files = self._discover_iac_files(args)

        # Discover URLs
        targets.urls = self._discover_urls(args)

        # Discover GitLab repositories
        targets.gitlab_repos = self._discover_gitlab_repos(args)

        # Discover Kubernetes resources
        targets.k8s_resources = self._discover_k8s_resources(args)

        # Apply repository filters (include/exclude patterns)
        targets.repos = self._filter_repos(targets.repos)
        targets.repo_names = repo_result_names(targets.repos)
        targets.repos_listed = self._repos_listed

        targets.rejected = list(self._rejected)
        targets.api_specs = dict(self._api_specs)
        return targets

    def _reject(self, flag: str, value: object, reason: str) -> None:
        """Record and log a target that was asked for but will not be scanned.

        `--image` and `--url` already warned on bad input; the six path-based
        flags dropped silently, so a typo read exactly like passing no target
        at all. Everything that refuses a target now goes through here.
        """
        message = f"{flag} {value!s}: {reason}"
        self._rejected.append(message)
        logger.warning("Not scanning %s", message)

    def _discover_repos(self, args) -> list[Path]:
        """
        Discover local Git repositories from CLI arguments.

        Supports four input modes:
        - --repo: Single repository path
        - --repos-dir: Directory containing multiple repos
        - --targets: File with list of repository paths
        - --tsv: TSV of repositories, cloned into --dest first

        Also detects MSYS path mangling from Git Bash on Windows and provides
        helpful error messages with solutions.
        """
        repos: list[Path] = []

        # Single repository
        if getattr(args, "repo", None):
            repo_path = args.repo

            # Check for MSYS path mangling (Git Bash on Windows + Docker)
            if _detect_msys_path_mangling(repo_path):
                _warn_msys_path_mangling(repo_path)
                self._reject("--repo", repo_path, "path looks MSYS-mangled")
                return repos  # Return empty - path is invalid

            p = _user_path(repo_path)
            why = _probe(probe_exists, p, "path does not exist")
            if why:
                self._reject("--repo", repo_path, why)
            else:
                repos.append(p)

        # Directory of repositories
        elif getattr(args, "repos_dir", None):
            repos_dir_path = args.repos_dir

            # Check for MSYS path mangling
            if _detect_msys_path_mangling(repos_dir_path):
                _warn_msys_path_mangling(repos_dir_path)
                self._reject("--repos-dir", repos_dir_path, "path looks MSYS-mangled")
                return repos

            base = _user_path(repos_dir_path)
            why = _probe(probe_exists, base, "directory does not exist") or _probe(
                probe_is_dir, base, "is not a directory"
            )
            if why:
                self._reject("--repos-dir", repos_dir_path, why)
            else:
                # Find all subdirectories (assumed to be repos)
                found, listing_why = _probe_children(base)
                repos.extend(found)
                self._repos_listed = True
                if listing_why:
                    self._reject("--repos-dir", repos_dir_path, listing_why)
                elif not repos:
                    self._reject(
                        "--repos-dir", repos_dir_path, "contains no subdirectories"
                    )

        # Targets file (list of repository paths)
        elif getattr(args, "targets", None):
            targets_file = _user_path(args.targets)
            why = _probe(probe_exists, targets_file, "file does not exist")
            if why:
                self._reject("--targets", args.targets, why)
            else:
                lines, read_why = _read_lines(targets_file)
                if read_why:
                    self._reject("--targets", args.targets, read_why)
                else:
                    listed = 0
                    for line in lines:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        listed += 1
                        p = _user_path(line)
                        entry_why = _probe(
                            probe_exists, p, "listed path does not exist"
                        )
                        if entry_why:
                            self._reject("--targets", line, entry_why)
                        else:
                            repos.append(p)
                    if listed == 0:
                        self._reject("--targets", args.targets, "file lists no paths")

        # TSV of repositories to clone, then scan (#1299)
        elif getattr(args, "tsv", None):
            repos.extend(self._clone_tsv(args.tsv, getattr(args, "dest", None)))

        return repos

    def _clone_tsv(self, tsv: str, dest: str | None) -> list[Path]:
        """Clone every repository a TSV lists into `dest`; return the clones.

        Each row that is refused or fails to clone is rejected by name, and a
        file whose every row failed is rejected as a whole: a scan of nothing
        is not a clean scan.
        """
        import csv

        from scripts.cli.clone_from_tsv import (
            clone_or_update,
            parse_tsv,
            redact,
            repo_name,
        )

        if not dest:
            # No default: the working directory puts clones inside whatever
            # repository the user runs from, and the results directory is
            # uploaded whole by CI and deleted between runs.
            self._reject("--tsv", tsv, "needs --dest DIR, where to clone the rows")
            return []
        path = _user_path(tsv)
        why = _probe(probe_exists, path, "file does not exist")
        if why:
            self._reject("--tsv", tsv, why)
            return []
        try:
            urls = parse_tsv(path)
        except OSError as exc:
            self._reject("--tsv", tsv, _unreadable(exc))
            return []
        except (RuntimeError, UnicodeDecodeError, csv.Error) as exc:
            self._reject("--tsv", tsv, str(exc))
            return []
        if not urls:
            self._reject("--tsv", tsv, "file lists no repositories")
            return []
        dest_path = _user_path(dest)
        try:
            dest_path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self._reject("--tsv", tsv, f"--dest {dest} cannot be used: {exc}")
            return []

        clones: list[Path] = []
        filtered = 0
        for url in dict.fromkeys(urls):  # a row listed twice is scanned once
            # include/exclude match the folder a row clones into, which the URL
            # already names: a row they drop is never cloned or fetched.
            name = repo_name(url)
            if name is not None and not self._passes_filters(name):
                logger.info("Not cloning %s: excluded by include/exclude", redact(url))
                filtered += 1
                continue
            clone, why = clone_or_update(url, dest_path)
            if clone is None:
                self._reject("--tsv", redact(url), why or "clone failed")
                continue
            clones.append(clone)
        if not clones:
            self._reject(
                "--tsv",
                tsv,
                "include/exclude left no row to clone"
                if filtered and filtered == len(dict.fromkeys(urls))
                else "no listed repository could be cloned",
            )
        return clones

    def _discover_images(self, args) -> list[str]:
        """
        Discover container images from CLI arguments.

        Supports two input modes:
        - --image: one container image each, repeatable
        - --images-file: File with list of image names

        Security: Validates container image references to prevent injection.
        """
        images: list[str] = []

        # `--image` is repeatable: a plain store kept only the last, so a
        # schedule exporting one `--image` per image scanned one (#1704).
        for image in getattr(args, "image", None) or []:
            if validate_container_image(image):
                images.append(image)
            else:
                self._reject("--image", image, "not a valid container image reference")

        # Images file
        if getattr(args, "images_file", None):
            images_file = _user_path(args.images_file)
            why = _probe(probe_exists, images_file, "file does not exist")
            if why:
                self._reject("--images-file", args.images_file, why)
            else:
                lines, read_why = _read_lines(images_file)
                if read_why:
                    self._reject("--images-file", args.images_file, read_why)
                for line in lines:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if validate_container_image(line):
                        images.append(line)
                    else:
                        self._reject(
                            "--images-file",
                            line,
                            "not a valid container image reference",
                        )

        # An image listed twice is scanned once: two targets with one name put
        # two rows per tool under it (#1312).
        return list(dict.fromkeys(images))

    def _discover_iac_files(self, args) -> list[tuple[str, Path]]:
        """
        Discover IaC files from CLI arguments.

        Returns list of (type, path) tuples where type is:
        - "terraform": Terraform files
        - "cloudformation": CloudFormation templates
        - "k8s": Kubernetes manifests

        A file that is Terraform state is refused under any of the three
        options: no tool JMo runs reads it.
        """
        iac_files: list[tuple[str, Path]] = []

        for flag, attr, iac_type in (
            ("--terraform-state", "terraform_state", "terraform"),
            ("--cloudformation", "cloudformation", "cloudformation"),
            ("--k8s-manifest", "k8s_manifest", "k8s"),
        ):
            value = getattr(args, attr, None)
            if not value:
                continue
            p = _user_path(value)
            why = _probe(probe_exists, p, "file does not exist")
            if not why and _is_terraform_state(p):
                why = "is Terraform state, which no tool JMo runs reads"
            if why:
                self._reject(flag, value, why)
            else:
                iac_files.append((iac_type, p))

        return iac_files

    def _discover_urls(self, args) -> list[str]:
        """
        Discover web URLs from CLI arguments.

        Supports two input modes:
        - --url: one URL each, repeatable
        - --urls-file: File with list of URLs

        Security: Validates URLs to ensure only http/https protocols
        and prevent injection attacks.
        """
        urls: list[str] = []

        # `--url` is repeatable: a plain store kept only the last, so a
        # schedule exporting one `--url` per URL scanned one (#1423).
        for url in getattr(args, "url", None) or []:
            if validate_url(url):
                urls.append(url)
            else:
                self._reject("--url", url, "only http/https URLs are scanned")

        # URLs file
        if getattr(args, "urls_file", None):
            urls_file = _user_path(args.urls_file)
            why = _probe(probe_exists, urls_file, "file does not exist")
            if why:
                self._reject("--urls-file", args.urls_file, why)
            else:
                lines, read_why = _read_lines(urls_file)
                if read_why:
                    self._reject("--urls-file", args.urls_file, read_why)
                for line in lines:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if validate_url(line):
                        urls.append(line)
                    else:
                        self._reject(
                            "--urls-file", line, "only http/https URLs are scanned"
                        )

        if getattr(args, "api_spec", None):
            given = getattr(args, "url", None) or []
            self._pair_api_spec(args.api_spec, given[0] if given else None, urls)

        # A URL listed twice is scanned once, as a TSV row is (#1312).
        return list(dict.fromkeys(urls))

    def _pair_api_spec(self, spec: str, url: str | None, urls: list[str]) -> None:
        """Pair `--api-spec` with `--url`, the API zap sends its operations to.

        zap imports the definition (a file, or an http(s) URL it fetches) and
        attacks `--url` with it (#1331): the spec is not a target of its own.
        Without an explicit target zap attacked the server the definition
        names, 1,278 requests to it and none to the API meant (measured), so
        `jmo scan` refuses `--api-spec` without `--url` (exit 2) before this.

        A spec that cannot be read is refused with its URL, both named: scanned
        without it, an API is a page with no links, nothing it lists is
        requested, and the run reads clean. A `--urls-file` line naming the
        same URL keeps its plain scan, and the log says so. A file is made
        absolute, since zap runs from its own directory. Only zap reads a
        definition, so a scan without zap says the spec is not used.
        """
        if not url or url not in urls:
            self._reject(
                "--api-spec",
                spec,
                "needs --url, the API to attack, and none is scanned",
            )
            return
        if spec.startswith(("http://", "https://")):
            resolved = spec
            why = None if validate_url(spec) else "not a valid http(s) URL"
        else:
            path = _user_path(spec)
            resolved = str(path.absolute())
            why = _probe(probe_exists, path, "spec file does not exist") or _probe(
                probe_is_file, path, "is not a file"
            )
        if why:
            self._reject("--api-spec", spec, why)
            # The first occurrence is --url's: a --urls-file line naming the
            # same URL asked for a plain scan of it, and keeps it.
            urls.remove(url)
            if url in urls:
                logger.warning(
                    "--url %s: scanned without its --api-spec (%s), as "
                    "--urls-file lists it too",
                    url,
                    why,
                )
            else:
                self._reject(
                    "--url", url, f"not scanned without its --api-spec ({why})"
                )
            return
        self._api_specs[url] = resolved
        if "zap" not in self.config.tools:
            logger.warning(
                "--api-spec %s: only zap imports a definition, and this scan "
                "does not run zap, so it is not used",
                spec,
            )

    def _discover_gitlab_repos(self, args) -> list[dict[str, str]]:
        """
        Discover GitLab repositories from CLI arguments.

        Supports `--gitlab-repo`, one repository (format: group/project).
        `--gitlab-group` is gone until JMo can list a group's projects (#1407):
        its placeholder cloned `group:<name>.git`, which is not a project.

        Returns:
            List of dicts with keys: full_path, url, token, repo, group, name
        """
        gitlab_repos: list[dict[str, str]] = []
        # `or`, not a getattr default: argparse always sets the attribute (None
        # without --gitlab-url), so the default never applied and the job
        # called None.rstrip before cloning anything (#1319).
        url = getattr(args, "gitlab_url", None) or "https://gitlab.com"

        # Single GitLab repository
        if getattr(args, "gitlab_repo", None):
            full_path = args.gitlab_repo
            parts = full_path.split("/")
            group = parts[0] if len(parts) > 1 else ""
            repo = parts[1] if len(parts) > 1 else full_path

            gitlab_repos.append(
                {
                    "full_path": full_path,
                    "url": url,
                    "token": getattr(args, "gitlab_token", ""),
                    "repo": repo,
                    "group": group,
                    "name": full_path.replace("/", "_"),
                }
            )

        return gitlab_repos

    def _discover_k8s_resources(self, args) -> list[dict[str, str]]:
        """
        Discover Kubernetes resources from CLI arguments.

        Supports:
        - --k8s-context: Kubernetes context name
        - --k8s-namespace: Specific namespace
        - --k8s-all-namespaces: All namespaces flag

        Returns:
            List of dicts with keys: context, namespace, name. The namespace is
            "*" for all, and "" when none was named, which scans all too.
        """
        k8s_resources: list[dict[str, str]] = []

        if getattr(args, "k8s_context", None):
            context = args.k8s_context
            namespace = getattr(args, "k8s_namespace", None)
            all_namespaces = getattr(args, "k8s_all_namespaces", False)

            if all_namespaces:
                k8s_resources.append(
                    {
                        "context": context,
                        "namespace": "*",
                        "name": f"{context}_all-namespaces",
                    }
                )
            elif namespace:
                k8s_resources.append(
                    {
                        "context": context,
                        "namespace": namespace,
                        "name": f"{context}_{namespace}",
                    }
                )
            else:
                k8s_resources.append(
                    {
                        "context": context,
                        "namespace": "",
                        "name": f"{context}_default",
                    }
                )

        return k8s_resources

    def _filter_repos(self, repos: list[Path]) -> list[Path]:
        """
        Apply include/exclude patterns to repository list.

        Args:
            repos: List of repository paths

        Returns:
            Filtered list of repositories
        """
        # The name the repository is recorded under: `--repo .` is not "".
        return [r for r in repos if self._passes_filters(Path(os.path.abspath(r)).name)]

    def _passes_filters(self, name: str) -> bool:
        """Whether a repository folder name survives `include` and `exclude`."""
        if self.config.include_patterns and not any(
            fnmatch.fnmatch(name, pat) for pat in self.config.include_patterns
        ):
            return False
        return not any(
            fnmatch.fnmatch(name, pat) for pat in self.config.exclude_patterns
        )

    def setup_results_directories(self, targets: ScanTargets) -> None:
        """
        Create results directory structure for all target types.

        Creates:
        - results/individual-repos/ (always)
        - results/individual-images/ (if images present)
        - results/individual-iac/ (if IaC files present)
        - results/individual-web/ (if URLs present)
        - results/individual-gitlab/ (if GitLab repos present)
        - results/individual-k8s/ (if K8s resources present)

        Args:
            targets: Discovered scan targets
        """
        base = self.config.results_dir

        # Always create repos directory (legacy compatibility)
        # mode=0o700: restrictive permissions for security scan results
        (base / "individual-repos").mkdir(parents=True, exist_ok=True, mode=0o700)

        # Create directories for other target types (only if targets present)
        if targets.images:
            (base / "individual-images").mkdir(parents=True, exist_ok=True, mode=0o700)

        if targets.iac_files:
            (base / "individual-iac").mkdir(parents=True, exist_ok=True, mode=0o700)

        if targets.urls:
            (base / "individual-web").mkdir(parents=True, exist_ok=True, mode=0o700)

        if targets.gitlab_repos:
            (base / "individual-gitlab").mkdir(parents=True, exist_ok=True, mode=0o700)

        if targets.k8s_resources:
            (base / "individual-k8s").mkdir(parents=True, exist_ok=True, mode=0o700)

    def validate_targets(self, targets: ScanTargets) -> bool:
        """
        Validate that at least one scan target was discovered.

        Args:
            targets: Discovered scan targets

        Returns:
            True if targets exist, False if no targets found
        """
        return not targets.is_empty()

    def get_effective_memory_budget(self) -> int:
        """The scan's memory budget in MB: the configured one, else half the
        memory free now, never below 700 (`default_memory_budget_mb`)."""
        if self.config.memory_budget_mb is not None:
            return self.config.memory_budget_mb
        from scripts.cli.scan_utils import default_memory_budget_mb

        return default_memory_budget_mb()

    def get_effective_max_workers(self) -> int:
        """
        Calculate effective max_workers value.

        Priority:
        1. ScanConfig.max_workers (if set)
        2. JMO_THREADS environment variable
        3. Default: 4

        Returns:
            Number of parallel workers to use
        """
        import os

        if self.config.max_workers is not None:
            return self.config.max_workers

        if os.getenv("JMO_THREADS"):
            try:
                return max(1, int(os.getenv("JMO_THREADS", "4")))
            except ValueError:
                pass

        return 4  # Default

    def get_summary(self, targets: ScanTargets) -> dict[str, Any]:
        """
        Generate summary of orchestration configuration.

        Args:
            targets: Discovered scan targets

        Returns:
            Dictionary with summary information
        """
        return {
            "config": {
                "tools": self.config.tools,
                "results_dir": str(self.config.results_dir),
                "timeout": self.config.timeout,
                "retries": self.config.retries,
                "max_workers": self.get_effective_max_workers(),
                "include_patterns": self.config.include_patterns,
                "exclude_patterns": self.config.exclude_patterns,
            },
            "targets": targets.to_dict(),
            "validation": {
                "has_targets": not targets.is_empty(),
                "total_count": targets.total_count(),
            },
        }

    def scan_all(
        self,
        targets: ScanTargets,
        per_tool_config: dict,
        progress_callback=None,
        tool_progress_callback=None,
        session=None,
        session_path=None,
    ) -> list[tuple[str, str, dict[str, ToolRun]]]:
        """
        Execute scans on all discovered targets in parallel.

        Every job gets every requested tool and returns one row per tool, so a
        tool that does not read a target type is a `skipped` row there rather
        than a name filtered away before anything could report it.

        Args:
            targets: Discovered scan targets
            per_tool_config: Per-tool configuration overrides
            progress_callback: Optional target-level progress callback, invoked
                as ``(target_type, target_id, rows, elapsed=<seconds>)``. Pass
                ``rows`` to ``classify_target_outcome``; ``elapsed`` is a
                duration and says nothing about outcome.
            tool_progress_callback: Optional callback for tool-level progress (tool_name, status, count)
                                   Called when each tool starts and completes
            session: Optional ScanSession for checkpointing (skip completed targets)
            session_path: Optional Path to session file for checkpoint writes

        Returns:
            (target type, target name, rows by tool) for every scanned target
        """
        from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

        from scripts.cli.scan_jobs import (
            scan_gitlab_repo,
            scan_iac_file,
            scan_image,
            scan_k8s_resource,
            scan_repository,
            scan_url,
        )
        from scripts.cli.scan_jobs.gitlab_scanner import DiscoveredImages
        from scripts.cli.scan_jobs.tool_loop import rows_without_running
        from scripts.cli.scan_session import found_image_id
        from scripts.core.tool_runner import scan_limits, stop_requested

        all_results: list[tuple[str, str, dict[str, ToolRun]]] = []
        futures = []
        max_workers = self.get_effective_max_workers()
        tools = list(self.config.tools)

        # Helper to check if a target was already completed in a previous session
        def _is_completed(target_type: str, target_id: str) -> bool:
            if session is not None:
                return bool(session.is_target_completed(target_type, target_id))
            return False

        # A resumed scan does not scan a completed target again, but its rows
        # are still this scan's record: `tool_runs`, history, the reconciler.
        def _resumed(target_type: str, target_id: str) -> None:
            kept = (
                session.completed_rows(target_type, target_id)
                if session is not None
                else None
            )
            if kept is not None:
                all_results.append((target_type, kept[0], kept[1]))

        # Helper to checkpoint after each target completes
        def _checkpoint(
            target_type: str, target_id: str, name: str, rows: Mapping[str, ToolRun]
        ) -> None:
            if session is not None and session_path is not None:
                session.mark_target_complete(target_type, target_id, rows, name=name)
                from scripts.cli.scan_session import save_session as _save

                _save(session, session_path)

        # The images a GitLab target names are image targets of their own
        # (#1311), each scanned once in the scan: never one it already scans
        # with `--image`, nor one a scan it resumes has scanned, and not again
        # when the one scan of it fails. They are found mid-scan, so the
        # session learns them as they come back, each under its own typed id
        # and checkpointed before the target that named it: a resumed scan
        # that skips that target still has them.
        found_earlier = session.found_images() if session is not None else {}
        discovered = DiscoveredImages(
            self.config.results_dir / "individual-images",
            {
                **dict.fromkeys(targets.images, "--image"),
                **dict(found_earlier.values()),
            },
        )

        def _record_found(
            gitlab_id: str, own: list[tuple[str, str, dict[str, ToolRun]]]
        ) -> None:
            for image, image_rows in discovered.found_in(gitlab_id):
                own.append(("image", image, image_rows))
                image_id = found_image_id(image)
                # Each step below fails on its own, as a target's do after its
                # scan (#1556): a checkpoint or a display that raises must not
                # cost the images after this one their place in the results.
                try:
                    if session is not None:
                        session.register_target(
                            "image",
                            image_id,
                            tools,
                            found_in=gitlab_id,
                            folder=discovered.folder_of(image),
                        )
                    _checkpoint("image", image_id, image, image_rows)
                except Exception as e:
                    logger.error(
                        "image %s, named by %s, was scanned, but checkpointing "
                        "it failed (%s: %s); its results stand",
                        image,
                        gitlab_id,
                        type(e).__name__,
                        e,
                        exc_info=True,
                    )
                # No target count held it, so the display never showed it,
                # and a failed one surfaced only in the final ERROR line
                # (#1409).
                if progress_callback:
                    try:
                        progress_callback(
                            "image",
                            image,
                            image_rows,
                            elapsed=max(
                                (r.seconds or 0.0 for r in image_rows.values()),
                                default=0.0,
                            ),
                        )
                    except Exception:
                        logger.debug(
                            "Progress callback failed for image %s",
                            image,
                            exc_info=True,
                        )

        # A tool someone named that no target in this scan reads runs nowhere.
        # Its rows say `skipped` on every target; this line says it once. Only
        # for a tool someone named: the matrix default puts zap and nuclei in
        # every repository scan, where the line fired although nothing was
        # requested (#1279). Computed against the target types present, not each
        # in isolation: nuclei is skipped on a repository, but runs if the same
        # scan also has URLs.
        if self.config.explicit_tools:
            routed = set(tools_read_by(targets, tools))
            unrouted = [t for t in tools if t not in routed]
            if unrouted:
                logger.warning(
                    "Requested but applicable to no target type in this scan, so "
                    "not run and contributing no findings: %s",
                    ", ".join(sorted(unrouted)),
                )

        skipped_count = 0
        for image_id in found_earlier:
            skipped_count += 1
            _resumed("image", image_id)
        # Each target's id and folder. Assigned over every target, completed or
        # not, so a resumed scan assigns the same.
        given: dict[str, list[TargetIdentity]] = {t: [] for t in TARGET_FOLDERS}
        for identity in identify_targets(targets):
            given[identity.target_type].append(identity)

        # One memory budget and `max_workers` CPU slots for every tool run in
        # the scan, whatever its target (Phase 7, B2). Entered first, so it
        # outlasts every target's thread.
        with (
            scan_limits(self.get_effective_memory_budget(), max_workers),
            ThreadPoolExecutor(max_workers=max_workers) as executor,
        ):
            for repo, (*_, result_name) in zip(
                targets.repos, given["repo"], strict=True
            ):
                if _is_completed("repo", result_name):
                    skipped_count += 1
                    _resumed("repo", result_name)
                    continue
                jobs_dir = self.config.results_dir / "individual-repos"
                future = executor.submit(
                    _run_timed,
                    scan_repository,
                    repo,
                    jobs_dir,
                    tools,
                    self.config.timeout,
                    self.config.retries,
                    per_tool_config,
                    self.config.allow_missing_tools,
                    progress_callback=tool_progress_callback,
                    result_name=result_name,
                )
                futures.append(("repo", result_name, jobs_dir / result_name, future))

            for image, (*_, folder) in zip(targets.images, given["image"], strict=True):
                if _is_completed("image", image):
                    skipped_count += 1
                    _resumed("image", image)
                    continue
                jobs_dir = self.config.results_dir / "individual-images"
                future = executor.submit(
                    _run_timed,
                    scan_image,
                    image,
                    jobs_dir,
                    tools,
                    self.config.timeout,
                    self.config.retries,
                    per_tool_config,
                    self.config.allow_missing_tools,
                    result_name=folder,
                )
                futures.append(("image", image, jobs_dir / folder, future))

            for (iac_type, iac_path), (_, iac_id, _, folder) in zip(
                targets.iac_files, given["iac"], strict=True
            ):
                if _is_completed("iac", iac_id):
                    skipped_count += 1
                    _resumed("iac", iac_id)
                    continue
                jobs_dir = self.config.results_dir / "individual-iac"
                future = executor.submit(
                    _run_timed,
                    scan_iac_file,
                    iac_type,
                    iac_path,
                    jobs_dir,
                    tools,
                    self.config.timeout,
                    self.config.retries,
                    per_tool_config,
                    self.config.allow_missing_tools,
                    result_name=folder,
                )
                futures.append(("iac", iac_id, jobs_dir / folder, future))

            for url, (*_, folder) in zip(targets.urls, given["url"], strict=True):
                if _is_completed("url", url):
                    skipped_count += 1
                    _resumed("url", url)
                    continue
                jobs_dir = self.config.results_dir / "individual-web"
                future = executor.submit(
                    _run_timed,
                    scan_url,
                    url,
                    jobs_dir,
                    tools,
                    self.config.timeout,
                    self.config.retries,
                    per_tool_config,
                    self.config.allow_missing_tools,
                    result_name=folder,
                    api_spec=targets.api_specs.get(url, ""),
                )
                futures.append(("url", url, jobs_dir / folder, future))

            for gitlab_repo_info, (_, gl_id, _, folder) in zip(
                targets.gitlab_repos, given["gitlab"], strict=True
            ):
                if _is_completed("gitlab", gl_id):
                    skipped_count += 1
                    _resumed("gitlab", gl_id)
                    continue
                jobs_dir = self.config.results_dir / "individual-gitlab"
                future = executor.submit(
                    _run_timed,
                    scan_gitlab_repo,
                    gitlab_repo_info,
                    jobs_dir,
                    tools,
                    self.config.timeout,
                    self.config.retries,
                    per_tool_config,
                    self.config.allow_missing_tools,
                    images=discovered,
                )
                futures.append(("gitlab", gl_id, jobs_dir / folder, future))

            for k8s_resource_info, (_, k8s_id, _, folder) in zip(
                targets.k8s_resources, given["k8s"], strict=True
            ):
                if _is_completed("k8s", k8s_id):
                    skipped_count += 1
                    _resumed("k8s", k8s_id)
                    continue
                jobs_dir = self.config.results_dir / "individual-k8s"
                future = executor.submit(
                    _run_timed,
                    scan_k8s_resource,
                    k8s_resource_info,
                    jobs_dir,
                    tools,
                    self.config.timeout,
                    self.config.retries,
                    per_tool_config,
                    self.config.allow_missing_tools,
                )
                futures.append(("k8s", k8s_id, jobs_dir / folder, future))

            if skipped_count > 0:
                # WARNING, not INFO. `configure_scan_logging` sets the `scripts`
                # logger to WARNING by default, so this was invisible at the
                # default verbosity -- measured: present with `--log-level INFO`,
                # absent with `--log-level WARN`. Meanwhile jmo.py's own `_log`
                # prints INFO, so the two logging systems have different
                # effective floors and this line was on the quiet one.
                #
                # It is the only thing that explains a progress display that
                # ends part-way (`[1/2] ... Progress: 50%`). The results still
                # cover every target: the report reads the skipped targets'
                # folders, and their rows come back from the session (#1317).
                logger.warning(
                    "Resuming scan: %d target(s) completed earlier were not "
                    "scanned again; their earlier results are reused",
                    skipped_count,
                )

            # Collect results as they complete
            #
            # Each target's in a list of its own, joined in the order of
            # submission and not in the one they finish in: `cmd_scan` names
            # targets, and writes `tool_runs`, in the order returned here.
            own_results: list[list[tuple[str, str, dict[str, ToolRun]]]] = [
                [] for _ in futures
            ]

            def _as_they_finish():
                """Yield each target, with the list for its own results, once its
                job has finished or was cancelled. Those found at the same moment
                come in the order of submission.

                Wait in slices: on Windows a blocking wait keeps Ctrl-C's
                handler from running. Once a stop is seen, a target not yet
                started never starts (B4). It is asked about after every wait:
                while targets keep finishing, no wait ends without one."""
                pending = {target[-1]: n for n, target in enumerate(futures)}
                while pending:
                    done = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED).done
                    if stop_requested():
                        for queued in pending:
                            queued.cancel()
                    for finished in sorted(done, key=pending.__getitem__):
                        n = pending.pop(finished)
                        yield own_results[n], futures[n]

            # In this thread and never in a worker's: the session has no lock.
            for own, (target_type, target_id, out_dir, future) in _as_they_finish():
                if future.cancelled():
                    # Stopped before it started: `--resume` scans it.
                    continue
                try:
                    name, rows, elapsed, stopped = future.result()
                except Exception as e:
                    # Log error but continue with other targets
                    logger.error(
                        f"Scan failed for {target_type} {target_id}: {e}", exc_info=True
                    )
                    # `target_id` is the name the job records. Still a row per
                    # tool, so this target is counted as having produced
                    # nothing (TARGET_FAILED) rather than vanishing, and
                    # reaches history with the reason.
                    error = f"{type(e).__name__}: {e}"
                    failed_rows = rows_without_running(
                        tools, target_type, Reason.SCANNER_ERROR, detail=error
                    )
                    own.append((target_type, target_id, failed_rows))
                    # The scan raised, so it has no timings of its own to keep.
                    _record_raised_scan(
                        out_dir, target_id, target_type, failed_rows, error
                    )

                    # The callback used to be skipped on this path, so a target
                    # whose scanner *raised* never reached the progress display
                    # at all: the run ended showing fewer completed targets than
                    # it had, with no line saying which one was missing. A crash
                    # is the loudest outcome there is and it was the quietest.
                    #
                    # Guarded, matching ToolRunner's callback handling: this call
                    # sits *inside* an except block, so anything it raises would
                    # replace a single target's failure with the death of the
                    # whole scan. A progress display must not be able to do that.
                    if progress_callback:
                        try:
                            progress_callback(
                                target_type, target_id, failed_rows, elapsed=0.0
                            )
                        except Exception:
                            logger.debug(
                                "Progress callback failed for %s %s",
                                target_type,
                                target_id,
                                exc_info=True,
                            )
                    continue

                own.append((target_type, name, rows))
                if stopped:
                    # Ctrl-C came before its job ended, so it may have cut the
                    # job short: neither the target nor an image found in it is
                    # checkpointed, and `--resume` scans it again. Its rows are
                    # not asked. A killed `git clone` reads `target not
                    # scanned`, and a scanner whose first run failed keeps that
                    # reason when its second is killed (#2000). One that ended
                    # before the stop keeps its checkpoint.
                    continue
                # What runs after a scan that worked is not the scan: a step
                # that raises is logged, and the target stays recorded once,
                # with its rows. One `try` around both appended it again as
                # failed (#1556), and its `ran` timings and output on disk
                # stand for the report (#1518).
                try:
                    if target_type == "gitlab":
                        _record_found(target_id, own)
                    _checkpoint(target_type, target_id, name, rows)
                    if progress_callback:
                        progress_callback(target_type, target_id, rows, elapsed=elapsed)
                except Exception as e:
                    logger.error(
                        "%s %s was scanned, but recording it afterwards failed "
                        "(%s: %s); its results stand",
                        target_type,
                        target_id,
                        type(e).__name__,
                        e,
                        exc_info=True,
                    )

        for own in own_results:
            all_results.extend(own)
        return all_results
