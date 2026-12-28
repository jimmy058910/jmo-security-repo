#!/usr/bin/env python3
"""
Shared pytest fixtures and utilities for JMo Security tests.

This module provides:
- Cross-platform Python executable detection
- Platform-specific skip conditions
- Common test utilities
"""

import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import uuid
from collections.abc import Sequence
from contextlib import contextmanager
from pathlib import Path

import pytest

try:  # POSIX: the trivy warm-up's lock between xdist workers
    import fcntl
except ImportError:  # pragma: no cover - Windows, which runs no trivy test
    fcntl = None  # type: ignore[assignment]

# ============================================================================
# Platform Detection Constants
# ============================================================================

IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform == "linux"
IS_MACOS = sys.platform == "darwin"

# The developer's own home, read at import: `jmo_runner` redirects HOME for the
# test, and on Linux and macOS `Path.home()` reads it.
_REAL_HOME = Path.home()

# git's local environment variables, as `git rev-parse --local-env-vars` lists
# them. Set, they send git to another repository whatever `-C` says, and
# `git bisect run` in a linked worktree and every git hook export GIT_DIR: on
# 2026-11-04 a fixture's `git init` re-initialised the real repository as bare
# (#1575). `pytest_configure` drops them for the session, xdist workers too.
GIT_LOCAL_ENV_VARS = (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_GRAFT_FILE",
    "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_COMMON_DIR",
)


def scrub_git_environment() -> None:
    """Drop GIT_LOCAL_ENV_VARS and whatever this machine's git names, so a git
    that adds a variable is covered without an edit here."""
    names = set(GIT_LOCAL_ENV_VARS)
    try:
        names.update(
            subprocess.run(
                ["git", "rev-parse", "--local-env-vars"],
                capture_output=True,
                text=True,
                timeout=10,
                env={k: v for k, v in os.environ.items() if k not in names},
            ).stdout.split()
        )
    except (OSError, subprocess.SubprocessError):
        pass  # no git: nothing can act on these anyway
    for name in names:
        os.environ.pop(name, None)


def pytest_configure(config: pytest.Config) -> None:
    scrub_git_environment()
    # Every scan and report reads these and refuses a value it cannot
    # understand, so one set on this machine would decide tests that never
    # mention it. Not a fixture: one that used `monkeypatch` would change when
    # every test's patches are undone.
    for name in [n for n in os.environ if n.startswith("JMO_POLICY_")]:
        del os.environ[name]
    # Read now, before any test redirects HOME or the temp directory.
    config.stash[_DISK_FLOOR] = (
        disk_floor_setting(),
        (
            Path.home(),
            Path(config.option.basetemp or tempfile.gettempdir()).absolute(),
        ),
    )
    # One id for the whole run, read by `run_container`. xdist workers inherit
    # it from the controller, which sets it before it starts them; a pytest
    # started from inside a test run is a controller too, and gets its own.
    if not hasattr(config, "workerinput"):
        os.environ[_DOCKER_RUN_ENV] = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"


# ============================================================================
# Free-space floor
# ============================================================================
# A run that fills the disk takes everything else on the machine with it: on
# 2026-11-25 tests that gave trivy a home of its own each fetched its 1.7 GiB
# database, and the workstation's disk filled three times. So a run stops while
# there is still room. The default is room for six xdist workers each part-way
# through such a download; a small filesystem, a tmpfs /tmp for one, is asked
# for a tenth of itself instead.
MIN_FREE_ENV = "JMO_TEST_MIN_FREE_GIB"
DEFAULT_MIN_FREE_GIB = 10.0
_GIB = 1024**3
_DISK_FLOOR = pytest.StashKey[tuple[float | None, tuple[Path, ...]]]()


def disk_floor_setting() -> float | None:
    """The floor asked for in GiB (0 turns it off), or None for the default.

    Unasked, it is off on a CI runner: the runner is thrown away after the job,
    so a full disk there costs only that job.
    """
    asked = os.environ.get(MIN_FREE_ENV)
    if asked:
        return float(asked)
    return 0.0 if os.environ.get("CI") else None


def disk_floor_shortfall(
    floor_gib: float | None, paths: tuple[Path, ...], usage=shutil.disk_usage
) -> str | None:
    """Why the run must stop, or None while each path's filesystem has room.

    A filesystem that cannot be measured counts as having room: the floor is
    never the reason a test errors.
    """
    if floor_gib == 0:
        return None
    for path in paths:
        try:
            # A basetemp is made on first use, so measure what exists above it.
            measured = next(p for p in (path, *path.parents) if p.exists())
            total, _used, free = usage(measured)
        except (OSError, StopIteration):
            continue
        if floor_gib is None:
            floor = min(DEFAULT_MIN_FREE_GIB * _GIB, total / 10)
        else:
            floor = floor_gib * _GIB
        if free < floor:
            return (
                f"free-space floor: {free / _GIB:.1f} GiB free on the filesystem "
                f"of {path}, below the floor of {floor / _GIB:.1f} GiB. Free some "
                f"space, or set {MIN_FREE_ENV} (GiB; 0 turns the floor off)."
            )
    return None


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    """Checked before every test, since a run fills a disk as it goes."""
    short = disk_floor_shortfall(*item.config.stash[_DISK_FLOOR])
    if short:
        # shouldfail ends the session after this test; under xdist the worker
        # reports it and the controller stops the other workers.
        item.session.shouldfail = short
        pytest.fail(short, pytrace=False)


@pytest.fixture(scope="session", autouse=True)
def _no_progress_refresh_thread_outlives_the_session():
    """A started `ProgressTracker` keeps a thread waking 4 times a second until
    it is stopped. `cmd_scan` never stopped its own and the tracker's tests
    seldom did: 114 were alive at the end of a `tests/cli` session (#1208), a
    drag on every later test's time budget. A leak with no guard comes back."""
    yield
    leaked = sorted(t.name for t in threading.enumerate() if "refresh_loop" in t.name)
    assert not leaked, (
        f"{len(leaked)} progress refresh thread(s) still running at the end of "
        "the session: a ProgressTracker was started and never stopped (#1208): "
        f"{leaked[:5]}"
    )


# ============================================================================
# Platform Skip Decorators
# ============================================================================
# Usage: @skip_on_windows("chmod doesn't work like Unix")

skip_on_windows = pytest.mark.skipif(
    IS_WINDOWS, reason="Test requires Unix-specific features"
)
skip_on_linux = pytest.mark.skipif(IS_LINUX, reason="Test not applicable on Linux")
skip_on_macos = pytest.mark.skipif(IS_MACOS, reason="Test not applicable on macOS")
windows_only = pytest.mark.skipif(not IS_WINDOWS, reason="Windows-only test")
unix_only = pytest.mark.skipif(IS_WINDOWS, reason="Unix-only test (Linux/macOS)")

# For a test that takes real permissions away (`path_mode`). Patching a `Path`
# method to raise shows what JMo does with an error, not that Python raises it:
# 3.14's `exists()`, `is_dir()` and `is_file()` return False instead, and the
# tests that patched them passed on it (#1747).
needs_permissions = pytest.mark.skipif(
    IS_WINDOWS or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs directory permissions: not on Windows, and root bypasses them",
)


@contextmanager
def path_mode(path: Path, mode: int):
    """Give `path` this mode, then its own back, so pytest can clean it up.

    0o000 can be neither listed nor searched. 0o400 can be listed and not
    searched: `iterdir()` works, and every check of an entry fails.
    """
    before = stat.S_IMODE(path.stat().st_mode)
    os.chmod(path, mode)
    try:
        yield path
    finally:
        os.chmod(path, before)


# ============================================================================
# Cross-Platform Python Executable
# ============================================================================


def get_python_executable() -> str:
    """
    Get the Python executable path that works on all platforms.

    On Windows, 'python3' doesn't exist - only 'python.exe'.
    Using sys.executable ensures we use the same Python running the tests.

    Returns:
        Path to the Python executable (e.g., '/usr/bin/python3' or 'C:\\Python313\\python.exe')
    """
    return sys.executable


def run_jmo_command(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    """
    Run a JMo CLI command using the correct Python executable.

    This helper replaces patterns like:
        subprocess.run(["python3", "-m", "scripts.cli.jmo", ...])

    With a cross-platform version:
        run_jmo_command(["scan", "--help"])

    Args:
        args: JMo command arguments (without 'python3 -m scripts.cli.jmo' prefix)
        **kwargs: Additional arguments passed to subprocess.run

    Returns:
        subprocess.CompletedProcess result

    Example:
        >>> result = run_jmo_command(["scan", "--help"], capture_output=True, text=True)
        >>> assert result.returncode == 0
    """
    cmd = [sys.executable, "-m", "scripts.cli.jmo"] + args
    return subprocess.run(cmd, **kwargs)


@pytest.fixture
def python_executable() -> str:
    """
    Pytest fixture providing the Python executable path.

    Use this fixture in tests that need to spawn Python subprocesses:

        def test_something(python_executable):
            result = subprocess.run(
                [python_executable, "-m", "scripts.cli.jmo", "scan", "--help"],
                capture_output=True,
                text=True
            )
            assert result.returncode == 0

    Returns:
        Path to the Python executable
    """
    return sys.executable


@pytest.fixture(scope="session")
def real_home() -> Path:
    """The developer's own home directory, as it was before any test redirected HOME.

    `jmo_runner` reads the installed scanners and their caches from here. A test
    of the fixture overrides this with a directory of its own.
    """
    return _REAL_HOME


# What a scan reads from `~/.jmo` that is not its own state: the scanners `jmo
# tools install` puts in `bin`, their venvs in `tools`, the yara rules, and
# osv-scanner's offline database (without `osv-db` its row reads "offline
# database missing", measured).
_SCANNER_DIRS = ("bin", "tools", "yara-rules", "osv-db")


def _link_installed_scanners(
    real_home: Path, fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Make the developer's installed scanners visible from `fake_home`.

    Each directory in `_SCANNER_DIRS` that the developer has is linked, not
    copied (`bin` alone is 1.1 GB). Where a link is refused (Windows without
    Developer Mode raises OSError) the real `bin` goes on PATH instead: tool
    lookup reads PATH as well as `~/.jmo/bin` (measured), so only the venvs,
    the rules and the OSV database stay out of reach there.
    """
    for name in _SCANNER_DIRS:
        target = real_home / ".jmo" / name
        link = fake_home / ".jmo" / name
        if not target.is_dir() or link.is_symlink() or link.exists():
            continue
        link.parent.mkdir(exist_ok=True)
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            if name == "bin":
                monkeypatch.setenv(
                    "PATH", os.pathsep.join([str(target), os.environ.get("PATH", "")])
                )


def _trivy_cache_dir(real_home: Path) -> Path:
    """The trivy cache the developer's own scans use: TRIVY_CACHE_DIR when they
    set it, else the platform's cache directory."""
    configured = os.environ.get("TRIVY_CACHE_DIR")
    if configured:
        return Path(configured)
    if IS_WINDOWS:
        local = os.environ.get("LOCALAPPDATA")
        base = Path(local) if local else real_home / "AppData" / "Local"
    elif IS_MACOS:
        base = real_home / "Library" / "Caches"
    else:
        xdg = os.environ.get("XDG_CACHE_HOME")
        base = Path(xdg) if xdg else real_home / ".cache"
    return base / "trivy"


def _share_scanner_caches(real_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point trivy at the developer's own database.

    It looks under the home for it, so a home of the test's own made each scan
    fetch trivy's 1.6 GB afresh (24 GB over the five Linux scan tests with
    grype's 3.2 GB, while grype was in the matrix, #1517). A variable the
    developer set themselves is left alone. Sharing the whole cache is safe one
    scan at a time only: a test that scans with trivy gets `trivy_cache`
    instead.
    """
    if "TRIVY_CACHE_DIR" not in os.environ:
        monkeypatch.setenv("TRIVY_CACHE_DIR", str(_trivy_cache_dir(real_home)))


# The parts of a trivy cache a scan only reads, each with the variable that stops
# trivy updating it. fanal/, its cache of analysed artifacts, is not one: a scan
# holds it locked while it runs, and one that waits more than a few seconds for
# it fails with "unable to initialize fs cache: cache may be in use by another
# process: timeout". Measured 2026-11-25 with the developer's cache shared by
# every test: 3 of 65 trivy runs under -n 4 failed so, which #1517's
# measurement (4 parallel scans on a warm cache, all fine) had not met. A
# fanal/ for each test removed that (0 of 157 runs on a shared directory) but
# made every scan cold, hence slower, so it is one per test process.
_TRIVY_READ_ONLY = {
    "db": "TRIVY_SKIP_DB_UPDATE",
    "java-db": "TRIVY_SKIP_JAVA_DB_UPDATE",
    "policy": "TRIVY_SKIP_CHECK_UPDATE",
}


def _warm_trivy_databases(real_home: Path) -> Path | None:
    """The developer's trivy cache with its vulnerability database brought up to
    date; None without trivy or a database.

    xdist workers take turns through a lock file, so one fetches a database
    that moved on and the rest find it fresh.
    """
    search = os.pathsep.join(
        [str(real_home / ".jmo" / "bin"), os.environ.get("PATH", "")]
    )
    trivy = shutil.which("trivy", path=search)
    if trivy is None:
        return None
    shared = _trivy_cache_dir(real_home)
    shared.mkdir(parents=True, exist_ok=True)
    with open(shared / ".jmo-tests.lock", "ab") as lock:
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            subprocess.run(
                [trivy, "image", "--download-db-only", "--cache-dir", str(shared)],
                capture_output=True,
                timeout=900,
                check=False,
            )
        finally:
            if fcntl is not None:
                fcntl.flock(lock, fcntl.LOCK_UN)
    return shared if (shared / "db" / "trivy.db").is_file() else None


@pytest.fixture(scope="session")
def trivy_cache(real_home: Path, tmp_path_factory) -> Path | None:
    """A trivy cache for this test process: the developer's databases, updated
    once and linked in read-only, and a fanal/ of its own.

    Session-scoped, so each xdist worker has one, warm for its later tests, and
    no two workers share a fanal/. Requested only for tests marked
    requires_tools, so a run with no trivy scan never fetches a database. None
    without a database to link, or where a link is refused.
    """
    shared = _warm_trivy_databases(real_home)
    if shared is None:
        return None
    own = tmp_path_factory.mktemp("trivy-cache")
    for name in _TRIVY_READ_ONLY:
        if (shared / name).is_dir():
            try:
                (own / name).symlink_to(shared / name, target_is_directory=True)
            except (OSError, NotImplementedError):
                return None
    return own


def use_trivy_cache(
    monkeypatch: pytest.MonkeyPatch, cache: Path | None, real_home: Path
) -> None:
    """Point this test's trivy at `cache`, with updates of its linked databases
    off; without one, at the developer's cache as `_share_scanner_caches` does."""
    if cache is None:
        _share_scanner_caches(real_home, monkeypatch)
        return
    for name, variable in _TRIVY_READ_ONLY.items():
        if (cache / name).exists():
            monkeypatch.setenv(variable, "true")
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(cache))


@pytest.fixture
def jmo_runner(monkeypatch, tmp_path, real_home, request):
    """
    Pytest fixture providing a helper to run JMo commands.

    Use this fixture for cleaner test code:

        def test_scan_help(jmo_runner):
            result = jmo_runner(["scan", "--help"])
            assert result.returncode == 0
            assert "scan" in result.stdout

    Defaults the subprocess's home directory AND working directory to this
    test's tmp_path, closing two separate real-state leaks with two separate
    injection points:

    - A scan writes under `Path.home()` with no injection point. Its report
      phase creates `~/.jmo/cache/` (the EPSS scores, and the CISA KEV
      catalogue, fetched: 1.6 MB) whenever the scan has a finding, and a scan
      at a terminal counts itself in `~/.jmo/config.yml` for the Ko-fi reminder
      (`_show_kofi_reminder`, #933). Output captured by this fixture is not a
      terminal, so since #1506 the counter is never written and the cache is the
      reason for the redirect. Both HOME (Linux/macOS) and USERPROFILE
      (Windows -- see ntpath.expanduser) are set, since this fixture is
      shared across all three platform e2e suites; each platform's
      Path.home() reads only its own var and ignores the other.
    - History storage defaults to `Path(".jmo/history.db")`, relative to the
      process's cwd, whenever `store_history` is truthy (the CLI default)
      and no `--history-db` override is passed (#802). Redirecting HOME does
      NOT redirect this -- it is cwd-relative, not home-relative -- so the
      default `cwd` here is this test's tmp_path too, unless the caller
      passes its own `cwd=`.

    A home of its own also hides what a scan reads from the real one, and moves
    where the scanners keep their databases (#1517), so the fixture puts both
    back:

    - `bin`, `tools`, `yara-rules` and `osv-db` of the real `~/.jmo` are linked
      into the test's home, so a scan finds the scanners the developer
      installed. They are the real directories: a command that installs,
      updates or uninstalls tools through this fixture would change the
      developer's install. None of the current callers do.
    - trivy reads the developer's own cache (`TRIVY_CACHE_DIR`), the same for
      every test in the run. A test marked requires_tools gets this process's
      own cache, which links the developer's databases (`trivy_cache`), since
      two trivy scans on one cache can fail on its lock.

    A scan that only checks a path or an argument should still name its tools
    (`CHEAP_SCAN_TOOLS`); every eligible scanner is minutes, not seconds.

    monkeypatch.setattr(Path, "home", ...) in a caller's own test body has
    NO effect here -- this spawns a real subprocess, and that patches only
    the parent process. A test that needs a *specific* home directory (e.g.
    test_userprofile_env_var) can still call monkeypatch.setenv("USERPROFILE"
    / "HOME", ...) itself: it runs after this default and wins. Likewise a
    test that needs a specific cwd can pass cwd= explicitly to the returned
    callable.

    Returns:
        Callable that runs JMo commands
    """
    fake_home = tmp_path / "home"
    fake_home.mkdir(exist_ok=True)
    _link_installed_scanners(real_home, fake_home, monkeypatch)
    if request.node.get_closest_marker("requires_tools") is not None:
        use_trivy_cache(monkeypatch, request.getfixturevalue("trivy_cache"), real_home)
    else:
        _share_scanner_caches(real_home, monkeypatch)
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("HOME", str(fake_home))

    def _run(
        args: list[str], timeout: int = 120, **kwargs
    ) -> subprocess.CompletedProcess:
        defaults = {
            "capture_output": True,
            "text": True,
            "timeout": timeout,
            "cwd": str(tmp_path),
        }
        defaults.update(kwargs)
        return run_jmo_command(args, **defaults)

    return _run


# ============================================================================
# Cross-Platform Error Message Patterns
# ============================================================================

# Pattern matching for "command not found" errors across platforms
# Windows: "cannot find the file specified", "is not recognized"
# Unix: "not found", "No such file or directory"
COMMAND_NOT_FOUND_PATTERNS = [
    "not found",
    "no such file",
    "cannot find",
    "is not recognized",
]


def is_command_not_found_error(stderr: str) -> bool:
    """
    Check if stderr indicates a command-not-found error (cross-platform).

    Args:
        stderr: The stderr output from subprocess

    Returns:
        True if stderr indicates the command was not found
    """
    stderr_lower = stderr.lower()
    return any(pattern in stderr_lower for pattern in COMMAND_NOT_FOUND_PATTERNS)


# A traceback frame from JMo's own package, raw (`File "/x/scripts/cli/jmo.py"`)
# or JSON-escaped inside a log line (`File \"C:\\x\\scripts\\core\\y.py\"`).
# `jmo tools debug` exists to relay a broken tool's stderr, and a scan logs a
# failed tool's stderr, so the word "traceback" in JMo's output does not mean
# JMo crashed: measured 2026-09-24, a `pip --user` semgrep under a test's
# redirected HOME printed its own ModuleNotFoundError traceback and failed three
# Linux e2e tests that assert only "traceback" not in the output. A JMo crash
# always passes through `scripts/cli/jmo.py`, so it always has such a frame.
_JMO_TRACEBACK_FRAME = re.compile(
    r'file \\?"[^"\n]*[\\/]scripts[\\/]+(?:cli|core|jmo_mcp)[\\/]', re.IGNORECASE
)


def assert_no_jmo_traceback(output: str) -> None:
    """Fail if `output` holds a traceback raised inside JMo itself.

    A traceback belonging to a scanner JMo ran or relayed is not a JMo crash
    and does not fail this. Callers pass the combined stdout + stderr.
    """
    frames = _JMO_TRACEBACK_FRAME.findall(output)
    assert not frames, (
        f"JMo raised a traceback ({len(frames)} frame(s) in its own package, "
        f"first: {frames[0]!r}). Output tail:\n{output[-3000:]}"
    )


def assert_scanned_or_no_tool(returncode: int, output: str) -> None:
    """For a `jmo scan --allow-missing-tools` that may find none of its tools.

    Where one is installed the scan runs, and exits 0 or 1. Where none is, as
    on most CI runners, it scans nothing, says so and exits 2 (#1703). That 2
    counts only with its message: a usage error exits 2 too, so `in (0, 1, 2)`
    would pass a command the parser refused. Callers pass stderr, or the
    combined stdout + stderr.
    """
    if returncode == 2 and "nothing to scan with" in output:
        return
    assert returncode in (0, 1), (
        f"jmo scan exited {returncode}. Output tail:\n{output[-3000:]}"
    )


# A scan that only checks a path, an argument or a permission names its tools
# with this (`jmo scan ... *CHEAP_SCAN_TOOLS`) instead of running every eligible
# scanner. shellcheck is offline and finishes in milliseconds. Left unpinned, a
# scan through `jmo_runner` runs every eligible scanner, trivy among them (grype,
# while it was in the matrix, measured 92 s on the first scan after its
# database moved on, #1517); `test_windows_specific`
# pins its own `CHEAP_TOOLS` the same way (#833).
CHEAP_SCAN_TOOLS = ["--tools", "shellcheck"]


def scanner_installed(name: str) -> bool:
    """Whether the developer has scanner `name`, in `~/.jmo/bin` or on PATH."""
    search = os.pathsep.join(
        [str(_REAL_HOME / ".jmo" / "bin"), os.environ.get("PATH", "")]
    )
    return shutil.which(name, path=search) is not None


def scanner_states(results_dir: Path) -> dict[str, str]:
    """What happened to each scanner in a finished one-target scan.

    Maps tool name to its row's `state` in `.scan_metadata.json`: `ran`,
    `skipped` or `failed`. A scan test that means to scan asserts `ran` here;
    a scan that found no scanner still exits 0 under `--allow-missing-tools`,
    so its return code says nothing (#1517). With several targets a tool has
    one row per target and the last wins.
    """
    metadata = json.loads(
        (Path(results_dir) / ".scan_metadata.json").read_text(encoding="utf-8")
    )
    return {row["tool"]: row["state"] for row in metadata["tool_runs"]}


# ============================================================================
# Integration Test Fixtures
# ============================================================================


@pytest.fixture
def docker_available() -> bool:
    """
    Check if Docker is available for testing.

    Returns:
        True if Docker is available, False otherwise
    """
    try:
        result = subprocess.run(
            ["docker", "version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


# ============================================================================
# Containers started by tests
# ============================================================================
#
# Every JMo container a test starts goes through `run_container`, which names it
# and labels it with the run, so nothing a run creates outlives it:
#
# - `--rm` removes a container when it exits. A container whose `docker run`
#   client is killed between create and start (a subprocess timeout, Ctrl-C)
#   never exits: it stays "created", holding its anonymous volumes, until
#   someone removes it. `run_container` removes it by name on any exception.
# - pytest-timeout's thread method and SIGTERM end the process with no
#   `finally`. The controller removes the run's containers and volumes when the
#   session finishes, and the first Docker test of any later run removes those
#   of runs whose process is gone.
#
# Containers share one cache volume per run, on the image user's cache
# directory, where trivy (and grype, in an image that carries it) keeps its
# database. Without it each scan container downloaded trivy's database into its
# own layer and threw it away (measured: one download per scan container, one
# per run with the volume). One Docker test runs at a
# time on the machine (`pytest_runtest_protocol` below), so no two scans write
# the cache, or the disk, at once.

_DOCKER_RUN_ENV = "JMO_DOCKER_TEST_RUN"  # "<controller pid>-<random>"
DOCKER_RUN_LABEL = "jmo-security.test.run"
DOCKER_HOST_LABEL = "jmo-security.test.host"
DOCKER_CACHE_MOUNT = "/home/jmo/.cache"  # the image user's XDG cache
_DOCKER_TEST_LOCK = Path(tempfile.gettempdir()) / (
    f"jmo-docker-tests-{os.getuid()}.lock"
    if hasattr(os, "getuid")
    else "jmo-docker-tests.lock"
)
_docker_cache_volumes_created: set[str] = set()
_docker_dead_runs_reaped = False
_docker_tests_reported = False


def _docker_run_id() -> str:
    return os.environ[_DOCKER_RUN_ENV]


def docker_test_labels() -> list[str]:
    """`--label` options naming this run, for anything a test creates in
    Docker: the sweeps below remove what carries them."""
    return [
        "--label",
        f"{DOCKER_RUN_LABEL}={_docker_run_id()}",
        "--label",
        f"{DOCKER_HOST_LABEL}={socket.gethostname()}",
    ]


def _docker_quiet(*args: str, timeout: int = 120) -> str:
    """stdout of a docker housekeeping command; empty when docker cannot answer."""
    try:
        return subprocess.run(
            ["docker", *args], capture_output=True, text=True, timeout=timeout
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _remove_docker_objects(containers: list[str], volumes: list[str]) -> None:
    """Containers first, with their anonymous volumes: a volume in use cannot go."""
    if containers:
        _docker_quiet("rm", "--force", "--volumes", *containers)
    if volumes:
        _docker_quiet("volume", "rm", "--force", *volumes)


def _labelled_docker_objects(*filters: str) -> tuple[list[str], list[str]]:
    """IDs of the containers and names of the volumes carrying every filter."""
    options = [arg for f in filters for arg in ("--filter", f"label={f}")]
    containers = _docker_quiet("ps", "--all", "--quiet", *options).split()
    volumes = _docker_quiet("volume", "ls", "--quiet", *options).split()
    return containers, volumes


def docker_cache_volume() -> str:
    """This run's cache volume, created with its labels on first use: one a
    container creates by mounting it would carry none."""
    name = f"jmo-test-cache-{_docker_run_id()}"
    if name not in _docker_cache_volumes_created:
        _docker_quiet("volume", "create", *docker_test_labels(), name)
        _docker_cache_volumes_created.add(name)
    return name


def run_container(
    args: Sequence[str], *, timeout: float, cache: bool = True, **kwargs
) -> subprocess.CompletedProcess:
    """`docker run --rm <args>` for a test, with output captured as text.

    The container gets a name and this run's labels, and is removed by name if
    anything interrupts the run, a `TimeoutExpired` included. With `cache`, this
    run's cache volume is mounted on `DOCKER_CACHE_MOUNT`; a test that mounts
    something of its own under that directory passes ``cache=False``. Call it
    from a `docker`-marked test: that marker takes the lock, and the sweep at
    the end of the run looks for one.
    """
    name = f"jmo-test-{uuid.uuid4().hex[:12]}"
    argv = ["docker", "run", "--rm", "--name", name, *docker_test_labels()]
    if cache:
        argv += ["-v", f"{docker_cache_volume()}:{DOCKER_CACHE_MOUNT}"]
    kwargs.setdefault("capture_output", True)
    if "encoding" not in kwargs:
        kwargs.setdefault("text", True)
    try:
        return subprocess.run([*argv, *args], timeout=timeout, **kwargs)
    except BaseException:
        _remove_docker_objects([name], [])
        raise


def _pid_alive(pid: int) -> bool:
    if IS_WINDOWS:
        return True  # os.kill(pid, 0) there terminates the process: never reap
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, another user's
    return True


def _reap_dead_docker_runs() -> None:
    """Remove what earlier runs on this host left behind, once their process is
    gone. A run that is still going keeps everything: its pid answers."""
    host = socket.gethostname()
    stale_runs = set()
    for kind in ("ps --all", "volume ls"):
        listed = _docker_quiet(
            *kind.split(),
            "--filter",
            f"label={DOCKER_HOST_LABEL}={host}",
            "--format",
            f'{{{{.Label "{DOCKER_RUN_LABEL}"}}}}',
        )
        for run in set(listed.split()):
            owner = run.split("-", 1)[0]
            if owner.isdigit() and not _pid_alive(int(owner)):
                stale_runs.add(run)
    for run in sorted(stale_runs):
        _remove_docker_objects(
            *_labelled_docker_objects(
                f"{DOCKER_RUN_LABEL}={run}", f"{DOCKER_HOST_LABEL}={host}"
            )
        )


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_protocol(item, nextitem):
    """Run `docker`-marked tests one at a time on this machine.

    Parallel scans each write the whole image's worth of scanner work to one
    disk, and on a shared machine that stalled every process on it. xdist
    groups would need `--dist loadgroup`, which nothing passes; a lock holds
    under any `-n`, and across concurrent runs. It is taken outside
    pytest-timeout's timer (tryfirst makes this the outer wrapper), so waiting
    for another run's test does not count against this one's limit. Windows
    has no fcntl and takes no lock; its CI jobs select no Docker test.
    """
    global _docker_dead_runs_reaped
    if fcntl is None or item.get_closest_marker("docker") is None:
        return (yield)
    with open(_DOCKER_TEST_LOCK, "ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not _docker_dead_runs_reaped:
            _docker_dead_runs_reaped = True
            _reap_dead_docker_runs()
        return (yield)


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    global _docker_tests_reported
    if "docker" in report.keywords:
        _docker_tests_reported = True


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """The controller removes the run's containers and volumes, once every
    worker is done with them. Only after a Docker test, so a run without one
    never calls docker."""
    if hasattr(session.config, "workerinput") or not _docker_tests_reported:
        return
    _remove_docker_objects(
        *_labelled_docker_objects(f"{DOCKER_RUN_LABEL}={_docker_run_id()}")
    )


# ---------------------------------------------------------------------------
# Guard: the test suite must never destroy the developer's real installation.
# ---------------------------------------------------------------------------
#
# `_uninstall_tools` ends with `shutil.rmtree(Path.home() / ".jmo" / "bin")`.
# A test that exercises it without redirecting `Path.home()` deletes the real
# tool directory and still passes - measured: a sentinel file placed in
# `~/.jmo/bin` was gone after a single green test run, taking every installed
# scanner with it. Recovering costs a full `jmo tools install`, and until the
# developer notices, every scan silently under-reports because the tools that
# vanished are the ones being tested.
#
# Detection rather than prevention: redirecting `Path.home()` for the whole
# suite would break tests that legitimately read real user config. This notices
# the damage and names it, which is enough to stop it reaching a second person.


@pytest.fixture(scope="session", autouse=True)
def _guard_real_jmo_install():
    """Fail the run if a test deleted the real ~/.jmo/bin."""
    from pathlib import Path

    jmo_bin = Path.home() / ".jmo" / "bin"
    existed = jmo_bin.exists()

    yield

    if existed and not jmo_bin.exists():
        pytest.fail(
            f"A test deleted the real tool directory {jmo_bin}.\n"
            "Something called an uninstall path without redirecting "
            "Path.home(). Use:\n"
            "    monkeypatch.setattr(Path, 'home', staticmethod(lambda: tmp_path))\n"
            "and NOT monkeypatch.setenv('HOME', ...), which does not affect "
            "Path.home() on Windows.\n"
            "Recover with: jmo tools install --yes",
            pytrace=False,
        )


@pytest.fixture(scope="session", autouse=True)
def _keep_opengrep_log_out_of_the_home(tmp_path_factory):
    """Point opengrep's debug log at a scratch file for every test.

    Every run of the binary truncates and rewrites `$HOME/.opengrep/semgrep.log`
    (`opengrep --version` included: it empties the file; measured on 1.32.0),
    and the log holds the text of every match. A test that runs the binary
    without a `SEMGREP_LOG_FILE` of its own therefore writes into the
    developer's real home, and under xdist it does so while another worker's
    test is comparing that file before and after a scan:
    `test_a_scan_leaves_no_log_in_the_home_directory` failed on 3 of 3 runs at
    `-n 8`. The scan loop sets the variable for its own runs (`env` of the
    opengrep row), so only a test that spawns the binary itself, or probes its
    version through `ToolManager`, depends on this. Set once for the session,
    it covers a test written tomorrow too; the guard test removes it for its
    own body, since it checks that the row alone moves the log.
    """
    patch = pytest.MonkeyPatch()
    patch.setenv(
        "SEMGREP_LOG_FILE",
        str(tmp_path_factory.mktemp("opengrep-log") / "semgrep.log"),
    )
    yield
    patch.undo()


@pytest.fixture(autouse=True)
def _no_url_redirect_probe(request, monkeypatch):
    """No test asks a URL target whether it redirects unless it requests
    `real_url_probe`. The scan loop asks before every zap spider run (#1431),
    and dozens of tests drive URL targets such as `https://example.com`
    through the loop with a fake runner: each would make a real request."""
    if "real_url_probe" in request.fixturenames:
        return
    from scripts.core import tool_descriptors

    monkeypatch.setattr(
        tool_descriptors, "url_redirect", lambda url, timeout=10.0: None
    )


@pytest.fixture
def real_url_probe():
    """The real `tool_descriptors.url_redirect`, for the tests of it."""


# The `_guard_real_*` fixtures below look at real files again after each test, and
# `monkeypatch` is undone only after that: pytest sets up autouse fixtures by name,
# and the `_guard_no_unmarked_*` ones ask for it first. So whatever a guard looks up
# then can be a test's stand-in. A test that made `Path.exists` answer no had its
# guard report a config file that nothing had touched as written. These are bound
# here, before any test can patch them.
_real_stat = os.stat
_real_open = open


def _stat_or_none(path: Path) -> os.stat_result | None:
    """The file's real stat, whatever a test has patched. None if it is absent."""
    try:
        return _real_stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None


@pytest.fixture(autouse=True)
def _guard_real_zap_home(request):
    """Fail the test that created the real `~/.jmo/zap-home`.

    The scan loop readies JMo's ZAP home before a zap run: it creates the
    directory and removes the `config.xml` an earlier run left there
    (`write_zap_plan`). A test that drives zap through the loop without
    redirecting `Path.home()` does both to the developer's real home. Armed
    where the home does not exist yet, as on CI and a fresh clone. A
    subprocess test redirects it by running through `jmo_runner`, as the e2e
    `jmo_scan_runner` does (#1425).
    """
    from pathlib import Path

    home = Path.home() / ".jmo" / "zap-home"
    existed = _stat_or_none(home) is not None

    yield

    if not existed and _stat_or_none(home) is not None:
        pytest.fail(
            f"{request.node.nodeid} created the real ZAP home {home}.\n"
            "A zap run through the scan loop readies it under Path.home(). "
            "Redirect it:\n"
            "    monkeypatch.setattr(Path, 'home', staticmethod(lambda: tmp_path))",
            pytrace=False,
        )


# ---------------------------------------------------------------------------
# Guard: the test suite must never write to the developer's real state.
# ---------------------------------------------------------------------------
#
# Two real files a test can reach without deliberately trying to (#802, #933):
#
#   .jmo/history.db    - the auto-storage hook in report_orchestrator.py
#                         defaults to `Path(".jmo/history.db")` whenever
#                         `store_history` is truthy (the CLI default: it is
#                         `--no-store-history` that opts out) and no
#                         `history_db` override is passed.
#   ~/.jmo/config.yml  - `_show_kofi_reminder()` (scripts/cli/jmo.py),
#                         reached from `cmd_scan()`, has no injection point
#                         at all: it resolves `Path.home() / ".jmo" /
#                         "config.yml"` and rewrites the whole file with
#                         `yaml.safe_dump`. Since #1506 it does so only for an
#                         interactive scan (stdin and stdout both terminals,
#                         none of CI, JMO_NON_INTERACTIVE, DOCKER_CONTAINER
#                         set), which a test's captured output never is: a
#                         write now comes from a test that fakes a terminal, or
#                         from a `jmo scan` typed at one while the suite ran.
#
# Measured (#802) before any guard existed: +38 scans, +4240 findings,
# +33.8MB across three full-suite runs (~13 scans/run).
#
# Per-test attribution, not just a session-level pass/fail: a session-scoped
# check (`_guard_real_jmo_install`, above) can only tell you the suite
# dirtied state somewhere across ~8000 tests, not which one. The obvious
# per-test design for the DB - open a fresh read-only sqlite connection and
# COUNT(*) before and after every test - was measured against this repo's
# real 1.2GB WAL-mode history.db: 12.5ms/cycle, almost all of it
# `sqlite3.connect()` itself (COUNT(*) and PRAGMA data_version cost the same
# ~13ms on a fresh connection; the SAME query on a REUSED connection costs
# ~0.1ms). At 2 reads/test across ~8000 tests that projects to ~200s added
# to every suite half, paid whether or not anything is actually wrong.
#
# So the DB check is two-tier. A cheap tripwire runs on every test (measured
# ~0.004ms/os.stat(), ~0.07s projected across a full suite): compare
# (size, mtime_ns) of the db file AND its `-wal` sidecar - WAL-mode writes
# land in the sidecar and do not touch the main file's mtime until a
# checkpoint, so both must be watched or a write is invisible to this check.
# Only when the tripwire fires does the expensive tier run (one real
# connection, one COUNT(*)) to confirm the row count actually changed
# (ruling out e.g. VACUUM/ANALYZE-style housekeeping that touches the file
# without changing row counts) and to name the test that did it.
#
# The config.yml check has no such problem: read_bytes() on a file this
# small measured ~0.06ms/cycle, ~1s projected across a full suite - so it
# just compares bytes before and after every test directly.
#
# Known limitation under `-n 8`: two workers racing the same window can, in
# principle, misattribute one worker's write to the other's nodeid, because
# both are watching the same real shared file from separate processes. If
# this guard names a test, confirm with a serial rerun (`-n0 <nodeid>`)
# before treating the attribution as final.

_REAL_HISTORY_DB = Path(".jmo/history.db").resolve()
_REAL_JMO_CONFIG = Path.home() / ".jmo" / "config.yml"

_history_db_state: dict[str, object] = {}
_jmo_config_state: dict[str, object] = {}


def _history_db_probe(real_db: Path) -> tuple[int, int, int, int] | None:
    """Cheap fingerprint of the real DB: (size, mtime_ns) of the main file
    and its -wal sidecar. None if the main file does not exist."""
    db_stat = _stat_or_none(real_db)
    if db_stat is None:
        return None
    wal_stat = _stat_or_none(real_db.with_name(real_db.name + "-wal"))
    if wal_stat is not None:
        wal_size, wal_mtime = wal_stat.st_size, wal_stat.st_mtime_ns
    else:
        wal_size, wal_mtime = 0, 0
    return (db_stat.st_size, db_stat.st_mtime_ns, wal_size, wal_mtime)


def _history_db_scans_count(real_db: Path) -> int:
    """Definitive (opens a real read-only connection) scans-table count."""
    import sqlite3

    conn = sqlite3.connect(f"file:{real_db.as_posix()}?mode=ro", uri=True)
    try:
        return conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    finally:
        conn.close()


def _history_db_refresh() -> None:
    probe = _history_db_probe(_REAL_HISTORY_DB)
    count = _history_db_scans_count(_REAL_HISTORY_DB) if probe is not None else None
    _history_db_state["probe"] = probe
    _history_db_state["count"] = count


@pytest.fixture(autouse=True)
def _guard_real_history_db(request):
    """Fail the specific test that wrote to the real .jmo/history.db."""
    if "probe" not in _history_db_state:
        _history_db_refresh()
        if _history_db_state["probe"] is None:
            print(
                f"\n_guard_real_history_db: {_REAL_HISTORY_DB} does not "
                "exist -- nothing to guard this run (fresh clone or CI)."
            )

    before_probe = _history_db_state["probe"]
    before_count = _history_db_state["count"]

    yield

    after_probe = _history_db_probe(_REAL_HISTORY_DB)
    if after_probe == before_probe:
        return  # cheap path: file untouched during this test

    after_count = (
        _history_db_scans_count(_REAL_HISTORY_DB) if after_probe is not None else None
    )
    _history_db_state["probe"] = after_probe
    _history_db_state["count"] = after_count

    if before_count is None and after_count is not None:
        pytest.fail(
            f"{request.node.nodeid} created the real history database "
            f"{_REAL_HISTORY_DB}, which did not exist before this test.\n"
            "Use history_db=str(tmp_path / 'history.db') and patch "
            "store_scan -- see tests/unit/test_config_precedence.py.",
            pytrace=False,
        )
    elif before_count is not None and after_count is None:
        pytest.fail(
            f"{request.node.nodeid} deleted the real history database "
            f"{_REAL_HISTORY_DB} (had {before_count} scans).",
            pytrace=False,
        )
    elif before_count != after_count:
        pytest.fail(
            f"{request.node.nodeid} wrote to the real history database "
            f"{_REAL_HISTORY_DB}: scans {before_count} -> {after_count}.\n"
            "Use history_db=str(tmp_path / 'history.db') and patch "
            "store_scan -- see tests/unit/test_config_precedence.py.",
            pytrace=False,
        )
    # else: the probe tripped (e.g. WAL checkpoint / VACUUM housekeeping)
    # but the row count did not change -- not a violation. The cache above
    # is already refreshed so the next test compares against reality.


_KOFI_WRITE_HINT = (
    "_show_kofi_reminder() (scripts/cli/jmo.py) writes it for an interactive "
    "scan (stdin and stdout both terminals, CI, JMO_NON_INTERACTIVE and "
    "DOCKER_CONTAINER unset; #1506) and resolves Path.home() with no "
    "injection point. A test that fakes a terminal must patch it before "
    "calling cmd_scan()/main(['scan', ...]):\n"
    "    monkeypatch.setattr(Path, 'home', staticmethod(lambda: tmp_path))\n"
    "If no test does, a `jmo scan` typed at a terminal while the suite ran "
    "wrote it."
)


def _read_jmo_config_bytes() -> bytes | None:
    try:
        with _real_open(_REAL_JMO_CONFIG, "rb") as config:
            return config.read()
    except (FileNotFoundError, NotADirectoryError):
        return None


@pytest.fixture(autouse=True)
def _guard_real_jmo_config(request):
    """Fail the specific test that wrote to the real ~/.jmo/config.yml."""
    if "seen" not in _jmo_config_state:
        _jmo_config_state["seen"] = True
        _jmo_config_state["bytes"] = _read_jmo_config_bytes()
        if _jmo_config_state["bytes"] is None:
            print(
                f"\n_guard_real_jmo_config: {_REAL_JMO_CONFIG} does not "
                "exist -- nothing to guard this run (fresh clone or CI)."
            )

    before = _jmo_config_state["bytes"]

    yield

    after = _read_jmo_config_bytes()
    if after == before:
        return

    _jmo_config_state["bytes"] = after

    if before is None:
        pytest.fail(
            f"{request.node.nodeid} created the real config file "
            f"{_REAL_JMO_CONFIG}, which did not exist before this test.\n"
            f"{_KOFI_WRITE_HINT}",
            pytrace=False,
        )
    else:
        pytest.fail(
            f"{request.node.nodeid} wrote to the real config file "
            f"{_REAL_JMO_CONFIG} ({len(before)} bytes -> "
            f"{len(after) if after is not None else 0} bytes).\n"
            f"{_KOFI_WRITE_HINT}",
            pytrace=False,
        )


# ---------------------------------------------------------------------------
# Guard: an unmarked test must never spawn a real scanner binary (#907).
# ---------------------------------------------------------------------------
#
# #907 was found with semgrep, whose production default (`--config auto`)
# fetched its ruleset from semgrep.dev over the network. opengrep, which
# replaced it, runs the rule bundle committed in scripts/jmo_rules/ and fetches
# nothing by default; it still resolves `--config auto` and the registry
# shortcuts (`p/xxx`) over the network when a config names one (measured on
# 1.32.0: `--config p/python` loaded 151 rules online). The hazard is the same
# one: it only fires when a real scanner binary resolves on PATH - true on
# a maintainer's machine, false on CI's sharded jobs. So an unmarked test that
# reaches the real scan path blocks on an undeclared network fetch locally,
# while silently taking a different path (tool missing -> dropped or stubbed)
# on CI - a test whose behaviour depends on the machine it happens to run on,
# with nothing declaring that dependency.
#
# Every tool invocation this codebase makes - opengrep's included - reaches
# the OS via `subprocess.Popen`, NOT `subprocess.run`: `_run_bounded()`
# (scripts/core/tool_runner.py) constructs `Popen` directly so it can
# `communicate(timeout=...)` and walk the whole process tree on expiry (see
# that function's docstring re: launcher scripts like dependency-check.bat
# spawning a grandchild `java` that outlives a killed direct child).
# Recording at `subprocess.run` - issue #907's own first suggestion - would
# silently miss every real scan invocation; confirmed by reading
# tool_runner.py, not assumed. Patching `Popen.__init__` catches both
# shapes, because `subprocess.run` itself builds a `Popen` under the hood.
#
# The matching/recording logic is plain, public functions
# (`scanner_binary_match`, `make_scanner_spawn_recorder`) rather than being
# folded into the fixture, specifically so
# tests/unit/test_scanner_spawn_guard.py can prove the recorder still
# detects a deliberate spawn without needing a real scanner binary
# installed, or a real process spawned, in CI - a real spawn would itself
# need `requires_tools`, which would make that self-test depend on the very
# exemption it exists to prove works.
#
# It began scoped to semgrep only (#907's subject); #994 widened it to every
# matrix scanner binary, derived from the tool registry.
#
# Two fixes are legitimate per the issue (mark `requires_tools`, or route the
# test through an explicit offline `per_tool_config`), and the second one
# means a REAL binary still gets spawned - just never reaching the network.
# A blanket "any unmarked spawn fails" rule cannot tell those apart, so it
# would force every offline-fixed test into `requires_tools` too, which is
# actively wrong for a test whose whole point is "this must hold with no
# tools installed" (see test_deep_scan_accounts_for_every_declared_tool's own
# docstring for why that test in particular must never carry that marker).
#
# So an unmarked spawn is allowed ONLY when BOTH hold: (a) its node ID is on
# the reviewed allowlist below, AND (b) none of its recorded argvs actually
# used the network-fetching `--config auto` default. (b) is what keeps this
# from degrading into "anything not literally auto is fine" for tests nobody
# reviewed: a node ID earns its place on the allowlist by a human reading
# task-8-report.md's reasoning for that specific test, not by an argv shape.
# And (b) alone, without (a), would silently re-open the exact hole this
# guard exists to close for any *new* test that happens to only ever probe
# `--version` (no --config at all) - the class of bug this task found 23 of,
# in the wizard's tool pre-flight check, none of which belong here.

_ALLOWED_OFFLINE_SCANNER_SPAWNS = {
    # Its own point is counting real `_find_binary` resolutions across a
    # profile that deliberately includes opengrep - removing opengrep from the
    # test entirely (skip-tools) would just make it assert nothing about
    # the tool it's most likely to regress on. Fixed via
    # `per_tool.opengrep.configs` pointing at a local rule file (task-8-report.md).
    "tests/integration/test_cli_per_tool_config.py::test_scan_startup_probes_each_tool_at_most_once",
    #
    # The three below were invisible until the recorder stopped watching only
    # semgrep (#994). Each was read individually; none reaches the network.
    #
    # `trufflehog --version`, three times. These are target-discovery tests --
    # they patch `_check_scan_tools` precisely so the tool pre-flight stops
    # deciding the outcome -- and the probe is what the pre-flight does before
    # discovery bails. A version probe fetches nothing.
    "tests/cli/test_jmo.py::TestScanExitsNonZeroWhenNothingWasScanned::test_missing_repo_path_fails",
    "tests/cli/test_jmo.py::TestScanExitsNonZeroWhenNothingWasScanned::test_no_target_flag_at_all_fails",
    "tests/cli/test_jmo.py::TestScanExitsNonZeroWhenNothingWasScanned::test_the_rejected_target_is_named_in_the_log",
    #
    # `trufflehog filesystem scripts/ tests/ .github/ --json --no-update`.
    #
    # This one must NOT get the marker either, for a different reason than the
    # opa case below: **no CI job covers `tests/security/`**. Every
    # `requires_tools` invocation in ci.yml and scheduled.yml is path-scoped,
    # and none of those paths includes this directory -- so marking it moved
    # the test from *visibly skipped* in the main shards to *invisibly
    # deselected* everywhere. Measured at Phase 6 closeout: 158
    # `requires_tools` tests exist, 157 are reachable by some job, and this was
    # the one that was not. It never executed on CI either way (bare
    # `trufflehog` is not on the runners' PATH, so it hits FileNotFoundError
    # and skips), but a skip is countable and a deselect is not.
    #
    # `--no-update` means it does not phone home; it is a local filesystem
    # scan. The underlying gap -- that `tests/security/` is outside every CI
    # path scope -- is filed separately.
    "tests/security/test_secrets_management.py::TestSecretsManagement::test_trufflehog_scan_no_verified_secrets",
    #
    # `opa version`. This one must NOT get the marker: it is deliberately not
    # skipped -- its point is that the skip guard and the product agree about
    # whether OPA is usable, on every machine including those without it, and
    # the defect it was written for was a guard that skipped. `requires_tools`
    # would exclude it from exactly the runs it exists to cover. The probe is
    # an availability check and fetches nothing.
    "tests/performance/test_policy_performance.py::test_availability_check_agrees_with_the_product",
    #
    # REMOVED 2026-08-28 (#1021): `test_debug_tool_binary_not_found` no longer
    # spawns `trivy --version`, so its entry is gone rather than kept as a
    # comfort. The spawn was never about trivy -- it was two inert mocks.
    # `cmd_tools_debug` re-imports `ToolManager` INSIDE its own body, so
    # `patch("scripts.cli.tool_commands.ToolManager")` replaced an attribute
    # the function never reads, and the mocked method (`check_tool`) is not one
    # it calls at all. The real resolver ran, found the real binary, and the
    # test's only assertion -- `result == 0` -- was true down both paths.
    #
    # The tests now patch `ToolManager._find_binary` on the class and assert on
    # OUTPUT, which is the only thing that differs between the branches. This
    # allowlist is what keeps that honest: putting the inert patch back makes
    # the recorder fire here rather than passing quietly.
    #
    # `/usr/local/bin/trufflehog --version`. Added 2026-08-28 from nightly run
    # 33177110349 (#1039), where all 18 of the run's errors were this probe.
    # The v2.0.0 cut took 4 off (it deleted the `jmo fast` history tests and
    # made the include/exclude port hermetic); #1237 removed 10 more (below);
    # these 4 remain.
    #
    # **They are green on every PR because only the nightly installs the real
    # security tools.** The PR shards have no trufflehog on PATH, so
    # `_find_binary` returns None and nothing spawns. That makes the nightly a
    # THIRD environment, after the local box and PR CI, and a guard-scope
    # change is not finished being measured until it has run in all three --
    # #994 widened this recorder, verified locally and on PR CI, and these
    # were still invisible to both.
    #
    # The probe is NOT the tool pre-flight. Measured 2026-09-25 with a fake
    # trufflehog on PATH and the Python stack of every spawn recorded: each
    # `--version` comes from the startup version check, `cmd_scan` ->
    # `_warn_critical_updates` -> `ToolManager.get_critical_outdated` ->
    # `_get_tool_version`, which runs before `_check_scan_tools` and resolves
    # through `ToolManager._find_binary`. The three measured here (the
    # per-tool-config test and both `test_cli_scan_ci.py` tests) also run the
    # real `trufflehog filesystem ... --no-update` scan through
    # `tool_runner.run_tool`, because they do not stub the scan.
    # `test_signal_handling.py` skips on Windows and was not measured.
    #
    # The probe is the PRODUCT behaving correctly, and `--version` fetches
    # nothing. The real scan is offline too: each of the three points it at a
    # directory it has just `mkdir`-ed and left empty, so trufflehog finds
    # nothing to verify, and `--no-update` skips its update check.
    # `test_scan_startup_does_not_version_check_unrequested_tools` is the
    # clearest case: its subject IS the version check. `requires_tools` is
    # wrong for all of them: it would remove end-to-end coverage the shards
    # have, on every runner, to silence a spawn that is already offline.
    #
    # REMOVED (#1237): the 10 `tests/cli/test_scan_runtime_accounting.py`
    # entries. Their tests' invariants are scan accounting, not whether
    # trufflehog exists, and all of them use `scan_env`, which now pins
    # `ToolManager._find_binary`. Measured with a fake trufflehog on PATH:
    # without the pin, 10 teardown errors; with it, 39 passed and 0 spawns.
    # That pin is the way to keep a test off this list. A stub manager on
    # `args._startup_tool_manager` is NOT: `cmd_scan` overwrites that attribute
    # before either probe runs, and `_warn_critical_updates` never reads it.
    "tests/integration/test_cli_per_tool_config.py::test_scan_startup_does_not_version_check_unrequested_tools",
    "tests/integration/test_cli_scan_ci.py::test_ci_composes_scan_and_report",
    "tests/integration/test_cli_scan_ci.py::test_ci_runs_the_report_phase_exactly_once",
    "tests/unit/test_signal_handling.py::test_cmd_scan_signal_stop",
}


def _basename(argv0: object) -> str:
    """The lowercased basename of *argv0*, on every platform.

    Splits on both `/` and `\\` explicitly rather than delegating to
    `pathlib.PurePosixPath`, which does not treat a backslash as a separator --
    so a Windows-style argv0 would silently fail to match on the Ubuntu and
    macOS shards even though the same code runs there.
    """
    return str(argv0).replace("\\", "/").rsplit("/", 1)[-1].lower()


def _matrix_scanner_binaries() -> tuple[str, ...]:
    """Every binary a scan can invoke, derived from the tool registry.

    Was the literal ``("semgrep",)`` -- #907's subject -- and that scope was
    itself the blind spot #994 is about. #976 item 2 reported
    `test_no_deps_skips_menu` spawning a real `bandit`; running it produced no
    guard error, which read as "the issue is stale". It was not. A Popen-level
    recorder watching every spawn showed what was actually happening:

        uv.EXE pip install --python .venv/Scripts/python.exe --quiet bandit==1.9.4

    Not a spawn -- a real network package install into the developer's venv,
    from a unit test. **"No guard fired" was read as "nothing spawned", and the
    guard's scope made that reading wrong.**

    Derived from `TOOL_MATRIX`, `POLICY_ENGINE` and `TOOL_BINARY_NAMES` rather
    than listed, so a tool added to the matrix is covered without a second
    edit. A hand-kept list is the same failure mode one level up: it is always
    missing whatever nobody thought of.
    """
    from scripts.core.tool_registry import (
        POLICY_ENGINE,
        TOOL_BINARY_NAMES,
        TOOL_MATRIX,
    )

    names: set[str] = set()
    for tool in (*TOOL_MATRIX, POLICY_ENGINE):
        binary = TOOL_BINARY_NAMES.get(tool, tool)
        # Strip a wrapper-script suffix: the registry records `zap.sh`, but the
        # image symlinks the bare name too, and either form is a real spawn.
        names.add(binary)
        if "." in binary:
            names.add(binary.rsplit(".", 1)[0])
    return tuple(sorted(names))


SCANNER_BINARY_NAMES = _matrix_scanner_binaries()

# The property, not a binary list: no test may spawn a process that installs a
# package or downloads a payload. A list of scanner names will always be
# missing whatever nobody thought of -- and in this case what nobody thought of
# was not a scanner at all, it was `uv`.
#
# Keyed on (basename, required argv tokens) so that `uv run` and `git` stay
# fine while `uv pip install` and `npm install` do not. curl and wget need no
# verb: fetching a payload during a unit test is the thing being forbidden.
_INSTALLER_ARGV_SHAPES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("uv", ("pip", "install")),
    ("uv", ("tool", "install")),
    ("uv", ("add",)),
    ("uv", ("sync",)),
    ("pip", ("install",)),
    ("pip3", ("install",)),
    ("npm", ("install",)),
    ("npm", ("i",)),
    ("npx", ()),
    ("yarn", ("add",)),
    ("pnpm", ("add",)),
    ("brew", ("install",)),
    ("cargo", ("install",)),
    ("gem", ("install",)),
    ("apt", ("install",)),
    ("apt-get", ("install",)),
    ("curl", ()),
    ("wget", ()),
)


_PYTHON_INTERPRETER_FLAGS = frozenset("PIEsSBOuqvRbdix")


def _python_pip_install_match(rest: list[str]) -> bool:
    """Return True if Python argv tokens after argv[0] run ``-m pip install``."""
    idx = 0
    while idx < len(rest):
        token = rest[idx]
        if token == "--check-hash-based-pycs":
            idx += 2
            continue
        if token.startswith("--check-hash-based-pycs="):
            idx += 1
            continue
        if token == "-" or not token.startswith("-") or token.startswith("--"):
            return False
        step = 1
        for i in range(1, len(token)):
            ch = token[i]
            if ch in ("W", "X"):
                step = 1 if i + 1 < len(token) else 2
                break
            if ch == "m":
                if i + 1 < len(token):
                    module, tail = token[i + 1 :], rest[idx + 1 :]
                elif idx + 1 < len(rest):
                    module, tail = rest[idx + 1], rest[idx + 2 :]
                else:
                    return False
                return module == "pip" and "install" in tail
            if ch == "c" or ch not in _PYTHON_INTERPRETER_FLAGS:
                return False
        idx += step
    return False


def installer_argv_match(argv: list[str]) -> str | None:
    """Return a description of the install/download this argv performs, or None.

    Matches on the whole argv rather than argv[0], because the offending call
    was `uv pip install` -- `uv` itself is an ordinary, harmless binary and
    `uv run` is used legitimately.
    """
    if not argv:
        return None
    exe = _basename(argv[0])
    rest = [str(a) for a in argv[1:]]

    # `python [flags...] -m pip install ...` reaches the same place by another route.
    if exe.startswith("python") and _python_pip_install_match(rest):
        return "python -m pip install"

    for name, required in _INSTALLER_ARGV_SHAPES:
        if exe not in (name, f"{name}.exe", f"{name}.cmd", f"{name}.bat"):
            continue
        if all(token in rest for token in required):
            return " ".join([name, *required]) if required else name
    return None


# Tests that may legitimately reach an installer or a downloader: they declare
# it. `docker` joins `requires_tools` here because a container test's whole
# point is a real image doing real work.
_SPAWN_DECLARING_MARKERS = ("requires_tools", "docker", "smoke")


def scanner_binary_match(argv0: object) -> str | None:
    """Return the matched entry of `SCANNER_BINARY_NAMES`, or None.

    Compares the resolved basename, case-insensitively, against each known
    scanner name and its Windows `.exe` form - so both a bare `opengrep` on
    PATH and `C:\\...\\opengrep.EXE` match, while something that merely
    *contains* the substring ("opengrep-action", a fixture path ending in
    `opengrep_report.json`) does not.

    Splits on both `/` and `\\` explicitly, rather than delegating to
    `pathlib.Path(...).name`: `PurePosixPath` does not treat a backslash as
    a separator, so a Windows-style argv0 would silently fail to match on
    the Ubuntu/macOS shards even though the same code is exercised there -
    the same class of cross-platform trap this repo has been bitten by
    before (see testing.cross-platform.rules.md's "Path Handling" section).
    This way the match is identical on every platform regardless of which
    platform's paths a given test hardcodes.
    """
    exe = _basename(argv0)
    for binary in SCANNER_BINARY_NAMES:
        if exe in (binary, f"{binary}.exe"):
            return binary
    return None


def make_scanner_spawn_recorder(delegate, sink: list[tuple[str, list[str]]]):
    """Build a `Popen.__init__` replacement that records matching spawns.

    Appends `(argv[0], argv)` to `sink` for every call whose argv[0] matches
    `scanner_binary_match`, then always calls `delegate` - so behaviour for
    every other `Popen` call (the overwhelming majority: pytest itself,
    coverage, the many tests that already mock subprocess execution) is
    completely untouched.
    """

    def _recording_init(self, args, *a, **kw):
        argv = list(args) if isinstance(args, (list, tuple)) else [args]
        strs = [str(x) for x in argv]
        if argv and (
            scanner_binary_match(argv[0]) is not None
            or installer_argv_match(strs) is not None
        ):
            sink.append((str(argv[0]), strs))
        return delegate(self, args, *a, **kw)

    return _recording_init


def opengrep_argv_uses_config_auto(argv: list[str]) -> bool:
    """True if `argv` passes opengrep the network-fetching `--config auto`.

    JMo's own row never does (it hands opengrep the committed bundle's files),
    so this fires only for a config that asks for it. semgrep's default was
    `--config auto` (#907), which is where this check came from.

    A `--version` probe (no `--config` at all) and an explicit non-"auto"
    `--config` value (this task's own offline-config fixes) both return
    False. Deliberately narrow, not a general "does this reach the network"
    oracle: the `p/xxx` / `r/xxx` registry shortcuts also pull rules over the
    network (measured on opengrep 1.32.0) and would slip past this check. None
    of this task's fixes use them; see task-8-report.md.
    """
    if "--config" not in argv:
        return False
    idx = argv.index("--config")
    return idx + 1 < len(argv) and argv[idx + 1] == "auto"


@pytest.fixture(autouse=True)
def _guard_no_unmarked_scanner_spawn(request, monkeypatch):
    """Fail the specific test that spawned a real scanner binary without
    declaring `@pytest.mark.requires_tools` -- or, for the narrow case of a
    reviewed, still-offline spawn, without an entry in
    `_ALLOWED_OFFLINE_SCANNER_SPAWNS`.

    Per-test function scope, not session scope: each test gets its own
    fresh `Popen.__init__` patch and its own `sink` list, both local to this
    fixture instance's closure. Unlike the shared-file DB/config guards
    above, there is therefore no cross-worker attribution risk under
    `-n 8` - nothing here is state shared between processes or even between
    tests in the same process.

    Detection rather than prevention, matching the other guards in this
    file: the real spawn (if any) is still allowed to happen - this fixture
    only names the test that caused it, after the fact.

    Known blind spot, not fixed here: this can only see a `Popen` call made
    in THIS process. Several integration tests spawn the whole `jmo` CLI as
    a subprocess, which then spawns opengrep itself - two process hops away
    from anything patchable here. Those were found and fixed by a one-time
    measurement (task-8-report.md), not by this fixture, which cannot see
    them at all, before or after the fix.
    """
    spawns: list[tuple[str, list[str]]] = []
    monkeypatch.setattr(
        subprocess.Popen,
        "__init__",
        make_scanner_spawn_recorder(subprocess.Popen.__init__, spawns),
    )

    yield

    if not spawns:
        return
    declared = any(
        request.node.get_closest_marker(m) is not None for m in _SPAWN_DECLARING_MARKERS
    )

    # Installs and downloads first, and they have NO allowlist. A unit test that
    # reaches the network to install a package is never acceptable, whatever the
    # reviewed reasoning -- and this is the class the semgrep-only scope hid:
    # six tests in tests/cli/test_wizard_tool_checker.py could reach
    # `ToolInstaller.install_tools_parallel`, only one patched it, and the
    # recorder reported nothing because `uv` is not a scanner (#994).
    installs = [
        (installer_argv_match(argv), argv)
        for _, argv in spawns
        if installer_argv_match(argv) is not None
    ]
    if installs and not declared:
        lines = "\n".join(f"  {kind}: {argv!r}" for kind, argv in installs)
        pytest.fail(
            f"{request.node.nodeid} spawned a process that installs or "
            f"downloads:\n{lines}\n"
            "A unit test must not reach the network to fetch a package. Patch "
            "the installer (see tests/cli/test_wizard_tool_checker.py's "
            "module-scoped autouse fixture), or mark the test "
            f"{'/'.join(_SPAWN_DECLARING_MARKERS)} if it genuinely needs the "
            "real thing. There is deliberately no allowlist for this. See #994.",
            pytrace=False,
        )

    if declared:
        return  # declared -- exactly what the markers are for

    reaches_network = any(opengrep_argv_uses_config_auto(argv) for _, argv in spawns)
    if not reaches_network and request.node.nodeid in _ALLOWED_OFFLINE_SCANNER_SPAWNS:
        return  # reviewed exemption, and this run's argv confirms it stayed offline

    names = sorted({name for name, _ in spawns})
    argv_lines = "\n".join(f"  {argv!r}" for _, argv in spawns)
    reason = (
        "used the network-fetching --config auto default"
        if reaches_network
        else "is not on the reviewed _ALLOWED_OFFLINE_SCANNER_SPAWNS allowlist"
    )
    pytest.fail(
        f"{request.node.nodeid} spawned a real scanner binary "
        f"({', '.join(names)}) without @pytest.mark.requires_tools, and {reason}:\n"
        f"{argv_lines}\n"
        "Either mark the test requires_tools (its point is genuinely "
        "running the real binary), or keep the real binary out of this "
        "test's path entirely (an explicit offline per_tool_config, or "
        "--skip-tools for a test whose invariant does not care which state "
        "a given tool lands in). A test that deliberately keeps a real, "
        "offline spawn needs a reviewed entry in "
        "_ALLOWED_OFFLINE_SCANNER_SPAWNS above, not just a non-auto config. "
        "See #907.",
        pytrace=False,
    )


# ---------------------------------------------------------------------------
# osv_database's download transport, reachable by a loosely-mocked test.
# ---------------------------------------------------------------------------
# `scripts.core.osv_database.fetch_ecosystem` calls `requests.get` (through
# the module's own `_get` indirection, see below) directly -- no
# `subprocess.Popen`, so `_guard_no_unmarked_scanner_spawn` above has no
# visibility into it at all. Task O2's own fix round found and fixed 7 tests
# that would have reached the real ~280 MB-total OSV host under a loosely-
# configured `MagicMock()` (an unconfigured `.installed` is truthy), but that
# was 7 *known* instances, not a structural guard against a future one.
#
# Unlike the Popen guard, this one PREVENTS rather than detects-after: a
# `Popen` spawn the guard merely flags is (at worst) a wasted local process,
# but letting a real download run to completion before failing the test
# would still cost the ~280 MB it exists to prevent. `pytest.fail` fires
# before the real transport is ever called.
#
# Patches `osv_database._get`, not `requests.get`: `requests.get` is one
# module attribute shared by every caller in the process, and patching it
# globally intercepted OTHER modules' real, unrelated network calls too --
# measured directly, it broke `kev_integration.py`'s real CISA KEV feed
# fetch inside an unrelated `tests/cli/test_scan_target_names.py` test.
# `osv_database._get` is a name that exists only in that one module.


def osv_download_host_is_allowed(url: str) -> bool:
    """True if `url`'s host is a local test server.

    The only kind of host a unit test's `osv_database` download call may
    reach without declaring `@pytest.mark.requires_tools` -- every test in
    `tests/unit/test_osv_database.py` points `fetch_ecosystem`/`fetch_all` at
    one via `base_url=` (a `127.0.0.1` `http.server`, an ephemeral port).
    """
    from urllib.parse import urlsplit

    return urlsplit(url).hostname in ("127.0.0.1", "localhost")


def make_osv_download_guard(delegate, on_blocked):
    """Build an `osv_database._get` replacement that calls `on_blocked(url)`
    - expected to raise - instead of `delegate` for any URL whose host is
    not a local test server, and otherwise calls straight through to
    `delegate`.

    A standalone builder, not the fixture itself, so the detection logic can
    be proven with a fake delegate and no real network reached - the same
    shape `make_scanner_spawn_recorder` above uses for the Popen guard.
    """

    def guarded_get(url, *args, **kwargs):
        if not osv_download_host_is_allowed(url):
            on_blocked(url)
            raise AssertionError(  # pragma: no cover - on_blocked must raise
                "unreachable: on_blocked did not raise"
            )
        return delegate(url, *args, **kwargs)

    return guarded_get


@pytest.fixture(autouse=True)
def _guard_no_unmarked_osv_database_download(request, monkeypatch):
    """Make `osv_database`'s download transport raise on any non-local host,
    unless the test declares `@pytest.mark.requires_tools`.

    Per-test function scope: each test gets its own patch of
    `osv_database._get`, restored automatically by `monkeypatch` -- same
    isolation reasoning as `_guard_no_unmarked_scanner_spawn` above.
    """
    if request.node.get_closest_marker("requires_tools") is not None:
        yield
        return

    import scripts.core.osv_database as osv_database_module

    def _blocked(url: str) -> None:
        pytest.fail(
            f"{request.node.nodeid} called osv_database's download "
            f"transport against a real host ({url!r}) without "
            "@pytest.mark.requires_tools. osv_database.fetch_ecosystem can "
            "download up to ~280 MB total from the real OSV host -- point "
            "the test at a local test server instead (base_url=..., see "
            "tests/unit/test_osv_database.py's `_serve` helper), or mark "
            "the test requires_tools if it genuinely needs the real thing.",
            pytrace=False,
        )

    monkeypatch.setattr(
        osv_database_module,
        "_get",
        make_osv_download_guard(osv_database_module._get, _blocked),
    )
    yield


# ---------------------------------------------------------------------------
# Scan logging leaks out of the test that configured it.
# ---------------------------------------------------------------------------
# `configure_scan_logging()` sets a level and turns off propagation on the
# shared `logging.getLogger("scripts")`, process-globally. Any test that runs
# a scan - or calls `jmo.main()` with any subcommand, which configures it too
# - leaves those settings in place for the rest of the session.
#
# The level is what breaks `caplog`: an explicit WARNING on `scripts` makes
# every `scripts.*` child drop INFO records at the source, and
# `caplog.at_level(INFO)` cannot undo it because it raises the level of the
# *root* logger, which effective-level resolution never reaches.
#
# That is order-dependent pollution, and it is indistinguishable from a flake
# at the symptom level: the affected tests pass in isolation and fail in a
# full run or a shard. Six `test_policy_reporter` tests were dismissed as
# "load flakes" on exactly that evidence before the cause was found.
#
# Restore after every test rather than asking each scan test to remember.


@pytest.fixture(autouse=True)
def _restore_scan_logging():
    """Undo any `configure_scan_logging()` a test left behind."""
    yield

    from scripts.cli.jmo import reset_scan_logging

    reset_scan_logging()


# ---------------------------------------------------------------------------
# A config warning is given once per file, process-wide.
# ---------------------------------------------------------------------------
# `scripts.core.config` names an unrecognised key (and a v1 `per_tool.semgrep`
# entry) once per config file, because a scan loads `jmo.yml` about ten times.
# That memory is a module-level set, so without a reset the first test to load a
# file consumes the warning and every later test that loads the same file and
# asserts on the log sees nothing. `test_the_shipped_jmo_yml_has_no_unrecognised_keys`
# was that test: four tests before it loaded the shipped `jmo.yml`, so with
# `profiles: {}` planted in it the whole file passed and the guard alone failed.
# Under `-n` it would have depended on which worker ran what.


@pytest.fixture(autouse=True)
def _forget_config_warnings():
    """Start and end every test with no config warning remembered."""
    from scripts.core import config

    config._WARNED.clear()
    yield
    config._WARNED.clear()


# ---------------------------------------------------------------------------
# Timing a wall-clock budget without measuring the runner's mood.
# ---------------------------------------------------------------------------

# Windows clock granularity, measured on a dev box:
#
#     time.monotonic()       15.0000 ms
#     time.time()             0.5021 ms
#     time.perf_counter()     0.0001 ms
#
# `perf_counter` is the clock this repository standardised on after a "just use
# monotonic" change made a different flake 26.7% worse (see
# tests/unit/test_tool_runner.py).
#
# Granularity is necessary but not sufficient. One sample on a shared CI runner
# measures the runner as much as the code: #733 flaked at 15.62ms against a
# 10ms budget on a PR that touched only the Makefile - 1.6x over, which is well
# inside normal scheduling noise. Taking the median of several runs fixed it,
# measured spread 15x -> 1.08x (#736).
LATENCY_SAMPLES = 21


def median_seconds(operation, samples: int = LATENCY_SAMPLES) -> float:
    """Median wall time of `operation` in seconds, over `samples` runs.

    Median rather than mean: one descheduled run should not move the result,
    and that is exactly the failure being defended against.

    **Only for operations that can honestly be repeated.** Re-running something
    that mutates a database, or that populates a cache the next run then hits,
    measures a different code path after the first sample. Give those a fresh
    fixture per sample or leave them on a single measurement.
    """
    import statistics
    import time

    timings = []
    for _ in range(samples):
        start = time.perf_counter()
        operation()
        timings.append(time.perf_counter() - start)
    return statistics.median(timings)


def median_seconds_with_setup(
    setup, operation, samples: int = LATENCY_SAMPLES
) -> float:
    """Median wall time of `operation`, with `setup` run UNTIMED before each sample.

    The tool `median_seconds` is missing for the operations its own docstring
    excludes. Anything that mutates a database cannot be repeated in place --
    the second sample of an INSERT measures an UPDATE -- so the choice was a
    single sample or nothing. This is the third option: rebuild the
    precondition each time and time only the operation.

    `setup()` returns whatever state `operation(state)` needs, and its cost is
    outside the clock. That separation is the whole point: a conversion that
    folds fixture construction into the measurement reports the fixture, and
    #742 measured that shape costing 21 fresh databases per test.

    Use it when the measured region is stateful. Use `median_seconds` when it
    is not -- the extra fixture is waste, and `setup` returning a shared object
    would silently re-introduce the very problem this exists to avoid.
    """
    import statistics
    import time

    timings = []
    for _ in range(samples):
        state = setup()
        start = time.perf_counter()
        operation(state)
        timings.append(time.perf_counter() - start)
    return statistics.median(timings)


# ---------------------------------------------------------------------------
# Repo walking that prunes during traversal, not after.
# ---------------------------------------------------------------------------


def iter_repo_files(
    root: Path,
    skip_dir_names: set[str],
    suffixes: set[str] | None = None,
) -> list[Path]:
    """Walk `root`, skipping `skip_dir_names` **during** descent.

    The obvious formulation is wrong in a way that hides behind a platform:

        for path in root.rglob("*"):
            if not path.is_file():          # <- stats every vendored file
                continue
            if any(p in SKIP for p in path.parts):   # <- far too late

    `rglob` descends into `node_modules` regardless of any later filter, and
    `is_file()` stats each entry it yields. Measured symptoms of that single
    bug, one per platform:

    - **Windows**: `OSError: [WinError 1920]` on the pnpm symlink farm under
      `scripts/dashboard/node_modules/.pnpm/`.
    - **Linux over /mnt/c (WSL)**: no error at all - the suite simply **times
      out** in `os.stat`, because stat-ing tens of thousands of vendored files
      across the 9p mount is glacial.

    Neither symptom points at the cause on its own, which is how it survived:
    each platform reads as its own quirk. `os.walk` with in-place `dirs`
    pruning never enters those trees.
    """
    import os

    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # In-place mutation is what prunes the walk; rebinding does nothing.
        dirnames[:] = [d for d in dirnames if d not in skip_dir_names]
        base = Path(dirpath)
        for name in filenames:
            path = base / name
            if suffixes is not None and path.suffix not in suffixes:
                continue
            found.append(path)
    return found


# ---------------------------------------------------------------------------
# Secrets in a git history, built at test time (v2.0.0 Phase 3, G1).
# ---------------------------------------------------------------------------


def generated_rsa_pem() -> bytes:
    """A private key made now. Never check a real-looking key into the tree:
    Defender deletes files it recognises, and the repository's own secret
    scanning flags them."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def git_commit_all(repo: Path, message: str, when: str) -> str:
    """Commit everything in ``repo`` (initialising it the first time) as a
    fixed author at ``when`` (ISO 8601), and return the commit's sha."""
    import os

    env = {
        **os.environ,
        "GIT_AUTHOR_DATE": when,
        "GIT_COMMITTER_DATE": when,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        ).stdout.strip()

    if not (repo / ".git").exists():
        git("init", "-q", "-b", "main")
        git("config", "user.name", "Fixture Author")
        git("config", "user.email", "fixture@example.invalid")
        git("config", "core.autocrlf", "false")
        git("config", "commit.gpgsign", "false")
    git("add", "-A")
    git("commit", "-q", "--allow-empty", "-m", message)
    return git("rev-parse", "HEAD")
