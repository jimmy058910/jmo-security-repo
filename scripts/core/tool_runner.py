"""
Tool execution management for JMo Security.

This module provides the ToolRunner class for parallel/serial execution of security tools
with timeout, retry, and status tracking capabilities.

Created as part of PHASE 1 refactoring to extract tool execution logic from cmd_scan().
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from scripts.core.config import RetryConfig
from scripts.core.exceptions import ToolExecutionException
from scripts.core.paths import get_isolated_venv_bin
from scripts.core.program_start import open_program, run_program
from scripts.core.search_path import child_path
from scripts.core.stat_probe import probe_exists

# Configure logging
logger = logging.getLogger(__name__)


class ProgressCallback(Protocol):
    """Protocol for progress callback functions.

    Callbacks receive tool status updates during scan execution.
    """

    def __call__(
        self,
        tool_name: str,
        status: str,
        findings_count: int = 0,
        *,
        message: str = "",
        attempt: int = 1,
        max_attempts: int = 1,
        **kwargs: Any,
    ) -> None:
        """Called when tool status changes.

        Args:
            tool_name: Name of the tool
            status: Status string ("start", "success", "no_output", "error",
                "retrying", "timeout")
            findings_count: Number of findings (optional)
            message: Additional context (e.g., timeout reason)
            attempt: Current attempt number
            max_attempts: Total attempts configured
            **kwargs: Forward compatibility for future parameters
        """
        ...


@dataclass
class ToolDefinition:
    """
    Definition of a security tool to execute.

    Attributes:
        name: Tool name (e.g., "trufflehog", "opengrep", "trivy")
        command: Command to execute as list of arguments (no shell expansion)
        output_file: Path where tool writes JSON output (None for tools that don't write files)
        timeout: Maximum execution time in seconds (default: 600)
        retries: Number of retry attempts on failure (default: 0)
        ok_return_codes: Tuple of acceptable return codes (default: (0, 1))
        accepts: Whether a run with another return code finished too, from that
            code and its stderr (default: None, no other code is acceptable)
        capture_stdout: Whether to capture stdout (default: False, writes to file)
    """

    name: str
    command: list[str]
    output_file: Path | None
    timeout: int = 600
    retries: int | RetryConfig = 0
    ok_return_codes: tuple[int, ...] = (0, 1)
    accepts: Callable[[int, str], bool] | None = None
    capture_stdout: bool = False
    # zap.bat finds its jar relative to the working directory (measured:
    # "Unable to access jarfile zap-2.17.0.jar" from anywhere else).
    cwd: Path | None = None
    # Merged over the environment `run_tool` builds (osv-scanner's database
    # directory, Phase 4).
    env: Mapping[str, str] | None = None
    # One run of this tool at a time in the process, whatever runner holds it
    # (`ToolDescriptor.exclusive`: zap, #1422; trivy, #1717).
    exclusive: bool = False
    # What the run costs the scan's memory budget, in MB
    # (`ToolDescriptor.memory_mb`; `scan_limits`).
    memory_mb: int = 0
    # The child's temporary directory (`TMPDIR`, `TMP`, `TEMP`), made before
    # the run and removed after it: trufflehog's history clone, on disk.
    temp_dir: Path | None = None

    @property
    def retry_config(self) -> RetryConfig:
        """Get retries as a RetryConfig, converting flat int if needed."""
        if isinstance(self.retries, RetryConfig):
            return self.retries
        return RetryConfig.from_flat_retries(self.retries)

    def __post_init__(self):
        """Validate tool definition after initialization."""
        if not self.name:
            raise ValueError("Tool name cannot be empty")
        if not self.command:
            raise ValueError("Tool command cannot be empty")
        if self.timeout <= 0:
            raise ValueError(f"Timeout must be positive, got {self.timeout}")
        if isinstance(self.retries, int) and self.retries < 0:
            raise ValueError(f"Retries must be non-negative, got {self.retries}")


def _terminate_tree(proc: subprocess.Popen) -> None:
    """Kill `proc` and every process it spawned.

    ``Popen.kill()`` kills one process. Several scanners are launcher scripts
    that spawn the real work as a grandchild - ``dependency-check.bat`` runs
    ``cmd.exe`` which runs ``java`` - and killing the launcher leaves that
    grandchild alive, still holding the stderr pipe. ``communicate()`` then
    blocks on a pipe that will never close, so the timeout does not bound
    anything: measured, a dependency-check invocation with a 1200s timeout was
    still running at **38 minutes**, with an orphaned java process no longer
    under the scan's process tree at all.

    This is the Windows orphan-process hang described in
    ``.claude/rules/testing.cross-platform.rules.md``. It stayed hidden while
    dependency-check failed instantly with WinError 193; making the tool
    actually run is what exposed it.
    """
    # sys.platform, not os.name: mypy narrows platform-specific attributes on
    # `sys.platform` comparisons only, and os.killpg/getpgid/signal.SIGKILL do
    # not exist in the Windows stubs.
    if sys.platform == "win32":
        # taskkill /T walks the tree by PID. There is no portable process-group
        # equivalent on Windows without a Job Object.
        try:
            run_program(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                # Explicit codec even though nothing reads this output: bare
                # capture decodes with the host locale, which is the drift
                # tests/cross_platform/test_encoding_drift_guard.py forbids on
                # the scan data path. It caught this line.
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        # The child was started with start_new_session=True, so it leads its own
        # process group and one signal reaches every descendant.
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


# Ctrl-C (v2.0.0 Phase 7, B4). The scanners run in sessions of their own, so a
# terminal's SIGINT never reaches them: measured, 5 s after one jmo and 5
# scanner processes were still running, and the scan finished, reported and
# exited 0. `request_stop` is what the signal handler calls: no run starts after
# it, and every running process tree is killed.
_STOP = threading.Event()
_LIVE: dict[int, subprocess.Popen] = {}
# Re-entrant: `request_stop` takes it inside the signal handler, which runs on
# the main thread between bytecodes, possibly while that thread holds it.
_LIVE_LOCK = threading.RLock()


def request_stop() -> int:
    """Stop the scan: no tool run starts after this, and every one running is
    killed with its whole process tree. Returns how many were running."""
    _STOP.set()
    with _LIVE_LOCK:
        running = list(_LIVE.values())
    for proc in running:
        _terminate_tree(proc)
    return len(running)


def stop_requested() -> bool:
    return _STOP.is_set()


# One lock per `exclusive` tool, held for the whole of a run, retries included:
# two zap runs on JMo's one ZAP home, and the second exits 1 with no report
# (#1422); two trivy runs on one cache, and the one that waits on its lock
# exits 1 with no output (#1717).
_EXCLUSIVE: dict[str, threading.Lock] = {}
_EXCLUSIVE_LOCK = threading.Lock()


def _exclusive(name: str) -> threading.Lock:
    with _EXCLUSIVE_LOCK:
        return _EXCLUSIVE.setdefault(name, threading.Lock())


class ScanLimits:
    """One scan's limits on the tool runs it holds at once (v2.0.0 Phase 7).

    Memory: a run is admitted while the running total plus its cost
    (`ToolDefinition.memory_mb`) fits `budget_mb`, or when nothing else is
    running, so a run larger than the budget runs alone and never waits for
    ever. First come, first served: a large run waiting is not passed by a
    smaller one that would fit. CPU: at most `slots` runs at once, whatever the
    budget. Measured before (app B, default matrix): 1,314 MB, since each
    target ran 4 tools and `threads` targets ran together, whatever each cost.
    """

    def __init__(self, budget_mb: int, slots: int) -> None:
        if budget_mb < 1 or slots < 1:
            raise ValueError(
                "a memory budget and a slot count are at least 1, "
                f"got {budget_mb} MB and {slots} slot(s)"
            )
        self.budget_mb = budget_mb
        self.slots = slots
        self._slots = threading.BoundedSemaphore(slots)
        self._turn = threading.Condition()
        self._queue: deque[object] = deque()
        self._used_mb = 0
        self._running = 0

    def admit(self, memory_mb: int) -> bool:
        """Wait for a slot, then for the budget; False when Ctrl-C ends the
        wait, holding neither."""
        while not self._slots.acquire(timeout=0.25):
            if _STOP.is_set():
                return False
        ticket = object()
        with self._turn:
            self._queue.append(ticket)
            while not (
                self._queue[0] is ticket
                and (self._running == 0 or self._used_mb + memory_mb <= self.budget_mb)
            ):
                if _STOP.is_set():
                    self._queue.remove(ticket)
                    self._turn.notify_all()
                    self._slots.release()
                    return False
                self._turn.wait(timeout=0.25)
            self._queue.popleft()
            self._used_mb += memory_mb
            self._running += 1
            # The next in line may fit beside this one.
            self._turn.notify_all()
        return True

    def release(self, memory_mb: int) -> None:
        with self._turn:
            self._used_mb -= memory_mb
            self._running -= 1
            self._turn.notify_all()
        self._slots.release()


_LIMITS: ScanLimits | None = None


@contextmanager
def scan_limits(budget_mb: int, slots: int) -> Iterator[ScanLimits]:
    """Hold every `ToolRunner` run in this process to these limits until the
    block ends (`scan_all` holds one for its scan). Outside one a run is
    unlimited, as a direct `ToolRunner` use always was."""
    global _LIMITS
    limits = ScanLimits(budget_mb, slots)
    _LIMITS = limits
    try:
        yield limits
    finally:
        _LIMITS = None


def current_scan_limits() -> ScanLimits | None:
    return _LIMITS


def jmo_temp_root() -> Path:
    """Where JMo's runs keep temporary files: on disk, outside any results
    folder (CI uploads those whole)."""
    return Path.home() / ".jmo" / "tmp"


def run_temp_dir(label: str, out_dir: Path) -> Path:
    """A run's own temporary directory: this jmo's pid (what
    `sweep_stale_temp_dirs` reads), the target's output folder hashed (two
    targets never share one), and `label`."""
    digest = hashlib.sha256(str(Path(out_dir).resolve()).encode()).hexdigest()[:12]
    return jmo_temp_root() / f"{os.getpid()}-{digest}-{label}"


def sweep_stale_temp_dirs() -> None:
    """Remove what a jmo that is no longer running left in `jmo_temp_root`:
    a second Ctrl-C exits at once and an OOM kill runs nothing, and a
    trufflehog clone holds the history's secrets."""
    import psutil

    root = jmo_temp_root()
    if not root.is_dir():
        return
    for folder in root.iterdir():
        owner = re.match(r"(\d+)-", folder.name)
        if owner is None or int(owner.group(1)) == os.getpid():
            continue
        if not psutil.pid_exists(int(owner.group(1))):
            _remove_tree(folder)


def _remove_tree(path: Path) -> None:
    """Remove a run's temporary directory, read-only files included (git makes
    its objects read-only, and Windows will not delete those as they are).
    Never raises: it runs after the run, whose result an error here would
    replace. What it cannot remove is named in a WARNING."""

    def writable_then_retry(func, failed, _exc) -> None:
        if func not in (os.unlink, os.remove, os.rmdir):
            return
        try:
            os.chmod(failed, os.stat(failed).st_mode | stat.S_IWRITE)
            func(failed)
        except OSError:
            pass

    try:
        shutil.rmtree(path, onexc=writable_then_retry)
    except Exception:  # Acceptable: cleanup must not replace the run's result
        pass
    if path.exists():
        logger.warning(
            "%s could not be removed; it may hold a copy of the scanned "
            "repository, delete it",
            path,
        )


def clear_stop() -> None:
    """For a new scan in the same process (tests, the MCP server)."""
    _STOP.clear()


_JOB: Any = None


def contain_process_tree() -> bool:
    """Windows: put this process in a Job Object that kills every process in
    it when its last handle closes, so every tool and grandchild jmo starts
    dies when jmo exits, however it exits (v2.0.0 Phase 7, B3). Windows does
    not kill a process's children with it, and `taskkill /T` runs only on a
    timeout or Ctrl-C. Children join the job as they start; nested jobs need
    Windows 8 or later. True once set up; False elsewhere, or when Windows
    refuses, in which case the scan runs as before. Idempotent."""
    global _JOB
    if _JOB is not None:
        return True
    if sys.platform != "win32":
        return False
    import ctypes
    from ctypes import wintypes

    class BasicLimit(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class IoCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64)
            for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )
        ]

    class ExtendedLimit(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimit),
            ("IoInfo", IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        logger.debug("CreateJobObjectW failed: %d", ctypes.get_last_error())
        return False
    info = ExtendedLimit()
    info.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
    extended_limit_information = 9  # JobObjectExtendedLimitInformation
    if not kernel32.SetInformationJobObject(
        job, extended_limit_information, ctypes.byref(info), ctypes.sizeof(info)
    ) or not kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess()):
        logger.debug("Job Object setup failed: %d", ctypes.get_last_error())
        kernel32.CloseHandle(job)
        return False
    # Held, never closed: the handle closes when jmo exits, and the job then
    # kills what is left in it.
    _JOB = job
    return True


def _run_bounded(
    command: list[str],
    *,
    env: dict[str, str],
    stdout: int,
    stderr: int,
    encoding: str | None,
    errors: str | None,
    timeout: float | None,
    cwd: Path | None = None,
    stdin: int | None = None,
) -> subprocess.CompletedProcess:
    """``subprocess.run``, but a timeout kills the whole process tree.

    ``subprocess.run(timeout=...)`` kills only the direct child and then calls
    ``communicate()`` again to drain the pipes - which a surviving grandchild
    holds open indefinitely. The timeout therefore cannot be enforced for any
    tool that is a launcher script, which is most of the Java-based ones.

    Raises ``subprocess.TimeoutExpired`` after the tree is dead, so the caller's
    existing timeout handling is unchanged.
    """
    proc = open_program(
        command,
        env=env,
        stdout=stdout,
        stderr=stderr,
        encoding=encoding,
        errors=errors,
        cwd=cwd,
        stdin=stdin,
        # POSIX only: makes the child a process-group leader so killpg reaches
        # its descendants. Not valid on Windows, where taskkill /T is used.
        start_new_session=(sys.platform != "win32"),
    )
    with _LIVE_LOCK:
        _LIVE[proc.pid] = proc
    # Started as Ctrl-C arrived: `request_stop` had already taken its list.
    if _STOP.is_set():
        _terminate_tree(proc)
    try:
        return _finish(proc, command, timeout)
    finally:
        with _LIVE_LOCK:
            _LIVE.pop(proc.pid, None)


def _finish(
    proc: subprocess.Popen, command: list[str], timeout: float | None
) -> subprocess.CompletedProcess:
    """Wait for `proc`; on a timeout, kill its tree and raise TimeoutExpired."""
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as expired:
        _terminate_tree(proc)
        try:
            # The tree is dead, so the pipes close and this returns promptly.
            # Bounded anyway: a wedged handle must not replace one hang with
            # another.
            out, err = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            out, err = "", ""
        raise subprocess.TimeoutExpired(
            command, timeout or 0, output=out, stderr=err
        ) from expired
    except BaseException:
        # Ctrl-C on the main thread (`--tsv` clones run there, before the
        # scan's handler is installed), or any other error in the wait: the
        # child runs in a session of its own, which the terminal's Ctrl-C never
        # reaches, so nothing else would stop it.
        _terminate_tree(proc)
        raise
    return subprocess.CompletedProcess(command, proc.returncode, out, err)


def run_bounded(
    command: list[str],
    *,
    env: dict[str, str],
    stdout: int,
    stderr: int,
    encoding: str | None,
    errors: str | None,
    timeout: float | None,
    cwd: Path | None = None,
    stdin: int | None = None,
) -> subprocess.CompletedProcess:
    """`_run_bounded` for a caller outside this module: a command whose
    timeout kills its whole process tree, as a scanner's does. A clone's
    `git-remote-https` outlived a `subprocess.run` timeout (#1308)."""
    return _run_bounded(
        command,
        env=env,
        stdout=stdout,
        stderr=stderr,
        encoding=encoding,
        errors=errors,
        timeout=timeout,
        cwd=cwd,
        stdin=stdin,
    )


@dataclass
class ToolResult:
    """
    Result of a tool execution.

    Attributes:
        tool: Tool name
        status: Execution status. Exactly four values are ever assigned:
            "success", "no_output", "error", "retry_exhausted". "no_output"
            means the return code was acceptable but the tool wrote nothing to
            its declared output_file.

            There is deliberately no "timeout" status -- see ``timed_out``.
            This docstring claimed one until #727, while ``run_tool`` never
            assigned it; the only "timeout" literal in this module is a
            progress-callback UI signal. Reading the docstring instead of the
            code is how #722 came to be filed on a false premise.
        timed_out: Whether the terminal failure was a timeout. Separate from
            ``status`` on purpose: "retry_exhausted" carries its own signal --
            *this failure burned the whole retry budget* -- and folding a
            timeout into ``status`` would discard it. A timed-out tool
            therefore reports ``status="error"`` or ``"retry_exhausted"`` **and**
            ``timed_out=True``.
        returncode: Process return code: the last one a crash exited with, or
            -1 when there was none (a timeout, a spawn failure).
        failure: Which kind of failure ended the run, from `_classify_failure`:
            "crash", "timeout", "missing_tool", "system_error", "unknown",
            "interrupted" (Ctrl-C killed it or kept it from starting), or ""
            when it did not fail. The scan's accounting row maps it to a
            reason; matching `error_message` text for it was load-bearing prose.
        stdout: Standard output (empty if not captured)
        stderr: Standard error output
        attempts: Number of execution attempts made
        duration: Execution time in seconds
        output_file: The output file its definition names (if any), on every
            result, failed or not: a tool with two invocations (G1: the tree
            and git history) tells them apart by it. Only a success and a
            ``no_output`` carried it, so a crash, a timeout or an exception
            could not say which run it was (#1324).
        capture_stdout: Whether stdout was captured (if False, tool writes its own file)
        error_message: Error message (if status != "success")
    """

    tool: str
    status: str
    returncode: int = -1
    stdout: str = ""
    stderr: str = ""
    attempts: int = 1
    duration: float = 0.0
    output_file: Path | None = None
    capture_stdout: bool = False
    error_message: str = ""
    timed_out: bool = False
    failure: str = ""

    def is_success(self) -> bool:
        """Check if tool execution was successful."""
        return self.status == "success"

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "tool": self.tool,
            "status": self.status,
            "returncode": self.returncode,
            "attempts": self.attempts,
            "duration": self.duration,
            "output_file": str(self.output_file) if self.output_file else None,
            "error_message": self.error_message,
            "timed_out": self.timed_out,
        }


class ToolRunner:
    """
    Execute security tools with timeout, retry, and parallel execution support.

    This class extracts the tool execution logic from cmd_scan() to improve
    testability, reusability, and maintainability.

    Example:
        >>> tools = [
        ...     ToolDefinition(
        ...         name="trufflehog",
        ...         command=["trufflehog", "filesystem", "/path/to/repo"],
        ...         output_file=Path("/tmp/trufflehog.json"),
        ...         timeout=300
        ...     ),
        ...     ToolDefinition(
        ...         name="opengrep",
        ...         command=["opengrep", "scan", "/path/to/repo"],
        ...         output_file=Path("/tmp/opengrep.json"),
        ...         timeout=600
        ...     )
        ... ]
        >>> runner = ToolRunner(tools, max_workers=2)
        >>> results = runner.run_all_parallel()
        >>> for result in results:
        ...     print(f"{result.tool}: {result.status}")
    """

    def __init__(
        self,
        tools: list[ToolDefinition],
        max_workers: int = 4,
        progress_callback: ProgressCallback | None = None,
    ):
        """
        Initialize ToolRunner.

        Args:
            tools: List of tool definitions to execute
            max_workers: Maximum number of parallel workers (default: 4)
            progress_callback: Optional callback for tool status updates.
                              Called with (tool_name, status, findings_count, **kwargs).
                              Status values: "start", "success", "no_output",
                              "error", "retrying", "timeout"
        """
        self.tools = tools
        self.max_workers = max_workers
        self.progress_callback = progress_callback

    @staticmethod
    def _missing_declared_output(tool: ToolDefinition) -> bool:
        """Whether a tool that had to write its own output file failed to.

        Only meaningful when ``capture_stdout`` is False. When it is True the
        caller writes the file from captured stdout *after* ``run_tool`` returns
        (see ``scan_jobs/*_scanner.py``), so absence at this point proves
        nothing. ``output_file=None`` declares that no file is expected at all
        (noseyparker's init/scan phases).

        Returns False when the path cannot be stat'd: an unreadable path is not
        evidence of absence, and failing open keeps a permissions quirk from
        reddening an otherwise good scan. Asked with ``probe_exists``, because
        Python 3.14's ``Path.exists()`` returns False there, which reads as
        absent (#1747).
        """
        if tool.output_file is None or tool.capture_stdout:
            return False
        try:
            return not probe_exists(tool.output_file)
        except OSError:
            return False

    @staticmethod
    def _empty_capture_despite_findings(
        tool: ToolDefinition, returncode: int, stdout: str | None
    ) -> bool:
        """Whether a capture_stdout tool claimed findings but emitted nothing.

        The mirror of ``_missing_declared_output``. That covers tools told where
        to write; this covers tools whose output the caller writes afterwards
        from ``result.stdout``:

            result.output_file.write_text(result.stdout or "", ...)

        The ``or ""`` turns lost output into a 0-byte file that *exists*, so
        every "was a file written?" check downstream answers yes.

        Emptiness alone cannot be the signal -- trufflehog on a repo with no
        secrets exits 0 and correctly emits nothing. The discriminator is the
        return code. Scanners use a non-zero *accepted* code to mean "I found
        something"; emitting nothing while saying so is self-contradictory, and
        is what a crash inside an accepted code looks like.

        Measured: checkov's broken Windows venv wrapper exits 1 with an empty
        stdout and a traceback on stderr. Because checkov declares
        ``ok_return_codes=(0, 1)`` -- 1 legitimately means "issues found" -- the
        crash was graded a success and written out as a 0-byte checkov.json in
        all 5 repos of a public-repo benchmark, while the scan exited 0.
        """
        if not tool.capture_stdout or tool.output_file is None:
            return False
        if returncode == 0:
            return False
        return not (stdout or "").strip()

    @staticmethod
    def _classify_failure(exc: Exception | None, returncode: int | None) -> str:
        """Classify a failure into a type for retry budget lookup."""
        if isinstance(exc, subprocess.TimeoutExpired):
            return "timeout"
        if isinstance(exc, FileNotFoundError):
            return "missing_tool"
        if isinstance(exc, (OSError, PermissionError)):
            return "system_error"
        if exc is not None:
            return "unknown"
        # Non-exception failure (bad return code)
        return "crash"

    def run_tool(self, tool: ToolDefinition) -> ToolResult:
        """Run one tool (`_run_tool`). An `exclusive` one first waits until no
        other run of it is running; then, inside a scan, every run waits for
        the scan's limits (`scan_limits`). Its duration and timeout count from
        when it starts, and Ctrl-C ends a wait: the run never starts."""
        lock = _exclusive(tool.name) if tool.exclusive else None
        if lock is not None:
            while not lock.acquire(timeout=0.25):
                if _STOP.is_set():
                    return self._interrupted(tool, 0, None)
        try:
            limits = _LIMITS
            if limits is not None and not limits.admit(tool.memory_mb):
                return self._interrupted(tool, 0, None)
            if self.progress_callback:
                try:
                    self.progress_callback(tool.name, "start", 0)
                except Exception:  # Acceptable: a display must not stop the scan
                    pass
            try:
                if tool.temp_dir is not None:
                    tool.temp_dir.mkdir(parents=True, exist_ok=True)
                try:
                    return self._run_tool(tool)
                finally:
                    if tool.temp_dir is not None:
                        _remove_tree(tool.temp_dir)
            finally:
                if limits is not None:
                    limits.release(tool.memory_mb)
        finally:
            if lock is not None:
                lock.release()

    def _run_tool(self, tool: ToolDefinition) -> ToolResult:
        """
        Run a single tool with timeout and typed retry support.

        Different failure types get different retry budgets:
        - timeout: max_attempts + timeout_retries (transient, worth retrying)
        - crash: max_attempts (bad exit code, may be transient)
        - missing_tool: 1 (never retry, tool won't appear)
        - system_error: max_attempts (OS/permission errors)

        Uses exponential backoff between retries, capped at backoff_max.

        Args:
            tool: Tool definition to execute

        Returns:
            ToolResult with execution status and metadata
        """
        start_time = time.perf_counter()
        rc = tool.retry_config
        attempt = 0
        last_error = ""
        # Paired with last_error: whichever failure ends the loop is the one
        # the returned ToolResult describes, so these must be reassigned at
        # every site that sets last_error -- not only at the timeout one.
        last_failure_was_timeout = False
        last_failure = ""
        last_returncode = -1
        # A crash's stderr says why; the scan loop reads it to decide whether a
        # run can be split per input (osv-scanner, Phase 4), and the failure
        # log prints its tail.
        last_stderr = ""

        # Track attempts per failure type
        attempts_by_type: dict[str, int] = {}

        # Scanners read arbitrary repository content, so their own stdio must be
        # UTF-8 or they crash on the first character their host codec cannot
        # represent. This is the mirror of the decode problem handled below: we
        # cannot patch a third-party tool, but we do choose the environment it
        # runs in.
        #
        # Measured on semgrep 1.161.0, a Python scanner that opengrep (a native
        # binary, which ignores this variable) replaced; checkov is the Python
        # scanner left that reads it. On OWASP/NodeGoat under a cp1252 host it
        # died with "'charmap' codec can't encode character U+202A"
        # (LEFT-TO-RIGHT EMBEDDING, present in the scanned source) and exited 2
        # - which it declared as "errors" and JMo accepted - so it wrote nothing
        # while looking fine. The codepoint is named rather than quoted here:
        # bandit B613 flags literal bidirectional control characters in source,
        # and it is right to (CVE-2021-42574, "Trojan Source").
        # With PYTHONUTF8=1 the identical command returns 186 KB and 42 results.
        #
        # setdefault, not assignment: an operator who deliberately pinned
        # PYTHONUTF8 keeps their value. Non-Python tools ignore the variable.
        child_env = os.environ.copy()
        child_env.setdefault("PYTHONUTF8", "1")

        # Some scanners shell out to other scanners, and JMo installs those into
        # ~/.jmo/bin - a directory nothing puts on PATH. `prowler iac` invokes
        # `trivy`; with trivy installed by JMo but absent from the child's PATH
        # it died with FileNotFoundError [WinError 2] from inside prowler and
        # wrote nothing. Adding trivy's directory to PATH produced 88 records
        # (13 FAIL) from the identical command.
        #
        # child_path joins with os.pathsep, not ":" - a hardcoded colon is what
        # corrupted the version probe's PATH on Windows, fusing the prepended
        # entries and the first real one into a single unusable element.
        jmo_bin = Path.home() / ".jmo" / "bin"
        if jmo_bin.is_dir():
            child_env["PATH"] = child_path([jmo_bin], child_env.get("PATH"))

        # A tool installed into an isolated venv must be run with that venv's
        # bin directory FIRST on PATH, because a pip console script resolves
        # its interpreter through PATH rather than through the venv it lives
        # in. `tool_manager._get_tool_version` already does this for the
        # version probe -- and that divergence is precisely why checkov
        # reported "OK" in `jmo tools check` while contributing zero findings
        # to every Windows scan since the isolated-venv install path shipped.
        #
        # Measured on Windows 11, checkov 3.3.16, identical argv:
        #   venv Scripts prepended -> rc 0, "3.3.16", 9.1s
        #   ~/.jmo/bin only        -> rc 1, ModuleNotFoundError, 0.5s
        # Linux control (WSL, same commit): 278s, 36 findings.
        #
        # Prepended AFTER jmo_bin so the venv wins: a tool's own venv is more
        # specific than the shared bin directory, and only one of them can
        # supply the interpreter the console script needs.
        venv_bin = get_isolated_venv_bin(tool.command[0]) if tool.command else None
        if venv_bin is not None:
            child_env["PATH"] = child_path([venv_bin], child_env.get("PATH"))
            # The venv must supply its own interpreter and site-packages. An
            # inherited PYTHONHOME/PYTHONPATH points the console script back at
            # the environment JMo isolated it away from, which is the failure
            # this whole code path exists to prevent.
            child_env.pop("PYTHONPATH", None)
            child_env.pop("PYTHONHOME", None)

        if tool.temp_dir is not None:
            # TMPDIR on Linux and macOS, TMP and TEMP on Windows.
            for name in ("TMPDIR", "TMP", "TEMP"):
                child_env[name] = str(tool.temp_dir)
        if tool.env:
            child_env.update(tool.env)

        while True:
            if _STOP.is_set():
                return self._interrupted(tool, attempt, start_time)
            attempt += 1

            try:
                result = _run_bounded(
                    tool.command,
                    env=child_env,
                    stdout=(
                        subprocess.PIPE if tool.capture_stdout else subprocess.DEVNULL
                    ),
                    stderr=subprocess.PIPE,
                    cwd=tool.cwd,
                    # NOT text=True. That decodes with the *parent's* locale
                    # codec under strict errors, and scanner output carries
                    # whatever bytes the scanned repo contains. On Windows the
                    # decode runs in subprocess._readerthread, where the
                    # exception cannot reach us -- it is printed and the capture
                    # is silently lost, so the tool looks successful and the
                    # caller writes a 0-byte output file. Scanners emit UTF-8
                    # regardless of host locale; "replace" keeps one bad byte
                    # from discarding an entire scan's findings.
                    encoding="utf-8",
                    errors="replace",
                    timeout=tool.timeout,
                )

                # Check if return code is acceptable
                if result.returncode in tool.ok_return_codes or (
                    tool.accepts is not None
                    and tool.accepts(result.returncode, result.stderr or "")
                ):
                    # An acceptable return code is necessary but NOT sufficient.
                    # A tool told exactly where to write (every capture_stdout=False
                    # site passes -o/--output/-out=) can exit acceptably and write
                    # nothing: it may crash after startup, or the code may itself
                    # mean "I did nothing" -- prowler's 3 is "no credentials".
                    # Reporting that as success is not recoverable downstream,
                    # because normalize_and_report globs for files that exist
                    # and so cannot see one that is absent.
                    # This is the only layer that knows what was expected.
                    if self._missing_declared_output(tool):
                        duration = time.perf_counter() - start_time
                        return ToolResult(
                            tool=tool.name,
                            status="no_output",
                            returncode=result.returncode,
                            stderr=result.stderr,
                            attempts=attempt,
                            duration=duration,
                            output_file=tool.output_file,
                            capture_stdout=tool.capture_stdout,
                            error_message=(
                                f"Exited {result.returncode} (an accepted code) but "
                                f"wrote no output to {tool.output_file}"
                            ),
                        )

                    if self._empty_capture_despite_findings(
                        tool, result.returncode, result.stdout
                    ):
                        duration = time.perf_counter() - start_time
                        return ToolResult(
                            tool=tool.name,
                            status="no_output",
                            returncode=result.returncode,
                            stderr=result.stderr,
                            attempts=attempt,
                            duration=duration,
                            output_file=tool.output_file,
                            capture_stdout=tool.capture_stdout,
                            error_message=(
                                f"{tool.name}: exited {result.returncode} (an accepted "
                                f"code meaning findings were produced) but emitted no "
                                f"output - its findings are MISSING from this scan"
                            ),
                        )

                    duration = time.perf_counter() - start_time
                    return ToolResult(
                        tool=tool.name,
                        status="success",
                        returncode=result.returncode,
                        stdout=result.stdout if tool.capture_stdout else "",
                        stderr=result.stderr,
                        attempts=attempt,
                        duration=duration,
                        output_file=tool.output_file,
                        capture_stdout=tool.capture_stdout,
                    )

                # Unacceptable return code -> classify as crash
                last_error = (
                    f"Return code {result.returncode} not in {tool.ok_return_codes}"
                )
                last_failure_was_timeout = False
                last_failure = "crash"
                last_returncode = result.returncode
                last_stderr = result.stderr or ""
                attempts_by_type["crash"] = attempts_by_type.get("crash", 0) + 1
                budget = rc.attempts_for_failure("crash")
                if attempts_by_type["crash"] < budget:
                    delay = rc.backoff_delay(attempts_by_type["crash"])
                    if delay > 0:
                        _STOP.wait(delay)  # Ctrl-C ends the backoff
                    continue
                break  # Budget exhausted

            except subprocess.TimeoutExpired:
                last_error = f"Timeout after {tool.timeout}s"
                last_failure_was_timeout = True
                last_failure = "timeout"
                last_returncode = -1
                last_stderr = ""
                attempts_by_type["timeout"] = attempts_by_type.get("timeout", 0) + 1
                budget = rc.attempts_for_failure("timeout")

                if self.progress_callback:
                    self.progress_callback(
                        tool.name,
                        (
                            "retrying"
                            if attempts_by_type["timeout"] < budget
                            else "timeout"
                        ),
                        0,
                        message=f"Timeout after {tool.timeout}s",
                        attempt=attempt,
                        max_attempts=budget,
                    )
                else:
                    logger.warning(
                        f"{tool.name} timed out after {tool.timeout}s "
                        f"(attempt {attempts_by_type['timeout']}/{budget})"
                    )

                if attempts_by_type["timeout"] < budget:
                    delay = rc.backoff_delay(attempts_by_type["timeout"])
                    if delay > 0:
                        _STOP.wait(delay)  # Ctrl-C ends the backoff
                    continue
                break  # Budget exhausted

            except FileNotFoundError:
                # Tool not found - never retry
                duration = time.perf_counter() - start_time
                return ToolResult(
                    tool=tool.name,
                    status="error",
                    returncode=-1,
                    attempts=attempt,
                    duration=duration,
                    output_file=tool.output_file,
                    capture_stdout=tool.capture_stdout,
                    error_message=f"Tool not found: {tool.command[0]}",
                    failure="missing_tool",
                )

            except (OSError, PermissionError) as e:
                last_error = str(e)
                last_failure_was_timeout = False
                last_failure = "system_error"
                last_returncode = -1
                last_stderr = ""
                attempts_by_type["system_error"] = (
                    attempts_by_type.get("system_error", 0) + 1
                )
                budget = rc.attempts_for_failure("system_error")
                logger.debug(f"{tool.name} execution failed: {e}")
                if attempts_by_type["system_error"] < budget:
                    delay = rc.backoff_delay(attempts_by_type["system_error"])
                    if delay > 0:
                        _STOP.wait(delay)  # Ctrl-C ends the backoff
                    continue
                break

            except Exception as e:  # Acceptable: tool invocation may fail unexpectedly — retry with budget
                last_error = str(e)
                last_failure_was_timeout = False
                last_failure = "unknown"
                last_returncode = -1
                last_stderr = ""
                attempts_by_type["unknown"] = attempts_by_type.get("unknown", 0) + 1
                budget = rc.attempts_for_failure("unknown")
                logger.error(
                    f"Unexpected error running {tool.name}: {e}", exc_info=True
                )
                if attempts_by_type["unknown"] < budget:
                    delay = rc.backoff_delay(attempts_by_type["unknown"])
                    if delay > 0:
                        _STOP.wait(delay)  # Ctrl-C ends the backoff
                    continue
                break

        # A run Ctrl-C killed failed because it was killed, not on its own.
        if _STOP.is_set():
            return self._interrupted(tool, attempt, start_time)
        # All retries exhausted for the last failure type
        duration = time.perf_counter() - start_time
        return ToolResult(
            tool=tool.name,
            status="retry_exhausted" if attempt > 1 else "error",
            returncode=last_returncode,
            attempts=attempt,
            duration=duration,
            output_file=tool.output_file,
            capture_stdout=tool.capture_stdout,
            stderr=last_stderr,
            error_message=last_error,
            timed_out=last_failure_was_timeout,
            failure=last_failure,
        )

    @staticmethod
    def _interrupted(
        tool: ToolDefinition, attempt: int, start_time: float | None
    ) -> ToolResult:
        """The result of a run Ctrl-C stopped, or kept from starting (no
        `start_time`: it never started)."""
        return ToolResult(
            tool=tool.name,
            status="error",
            returncode=-1,
            attempts=attempt,
            duration=0.0 if start_time is None else time.perf_counter() - start_time,
            output_file=tool.output_file,
            capture_stdout=tool.capture_stdout,
            error_message="stopped by Ctrl-C",
            failure="interrupted",
        )

    def run_all_parallel(self) -> list[ToolResult]:
        """
        Run all tools in parallel using ThreadPoolExecutor.

        Tools are executed concurrently up to max_workers limit.
        Each tool has independent timeout and retry logic.

        Returns:
            List of ToolResult objects (one per tool)
        """
        results: list[ToolResult] = []

        # Each run says "start" as it is admitted (`run_tool`), not here: a run
        # waiting on the scan's gate showed as running, its clock ticking.
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit all tool executions
            future_to_tool = {
                executor.submit(self.run_tool, tool): tool for tool in self.tools
            }

            # Collect results as they complete
            for future in as_completed(future_to_tool):
                try:
                    result = future.result()
                    results.append(result)

                    # Call progress callback on completion
                    if self.progress_callback:
                        try:
                            self.progress_callback(result.tool, result.status, 0)
                        except (
                            Exception
                        ):  # Acceptable: callback protection — must not crash scan flow
                            pass

                except ToolExecutionException as e:
                    # Tool execution raised our custom exception
                    tool = future_to_tool[future]
                    logger.error(f"Tool execution exception for {tool.name}: {e}")
                    error_result = ToolResult(
                        tool=tool.name,
                        status="error",
                        returncode=e.return_code,
                        attempts=1,
                        duration=0.0,
                        output_file=tool.output_file,
                        capture_stdout=tool.capture_stdout,
                        error_message=str(e),
                    )
                    results.append(error_result)

                    if self.progress_callback:
                        try:
                            self.progress_callback(tool.name, "error", 0)
                        except (
                            Exception
                        ):  # Acceptable: callback protection — must not crash scan flow
                            pass

                except Exception as e:  # Acceptable: future may raise any exception — graceful error handling
                    tool = future_to_tool[future]
                    logger.error(
                        f"Unexpected exception from future for {tool.name}: {e}",
                        exc_info=True,
                    )
                    error_result = ToolResult(
                        tool=tool.name,
                        status="error",
                        returncode=-1,
                        output_file=tool.output_file,
                        capture_stdout=tool.capture_stdout,
                        error_message=f"Unexpected error: {e}",
                    )
                    results.append(error_result)

                    if self.progress_callback:
                        try:
                            self.progress_callback(tool.name, "error", 0)
                        except (
                            Exception
                        ):  # Acceptable: callback protection — must not crash scan flow
                            pass

        return results

    def run_all_serial(self) -> list[ToolResult]:
        """
        Run all tools serially (one at a time).

        Useful for debugging or when parallel execution causes issues.

        Returns:
            List of ToolResult objects (one per tool)
        """
        return [self.run_tool(tool) for tool in self.tools]

    def get_summary(self, results: list[ToolResult]) -> dict[str, Any]:
        """
        Generate summary statistics from tool results.

        Args:
            results: List of tool results

        Returns:
            Dictionary with summary statistics
        """
        total = len(results)
        successes = sum(1 for r in results if r.is_success())
        failures = total - successes
        total_duration = sum(r.duration for r in results)

        return {
            "total_tools": total,
            "successful": successes,
            "failed": failures,
            "success_rate": (successes / total * 100) if total > 0 else 0,
            "total_duration": total_duration,
            "average_duration": (total_duration / total) if total > 0 else 0,
            "results_by_status": {
                status: sum(1 for r in results if r.status == status)
                for status in {r.status for r in results}
            },
        }


def run_tools(
    tools: list[ToolDefinition],
    max_workers: int = 4,
    parallel: bool = True,
) -> list[ToolResult]:
    """
    Convenience function to run tools with default ToolRunner.

    Args:
        tools: List of tool definitions
        max_workers: Maximum parallel workers (ignored if parallel=False)
        parallel: Whether to run tools in parallel (default: True)

    Returns:
        List of ToolResult objects
    """
    runner = ToolRunner(tools, max_workers=max_workers)
    return runner.run_all_parallel() if parallel else runner.run_all_serial()
