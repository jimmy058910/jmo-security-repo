"""Run one command with a time limit, and leave nothing of it running.

A command stays in the gate's own process group, so a caller that kills the
gate's group kills everything under it. A time limit therefore cannot use the
group, and kills the command's descendants one by one instead. Windows has no
such groups, and there `taskkill` ends the whole tree.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

WINDOWS = os.name == "nt"
# What a Windows program needs to start at all. None of them is a setting.
SYSTEM = (
    (
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "PROGRAMDATA",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
    )
    if WINDOWS
    else ()
)
# What a command may inherit. Everything else is dropped: PYTHONUTF8 and
# PYTHONPATH change what Python does, GIT_* redirects git, PYTEST_ADDOPTS
# changes what runs, and JMO_*, OPA_* and GH_TOKEN change what JMo does.
NETWORK = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)
CALLER = (
    "HOME",
    "PATH",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "UV_CACHE_DIR",
    "UV_PYTHON_INSTALL_DIR",
    *NETWORK,
    *SYSTEM,
    *(("USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP") if WINDOWS else ()),
)


def sh_command(script: Path) -> list[str]:
    """How to start a shell script. Windows cannot start one itself, so there
    it goes to the `sh` that comes with Git for Windows."""
    if not WINDOWS:
        return [str(script)]
    return [shutil.which("sh") or "sh", script.as_posix()]


def inherited(names: Sequence[str]) -> dict[str, str]:
    return {name: os.environ[name] for name in names if name in os.environ}


@dataclass(frozen=True)
class Command:
    argv: tuple[str, ...]
    cwd: str
    exit_code: int | None  # None: it timed out or never started
    stdout: str
    stderr: str
    timed_out: bool = False


def _descendants(pid: int) -> list[int]:
    """Every process below `pid`, read from /proc (none where there is no /proc)."""
    children: dict[int, list[int]] = {}
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            text = stat.read_text(encoding="utf-8", errors="replace")
        except OSError:  # it ended while this looked
            continue
        # "pid (name) state ppid ...", and the name may hold spaces and brackets.
        parent = int(text.rpartition(")")[2].split()[1])
        children.setdefault(parent, []).append(int(stat.parent.name))
    found: list[int] = []
    queue = [pid]
    while queue:
        below = children.get(queue.pop(), [])
        found += below
        queue += below
    return found


def _stop(proc: subprocess.Popen[bytes]) -> None:
    if WINDOWS:
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=30,
            )
    below = _descendants(proc.pid)
    proc.kill()
    for pid in below:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGKILL)
    proc.wait(timeout=30)


def run(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout: float,
    scratch: Path,
) -> Command:
    """Output goes to files, not pipes: a process left holding a pipe open
    would block the read for good."""
    with (
        tempfile.TemporaryFile(dir=scratch) as out,
        tempfile.TemporaryFile(dir=scratch) as err,
    ):

        def done(
            code: int | None, *, note: str = "", timed_out: bool = False
        ) -> Command:
            texts = []
            for stream in (out, err):
                stream.seek(0)
                texts.append(stream.read().decode("utf-8", "replace"))
            return Command(
                tuple(argv), str(cwd), code, texts[0], texts[1] + note, timed_out
            )

        # Windows looks a program up on the gate's own PATH, not on this one.
        program = (
            shutil.which(argv[0], path=env.get("PATH")) if WINDOWS else None
        ) or argv[0]
        try:
            proc = subprocess.Popen(
                [program, *argv[1:]],
                cwd=cwd,
                env=dict(env),
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
            )
        except OSError as exc:
            return done(None, note=f"could not start: {type(exc).__name__}\n")
        try:
            return done(proc.wait(timeout=timeout))
        except subprocess.TimeoutExpired:
            _stop(proc)
            return done(None, note="stopped at its time limit\n", timed_out=True)
        finally:
            if proc.returncode is None:  # interrupted while it ran
                _stop(proc)
