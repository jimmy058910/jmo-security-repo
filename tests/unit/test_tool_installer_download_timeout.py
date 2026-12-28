"""A tool download that runs out of time is tried again (#1909).

`ToolInstaller._download` tried a download again when its program ended with an error.
An attempt that ran out of time raised `TimeoutExpired`, which nothing in the loop
caught, so one stalled transfer ended the install without a second try. It is now a
failed attempt like any other, and the user reads that the last one timed out.

Nothing here uses a network or a real `curl`. The download command and `run_program` are
stand-ins, but for one test that starts this Python. The wait between two attempts is
recorded and not waited for: the installer's own name `time` is replaced, and not
`time.sleep`, which every other thread uses too.
"""

from __future__ import annotations

import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from scripts.cli import tool_installer
from scripts.cli.installers.models import InstallResult
from scripts.cli.tool_installer import ToolInstaller
from scripts.core import tool_utils
from scripts.core.install_config import (
    CHECKSUM_URLS,
    DOWNLOAD_ATTEMPTS,
    DOWNLOAD_RETRY_DELAY_SECONDS,
)
from scripts.core.tool_registry import ToolRegistry

URL = "https://host.invalid/file"
PART, WHOLE = b"the first half", b"the first half and the second"
LATE = None  # how an attempt ends that runs out of time; any other has an exit code
TIMED_OUT = "the last of 4 attempts timed out after {} seconds"

Steps = list[tuple[str, int]]


def _every_attempt(timeout: int) -> Steps:
    """The steps of a download that fails every time: a wait between each two."""
    attempt, wait = ("attempt", timeout), ("wait", DOWNLOAD_RETRY_DELAY_SECONDS)
    return [attempt, wait] * (DOWNLOAD_ATTEMPTS - 1) + [attempt]


@pytest.fixture
def steps(monkeypatch: pytest.MonkeyPatch) -> Steps:
    """Each wait of a download and, with `program`, each attempt, in their order."""
    steps: Steps = []
    own_time = SimpleNamespace(
        time=time.time, sleep=lambda seconds: steps.append(("wait", seconds))
    )
    monkeypatch.setattr(tool_installer, "time", own_time)
    return steps


class _Program:
    """In the place of the download program. `ends` is how its attempts end, one after
    another, and the last of them is how all further ones do."""

    def __init__(self, steps: Steps) -> None:
        self.steps = steps
        self.ends: list[int | None] = [LATE]
        self.commands: list[list[str]] = []

    def run(
        self, command: list[str], *, timeout: int, **_options: object
    ) -> subprocess.CompletedProcess[str]:
        self.steps.append(("attempt", timeout))
        self.commands.append(command.copy())
        end = self.ends.pop(0) if len(self.ends) > 1 else self.ends[0]
        Path(command[2]).write_bytes(WHOLE if end == 0 else PART)
        if end is LATE:
            raise subprocess.TimeoutExpired(command, timeout)
        said = f"curl: ({end}) it failed" if end else ""
        return subprocess.CompletedProcess(command, end, "", said)


@pytest.fixture
def program(steps: Steps, monkeypatch: pytest.MonkeyPatch) -> _Program:
    program = _Program(steps)
    monkeypatch.setattr(tool_installer, "run_program", program.run)
    return program


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The user's home, with an earlier install of each tool that is tried here."""
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    for name in ("bin/osv-scanner", "bin/zap/zap-2.0.0.jar", "yara-rules/old.yar"):
        file = home / ".jmo" / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(b"installed before")
    return home


@pytest.fixture
def installer(home: Path, monkeypatch: pytest.MonkeyPatch) -> ToolInstaller:
    installer = ToolInstaller(manager=MagicMock())
    installer.platform = "linux"
    monkeypatch.setattr(installer, "_get_arch", lambda: "x86_64")
    monkeypatch.setattr(tool_utils, "_is_windows", lambda: False)
    monkeypatch.setattr(
        installer, "_get_download_command", lambda url, out: ["curl", "-o", out, url]
    )
    return installer


def _files(folder: Path) -> dict[str, bytes]:
    return {
        p.relative_to(folder).as_posix(): p.read_bytes()
        for p in folder.rglob("*")
        if p.is_file()
    }


# --- The attempts of one download --------------------------------------------


def test_an_attempt_that_times_out_is_tried_again(installer, program, tmp_path):
    program.ends = [LATE, 0]

    result = installer._download(URL, tmp_path / "file")

    assert result.returncode == 0
    assert program.steps == [("attempt", 300), ("wait", 5), ("attempt", 300)]
    # The whole file is asked for again, and is there in the place of the half.
    assert program.commands[0] == program.commands[1]
    assert (tmp_path / "file").read_bytes() == WHOLE


@pytest.mark.parametrize(
    ("given", "seconds"), [({}, 300), ({"timeout": 600}, 600)], ids=["default", "600"]
)
def test_a_download_that_always_times_out_fails_and_says_so(
    installer, program, tmp_path, given, seconds
):
    result = installer._download(URL, tmp_path / "file", **given)

    assert (result.returncode, result.stdout) == (124, "")
    assert result.stderr == TIMED_OUT.format(seconds)
    assert program.steps == _every_attempt(seconds)


@pytest.mark.parametrize(
    ("ends", "code", "said"),
    [
        ([LATE, 56, LATE, 56], 56, "curl: (56) it failed"),
        ([56, LATE, 56, LATE], 124, TIMED_OUT.format(300)),
    ],
    ids=["another-failure-last", "a-timeout-last"],
)
def test_timeouts_and_other_failures_share_the_attempts(
    installer, program, tmp_path, ends, code, said
):
    program.ends = [*ends, 0]  # a fifth attempt would succeed

    result = installer._download(URL, tmp_path / "file")

    assert (result.returncode, result.stderr) == (code, said)
    assert program.steps == _every_attempt(300)


def test_a_real_program_that_hangs_is_stopped_each_time(
    installer, steps, tmp_path, monkeypatch
):
    hangs = [sys.executable, "-c", "import time; time.sleep(10)"]
    monkeypatch.setattr(installer, "_get_download_command", lambda _url, _out: hangs)

    result = installer._download(URL, tmp_path / "file", timeout=1)

    assert (result.returncode, result.stderr) == (124, TIMED_OUT.format(1))
    assert steps == [("wait", 5)] * 3


# --- What the user reads, and what is installed then --------------------------


@pytest.mark.parametrize("version", ["2.0.0", "404.0.3"])
def test_a_release_binary_that_always_times_out(installer, program, home, version):
    """`_install_binary` looks for "404" in what the download said. The address of the
    second version has it, and so has the text of `TimeoutExpired`, which names the
    command."""
    before = _files(home)
    tool = replace(ToolRegistry().get_tool("osv-scanner"), version=version)

    result = installer._install_binary("osv-scanner", tool, 0.0)

    assert not result.success
    assert result.message == f"Download failed: {TIMED_OUT.format(300)}"
    assert version in program.commands[0][-1]
    assert _files(home) == before


def test_a_zap_that_always_times_out(installer, program, home):
    before = _files(home)

    result = installer._install_extract_app("zap", ToolRegistry().get_tool("zap"), 0.0)

    assert not result.success
    assert result.message == (
        f"Download failed: {TIMED_OUT.format(600)}. "
        f"The ZAP at {home / '.jmo' / 'bin' / 'zap'} is version 2.0.0."
    )
    assert program.steps == _every_attempt(600)
    assert _files(home) == before


def test_yara_rules_that_always_time_out(installer, program, home):
    before = _files(home)
    engine = InstallResult(tool_name="yara-x", success=True, method="dependency")

    result = installer._install_yara_rules(engine)

    assert not result.success
    assert result.message == (
        "engine installed, but its rules did not: download failed: "
        f"{TIMED_OUT.format(300)}. yara-x cannot detect anything without them. Retry, "
        "or point per_tool.yara-x.rules_path in jmo.yml at your own rule set."
    )
    assert _files(home) == before


@pytest.mark.parametrize(
    ("end", "added"),
    [(LATE, f": {TIMED_OUT.format(300)}"), (22, "")],
    ids=["timed-out", "another-failure"],
)
def test_a_checksum_file_that_does_not_come(installer, program, home, end, added):
    """Its asset came. Only a timeout is added to the message."""
    program.ends = [0, end]
    before = _files(home)
    tool = ToolRegistry().get_tool("osv-scanner")

    result = installer._install_binary("osv-scanner", tool, 0.0)

    url = CHECKSUM_URLS["osv-scanner"].format(
        version=tool.version, asset="osv-scanner_linux_amd64"
    )
    assert not result.success
    assert result.message == (
        f"could not fetch the release's checksum file {url}{added}. "
        "Nothing was installed."
    )
    assert program.steps == [("attempt", 300), *_every_attempt(300)]
    assert _files(home) == before
