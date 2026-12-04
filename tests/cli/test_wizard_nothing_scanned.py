"""The wizard's summary after its scan, from the scan's own record (#1760).

`jmo wizard` runs the scan as a child process. In native mode outside Windows it
passes the child one handle, an anonymous temporary file, for what the run did
(`scripts/core/wizard_outcome.py`): `started`, `scanned`, `reporting` just
before the report writes any file, and `ended`, which `main()` notes last. Only
a complete record, with `started` and `ended`, decides anything, and it decides
one thing. Without `reporting` this run wrote no report, and the summary says so
without reading the results folder, whose `findings.json` would be an earlier
run's. With `reporting`, or without a complete record (a scan killed part-way, a
note that failed, Docker mode, Windows, or a `jmo` that does not write one), the
summary is the one printed before, by the same code.

These tests stand in for the child with a function that writes the record
through the real module, as `jmo` does, or writes something else, or runs
`jmo.main()` itself. The results folder starts with an earlier run's report of
6 findings. No test requires those 6 to be shown: each test of the summary from
before reads a `findings.json` that its own run wrote, or none.
"""

from __future__ import annotations

import errno
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from scripts.cli import jmo, wizard
from scripts.cli.wizard import execute_scan
from scripts.cli.wizard_flows.config_models import WizardConfig
from scripts.core import wizard_outcome
from tests.conftest import IS_WINDOWS
from tests.unit.test_wizard_outcome import _os_with

pytestmark = pytest.mark.skipif(
    IS_WINDOWS,
    reason="the wizard passes no handle on Windows (a nonempty pass_fds is POSIX only)",
)

_COLOUR = re.compile(r"\x1b\[[0-9;]*m")
# The pattern the acceptance journey reads the summary with: on one line.
_NOTHING_SCANNED = re.compile(r"nothing\b.*\bscanned", re.IGNORECASE)
VARIABLE = wizard_outcome.VARIABLE
TARGET = "project"
NATIVE = Path(__file__).parent.parent / "fixtures" / "samples" / "native"


class _Manager:
    """The ToolManager `execute_scan` asks how many tools ran; it probes none."""

    def get_tool_summary(self, tools):
        return SimpleNamespace(execution_ready=7)


def _write_findings(count: int) -> None:
    summaries = Path("results/summaries")
    summaries.mkdir(parents=True, exist_ok=True)
    findings = ", ".join(f'{{"id": "f{i}"}}' for i in range(count))
    (summaries / "findings.json").write_bytes(f'{{"findings": [{findings}]}}'.encode())


@pytest.fixture
def workdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[SimpleNamespace]:
    """A working folder whose results folder holds an earlier run's report of 6
    findings, and a temporary folder of its own, where the wizard makes its
    file whichever way it makes one. Each file object it opens there is kept in
    `opened`, with its number."""
    monkeypatch.chdir(tmp_path)
    _write_findings(6)
    temp = tmp_path / "temp"
    temp.mkdir()
    opened: list = []

    def in_temp(make, keep=False):
        def made(*args, **kwargs):
            thing = make(*args, **{**kwargs, "dir": temp})
            if keep:
                opened.append((thing, thing.fileno()))
            return thing

        return made

    # The wizard's own name for the module, never the shared module's attribute.
    monkeypatch.setattr(
        wizard,
        "tempfile",
        SimpleNamespace(
            TemporaryFile=in_temp(tempfile.TemporaryFile, keep=True),
            NamedTemporaryFile=in_temp(tempfile.NamedTemporaryFile, keep=True),
            mkstemp=in_temp(tempfile.mkstemp),
            mkdtemp=in_temp(tempfile.mkdtemp),
        ),
    )
    monkeypatch.delenv(VARIABLE, raising=False)
    yield SimpleNamespace(path=tmp_path, temp=temp, opened=opened)
    # The stand-in child ran in this process: forget the handle it took.
    monkeypatch.delenv(VARIABLE, raising=False)
    wizard_outcome.begin(False)


Child = Callable[[dict], "int | None"]


def _wizard(
    monkeypatch: pytest.MonkeyPatch,
    exit_code: int,
    child: Child | None = None,
    docker: bool = False,
    temp: Path | None = None,
    target: tuple[str, str] = ("repo", TARGET),
) -> dict:
    """Run `execute_scan` on `target` (a repository unless said otherwise) with
    `child(env)` in place of the scan process, which then exits `exit_code`, or
    the code `child` returns. Returns the command, what the child got, the
    entries of `temp` while it ran, and the wizard's own exit code."""
    seen: dict = {}

    def scan(command, **kwargs):
        seen["command"] = command
        env = kwargs["env"]
        seen["env"] = env
        seen["pass_fds"] = kwargs.get("pass_fds")
        if temp is not None:
            seen["temp while it ran"] = sorted(p.name for p in temp.iterdir())
        code = child(env) if child is not None else None
        return subprocess.CompletedProcess(command, exit_code if code is None else code)

    monkeypatch.setattr("scripts.cli.wizard.subprocess.run", scan)
    config = WizardConfig()
    config.use_docker = docker
    config.target.type = "repo"
    config.target.repo_mode, config.target.repo_path = target
    seen["code"] = execute_scan(config, yes=True, manager=_Manager())
    return seen


def _jmo(
    monkeypatch: pytest.MonkeyPatch, *facts: dict, then=None, end: bool = True
) -> Child:
    """This version of `jmo`: it takes the handle the variable names, notes each
    fact in turn, runs `then` (what else the run does), and notes `ended` last,
    as `main()` does. With `end` False it is killed before that note."""

    def child(env: dict) -> None:
        if VARIABLE in env:
            monkeypatch.setenv(VARIABLE, env[VARIABLE])
        wizard_outcome.begin()
        for fact in facts:
            wizard_outcome.note(**fact)
        if then is not None:
            then()
        if end:
            wizard_outcome.note(ended=True)

    return child


def _main(monkeypatch: pytest.MonkeyPatch, workdir, *argv: str) -> Child:
    """The real `jmo`, `jmo.main()` with `argv`, run in this process on the
    handle the wizard passes, with JSON output, the results folder `results`,
    and a home and history of the test's own. Keeps what the handle holds once
    `main()` is done in `workdir.record`; the scan exits with main()'s code."""
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: workdir.path))
    cfg = workdir.path / "jmo.yml"
    cfg.write_bytes(b"outputs:\n- json\n")
    common = ["--results-dir", "results", "--config", str(cfg)]
    common += ["--history-db", str(workdir.path / "history.db")]

    def child(env: dict) -> int:
        monkeypatch.setenv(VARIABLE, env[VARIABLE])
        with patch.object(sys, "argv", ["jmo", *argv, *common]):
            workdir.code = jmo.main()
        workdir.record = os.pread(int(env[VARIABLE]), 4096, 0)
        return workdir.code

    return child


def _four_findings(folder: Path) -> Path:
    """A repository where jmo-native finds 4 findings: two files of its
    fixture, a migration with 3 and Firestore rules with 1."""
    target = folder / "four"
    for name in ("supabase/migrations/20260101000000_init.sql", "firestore.rules"):
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(NATIVE / name, target / name)
    return target


def _summary(capsys: pytest.CaptureFixture[str]) -> str:
    text = _COLOUR.sub("", capsys.readouterr().out)
    return text[text.rfind("Summary\n") :]


WROTE = ({"scanned": True}, {"reporting": True})


# --- a record without `reporting`: this run's report never reached its writers -


@pytest.mark.parametrize("earlier", [True, False], ids=["earlier report", "none"])
def test_a_refused_target_says_nothing_was_scanned(
    workdir, monkeypatch, capsys, earlier
):
    """The row's case: acknowledged, never scanned, exit 2. The earlier run's
    findings are not shown."""
    if not earlier:
        shutil.rmtree(workdir.path / "results")
    seen = _wizard(monkeypatch, 2, _jmo(monkeypatch))
    summary = _summary(capsys)
    assert seen["code"] == 2
    assert _NOTHING_SCANNED.search(summary), summary
    assert "Nothing was scanned (code: 2) - no report was written" in summary
    assert "findings detected" not in summary


@pytest.mark.parametrize(
    "results,exit_code",
    [("lost", 2), ("kept", 1)],
    ids=["results folder lost", "earlier report kept"],
)
def test_a_scan_whose_report_never_reached_its_writers_says_so(
    workdir, monkeypatch, capsys, results, exit_code
):
    """The tools ran and wrote the metadata, then the report stopped before its
    first writer. Either the results folder went away and the report refused it
    with exit 2, which is not "nothing scanned", or the run stopped with 1 and
    the results folder still holds the earlier report, which is not this
    run's."""

    def lose() -> None:
        shutil.rmtree(workdir.path / "results")

    child = _jmo(
        monkeypatch, {"scanned": True}, then=lose if results == "lost" else None
    )
    _wizard(monkeypatch, exit_code, child)
    summary = _summary(capsys)
    assert f"Scan ran, but no report was written (code: {exit_code})" in summary
    assert not _NOTHING_SCANNED.search(summary), summary
    assert "findings detected" not in summary


@pytest.mark.parametrize("exit_code", [130, 1])
def test_a_scan_stopped_before_its_metadata_says_so(
    workdir, monkeypatch, capsys, exit_code
):
    """130: a scan interrupted on its own, which returns 130 to a wizard that
    keeps running. 1: a scan that raised under --allow-missing-tools. Neither
    wrote a report, and neither is a refused target."""
    seen = _wizard(monkeypatch, exit_code, _jmo(monkeypatch))
    summary = _summary(capsys)
    assert seen["code"] == exit_code
    assert f"Scan stopped (code: {exit_code}) - no report was written" in summary
    assert not _NOTHING_SCANNED.search(summary), summary
    assert "findings detected" not in summary


def test_reporting_other_than_true_is_not_reporting(workdir, monkeypatch, capsys):
    """Only `true` says that the report reached its writers."""
    facts = {"scanned": True, "reporting": "yes"}
    _wizard(monkeypatch, 0, _jmo(monkeypatch, facts))
    summary = _summary(capsys)
    assert "Scan ran, but no report was written (code: 0)" in summary
    assert "findings detected" not in summary


# --- a record without `ended`: it proves nothing -------------------------------


@pytest.mark.parametrize(
    "facts,exit_code",
    [((), 130), (({"scanned": True},), -9), (WROTE, -15)],
    ids=["started", "scanned", "reporting"],
)
def test_a_record_without_ended_gets_the_summary_from_before(
    workdir, monkeypatch, capsys, facts, exit_code
):
    """A scan killed before `main()` noted `ended`: SIGKILL, a SIGTERM nothing
    handles, or a second signal while its tools run, which ends it through
    os._exit(130). Whatever it noted before, the summary is the one a `jmo`
    writing no record gets, never a no-report line. This run wrote no
    findings.json, so nothing is counted."""
    shutil.rmtree(workdir.path / "results")
    _wizard(monkeypatch, exit_code, _jmo(monkeypatch, *facts, end=False))
    with_record = _summary(capsys)
    _wizard(monkeypatch, exit_code, lambda env: None)
    without_record = _summary(capsys)
    assert f"Scan completed with errors (code: {exit_code})" in with_record
    assert with_record == without_record
    assert "no report was written" not in with_record


@pytest.mark.parametrize(
    "failing,left",
    [
        ("reporting", b'{"started": true, "scanned": true}'),
        ("scanned", b'{"started": true}'),
    ],
    ids=["reporting", "scanned"],
)
@pytest.mark.parametrize("command", ["scan", "ci"])
def test_a_failed_note_left_in_the_file_proves_nothing(
    workdir, monkeypatch, capsys, command, failing, left
):
    """The review's first case, through `jmo.main()`. The report writes this
    run's 4 findings, but the note of `reporting` fails with EROFS, and so does
    emptying the file. The earlier part of the record stays, and no `ended`
    follows it, though a later write would work. So the wizard prints the
    summary from before, which counts this run's 4, and not "Scan ran, but no
    report was written". The same when it is the note of `scanned` that fails,
    which left "Nothing was scanned" or "Scan stopped" before."""
    target = _four_findings(workdir.path)
    erofs = OSError(errno.EROFS, "Read-only file system")

    def pwrite(fd: int, data: bytes, offset: int) -> int:
        if f'"{failing}"'.encode() in data and b'"ended"' not in data:
            raise erofs
        return os.pwrite(fd, data, offset)

    def ftruncate(fd: int, length: int) -> None:
        if length == 0:
            raise erofs
        os.ftruncate(fd, length)

    monkeypatch.setattr(
        wizard_outcome, "os", _os_with(pwrite=pwrite, ftruncate=ftruncate)
    )
    argv = (command, "--repo", str(target), "--tools", "jmo-native")
    child = _main(monkeypatch, workdir, *argv)
    seen = _wizard(monkeypatch, 0, child)
    findings_json = workdir.path / "results" / "summaries" / "findings.json"
    assert len(json.loads(findings_json.read_bytes())["findings"]) == 4
    assert workdir.record == left
    summary = _summary(capsys)
    assert "Scan completed - 4 findings detected" in summary
    assert "no report was written" not in summary
    assert seen["code"] == workdir.code


# --- `reporting`, or no usable record: the summary from before ----------------


@pytest.mark.parametrize(
    "count,exit_code,line",
    [
        (3, 0, "Scan completed - 3 findings detected"),
        (3, 1, "Scan completed - 3 findings detected"),
        (3, 2, "Scan completed - 3 findings detected"),
        (0, 0, "Scan completed - no findings"),
        (None, 1, "Scan completed with errors (code: 1)"),
        (None, 2, "Scan completed with errors (code: 2)"),
    ],
    ids=[
        "3 findings, exit 0",
        "3 findings, exit 1",
        "3 findings, exit 2",
        "no findings, exit 0",
        "no findings.json, exit 1",
        "no findings.json, exit 2",
    ],
)
def test_once_the_report_reached_its_writers_the_summary_is_the_one_from_before(
    workdir, monkeypatch, capsys, count, exit_code, line
):
    """The code of f2503bc0 reads the results folder, and this run's report
    wrote what is there: `count` findings, or no findings.json, as with JSON
    output off or a first writer that failed. The summary is the one that a
    `jmo` writing no record gets, line for line."""
    shutil.rmtree(workdir.path / "results")

    def report() -> None:
        if count is not None:
            _write_findings(count)

    _wizard(monkeypatch, exit_code, _jmo(monkeypatch, *WROTE, then=report))
    with_record = _summary(capsys)
    _wizard(monkeypatch, exit_code, lambda env: report())
    without_record = _summary(capsys)
    assert line in with_record
    assert with_record == without_record
    assert "no report was written" not in with_record


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json",
        b"[1]",
        b'{"started": false, "scanned": true, "ended": true}',
        b'{"scanned": true, "ended": true}',
        b'{"started": "yes", "scanned": true, "ended": true}',
        b'{"started": true, "scanned": true}',
        b'{"started": true, "scanned": true, "ended": false}',
        b'{"started": true, "scanned": true, "ended": "yes"}',
        b'{"started": true, "pad": "' + b"x" * 5000 + b'", "ended": true}',
    ],
    ids=[
        "untouched",
        "not json",
        "not an object",
        "started false",
        "no started",
        "started not true",
        "no ended",
        "ended false",
        "ended not true",
        "over 4 KiB",
    ],
)
def test_without_a_usable_record_the_summary_is_the_one_from_before(
    workdir, monkeypatch, capsys, content
):
    """An older `jmo` writes no record, a failed write empties it, and a scan
    killed part-way leaves no `ended`. A missing or unusable record proves
    nothing, so the summary counts the results folder, as f2503bc0 did; here
    this test's own run wrote it. Each of these fails for the one reason its
    id gives, and taken as a record would say that no report was written."""

    def child(env: dict) -> None:
        _write_findings(3)
        os.pwrite(int(env[VARIABLE]), content, 0)

    _wizard(monkeypatch, 0, child)
    summary = _summary(capsys)
    assert "Scan completed - 3 findings detected" in summary
    assert "no report was written" not in summary


# --- the handle: passed, read, closed; nothing to list; none in Docker mode ----


def test_the_handle_is_passed_and_read_back_and_closed(workdir, monkeypatch, capsys):
    """One handle, by number in the variable and in `pass_fds`; the record is
    read back through it, which only a record without `reporting` shows in the
    summary; and the handle is closed once the scan is over."""
    seen = _wizard(monkeypatch, 2, _jmo(monkeypatch))
    ((file, fd),) = workdir.opened
    assert seen["env"][VARIABLE] == str(fd)
    assert seen["pass_fds"] == (fd,)
    assert file.closed
    assert "Nothing was scanned (code: 2) - no report was written" in _summary(capsys)


def test_a_temporary_folder_given_as_the_target_gains_no_entry(workdir, monkeypatch):
    """TMPDIR holds a CI job's checkouts and is the target, a directory of
    repositories. Whichever way the wizard makes its file there, the folder
    holds the checkouts only while the scan runs."""
    for name in ("repo-a", "repo-b"):
        (workdir.temp / name / ".git").mkdir(parents=True)
    target = ("repos-dir", str(workdir.temp))
    child = _jmo(monkeypatch, *WROTE)
    seen = _wizard(monkeypatch, 0, child, temp=workdir.temp, target=target)
    assert seen["command"][seen["command"].index("--repos-dir") + 1] == target[1]
    assert seen["temp while it ran"] == ["repo-a", "repo-b"]
    assert sorted(p.name for p in workdir.temp.iterdir()) == ["repo-a", "repo-b"]


def test_the_handle_is_closed_when_the_scan_cannot_start(workdir, monkeypatch):
    """`jmo` not found: the wizard returns 1, and still closes its handle."""

    def missing(env: dict) -> None:
        raise FileNotFoundError("jmo")

    seen = _wizard(monkeypatch, 0, missing)
    assert seen["code"] == 1
    ((file, _),) = workdir.opened
    assert file.closed


EIO = OSError(errno.EIO, "Input/output error")


class _Channel:
    """The wizard's file on a disk that fails `failing` (seek, read or close)
    with EIO. A close that fails closes the file first, as close(2) does."""

    def __init__(self, file, failing: str) -> None:
        self.file = file
        self.failing = failing

    def fileno(self) -> int:
        return self.file.fileno()

    def seek(self, *args):
        if self.failing == "seek":
            raise EIO
        return self.file.seek(*args)

    def read(self, *args):
        if self.failing == "read":
            raise EIO
        return self.file.read(*args)

    def close(self) -> None:
        self.file.close()
        if self.failing == "close":
            raise EIO


def _channels(monkeypatch: pytest.MonkeyPatch, workdir, failing: str) -> list:
    made: list[_Channel] = []

    def make(*args, **kwargs) -> _Channel:
        file = tempfile.TemporaryFile(dir=workdir.temp)  # noqa: SIM115 - the wizard closes it
        made.append(_Channel(file, failing))
        return made[-1]

    monkeypatch.setattr(wizard, "tempfile", SimpleNamespace(TemporaryFile=make))
    return made


def test_an_error_closing_the_channel_leaves_the_scans_exit_code(
    workdir, monkeypatch, capsys
):
    """The review's second case: EIO from closing the channel, once the summary
    has printed the scan's code. The wizard still returns that code, 2, not the
    1 that run_wizard makes of an error that escapes, and the file is closed."""
    made = _channels(monkeypatch, workdir, "close")
    seen = _wizard(monkeypatch, 2, _jmo(monkeypatch))
    assert seen["code"] == 2
    assert [channel.file.closed for channel in made] == [True]
    assert "Nothing was scanned (code: 2) - no report was written" in _summary(capsys)


@pytest.mark.parametrize("failing", ["seek", "read"])
def test_a_channel_that_cannot_be_read_back_proves_nothing(
    workdir, monkeypatch, capsys, failing
):
    """EIO when the wizard reads the record back: no record, so the summary
    from before, from this run's findings.json, and the scan's own code. The
    record there would have said that no report was written."""

    def run(env: dict) -> None:
        _write_findings(3)
        _jmo(monkeypatch, {"scanned": True})(env)

    made = _channels(monkeypatch, workdir, failing)
    seen = _wizard(monkeypatch, 1, run)
    summary = _summary(capsys)
    assert seen["code"] == 1
    assert "Scan completed - 3 findings detected" in summary
    assert "no report was written" not in summary
    assert [channel.file.closed for channel in made] == [True]


class _LowFile:
    """What `TemporaryFile` returns when one of the wizard's standard streams is
    closed: a file with that stream's number, whose close may fail."""

    def __init__(self, number: int, error: OSError | None) -> None:
        self.number = number
        self.error = error
        self.closed = False

    def fileno(self) -> int:
        return self.number

    def close(self) -> None:
        self.closed = True
        if self.error is not None:
            raise self.error


@pytest.mark.parametrize("close", ["closes", "EIO"])
@pytest.mark.parametrize("number", [0, 1, 2])
def test_a_file_with_a_standard_streams_number_is_closed_and_not_passed(
    workdir, monkeypatch, capsys, number, close
):
    """A batch job started the wizard with that stream closed. The scan would
    take the number as its own stream, and begin() refuses it, so the wizard
    makes no channel, closes the file, runs the scan, returns its code, and
    prints the summary from before, even when the close fails with EIO."""
    made: list[_LowFile] = []

    def low(*args, **kwargs) -> _LowFile:
        made.append(_LowFile(number, EIO if close == "EIO" else None))
        return made[-1]

    monkeypatch.setattr(wizard, "tempfile", SimpleNamespace(TemporaryFile=low))
    seen = _wizard(monkeypatch, 0, lambda env: _write_findings(3))
    assert seen["code"] == 0
    assert VARIABLE not in seen["env"]
    assert seen["pass_fds"] == ()
    assert [file.closed for file in made] == [True]
    assert "Scan completed - 3 findings detected" in _summary(capsys)


def test_docker_mode_opens_no_handle_passes_no_variable_and_reads_nothing(
    workdir, monkeypatch, capsys
):
    """Docker mode is the code of f2503bc0. The wizard opens nothing, passes
    no variable or handle; the summary counts what the container's run wrote."""

    def refuse(*args, **kwargs):
        raise AssertionError("Docker mode must not do this")

    monkeypatch.setattr(wizard, "tempfile", SimpleNamespace(TemporaryFile=refuse))
    seen = _wizard(monkeypatch, 0, lambda env: _write_findings(2), docker=True)
    assert VARIABLE not in seen["env"]
    assert seen["pass_fds"] == ()
    assert "Scan completed - 2 findings detected" in _summary(capsys)


def test_with_the_platform_value_of_windows_no_handle_is_made(
    workdir, monkeypatch, capsys
):
    """`pass_fds` is POSIX only, so on Windows the wizard makes no handle and
    prints the summary from before, as in Docker mode. This runs on POSIX with
    the wizard's own `sys` replaced by one whose platform is `win32`: it checks
    that branch, not Windows."""

    def refuse(*args, **kwargs):
        raise AssertionError("no handle on Windows")

    monkeypatch.setattr(wizard, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(wizard, "tempfile", SimpleNamespace(TemporaryFile=refuse))
    seen = _wizard(monkeypatch, 0, lambda env: _write_findings(2))
    assert VARIABLE not in seen["env"]
    assert seen["pass_fds"] == ()
    assert "Scan completed - 2 findings detected" in _summary(capsys)


def test_without_a_handle_the_scan_runs_without_the_variable(
    workdir, monkeypatch, capsys
):
    """Making the channel never stops a scan. A variable already in the
    wizard's own environment is not passed on."""

    def no_file(*args, **kwargs):
        raise OSError("no space left")

    monkeypatch.setattr(wizard, "tempfile", SimpleNamespace(TemporaryFile=no_file))
    monkeypatch.setenv(VARIABLE, "7")
    seen = _wizard(monkeypatch, 0, lambda env: _write_findings(3))
    assert seen["code"] == 0
    assert VARIABLE not in seen["env"]
    assert seen["pass_fds"] == ()
    assert "Scan completed - 3 findings detected" in _summary(capsys)
