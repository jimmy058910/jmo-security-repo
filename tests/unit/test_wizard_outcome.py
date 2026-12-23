"""The record a scan keeps for the `jmo wizard` that started it (#1760).

The wizard passes the scan one open handle, an anonymous temporary file, and
puts its number in `JMO_WIZARD_OUTCOME_FILE`. `scripts/core/wizard_outcome.py`
takes the handle and writes what the run did: `started`; `scanned` once this
run's metadata is written; `reporting` just before the report writes any file;
and `ended`, which `main()` notes last, however the command ends. The wizard
trusts only a record with `ended`, and decides one thing from it, whether this
run's report reached its writers. So each fact must be written exactly when it
is true, `ended` must never follow a note that failed, and a value of the
variable that is not the wizard's handle must be left alone.
"""

from __future__ import annotations

import errno
import io
import json
import os
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import IO
from unittest.mock import patch

import pytest
import yaml

from scripts.cli import jmo, report_orchestrator, wizard
from scripts.core import wizard_outcome
from tests.conftest import IS_WINDOWS, needs_permissions, path_mode
from tests.unit.test_native_checks import FIXTURE, _readme_expected_triples

pytestmark = pytest.mark.skipif(
    IS_WINDOWS,
    reason="the wizard passes no handle on Windows (a nonempty pass_fds is POSIX only)",
)

VARIABLE = wizard_outcome.VARIABLE


@pytest.fixture(autouse=True)
def no_variable(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """No variable, as for a process the wizard did not start. Afterwards a
    begin() without it, so that no later test in this process writes through a
    handle this one has closed."""
    monkeypatch.delenv(VARIABLE, raising=False)
    yield
    monkeypatch.delenv(VARIABLE, raising=False)
    wizard_outcome.begin(False)


@pytest.fixture
def handle(tmp_path: Path) -> Iterator[IO[bytes]]:
    """An anonymous temporary file, open for reading and writing, as the wizard
    makes it, and inheritable, as `pass_fds` leaves it in the child."""
    with tempfile.TemporaryFile(dir=tmp_path) as file:
        os.set_inheritable(file.fileno(), True)
        yield file


def _content(fd: int) -> bytes:
    return os.pread(fd, 1 << 16, 0)


def _record(fd: int) -> object:
    return json.loads(_content(fd))


# --- the module ----------------------------------------------------------------


def test_the_wizards_handle_is_acknowledged_and_kept_from_the_scans_tools(
    handle, monkeypatch
):
    """The variable leaves the environment and the handle stops being
    inheritable, so no tool the scan starts can write to the wizard's file."""
    monkeypatch.setenv(VARIABLE, str(handle.fileno()))
    wizard_outcome.begin()
    assert VARIABLE not in os.environ
    assert os.get_inheritable(handle.fileno()) is False
    assert _record(handle.fileno()) == {"started": True}


def test_each_note_writes_the_whole_record_from_the_start(handle, monkeypatch):
    """Every fact is added, and each write replaces the file from offset 0,
    wherever the shared offset stands and however long the last record was."""
    fd = handle.fileno()
    monkeypatch.setenv(VARIABLE, str(fd))
    wizard_outcome.begin()
    os.lseek(fd, 40, os.SEEK_SET)  # the offset is shared with the wizard
    wizard_outcome.note(scanned=True)
    assert _content(fd) == b'{"started": true, "scanned": true}'
    wizard_outcome.note(reporting="a longer value than true")
    wizard_outcome.note(reporting=True)  # a shorter record than the last
    assert _content(fd) == b'{"started": true, "scanned": true, "reporting": true}'


def _stray(kind: str, tmp_path: Path) -> tuple[str, list[int]]:
    """A value of the variable that is not the wizard's handle, and the open
    handles to close afterwards, the one it names first. Each file but the
    named one has no name left, as the wizard's has none, so that it is left
    alone for the reason its name gives."""
    if kind == "not a number":
        return "abc", []
    if kind in ("stdout", "stderr"):
        return ("1" if kind == "stdout" else "2"), []
    if kind in ("past a C int", "far past it"):
        return ("2147483648" if kind == "past a C int" else str(10**30)), []
    if kind == "closed":
        fd = os.open(tmp_path / "closed", os.O_RDWR | os.O_CREAT)
        os.close(fd)
        return str(fd), []
    path = tmp_path / kind.replace(" ", "-")
    extra = []
    if kind == "pipe":
        read, fd = os.pipe()
        os.close(read)
    elif kind == "FIFO":  # empty, writable, no name left, but not a regular file
        os.mkfifo(path)
        extra = [os.open(path, os.O_RDONLY | os.O_NONBLOCK)]
        fd = os.open(path, os.O_WRONLY)
    elif kind == "content":
        fd = os.open(path, os.O_RDWR | os.O_CREAT)
        os.write(fd, b"keep")
    elif kind == "read only":
        path.touch()
        fd = os.open(path, os.O_RDONLY)
    else:  # a named file: empty and writable, a log for one
        fd = os.open(path, os.O_RDWR | os.O_CREAT)
    if kind != "named" and path.exists():
        path.unlink()
    os.set_inheritable(fd, True)
    return str(fd), [fd, *extra]


STRAYS = [
    "not a number",
    "stdout",
    "stderr",
    "past a C int",
    "far past it",
    "closed",
    "pipe",
    "FIFO",
    "content",
    "read only",
    "named",
]


@pytest.mark.parametrize("kind", STRAYS)
def test_anything_but_an_open_empty_writable_file_with_no_name_is_left_alone(
    tmp_path, monkeypatch, capfd, kind
):
    """A value the wizard did not set: nothing raises, nothing is written, an
    open handle keeps its content and stays inheritable, and the variable still
    leaves the environment."""
    value, fds = _stray(kind, tmp_path)
    fd = fds[0] if fds else None
    if kind in ("named", "content", "read only"):
        assert os.fstat(fd).st_nlink == (1 if kind == "named" else 0)
    before = _content(fd) if kind in ("named", "content", "read only") else None
    monkeypatch.setenv(VARIABLE, value)
    try:
        wizard_outcome.begin()
        wizard_outcome.note(scanned=True, reporting=True, ended=True)
        assert VARIABLE not in os.environ
        if fd is not None:
            assert os.get_inheritable(fd) is True
            if before is not None:
                assert _content(fd) == before
    finally:
        for each in fds:
            os.close(each)
    captured = capfd.readouterr()
    assert "started" not in captured.out + captured.err


def test_a_second_begin_without_the_variable_writes_no_more(handle, monkeypatch):
    """Without the variable nothing is written, even after an earlier begin()
    in the same process took a handle."""
    monkeypatch.setenv(VARIABLE, str(handle.fileno()))
    wizard_outcome.begin()
    wizard_outcome.begin()
    wizard_outcome.note(reporting=True)
    assert _record(handle.fileno()) == {"started": True}


def test_with_the_platform_value_of_windows_no_handle_is_taken(handle, monkeypatch):
    """The wizard passes none on Windows, so a number in the variable is not one
    there. This runs on POSIX with the module's own `sys` replaced by one whose
    platform is `win32`: it checks that branch, not Windows."""
    monkeypatch.setattr(wizard_outcome, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setenv(VARIABLE, str(handle.fileno()))
    wizard_outcome.begin()
    wizard_outcome.note(reporting=True)
    assert VARIABLE not in os.environ
    assert _content(handle.fileno()) == b""
    assert os.get_inheritable(handle.fileno()) is True


def _os_with(**replaced: object) -> SimpleNamespace:
    """The module's own name for `os`, with some functions replaced."""
    names = {name: getattr(os, name) for name in dir(os) if not name.startswith("_")}
    return SimpleNamespace(**{**names, **replaced})


@pytest.mark.parametrize(
    "failure", ["disk full", "written in part", "not JSON", "truncation fails"]
)
def test_a_failed_write_empties_the_file_and_raises_nothing(
    handle, monkeypatch, failure
):
    """The wizard then finds no record, never an old or half-written one, and
    no later fact is written, though a later write would work."""
    fd = handle.fileno()
    monkeypatch.setenv(VARIABLE, str(fd))
    wizard_outcome.begin()
    assert _record(fd) == {"started": True}
    if failure == "not JSON":
        wizard_outcome.note(scanned=object())
    else:

        def full(fd: int, data: bytes, offset: int) -> int:
            raise OSError(28, "No space left on device")

        def in_part(fd: int, data: bytes, offset: int) -> int:
            return os.pwrite(fd, data[:5], offset)

        def no_truncation(fd: int, size: int) -> None:
            if size:  # after the whole record is written; emptying works
                raise OSError(errno.EIO, "Input/output error")
            os.ftruncate(fd, size)

        broken = {
            "disk full": {"pwrite": full},
            "written in part": {"pwrite": in_part},
            "truncation fails": {"ftruncate": no_truncation},
        }[failure]
        monkeypatch.setattr(wizard_outcome, "os", _os_with(**broken))
        wizard_outcome.note(scanned=True)
        monkeypatch.setattr(wizard_outcome, "os", os)
    assert _content(fd) == b""
    wizard_outcome.note(reporting=True)  # after the fact that could not be written
    assert _content(fd) == b""


def test_a_failed_first_write_leaves_the_file_empty(handle, monkeypatch):
    """The note of `started` itself fails: the file stays empty, and nothing
    more is written, `ended` included."""

    def full(fd: int, data: bytes, offset: int) -> int:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(wizard_outcome, "os", _os_with(pwrite=full))
    monkeypatch.setenv(VARIABLE, str(handle.fileno()))
    wizard_outcome.begin()
    monkeypatch.setattr(wizard_outcome, "os", os)
    wizard_outcome.note(scanned=True, reporting=True, ended=True)
    assert _content(handle.fileno()) == b""


def test_a_handle_that_cannot_be_kept_from_the_tools_is_not_taken(handle, monkeypatch):
    """When the handle cannot be made one that no tool inherits, begin() leaves
    it: nothing is written, so the wizard finds no record."""

    def refuse(fd: int, inheritable: bool) -> None:
        raise OSError(errno.EBADF, "Bad file descriptor")

    monkeypatch.setattr(wizard_outcome, "os", _os_with(set_inheritable=refuse))
    monkeypatch.setenv(VARIABLE, str(handle.fileno()))
    wizard_outcome.begin()
    wizard_outcome.note(scanned=True, reporting=True, ended=True)
    assert VARIABLE not in os.environ
    assert _content(handle.fileno()) == b""


def _final_note(fd: int, monkeypatch, before: tuple, length: int | None) -> bytes:
    """A run on the handle that notes `before`, then `ended`, which is written
    `length` bytes long (whole when None, with the truncation after it failing)
    while emptying the file fails with EROFS. Returns what the file holds."""
    erofs = OSError(errno.EROFS, "Read-only file system")

    def pwrite(fd: int, data: bytes, offset: int) -> int:
        if b'"ended"' in data and length is not None:
            data = data[:length]
        return os.pwrite(fd, data, offset)

    def ftruncate(fd: int, size: int) -> None:
        if size == 0 or length is None:
            raise erofs
        os.ftruncate(fd, size)

    os.ftruncate(fd, 0)
    monkeypatch.setenv(VARIABLE, str(fd))
    wizard_outcome.begin()
    for fact in before:
        wizard_outcome.note(**fact)
    monkeypatch.setattr(
        wizard_outcome, "os", _os_with(pwrite=pwrite, ftruncate=ftruncate)
    )
    wizard_outcome.note(ended=True)
    monkeypatch.setattr(wizard_outcome, "os", os)
    return _content(fd)


@pytest.mark.parametrize(
    "before",
    [(), ({"scanned": True}, {"reporting": True})],
    ids=["started", "reporting"],
)
def test_a_final_note_written_in_part_leaves_no_record_the_wizard_trusts(
    handle, monkeypatch, before
):
    """`ended` written in part, at every length short of the whole, and the
    emptying fails. The new record is the old one with `ended` added before its
    closing brace, so the file holds the old record, which has no `ended`, or
    a cut-off one, which is not JSON. The wizard reads neither as a record, so
    it prints the summary from before. Written whole, with only the
    truncation after it failing, the file holds every fact."""
    fd = handle.fileno()
    facts = {"started": True}
    for fact in before:
        facts.update(fact)
    old = json.dumps(facts).encode()
    whole = json.dumps({**facts, "ended": True}).encode()
    left = set()
    for length in range(len(whole)):
        content = _final_note(fd, monkeypatch, before, length)
        # Short of the old record's closing brace, the bytes are the old ones.
        assert (content == old) == (length < len(old)), (length, content)
        if content == old:
            left.add("the old record")
        else:
            with pytest.raises(ValueError):
                json.loads(content)
            left.add("not JSON")
        assert wizard._read_outcome(io.BytesIO(content)) is None, (length, content)
    assert left == {"the old record", "not JSON"}
    content = _final_note(fd, monkeypatch, before, None)
    assert content == whole
    assert wizard._read_outcome(io.BytesIO(content)) == json.loads(whole)


# --- the child: `jmo scan` and `jmo ci`, through main() ------------------------


@pytest.fixture
def child(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, handle: IO[bytes]):
    """Run `jmo` in this process as the wizard runs it, with the variable naming
    the handle, and return the exit code and the record (None when empty).

    `cmd_scan` writes under `~/.jmo`, so `Path.home` moves."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    fd = handle.fileno()

    def run(*argv: str, outputs: tuple[str, ...] = ("json",)) -> tuple[int, object]:
        cfg = tmp_path / "jmo.yml"
        cfg.write_bytes(yaml.safe_dump({"outputs": list(outputs)}).encode())
        os.ftruncate(fd, 0)
        monkeypatch.setenv(VARIABLE, str(fd))
        common = ["--results-dir", "results", "--config", str(cfg)]
        common += ["--history-db", str(tmp_path / "history.db")]
        with patch.object(sys, "argv", ["jmo", *argv, *common]):
            code = jmo.main()
        return code, _record(fd)

    return run


FULL = ("--repo", str(FIXTURE), "--tools", "jmo-native")


@pytest.mark.parametrize("command", ["scan", "ci"])
def test_a_refused_target_leaves_the_acknowledgement_and_the_end(
    child, tmp_path, command
):
    """The scan stopped before scanning: started, ended, nothing between, and
    exit 2, which the command returns to main()."""
    code, record = child(command, "--repos-dir", str(tmp_path / "no-such-folder"))
    assert code == 2
    assert record == {"started": True, "ended": True}


@pytest.mark.parametrize("earlier", [False, True], ids=["named", "kept from before"])
@pytest.mark.parametrize("command", ["scan", "ci"])
def test_a_run_whose_home_folder_is_refused_writes_nothing(
    handle, monkeypatch, capsys, command, earlier
):
    """The refusal comes before the record, and `ended` is not noted after it. The
    variable still leaves the environment and an earlier call's handle is forgotten."""
    fd = handle.fileno()
    monkeypatch.setenv(VARIABLE, str(fd))
    if earlier:
        wizard_outcome.begin()
        os.ftruncate(fd, 0)
    written = []

    def write(*args: object) -> int:
        written.append(args)
        return 0

    monkeypatch.setattr(wizard_outcome, "os", _os_with(pwrite=write, ftruncate=write))
    monkeypatch.setattr(jmo, f"cmd_{command}", lambda args: 0)  # never a real scan
    monkeypatch.setattr(Path, "home", staticmethod(lambda: Path("rel")))
    with patch.object(sys, "argv", ["jmo", command, "--repo", "."]):
        assert jmo.main() == 2
    err = capsys.readouterr().err
    assert err.startswith("jmo: the home folder is not an absolute path: ")
    assert written == []
    assert _content(fd) == b""
    assert VARIABLE not in os.environ


def _exits(args) -> int:
    sys.exit(3)


def _raises(error: BaseException):
    def stand_in(args) -> int:
        raise error

    return stand_in


ENDINGS = {
    "the command raises": ("cmd_scan", _raises(RuntimeError("the scan failed"))),
    "the command calls sys.exit": ("cmd_scan", _exits),
    "Ctrl-C in the command": ("cmd_scan", _raises(KeyboardInterrupt())),
    "logging set-up raises": (
        "configure_scan_logging",
        _raises(RuntimeError("no log handler")),
    ),
}


@pytest.mark.parametrize("ending", list(ENDINGS))
@pytest.mark.parametrize("command", ["scan", "ci"])
def test_main_notes_ended_however_the_command_ends(
    child, handle, monkeypatch, command, ending
):
    """`ended` is noted in a `finally` over all of main() after begin(), so an
    exception, a sys.exit or a Ctrl-C out of the command, or out of
    configure_scan_logging() before it, still leaves it, and what main() raised
    goes on unchanged. `jmo ci` runs cmd_scan for its scan, so the stand-in
    there ends both commands."""
    name, stand_in = ENDINGS[ending]
    monkeypatch.setattr(jmo, name, stand_in)
    with pytest.raises(BaseException) as raised:
        child(command, *FULL)
    if ending == "the command calls sys.exit":
        assert raised.type is SystemExit and raised.value.code == 3
    elif ending == "Ctrl-C in the command":
        assert raised.type is KeyboardInterrupt
    else:
        assert raised.type is RuntimeError
    assert _record(handle.fileno()) == {"started": True, "ended": True}


@pytest.mark.parametrize("outputs", [("json",), ("md",)], ids=["json", "md only"])
@pytest.mark.parametrize("command", ["scan", "ci"])
def test_a_report_that_reaches_its_writers_notes_reporting_whatever_the_outputs(
    child, tmp_path, command, outputs
):
    """`reporting`, and no count: with JSON output off there is no
    findings.json, and the record still says the report reached its writers."""
    code, record = child(command, *FULL, outputs=outputs)
    assert record == {
        "started": True,
        "scanned": True,
        "reporting": True,
        "ended": True,
    }
    findings_json = tmp_path / "results" / "summaries" / "findings.json"
    if "json" in outputs:
        expected = len(_readme_expected_triples())
        assert len(json.loads(findings_json.read_bytes())["findings"]) == expected
    else:
        assert not findings_json.exists()
    assert code in (0, 1)


@contextmanager
def _first_writer_fails(kind: str, summaries: Path) -> Iterator[None]:
    """The report's first file cannot be written: its folder is read-only, or
    findings.json is a folder."""
    summaries.mkdir(parents=True)
    if kind == "findings.json is a folder":
        (summaries / "findings.json").mkdir()
        yield
    else:
        with path_mode(summaries, 0o555):
            yield


@pytest.mark.parametrize(
    "kind",
    [
        pytest.param("summaries read-only", marks=needs_permissions),
        "findings.json is a folder",
    ],
)
def test_a_failed_first_writer_still_notes_reporting(child, handle, tmp_path, kind):
    """`reporting` comes just before the first writer, so a report whose first
    file cannot be written has reached its writers, and the wizard prints the
    summary it printed before. The error leaves main(), which notes `ended`."""
    summaries = tmp_path / "results" / "summaries"
    with _first_writer_fails(kind, summaries), pytest.raises(OSError):
        child("scan", *FULL)
    assert not (summaries / "findings.json").is_file()
    record = _record(handle.fileno())
    assert record == {
        "started": True,
        "scanned": True,
        "reporting": True,
        "ended": True,
    }


def test_a_report_that_refuses_after_the_scan_notes_no_reporting(
    child, tmp_path, monkeypatch
):
    """The tools ran, then the report found no results folder and exited 2
    before any writer: scanned, but not `reporting`."""
    monkeypatch.setattr(
        report_orchestrator,
        "_nothing_to_report",
        lambda results_dir: "Results directory not found: results.",
    )
    code, record = child("scan", *FULL)
    assert code == 2
    assert record == {"started": True, "scanned": True, "ended": True}


@pytest.mark.parametrize("variable", [False, True], ids=["no variable", "set again"])
def test_a_report_after_a_scan_in_the_same_process_writes_nothing(
    child, handle, tmp_path, monkeypatch, variable
):
    """main() forgets the scan's handle once the arguments are parsed, so a
    `jmo report` run next in the same interpreter writes nothing through it,
    and a report takes no handle even when the variable names one."""
    child("scan", *FULL)
    os.ftruncate(handle.fileno(), 0)
    if variable:
        monkeypatch.setenv(VARIABLE, str(handle.fileno()))
    argv = ["jmo", "report", "results", "--config", str(tmp_path / "jmo.yml")]
    with patch.object(sys, "argv", argv):
        assert jmo.main() in (0, 1)
    assert _content(handle.fileno()) == b""
