"""An install or a removal writes the user's other cron jobs back.

`crontab -` replaces the whole crontab with what it is given, so whatever the
installer read wrongly is what the user is left with (points 1 to 3 of #1868):

1. a `crontab -l` that failed was taken for an empty crontab;
2. a schedule's block was found by the start of its name, so `nightly` took
   `nightly-prod` with it, and ran on to the next end marker, whatever stood
   between;
3. the text was decoded with replacement and stripped, so other lines changed.

Where the installer cannot be sure, it writes nothing. No test here can reach
the real `crontab`: PATH is one folder that holds a stand-in and nothing else,
and the fixture fails before the test starts when that is not so.
"""

from __future__ import annotations

import ast
import inspect
import itertools
import os
import re
import shlex
import shutil
from pathlib import Path

import pytest

from scripts.core.cron_installer import (
    CronInstaller,
    CronInstallError,
    CronNotAvailableError,
    CronValidationError,
)
from scripts.core.schedule_manager import (
    BackendConfig,
    JobTemplateSpec,
    ScanSchedule,
    ScheduleMetadata,
    ScheduleSpec,
)
from tests.conftest import IS_WINDOWS

pytestmark = pytest.mark.skipif(
    IS_WINDOWS, reason="Local cron is Linux and macOS only, and this runs /bin/sh"
)

BACKUP = b"0 1 * * * /usr/bin/backup.sh\n"


def only_the_stand_in(program: Path, path: str) -> None:
    """Raise unless `crontab` on `path` is this program, and there is no other.

    A folder whose own path holds the separator is split into other folders,
    and one of those can be /usr/bin. With `raise`, since optimised Python does
    not run an `assert`, and the test would go on to the user's own crontab.
    """
    if os.pathsep in str(program.parent):
        raise RuntimeError(f"{program.parent} splits on PATH")
    found = shutil.which("crontab", path=path)
    if found != str(program):
        raise RuntimeError(f"`crontab` is {found}, not the stand-in")
    others = [one for one in path.split(os.pathsep) if one != str(program.parent)]
    behind = shutil.which("crontab", path=os.pathsep.join(others))
    if behind is not None:
        raise RuntimeError(f"{behind} is on PATH too, behind the stand-in")


class Crontab:
    """A stand-in `crontab`: it keeps the crontab in a file, as bytes."""

    def __init__(self, root: Path) -> None:
        self.bin = root / "bin"
        self.bin.mkdir()
        self.program = self.bin / "crontab"
        self.kept = root / "crontab.txt"
        self.writes = root / "writes"
        self.says("no crontab for tester")

    def says(
        self,
        answer: str,
        code: int = 1,
        always: bool = False,
        lists: bytes = b"",
        on_write: str = "",
    ) -> None:
        """What `-l` answers when there is no crontab, or, with `always`,
        whether there is one or not: `lists` on standard output, `answer` on
        standard error, and an exit with `code`, or by that signal below 0.
        `on_write` is what a write prints on standard error before it exits 0."""
        kept, writes = shlex.quote(str(self.kept)), shlex.quote(str(self.writes))
        listing, error = self.bin.parent / "listing", self.bin.parent / "error"
        listing.write_bytes(lists)
        error.write_bytes(answer.encode())
        there = "false" if always else f"[ -f {kept} ]"
        end = f"kill {code} $$" if code < 0 else f"exit {code}"
        self.program.write_bytes(
            "#!/bin/sh\n"
            'case "$1" in\n'
            f"  -l) if {there}; then exec /bin/cat {kept}; fi\n"
            f"      /bin/cat {shlex.quote(str(listing))}\n"
            f"      /bin/cat {shlex.quote(str(error))} >&2; {end} ;;\n"
            f"  -)  echo write >> {writes}; /bin/cat > {kept}\n"
            f"      printf '%s' {shlex.quote(on_write)} >&2; exit 0 ;;\n"
            "esac\n"
            "exit 64\n".encode()
        )
        self.program.chmod(0o755)

    @property
    def text(self) -> bytes:
        return self.kept.read_bytes()

    @text.setter
    def text(self, content: bytes) -> None:
        self.kept.write_bytes(content)

    @property
    def was_written(self) -> bool:
        return self.writes.exists()


@pytest.fixture
def crontab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Crontab:
    stand_in = Crontab(tmp_path)
    monkeypatch.setenv("PATH", str(stand_in.bin))
    only_the_stand_in(stand_in.program, os.environ["PATH"])
    return stand_in


def test_the_fixture_refuses_a_path_that_leads_to_another_crontab(tmp_path):
    """Finding 4 of the second review, and 1 and 2 of the third. No program is
    started here: the other `crontab` is a second stand-in."""
    for name in ("one", "other", f"x{os.pathsep}y"):
        (tmp_path / name).mkdir()
    own, other = Crontab(tmp_path / "one"), Crontab(tmp_path / "other")
    split = Crontab(tmp_path / f"x{os.pathsep}y")

    only_the_stand_in(own.program, str(own.bin))
    only_the_stand_in(own.program, os.pathsep.join([str(own.bin), str(tmp_path)]))
    with pytest.raises(RuntimeError, match="splits on PATH"):
        only_the_stand_in(split.program, str(split.bin))
    with pytest.raises(RuntimeError, match="is None, not the stand-in"):
        only_the_stand_in(own.program, str(tmp_path))
    with pytest.raises(RuntimeError, match="not the stand-in"):
        only_the_stand_in(own.program, os.pathsep.join([str(other.bin), str(own.bin)]))
    with pytest.raises(RuntimeError, match="behind the stand-in"):
        only_the_stand_in(own.program, os.pathsep.join([str(own.bin), str(other.bin)]))


def test_the_check_of_the_fixture_has_no_assert_statement():
    tree = ast.parse(inspect.getsource(only_the_stand_in))

    assert any(isinstance(node, ast.Raise) for node in ast.walk(tree))
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))


def _schedule(name: str = "nightly") -> ScanSchedule:
    return ScanSchedule(
        metadata=ScheduleMetadata(
            name=name,
            labels={},
            annotations={},
            creationTimestamp="2025-10-31T00:00:00Z",
        ),
        spec=ScheduleSpec(
            schedule="0 2 * * *",
            timezone="UTC",
            suspend=False,
            backend=BackendConfig(type="local-cron"),
            jobTemplate=JobTemplateSpec(
                targets={"repositories": {"repos_dir": "~/repos"}},
                options={},
                results={},
                notifications={"enabled": False},
            ),
        ),
        status={},
    )


def _new_block(name: str = "nightly") -> bytes:
    """The block an install writes today, with the new line after it."""
    return CronInstaller()._generate_cron_entry(_schedule(name)).encode() + b"\n"


def _old_block(name: str) -> bytes:
    """A block that an earlier install left in the crontab."""
    return (
        b"# JMo Security Schedule: " + name.encode() + b"\n"
        b"0 5 * * * jmo scan --repo /srv/" + name.encode() + b"\n"
        b"# End JMo Schedule\n"
    )


BOTH_COMMANDS = pytest.mark.parametrize("command", ["install", "uninstall"])


def _run(command: str, name: str = "nightly") -> bool:
    installer = CronInstaller()
    if command == "install":
        return installer.install(_schedule(name))
    return installer.uninstall(name)


def _refusal(command: str, crontab: Crontab, name: str = "nightly") -> str:
    """What the command says when it stops, having written nothing."""
    before = crontab.text if crontab.kept.exists() else None
    with pytest.raises(CronInstallError) as raised:
        _run(command, name)
    assert not crontab.was_written
    assert (crontab.text if crontab.kept.exists() else None) == before
    assert "Nothing was changed" in str(raised.value)
    return str(raised.value)


# ---------- 1. Only a clean listing, or "no crontab", is an answer ----------

NO = "no crontab for tester"
BAD_READS = {
    # An answer with exit 1 that is not one of the "no crontab" wordings.
    "debian-unreadable": (1, b"", "crontabs/tester/: fopen: Permission denied"),
    "not-allowed": (
        *(1, b"", "You (tester) are not allowed to use this program (crontab)\n"),
    ),
    "busybox-unreadable": (1, b"", "crontab: can't open 'tester': Permission denied"),
    "busybox-no-spool-folder": (
        *(1, b"", "crontab: can't change directory to '/var/spool/cron/crontabs': "),
    ),
    "another-missing-file": (
        *(1, b"", "crontab: can't open '/etc/cron.conf': No such file or directory"),
    ),
    "a-second-line": (1, b"", f"{NO}\nInput/output error"),
    "nothing-said": (1, b"", ""),
    # The rows of the review's table.
    "exit-0-nothing-listed-and-an-error": (0, b"", "Input/output error"),
    "exit-0-a-part-listed-and-an-error": (0, BACKUP, "Input/output error"),
    "no-crontab-but-a-job-listed": (1, BACKUP, NO),
    "no-crontab-with-exit-3": (3, b"", NO),
    "no-crontab-ended-by-a-signal": (-9, b"", NO),
    "no-crontab-and-a-reason": (1, b"", f"{NO}: Permission denied"),
    # The rows of the second review's table, and their near relatives.
    "prefix-and-no-name": (1, b"", "crontab: no crontab\n"),
    "a-blank-second-line": (1, b"", "no crontab for alice\n \n"),
    "a-byte-no-name-has": (1, b"", "no crontab for bob\x00error\n"),
    "two-line-ends": (1, b"", f"{NO}\n\n"),
    "space-before": (1, b"", f" {NO}\n"),
    "space-after": (1, b"", f"{NO} \n"),
    "for-nobody": (1, b"", "no crontab for \n"),
}


@BOTH_COMMANDS
@pytest.mark.parametrize(("code", "lists", "answer"), BAD_READS.values(), ids=BAD_READS)
def test_a_read_that_is_not_clean_stops_before_anything_is_written(
    code, lists, answer, command, crontab
):
    crontab.text = BACKUP + _old_block("nightly")
    crontab.says(answer, code, always=True, lists=lists)

    said = _refusal(command, crontab)

    assert (answer.strip() or "no error message") in said
    assert f"exit code {code} " in said
    assert "If this user has no crontab yet, make one with crontab -e" in said
    assert "backup.sh" not in said


def test_a_failed_read_is_not_a_list_with_no_schedules(crontab):
    crontab.says("crontab: can't open 'tester': Permission denied", always=True)

    with pytest.raises(CronInstallError, match="Permission denied"):
        CronInstaller().list_installed()


def test_a_crontab_that_cannot_be_started_is_a_failed_read(crontab):
    """With no `#!` line the system does not know how to run it."""
    crontab.program.write_bytes(b"not a program\n")

    with pytest.raises(CronInstallError, match="could not be started.*'crontab'"):
        CronInstaller().install(_schedule())


def test_a_crontab_that_may_not_be_executed_is_not_found(crontab):
    crontab.program.chmod(0o644)

    with pytest.raises(CronNotAvailableError, match="crontab command not found"):
        CronInstaller().install(_schedule())


@pytest.mark.parametrize(
    "answer",
    [
        "no crontab for tester\n",  # cronie, Vixie cron, Debian's cron
        "crontab: no crontab for tester\n",  # macOS
        "crontab: can't open 'tester': No such file or directory\n",  # BusyBox
        "no crontab\n",  # the acceptance gate's stand-in
        "no crontab for tester",
        "no crontab for tester\r\n",
        "no crontab for a.b-c_9@corp.example\n",
        "crontab: can't open 'svc$': No such file or directory\n",
    ],
    ids=[
        *("cronie-vixie", "macos", "busybox", "no-name"),
        *("no-line-end", "windows-line-end", "every-kind-of-character", "dollar"),
    ],
)
def test_no_crontab_yet_is_an_empty_crontab(answer, crontab):
    crontab.says(answer)
    installer = CronInstaller()

    assert installer.list_installed() == []
    assert installer.uninstall("nightly") is False
    assert not crontab.was_written
    assert installer.install(_schedule()) is True
    assert crontab.text == _new_block()


def test_an_empty_listing_with_nothing_said_is_an_empty_crontab(crontab):
    crontab.text = b""

    assert _run("uninstall") is False
    assert _run("install") is True
    assert crontab.text == _new_block()


@BOTH_COMMANDS
@pytest.mark.parametrize(
    ("printed", "said"),
    [
        ("crontab: write error: No space left on device\n", "No space left on device"),
        ("\n", "no error message"),
    ],
    ids=["busybox-full-disk", "only-a-line-end"],
)
def test_a_write_that_prints_an_error_and_exits_0_is_not_a_success(
    printed, said, command, crontab
):
    """Finding 3 of the third review: BusyBox leaves a shortened crontab."""
    crontab.text = _old_block("nightly") + BACKUP
    crontab.says("", on_write=printed)

    with pytest.raises(CronInstallError) as raised:
        _run(command)

    assert said in str(raised.value)
    assert "may have been written incompletely" in str(raised.value)
    assert "look at it with crontab -l" in str(raised.value)


# ---------- 2. A block is the three lines JMo writes, and no others ----------

BOTH_ORDERS = pytest.mark.parametrize(
    "order",
    [("nightly", "nightly-prod"), ("nightly-prod", "nightly")],
    ids="-then-".join,
)


@BOTH_ORDERS
@pytest.mark.parametrize("name", ["nightly", "nightly-prod"])
def test_an_install_replaces_only_the_schedule_of_that_name(name, order, crontab):
    crontab.text = _old_block(order[0]) + BACKUP + _old_block(order[1])
    (other,) = {"nightly", "nightly-prod"} - {name}

    _run("install", name)

    kept = [BACKUP, _old_block(other)]
    if order[0] == other:
        kept.reverse()
    assert crontab.text == b"".join(kept) + _new_block(name)


@BOTH_ORDERS
@pytest.mark.parametrize("name", ["nightly", "nightly-prod"])
def test_a_removal_removes_only_the_schedule_of_that_name(name, order, crontab):
    blocks = {one: _old_block(one) for one in order}
    crontab.text = blocks[order[0]] + BACKUP + blocks[order[1]]
    blocks[name] = b""

    assert _run("uninstall", name) is True

    assert crontab.text == blocks[order[0]] + BACKUP + blocks[order[1]]


@BOTH_ORDERS
def test_both_schedules_are_listed_and_a_part_of_a_name_is_not_found(order, crontab):
    crontab.text = _old_block(order[0]) + _old_block(order[1])

    assert CronInstaller().list_installed() == list(order)
    assert _run("uninstall", "night") is False
    assert not crontab.was_written


START, JOB, END = _old_block("nightly").splitlines(keepends=True)
WEEKLY_START, WEEKLY_JOB, _ = _old_block("weekly").splitlines(keepends=True)

NOT_AS_WRITTEN = {
    # Finding 1 of the review: this end was passed over, the indented start was
    # not seen, and the weekly block's end closed the nightly one.
    "review-1": START + JOB + b"# End JMo Schedule # nightly\n" + BACKUP
    + b" " + _old_block("weekly"),
    # Finding 5 of the review: the spaces before the name were dropped.
    "review-5": b"# JMo Security Schedule:   nightly\n" + BACKUP + END,
    "no-end-before-a-job": START + JOB + BACKUP,
    "no-end-before-a-block": START + JOB + _old_block("weekly"),
    "no-end-at-the-end": START + JOB,
    "only-a-start": START,
    "a-line-added": START + JOB + BACKUP + END,
    "no-job": START + END + BACKUP,
    "the-job-is-a-start": START + WEEKLY_START + END,
    "the-job-is-an-edited-end": START + b" # End JMo Schedule # nightly\n" + END,
    "two-lines-one-switched-off": START + b"#" + JOB + JOB + END,
    "start-indented": b" " + START + JOB + END,
    "start-with-no-space": START.replace(b": ", b":") + JOB + END,
    "start-with-a-space-after": START.replace(b"\n", b" \n") + JOB + END,
    # Finding 3 of the second review: the note hid the name.
    "start-with-a-note": START.replace(b"\n", b" # temporary\n") + JOB + END,
    # Finding 4 of the third review: a no-break space did not end the name.
    "start-with-a-no-break-space": START.replace(b"\n", b"\xc2\xa0# temporary\n") + JOB
    + END,
    "start-with-a-full-stop": START.replace(b"\n", b".\n") + JOB + END,
    "start-with-a-carriage-return": START.replace(b"\n", b"\r\n") + JOB + END,
    "end-indented": START + JOB + b"\t" + END,
    "end-with-a-space-after": START + JOB + END.replace(b"\n", b" \n"),
    "end-with-a-carriage-return": START + JOB + END.replace(b"\n", b"\r\n"),
}  # fmt: skip


@BOTH_COMMANDS
@pytest.mark.parametrize("block", NOT_AS_WRITTEN.values(), ids=NOT_AS_WRITTEN)
def test_a_block_that_is_not_as_jmo_wrote_it_stops_the_command(block, command, crontab):
    crontab.text = BACKUP + block + BACKUP

    said = _refusal(command, crontab)

    assert "line 2 of the crontab names schedule 'nightly'" in said
    assert "not as JMo wrote it" in said
    assert "crontab -e" in said
    assert "backup.sh" not in said
    assert "nightly" not in CronInstaller().list_installed()


@BOTH_COMMANDS
def test_a_good_block_does_not_excuse_a_second_one_that_is_not(command, crontab):
    crontab.text = _old_block("nightly") + START + JOB + BACKUP

    assert "line 4 of the crontab" in _refusal(command, crontab)


@pytest.mark.parametrize(
    "job",
    [b"#" + JOB, b"# " + JOB, b"\n", b"  \n", b"@daily jmo scan --repo /srv/nightly\n"],
    ids=["switched-off", "switched-off-with-a-space", "empty", "blank", "daily"],
)
def test_the_one_line_between_the_markers_goes_with_its_block(job, crontab):
    """A `#` before the job is the usual way to pause it."""
    block = START + job + END
    crontab.text = before = BACKUP + block + _old_block("weekly")

    assert CronInstaller().list_installed() == ["nightly", "weekly"]
    assert _run("install") is True
    assert crontab.text == BACKUP + _old_block("weekly") + _new_block()

    crontab.text = before
    assert _run("uninstall") is True
    assert crontab.text == BACKUP + _old_block("weekly")


FINISHED = {
    "indented-start": b" " + _old_block("weekly"),
    "only-an-end": END,
    "annotated-end": WEEKLY_START + WEEKLY_JOB + b"# End JMo Schedule # weekly\n",
    "note-on-another-name": b"# JMo Security Schedule: nightly-prod # x\n" + JOB + END,
    "name-goes-on": b"# JMo Security Schedule: nightly_2\xc2\xa0# x\n" + JOB + END,
}
UNFINISHED = {
    "no-end": WEEKLY_START + WEEKLY_JOB,
    "longer-name": b"# JMo Security Schedule:  nightly-prod \n",
    "no-name": b"# JMo Security Schedule: \n",
}


@pytest.mark.parametrize("lines", FINISHED.values(), ids=FINISHED)
def test_marker_lines_of_other_names_are_other_lines(lines, crontab):
    crontab.text = lines + _old_block("nightly") + lines + BACKUP

    _run("install")
    assert crontab.text == lines + lines + BACKUP + _new_block()
    assert _run("uninstall") is True
    assert crontab.text == lines + lines + BACKUP


@pytest.mark.parametrize("above", [b"", _old_block("nightly")], ids=["new", "again"])
@pytest.mark.parametrize("lines", UNFINISHED.values(), ids=UNFINISHED)
def test_an_install_below_an_unfinished_block_writes_nothing(lines, above, crontab):
    """Finding 2 of the second review: the new block, added at the end, stood
    inside the unfinished one, and JMo then refused to remove it."""
    crontab.text = above + lines + BACKUP
    number = above.count(b"\n") + 1

    said = _refusal("install", crontab)

    assert f"line {number} of the crontab starts the block of another" in said
    assert "Complete or remove the unfinished block at that line" in said

    # A removal adds nothing below it, and still works.
    assert _run("uninstall") is bool(above)
    assert crontab.text == lines + BACKUP


# Two blocks put into each other by hand. The line above says which line starts
# the unfinished weekly block, and which one the block of `nightly` in it.
INSIDE_ANOTHER = {
    # The example of the round-2 report, with the weekly job inside.
    "weekly-job-inside": (1, 2, WEEKLY_START, WEEKLY_JOB, JOB + END),
    "own-job-inside": (1, 2, WEEKLY_START, JOB, WEEKLY_JOB + END),
    "after-the-job": (1, 3, WEEKLY_START + JOB, WEEKLY_JOB, END),
    "after-a-block-with-no-end": (1, 3, WEEKLY_START + WEEKLY_JOB, JOB, BACKUP),
    "after-only-a-start": (2, 4, BACKUP + WEEKLY_START + BACKUP, JOB, b""),
    "start-indented": (1, 3, b" " + WEEKLY_START + WEEKLY_JOB, JOB, END),
    "start-with-extra-spaces": (
        *(1, 2, b"# JMo Security Schedule:  nightly-prod \n", JOB, b""),
    ),
    "after-a-finished-block": (
        *(4, 5, _old_block("monthly") + WEEKLY_START, WEEKLY_JOB, JOB + END),
    ),
}


@BOTH_COMMANDS
@pytest.mark.parametrize(
    ("outer", "own", "above", "job", "below"),
    INSIDE_ANOTHER.values(),
    ids=INSIDE_ANOTHER,
)
def test_a_block_inside_another_ones_stops_the_command(
    outer, own, above, job, below, command, crontab
):
    """A job line does not name its schedule. Finding 1 of the review: the
    weekly job, between the markers of `nightly`, was removed with them."""
    crontab.text = above + START + job + END + below

    said = _refusal(command, crontab)

    assert f"line {own} of the crontab starts the block of schedule 'nightly'" in said
    assert f"inside the block that line {outer} starts" in said
    assert "crontab -e" in said
    assert "nightly" not in CronInstaller().list_installed()


@BOTH_COMMANDS
def test_the_block_that_another_one_stands_in_stops_the_command_too(command, crontab):
    crontab.text = WEEKLY_START + START + WEEKLY_JOB + END + JOB + END

    said = _refusal(command, crontab, "weekly")

    assert "line 1 of the crontab names schedule 'weekly'" in said


@pytest.mark.parametrize(
    "above",
    [
        WEEKLY_START + WEEKLY_JOB + b"# End JMo Schedule # weekly\n",
        WEEKLY_START + WEEKLY_JOB + BACKUP + END,
        WEEKLY_START + WEEKLY_JOB + _old_block("monthly"),
    ],
    ids=["annotated-end", "a-line-added", "an-end-since"],
)
def test_a_block_after_the_end_of_an_edited_one_is_not_inside_it(above, crontab):
    crontab.text = above + _old_block("nightly") + BACKUP

    assert _run("uninstall") is True

    assert crontab.text == above + BACKUP


# ---------- 3. The user's other lines ----------

OTHER_LINES = {
    "not-utf8": b"# caf\xe9\n0 1 * * * /opt/caf\xe9/run\n",
    "utf8": "0 1 * * * /opt/café/run\n".encode(),
    "white-space-at-the-end": b"0 1 * * * /usr/bin/a \t \n# last  \n",
    "blank-lines-around": b"\n  \n0 1 * * * /usr/bin/a\n\n \n\n",
    "carriage-returns": b"MAILTO=me\r\n0 1 * * * /usr/bin/a\rb\r\n",
    "other-separators": b"# a\x0bb\x0cc\x1cd\xc2\x85e\xe2\x80\xa8f\n",
    "escapes-of-the-users-own": rb"0 1 * * * printf 'a\r\n' | grep '\ba' | tr -d \\r"
    + b"\n",
    # Finding 3 of the review: what Debian's `crontab -l` prints for `a`, a
    # carriage return, `b`; for `hi`, a backspace; for a backslash, a carriage
    # return. It cannot be told from the case above, and is kept as printed.
    "as-debian-prints-controls": b"echo 'a\\rb'\necho hi\\b\n# last\\\\r\n",
}


@pytest.mark.parametrize("others", OTHER_LINES.values(), ids=OTHER_LINES)
def test_other_lines_are_written_back_as_they_were_listed(others, crontab):
    crontab.text = others

    _run("install")
    assert crontab.text == others + _new_block()
    _run("install")  # the block is replaced, and nothing grows
    assert crontab.text == others + _new_block()
    assert _run("uninstall") is True
    assert crontab.text == others


def test_every_ordinary_crontab_keeps_its_other_lines_in_order(crontab):
    """An install, a second one and a removal, on each crontab of three pieces
    out of these six: 216 of them, well-formed blocks and ordinary lines."""
    own = _old_block("nightly")
    pieces = [own, _old_block("nightly-prod"), BACKUP]
    pieces += [b"# caf\xe9 \n", b"\n", b"MAILTO=me\r\n"]

    for chosen in itertools.product(pieces, repeat=3):
        crontab.text = b"".join(chosen)
        others = b"".join(piece for piece in chosen if piece != own)
        for command, after in [
            ("install", others + _new_block()),
            ("install", others + _new_block()),
            ("uninstall", others),
        ]:
            assert _run(command) is True, chosen
            assert crontab.text == after, (command, chosen)


def test_removing_the_only_block_leaves_no_line_behind(crontab):
    crontab.text = _old_block("nightly")

    assert _run("uninstall") is True

    assert crontab.text == b""


@BOTH_COMMANDS
@pytest.mark.parametrize(
    "last",
    [b"0 1 * * * TOKEN=hunter2 /usr/bin/a", END.rstrip()],
    ids=["a-job", "the-end-marker"],
)
def test_a_last_line_with_no_line_end_stops_the_command(last, command, crontab):
    """cron does not run such a job, and adding the line end could start it."""
    crontab.text = START + JOB + (END if last != END.rstrip() else b"") + last
    number = crontab.text.count(b"\n") + 1

    said = _refusal(command, crontab)

    assert f"line {number} of the crontab, the last one," in said
    assert "hunter2" not in said


@BOTH_COMMANDS
@pytest.mark.parametrize(
    "line",
    [rb"SECRET_TOKEN=hunter2\r", rb"# JMo Security Schedule: nightly\r"],
    ids=["a-setting", "a-start-marker"],
)
def test_a_line_that_ends_in_an_escaped_carriage_return_stops_the_command(
    line, command, crontab
):
    """As Debian and Ubuntu list a line saved with Windows line ends. The
    message gives its number: the line can hold a password."""
    crontab.text = _old_block("nightly") + line + b"\n" + BACKUP

    said = _refusal(command, crontab)

    assert re.search(r"^line 4 of the crontab ends in the two characters \\r\.", said)
    assert "hunter2" not in said


def test_a_removal_checks_every_line_before_it_answers_not_found(crontab):
    """With every line saved with Windows line ends, as Debian lists them, no
    line named `nightly`, and the answer was that it is not installed."""
    crontab.text = _old_block("nightly").replace(b"\n", b"\\r\n")

    assert _refusal("uninstall", crontab).startswith("line 1 of the crontab ends in")


@BOTH_COMMANDS
def test_a_job_that_ends_in_an_escaped_carriage_return_goes_with_its_block(
    command, crontab
):
    crontab.text = START + JOB.replace(b"\n", b"\\r\n") + END + BACKUP

    assert _run(command) is True

    assert crontab.text == BACKUP + (_new_block() if command == "install" else b"")


def test_a_good_block_is_listed_also_when_a_removal_would_stop(crontab):
    crontab.text = _old_block("nightly") + rb"MAILTO=me\r" + b"\n" + START

    assert CronInstaller().list_installed() == ["nightly"]
    _refusal("uninstall", crontab)


# ---------- The schedule itself ----------


@BOTH_COMMANDS
def test_a_name_that_ends_in_a_new_line_is_refused(command, crontab):
    """It was accepted: installed twice it stood there twice, and a removal by
    the same name did not find it."""
    with pytest.raises(CronValidationError, match="Invalid schedule name"):
        _run(command, "nightly\n")

    assert not crontab.was_written


@pytest.mark.parametrize(
    ("part", "values"),
    [
        ("targets", {"web": {"urls": ["https://example.com/?token=hunter2\n"]}}),
        ("options", {"threads": "8\n"}),
        ("options", {"threads": "8\r"}),
    ],
    ids=["url", "threads", "threads-carriage-return"],
)
def test_a_setting_with_a_line_break_is_refused_before_the_crontab_is_read(
    part, values, crontab
):
    """Its check let it through, and the block had a fourth line, which the
    next install or removal does not take for JMo's."""
    schedule = _schedule()
    getattr(schedule.spec.jobTemplate, part).update(values)
    crontab.program.unlink()  # a read would say that there is no `crontab`

    with pytest.raises(CronValidationError, match="holds a line break") as raised:
        CronInstaller().install(schedule)

    assert "setting of schedule 'nightly'" in str(raised.value)
    assert "hunter2" not in str(raised.value)


def test_a_schedules_own_line_is_still_written_as_utf8(crontab):
    schedule = _schedule()
    schedule.spec.jobTemplate.targets = {"repositories": {"repo": "/srv/café"}}

    CronInstaller().install(schedule)

    assert "/srv/café".encode() in crontab.text
