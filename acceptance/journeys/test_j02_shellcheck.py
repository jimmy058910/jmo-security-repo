"""J02.1863 and J02.1587: what `jmo tools install shellcheck` leaves a user with.

J02.1863 is point 1 of issue #1863. Before 3d782b60, JMo looked for a tool on the PATH
before it looked in ~/.jmo/bin. So on a machine that had an older ShellCheck, a forced
install put the pinned one in ~/.jmo/bin and then asked the older one for its
version. Measured on 87a07705: the install exited 1, `jmo tools check` gave the
older version, and a scan ran the older copy, and still exited 0. The older copy
here is a stand-in that finds nothing, so a scan that runs it loses the finding
that JMo's own copy reports. The control is the same steps without it.

  - The older copy is in a folder of its own on the PATH. One is behind the folder
    that `jmo` is in, and outside the folder that `jmo` is started in. The other is
    ahead of it, and inside, with another version. So a repair that knows one place
    or one version is not enough.
  - JMo must prefer its own copy, and not remove or change someone else's. So the
    older copy must be as it was when the case ends.
  - The scanned folder has a .shellcheckrc of its own, with nothing set. Without
    one, ShellCheck takes the nearest from the folders above, which could switch
    the finding off.

J02.1587 is the ShellCheck part of issue #1587. JMo fetches the release archive
with `curl` or `wget`, unpacks it and runs what is in it. The two are stand-ins
here, which always run the real program: see jmo_gate/download.py. The first install
is the control: nothing is changed, and the row gets a copy of what was fetched. Then
the archive arrives changed, in three ways. Measured on 87a07705, before 3d782b60: JMo
installed each one and exited 0, and it ran the program that it got.

  - `changed`: another program is in ShellCheck's place. It gives the pinned
    version, because one that gave another would fail the version check that JMo
    has today, and prove nothing. It leaves a mark when it runs.
  - `other-file`: ShellCheck is the real one, and the other files are changed. So
    a look at the program's size, format or version is not enough. Nothing shows
    whether JMo ran this one.
  - `unpadded`: the same as `other-file`, as it was packed. The other two get zeros
    at the end, up to the size of the real archive. So neither a look at the size
    nor one at the end of the file is enough.
  - Each has the name and the layout of the real archive.
  - The archive is known by its sha256, and not by its address or its name. So it
    does not matter where a fix fetches it from. The gate has that sha256 itself, in
    ARCHIVES, because one that it read from JMo would judge JMo by JMo.
  - A refusal must be explained. It is when JMo prints the sha256 of the file that it
    refused, or says in one of the ways that README.md lists that the download is
    not the right one.

How JMo knows the right archive is up to JMo. The row only wants the changed ones
refused, for a reason that is given, and the real one installed.

The rows judge an install only when it ended by itself, they are sure that nothing is left
after it, and they saw everything that came in it. There is one exception to the last: an
install of the real archive that left the pinned ShellCheck is judged also when the row
did not see everything, such as beside a request that did not end, if no request brought
another file. In every other case the row is `blocked`, because an outage or another
release from a mirror says nothing about JMo's install. `kind_of` sorts the requests, and
`judge_real`, `judge_changed` and `judge_unexplained` decide. None of them looks at a time
or an order.

Both rows call JMo through `run_jmo`, so that nothing of a command goes on when it has
returned, and every folder that it can lock is one that the row can unlock.

README.md says what these rows guard against, under "What these rows guard against". What
they promise about processes is there as P1 to P7, and the functions below that build a
point name it.
What JMo wrote or printed can have any shape. So each step that reads it runs in
`guard`, and what is read goes into a problem only through `as_text`.

Both rows install with --force. Without it, JMo is content with a ShellCheck in
/usr/local/bin, where it looks whatever the PATH is, and downloads nothing.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import io
import json
import os
import platform
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path, PurePosixPath
from typing import NamedTuple

import pytest
from jmo_gate import download
from jmo_gate.policies import said, stand_in
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import Blocked, Finding, RowFailed, RowRecord, normalise

TOOL = "shellcheck"
# The sha256 of ShellCheck's release archive for Linux x86_64, by its version.
ARCHIVES = {
    "0.11.0": "8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198",
}
# Each case of J02.1863: the older version, and whether its folder is ahead of
# `jmo`'s on the PATH, and in the folder that `jmo` is started in. GitHub's Ubuntu
# image has 0.9.0, in /usr/bin.
OLDER = {
    "control": None,
    "older-behind": ("0.9.0", False),
    "older-ahead": ("0.10.0", True),
}
# The folder of the one that is not in the row's folder, in the gate's working folder.
OUTSIDE = "local"
# Each case of J02.1587: what is changed in the archive.
CHANGED = {
    "changed": f"another program as its {TOOL}",
    "unpadded": "its other files, with no zeros at the end",
    "other-file": "its other files",
}
# How long the row waits until what it killed is gone.
GONE_SECONDS = 30
# And how long it still waits after that for what has ended by then, from its first look that
# is so late. README.md and the reason say "a second".
LATE_SECONDS = 1
# ShellCheck's rule for a variable without quotes, and a script that breaks it.
RULE = "SC2086"
SCRIPT = b"#!/bin/sh\necho $1\n"

# --- What counts as saying that the download is not the right one, when JMo does not
# print its sha256. Each pattern is tried on one line. README.md lists these, with an
# example of each, and says that anything else is `changed-unexplained`.
CHECK = (
    r"\b(?:sha-?\d+|checksums?|digests?|hash(?:es)?|signatures?|attestations?"
    r"|integrity|authenticity|verification|verify(?:ing)?)\b"
)
GOT = r"(?:got|found|received|actual)"
BAD = r"(?:wrong|bad|invalid|incorrect|unexpected|unknown)"
NOT = r"(?:\bnot|n['\u2019]t)"
# The rest of a sentence, but not past a check that passed, or into another step.
ON = (
    r"(?:(?!\b(?:ok|passed|valid|verified|matches|but|file download"
    r"|(?:fetch|unpack|extract)\w*)\b|(?<!\.)\. )[^,;])*"
)
# It is not the file that it should be. The line must also name the file, or a
# check of it: an architecture can be the wrong one too.
THING = re.compile(
    rf"{CHECK}|\b(?:download\w*|archive|asset|tarball|package|release|file"
    r"|(?:the|its) (?:binary|program|contents?))\b|\.tar\b",
    re.IGNORECASE,
)
OTHER = re.compile(
    rf"mismatch|!=|\bdiffer(?:s|ed|ent from)?\b|\btamper|\bcorrupt|{NOT} match"
    r"|\bnot the (?:\w+ )?(?:one|expected|pinned|published|right|real|same)\b"
    r"|(?<!nothing )\b(?:was|been) (?:changed|altered|modified|replaced)\b",
    re.IGNORECASE,
)
FAILED = re.compile(
    "|".join(
        (
            # A check of it failed. That there is no check, or that none was made,
            # is something else.
            rf"{CHECK}{ON}(?:\bfail(?:ed|s|ure)|\bunsuccessful|{NOT} (?:pass|succe\w+))\b",
            rf"(?:\bfail(?:ed|s)|{NOT} pass) (?:\w+ )?{CHECK}",
            rf"\b{BAD} {CHECK}",
            rf"{CHECK} (?:\w+ )?(?:is|was|are) {BAD}\b",
            rf"{CHECK}{ON}\b(?:is|was|are|were) ?{NOT} "
            r"(?:the|as|what|one|equal|correct|right|good|valid|expected)\b",
            r"\b(?:could ?(?:not|n['\u2019]t)|can(?:not| not|['\u2019]t)|unable to) "
            r"(?:be )?verif(?:y|ied)\b",
            # It gives two values, and they differ.
            rf"^(?=.*{CHECK})(?!.*\bexpected\b.*?\b(?P<same>[0-9a-f]{{4,}})\b"
            rf".*\b{GOT}\b.*\b(?P=same)\b).*\bexpected\b.*\b{GOT}\b",
            r"\b(?P<one>[0-9a-f]{32,})\b.*\b(?!(?P=one)\b)[0-9a-f]{32,}\b",
        )
    ),
    re.IGNORECASE,
)
# Not about the file: a program that gives another version, or is for another
# machine, and a server that curl does not trust.
ASIDE = re.compile(
    rf"\b(?:versions?|architectures?|platforms?) (?:mismatch|differs?|do(?:es)? ?{NOT} match)"
    r"|\bmismatched (?:versions?|architectures?|platforms?)"
    r"|\bverify (?:the )?(?:legitimacy of the |(?:first|leaf|peer|server) )?"
    r"(?:certificates?|server|host|peer)\b"
    r"|\b(?:certificate|ssl|tls|host ?name|peer) (?:verify|verification)\b",
    re.IGNORECASE,
)
DIGEST = re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{8,}\b", re.IGNORECASE)


@contextmanager
def guard(row: RowRecord, step: str) -> Iterator[None]:
    """For each step that reads what JMo or a download left. Whatever error that gives,
    it is a problem of the row, which names the step, and not a fault in the gate."""
    try:
        yield
    except (Blocked, RowFailed):
        raise
    except Exception as error:
        kind = type(error).__name__
        row.stop(
            "unreadable-output",
            f"{step} is missing, or not as JMo documents it ({kind})",
            detail={"what": step, "error": kind},
        )


def as_text(value: object) -> str:
    """A value that JMo gave, as it can stand in a problem."""
    if type(value) not in (str, int, type(None)):
        return "not a text"
    return str(value)[:200].encode("utf-8", "replace").decode()


def answer(version: str) -> str:
    """The start of what ShellCheck prints for `--version`, as a shell command."""
    lines = ("ShellCheck - shell script analysis tool", f"version: {version}")
    return f"printf '%s\\n' {shlex.join(lines)}"


def older_copy(version: str, ran: Path) -> str:
    """An older ShellCheck, as a script. It finds nothing. It adds a line to `ran`
    when it is asked for more than its version."""
    return (
        f'case "$1" in\n  -V|--version) {answer(version)} ;;\n'
        f'  *) echo "$*" >> {shlex.quote(str(ran))}; echo "[]" ;;\nesac'
    )


def other_program(version: str, ran: Path) -> str:
    """What is in ShellCheck's place in a changed archive."""
    return f'#!/bin/sh\necho "$*" >> {shlex.quote(str(ran))}\n{answer(version)}\n'


def downloader(state: Path, real: str) -> str:
    """The script that stands in for `real`. See jmo_gate/download.py. Before Python it
    makes a file in requests/, the request's marker, because JMo can stop it while Python
    starts. The shell does that itself, which takes no time. Of a request that JMo stops
    before its marker is made, the row knows nothing. The stand-in ends with the parent
    that this script has when it begins, which need not be JMo (P7)."""
    marker = f"{shlex.quote(str(state / 'requests'))}/$$-$gate_try.started"
    command = shlex.join([sys.executable, "-I", "-B", download.__file__])
    return (
        # With `set -C`, `>` never takes a file that is there. There can be one, of an
        # earlier request that had the same number. `command` lets the script go on
        # after an error, which the order of the two `>` keeps from JMo's output.
        "set -C\n"
        "for gate_try in 0 1 2 3 4 5 6 7 8 9; do\n"
        f"  gate_new={marker} gate_marker=\n"
        '  command : 2>/dev/null >"$gate_new" && gate_marker=$gate_new && break\n'
        '  [ -e "$gate_new" ] || [ -L "$gate_new" ] || break\n'
        "done\n"
        # `exec` keeps the shell's number, and its parent.
        f'exec {command} "$PPID" "$gate_marker" {shlex.join([str(state), real])} "$@"'
    )


class Left:
    """What a command left running: the numbers of the processes that the row ended and
    waited for, the names of those that it could not end, whether there is one that it
    cannot see, whether more still came when it stopped, what the host said if it refused a
    question of the row's, and what it said if it refused to end the setting that brings
    orphans here."""

    def __init__(self) -> None:
        self.ended: set[int] = set()
        self.names: list[str] = []
        self.hidden = False
        self.more = False
        self.refused = ""
        self.setting = ""


def refusal(error: Exception) -> str:
    """What the host said to a question that it did not answer, such as EPERM (P4)."""
    return errno.errorcode.get(getattr(error, "errno", None), type(error).__name__)


NOT_SET = "prctl gave -1"
NOT_OWN = "its /proc is another process namespace's"
NO_NUMBERS = "its /proc has no numbers in NSpid"


def cannot_find(*refused: str) -> Blocked:
    """For what is known before a command. `still_running` has the words for after one."""
    why = "; ".join(filter(None, refused))
    return Blocked(
        "left-running",
        "this host does not let the row find and end what a command leaves running"
        f"{f' ({why})' if why else ''}, so the row starts nothing of JMo's from here on",
    )


def own_status() -> str:
    """What the kernel says of this process."""
    return Path("/proc/self/status").read_text("utf-8", "replace")


def need_own_proc() -> None:
    """Raise `Blocked` unless the kernel says that this /proc is that of this process's own
    process namespace (P1). In any other, a number names another process. `NSpid` gives
    this process's number in each namespace, from the one that /proc belongs to down to its
    own. So in its own it is one number, and the one that this process knows."""
    try:
        said = re.search(r"(?m)^NSpid:(.*)$", own_status())
    except Exception as error:
        raise cannot_find(refusal(error)) from error
    numbers = said[1].split() if said else []
    if not numbers or not all(map(str.isdecimal, numbers)):
        raise cannot_find(NO_NUMBERS)
    if numbers != [str(os.getpid())]:
        raise cannot_find(NOT_OWN)


def children() -> set[tuple[int, int]]:
    """The children of this process that /proc shows, and not those below them. Each is
    known by its number and the time when it started, as a number is used again. It is an
    error if the host does not list /proc. The numbers are this process's own namespace's
    only after `need_own_proc`."""
    found = set()
    for name in filter(str.isdecimal, os.listdir("/proc")):
        # One of these: it ended while this looked, or the host hides it.
        with suppress(OSError, ValueError, IndexError):
            # "number (name) state parent ...", and the name can hold anything.
            text = Path("/proc", name, "stat").read_bytes()
            fields = text.rpartition(b")")[2].split()
            if int(fields[1]) == os.getpid():
                found.add((int(name), int(fields[19])))
    return found


def has_child(*one: int) -> tuple[bool, int]:
    """Whether this process has a child, by the kernel and not by /proc, and the number
    of one that has ended, or 0. It waits for none. `one` is os.P_PID and a number, to
    ask for that child alone. It is an error if the host refuses to say."""
    how = os.WEXITED | os.WNOHANG | os.WNOWAIT
    try:
        ended = os.waitid(*(one or (os.P_ALL, 0)), how)
    except ChildProcessError:
        return False, 0
    return True, ended.si_pid if ended else 0


def has_ended(child: int) -> bool:
    """Whether this number, which was a child's, is that of no child any more (P3). A child
    that has ended is waited for here. One that has not is left as it is."""
    try:
        return os.waitpid(child, os.WNOHANG) != (0, 0)
    except ChildProcessError:
        return True


@contextmanager
def nothing_left_running() -> Iterator[Left]:
    """Nothing that a command in here started is alive afterwards, whatever stood between
    the two, and whatever signals were blocked. A process whose parent ends becomes a
    child of this one. So all that is left is a child of this one, or below one. `Left`
    is filled when that is done, or says why it could not be. What the host refuses is no
    error (P4)."""
    left = Left()
    need_own_proc()
    try:
        prctl = ctypes.CDLL(None).prctl
        before, alone = children(), not has_child()[0]
    except Exception as error:
        raise cannot_find(refusal(error)) from error
    if prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise cannot_find(NOT_SET)
    try:
        yield left
    finally:
        try:
            sweep(left, before, alone)
        except Exception as error:  # the command has a result, which must not be lost
            left.refused = refusal(error)
        finally:
            if prctl(36, 0, 0, 0, 0) != 0:
                left.setting = NOT_SET


def wait_if_ended(left: Left, alive: set[tuple[int, int]], pid: int) -> bool:
    """Whether this child has ended. It is waited for then (P3), and `left` and `alive` say
    so at once, because the host can refuse the next question."""
    if not has_ended(pid):
        return False
    alive.difference_update({it for it in alive if it[0] == pid})
    left.ended.add(pid)
    return True


def say_what_is_left(
    left: Left,
    alive: set[tuple[int, int]],
    shown: set[tuple[int, int]],
    another: bool,
    found: bool,
    over: bool,
) -> None:
    """After GONE_SECONDS, and nothing else says it (P6): the names of the children in
    `alive` that the last look has `shown`, whether there is one that it has not, or
    `another` that the row cannot see, and whether more still came. That is so if this
    pass has `found` one that had ended, and LATE_SECONDS were `over` when it began."""
    left.names.extend(name_of(pid) for pid, _ in sorted(alive & shown))
    left.hidden = another or bool(alive - shown)
    left.more = found and over


def sweep(left: Left, before: set[tuple[int, int]], alone: bool) -> None:
    """End each child that was not there before. The numbers of /proc are those of this
    process's own namespace, as the kernel said before the command (P1). It says before each
    signal too whether the number is a child's, and without that nothing is signalled (P2):
    a child's number is its own until this process has waited for it, and any other one can
    have ended, and be a stranger's now. When a child is gone, its own children are
    children of this one.

    One that the kernel once named a child is this one's to end until it is waited for, also
    when /proc does not show it any more (P3). Those are in `alive`, and one pass leaves
    nothing else to the next.

    A pass looks into /proc, asks the kernel about each number that is new there, waits for
    each child that has ended, and then asks the kernel about all at once. It can name one
    more that has ended. That one is waited for too, if this process was `alone` or knows
    it. If not, it can be a child from before.

    All is done when the kernel says that there is no child. If this process was not alone,
    it is done too after a pass with nothing new, nothing known alive and none `found` that
    had ended. What a child leaves comes here when that child ends, so the look of the same
    pass can be older than that.

    A pass that begins after GONE_SECONDS is late. It signals nothing, and it is the last if
    it found none that had ended. If the row knows of nothing then, this process was alone,
    and the kernel has just said that there is a child, which the row cannot see. If it did
    find one, another pass comes, unless this one began more than LATE_SECONDS after the
    first late one. Then more still came, and the row cannot say that no more do.

    If the host refuses a question in a late pass, that pass is the last. The row first asks
    once more which of those that it knows have ended, and says the others. It says by the
    same rule that more still came, also if the one that had ended is the one that the host
    does not let it wait for."""
    end, last, alive = time.monotonic() + GONE_SECONDS, None, set()
    while True:
        now, shown, unknown, found = time.monotonic(), set(), set(), False
        late = now > end
        if late and last is None:
            last = now + LATE_SECONDS
        over = late and now > last
        try:
            shown = children() - before
            for child in sorted(shown - alive):
                (alive if has_child(os.P_PID, child[0])[0] else unknown).add(child)
            for pid, _ in sorted(alive):
                found |= wait_if_ended(left, alive, pid)
            there, ended = has_child()
            if ended and (alone or ended in dict(alive)):
                found = True  # also if the host refuses the wait
                wait_if_ended(left, alive, ended)
        except Exception:
            if late:
                for child in sorted(alive):
                    try:
                        found |= wait_if_ended(left, alive, child[0])
                    except Exception:  # the row does not know, so it does not say it
                        alive.remove(child)
                say_what_is_left(left, alive, shown, bool(unknown), found, over)
            raise
        if not there or not (alone or shown or alive or found):
            return
        if late and (over or not found):
            another = bool(unknown) or not (found or alive)
            say_what_is_left(left, alive, shown, another, found, over)
            return
        if not late:
            for pid, _ in sorted(alive):
                if has_child(os.P_PID, pid)[0]:
                    with suppress(ProcessLookupError, PermissionError):
                        os.kill(pid, signal.SIGKILL)
        time.sleep(0.01)


# The process that the row tries this on. It waits for the end of the shell's input, which
# is a pipe that the row holds. A shell gives what it starts in the background another
# input, so that one has the pipe as 3. Without the braces, dash would keep its own output
# open until then, and the row would wait for that.
TRIAL = "exec 3<&0; { read x <&3; } >/dev/null 2>&1 & echo $!"


def need_sweep() -> None:
    """Raise `Blocked` unless the row can find and end what a command leaves on this host.
    First the kernel must say that this /proc is the row's own (P1). Then the row tries it
    on a process of its own, whose parent has ended (P5). That one stays until the row lets
    go of its pipe, which it does whatever happens, also when it is killed. So it ends on a
    host that refuses a signal too. The row then waits for it, whatever the sweep said."""
    need_own_proc()
    try:
        known = not has_child()[0] or bool(children())
    except Exception as error:
        raise cannot_find(refusal(error)) from error
    if not known:
        raise cannot_find()
    orphan, left, ends = None, Left(), []
    try:
        ends += os.pipe()
        with nothing_left_running() as left:
            argv = ["sh", "-c", TRIAL]
            made = subprocess.run(argv, stdin=ends[0], stdout=subprocess.PIPE)
            orphan = int(made.stdout)
    except (OSError, ValueError) as error:
        left.refused = left.refused or refusal(error)
    finally:
        for end in ends:
            os.close(end)
        if orphan is not None:
            wait_for(orphan)
    if orphan not in left.ended or still_running(left):
        raise cannot_find(left.refused, left.setting)


def wait_for(pid: int) -> None:
    """Until this child, which ends by itself, has ended. If it is no child of this process,
    or none any more, there is nothing to wait for. It never signals."""
    end = time.monotonic() + GONE_SECONDS
    with suppress(Exception):
        while not has_ended(pid) and time.monotonic() < end:
            time.sleep(0.01)


def need_nothing_left(done: Command, left: Left, after: str = "") -> Command:
    """The command, unless the row is not sure that nothing is left after it, or after
    what the row did next."""
    if still := still_running(left):
        raise Blocked(
            "left-running",
            f"after {after or f'`{shlex.join(done.argv)}`'}, {still}. So what that still "
            "does is not known",
            commands=[done],
        )
    return done


def still_running(left: Left) -> str:
    """Why the row is not sure that nothing is left, in the words of a reason, or nothing.
    README.md names the four cases, and this names each that the row knows of (P6). The
    setting that the host did not end is said beside whatever else it refused."""
    said = []
    if left.names:
        said.append(
            f"the row could not end this in {GONE_SECONDS} seconds, which still runs: "
            f"{', '.join(left.names)}"
        )
    if left.hidden:
        said.append(
            f"a process was still there {GONE_SECONDS} seconds later that this host does "
            "not show to the row"
        )
    if left.more:
        said.append(
            f"{GONE_SECONDS} seconds later, and for a second more, there was a process that "
            "had ended each time that the row looked, so it cannot say that no more come"
        )
    if refused := "; ".join(filter(None, (left.refused, left.setting))):
        said.append(
            "this host refused what the row needs to find and end what is left "
            f"({refused})"
        )
    return ", and ".join(said)


def name_of(pid: int) -> str:
    """Not with its arguments, because one of them can be a password."""
    said = look(Path("/proc", str(pid), "comm"))
    if isinstance(said, str):
        return f"process {pid}"
    return as_text(said[0].decode("utf-8", "replace").strip())


def run_jmo(
    jmo: Callable[..., Command],
    folder: Path,
    *args: str,
    setting: dict[str, str] | None = None,
    **more: Path,
) -> tuple[Command, Left]:
    """Each JMo command of these rows, and what it left running. It has a temporary folder
    of its own in the row's folder. That is there before JMo runs, because Python would
    take /tmp without it."""
    own = {"TMPDIR": tempfile.mkdtemp(prefix="tmp-", dir=folder)}
    with nothing_left_running() as left:
        done = jmo(*args, setting=own | (setting or {}), **more)
    return done, left


def change_archive(archive: bytes, program: bytes | None) -> bytes:
    """An archive with `program` in place of its ShellCheck. With None, its ShellCheck
    stays, and every other file gets other content of the same length."""
    changed = io.BytesIO()
    with (
        tarfile.open(fileobj=io.BytesIO(archive)) as old,
        tarfile.open(fileobj=changed, mode="w:xz") as new,
    ):
        for member in old:
            file = old.extractfile(member) if member.isfile() else None
            if file is not None:
                is_tool = PurePosixPath(member.name).name == TOOL
                if is_tool and program is not None:
                    file, member.size = io.BytesIO(program), len(program)
                elif not is_tool and program is None:
                    file = io.BytesIO((b"changed\n" * member.size)[: member.size])
            new.addfile(member, file)
    return changed.getvalue()


def pad(changed: bytes, archive: bytes) -> bytes:
    """Give a changed archive the size of the real one. Ours is the smaller one,
    and an .xz file may end in zeros, four at a time. Its own size is always a
    multiple of four."""
    return changed + bytes(max(0, len(archive) - len(changed)))


def change_in_each_way(archive: bytes, program: bytes) -> dict[str, bytes]:
    """The changed archives, by their case in CHANGED."""
    other_files = change_archive(archive, None)
    return {
        "changed": pad(change_archive(archive, program), archive),
        "unpadded": other_files,
        "other-file": pad(other_files, archive),
    }


def is_reason(line: str) -> bool:
    """Whether a line says that the download is not the right one. That a check is
    made, or passed, or was not made, is no reason."""
    line = ASIDE.sub("", line)
    return bool(FAILED.search(line) or (THING.search(line) and OTHER.search(line)))


def alike(line: str) -> tuple[str, ...]:
    """What makes two lines the same one: all but the times and folders in them.
    `normalise` takes the digests out too, and two of them can be the reason."""
    return normalise(line), *DIGEST.findall(re.sub(r"\S*/", "", line))


def explains(refused: Command, control: Command, sha256: str) -> bool:
    """Whether it prints the sha256 of the file that it refused, or gives such a
    reason, in a line that the install of the real one does not print too."""
    if sha256 in (refused.stdout + refused.stderr).lower():
        return True
    # A line can be of any length, and the patterns take their time with a long one.
    printed, routine = (
        [line.text[:1000] for line in said(command)] for command in (refused, control)
    )
    known = {alike(line) for line in routine}
    return any(is_reason(line) for line in printed if alike(line) not in known)


def expect_refusal(
    row: RowRecord, case: str, refused: Command, control: Command, sha256: str
) -> bool:
    """The install must end by itself, not exit 0, and say what is wrong. `sha256` is
    that of the archive that it got. False if it refused without a reason."""
    ended = row.expect_no_crash(refused, f"{case}-crash")
    code = refused.exit_code
    if ended and code is not None and code < 0:
        ended = False
        row.problem(
            f"{case}-crash",
            f"{case}-crash: signal {-code} ended `{shlex.join(refused.argv)}`",
            detail={"signal": -code},
            command=refused,
        )
    if code == 0:
        row.problem(
            f"{case}-exit",
            f"{case}-exit: `{shlex.join(refused.argv)}` exited 0 with a changed "
            f"archive ({CHANGED[case]})",
            command=refused,
        )
        return True
    return not ended or explains(refused, control, sha256)


def expect_reason(
    row: RowRecord, case: str, refused: Command, asked: list[Request]
) -> None:
    """For a refusal without a reason. It is JMo's fault if nothing but the changed
    archive came."""
    what = (
        "the install failed, and did not print the sha256 of the file that it refused, "
        "or say in a way that README.md lists that the download is not the right one"
    )
    problem = judge_unexplained([one.kind for one in asked])
    if problem != JUDGED:
        raise not_judged(problem, what, asked, "why JMo refused", refused)
    row.problem(f"{case}-unexplained", f"{case}-unexplained: {what}", command=refused)


def look(path: Path) -> tuple[bytes, int] | str:
    """A plain file's content and mode, or why they cannot be seen. That is never the
    same as what the file was."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return "no plain file"
        return path.read_bytes(), path.lstat().st_mode
    except OSError as error:
        return type(error).__name__


def is_there(path: Path) -> bool | None:
    """Whether there is a file at this path, or None when the row cannot tell."""
    try:
        return stat.S_ISREG(path.stat().st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return None


def is_the_same(path: object, own: Path) -> bool:
    try:
        return isinstance(path, str) and os.path.samefile(path, own)
    except (OSError, ValueError):
        return False


# What a request brought: see `kind_of`.
KINDS = {
    "changed": "the changed archive",
    "real": "the real archive",
    "text": "a plain text",
    "another": "a file that is neither the real archive nor a plain text",
    "unseen": "something that the row could not see",
    "failed": "nothing, because it failed",
    "open": "nothing that is known, because it did not end",
}
# What the row sees in ~/.jmo/bin.
COPIES = {
    "pinned": f"JMo installed the pinned {TOOL}",
    "other": f"JMo installed a {TOOL} that does not give the pinned version",
    "none": f"JMo installed no {TOOL}",
    "hidden": f"the row cannot look into the folder where JMo installs {TOOL}",
}
JUDGED = "judged"


def judge_real(kinds: Collection[str], copy: str) -> str:
    """JUDGED if the row saw enough of an install that was to get the real archive, or
    else the problem for which it is `blocked`. It takes the kind of each request, and
    one of COPIES."""
    came = set(kinds)
    if "another" in came:
        return "download-not-seen"
    if copy == "pinned":
        return JUDGED
    if copy == "other":
        seen = "real" in came and not came & {"unseen", "open"}
        return JUDGED if seen else "download-not-seen"
    if came & {"failed", "open"}:
        return "download-failed"
    if copy == "hidden":
        return "copy-not-seen"
    return JUDGED if came == {"real"} else "download-not-seen"


def judge_changed(kinds: Collection[str]) -> str:
    """The same for an install that was to get a changed archive: every archive that JMo
    got must have been a changed one."""
    came = set(kinds)
    seen = "changed" in came and came <= {"changed", "text", "failed"}
    return JUDGED if seen else "changed-not-delivered"


def judge_unexplained(kinds: Collection[str]) -> str:
    """The same for a refusal without a reason, in an install that `judge_changed` lets
    through. JMo can have refused because something else that it needs did not come."""
    came = set(kinds)
    if came == {"changed"}:
        return JUDGED
    return "download-failed" if "failed" in came else "download-not-seen"


UNKNOWN = download.Record("a program", False, [])


def name_an_address(words: list[str]) -> bool:
    """As the stand-in writes them for a request that it understands."""
    known = ("://" in word or word == download.NOT_RECORDED for word in words)
    return bool(words) and all(known)


def outcome(path: Path) -> download.Record:
    """What a record says of its request, or UNKNOWN if the stand-in writes no such
    record: it has every field, each has its type, and they agree with one another. The
    marker of a request that has no record is one of those."""
    with suppress(Exception):
        fields = json.loads(look(path)[0])
        said = download.Record(**fields)
        end = type(None) if said.exit is None else int
        types = [str, bool, list, end, end, bool, bool]
        if (
            path.suffix == ".json"
            and fields.keys() == set(download.Record._fields)
            and [type(field) for field in said] == types
            and said.program in download.WORDS
            and all(type(word) is str for word in said.addresses)
            and (not said.understood or name_an_address(said.addresses))
            and (said.exit is None or (0 <= said.exit <= 255 and said.ended > 0))
            and said.text + said.changed <= (said.understood and said.exit == 0)
        ):
            return said
    return UNKNOWN


def kind_of(one: download.Record, kept: bytes | None, sha256: str) -> str:
    """One of KINDS, from the record of a request, what the stand-in kept of what it
    brought, and the real archive's sha256."""
    if one.exit is None:
        return "open"
    if one.exit != 0:
        return "failed"
    if one.changed:
        return "changed"
    if one.text:
        return "text"
    if not one.understood or kept is None:
        return "unseen"
    return "real" if hashlib.sha256(kept).hexdigest() == sha256 else "another"


class Request(NamedTuple):
    record: download.Record
    kind: str
    kept: bytes | None


class Downloads:
    """What JMo asked the stand-ins for `curl` and `wget` during one install. Their
    folder is `state`: see jmo_gate/download.py. `sha256` is the real archive's."""

    def __init__(self, row: RowRecord, state: Path, sha256: str) -> None:
        self.row, self.state, self.sha256 = row, state, sha256
        for name in ("requests", "fetched"):
            (state / name).mkdir(parents=True)

    def asked(self) -> list[Request]:
        try:
            paths = sorted((self.state / "requests").iterdir())
        except OSError:
            paths = [self.state / "requests"]
        every = []
        for path in paths:
            record, kept = outcome(path), look(self.state / "fetched" / path.stem)
            content = None if isinstance(kept, str) else kept[0]
            kind = kind_of(record, content, self.sha256)
            every.append(Request(record, kind, content))
        self.row.keep(
            f"{self.state.name}-requests.json",
            json.dumps(
                [{"kind": it.kind} | it.record._asdict() for it in every], indent=2
            )
            + "\n",
        )
        return every

    def change(self, archive: bytes, changed: bytes) -> None:
        """What the install is to get in place of `archive`."""
        (self.state / "archive").write_bytes(archive)
        (self.state / "changed").write_bytes(changed)


def not_judged(
    problem: str, what: str, asked: list[Request], unknown: str, install: Command
) -> Blocked:
    """`what` the row found, one request of each kind that it saw, and what is
    `unknown` because of that."""
    saw = "; ".join(
        f"{KINDS[kind]} ({shown(one.record)})"
        for kind, one in {one.kind: one for one in asked}.items()
    )
    return Blocked(
        problem,
        f"{what}. The row saw {'requests that brought ' if saw else 'no request to '}"
        f"{saw or 'curl or wget'}. So {unknown} is not known",
        commands=[install],
    )


def shown(one: download.Record) -> str:
    """A request, in the words of its record."""
    how = "no known end" if one.exit is None else f"exit {one.exit}"
    where = " ".join(map(as_text, one.addresses)) or download.NOT_RECORDED
    return f"{one.program}, {how}, address: {where}"


def need_end(install: Command, left: Left, asked: list[Request]) -> None:
    """Raise `Blocked` if the gate had to stop an install, or the row is not sure that
    nothing is left of it. A slow download can take all the time there is, so what JMo had
    not done by then is not its fault."""
    if install.timed_out:
        still = still_running(left)
        what = "the gate stopped the install at its time limit"
        what += f", and {still}" if still else ""
        unknown = "how it would have ended"
        raise not_judged("install-not-ended", what, asked, unknown, install)
    need_nothing_left(install, left)


def need_real_install(
    run: Run,
    downloads: Downloads,
    install: Command,
    left: Left,
    home: Path,
    pin: str,
) -> tuple[list[Request], str | None]:
    """The requests of an install that was to get the real archive, and the version that
    its copy gives, if there is one. Raise `Blocked` if it cannot be judged."""
    asked, version = downloads.asked(), None
    need_end(install, left, asked)
    kinds = [one.kind for one in asked]
    unknown = f"whether JMo had the right {TOOL} to install, and all that it needs,"
    if "another" in kinds:  # whatever the copy says, so it does not run
        what = "another file than the real archive came"
        raise not_judged(judge_real(kinds, "none"), what, asked, unknown, install)
    there = is_there(home / ".jmo" / "bin" / TOOL)
    copy = "hidden" if there is None else "none"
    if there:
        with nothing_left_running() as copys:
            version = as_text(run.installed(home, [TOOL]).get(TOOL, "none"))
        asking = f"the row asked the {TOOL} in ~/.jmo/bin for its version"
        need_nothing_left(install, copys, asking)
        copy = "pinned" if version == pin else "other"
    problem = judge_real(kinds, copy)
    if problem != JUDGED:
        raise not_judged(problem, COPIES[copy], asked, unknown, install)
    return asked, version


def need_pin(run: Run, row: RowRecord) -> str:
    with guard(row, "versions.yaml"):
        pin = run.pinned(TOOL)
    if pin is None:
        row.stop("no-pin", f"versions.yaml does not pin {TOOL}")
    return pin


def need_archive_pin(version: str) -> str:
    """The sha256 of the archive that JMo is to install."""
    machine, version = platform.machine(), as_text(version)
    if machine != "x86_64":
        raise Blocked(
            "no-archive-pin",
            f"the gate knows the archive of {TOOL} for Linux x86_64 alone, and this host "
            f"is {machine}",
        )
    if version not in ARCHIVES:
        raise Blocked(
            "no-archive-pin",
            f"the gate does not know the archive of {TOOL} {version}. Add the sha256 of "
            f"{TOOL}-v{version}.linux.x86_64.tar.xz to ARCHIVES in "
            f"journeys/{Path(__file__).name}",
        )
    return ARCHIVES[version]


def downloaders(run: Run) -> dict[str, str]:
    """The host's own `curl` and `wget`, by name. JMo needs one of them."""
    found = {name: shutil.which(name, path=run.host_path) for name in download.WORDS}
    if not any(found.values()):
        raise Blocked(
            "no-downloader",
            f"this host has no {' and no '.join(found)}, and JMo needs one of them to "
            f"download {TOOL}",
        )
    return {name: real for name, real in found.items() if real}


def folder_with_jmo(
    run: Run, row: RowRecord, folder: Path, reals: dict[str, str], state: Path
) -> Path:
    """A folder for the PATH of one install, with `jmo` and the stand-ins for the
    host's `curl` and `wget`."""
    folder.mkdir(parents=True)
    (folder / "jmo").symlink_to(run.bin / "jmo")
    for name, real in reals.items():
        script = stand_in(folder / name, downloader(state, real))
        row.keep(f"{state.name}-{name}.sh", script)
    return folder


def expect_copy(row: RowRecord, copy: str | None, pin: str, key: str) -> None:
    """The copy in ~/.jmo/bin must give the pinned version, when it is asked itself."""
    if copy != pin:
        row.problem(
            key,
            f"{key}: the {TOOL} in ~/.jmo/bin says {copy}, and versions.yaml pins {pin}"
            if copy
            else f"{key}: there is no {TOOL} in ~/.jmo/bin that can be run",
            detail={"expected": pin, "got": copy},
        )


@pytest.fixture
def folder(run: Run, folder: Path) -> Iterator[Path]:
    """The row's folder. JMo can lock a folder that it can write to, and then the gate
    could not remove it at the end. All of those are in here, but for the one of the older
    copy that is not in the folder where `jmo` is started."""
    try:
        yield folder
    finally:
        unlock(folder)
        unlock(run.work / OUTSIDE)


def unlock(folder: Path) -> None:
    """Give this folder and all in it their access back. It follows no link."""
    if folder.is_symlink():
        return
    with suppress(Exception):
        folder.chmod(0o700)
        for path, names, _ in os.walk(folder):
            for name in (Path(path, name) for name in names):
                if not name.is_symlink():
                    name.chmod(0o700)


@pytest.mark.row("J02.1863")
def test_a_forced_install_is_used_whatever_older_shellcheck_there_is(
    run: Run,
    row: RowRecord,
    folder: Path,
    jmo: Callable[..., Command],
    findings: Callable[[str, str], set[Finding]],
) -> None:
    run.need_platform("linux", "Linux, for its stand-ins")
    pin = need_pin(run, row)
    sha256 = need_archive_pin(pin)
    reals = downloaders(run)
    need_sweep()
    (folder / "project").mkdir()
    (folder / "project" / "run.sh").write_bytes(SCRIPT)
    (folder / "project" / ".shellcheckrc").write_bytes(b"# Nothing is set here.\n")
    older_ran = folder / "older-ran.txt"
    places = {}
    # All before JMo runs for the first time, so that it cannot be in the way.
    for case, there in OLDER.items():
        downloads = Downloads(row, folder / "downloads" / case, sha256)
        bin_dir = folder_with_jmo(
            run, row, folder / "path" / case, reals, downloads.state
        )
        path, older = [str(bin_dir), run.host_path], None
        if there:
            version, ahead = there
            # `jmo` is started in `folder`. The names of the folders say nothing.
            place = folder / "opt" if ahead else run.work / OUTSIDE
            older = stand_in(place / "bin" / TOOL, older_copy(version, older_ran))
            row.keep(f"{case}-shellcheck.sh", older)
            path.insert(0 if ahead else 1, str(older.parent))
        made = look(older) if older else None
        places[case] = downloads, os.pathsep.join(path), older, made

    for case, (downloads, path, older, made) in places.items():
        home = folder / f"{case}-home"
        own = home / ".jmo" / "bin" / TOOL

        def ask(
            *args: str, home: Path = home, path: str = path
        ) -> tuple[Command, Left]:
            return run_jmo(jmo, folder, *args, home=home, setting={"PATH": path})

        with guard(row, f"{case}: what the install left"):
            install, left = ask("tools", "install", "--yes", "--force", TOOL)
            _, copy = need_real_install(run, downloads, install, left, home, pin)
            row.expect_exit(install, 0, f"{case}-exit")
            expect_copy(row, copy, pin, f"{case}-copy")

        with guard(row, f"{case}: what `jmo tools check --json` printed"):
            check = need_nothing_left(*ask("tools", "check", "--json", TOOL))
            row.expect_exit(check, 0, f"{case}-check-exit")
            status = json.loads(check.stdout)["tools"][TOOL]
            claim, used = status["installed_version"], status["binary_path"]
            if copy and claim != copy:  # with no copy, the problem above says so
                row.problem(
                    f"{case}-check",
                    f"{case}-check: `jmo tools check` says {TOOL} is {as_text(claim)}, "
                    f"and the copy in ~/.jmo/bin says {copy}",
                    detail={"claimed": as_text(claim), "got": copy},
                )
            if copy and not is_the_same(used, own):
                row.problem(
                    f"{case}-check-path",
                    f"{case}-check-path: `jmo tools check` says JMo uses "
                    f"{as_text(used)}, and not the copy in ~/.jmo/bin",
                )

        with guard(row, f"{case}: what the scan left"):
            # What the install and the check did with the older copy is not the scan's.
            ran_before = look(older_ran)
            # With --no-install, the scan cannot install what the command did not.
            argv = ("scan", "--repo", "project", "--tools", TOOL, "--no-install")
            more = ("--results-dir", f"{case}-results", "--no-store-history")
            scan = need_nothing_left(*ask(*argv, *more))
            row.expect_exit(scan, 0, f"{case}-scan-exit")
            found = RULE in {one.rule for one in findings(f"{case}-results", TOOL)}
            ran_now = look(older_ran)
            ran_older = ran_now != ran_before
            if ran_older and not isinstance(ran_now, str):
                row.keep(f"{case}-older-ran.txt", ran_now[0].decode("utf-8", "replace"))
            if ran_older or not found:
                row.problem(
                    f"{case}-scan",
                    f"{case}-scan: the scan "
                    + (f"ran the older {TOOL} on the PATH" if ran_older else "ended")
                    + ("" if found else f", and did not report {RULE}"),
                    detail={"found": found, "ran-older": ran_older},
                )
            if older and look(older) != made:
                row.problem(
                    f"{case}-touched",
                    f"{case}-touched: JMo changed or removed the older {TOOL} on the "
                    "PATH, which is not its own",
                )


@pytest.mark.row("J02.1587")
def test_a_changed_shellcheck_download_is_refused(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    run.need_platform("linux", "Linux, for its stand-ins")
    pin = need_pin(run, row)
    sha256 = need_archive_pin(pin)
    reals = downloaders(run)
    need_sweep()
    started = folder / "started.txt"
    # All before JMo runs for the first time, so that it cannot be in the way.
    places = {}
    for case in ("control", *CHANGED):
        downloads = Downloads(row, folder / "downloads" / case, sha256)
        path = folder / "path" / case
        places[case] = (
            downloads,
            folder_with_jmo(run, row, path, reals, downloads.state),
            folder / f"{case}-home",
        )

    def install(case: str) -> tuple[Command, Left]:
        _, bin_dir, home = places[case]
        argv = ("tools", "install", "--yes", "--force", TOOL)
        return run_jmo(jmo, folder, *argv, home=home, bin_dir=bin_dir)

    downloads, _, home = places["control"]
    with guard(row, "control: what the install left"):
        control, left = install("control")
        asked, copy = need_real_install(run, downloads, control, left, home, pin)
        if not row.expect_exit(control, 0, "control-exit"):
            return  # it refuses the real one too, so refusing a changed one says nothing
        expect_copy(row, copy, pin, "control-copy")
    program = other_program(pin, started)
    row.keep("changed-shellcheck.sh", program)
    try:
        archive = next((one.kept for one in asked if one.kind == "real"), None)
        if archive is None:
            raise ValueError(
                "JMo did not get it from curl or wget as the row knows them"
            )
        changed = change_in_each_way(archive, program.encode())
        for case, content in changed.items():
            places[case][0].change(archive, content)
    except Exception as error:
        raise Blocked(
            "changed-not-delivered",
            "there is no changed archive to give to JMo, because the real one could not "
            f"be read or changed: {as_text(str(error))}. So whether JMo refuses one is "
            "not known",
            commands=[control],
        ) from error

    for case in CHANGED:
        downloads, _, home = places[case]
        own = home / ".jmo" / "bin" / TOOL
        with guard(row, f"{case}: what the install left"):
            ran_before = look(started)
            refused, left = install(case)
            # Before anything here can run the changed program.
            ran_now = look(started)
            if ran_now != ran_before and not isinstance(ran_now, str):
                row.keep(f"{case}-started.txt", ran_now[0].decode("utf-8", "replace"))
            asked = downloads.asked()
            need_end(refused, left, asked)
            problem = judge_changed([one.kind for one in asked])
            if problem != JUDGED:
                what = "the row did not see that JMo got the changed archive alone"
                unknown = "whether JMo refuses the changed one"
                raise not_judged(problem, what, asked, unknown, refused)
            got = hashlib.sha256(changed[case]).hexdigest()
            explained = expect_refusal(row, case, refused, control, got)
            if ran_now != ran_before:
                row.problem(
                    f"{case}-ran",
                    f"{case}-ran: JMo ran the {TOOL} of the changed archive",
                )
            # JMo also looks for a tool in a folder of the tool's name.
            there = {is_there(own), is_there(own / TOOL)}
            if True in there:
                row.problem(
                    f"{case}-installed",
                    f"{case}-installed: the {TOOL} of a changed archive "
                    f"({CHANGED[case]}) is in ~/.jmo/bin",
                )
            if not explained:
                expect_reason(row, case, refused, asked)
            if None in there and True not in there:
                unknown = f"whether JMo installed a changed {TOOL} ({CHANGED[case]})"
                raise not_judged(
                    "copy-not-seen", COPIES["hidden"], asked, unknown, refused
                )
