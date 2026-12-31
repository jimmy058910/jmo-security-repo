"""Take the place of `curl` or `wget`, and change one file on its way to JMo.

    python -I -B download.py PARENT MARKER STATE REAL [WORD...]

J02.1587 and J02.1863 put a script that runs this on `jmo`'s PATH. PARENT is the
number of the process that started that script, REAL is the program it stands for,
and the WORDs are the request, as JMo made it. MARKER is a file that the script made
in requests/ when it started, or empty if it could not.

**The real program always runs, with the same words, and does all that JMo asked
for.** This never answers a request itself. When the program has ended well, and
the request is one that `understand` knows, this may put other content in the file
that the program was to write. An error on that way leaves the file as the program
left it, and JMo gets the program's own exit code. That holds for a JMo, a download and
a host as README.md describes them, under "What these rows guard against".

**A request has ended when its record says so.** That is the last thing that this
writes, after all else that it does, and then it ends at once. A JMo that stops it by
then leaves a record without an end, or the marker of a request without a record.

**It ends with the process that started it, and the real program ends with it.** That
process is not JMo when JMo starts it through another program, such as `timeout`. So the
row also ends all that a JMo command left: see `nothing_left_running` in the journey.

STATE is a folder of one install, with these in it:

    requests/      One file for each request: its marker, and then its `Record`. The
                   row knows nothing else about a request.
    fetched/       For the row to read: what a request brought that `understand`
                   knows, under the name of its file in requests/.
    archive        When this file and the next are there, and the program brought the
    changed        content of `archive`, JMo gets that of `changed`. Nothing is kept
                   in fetched/ then.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

# From `_get_download_command` in scripts/cli/tool_installer.py, which `_download`
# runs: `curl -fsSL -o FILE URL`, and `wget -q -O FILE URL`. For each program: its
# flags, which can be written together, and the two names of the option for the
# output. wget also takes `--output-document=FILE`. curl 8.14 refuses `--output=FILE`.
WORDS = {
    "curl": ("fsSL", "o", "--output"),
    "wget": ("q", "O", "--output-document"),
}
# One address. With braces or brackets, curl can take it as several.
URL = re.compile(r"https?://[^\s{}\[\]]+")
NOT_RECORDED = "not recorded"


class Record(NamedTuple):
    program: str
    understood: bool
    # Of each word with an address in it: see `address`.
    addresses: list[str]
    # The program's exit code, and when the request ended, by a clock that never goes
    # back. They are None until the last write, and stay so if the program never ran.
    exit: int | None = None
    ended: int | None = None
    # The file that it was to write holds plain text, so no archive and no program.
    text: bool = False
    # JMo got the changed archive in the place of the real one.
    changed: bool = False


def understand(program: str, words: list[str]) -> str | None:
    """The file that a request writes, or None if any word of it is not known here."""
    flags, short, long = WORDS[program]
    known = re.compile(rf"-[{flags}]*(?:{short}(.*))?", re.DOTALL)
    urls, files = [], []
    left = iter(words)
    for word in left:
        if word == long:
            files.append(next(left, ""))
        elif program == "wget" and word.startswith(f"{long}="):
            files.append(word.removeprefix(f"{long}="))
        elif word.startswith("-"):
            match = known.fullmatch(word)
            if match is None or word == "-":
                return None
            if match[1] is not None:
                files.append(match[1] or next(left, ""))
        else:
            urls.append(word)
    if len(files) != 1 or len(urls) != 1 or not URL.fullmatch(urls[0]):
        return None
    return None if files[0].startswith("-") else files[0] or None


def address(word: str) -> str:
    """Its scheme, host and path. If there is any doubt what is in it, nothing of it is
    recorded, because a part of it can be a password. Nor is one with an IPv6 address,
    whose brackets would be lost here."""
    try:
        parts = urlsplit(word)
        known = parts.port is None or parts.port >= 0  # it raises if it is no number
        host = parts.hostname or ""
    except ValueError:
        return NOT_RECORDED
    plain = word.isascii() and word.isprintable() and not set(word) & set(" @\\")
    named = host and ":" not in host
    if known and plain and named and parts.scheme in ("http", "https"):
        return f"{parts.scheme}://{host}{parts.path}"
    return NOT_RECORDED


def save(path: Path, content: bytes) -> None:
    """Whole or not at all, and for the row to read, whatever umask JMo has."""
    part = path.with_suffix(".part")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    with open(os.open(part, flags), "wb") as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(content)
    part.replace(path)


def record(note: Path, about: Record) -> None:
    save(note, json.dumps(about._asdict()).encode())


def end_with(parent: int) -> Callable[[], None]:
    """What a process calls so that it is killed when this parent of it ends. No program
    can block that signal. It is an error if that cannot be had, or the parent is gone.
    Linux only, as these rows are."""
    prctl = ctypes.CDLL(None).prctl

    def in_the_child() -> None:
        # PR_SET_PDEATHSIG. If the parent ended before that, no signal will come.
        if prctl(1, signal.SIGKILL) != 0 or os.getppid() != parent:
            raise OSError("this could go on without its parent")

    return in_the_child


def stamp(now: os.stat_result) -> tuple[int, ...]:
    """This changes when the file is written, or is another one."""
    return now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns, now.st_ctime_ns


def read(file: str) -> tuple[bytes, os.stat_result] | None:
    """A plain file, or None if nothing is there. All else is an error."""
    try:
        now = os.lstat(file)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(now.st_mode):
        raise OSError(f"{file} is no plain file")
    with open(os.open(file, os.O_RDONLY | os.O_NOFOLLOW), "rb") as there:
        return there.read(), os.fstat(there.fileno())


def is_text(content: bytes) -> bool:
    try:
        return b"\0" not in content and content.decode("utf-8") is not None
    except UnicodeDecodeError:
        return False


def put(out: int, content: bytes, was: os.stat_result) -> None:
    """Make this the content of an open file, with the times that it had."""
    at = 0
    while at < len(content):
        at += os.pwrite(out, content[at:], at)
    os.ftruncate(out, len(content))
    os.utime(out, ns=(was.st_atime_ns, was.st_mtime_ns))


def look(
    file: str, before: bytes | None, state: Path, name: str, about: Record
) -> tuple[Record, bytes | None]:
    """See what the program brought. Keep it for the row under this name, or give JMo the
    changed archive in its place. Returns what to record, and the real archive if JMo's
    file does not have it any more."""
    now = read(file)
    if now is None or now[0] == before:
        return about, None  # it brought nothing, or nothing new
    content, was = now
    about = about._replace(text=is_text(content))
    if not (state / "changed").exists():
        with suppress(OSError):  # then the row has not seen it, but for a text
            save(state / "fetched" / name, content)
        return about, None
    if content != (state / "archive").read_bytes():
        return about, None
    changed = (state / "changed").read_bytes()
    out = os.open(file, os.O_WRONLY | os.O_NOFOLLOW)
    try:
        if stamp(os.fstat(out)) != stamp(was):
            return about, None
        try:
            put(out, changed, was)
        except BaseException:
            put(out, content, was)
            raise
    finally:
        os.close(out)
    return about._replace(text=False, changed=True), content


def put_back(file: str, content: bytes) -> None:
    out = os.open(file, os.O_WRONLY | os.O_NOFOLLOW)
    try:
        put(out, content, os.fstat(out))
    finally:
        os.close(out)


def main(state: Path, real: str, words: list[str], marker: str = "") -> int:
    program = Path(real).name
    file = understand(program, words)
    note = state / "requests" / f"{time.monotonic_ns()}-{os.getpid()}.json"
    addresses = [address(word) for word in words if "://" in word]
    about = Record(program, file is not None, addresses)
    with suppress(Exception):
        record(note, about)
        if marker:  # the record says now that there was a request
            os.unlink(marker)
    before = None
    if file is not None:
        try:
            before = (read(file) or (None,))[0]
        except OSError:
            file = None  # what it holds is not known, so it is left alone
    # Where this signal is ignored, no exit code of a child would come here.
    inherited = signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    end_with_this = end_with(os.getpid())

    def in_the_child() -> None:
        signal.signal(signal.SIGCHLD, inherited)
        end_with_this()

    try:
        # With JMo's own input, output and open files.
        done = subprocess.run(
            [program, *words],
            executable=real,
            close_fds=False,
            preexec_fn=in_the_child,
        )
    except (OSError, subprocess.SubprocessError):
        return 1  # it did not run, so there is no end to record
    code = done.returncode if done.returncode >= 0 else 128 - done.returncode
    about, taken = about._replace(exit=code), None
    if file is not None and code == 0:
        # JMo has its download, whatever goes wrong here.
        with suppress(Exception):
            about, taken = look(file, before, state, note.stem, about)
    try:
        record(note, about._replace(ended=time.monotonic_ns()))
    except Exception:
        if file is not None and taken is not None:
            with suppress(Exception):
                put_back(file, taken)
    return code


if __name__ == "__main__":
    parent, marker, state, real, *words = sys.argv[1:]
    # This ends when the process that started it does.
    try:
        end_with(int(parent))()
    except OSError:
        os._exit(1)
    # At once, because JMo can be counting the time, and the record has its end.
    os._exit(main(Path(state), real, words, marker))
