"""What a scan did, written for the `jmo wizard` that started it (#1760).

An internal handshake, not a setting for users. In native mode, outside
Windows, the wizard runs `jmo scan` or `jmo ci` as a child process and passes it
one open handle, an anonymous temporary file with no name in any folder by the
time the child starts, whose number is in `JMO_WIZARD_OUTCOME_FILE`. The child
keeps one JSON object there: `started` once it begins, `scanned` once it has
written this run's scan metadata, `reporting` just before its report writes any
file, and `ended` last, when `main()` returns or raises. After a failed note
nothing more is written, so a record with `ended` holds every fact the run
noted, and the wizard trusts no other. The record says only whether this run's
report reached its writers. Without the variable nothing is written. Nothing
here raises or changes an exit code.
"""

from __future__ import annotations

import json
import os
import stat
import sys

VARIABLE = "JMO_WIZARD_OUTCOME_FILE"

_fd: int | None = None
_record: dict[str, object] = {}


def begin(take: bool = True) -> None:
    """Forget any earlier handle and take the variable out of the environment.
    With `take`, keep the handle it names when that is an open, regular, empty,
    writable file numbered 3 or more with no name left in any folder, as the
    wizard's anonymous file is, and stop any tool the scan starts inheriting
    it. Anything else is left alone."""
    global _fd
    _fd = None
    _record.clear()
    value = os.environ.pop(VARIABLE, None)
    if not take or value is None or sys.platform == "win32":
        return
    try:
        fd = int(value)
        if fd < 3:
            return
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != 0:
            return
        if info.st_nlink != 0:  # a named file, a log for one, is not the wizard's
            return
        import fcntl  # POSIX only, like the handle

        if fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY:
            return
        os.set_inheritable(fd, False)
    except (ValueError, OverflowError, OSError):
        return
    _fd = fd
    note(started=True)


def note(**facts: object) -> None:
    """Add facts to the record and write all of it through the handle, from
    offset 0, when begin() kept one. If that fails, the file is emptied through
    the handle, so that the wizard finds no record, and nothing more is written.
    Emptying is best effort: if it fails too, an earlier record or part of this
    one remains, and no `ended` follows it."""
    global _fd
    if _fd is None:
        return
    _record.update(facts)
    try:
        data = json.dumps(_record).encode("utf-8")
        if os.pwrite(_fd, data, 0) != len(data):
            raise OSError("the record was written in part")
        os.ftruncate(_fd, len(data))
    except Exception:  # Acceptable: reporting the outcome must not fail the scan
        try:
            os.ftruncate(_fd, 0)
        except OSError:
            pass
        _fd = None
