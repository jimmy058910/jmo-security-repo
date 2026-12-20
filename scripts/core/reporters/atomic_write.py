"""Atomic report writes shared by every reporter.

A report must never be truncated in place: a crash while writing would leave a
partial file over the previous good one. Write to a temporary file in the same
directory, fsync it, then replace the target with os.replace().
"""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path


def atomic_write_text(
    path: Path | str,
    text: str,
    *,
    encoding: str = "utf-8",
    newline: str | None = None,
) -> None:
    """Write ``text`` to ``path`` atomically via a temp file and os.replace().

    An existing report keeps its permissions, and a symlink stays a link: the
    file it points to is the one replaced. Anything that is not a regular file
    (``/dev/stdout``, a named pipe) is written to directly, because it holds no
    earlier report to protect and must not be replaced by a plain file.
    """
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    try:
        # Asked before the path is resolved: when stdout is a pipe,
        # /dev/stdout resolves to a name that does not exist.
        existing = os.stat(path).st_mode
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing):
        with open(path, "w", encoding=encoding, newline=newline) as handle:
            handle.write(text)
        return

    target = Path(os.path.realpath(path))
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as handle:
            if existing is not None:
                os.chmod(tmp, stat.S_IMODE(existing))
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
