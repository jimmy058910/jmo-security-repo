"""Path checks that tell "not there" from "cannot tell", on every Python.

`Path.exists()`, `is_dir()` and `is_file()` raise on Python 3.12 and 3.13 when
the OS refuses to answer, as it does for anything under a directory this
process may not search (`PermissionError`). On 3.14 they return False instead,
so an unreadable path reads as a missing one and an `except OSError` around the
check never runs (#1747). `Path.stat()` raises on all three.

Use these where the two need different answers: where unreadable must be said,
or must not pass for "nothing here". Where an unreadable path may count as
absent, the `Path` methods are fine inside an `except OSError`.
"""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

# What 3.12's and 3.13's `Path` methods answer False for; they raise the rest.
# EBADF is macOS's `stat` on some paths, and ELOOP is a symlink that leads back
# to itself.
_MISSING_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP})
# Windows: a drive that is not ready, a name Windows does not allow, and a link
# that leads back to itself. Their errno is EACCES or EINVAL.
_MISSING_WINERRORS = frozenset({21, 123, 1921})


def _stat(path: Path) -> os.stat_result | None:
    """The path's stat (a symlink's target's), or None when nothing is there.

    Raises:
        OSError: the OS would not say.
    """
    try:
        return path.stat()
    except OSError as exc:
        if (
            exc.errno in _MISSING_ERRNOS
            or getattr(exc, "winerror", None) in _MISSING_WINERRORS
        ):
            return None
        raise
    except ValueError:  # a NUL character: no path can hold one
        return None


def probe_exists(path: Path) -> bool:
    """`path.exists()`, raising OSError on every Python when it cannot tell."""
    return _stat(path) is not None


def probe_is_dir(path: Path) -> bool:
    """`path.is_dir()`, raising OSError on every Python when it cannot tell."""
    found = _stat(path)
    return found is not None and stat.S_ISDIR(found.st_mode)


def probe_is_file(path: Path) -> bool:
    """`path.is_file()`, raising OSError on every Python when it cannot tell."""
    found = _stat(path)
    return found is not None and stat.S_ISREG(found.st_mode)
