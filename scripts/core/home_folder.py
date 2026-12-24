"""Which home folder JMo accepts.

Every file under `scripts/` that starts on its own and uses the home folder asks
this first. So this module, `search_path.py` that it imports, and the packages they are
in need only the standard library: the question can be asked where nothing else is
installed.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from scripts.core.search_path import TOO_LONG, UNDER_PROC, folder_problem


def home_folder_refusal() -> str | None:
    """Why JMo does not run with this home folder, or None when it does.

    The home folder must be an absolute path. A relative one is refused, not
    resolved against the working folder. So is one that Python cannot determine, one
    whose path leads through /proc, itself or by a symbolic link, and one that is too
    long to be checked.

    The message names what `Path.home()` reads: HOME, or on Windows USERPROFILE,
    and HOMEDRIVE with HOMEPATH when that is not set.

    Returns:
        One line for the user, or None
    """
    problem: str | None
    try:
        problem = folder_problem(Path.home())
        if problem is None:
            return None
    except RuntimeError:
        problem = "cannot be determined"

    names = ["HOME"]
    if sys.platform == "win32":
        names = ["USERPROFILE"]
        if "USERPROFILE" not in os.environ and "HOMEPATH" in os.environ:
            names = ["HOMEDRIVE", "HOMEPATH"]
    values = " and ".join(
        f"{name} is {os.environ[name]!r}"
        if name in os.environ
        else f"{name} is not set"
        for name in names
    )
    needed = "an absolute path"
    if problem in (UNDER_PROC, TOO_LONG):
        needed = "an ordinary absolute path"
    return f"jmo: the home folder {problem}: {values}. It must be {needed}."
