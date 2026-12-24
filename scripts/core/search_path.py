"""Which folders JMo, and what it starts, look in for a program or a module, and by
which path JMo takes a program that it finds, or its own Python.

Every file under `scripts/` that starts on its own and uses the home folder calls
`settle_search_paths()` once `home_folder_refusal()` has accepted that folder, and
before it looks up or starts anything. This module imports only the standard library:
`home_folder.py`, which is asked where nothing else is installed, imports it.
"""

from __future__ import annotations

import errno
import os
import sys
from collections.abc import Iterable
from pathlib import Path, PurePath, PurePosixPath

NOT_ABSOLUTE = "is not an absolute path"
UNDER_PROC = "is under /proc"
TOO_LONG = "is too long to be checked"

# As many symbolic links as Linux follows in one path. A longer chain is a loop.
_MOST_LINKS = 40

# The variables whose line on standard error this process has printed.
_said: set[str] = set()


def folder_problem(folder: PurePath) -> str | None:
    """Why this is not an ordinary absolute folder path, or None when it is one.

    The one rule for the home folder, an entry of PATH and an entry of PYTHONPATH, and
    for the path of a program (`ordinary_path`). None of them need exist. On Windows
    an absolute path has a drive or a network share, and a root: `C:tools` and
    `\\tools` have only one of the two. Elsewhere a path under /proc is not an
    ordinary one, and neither is one with a step whose name is too long to be read.
    """
    if not folder.is_absolute():
        return NOT_ABSOLUTE
    if isinstance(folder, PurePosixPath):
        return _problem_on_the_way(str(folder))
    return None


def _problem_on_the_way(path: str) -> str | None:
    """UNDER_PROC when /proc, or a path under it, is a step on the way along this
    path, TOO_LONG when the system says that of the name of a step, and else None.

    Each symbolic link is followed when it is reached, one at a time, and `..` is
    the parent of the folder that the links before it lead to. So the name of a step
    can be longer than the path. A link that cannot be read for another reason is
    taken as an ordinary name, and a loop ends the walk.
    """
    here = "/"
    links = 0
    ahead = path.split("/")[::-1]
    while ahead:
        name = ahead.pop()
        if name in ("", "."):
            continue
        if name == "..":
            here = os.path.dirname(here)
            continue
        here = os.path.join(here, name)
        if here == "/proc":
            return UNDER_PROC
        try:
            target = os.readlink(here)
        except OSError as error:
            if error.errno == errno.ENAMETOOLONG:
                return TOO_LONG
            continue
        links += 1
        if links > _MOST_LINKS:
            return None
        here = "/" if target.startswith("/") else os.path.dirname(here)
        ahead.extend(target.split("/")[::-1])
    return None


def absolute(path: str) -> str:
    """The path as it is when it is absolute, and else counted from the working
    folder, which is the one JMo was started in. `..` stays and no link is followed:
    `..` after a link is the parent of the folder that the link leads to."""
    return path if PurePath(path).is_absolute() else str(Path(path).absolute())


def ordinary_path(path: str | Path) -> str | None:
    """This path of a program, or None when it is not an ordinary absolute one.

    A relative one is counted from the working folder first. Every lookup asks this
    for each place where it finds a program, and goes on when the answer is None.
    """
    whole = absolute(str(path))
    return whole if folder_problem(PurePath(whole)) is None else None


def own_interpreter() -> str:
    """The Python that runs JMo, by an ordinary absolute path. Empty when it is not
    known, and when it has no such path.

    A relative `sys.executable` is counted from the working folder. One that leads
    through /proc is named by where that leads now. One that is too long to be checked
    has no other name.
    """
    if not sys.executable:
        return ""
    path = absolute(sys.executable)
    problem = folder_problem(PurePath(path))
    if problem is None:
        return path
    return _led_out_of_proc(path) if problem == UNDER_PROC else ""


def _led_out_of_proc(path: str) -> str:
    """An ordinary name for an absolute path that leads through /proc, or "".

    The shortest beginning of it that leads through /proc, and that resolves to a path
    which does not, is replaced by that path. The rest stays as it is written, so the
    `bin/python` of a virtual environment is not followed out of it.
    """
    steps = path.split("/")
    for end in range(2, len(steps) + 1):
        beginning = "/".join(steps[:end])
        if ordinary_path(beginning):
            continue
        resolved = os.path.realpath(beginning)
        if ordinary_path(resolved):
            return ordinary_path(os.path.join(resolved, *steps[end:])) or ""
    return ""


def _between_quotes(entry: str) -> str:
    """An entry of PATH without the double quotes that Windows allows around it."""
    if sys.platform == "win32" and len(entry) > 1 and entry[0] == entry[-1] == '"':
        return entry[1:-1]
    return entry


def _sorted_out(value: str) -> tuple[list[str], list[str]]:
    """The entries of a PATH that are ordinary absolute folders, and the others that
    are to be named, each as it was written. On Windows an empty entry is in neither."""
    kept: list[str] = []
    left_out: list[str] = []
    for entry in value.split(os.pathsep):
        problem = folder_problem(PurePath(_between_quotes(entry)))
        if not problem:
            kept.append(entry)
        elif entry or sys.platform != "win32":
            left_out.append(entry)
    return kept, left_out


def searched_folders(value: str) -> list[str]:
    """The folders of this PATH that a program is looked for in, in their order."""
    return [_between_quotes(entry) for entry in _sorted_out(value)[0]]


def quoted_folders(value: str) -> list[str]:
    """Those of `searched_folders` that this PATH holds in double quotes."""
    entries = value.split(os.pathsep)
    quoted = [entry for entry in entries if _between_quotes(entry) != entry]
    return searched_folders(os.pathsep.join(quoted))


def _settled_path(value: str | None) -> tuple[str | None, list[str]]:
    """What PATH becomes, and the entries left out of it that are to be named.

    With no folder left it is the system's default folders, which Python searches when
    it starts a program without a PATH. Windows has no such default: there an unset or
    empty PATH stays as it is.
    """
    if sys.platform == "win32" and not value:
        return value, []
    kept, left_out = ([], []) if value is None else _sorted_out(value)
    if not kept and sys.platform != "win32":
        return os.defpath, left_out
    return os.pathsep.join(kept), left_out


def child_path(folders: Iterable[Path], inherited: str | None) -> str:
    """The PATH for a program that is to look in these absolute folders first, and
    then where JMo looks. It has no empty and no relative entry, whatever the
    inherited PATH holds. A folder that is not an ordinary one is not on it, and
    neither is one whose own path holds the separator, which PATH cannot name."""
    ahead = [
        str(folder)
        for folder in folders
        if folder_problem(folder) is None and os.pathsep not in str(folder)
    ]
    settled, _ = _settled_path(inherited)
    return os.pathsep.join([*ahead, settled] if settled else ahead)


def import_path_entries(value: str) -> tuple[list[str], list[str]]:
    """The entries of a PYTHONPATH that a child is handed, and those that are left
    off, each of these once, as it was written and with the reason.

    An absolute entry stays as it is. A relative one is made absolute against the
    working folder, as Python made it when JMo started. Left off are:
    - an empty entry, which Python reads as the working folder. It is not named;
    - an entry whose absolute form is the working folder (`.`, `./`, `src/..`);
    - an entry whose absolute form holds the path separator, as `../libs` from
      `/srv/T10:30/proj` is `/srv/T10:30/libs`: PYTHONPATH cannot quote the
      separator, so Python would split it in two. An inherited absolute entry
      cannot hold it, for the same reason;
    - an entry under /proc, or one that is too long to be checked.
    """
    kept: list[str] = []
    left_off: list[str] = []
    for entry in value.split(os.pathsep):
        if not entry:
            continue
        relative = not PurePath(entry).is_absolute()
        # os.path.abspath, which takes `..` away as text and so can name another
        # folder: here it is what Python itself does to each PYTHONPATH entry when it
        # starts (site.py's makepath), so the child gets the folder this JMo already
        # imports from.
        path = os.path.abspath(entry) if relative else entry
        if relative and os.path.normcase(path) == os.path.normcase(os.getcwd()):
            left_off.append(f"{entry!r}, which is the working folder")
        elif relative and os.pathsep in path:
            left_off.append(f"{entry!r}, which is {path} and holds {os.pathsep!r}")
        elif problem := folder_problem(PurePath(path)):
            left_off.append(f"{entry!r}, which {problem}")
        else:
            kept.append(path)
    return kept, list(dict.fromkeys(left_off))


def settle_search_paths() -> None:
    """Settle where this process, and every program it starts, looks for things.

    - PATH keeps only its ordinary absolute folders, in their order. With none left
      it is the system's default folders, and on Windows it is empty.
    - PYTHONPATH, if it is set, keeps the entries of `import_path_entries`.
    - `sys.executable`, if Python knows it, is the path of `own_interpreter`.

    The values are worked out at each call, from what is set then, and only what
    differs is written. For each variable, one line on standard error names the
    entries that were left out, once per process. An empty entry of PYTHONPATH is not
    named, and on Windows an empty one of PATH is not either. One line says that
    `sys.executable` has no ordinary path, and it is then empty: nothing is started
    by it. One that gets another name is not mentioned.
    """
    interpreter = own_interpreter()
    if sys.executable and interpreter != sys.executable:
        if not interpreter:
            what = "JMo's own Python is reached only through /proc, as"
            if folder_problem(PurePath(absolute(sys.executable))) == TOO_LONG:
                what = f"the path of JMo's own Python {TOO_LONG}: it is"
            _say_once(
                "sys.executable",
                f"{what} {sys.executable!r}, so JMo starts nothing by it",
            )
        sys.executable = interpreter

    given = os.environ.get("PATH")
    settled, left_out = _settled_path(given)
    if settled is not None and settled != given:
        os.environ["PATH"] = settled
    if left_out:
        named = ", ".join(repr(entry) for entry in dict.fromkeys(left_out))
        _say_once(
            "PATH",
            f"PATH entries that are not ordinary absolute folders are not searched: "
            f"{named}",
        )

    given = os.environ.get("PYTHONPATH")
    if given is None:
        return
    kept, left_off = import_path_entries(given)
    if os.pathsep.join(kept) != given:
        os.environ["PYTHONPATH"] = os.pathsep.join(kept)
    if left_off:
        _say_once(
            "PYTHONPATH",
            "PYTHONPATH entries that are not handed to what JMo starts: "
            + "; ".join(left_off),
        )


def _say_once(variable: str, line: str) -> None:
    """Print this line, if none was printed for the variable. With no standard error
    `print` would write to standard output: then nothing is printed, and the line is
    still to be said."""
    if variable not in _said and sys.stderr is not None:
        _said.add(variable)
        print(f"jmo: {line}", file=sys.stderr)
