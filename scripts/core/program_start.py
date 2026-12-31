"""Starts a program that JMo knows by its name, by its absolute path.

`run_program` and `open_program` are called as `subprocess.run` and `subprocess.Popen`
are. `subprocess` itself starts what is known by its path already: JMo's own Python, and
a path from `find_tool`.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
import webbrowser
from collections.abc import Callable
from pathlib import PurePath
from typing import TYPE_CHECKING, Any

from scripts.core.search_path import folder_problem, searched_folders


def program_path(name: str) -> str | None:
    """The absolute path that a program with this name is started by, or None.

    On Linux and macOS it is the answer of `find_program`.

    On Windows a name without an ending is an `.exe`. It is looked for in the system's
    own folders, `%SYSTEMROOT%\\System32` and `%SYSTEMROOT%`, and then in the folders
    of PATH. `find_program` also finds a file with one of the endings of PATHEXT added,
    `git.exe.com` for `git.exe`: only a file of the very name is taken.
    """
    # Imported here: `tool_utils` imports modules that import this one.
    from scripts.core.tool_utils import find_program

    if sys.platform != "win32":
        return find_program(name)

    file = name if os.path.splitext(name)[1] else f"{name}.exe"
    root = os.environ.get("SYSTEMROOT", "")
    system = (
        [] if folder_problem(PurePath(root)) else [os.path.join(root, "System32"), root]
    )
    folders = searched_folders(os.environ.get("PATH", ""))
    for place in (
        *(os.path.join(folder, file) for folder in system),
        file,
        *(os.path.join(folder, file) for folder in folders),
    ):
        found = find_program(place)
        if found and os.path.basename(found).lower() == file.lower():
            return found
    return None


def _start(start: Callable[..., Any], command: list[str], options: Any) -> Any:
    """Call this with the command as it is, and with the path of its program.

    A program that is not found is given a path where no file is, so that the start
    fails as it does for any missing program. An error that names the path names the
    program as the command does.
    """
    name = command[0]
    if os.path.dirname(name):
        return start(command, **options)
    nowhere = os.path.join(os.path.dirname(__file__), f"{name}.not-found")
    path = program_path(name) or nowhere
    try:
        return start(command, executable=path, **options)
    except OSError as error:
        if error.filename == path:
            error.filename = name
        raise


if TYPE_CHECKING:
    run_program = subprocess.run
    open_program = subprocess.Popen
else:

    def run_program(command, **options):
        """`subprocess.run` for a program known by its name (`["git", "status"]`).

        The command is a list, never one string: the first letter of a string would be
        taken for the program. The program is looked up on JMo's own PATH, also when
        `env` holds another one. A first word with a folder in it is started as it is.
        """
        return _start(subprocess.run, command, options)

    def open_program(command, **options):
        """`subprocess.Popen` for a program known by its name (`["git", "status"]`).

        The command is a list, never one string: the first letter of a string would be
        taken for the program. The program is looked up on JMo's own PATH, also when
        `env` holds another one. A first word with a folder in it is started as it is.
        """
        return _start(subprocess.Popen, command, options)


def open_in_browser(url: str) -> bool:
    """Open this address in the user's browser, and say whether one could be started.

    When BROWSER is set and not empty, it holds commands with `os.pathsep` between them.
    The first that can be started is used, and when none can, no other browser is tried.
    In a command with `%s` the address takes the place of each `%s`, and a last word `&`
    is dropped. Any other is one program, which is given the address.

    When BROWSER is not set or empty:
    - on Windows it is the system's default browser;
    - on macOS `webbrowser.open` does it;
    - elsewhere it is `xdg-open`, and no other browser is tried.

    A command of BROWSER and `xdg-open` have no input and no output, and are not waited
    for: the answer True says that one was started, and not that it showed the page.
    """
    commands = os.environ.get("BROWSER")
    if not commands and sys.platform == "win32":
        return webbrowser.get("windows-default").open(url)
    if not commands and sys.platform == "darwin":
        return webbrowser.open(url)
    none = subprocess.DEVNULL
    for command in filter(None, (commands or "xdg-open").split(os.pathsep)):
        try:
            words = shlex.split(command) if "%s" in command else [command, "%s"]
            if words[-1] == "&":
                words.pop()
            open_program(
                [word.replace("%s", url) for word in words],
                stdin=none,
                stdout=none,
                stderr=none,
                start_new_session=True,
            )
        except (OSError, ValueError):  # ValueError: a quote that is not closed
            continue
        return True
    return False
