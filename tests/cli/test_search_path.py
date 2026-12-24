"""JMo, and what it starts, looks for a program in ordinary absolute folders only.

`settle_search_paths()` (scripts/core/search_path.py) is called once the home folder
is accepted. It takes every entry of PATH away that is not an ordinary absolute
folder, makes the relative entries of PYTHONPATH absolute, and gives `sys.executable`
an ordinary absolute path. The tests here that run a real `jmo` start it in one folder and have
it scan another.

`find_program()` (scripts/core/tool_utils.py) is the lookup, and follows the same rule
by itself: code that imports JMo asks it with nothing settled. So does every other
place where JMo looks for a program.
"""

from __future__ import annotations

import ast
import itertools
import json
import ntpath
import os
import posixpath
import shlex
import shutil
import sqlite3
import subprocess
import sys
import types
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

import pytest

from scripts.cli import tool_installer, tool_manager
from scripts.cli.installers.pip_installer import pip_install_command
from scripts.cli.tool_installer import ToolInstaller
from scripts.cli.tool_manager import ToolManager
from scripts.core import search_path, tool_descriptors, tool_utils
from scripts.core.paths import get_isolated_tool_path
from scripts.core.tool_runner import ToolDefinition, ToolRunner
from tests.cli.test_home_folder import REFUSES, ROOT
from tests.conftest import IS_LINUX, IS_WINDOWS, scanner_states, unix_only

Patch, Capsys = pytest.MonkeyPatch, pytest.CaptureFixture[str]

LEFT_OUT = "jmo: PATH entries that are not ordinary absolute folders are not searched: "
NOT_HANDED = "jmo: PYTHONPATH entries that are not handed to what JMo starts: "
NO_PYTHON = "jmo: JMo's own Python is reached only through /proc, as "
linux_only = pytest.mark.skipif(
    not (IS_LINUX and os.path.exists("/proc/self/cwd")),
    reason="needs the /proc of Linux, and this system has none",
)


@pytest.fixture(autouse=True)
def nothing_said_yet(monkeypatch: Patch) -> None:
    """Each test starts as a process that has printed neither line."""
    monkeypatch.setattr(search_path, "_said", set())
    monkeypatch.setattr(tool_descriptors, "_left_off_said", False)


# --- A real `jmo`, started in one folder, scans another ----------------------


class Start:
    """The folder `jmo` is started in, with a repository in it, and beside it a home,
    a folder `tools` with a hadolint and a folder `later` with a git."""

    def __init__(self, top: Path) -> None:
        self.folder = top / "start"
        self.repo = self.folder / "repo"
        self.home, self.tools, self.later = top / "home", top / "tools", top / "later"
        self.used = top / "used"
        (self.repo / ".git").mkdir(parents=True)
        (self.repo / "Dockerfile").write_bytes(b"FROM scratch\n")
        self.home.mkdir()
        self.put(self.tools / "hadolint", "the hadolint in tools")
        self.put(self.later / "git", "the git in later")

    def put(self, program: Path, label: str, does: str = "echo '[]'") -> None:
        """A program that adds its label to the file `used`, and then does this."""
        program.parent.mkdir(parents=True, exist_ok=True)
        line = f"echo {shlex.quote(label)} >> {shlex.quote(str(self.used))}"
        program.write_bytes(f"#!/bin/sh\n{line}\n{does}\n".encode())
        program.chmod(0o755)

    def lines(self) -> list[str]:
        return self.used.read_text("utf-8").splitlines() if self.used.exists() else []

    def run(
        self,
        *command: str,
        path: str | None,
        python_path: str = "",
        python: str = sys.executable,
        **more: str,
    ) -> subprocess.CompletedProcess[str]:
        """Python with this command line, and with nothing else in its environment."""
        entries = [*python_path.split(os.pathsep), str(ROOT)]
        env = {"HOME": str(self.home), "PYTHONPATH": os.pathsep.join(entries)} | more
        if not python_path:
            env["PYTHONPATH"] = str(ROOT)
        if path is not None:
            env["PATH"] = path
        return subprocess.run(
            [python, *command],
            cwd=self.folder,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=110,
        )

    def scan(
        self,
        path: str | None,
        python_path: str = "",
        tools: str = "hadolint",
        python: str = sys.executable,
    ) -> subprocess.CompletedProcess[str]:
        return self.run(
            *("-m", "scripts.cli.jmo", "scan", "--repo", "repo", "--tools", tools),
            *("--no-install", "--results-dir", "scan"),
            path=path,
            python_path=python_path,
            python=python,
        )

    def stored(self) -> int:
        """How many scans the history holds."""
        history = self.folder / ".jmo" / "history.db"
        if not history.exists():
            return 0
        with sqlite3.connect(history) as db:
            [(count,)] = db.execute("SELECT COUNT(*) FROM scans")
        db.close()
        return int(count)


@pytest.fixture
def start(tmp_path: Path) -> Start:
    return Start(tmp_path)


def _both_places(start: Start, folder: str) -> None:
    """The same relative path in the folder `jmo` starts in and in the repository."""
    start.put(start.folder / folder / "hadolint", "a hadolint where jmo starts")
    for name in ("hadolint", "git"):
        start.put(start.repo / folder / name, f"a {name} in the repository")


@unix_only
def test_a_scanner_that_only_a_relative_entry_holds_is_not_there(start: Start) -> None:
    if shutil.which("hadolint", path=os.defpath):
        pytest.skip("this system has a hadolint in its default folders")
    _both_places(start, "rel")

    done = start.scan(path="rel")

    assert start.lines() == []
    assert f"{LEFT_OUT}'rel'\n" in done.stderr
    # As for any scanner that is not installed.
    assert done.returncode == 1
    assert "hadolint: requested but its executable could not be found" in done.stderr
    assert scanner_states(start.folder / "scan") == {"hadolint": "failed"}


@unix_only
@pytest.mark.parametrize(
    ("path", "folder", "named", "git"),
    [
        ("rel:{tools}:{later}", "rel", "'rel'", True),
        (".:{tools}:{later}", ".", "'.'", True),
        ("{tools}::{later}", ".", "''", True),
        # Nothing comes after the last entry, so no git is found.
        ("{tools}:", ".", "''", False),
        pytest.param(
            *("/proc/self/cwd/rel:{tools}:{later}", "rel"),
            *("'/proc/self/cwd/rel'", True),
            marks=linux_only,
        ),
    ],
)
def test_a_scan_uses_the_programs_in_the_absolute_folders(
    start: Start, path: str, folder: str, named: str, git: bool
) -> None:
    """The scanner that `jmo` looks up, and the git that the history asks about the
    repository, which is started by its name in the repository."""
    _both_places(start, folder)

    done = start.scan(path=path.format(tools=start.tools, later=start.later))

    assert done.returncode == 0, done.stderr
    used = {"the hadolint in tools"} | ({"the git in later"} if git else set())
    assert set(start.lines()) == used
    assert done.stderr.count(LEFT_OUT) == 1
    assert f"{LEFT_OUT}{named}\n" in done.stderr
    assert scanner_states(start.folder / "scan") == {"hadolint": "ran"}
    assert start.stored() == 1


def _link_into_proc(folder: Path, name: str, relative: bool) -> None:
    """In this folder, a program that is a link to the working folder's own one."""
    folder.mkdir()
    target = f"/proc/self/cwd/{name}"
    (folder / name).symlink_to(os.path.relpath(target, folder) if relative else target)


@linux_only
@pytest.mark.parametrize("relative", [False, True])
def test_a_scan_passes_over_a_scanner_that_is_a_link_into_proc(
    start: Start, relative: bool
) -> None:
    _both_places(start, ".")
    links = start.home / "links"
    _link_into_proc(links, "hadolint", relative)

    done = start.scan(path=f"{links}:{start.tools}:{start.later}")

    assert done.returncode == 0, done.stderr
    assert set(start.lines()) == {"the hadolint in tools", "the git in later"}
    assert LEFT_OUT not in done.stderr  # the folder is an ordinary one
    assert scanner_states(start.folder / "scan") == {"hadolint": "ran"}


@linux_only
def test_a_scan_passes_over_an_own_copy_that_is_a_link_into_proc(start: Start) -> None:
    _both_places(start, ".")
    (start.home / ".jmo").mkdir()
    _link_into_proc(start.home / ".jmo" / "bin", "hadolint", False)

    done = start.scan(path=f"{start.tools}:{start.later}")

    assert done.returncode == 0, done.stderr
    assert set(start.lines()) == {"the hadolint in tools", "the git in later"}
    assert scanner_states(start.folder / "scan") == {"hadolint": "ran"}


@linux_only
def test_tools_check_does_not_name_or_start_a_link_into_proc(start: Start) -> None:
    """`~/.local/bin` is on PATH here, and is also where `jmo tools` looks by itself."""
    _both_places(start, ".")
    (start.home / ".local").mkdir()
    _link_into_proc(start.home / ".local" / "bin", "hadolint", False)

    done = start.run(
        *("-m", "scripts.cli.jmo", "tools", "check", "--json"),
        path=f"{start.home}/.local/bin",
    )

    listed = json.loads(done.stdout)["tools"]["hadolint"]
    assert listed["binary_path"] in (None, "/usr/local/bin/hadolint")
    assert start.lines() == []


def _python_in(folder: Path) -> None:
    """The environment of this Python, by links: `bin/python` is one, as in any virtual
    environment."""
    (folder / "bin").mkdir(parents=True)
    (folder / "bin" / "python").symlink_to(os.path.realpath(sys.executable))
    for name in ("pyvenv.cfg", "lib", "lib64"):
        if (Path(sys.prefix) / name).exists():
            (folder / name).symlink_to(Path(sys.prefix) / name)


@linux_only
def test_a_scan_on_a_python_under_proc_starts_what_is_beside_it_by_ordinary_paths(
    start: Start,
) -> None:
    """The entry of PATH is not searched. The checkov beside the Python that runs JMo
    is found, as for any Python that is started by an absolute path."""
    _python_in(start.folder / "py")
    does = f'echo "$0" >> {shlex.quote(str(start.used))}\n'
    does += 'case "$*" in *--version*) echo 3.4.6;; *) echo "{}";; esac'
    start.put(start.folder / "py/bin/checkov", "the checkov beside Python", does)
    start.put(start.repo / "py/bin/checkov", "a checkov in the repository", does)
    (start.repo / "main.tf").write_bytes(b'resource "a" "b" {}\n')
    entry = "/proc/self/cwd/py/bin"

    done = start.scan(
        path=f"{entry}:{start.later}", tools="checkov", python=f"{entry}/python"
    )

    assert done.returncode == 0, done.stderr
    assert f"{LEFT_OUT}{entry!r}\n" in done.stderr
    assert NO_PYTHON not in done.stderr
    beside = os.path.join(os.path.realpath(start.folder), "py", "bin", "checkov")
    run_once = ["the checkov beside Python", beside]
    ran = [line for line in start.lines() if line != "the git in later"]
    assert ran == run_once * 2  # its version, and the scan
    assert scanner_states(start.folder / "scan") == {"checkov": "ran"}


@linux_only
def test_a_scan_on_a_python_with_no_ordinary_path_starts_nothing_by_it(
    start: Start,
) -> None:
    _python_in(start.folder / "py")
    (start.folder / "again").symlink_to("/proc/self/cwd/py")
    python = "/proc/self/cwd/again/bin/python"

    done = start.scan(path=str(start.later), tools="jmo-native", python=python)

    assert done.stderr.count(f"{NO_PYTHON}{python!r}, so JMo starts nothing by it") == 1
    assert done.returncode == 1
    assert scanner_states(start.folder / "scan") == {"jmo-native": "failed"}


@unix_only
@pytest.mark.parametrize("path", [None, ""])
def test_with_no_path_a_scanner_is_given_the_default_folders(
    start: Start, path: str | None
) -> None:
    """After the folders that JMo puts first: `~/.jmo/bin` for a scan, and also
    `~/.local/bin` when it asks for the version."""
    _both_places(start, ".")
    own = start.home / ".jmo" / "bin"
    seen = start.used.with_name("path")
    does = f"printf '%s\\n' \"$PATH\" >> {shlex.quote(str(seen))}\necho '[]'"
    start.put(own / "hadolint", "JMo's own hadolint", does)

    done = start.scan(path=path)

    assert done.returncode == 0, done.stderr
    assert set(start.lines()) == {"JMo's own hadolint"}
    local = start.home / ".local" / "bin"
    assert set(seen.read_text("utf-8").splitlines()) == {
        f"{own}:{os.defpath}",
        f"{own}:{local}:{os.defpath}",
    }
    assert start.stored() == 1


@unix_only
def test_a_clean_path_is_handed_on_without_a_word(start: Start) -> None:
    given = f"{start.tools}:{start.later}"
    does = f"printf '%s' \"$PATH\" > {shlex.quote(str(start.used))}-path\necho '[]'"
    start.put(start.tools / "hadolint", "the hadolint in tools", does)

    done = start.scan(path=given)

    assert done.returncode == 0, done.stderr
    assert "jmo: " not in done.stderr
    assert Path(f"{start.used}-path").read_text("utf-8") == given


@unix_only
def test_a_python_scanner_imports_from_where_jmo_was_started(start: Start) -> None:
    """hadolint's stand-in is a Python program here, started in the repository. It is
    in no environment of its own, so it is handed PYTHONPATH."""
    for folder, place in ((start.folder, "where jmo starts"), (start.repo, "repo")):
        (folder / "libs").mkdir()
        module = f"open({str(start.used)!r}, 'a').write('libs, {place}\\n')\n"
        (folder / "libs" / "helper_of_the_scanner.py").write_bytes(module.encode())
    script = start.tools / "script.py"
    script.write_bytes(b"import helper_of_the_scanner\nprint([])\n")
    runs = f"exec {shlex.quote(sys.executable)} {shlex.quote(str(script))}"
    start.put(start.tools / "hadolint", "the hadolint in tools", runs)

    done = start.scan(path=str(start.tools), python_path="libs")

    assert done.returncode == 0, done.stderr
    assert set(start.lines()) == {"the hadolint in tools", "libs, where jmo starts"}
    assert NOT_HANDED not in done.stderr


@unix_only
def test_a_run_names_an_entry_of_pythonpath_that_is_left_off_once(start: Start) -> None:
    """jmo-native runs on JMo's own Python, whose environment is made again for its
    version and for its scan."""
    (start.repo / "app.js").write_bytes(b"let a = 1;\n")
    done = start.scan(
        path=str(start.tools), python_path=f".{os.pathsep}../x", tools="jmo-native"
    )

    assert done.returncode == 0, done.stderr
    assert scanner_states(start.folder / "scan") == {"jmo-native": "ran"}
    assert f"{NOT_HANDED}'.', which is the working folder\n" in done.stderr
    assert done.stderr.count("which is the working folder") == 1


@unix_only
def test_with_standard_error_closed_the_lines_are_not_on_standard_output(
    start: Start,
) -> None:
    command = [sys.executable, "-m", "scripts.cli.jmo", "tools", "check", "--json"]
    closes = f"import os; os.close(2); os.execv({command[0]!r}, {command!r})"

    done = start.run("-c", closes, path=f"rel:{start.tools}", python_path=".")

    assert json.loads(done.stdout)["tools"]
    assert done.stderr == ""


# --- Every way to start ------------------------------------------------------


@pytest.mark.parametrize("file", sorted(REFUSES))
def test_every_way_to_start_settles_after_the_check_of_the_home_folder(
    file: str,
) -> None:
    """In its source: right after the statement that prints why a home folder is
    refused, and ends."""
    after = []
    for node in ast.walk(ast.parse((ROOT / file).read_bytes())):
        body = getattr(node, "body", None)
        lines = [ast.unparse(s) for s in body] if isinstance(body, list) else []
        for line, following in itertools.pairwise(lines):
            if "refusal, file=sys.stderr)" in line and line.startswith("if "):
                after.append(following)
    assert after == ["settle_search_paths()"]


# --- What is settled ---------------------------------------------------------


def _system(
    monkeypatch: Patch, platform: str, environ: dict[str, str], executable: str = ""
) -> None:
    """The module as it is on this platform, with this environment. The path functions
    are Python's own for it. What only Windows itself shows is how it searches."""
    windows = platform == "win32"
    flavour = ntpath if windows else posixpath
    system = types.SimpleNamespace(
        environ=environ,
        path=flavour,
        pathsep=flavour.pathsep,
        defpath=flavour.defpath,
        readlink=os.readlink,
        getcwd=os.getcwd,
    )
    told = {"platform": platform, "executable": executable, "stderr": sys.stderr}
    monkeypatch.setattr(search_path, "os", system)
    monkeypatch.setattr(search_path, "sys", types.SimpleNamespace(**told))
    pure = PureWindowsPath if windows else PurePosixPath
    monkeypatch.setattr(search_path, "PurePath", pure)


WINDOWS_KEPT = [
    "C:\\x\\",
    "C:/x",
    r"\\srv\share\bin",
    r"\\?\C:\x",
    r'"C:\Program Files\x"',
    r"D:\proc\x",
]


@pytest.mark.parametrize(
    ("platform", "given", "settled", "named"),
    [
        ("linux", "/usr/bin:/opt/x/", "/usr/bin:/opt/x/", None),
        ("linux", "/b:rel:/a:./x:../y:/b", "/b:/a:/b", "'rel', './x', '../y'"),
        ("linux", ":/a::/b:", "/a:/b", "''"),
        ("linux", '/a::.:"rel":""', "/a", "'', '.', '\"rel\"', '\"\"'"),
        ("linux", "~/bin:/a:.", "/a", "'~/bin', '.'"),
        ("linux", '/a:"/b"', "/a", "'\"/b\"'"),
        ("linux", "/a:/proc/self/cwd/x", "/a", "'/proc/self/cwd/x'"),
        ("linux", "rel::.", "/bin:/usr/bin", "'rel', '', '.'"),
        ("linux", "", "/bin:/usr/bin", "''"),
        ("linux", None, "/bin:/usr/bin", None),
        ("win32", ";".join(WINDOWS_KEPT), ";".join(WINDOWS_KEPT), None),
        ("win32", r"C:\a;C:tools;C:;\tools", r"C:\a", r"'C:tools', 'C:', '\\tools'"),
        (
            *("win32", r"/usr/bin;%SystemRoot%\system32;~/bin;C:\a"),
            *(r"C:\a", r"'/usr/bin', '%SystemRoot%\\system32', '~/bin'"),
        ),
        # An empty entry is left out there too, and is not named.
        ("win32", 'C:\\a;;.;"rel";""', r"C:\a", "'.', '\"rel\"', '\"\"'"),
        ("win32", r"C:\a;;rel", r"C:\a", "'rel'"),
        ("win32", "C:\\a;", r"C:\a", None),
        ("win32", r"C:\a;;C:\b", r"C:\a;C:\b", None),
        ("win32", ";", "", None),
        ("win32", "rel;.", "", "'rel', '.'"),
        ("win32", "", "", None),
        ("win32", None, None, None),
    ],
)
def test_path_keeps_its_ordinary_absolute_folders_in_their_order(
    monkeypatch: Patch,
    capsys: Capsys,
    platform: str,
    given: str | None,
    settled: str | None,
    named: str | None,
) -> None:
    environ = {} if given is None else {"PATH": given}
    _system(monkeypatch, platform, environ)

    for _ in range(2):  # the second call finds nothing to do, and nothing to say
        search_path.settle_search_paths()
        assert environ == ({} if settled is None else {"PATH": settled})

    line = f"{LEFT_OUT}{named}\n" if named else ""
    assert capsys.readouterr() == ("", line)


def test_a_changed_path_is_settled_again_and_the_line_is_not_repeated(
    monkeypatch: Patch, capsys: Capsys
) -> None:
    environ = {"PATH": "rel:/a"}
    _system(monkeypatch, "linux", environ)
    search_path.settle_search_paths()
    capsys.readouterr()

    environ["PATH"] = "other:/b"
    search_path.settle_search_paths()

    assert environ == {"PATH": "/b"}
    assert capsys.readouterr() == ("", "")


def test_with_no_standard_error_the_line_is_not_printed_and_still_to_be_said(
    monkeypatch: Patch, capsys: Capsys
) -> None:
    environ = {"PATH": "rel:/a"}
    _system(monkeypatch, "linux", environ)
    with monkeypatch.context() as patch:
        patch.setattr(search_path.sys, "stderr", None)
        search_path.settle_search_paths()
    assert environ == {"PATH": "/a"}
    assert capsys.readouterr() == ("", "")

    environ["PATH"] = "rel:/a"
    search_path.settle_search_paths()

    assert capsys.readouterr() == ("", f"{LEFT_OUT}'rel'\n")


def test_no_other_variable_is_changed(monkeypatch: Patch) -> None:
    others = dict.fromkeys(("LD_LIBRARY_PATH", "NODE_PATH", "TMPDIR", "HOME"), "rel")
    environ = {"PATH": "/a:rel"} | others
    _system(monkeypatch, "linux", environ)

    search_path.settle_search_paths()

    assert environ == {"PATH": "/a"} | others


@pytest.mark.parametrize(
    ("path", "problem"),
    [
        (PurePosixPath("/a/../b"), None),
        (PurePosixPath("/procedures/x"), None),
        (PurePosixPath("/a/proc/x"), None),
        (PurePosixPath("a"), search_path.NOT_ABSOLUTE),
        (PurePosixPath("//proc//1/cwd"), search_path.UNDER_PROC),
        (PurePosixPath("/a/../proc"), search_path.UNDER_PROC),
        # Windows has no /proc: these are an ordinary folder and a network share.
        (PureWindowsPath(r"C:\proc\self\cwd"), None),
        (PureWindowsPath("//proc/self/cwd"), None),
        (PureWindowsPath("/proc/self/cwd"), search_path.NOT_ABSOLUTE),
    ],
)
def test_one_rule_says_what_an_ordinary_absolute_folder_is(
    path: PurePath, problem: str | None
) -> None:
    assert search_path.folder_problem(path) == problem


# --- PYTHONPATH --------------------------------------------------------------


@pytest.fixture
def project(tmp_path: Path, monkeypatch: Patch) -> Path:
    """The working folder, with a clean PATH."""
    folder = tmp_path / "project"
    (folder / "src").mkdir(parents=True)
    monkeypatch.chdir(folder)
    monkeypatch.setenv("PATH", str(tmp_path / "programs"))
    # So that what a test settles is taken back after it.
    monkeypatch.setattr(sys, "executable", sys.executable)
    return folder


def test_relative_entries_of_pythonpath_count_from_the_working_folder(
    project: Path, monkeypatch: Patch, capsys: Capsys
) -> None:
    """The version probes and scans on JMo's own Python get the settled entries. One
    that is left off twice is named once."""
    given = [".", "src/..", "", "../libs", ".", "src", str(project / "abs")]
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(given))

    search_path.settle_search_paths()

    here = os.getcwd()
    kept = [os.path.join(os.path.dirname(here), "libs"), os.path.join(here, "src")]
    kept.append(str(project / "abs"))
    assert os.environ["PYTHONPATH"] == os.pathsep.join(kept)
    said = "'.', which is the working folder; 'src/..', which is the working folder"
    assert capsys.readouterr() == ("", f"{NOT_HANDED}{said}\n")

    handed = tool_descriptors.own_interpreter_env()["PYTHONPATH"].split(os.pathsep)
    assert [entry for entry in handed if entry != str(ROOT)] == kept
    assert not tool_descriptors._left_off_said


@pytest.mark.parametrize("given", [None, "", "."])
def test_pythonpath_stays_unset_and_is_empty_when_nothing_is_left(
    project: Path, monkeypatch: Patch, given: str | None
) -> None:
    monkeypatch.delenv("PYTHONPATH", raising=False)
    if given is not None:
        monkeypatch.setenv("PYTHONPATH", given)

    search_path.settle_search_paths()

    assert os.environ.get("PYTHONPATH") == (None if given is None else "")


@linux_only
def test_an_entry_of_pythonpath_under_proc_is_left_off(
    project: Path, monkeypatch: Patch, capsys: Capsys
) -> None:
    (project / "link").symlink_to("/proc/self/cwd")
    monkeypatch.setenv("PYTHONPATH", "/proc/self/cwd/libs:link/libs:/a")

    search_path.settle_search_paths()

    assert os.environ["PYTHONPATH"] == "/a"
    said = "'/proc/self/cwd/libs', which is under /proc; "
    said += "'link/libs', which is under /proc"
    assert capsys.readouterr() == ("", f"{NOT_HANDED}{said}\n")


# --- The lookup, with nothing settled ----------------------------------------


def _program(path: Path) -> str:
    """A file that `shutil.which` takes for a program: on Windows by its ending."""
    path = path.with_name(path.name + (".exe" if IS_WINDOWS else ""))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"")
    path.chmod(0o755)
    return str(path)


def _same_file(found: str | None, planted: str) -> bool:
    """Windows gives the ending as PATHEXT has it, `.EXE`."""
    return found is not None and os.path.normcase(found) == os.path.normcase(planted)


@pytest.mark.parametrize("entry", ["rel", "", ".", os.path.join(".", "rel")])
def test_the_lookup_passes_over_an_entry_that_is_not_absolute(
    project: Path, tmp_path: Path, monkeypatch: Patch, entry: str
) -> None:
    for folder in (project, project / "rel"):
        _program(folder / "a-program")
    folder = tmp_path / "programs"
    monkeypatch.setenv("PATH", os.pathsep.join([entry, str(folder)]))

    assert tool_utils.find_program("a-program") is None
    assert tool_utils.find_tool("a-program") is None

    planted = _program(folder / "a-program")
    assert _same_file(tool_utils.find_program("a-program"), planted)
    assert _same_file(tool_utils.find_tool("a-program"), planted)


@linux_only
def test_the_lookup_passes_over_an_entry_under_proc(
    project: Path, tmp_path: Path, monkeypatch: Patch
) -> None:
    _program(project / "a-program")
    (tmp_path / "link").symlink_to("/proc/self/cwd")
    folder = tmp_path / "programs"
    monkeypatch.setenv("PATH", f"/proc/self/cwd:{tmp_path / 'link'}:{folder}")

    assert tool_utils.find_program("a-program") is None

    planted = _program(folder / "a-program")
    assert tool_utils.find_program("a-program") == planted


@linux_only
@pytest.mark.parametrize("relative", [False, True])
def test_the_lookup_passes_over_a_program_that_is_a_link_into_proc(
    project: Path, tmp_path: Path, monkeypatch: Patch, relative: bool
) -> None:
    _program(project / "a-program")
    _link_into_proc(tmp_path / "links", "a-program", relative)
    folder = tmp_path / "programs"
    monkeypatch.setenv("PATH", f"{tmp_path / 'links'}:{folder}")
    assert shutil.which("a-program") == str(tmp_path / "links" / "a-program")

    assert tool_utils.find_program("a-program") is None
    assert tool_utils.find_tool("a-program") is None

    planted = _program(folder / "a-program")
    assert tool_utils.find_program("a-program") == planted
    assert tool_utils.find_tool("a-program") == planted


@unix_only
@pytest.mark.parametrize("before", ["", "rel:"])
def test_a_program_that_is_an_ordinary_link_is_found_by_its_own_path(
    project: Path, tmp_path: Path, monkeypatch: Patch, before: str
) -> None:
    """The first answer of `shutil.which`, and the answer after one that is passed
    over."""
    _program(project / "rel" / "a-program")
    _program(tmp_path / "real" / "a-program-3")
    for folder in ("programs", "alternatives"):
        (tmp_path / folder).mkdir()
    link, second = (tmp_path / f / "a-program" for f in ("programs", "alternatives"))
    link.symlink_to(second)
    second.symlink_to("../real/a-program-3")
    monkeypatch.setenv("PATH", f"{before}{tmp_path / 'programs'}")

    assert tool_utils.find_program("a-program") == str(link)


def _windows_with(patch: Patch, path: str, files: list[str]) -> None:
    """The lookup, and the library's own `shutil.which`, as they are on a Windows with
    this PATH and these files. A name that starts with `.\\` is in the current folder."""
    held = {ntpath.normcase(file) for file in files}

    def there(file: str, _mode: int = 0) -> bool:
        return ntpath.normcase(file) in held

    flavour = {"exists": there, "isdir": lambda _path: False}
    environ = {"PATH": path, "PATHEXT": ".COM;.EXE"}
    told = {
        "path": types.SimpleNamespace(**vars(ntpath) | flavour),
        "pathsep": ntpath.pathsep,
        "environ": environ,
        "getenv": environ.get,
        "access": there,
    }
    needs = types.SimpleNamespace(NeedCurrentDirectoryForExePath=lambda _name: True)
    patch.setattr(shutil, "_winapi", needs, raising=False)
    for module in (shutil, search_path, tool_utils):
        patch.setattr(module, "os", types.SimpleNamespace(**vars(os) | told))
    for module in (shutil, search_path):
        system = types.SimpleNamespace(**vars(sys) | {"platform": "win32"})
        patch.setattr(module, "sys", system)
    for module in (search_path, tool_utils):
        patch.setattr(module, "PurePath", PureWindowsPath)


@pytest.mark.parametrize(
    ("path", "files", "found"),
    [
        (r'"C:\a b"', [r"C:\a b\it.exe"], r"C:\a b\it.EXE"),
        (r'"C:\a b"', [r"C:\a b\it.exe", r".\it.exe"], r"C:\a b\it.EXE"),
        (r'"C:\a";"C:\b"', [r"C:\a\it.exe", r"C:\b\it.exe"], r"C:\a\it.EXE"),
        (r'"rel";"C:\b"', [r"rel\it.exe", r"C:\b\it.exe"], r"C:\b\it.EXE"),
        (r'C:\a;"C:\b"', [r"C:\a\it.exe", r"C:\b\it.exe"], r"C:\a\it.EXE"),
        # `shutil.which` finds the one without quotes, unless it finds one in the
        # current folder first: then the folders are asked in their order.
        (r'"C:\a";C:\b', [r"C:\a\it.exe", r"C:\b\it.exe"], r"C:\b\it.EXE"),
        (
            *(r'"C:\a";C:\b', [r"C:\a\it.exe", r"C:\b\it.exe", r".\it.exe"]),
            r"C:\a\it.EXE",
        ),
        (r'"C:\a";C:\b', [r".\it.exe"], None),
        (r'"C:\a";C:\b', [], None),
    ],
)
def test_the_lookup_asks_the_quoted_folders_of_a_windows_path(
    monkeypatch: Patch, path: str, files: list[str], found: str | None
) -> None:
    with monkeypatch.context() as patch:
        _windows_with(patch, path, files)
        answer = tool_utils.find_program("it")

    assert answer == found


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows allows quotes around an entry")
def test_the_lookup_finds_a_program_in_a_quoted_folder_of_windows(
    project: Path, tmp_path: Path, monkeypatch: Patch
) -> None:
    """With no file of that name in the current folder."""
    planted = _program(tmp_path / "with space" / "a-program")
    monkeypatch.setenv("PATH", f'"{tmp_path / "with space"}"')

    assert _same_file(tool_utils.find_program("a-program"), planted)
    assert _same_file(tool_utils.find_tool("a-program"), planted)


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows looks in the current folder first")
def test_the_lookup_passes_over_the_current_folder_of_windows(
    project: Path, tmp_path: Path, monkeypatch: Patch
) -> None:
    _program(project / "a-program")
    assert shutil.which("a-program") == r".\a-program.EXE"

    assert tool_utils.find_program("a-program") is None

    folder = tmp_path / "with space"
    planted = _program(folder / "a-program")
    for entry in (str(folder), f'"{folder}"'):
        monkeypatch.setenv("PATH", entry)
        assert _same_file(tool_utils.find_program("a-program"), planted)
        assert _same_file(tool_utils.find_tool("a-program"), planted)


def test_a_name_with_a_folder_in_it_counts_from_the_working_folder(
    project: Path, tmp_path: Path, monkeypatch: Patch
) -> None:
    """It is not looked for on PATH, and `..` in it stays."""
    planted = _program(project / "tools" / "opa")
    _program(tmp_path / "programs" / "tools" / "opa")
    name = os.path.join("src", "..", "tools", "opa")

    found = tool_utils.find_program(name)

    assert _same_file(found, str(Path(os.getcwd(), name)) + Path(planted).suffix)
    assert tool_utils.find_tool(name) == found
    assert _same_file(tool_utils.find_program(planted), planted)
    assert tool_utils.find_program(os.path.join("src", "opa")) is None


def test_the_answer_of_a_which_with_one_argument_is_taken(
    project: Path, tmp_path: Path, monkeypatch: Patch
) -> None:
    """As the tests of other files replace it."""
    uv = str(tmp_path / "uv")
    monkeypatch.setattr(shutil, "which", lambda name: str(tmp_path / name))

    assert tool_utils.find_program("uv") == tool_utils.find_tool("uv") == uv

    monkeypatch.setattr(
        "scripts.cli.installers.pip_installer._interpreter_has_pip", lambda _: False
    )
    assert pip_install_command(["a-package"])[0] == uv
    asked: list[str] = []
    monkeypatch.setattr(shutil, "which", asked.append)
    assert tool_utils.find_program("uv") is None
    assert asked == ["uv"]


# --- No path through /proc, at any place where JMo looks -----------------------

VENV, BIN = "home/.jmo/tools/venvs/checkov/bin", "home/.jmo/bin"
PLACES = [
    # The tool, the place, the place that is asked after it, and whether both can be run.
    pytest.param("checkov", f"{VENV}/checkov", f"{VENV}/checkov-cli", True, id="venv"),
    pytest.param("hadolint", f"{BIN}/hadolint", "programs/hadolint", True, id="own"),
    pytest.param("zap.sh", f"{BIN}/zap/zap.sh", f"{BIN}/zap/zap", True, id="own-zap"),
    pytest.param("checkov", "programs/checkov", "py/bin/checkov", True, id="path"),
    pytest.param("checkov", "py/bin/checkov", f"{BIN}/checkov", True, id="beside"),
    pytest.param(
        *("zap-baseline.py", f"{BIN}/zap/zap-baseline.py", f"{BIN}/zap-baseline.py"),
        *(True,),
        id="baseline",
    ),
    pytest.param("zap.sh", f"{BIN}/zap/zap.sh", f"{BIN}/zap/zap", False, id="launcher"),
    pytest.param("docker", f"{BIN}/docker/docker", "", True, id="folder"),
    pytest.param("docker", f"{BIN}/docker", f"{BIN}/docker.exe", True, id="file"),
    pytest.param("docker", f"{BIN}/docker.exe", "", True, id="exe"),
]


@pytest.fixture
def places(project: Path, tmp_path: Path, monkeypatch: Patch) -> Path:
    """The folder that `PLACES` count from. JMo is started in another, `project`."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
    monkeypatch.setattr(sys, "executable", str(tmp_path / "py" / "bin" / "python"))
    return tmp_path


def _link(place: Path, target: str | Path) -> str:
    place.parent.mkdir(parents=True, exist_ok=True)
    place.unlink(missing_ok=True)
    place.symlink_to(target)
    assert place.is_file()
    return str(place)


@linux_only
@pytest.mark.parametrize(("tool", "place", "after", "runs"), PLACES)
def test_each_step_of_find_tool_passes_over_a_link_into_proc(
    places: Path, monkeypatch: Patch, tool: str, place: str, after: str, runs: bool
) -> None:
    if ".exe" in place + after:
        monkeypatch.setattr(tool_utils, "_is_windows", lambda: True)
    here = Path(_program(Path(os.getcwd(), "a-file")))
    here.chmod(0o755 if runs else 0o644)
    _link(places / place, "/proc/self/cwd/a-file")

    assert tool_utils.find_tool(tool) is None

    if after:
        good = _program(places / after)
        Path(good).chmod(0o755 if runs else 0o644)
        assert tool_utils.find_tool(tool) == good


@unix_only
@pytest.mark.parametrize(("tool", "place", "after", "runs"), PLACES)
def test_each_step_of_find_tool_takes_an_ordinary_link_by_its_own_path(
    places: Path, monkeypatch: Patch, tool: str, place: str, after: str, runs: bool
) -> None:
    if ".exe" in place:
        monkeypatch.setattr(tool_utils, "_is_windows", lambda: True)
    real = Path(_program(places / "real" / "a-file"))
    real.chmod(0o755 if runs else 0o644)

    link = _link(places / place, real)

    assert tool_utils.find_tool(tool) == link


@linux_only
def test_the_tool_of_an_environment_is_the_next_name_or_none(places: Path) -> None:
    """The next name when one is a link into /proc, and none when its Python is."""
    _program(Path(os.getcwd(), "a-file"))
    link = places / VENV / "checkov"
    _link(link, "/proc/self/cwd/a-file")
    assert get_isolated_tool_path("checkov") is None
    good = _program(places / VENV / "checkov_cli")
    assert get_isolated_tool_path("checkov") == Path(good)

    _link(places / VENV / "python", os.path.realpath(sys.base_prefix + "/bin/python3"))
    assert get_isolated_tool_path("checkov") == Path(good)
    _link(places / VENV / "python", "/proc/self/cwd/a-file")
    assert get_isolated_tool_path("checkov") is None


@linux_only
def test_an_environment_whose_python_is_a_link_into_proc_is_not_installed_into(
    places: Path, monkeypatch: Patch
) -> None:
    _program(Path(os.getcwd(), "a-file"))
    _program(places / VENV / "pip")
    version = ".".join(map(str, sys.version_info[:3]))
    venv = (places / VENV).parent
    (venv / "pyvenv.cfg").write_bytes(f"version = {version}\n".encode())
    _link(places / VENV / "python", os.path.realpath(sys.base_prefix + "/bin/python3"))
    assert tool_installer._venv_reusable(venv)

    _link(places / VENV / "python", "/proc/self/cwd/a-file")

    assert not tool_installer._venv_reusable(venv)
    monkeypatch.setattr(subprocess, "run", lambda *a, **_kw: pytest.fail(f"ran {a}"))
    result = ToolInstaller()._isolated_pip_install_into("checkov", "checkov==3.4.6")
    assert not result.success
    assert result.message == f"Python not found in venv at {places / VENV / 'python'}"


FOLDERS = [
    ("hadolint", "home/.local/bin/hadolint", "usr/local/bin/hadolint"),
    ("hadolint", "usr/local/bin/hadolint", ""),
    ("zap.sh", "home/zap/zap.sh", "home/zap/zap.bat"),
    ("zap.sh", "home/zap/zap.bat", "opt/zaproxy/zap.sh"),
    ("zap.sh", "opt/zaproxy/zap.sh", "usr/share/zaproxy/zap.sh"),
    ("zap.sh", "usr/share/zaproxy/zap.sh", ""),
]


@linux_only
@pytest.mark.parametrize(("name", "place", "after"), FOLDERS)
def test_each_folder_of_the_tool_manager_passes_over_a_link_into_proc(
    places: Path, monkeypatch: Patch, name: str, place: str, after: str
) -> None:
    """The folders of the system are ones under `places` here."""

    class Moved:
        home = staticmethod(lambda: places / "home")

        def __new__(cls, path: str) -> Path:  # type: ignore[misc]
            return places / path.lstrip("/")

    manager = ToolManager()
    monkeypatch.setattr(tool_manager, "Path", Moved)
    _program(Path(os.getcwd(), "a-file"))
    _link(places / place, "/proc/self/cwd/a-file")

    assert manager._find_binary(name) is None

    if after:
        good = _program(places / after)
        assert manager._find_binary(name) == good
    link = _link(places / place, _program(places / "real" / "a-file"))
    assert manager._find_binary(name) == link


@linux_only
def test_a_folder_that_is_a_link_into_proc_is_not_on_a_childs_path(
    tmp_path: Path,
) -> None:
    (tmp_path / "bin").symlink_to("/proc/self/cwd/bin")
    (tmp_path / "own").symlink_to(tmp_path)
    folders = [tmp_path / "bin", tmp_path / "own"]

    assert search_path.child_path(folders, "/a") == f"{tmp_path / 'own'}:/a"


def _own_python(folder: Path) -> str:
    """`sys.executable` as it is when Python was started by its name through the
    relative entry `link/bin` of PATH."""
    (folder / "link" / "bin").mkdir(parents=True)
    return os.path.join("link", "bin", "python")


@pytest.mark.parametrize(
    ("tool", "where"),
    [
        ("jmo-native", ""),
        ("yara-x", ""),
        ("checkov", "home/.jmo/tools/venvs/checkov/{bin}/checkov"),
        ("trivy", "home/.jmo/bin/trivy"),
        ("checkov", "link/bin/checkov"),
        ("docker", "home/.jmo/bin/docker"),
    ],
)
def test_each_step_of_find_tool_gives_an_absolute_path(
    project: Path, monkeypatch: Patch, tool: str, where: str
) -> None:
    """Where the step itself has a relative one: a relative home folder, which `jmo`
    refuses, or a relative `sys.executable`. PATH is the test before this one."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: Path("home")))
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    python = _own_python(project)
    monkeypatch.setattr(sys, "executable", python)
    planted = python
    if where:
        where = where.format(bin="Scripts" if IS_WINDOWS else "bin")
        planted = os.path.relpath(_program(project / where), project)

    found = tool_utils.find_tool(tool)

    assert found == os.path.join(os.getcwd(), planted)


def test_with_no_known_python_nothing_beside_it_is_found(
    project: Path, monkeypatch: Patch
) -> None:
    """An empty `sys.executable` names no folder, and stays empty."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: project / "home"))
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setattr(sys, "executable", "")
    _program(project / "checkov")

    search_path.settle_search_paths()

    assert sys.executable == search_path.own_interpreter() == ""
    assert tool_utils.find_tool("checkov") is None
    assert not tool_utils.find_tool("jmo-native")


# --- A path that is too long to be checked -------------------------------------

TOO_LONG = "is too long to be checked"


def _through_long_names(top: Path) -> Path:
    """A folder with a short path, `s1/s2`. Each of the two is a link to a folder 18
    levels further down, so the name of a step on the way is longer than the system
    reads. In it, `here` and `hadolint` are links into the working folder."""
    step = "d" * 200
    top.mkdir()
    folders = [os.open(top, os.O_RDONLY)]
    for link in ("s1", "s2"):
        os.symlink("/".join([step] * 18), link, dir_fd=folders[-1])
        for _ in range(18):
            os.mkdir(step, dir_fd=folders[-1])
            folders.append(os.open(step, os.O_RDONLY, dir_fd=folders[-1]))
    os.symlink("/proc/self/cwd", "here", dir_fd=folders[-1])
    os.symlink("/proc/self/cwd/hadolint", "hadolint", dir_fd=folders[-1])
    for folder in folders:
        os.close(folder)
    return top / "s1" / "s2"


@linux_only
@pytest.mark.parametrize("place", ["entry", "folder", "program", "own"])
def test_a_program_behind_a_path_that_is_too_long_is_passed_over(
    start: Start, monkeypatch: Patch, place: str
) -> None:
    """By the lookup with nothing settled, and in a scan: through an entry of PATH, in
    a folder on PATH, by a link in an ordinary folder there, and as JMo's own copy."""
    _both_places(start, ".")
    far = _through_long_names(start.home / "far")
    links = start.home / (".jmo/bin" if place == "own" else "links")
    links.mkdir(parents=True)
    (links / "hadolint").symlink_to(far / "hadolint")
    first = {"entry": far / "here", "folder": far}.get(place, links)
    path = f"{first}:{start.tools}:{start.later}"
    if place == "own":
        path = f"{start.tools}:{start.later}"
    monkeypatch.chdir(start.folder)
    monkeypatch.setenv("PATH", path)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: start.home))
    assert os.access(first / "hadolint", os.X_OK)

    assert tool_utils.find_program("hadolint") == str(start.tools / "hadolint")
    assert tool_utils.find_tool("hadolint") == str(start.tools / "hadolint")

    done = start.scan(path=path)

    assert done.returncode == 0, done.stderr
    assert set(start.lines()) == {"the hadolint in tools", "the git in later"}
    named = f"{LEFT_OUT}{str(first)!r}\n"
    assert (named in done.stderr) == (place in ("entry", "folder"))
    assert scanner_states(start.folder / "scan") == {"hadolint": "ran"}


@unix_only
@pytest.mark.parametrize("path", ["/" + "/".join(["d" * 200] * 30), "/" + "d" * 300])
def test_a_path_that_is_itself_too_long_is_refused_and_raises_nothing(
    monkeypatch: Patch, path: str
) -> None:
    assert search_path.folder_problem(PurePosixPath(path)) == TOO_LONG
    assert search_path.ordinary_path(path) is None
    assert search_path.child_path([Path(path)], path) == os.defpath
    monkeypatch.setenv("PATH", path)
    assert tool_utils.find_program("hadolint") is None
    monkeypatch.setattr(sys, "executable", path)
    assert search_path.own_interpreter() == ""


@linux_only
@pytest.mark.parametrize("up", ["", "/.." * 38])
def test_the_lines_say_that_a_path_is_too_long(
    project: Path, tmp_path: Path, monkeypatch: Patch, capsys: Capsys, up: str
) -> None:
    """The one about JMo's own Python, which then has no other name, and the one about
    PYTHONPATH."""
    here = f"{_through_long_names(tmp_path / 'far')}/here"
    python = f"{here}{up}/py/bin/python"
    monkeypatch.setattr(sys, "executable", python)
    monkeypatch.setenv("PYTHONPATH", f"{here}/libs:/a")

    search_path.settle_search_paths()

    assert sys.executable == ""
    assert os.environ["PYTHONPATH"] == "/a"
    assert capsys.readouterr().err.splitlines() == [
        f"jmo: the path of JMo's own Python {TOO_LONG}: it is {python!r}, so JMo "
        "starts nothing by it",
        f"{NOT_HANDED}{here + '/libs'!r}, which {TOO_LONG}",
    ]


@linux_only
def test_a_home_folder_that_is_too_long_is_refused_for_that(start: Start) -> None:
    home = str(_through_long_names(start.home / "far"))

    done = start.run(
        *("-m", "scripts.cli.jmo", "tools", "check"), path=str(start.tools), HOME=home
    )

    said = f"jmo: the home folder {TOO_LONG}: HOME is {home!r}. "
    assert done.stderr == f"{said}It must be an ordinary absolute path.\n"
    assert (done.returncode, done.stdout, start.lines()) == (2, "", [])


# --- JMo's own interpreter ---------------------------------------------------


@linux_only
@pytest.mark.parametrize(
    ("executable", "name"),
    [
        ("{here}/py/bin/python", "{here}/py/bin/python"),
        ("{here}/py/../py/bin/python", "{here}/py/../py/bin/python"),
        ("py/bin/python", "{here}/py/bin/python"),
        # By where it leads. What comes after that stays, the link `python` too.
        ("/proc/self/cwd/py/bin/python", "{here}/py/bin/python"),
        ("/proc/{pid}/cwd/py/bin/python", "{here}/py/bin/python"),
        ("/proc/self/cwd/../project/py/bin/python", "{here}/../project/py/bin/python"),
        ("/proc/self/root{here}/py/bin/python", "{here}/py/bin/python"),
        ("{here}/link/py/bin/python", "{here}/py/bin/python"),
        ("link/py/bin/python", "{here}/py/bin/python"),
        ("/proc/self/exe", "{exe}"),
        ("{here}/py/bin/by-proc", "{here}/py/bin/python-3"),
        # It leads into /proc again, or never out of it.
        ("/proc/self/cwd/again/bin/python", ""),
        ("/proc/self/cwd/link/py/bin/python", ""),
        ("/proc/self/no-such-name/python", ""),
        ("/proc/version", ""),
        ("", ""),
    ],
)
def test_jmos_own_python_has_an_ordinary_absolute_path_or_none(
    project: Path, monkeypatch: Patch, capsys: Capsys, executable: str, name: str
) -> None:
    here = os.getcwd()
    (project / "py" / "bin").mkdir(parents=True)
    _program(project / "py" / "bin" / "python-3")
    (project / "py" / "bin" / "python").symlink_to("python-3")
    (project / "py" / "bin" / "by-proc").symlink_to("/proc/self/cwd/py/bin/python")
    (project / "link").symlink_to("/proc/self/cwd")
    (project / "again").symlink_to("/proc/self/cwd/py")
    told = {"here": here, "pid": os.getpid(), "exe": os.path.realpath("/proc/self/exe")}
    executable, name = executable.format(**told), name.format(**told)
    monkeypatch.setattr(sys, "executable", executable)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: project / "home"))
    monkeypatch.setattr(tool_utils.importlib.util, "find_spec", lambda _name: True)

    for _ in range(2):  # with nothing settled, and then settled
        assert search_path.own_interpreter() == name
        for tool in ("jmo-native", "yara-x"):
            assert tool_utils.find_tool(tool) == (name or None)
        search_path.settle_search_paths()
        assert sys.executable == name

    without = executable and not name
    line = f"{NO_PYTHON}{executable!r}, so JMo starts nothing by it\n"
    assert capsys.readouterr() == ("", line if without else "")


def test_with_no_known_python_uv_is_not_asked_to_install(
    monkeypatch: Patch, tmp_path: Path
) -> None:
    """uv takes an environment of its own choice then. The command that is left does
    not start."""
    monkeypatch.setattr(shutil, "which", lambda name: str(tmp_path / name))
    monkeypatch.setattr(sys, "executable", "")

    command = pip_install_command(["a-package"])

    assert command[0] == ""
    if not IS_WINDOWS:
        with pytest.raises(OSError):
            subprocess.run(command, check=False)


OWN_PYTHON = """
import json, os, sys
given, started = sys.executable, []
sys.addaudithook(lambda e, a: e == "subprocess.Popen" and started.append(str(a[0])))
from scripts.cli.tool_manager import VERSION_COMMANDS, ToolManager
from scripts.core.search_path import settle_search_paths
from scripts.core.tool_descriptors import DESCRIPTORS
from scripts.core.tool_utils import find_tool

def versions():
    manager = ToolManager()
    found = {tool: manager._find_binary(tool) for tool in ("jmo-native", "yara-x")}
    return {t: manager._get_tool_version(t, path)[0] for t, path in found.items()}

found = [find_tool("jmo-native"), find_tool("yara-x")]
out = {"given": given, "found": found, "before": versions()}
out["probes"] = {
    tool: [DESCRIPTORS[tool].version_probe.command[0], VERSION_COMMANDS[tool][0]]
    for tool in ("jmo-native", "yara-x")
}
settle_search_paths()
out |= {"settled": sys.executable, "after": versions(), "started": started}
print(json.dumps(out))
"""


@unix_only
def test_a_python_started_through_a_relative_entry_is_known_by_an_absolute_path(
    start: Start,
) -> None:
    _is_known_by_an_ordinary_path(start, "link/bin")


@linux_only
def test_a_python_started_through_an_entry_under_proc_is_known_by_an_ordinary_path(
    start: Start,
) -> None:
    _is_known_by_an_ordinary_path(start, "/proc/self/cwd/link/bin")


def _is_known_by_an_ordinary_path(start: Start, entry: str) -> None:
    """Python, started by its name through this entry of PATH: for the version checks,
    before and after the settling, and in `jmo tools check`."""
    (start.folder / "link").symlink_to(Path(sys.executable).parents[1])
    name = os.path.join("link", "bin", Path(sys.executable).name)
    env = {"HOME": str(start.home), "PYTHONPATH": str(ROOT), "PATH": entry}

    def python(*command: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [Path(sys.executable).name, *command],
            cwd=start.folder,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=110,
        )

    done = python("-c", OWN_PYTHON)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout)
    if not IS_LINUX and os.path.isabs(out["given"]):
        pytest.skip("this system tells Python its own absolute path")

    assert out["given"] == os.path.join(entry, os.path.basename(name))
    own = os.path.join(os.path.realpath(start.folder), name)
    assert out["settled"] == own
    assert out["found"] == [own, own]
    assert out["probes"] == {"jmo-native": [own, own], "yara-x": [own, own]}
    assert set(out["started"]) == {own}
    assert len(out["started"]) == 4
    assert out["before"] == out["after"]
    assert all(out["after"].values()), out

    # And as a user sees it.
    done = python("-m", "scripts.cli.jmo", "tools", "check", "--json")
    assert f"{LEFT_OUT}{entry!r}\n" in done.stderr
    listed = json.loads(done.stdout)["tools"]
    seen = {tool: listed[tool]["installed_version"] for tool in out["after"]}
    assert seen == out["after"]


# --- The PATH that JMo builds for a program it starts ------------------------


@pytest.mark.parametrize(
    ("platform", "inherited", "path"),
    [
        ("linux", None, "/own:/more:/bin:/usr/bin"),
        ("linux", "", "/own:/more:/bin:/usr/bin"),
        ("linux", "/a:/b", "/own:/more:/a:/b"),
        ("linux", "/a::rel:", "/own:/more:/a"),
        ("win32", None, "/own;/more"),
        ("win32", "", "/own;/more"),
        ("win32", r"C:\a;;rel", r"/own;/more;C:\a"),
    ],
)
def test_a_childs_path_has_no_empty_and_no_relative_entry(
    monkeypatch: Patch, platform: str, inherited: str | None, path: str
) -> None:
    _system(monkeypatch, platform, {})
    folders = [PurePosixPath("/own"), PurePosixPath("/more")]

    assert search_path.child_path(folders, inherited) == path  # type: ignore[arg-type]


def test_a_folder_that_path_cannot_name_is_not_on_a_childs_path(
    tmp_path: Path,
) -> None:
    """The separator in it would make two entries of it."""
    folder = tmp_path / f"T10{os.pathsep}30" / "bin"

    assert search_path.child_path([folder], str(tmp_path)) == str(tmp_path)


@pytest.mark.parametrize("inherited", [None, "", os.pathsep])
def test_each_place_that_puts_folders_first_leaves_no_empty_entry(
    tmp_path: Path, monkeypatch: Patch, inherited: str | None
) -> None:
    """The scan and the version of a tool, each for a tool in an environment of its
    own and for another, and the version after an install. Nothing is settled here."""
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    own, local = home / ".jmo" / "bin", home / ".local" / "bin"
    own.mkdir(parents=True)
    folder = "Scripts" if IS_WINDOWS else "bin"
    venv = home / ".jmo" / "tools" / "venvs" / "checkov" / folder
    checkov = _program(venv / "checkov")
    monkeypatch.delenv("PATH", raising=False)
    if inherited is not None:
        monkeypatch.setenv("PATH", inherited)
    seen: list[str] = []

    def run(command: list[str], **more: object) -> subprocess.CompletedProcess[str]:
        if "--version" in command:
            environment = more["env"]
            assert isinstance(environment, dict)
            seen.append(environment["PATH"])
        return subprocess.CompletedProcess(command, 0, "3.4.6\n", "")

    monkeypatch.setattr("scripts.core.tool_runner._run_bounded", run)
    monkeypatch.setattr(subprocess, "run", run)
    for command in ("trivy", checkov):
        ToolRunner(tools=[]).run_tool(
            ToolDefinition(name="t", command=[command, "--version"], output_file=None)
        )
    manager = ToolManager()
    manager._get_tool_version("trivy", "trivy")
    manager._get_tool_version("checkov", checkov)
    for name in ("python", "pip"):
        _program(venv / name)
    installer = ToolInstaller(install_dir=own)
    assert tool_installer.subprocess is subprocess
    assert installer._isolated_pip_install_into("checkov", "checkov==3.4.6").success

    rest = [] if IS_WINDOWS else [os.defpath]
    assert seen == [
        os.pathsep.join([str(place) for place in places] + rest)
        for places in ([own], [venv, own], [own, local], [venv, own, local], [venv])
    ]
