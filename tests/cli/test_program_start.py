"""JMo starts every program that it knows by its name by its absolute path.

`run_program` and `open_program` (scripts/core/program_start.py) look the program up and
hand its path to `subprocess` beside the command, which stays as it is. A program that
is not found is reported as `subprocess` reports it.

The tests that ask that module get it from the fixture `program_start`. The others start
JMo's own functions and commands, each in a Python of its own, whose PATH holds folders
of the test and nothing else.
"""

from __future__ import annotations

import ast
import importlib
import os
import re
import shutil
import subprocess
import sys
import time
import webbrowser
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from scripts.cli import clone_from_tsv
from scripts.core import search_path, tool_utils
from tests.cli.test_home_folder import ROOT
from tests.cli.test_search_path import (
    Patch,
    Start,
    _both_places,
    _link_into_proc,
    _program,
    _same_file,
    _windows_with,
    linux_only,
)
from tests.conftest import (
    IS_LINUX,
    IS_WINDOWS,
    needs_permissions,
    path_mode,
    unix_only,
)


@pytest.fixture
def program_start() -> ModuleType:
    return importlib.import_module("scripts.core.program_start")


@pytest.fixture
def start(tmp_path: Path) -> Start:
    return Start(tmp_path)


# --- The two functions -------------------------------------------------------

BOTH = pytest.mark.parametrize(
    ("function", "started"), [("run_program", "run"), ("open_program", "Popen")]
)


@BOTH
@pytest.mark.parametrize("there", [True, False])
def test_the_command_stays_and_the_path_of_the_program_goes_with_it(
    program_start: ModuleType,
    tmp_path: Path,
    monkeypatch: Patch,
    function: str,
    started: str,
    there: bool,
) -> None:
    """Also when a test has replaced the start, for a program the machine has not."""
    monkeypatch.setenv("PATH", str(tmp_path / "programs"))
    planted = _program(tmp_path / "programs" / "a-program") if there else None
    seen: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def stand_in(*args: object, **options: object) -> str:
        seen.append((args, options))
        return "started"

    monkeypatch.setattr(subprocess, started, stand_in)
    command = ["a-program", "--flag"]

    assert getattr(program_start, function)(command, timeout=5) == "started"

    [((given,), options)] = seen
    assert given is command
    assert command == ["a-program", "--flag"]
    path = str(options.pop("executable"))
    assert options == {"timeout": 5}
    assert os.path.isabs(path)
    assert _same_file(path, planted) if planted else not os.path.lexists(path)


@BOTH
@pytest.mark.parametrize("name", [sys.executable, os.path.join("rel", "a-program")])
def test_a_program_with_a_folder_is_started_as_it_is(
    program_start: ModuleType,
    monkeypatch: Patch,
    function: str,
    started: str,
    name: str,
) -> None:
    seen: list[object] = []
    monkeypatch.setattr(subprocess, started, lambda *a, **kw: seen.append((a, kw)))

    getattr(program_start, function)([name, "-V"], timeout=5)

    assert seen == [(([name, "-V"],), {"timeout": 5})]


@unix_only
@BOTH
@pytest.mark.parametrize(
    ("content", "options"),
    [
        pytest.param(None, {}, id="not-there"),
        pytest.param(b"#!/no/such/interpreter\n", {}, id="its-interpreter-not-there"),
        pytest.param(b"not a program\n", {}, id="no-program"),
        pytest.param(b"#!/bin/sh\n", {"cwd": "no-such-folder"}, id="no-folder"),
        pytest.param(None, {"cwd": "no-such-folder"}, id="neither"),
    ],
)
def test_a_start_that_fails_says_what_subprocess_says(
    program_start: ModuleType,
    tmp_path: Path,
    monkeypatch: Patch,
    function: str,
    started: str,
    content: bytes | None,
    options: dict[str, str],
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "programs"))
    if content is not None:
        Path(_program(tmp_path / "programs" / "a-program")).write_bytes(content)
    errors = []
    for start_it in (getattr(subprocess, started), getattr(program_start, function)):
        with pytest.raises(OSError) as caught:
            start_it(["a-program"], **options)
        errors.append(caught.value)

    plain, ours = errors
    assert (type(ours), str(ours)) == (type(plain), str(plain))
    assert ours.filename == options.get("cwd", "a-program")
    assert ours.__cause__ is None and ours.__context__ is None


@unix_only
def test_a_timeout_says_what_subprocess_says(
    program_start: ModuleType, tmp_path: Path, monkeypatch: Patch
) -> None:
    program = Path(_program(tmp_path / "programs" / "a-program"))
    program.write_bytes(b"#!/bin/sh\nexec /bin/sleep 20\n")
    monkeypatch.setenv("PATH", str(program.parent))

    with pytest.raises(subprocess.TimeoutExpired) as caught:
        program_start.run_program(["a-program", "-x"], timeout=0.2)

    said = "Command '['a-program', '-x']' timed out after "
    assert str(caught.value).startswith(said)


@unix_only
def test_the_program_is_looked_up_on_the_path_of_jmo(
    program_start: ModuleType, start: Start, monkeypatch: Patch
) -> None:
    """The first one there that may be executed, also when the program is given
    another PATH."""
    first = start.tools.with_name("first")
    start.put(first / "git", "one that may not be executed")
    (first / "git").chmod(0o644)
    start.put(start.tools / "git", "the git in tools")
    monkeypatch.setenv("PATH", f"{first}:{start.later}")

    program_start.run_program(["git"], env={"PATH": str(start.tools)}, timeout=20)

    assert start.lines() == ["the git in later"]


# --- A program that is a link into /proc ---------------------------------------

LINKED = {
    "clone": (
        "git",
        "from scripts.cli.clone_from_tsv import run; run(['git', '-v'], cwd='repo')",
    ),
    "history": (
        "git",
        "from scripts.core.history_db import get_git_context; get_git_context('repo')",
    ),
    "git-history": (
        "git",
        "from scripts.core.tool_descriptors import read_history; read_history('repo')",
    ),
    "attestation": (
        "git",
        "from scripts.core.attestation.metadata_capture import MetadataCapture\n"
        "MetadataCapture().capture_git_context('repo')",
    ),
    "kubernetes": (
        "kubectl",
        "from scripts.cli.wizard_flows.validators import validate_k8s_context\n"
        "validate_k8s_context('current')",
    ),
    "docker-of-the-wizard": (
        "docker",
        "from scripts.cli.wizard_flows.validators import check_docker_running\n"
        "check_docker_running()",
    ),
    "docker-of-a-build": (
        "docker",
        "from scripts.cli.build_commands import _check_docker; _check_docker()",
    ),
    "crontab": (
        "crontab",
        "from scripts.core.cron_installer import CronInstaller\n"
        "CronInstaller()._get_crontab()",
    ),
    "package-manager": (
        "apt-get",
        "from scripts.cli.tool_installer import _is_package_manager_available\n"
        "_is_package_manager_available('apt')",
    ),
    "download": (
        "curl",
        "from pathlib import Path; from scripts.cli.tool_installer import ToolInstaller\n"
        "ToolInstaller()._download('https://host.invalid/a', Path('a'))",
    ),
    "file-type": (
        "file",
        "from argparse import Namespace; from scripts.cli import tool_commands\n"
        "tool_commands.cmd_tools_debug(Namespace(tools=['hadolint']))",
    ),
    "wizard": (
        "jmo",
        "from types import SimpleNamespace; from scripts.cli import wizard\n"
        "config = wizard.WizardConfig()\n"
        "config.target.repo_mode, config.target.repo_path = 'repo', 'repo'\n"
        "ready = SimpleNamespace(execution_ready=1)\n"
        "manager = SimpleNamespace(get_tool_summary=lambda tools: ready)\n"
        "wizard.execute_scan(config, yes=True, manager=manager)",
    ),
}


@linux_only
@pytest.mark.parametrize(("name", "code"), LINKED.values(), ids=LINKED)
def test_a_program_that_is_a_link_into_proc_is_passed_over(
    start: Start, name: str, code: str
) -> None:
    links = start.home / "links"
    _link_into_proc(links, name, False)
    start.put(start.folder / name, "where jmo starts")
    start.put(start.repo / name, "in the repository")
    start.put(start.tools / name, "in tools")

    done = start.run("-c", code, path=f"{links}:{start.tools}")

    assert done.returncode == 0, done.stderr
    ran = [line for line in start.lines() if line != "the hadolint in tools"]
    assert set(ran) == {"in tools"}


@linux_only
def test_a_scan_passes_over_a_git_that_is_a_link_into_proc(start: Start) -> None:
    _both_places(start, ".")
    start.put(start.folder / "git", "a git where jmo starts")
    links = start.home / "links"
    _link_into_proc(links, "git", False)

    done = start.scan(path=f"{links}:{start.tools}:{start.later}")

    assert done.returncode == 0, done.stderr
    assert set(start.lines()) == {"the hadolint in tools", "the git in later"}
    assert start.stored() == 1


def _results_to_compare(folder: Path) -> None:
    for name in ("baseline", "current"):
        (folder / name / "summaries").mkdir(parents=True)
        (folder / name / "summaries" / "findings.json").write_bytes(b"[]")


DIFF = ("scripts.cli.jmo", "diff", "--auto", "--format", "json", "--output", "out.json")
PULL_REQUEST = {"GITHUB_REF": "refs/pull/1/merge", "GITHUB_BASE_REF": "base-branch"}


@linux_only
def test_a_diff_passes_over_a_git_that_is_a_link_into_proc(start: Start) -> None:
    _results_to_compare(start.folder)
    start.put(start.folder / "git", "a git where jmo starts", "echo not-this-branch")
    start.put(start.later / "git", "the git in later", "echo work-in-hand")
    links = start.home / "links"
    _link_into_proc(links, "git", False)

    done = start.run("-m", *DIFF, path=f"{links}:{start.later}", **PULL_REQUEST)

    assert done.returncode == 0, done.stderr
    assert set(start.lines()) == {"the git in later"}
    assert "PR from work-in-hand" in done.stderr


# --- A program that is not there -----------------------------------------------


def _no(name: str) -> str:
    return f"[Errno 2] No such file or directory: '{name}'"


BUILD = "from scripts.cli import build_commands as b; from pathlib import Path\n"
WIZARD = "from scripts.cli.wizard_flows import validators as v\n"
INSTALL = "from scripts.cli import tool_installer as t; from pathlib import Path\n"
CHECKS = "from scripts.core.validators import platform_validator as p\n"
CRON = "from scripts.core.cron_installer import CronInstaller\n"
MISSING = {
    # What is asked, the end of its answer, and the last line of standard error.
    "docker-info": (
        f"{BUILD}b.tool_exists = lambda *a, **kw: True\nprint(b._check_docker())",
        *("False", f"Error checking Docker: {_no('docker')}"),
    ),
    "docker-build": (
        f"{BUILD}Path('Dockerfile').touch()\n"
        "print(b._build_image('a', Path('.'), 'b', 'c', 'd'))",
        *("1", f"Error during build: {_no('docker')}"),
    ),
    "docker-run": (
        f"{BUILD}from argparse import Namespace\nb._check_docker = lambda: True\n"
        "b._find_repo_root = lambda: Path('.')\n"
        "b.cmd_build(Namespace(build_command='test', tag='a', registry='b', org='c',"
        " local=True))",
        *("  Running: docker run --rm jmo-security:local --version",),
        f"FileNotFoundError: {_no('docker')}",
    ),
    "diff": (
        "from scripts.cli.diff_commands import detect_git_context as d; print(d())",
        *("None", ""),
    ),
    "package-managers": (
        f"{INSTALL}for m in ('chocolatey', 'winget', 'apt', 'dnf', 'brew'):\n"
        "    assert t._is_package_manager_available(m) is False\nprint('none')",
        *("none", ""),
    ),
    "apt-get-update": (
        f"{INSTALL}t._is_package_manager_available = lambda m: m == 'apt'\n"
        "t.install_dependency('java', 'linux')",
        *("[*] Updating package lists...", f"FileNotFoundError: {_no('apt-get')}"),
    ),
    "package-manager": (
        f"{INSTALL}t._is_package_manager_available = lambda m: True\n"
        "t.install_dependency('java', 'macos')",
        *(f"brew error: {_no('brew')}", ""),
    ),
    "download": (
        f"{INSTALL}t.tool_exists = lambda *a, **kw: True\n"
        "t.ToolInstaller()._download('https://host.invalid/a', Path('a'))",
        *("", f"FileNotFoundError: {_no('curl')}"),
    ),
    "version": (
        "from scripts.cli.tool_manager import ToolManager; m = ToolManager()\n"
        "m._get_tool_version('trivy', 'trivy'); print(m._probe_failures['trivy'])",
        *("its probe could not start: not found", ""),
    ),
    "wizard": (
        LINKED["wizard"][1],
        *(f"Scan failed: {_no('jmo')}", f"FileNotFoundError: {_no('jmo')}"),
    ),
    "repair": (
        "from scripts.cli.wizard_flows import tool_checker as c\n"
        "c._auto_fix_tools([{'name': 'zap', 'remediation': {'commands': ['brew "
        "install zap']}}], 'macos', [], tools=[], interactive=False)",
        *(f"Error: {_no('brew')}", ""),
    ),
    "kubernetes": (
        f"{WIZARD}v.tool_exists = lambda *a, **kw: True\n"
        "print(v.validate_k8s_context('current'))",
        *("False", ""),
    ),
    "docker-of-the-wizard": (f"{WIZARD}print(v.check_docker_running())", "False", ""),
    "attestation": (
        "from scripts.core.attestation.metadata_capture import MetadataCapture as M\n"
        "print(M().capture_git_context('repo'))",
        *("{}", f"Could not capture Git context for repo: {_no('git')}"),
    ),
    "crontab-read": (
        f"{CRON}CronInstaller()._get_crontab()",
        "",
        "scripts.core.cron_installer.CronNotAvailableError: crontab command not found",
    ),
    "crontab-write": (
        f"{CRON}CronInstaller()._set_crontab([])",
        *("", f"FileNotFoundError: {_no('crontab')}"),
    ),
    "history": (
        "from scripts.core.history_db import get_git_context as g\n"
        "print(any(g('repo').values()))",
        *("False", ""),
    ),
    "git-history": (
        "from scripts.core.tool_descriptors import read_history as r; print(r('repo')[1])",
        *(f"git could not run: {_no('git')}", ""),
    ),
    "clone": (
        "from scripts.cli.clone_from_tsv import run; print(*run(['git'], cwd='repo'))",
        *(f"127  {_no('git')}", ""),
    ),
    "clone-from-gitlab": (
        "import os; from scripts.cli.scan_jobs import gitlab_scanner as g\n"
        "g._git_clone(['git', 'clone'], env=dict(os.environ), timeout=5)",
        *("", f"FileNotFoundError: {_no('git')}"),
    ),
    "validate": (
        f"{CHECKS}print(*[check().message for check in (p._check_docker_accessible,"
        " p._check_docker_volume_mount, p._check_docker_jmo_version)], sep=', ')",
        *(", ".join(["Docker not installed"] * 3), ""),
    ),
    "validate-a-release": (
        "from scripts.core.validators import release_validator as r\n"
        "print(r._check_git_clean().status.name)",
        *("SKIP", ""),
    ),
}


@unix_only
@pytest.mark.parametrize(("code", "answer", "error"), MISSING.values(), ids=MISSING)
def test_a_program_that_is_not_there_is_reported_as_before(
    start: Start, code: str, answer: str, error: str
) -> None:
    empty = start.home / "empty"
    empty.mkdir()

    done = start.run("-c", code, path=str(empty))

    said = re.sub(r"\x1b\[[\d;]*m", "", done.stdout)
    assert answer in said if answer else not said, said
    assert (done.stderr.splitlines() or [""])[-1] == error


@linux_only
def test_a_program_that_is_only_a_link_into_proc_is_not_there(start: Start) -> None:
    code, answer, _error = MISSING["clone"]
    links = start.home / "links"
    _link_into_proc(links, "git", False)
    for folder in (start.folder, start.repo):
        start.put(folder / "git", f"a git in {folder.name}")

    done = start.run("-c", code, path=str(links))

    assert done.stdout == f"{answer}\n"
    assert start.lines() == []


@needs_permissions
@pytest.mark.parametrize(
    "kind",
    [
        *("may-not-be-executed", "is-a-folder", "links-to-a-folder", "links-to-itself"),
        *("links-into-a-closed-folder", "entry-is-closed", "entry-is-a-file"),
        *("entry-links-to-itself", "entry-is-too-long"),
    ],
)
def test_a_name_on_path_with_no_program_to_start_is_not_found(
    tmp_path: Path, monkeypatch: Patch, kind: str
) -> None:
    """The entries of PATH are an empty folder and this one. A clone says so too."""
    empty, closed, entry = (tmp_path / name for name in ("empty", "closed", kind))
    git = entry / "git"
    empty.mkdir()
    _program(closed / "git")
    if not kind.startswith("entry"):
        entry.mkdir()
    match kind:
        case "may-not-be-executed":
            Path(_program(git)).chmod(0o644)
        case "is-a-folder":
            git.mkdir()
        case "links-to-a-folder":
            git.symlink_to(empty)
        case "links-to-itself":
            git.symlink_to("git")
        case "links-into-a-closed-folder":
            git.symlink_to(closed / "git")
        case "entry-is-closed":
            entry = closed
        case "entry-is-a-file":
            entry.write_bytes(b"")
        case "entry-links-to-itself":
            entry.symlink_to(entry)
        case "entry-is-too-long":
            entry = Path("/", *["d" * 200] * 30)
    monkeypatch.setenv("PATH", f"{empty}:{entry}")

    with path_mode(closed, 0o000):
        assert clone_from_tsv.run(["git", "status"]) == (127, "", _no("git"))

        from scripts.core.program_start import run_program

        with pytest.raises(FileNotFoundError) as caught:
            run_program(["git", "status"], timeout=20)
    assert str(caught.value) == _no("git")


@unix_only
def test_debug_has_no_file_type_when_file_is_not_there(start: Start) -> None:
    done = start.run(
        *("-m", "scripts.cli.jmo", "tools", "debug", "hadolint"), path=str(start.tools)
    )

    assert done.returncode == 0, done.stderr
    assert f"Binary path: {start.tools / 'hadolint'}" in done.stdout
    assert "File type" not in done.stdout


# --- The lookup of Windows, on every system --------------------------------------

SYSTEM = r"C:\Windows"
GIT, CURL = r"C:\git\git.exe", r"C:\Windows\System32\curl.exe"
ON_WINDOWS = [
    # The name, SYSTEMROOT, PATH, the files there are, and the one that is started.
    ("git", SYSTEM, r"C:\git", [r".\git.exe", GIT], GIT),
    ("git", SYSTEM, r"C:\git", [r".\git.exe"], None),
    ("git", SYSTEM, r"C:\a;C:\git", [r"C:\a\git.cmd", GIT], GIT),
    ("git", SYSTEM, r"C:\a;C:\git", [r"C:\a\git.cmd"], None),
    ("git", SYSTEM, r"C:\a;C:\git", [r"C:\a\git.exe.COM", GIT], GIT),
    ("git", SYSTEM, r"C:\a;C:\git", [r"C:\a\git.exe.COM"], None),
    ("git", SYSTEM, r'rel;"C:\a b"', [r"C:\a b\git.exe"], r"C:\a b\git.exe"),
    ("GIT.EXE", SYSTEM, r"C:\git", [GIT], r"C:\git\GIT.EXE"),
    ("curl", SYSTEM, r"C:\a", [r"C:\a\curl.exe", CURL], CURL),
    ("curl", SYSTEM, "", [CURL], CURL),
    (
        "it",
        SYSTEM,
        r"C:\a",
        [r"C:\a\it.exe", r"C:\Windows\it.exe"],
        r"C:\Windows\it.exe",
    ),
    *(
        ("curl", root, r"C:\a", [rf"{root or '.'}\System32\curl.exe", *there], found)
        for root in (None, "", "Windows", r"\Windows", "C:Windows")
        for there, found in (([r"C:\a\curl.exe"], r"C:\a\curl.exe"), ([], None))
    ),
    ("curl", None, r"C:\a", [r"System32\curl.exe"], None),
]


@pytest.mark.parametrize(("name", "root", "path", "files", "found"), ON_WINDOWS)
def test_where_a_program_is_on_windows(
    program_start: ModuleType,
    monkeypatch: Patch,
    name: str,
    root: str | None,
    path: str,
    files: list[str],
    found: str | None,
) -> None:
    """In the system's own folders first, then on PATH, and only a file of the very
    name with `.exe`, whatever PATHEXT holds."""
    with monkeypatch.context() as patch:
        _windows_with(patch, path, files)
        for module, needs in ((tool_utils, "os PurePath"), (search_path, "sys")):
            for need in needs.split():
                patch.setattr(program_start, need, getattr(module, need))
        program_start.os.environ["PATHEXT"] = ".COM;.EXE;.BAT;.CMD"
        if root is not None:
            program_start.os.environ["SYSTEMROOT"] = root
        answer = program_start.program_path(name)

    assert answer == found


# --- Windows itself ----------------------------------------------------------------

windows_only = pytest.mark.skipif(not IS_WINDOWS, reason="only on Windows")


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: Patch) -> Path:
    """A repository on the branch `work-in-hand`, with results to compare. At its top is
    another program with the name `git.exe`."""
    git = tool_utils.find_program("git")
    if git is None:
        pytest.fail("this test needs a real git, and there is none on PATH")
    folder = tmp_path / "repository"
    folder.mkdir()
    _results_to_compare(folder)
    settings = ("user.name=a", "user.email=a@host.invalid", "commit.gpgsign=false")
    for command in (
        ("init",),
        ("checkout", "-b", "work-in-hand"),
        ("add", "."),
        ("commit", "-m", "one"),
    ):
        given = [word for setting in settings for word in ("-c", setting)]
        subprocess.run(
            [git, *given, *command],
            cwd=folder,
            check=True,
            capture_output=True,
            timeout=50,
        )
    if IS_WINDOWS:
        where = Path(os.environ["SYSTEMROOT"], "System32", "where.exe")
        shutil.copyfile(where, folder / "git.exe")
    # With this one set, Windows does not look in the current folder.
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    return folder


def _python(folder: Path, *command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *command],
        cwd=folder,
        env=dict(os.environ) | PULL_REQUEST | {"PYTHONPATH": str(ROOT)},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=50,
    )


BY_NAME_AND_BY_PATH = """
import os, subprocess
for program in ("git", os.path.abspath("git.exe")):
    done = subprocess.run([program, "--version"], capture_output=True)
    print(done.returncode, done.stdout, done.stderr)
"""


@windows_only
def test_a_diff_on_windows_asks_the_git_on_path(repository: Path) -> None:
    """Only a git can tell the name of the branch. The first start shows that Windows
    takes the other program for the bare name: it answers as it does by its path."""
    control = _python(repository, "-c", BY_NAME_AND_BY_PATH)
    assert control.returncode == 0, control.stderr
    by_name, by_path = control.stdout.splitlines()
    assert by_name == by_path
    assert "git version" not in by_name

    done = _python(repository, "-P", "-m", *DIFF)

    assert done.returncode == 0, done.stderr
    assert "PR from work-in-hand" in done.stderr


@windows_only
def test_a_program_in_the_current_folder_of_windows_is_not_started(
    program_start: ModuleType, repository: Path, tmp_path: Path, monkeypatch: Patch
) -> None:
    monkeypatch.chdir(repository)
    monkeypatch.setenv("PATH", str(tmp_path))

    with pytest.raises(FileNotFoundError):
        program_start.run_program(["git", "--version"], timeout=20)


@windows_only
def test_a_program_of_windows_is_found_with_an_empty_path(
    program_start: ModuleType, monkeypatch: Patch
) -> None:
    monkeypatch.setenv("PATH", "")
    planted = os.path.join(os.environ["SYSTEMROOT"], "System32", "taskkill.exe")

    assert _same_file(program_start.program_path("taskkill"), planted)


# --- The browser -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("platform", "browser", "by"),
    [
        ("win32", None, "windows-default"),
        ("win32", "", "windows-default"),
        ("linux", None, "xdg-open"),
        ("linux", "", "xdg-open"),
        ("darwin", None, "webbrowser.open"),
        ("darwin", "", "webbrowser.open"),
    ],
)
def test_what_opens_an_address(
    program_start: ModuleType,
    monkeypatch: Patch,
    platform: str,
    browser: str | None,
    by: str,
) -> None:
    opened: list[tuple[str, str]] = []

    def opens(name: str) -> Callable[[str], bool]:
        return lambda url: not opened.append((name, url))

    monkeypatch.setattr(webbrowser, "open", opens("webbrowser.open"))
    monkeypatch.setattr(webbrowser, "get", lambda n: SimpleNamespace(open=opens(n)))
    environ = {} if browser is None else {"BROWSER": browser}
    system = SimpleNamespace(environ=environ, pathsep=os.pathsep)
    monkeypatch.setattr(program_start, "os", system)
    monkeypatch.setattr(program_start, "sys", SimpleNamespace(platform=platform))
    started: list[dict[str, object]] = []

    def starts(command: list[str], **options: object) -> None:
        opened.append((command[0], *command[1:]))
        started.append(options)

    monkeypatch.setattr(program_start, "open_program", starts)

    assert program_start.open_in_browser("file:///a.html") is True

    assert opened == [(by, "file:///a.html")]
    alone = dict.fromkeys(("stdin", "stdout", "stderr"), subprocess.DEVNULL)
    alone["start_new_session"] = True
    assert started == ([alone] if by == "xdg-open" else [])


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32"])
@pytest.mark.parametrize(
    ("browser", "asked"),
    [
        ("/opt/firefox", [["/opt/firefox", "URL"]]),
        ("firefox", [["firefox", "URL"]]),
        ("a browser &", [["a browser &", "URL"]]),
        ("'/a b/c' --new --at=%s %s", [["/a b/c", "--new", "--at=URL", "URL"]]),
        ("firefox %s &", [["firefox", "URL"]]),
        (
            "|no-1||no-2 %s|firefox|b",
            [["no-1", "URL"], ["no-2", "URL"], ["firefox", "URL"]],
        ),
        ("no-1|b '%s", [["no-1", "URL"]]),
        ("|", []),
    ],
)
def test_a_command_of_browser_is_started(
    program_start: ModuleType,
    monkeypatch: Patch,
    platform: str,
    browser: str,
    asked: list[list[str]],
) -> None:
    """The first that can be started, and with none of them nothing else is tried."""
    between = ";" if platform == "win32" else ":"
    environ = {"BROWSER": browser.replace("|", between)}
    system = SimpleNamespace(environ=environ, pathsep=between)
    monkeypatch.setattr(program_start, "os", system)
    monkeypatch.setattr(program_start, "sys", SimpleNamespace(platform=platform))
    # Neither `open` nor `get` is there to be called.
    monkeypatch.setattr(program_start, "webbrowser", SimpleNamespace())
    commands: list[list[str]] = []

    def starts(command: list[str], **options: object) -> None:
        commands.append(command)
        assert options.pop("start_new_session") is True
        assert options == dict.fromkeys(
            ("stdin", "stdout", "stderr"), subprocess.DEVNULL
        )
        if command[0].startswith("no-"):
            raise FileNotFoundError(command[0])

    monkeypatch.setattr(program_start, "open_program", starts)

    could = bool(asked) and not asked[-1][0].startswith("no-")
    assert program_start.open_in_browser("URL") is could

    assert commands == asked


OPENS = (
    "from scripts.core.program_start import open_in_browser as o; print(o('file:///a'))"
)
# With these, `webbrowser` looks for a browser with a window and for one without.
DESKTOP = {"DISPLAY": ":0", "TERM": "xterm"}


@linux_only
@pytest.mark.parametrize("browser", ["", "my-browser", "tools/my-browser"])
def test_a_browser_that_is_a_link_into_proc_is_passed_over(
    start: Start, browser: str
) -> None:
    links = start.home / "links"
    _link_into_proc(links, "xdg-open", False)
    for name in ("xdg-settings", "my-browser"):
        (links / name).symlink_to(f"/proc/self/cwd/{name}")
    for name in ("xdg-open", "xdg-settings", "my-browser"):
        start.put(start.folder / name, f"the {name} where jmo starts")
        start.put(
            start.tools / name, f"the {name} in tools", f'echo "$*" >> {start.used}'
        )

    given = browser.replace("tools", str(start.tools))
    path = f"{links}:{start.tools}"
    done = start.run("-c", OPENS, path=path, BROWSER=given, **DESKTOP)

    assert (done.stdout, done.stderr) == ("True\n", "")
    name = os.path.basename(browser) or "xdg-open"
    assert _lines_of(start, 2) == [f"the {name} in tools", "file:///a"]


def _lines_of(start: Start, many: int) -> list[str]:
    """What the programs wrote, when there are so many lines: no one waits for them."""
    until = time.monotonic() + 20
    while len(start.lines()) < many and time.monotonic() < until:
        time.sleep(0.05)
    return start.lines()


# Each wizard, with what the user types to export an HTML report and to open it. A trend
# report is written only when the range holds a scan, so one is stored first.
WIZARDS = {
    "diff": (
        "from scripts.cli.wizard import run_diff_wizard as wizard",
        ["2", "baseline", "current", "1", "1", "3", "", "y", "y"],
    ),
    "trend": (
        "from pathlib import Path; from scripts.cli import wizard as w; "
        "from scripts.core.history_db import store_scan; db = Path('h.db'); "
        "store_scan(Path('current'), ['hadolint'], db); "
        "wizard = lambda: w._export_trends_interactive(db, '.')",
        ["html", "1", "y", ""],
    ),
}


@pytest.mark.skipif(not IS_LINUX, reason="only on Linux")
@pytest.mark.parametrize("wizard", WIZARDS)
@pytest.mark.parametrize("browser", ["", "no-such-browser"])
def test_a_wizard_has_a_line_when_no_browser_could_be_started(
    start: Start, wizard: str, browser: str
) -> None:
    """And none for an `xdg-open` that was started and says that it failed."""
    _results_to_compare(start.folder)
    start.put(start.tools / "xdg-open", "xdg-open", "exit 3")
    setup, typed = WIZARDS[wizard]
    code = f"{setup}; typed = iter({typed}); import builtins; "
    code += "builtins.input = lambda *a: next(typed); wizard()"

    done = start.run("-c", code, path=str(start.tools), BROWSER=browser, **DESKTOP)

    assert done.returncode == 0, done.stderr
    assert ("The report was not opened." in done.stdout) == bool(browser)
    assert "report generated: " in done.stdout or "report exported: " in done.stdout
    assert _lines_of(start, 0 if browser else 1) == ([] if browser else ["xdg-open"])


@pytest.mark.skipif(not IS_LINUX, reason="only on Linux")
@pytest.mark.parametrize("content", [None, b"not a program\n"])
def test_with_no_xdg_open_that_starts_nothing_is_started(
    start: Start, content: bytes | None
) -> None:
    for name in ("xdg-settings", "firefox", "www-browser", "lynx"):
        start.put(start.tools / name, f"the {name} in tools")
    if content:
        Path(_program(start.tools / "xdg-open")).write_bytes(content)

    done = start.run("-c", OPENS, path=str(start.tools), **DESKTOP)

    assert (done.stdout, done.stderr, start.lines()) == ("False\n", "", [])


@windows_only
def test_windows_has_a_browser_with_that_name() -> None:
    assert type(webbrowser.get("windows-default")).__name__ == "WindowsDefault"


# --- What the source starts --------------------------------------------------------

STARTS = {
    "subprocess": r"run|call|check_call|check_output|getoutput|getstatusoutput|Popen",
    "os": r"system|popen|startfile|exec.+|spawn.+|posix_spawnp?",
    "webbrowser": r"open.*|get",
}
# Each gives an absolute path, or a command that begins with one.
GIVES_A_PATH = {
    *("own_interpreter", "python_command", "sigstore_command", "pip_install_command"),
    *("find_tool", "find_program", "get_isolated_tool_path"),
}
CHANGES_THE_FIRST = {"insert", "pop", "remove", "reverse", "sort", "clear"}


class Source:
    """What one Python source starts by itself, and by what."""

    def __init__(self, source: str) -> None:
        self.tree = ast.parse(source)
        self.parent: dict[ast.AST, ast.AST] = {}
        for node in ast.walk(self.tree):
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node

    def function(self, node: ast.AST) -> ast.AST:
        """The function that this is in, or the module."""
        while node in self.parent:
            node = self.parent[node]
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
                return node
        return node

    def assigned(self, name: str, function: ast.AST | None) -> Iterator[ast.AST | None]:
        """Each value that this name gets in this function, or in the whole file, and
        None for each one that is not a plain assignment."""
        for node, parent in self.parent.items():
            if function and self.function(node) is not function:
                continue
            match node:
                case ast.arg(arg=given) if given == name:
                    yield None
                case ast.Name() | ast.Attribute() if ast.unparse(node) == name:
                    if isinstance(parent, ast.AnnAssign) and not parent.value:
                        continue
                    plain = isinstance(parent, ast.Assign | ast.AnnAssign)
                    if isinstance(node.ctx, ast.Store):
                        yield parent.value if plain else None
                    elif isinstance(parent, ast.Subscript):
                        if isinstance(parent.ctx, ast.Store):
                            yield None
                    elif isinstance(parent, ast.Attribute):
                        if parent.attr in CHANGES_THE_FIRST:
                            yield None

    def proven(self, node: ast.AST, seen: tuple[str, ...] = ()) -> bool:
        """Whether this is an absolute path, or a command that begins with one."""
        match node:
            case ast.List(elts=[first, *_]) | ast.Starred(value=first):
                return self.proven(first, seen)
            case ast.Attribute(value=ast.Name(id="sys"), attr="executable"):
                return True
            case ast.Call(func=ast.Name(id=name)) if name in GIVES_A_PATH:
                return True
            case ast.Call(func=ast.Name(id="str" | "Path" | "cast"), args=[*_, inner]):
                return self.proven(inner, seen)
            case ast.Call(func=ast.Attribute(value=inner, attr="absolute"), args=[]):
                return self.proven(inner, seen)
            case ast.Name() | ast.Attribute(value=ast.Name(id="self")):
                name = ast.unparse(node)
                local = self.function(node) if isinstance(node, ast.Name) else None
                values = list(self.assigned(name, local))
                return (
                    name not in seen
                    and bool(values)
                    and all(
                        value is not None
                        and (
                            ast.unparse(value) == "None"
                            or self.proven(value, (*seen, name))
                        )
                        for value in values
                    )
                )
        return False

    def allowed(self, node: ast.Attribute) -> bool:
        """Whether this is `subprocess.run` with a command that is proven."""
        call = self.parent[node]
        if ast.unparse(node) != "subprocess.run" or not isinstance(call, ast.Call):
            return False
        options = {word.arg: ast.unparse(word.value) for word in call.keywords}
        return (
            call.func is node
            and bool(call.args)
            and not options.keys() & {None, "executable"}
            and options.get("shell", "False") == "False"
            and self.proven(call.args[0])
        )

    def starts(self) -> Iterator[tuple[int, bool]]:
        """The line of each start, and whether it is an allowed one."""
        notes = [getattr(n, "annotation", None) for n in ast.walk(self.tree)]
        notes += [getattr(n, "returns", None) for n in ast.walk(self.tree)]
        types = {part for note in notes if note for part in ast.walk(note)}
        for node in ast.walk(self.tree):
            match node:
                case ast.Import(names=names):
                    if any(n.name in STARTS and n.asname for n in names):
                        yield node.lineno, False
                case ast.ImportFrom(module=str(module), names=names):
                    starts = rf"\*|{STARTS[module]}" if module in STARTS else r"(?!)"
                    if any(re.fullmatch(starts, n.name) for n in names):
                        yield node.lineno, False
                case ast.Attribute(value=ast.Name(id=module), attr=name):
                    if module in STARTS and re.fullmatch(STARTS[module], name):
                        if node not in types:
                            yield node.lineno, self.allowed(node)


def test_every_start_in_the_source_is_by_a_path_or_by_the_two_functions() -> None:
    starts = [
        (f"{file.relative_to(ROOT).as_posix()}:{line}", allowed)
        for file in sorted((ROOT / "scripts").rglob("*.py"))
        if "dev" not in file.relative_to(ROOT).parts
        and "node_modules" not in file.parts
        and file.name != "program_start.py"
        for line, allowed in Source(file.read_text(encoding="utf-8")).starts()
    ]

    assert [place for place, allowed in starts if not allowed] == []
    assert len(starts) >= 10  # it sees the ones that are allowed


@pytest.mark.parametrize(
    ("allowed", "source"),
    [
        (True, "subprocess.run([sys.executable, '-V'], shell=False)"),
        (True, "subprocess.run(python_command('-V'), timeout=5)"),
        (True, "subprocess.run([str(Path(cast(str, find_tool('a'))).absolute())])"),
        (True, "tool = find_tool('a')\nsubprocess.run([tool, *more])"),
        (True, "tool = None\ntool = find_tool('a')\nrow = [tool]\nsubprocess.run(row)"),
        (True, "row = python_command()\nrow.append('a')\nsubprocess.run(row)"),
        (True, "self.a = None\nself.a = find_tool('a')\nsubprocess.run([self.a])"),
        (False, "subprocess.run(['git', 'status'])"),
        (False, "subprocess.run('git')"),
        (False, "subprocess.run(args=['git'])"),
        (False, "find_tool = 'git'\nsubprocess.run([find_tool])"),
        (False, "a = 'git'\nb = a\nsubprocess.run([b])"),
        (False, "a = find_tool('a')\na = 'git'\nsubprocess.run([a])"),
        (False, "self.a = find_tool('a')\nself.a = b\nsubprocess.run([self.a])"),
        (False, "row = python_command()\nrow[0] = 'git'\nsubprocess.run(row)"),
        (False, "row = python_command()\nrow.insert(0, 'a')\nsubprocess.run(row)"),
        (False, "for tool in ['git']:\n    subprocess.run([tool])"),
        (False, "tool, _ = 'git', find_tool('a')\nsubprocess.run([tool])"),
        (False, "lambda tool: subprocess.run([tool])"),
        (False, "tool = find_tool('a')\ndef f(tool):\n    subprocess.run([tool])"),
        (False, "subprocess.run([sys.executable], executable='git')"),
        (False, "subprocess.run([sys.executable], shell=True)"),
        (False, "subprocess.run([sys.executable], **options)"),
        (False, "subprocess.Popen([sys.executable])"),
        (False, "start = subprocess.run"),
        (False, "import subprocess as s"),
        (False, "from subprocess import run"),
        (False, "from os import *"),
        (False, "os.execvp('git', ['git'])"),
        (False, "os.posix_spawnp('git', ['git'], {})"),
        (False, "webbrowser.open('a')"),
    ],
)
def test_what_the_test_before_this_one_allows(allowed: bool, source: str) -> None:
    assert [found for _line, found in Source(source).starts()] == [allowed]


def test_a_type_and_another_name_of_the_module_are_no_start() -> None:
    source = (
        "from subprocess import PIPE\ndef f(a: subprocess.Popen) -> None: os.environ"
    )

    assert list(Source(source).starts()) == []
