"""The home folder must be an ordinary absolute path.

`jmo` keeps folders of its own under `~/.jmo`, and Python takes the home folder
from the environment as it is. With a home folder that is not absolute, that is
under /proc, or that Python cannot determine, a command prints one message and
exits 2. Before that it starts no program, and opens, lists and makes nothing under
the home folder. `--help` and `--version` need no home folder and still work.

The rule is for every Python file under `scripts/` that starts on its own. Those in
`REFUSES` are started here, and do the same as `jmo`. The others are listed by what
they start, because no code of JMo that they reach uses the home folder. That is
for a reader to judge: a test compares the lists with the files there are, and with
each file's own source.
"""

from __future__ import annotations

import argparse
import ast
import ntpath
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import ModuleType, SimpleNamespace

import pytest

from scripts.cli import jmo
from scripts.core import home_folder, paths, plugin_loader
from scripts.core.install_config import ISOLATED_TOOLS
from scripts.core.tool_descriptors import DESCRIPTORS
from scripts.core.tool_registry import TOOL_MATRIX
from scripts.core.tool_utils import own_copy_places
from scripts.dev import attest_smoke, mcp_smoke, windows_stop_check
from tests.conftest import (
    IS_WINDOWS,
    needs_permissions,
    path_mode,
    scanner_states,
    unix_only,
)

# Where the MCP SDK is missing, this raises in CI and gives the reason elsewhere.
from tests.jmo_mcp.conftest import _MCP_AVAILABLE, _MCP_SKIP_REASON

ROOT = Path(__file__).resolve().parents[2]
VARIABLES = ("HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH")
# What `Path.home()` reads on this platform, and what it does not.
READ, NOT_READ = ("USERPROFILE", "HOME") if IS_WINDOWS else ("HOME", "USERPROFILE")
SCAN = (
    *("scan", "--repo", "repo", "--tools", "shellcheck"),
    *("--no-install", "--results-dir", "scan"),
)

# Each file with the arguments to start it with. They name every way its `main()`
# can end early, and none of them reaches the network if the check is missing.
# `platform_check.py` would ask git for the commit whose tests it is to run.
SERVER = "scripts/jmo_mcp/jmo_server.py"
REFUSES: dict[str, list[str]] = {
    "scripts/cli/jmo.py": ["report results --out out", "tools check", "mcp-server"],
    "scripts/cli/wizard.py": ["", "--mode diff", "--emit-script scan.sh"],
    "scripts/core/normalize_and_report.py": ["results --out out"],
    SERVER: [""],
    "scripts/dev/attest_smoke.py": [""],
    "scripts/dev/build_rule_bundle.py": ["--out out --cache repo/run.sh"],
    "scripts/dev/fetch_answer_keys.py": ["no-such-key"],
    "scripts/dev/generate_baseline.py": ["--target repo --output b", "--validate b"],
    "scripts/dev/generate_golden.py": ["--check --tool trivy --work golden", ""],
    "scripts/dev/mcp_smoke.py": [""],
    "scripts/dev/platform_check.py": ["tests/unit/test_none.py --workdir checks"],
    "scripts/dev/test_wizard_tools.py": ["", "--verbose"],
    "scripts/dev/windows_stop_check.py": ["repo"],
}
# The console scripts that `pyproject.toml` declares. A new one is a new way to start,
# also in a file that is listed here.
CONSOLE_SCRIPTS = {"jmo": "scripts.cli.jmo:main"}

# These start no other program.
FILES = "reads and writes only the files it is given"
REPO = "reads and writes only files of this repository"
WEB = "talks to a web service, and keeps nothing"
STARTS_NOTHING = {
    "scripts/core/email_service.py": WEB,
    "scripts/core/native_checks.py": FILES,
    "scripts/core/newsletter/draft_generator.py": FILES,
    "scripts/core/newsletter_broadcast.py": WEB,
    "scripts/core/schema_validator.py": FILES,
    "scripts/core/yara_runner.py": FILES,
    "scripts/dev/analyze_repo_completeness.py": REPO,
    "scripts/dev/build_lockfile_osv_db.py": FILES,
    "scripts/dev/check_import_direction.py": REPO,
    "scripts/dev/check_skip_set.py": FILES,
    "scripts/dev/check_yaml_env_tilde.py": REPO,
    "scripts/dev/compare_benchmarks.py": FILES,
    "scripts/dev/fetch_rule_fixture.py": "downloads into a folder of this repository",
    "scripts/dev/reconcile_scan_accounting.py": FILES,
    "scripts/dev/require_acceptance.py": FILES,
    "scripts/dev/require_passed.py": FILES,
    "scripts/dev/tool_pins.py": REPO,
    "scripts/dev/validate_readme.py": WEB,
}
# These start other programs, which read settings of their own. A file is here only
# if no code of JMo that it reaches uses the home folder or looks up a tool, and if
# none of those programs is a Python that runs code of this repository.
STARTS_PROGRAMS = {
    "scripts/dev/backlog.py": "gh",
    "scripts/dev/check_doc_links.py": "git",
    "scripts/dev/check_eol_flips.py": "git",
    "scripts/dev/collect_metrics.py": "gh and curl",
    "scripts/dev/generate_release_notes.py": "git",
    "scripts/dev/image_size.py": "docker",
    "scripts/dev/phase_audit.py": "gh and git",
    "scripts/dev/update_versions.py": "gh and pip",
}
STARTS_THE_REST = {
    "scripts/dev/peakmem.py": "the command it is given",
    "scripts/dev/serve_attack_navigator.py": "a browser",
}


def _no_mcp_command() -> str:
    """Why `mcp run` cannot start here, or "". The SDK alone does not bring Typer,
    and without it the module of the command line exits."""
    try:
        import mcp.cli.cli  # noqa: F401
    except (ImportError, SystemExit) as e:
        return f"no MCP command line ({e!r}); install it with: pip install 'mcp[cli]'"
    return ""


NO_MCP_COMMAND = _no_mcp_command()
needs_mcp = pytest.mark.skipif(not _MCP_AVAILABLE, reason=_MCP_SKIP_REASON)
# In CI the command line is a declared dependency, so there these cases run and fail.
needs_mcp_command = pytest.mark.skipif(
    bool(NO_MCP_COMMAND) and os.environ.get("CI") != "true", reason=NO_MCP_COMMAND
)
STARTS = [
    pytest.param(
        (str(ROOT / file), *args.split()),
        id=f"{Path(file).name} {args}".strip(),
        marks=needs_mcp if file == SERVER else (),
    )
    for file, starts in REFUSES.items()
    for args in starts
] + [
    # `mcp run` imports the file and starts the server object it finds.
    pytest.param(
        ("-c", "from mcp.cli.cli import app; app()", "run", str(ROOT / SERVER)),
        id="mcp run",
        marks=(needs_mcp, needs_mcp_command),
    )
]


# Runs in every child before the program does: Python imports `sitecustomize` from
# PYTHONPATH as it starts. It adds a line to the file LOG for each audited event
# that names a path under HOME, and for each program that is started, wherever it is.
# A home folder that is the working folder is itself not one of those paths: Python
# lists that one, to import from it.
HOOK = """
import os, sys

START = os.path.normcase(os.getcwd())
PROGRAMS = ("subprocess.", "_posixsubprocess.", "pty.", "os.exec", "os.spawn",
            "os.posix_spawn", "os.system", "os.startfile",
            "_winapi.CreateProcess")
EVENTS = (*PROGRAMS, "open", "os.", "shutil.", "glob.", "pathlib.", "tempfile.",
          "sqlite3.", "ctypes.dlopen", "_winapi.Create")
NO_PATHS = ("os.putenv", "os.unsetenv")

def look(event, args):
    if not event.startswith(EVENTS) or event in NO_PATHS:
        return
    for arg in args[:1] if event == "open" else args:  # the second is the mode
        for value in arg if isinstance(arg, (list, tuple)) else [arg]:
            if not isinstance(value, (str, bytes, os.PathLike)):
                continue
            name = os.fsdecode(value)
            if event == "ctypes.dlopen" and not os.path.dirname(name):
                continue  # no folder and no drive: the system looks the name up
            path = os.path.normpath(os.path.join(os.getcwd(), name))
            same = os.path.normcase(path)  # Windows ignores case
            if event.startswith(PROGRAMS):
                path = name
            elif not same.startswith(HOME + os.sep) and not same == HOME != START:
                continue
            with open(LOG, "a", encoding="utf-8", errors="backslashreplace") as log:
                log.write(f"{event} {path}\\n")

sys.addaudithook(look)
"""


@pytest.fixture
def work(tmp_path: Path) -> Path:
    """A working folder with a repository and the results of a scan."""
    work = tmp_path / "case" / "work"
    (work / "repo").mkdir(parents=True)
    (work / "repo" / "run.sh").write_bytes(b"#!/bin/sh\necho hello\n")
    results = work / "results" / "individual-repos" / "repo"
    results.mkdir(parents=True)
    (results / "trivy.json").write_bytes(b'{"Results": []}')
    (work.parent / "programs").mkdir()
    return work


def _plant(work: Path, home: str, named: str = "") -> None:
    """What JMo keeps under a home folder: a settings file, and stand-ins that add a
    line to the file `used`: an adapter when it is imported, and every tool when it is
    started, where JMo's own copy of it or its environment is. The one program on PATH
    is a stand-in too. And the hook, which looks for the home folder by the path that
    `named` gives it, when that is another one."""
    used = work.parent / "used"
    own = work / home / ".jmo"
    (own / "adapters").mkdir(parents=True)
    (own / "config.yml").write_bytes(b"scan_count: 1\n")
    (own / "adapters" / "trivy_adapter.py").write_bytes(
        f"with open({str(used)!r}, 'a') as f:\n    f.write('adapter\\n')\n".encode()
    )
    folder, suffix = ("Scripts", ".cmd") if IS_WINDOWS else ("bin", "")
    programs = [own / "tools/venvs" / t / folder / (t + suffix) for t in ISOLATED_TOOLS]
    for tool in TOOL_MATRIX:
        places = own_copy_places(DESCRIPTORS[tool].binary or tool, own / "bin")
        # A text file cannot be an .exe.
        programs += [p for p in places if p.suffix != ".exe"][:1]
    programs.append(work.parent / "programs" / f"file{suffix}")
    for program in programs:
        program.parent.mkdir(parents=True, exist_ok=True)
        if IS_WINDOWS:
            text = f'@echo off\r\n>>"{used}" echo {program.stem} %*\r\necho []\r\n'
        else:
            line = f'echo {program.stem} "$*" >> {shlex.quote(str(used))}'
            text = f"#!/bin/sh\n{line}\necho '[]'\n"
        program.write_bytes(text.encode())
        program.chmod(0o755)
    hook = work.parents[1] / "hook"
    hook.mkdir()
    planted = os.path.normcase(os.path.normpath(named or work / home))
    names = f"HOME = {planted!r}\nLOG = {str(_looked(work))!r}\n"
    (hook / "sitecustomize.py").write_text(names + HOOK, encoding="utf-8")


def _looked(work: Path) -> Path:
    return work.parent / "looked"


def _lines(file: Path) -> list[str]:
    return file.read_text(encoding="utf-8").splitlines() if file.exists() else []


def _run(work: Path, home: str, *command: str) -> subprocess.CompletedProcess[str]:
    """Run a command in `work` with `home` in the variable this platform reads, an
    absolute path in the one it does not, only a stand-in on PATH, and no colour."""
    # parse_args() ends differently under PYTEST_CURRENT_TEST.
    drop = (*VARIABLES, "PYTEST_CURRENT_TEST", "FORCE_COLOR", "PYTHON_COLORS")
    env = {k: v for k, v in os.environ.items() if k not in drop} | {
        READ: home,
        NOT_READ: str(work.parent / "not-read"),
        "PATH": str(work.parent / "programs"),
        "PYTHONPATH": os.pathsep.join([str(work.parents[1] / "hook"), str(ROOT)]),
        "NO_COLOR": "1",
    }
    return subprocess.run(
        [sys.executable, *command],
        cwd=work,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=50,  # below the 60 s that Windows CI gives a test
    )


def _jmo(work: Path, home: str, *args: str) -> subprocess.CompletedProcess[str]:
    return _run(work, home, "-m", "scripts.cli.jmo", *args)


def _tree(work: Path) -> list[Path]:
    """Everything there is, in the working folder and beside it."""
    return sorted(work.parent.rglob("*"))


def _assert_refused(work: Path, home: str, *command: str) -> None:
    """The command ends with the message, has started no program, and has used nothing
    under the home folder.

    What this does not see:

    - A look that is not an audited event: a bare `os.stat`, `Path.exists()`,
      `shutil.which()`.
    - A path that is written as an SQLite address (`file:...`).
    - A library that is asked for by its name alone: where the system finds it, the
      recorder cannot tell.
    - What code that is not Python does. A program is seen as it is started, also by a
      line for a shell and also a Python with `-I`, and not in what it then does.
    """
    _plant(work, home)
    before = _tree(work)

    done = _run(work, home, *command)

    assert _lines(_looked(work)) == []
    assert _lines(work.parent / "used") == []
    problem = "cannot be determined" if home == "~" else "is not an absolute path"
    message = f"jmo: the home folder {problem}: {READ} is {home!r}. "
    message += "It must be an absolute path.\n"
    assert (done.returncode, done.stderr, done.stdout) == (2, message, "")
    assert _tree(work) == before


@pytest.mark.parametrize("home", ["rel", ".", "../home", "~"])
def test_a_command_stops_when_the_home_folder_is_not_absolute(
    work: Path, home: str
) -> None:
    _assert_refused(work, home, "-m", "scripts.cli.jmo", *SCAN)


needs_proc = pytest.mark.skipif(
    not Path("/proc/self/cwd").exists(), reason="this system has no /proc"
)


@needs_proc
@pytest.mark.parametrize(
    "home",
    [
        "/proc/self/cwd/x",
        "/proc/thread-self/cwd/x",
        "/proc/{pid}/cwd/x",
        "/proc/self/root{work}/x",
        "/proc/self/fd/9/x",
        "//proc//self/cwd/x",
        "/proc/../proc/self/cwd/x",
        "/proc/..{work}/x",
        "{work}/link/x",
        "{work}/link-to-link/x",
        "{work}/below/../link/x",
        "/dev/fd/9/x",
        "/dev/stdin",
    ],
)
def test_a_command_stops_when_the_home_folder_is_under_proc(
    work: Path, home: str
) -> None:
    """By its own path or by a link. What JMo would keep there is in `x`, both where
    the command starts and in the repository."""
    home = home.format(work=work, pid=os.getpid())
    (work / "link").symlink_to("/proc/self/cwd")
    (work / "link-to-link").symlink_to("below/../link")
    (work / "below").mkdir()
    _plant(work, "x", named=home)
    shutil.copytree(work / "x", work / "repo" / "x")
    before = _tree(work)

    done = _jmo(work, home, *SCAN)

    assert _lines(_looked(work)) == []
    assert _lines(work.parent / "used") == []
    message = f"jmo: the home folder is under /proc: HOME is {home!r}. "
    message += "It must be an ordinary absolute path.\n"
    assert (done.returncode, done.stderr, done.stdout) == (2, message, "")
    assert _tree(work) == before


@unix_only
@pytest.mark.parametrize(
    "home",
    [
        "{work}/home/me",
        "{work}/chain/me",
        "{work}/me",
        "{work}/home/../home/me",
        "{work}/var/home/not-made-yet/x",
        "{work}/nowhere/x",
        "{work}/loop/x",
        "{work}/proc/self/cwd/x",
        "/dev/shm/x",
        "/procs/x",
        # Where this is a folder of its own, as on macOS, and no link to another.
        pytest.param(
            "/dev/fd/9/x",
            marks=pytest.mark.skipif(os.path.islink("/dev/fd"), reason="it is a link"),
        ),
    ],
)
def test_an_ordinary_home_folder_is_accepted_also_behind_a_link(
    work: Path, monkeypatch: pytest.MonkeyPatch, home: str
) -> None:
    (work / "var" / "home" / "me").mkdir(parents=True)
    (work / "home").symlink_to("var/home")
    (work / "chain").symlink_to(work / "home")
    (work / "me").symlink_to("chain/me")
    (work / "nowhere").symlink_to(work / "gone")
    (work / "loop").symlink_to("loop-back")
    (work / "loop-back").symlink_to("loop")
    monkeypatch.setenv("HOME", home.format(work=work))

    assert home_folder.home_folder_refusal() is None


@needs_permissions
def test_a_link_that_cannot_be_read_is_not_a_reason_to_refuse(
    work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (work / "locked").mkdir()
    (work / "locked" / "link").symlink_to("/proc/self/cwd")
    monkeypatch.setenv("HOME", str(work / "locked" / "link" / "x"))

    with path_mode(work / "locked", 0o000):
        assert home_folder.home_folder_refusal() is None


@unix_only
def test_a_command_uses_a_home_folder_behind_a_link(work: Path) -> None:
    (work.parent / "real").mkdir()
    (work.parent / "home").symlink_to("real")
    home = str(work.parent / "home" / "me")
    _plant(work, home)

    done = _jmo(work, home, *SCAN)

    assert done.returncode == 0, done.stderr
    assert scanner_states(work / "scan") == {"shellcheck": "ran"}
    assert any("shellcheck" in line for line in _lines(work.parent / "used"))


@pytest.mark.parametrize("home", ["rel", "~"])
@pytest.mark.parametrize("command", STARTS)
def test_every_way_to_start_has_the_check(
    work: Path, command: tuple[str, ...], home: str
) -> None:
    _assert_refused(work, home, *command)


@pytest.mark.parametrize("launcher", [attest_smoke, mcp_smoke, windows_stop_check])
def test_a_launcher_is_refused_before_it_makes_a_folder_or_starts_a_child(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    launcher: ModuleType,
) -> None:
    done = []

    def mkdtemp(**_: str) -> str:
        done.append("folder")
        return str(tmp_path / "scratch")

    def start(*_: object, **__: object) -> None:
        done.append("child")
        raise OSError("no child is started here")

    (tmp_path / "scratch").mkdir()
    monkeypatch.setattr(launcher, "tempfile", SimpleNamespace(mkdtemp=mkdtemp))
    for name in ("asyncio", "subprocess"):
        if hasattr(launcher, name):
            monkeypatch.setattr(launcher, name, SimpleNamespace(run=start, Popen=start))
    # One of them does nothing outside Windows, so each is told that it runs there.
    told = {"platform": "win32", "argv": ["", str(tmp_path)]}
    told |= {"stderr": sys.stderr, "executable": sys.executable}
    monkeypatch.setattr(launcher, "sys", SimpleNamespace(**told))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: Path("rel")))

    assert launcher.main() == 2
    out, err = capsys.readouterr()
    assert err.startswith("jmo: the home folder is not an absolute path: ")
    assert (out, done) == ("", [])


def _console_scripts() -> dict[str, str]:
    """What `pyproject.toml` declares: a name, and the module and callable it starts."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return project["project"]["scripts"] | project["project"].get("gui-scripts", {})


def test_the_console_scripts_are_the_ones_listed() -> None:
    assert _console_scripts() == CONSOLE_SCRIPTS


def _startable() -> set[str]:
    """The Python files under `scripts/` that start on their own: a `__main__.py`,
    one whose source asks whether `__name__` is `"__main__"`, and what
    `pyproject.toml` names as a console script."""
    entries = _console_scripts().values()
    found = {entry.partition(":")[0].replace(".", "/") + ".py" for entry in entries}
    for path in (ROOT / "scripts").rglob("*.py"):
        if "node_modules" in path.parts:
            continue
        source = path.read_bytes()
        body = ast.parse(source).body if b"__main__" in source else []
        tests = [ast.unparse(n.test) for n in body if isinstance(n, ast.If)]
        if path.name == "__main__.py" or any(
            "__name__" in test and "__main__" in test for test in tests
        ):
            found.add(path.relative_to(ROOT).as_posix())
    return found


def test_every_startable_file_is_in_one_group() -> None:
    """A new one belongs in `REFUSES`, after it asks `home_folder_refusal()`, or in
    the group that says what it starts, once its code and what that imports is read.

    What this test does not see:

    - A file that starts on its own without an `if __name__ == "__main__"` block, by
      a call of `main()` at module level, is not found. There is none today.
    - A file listed as not using the home folder is judged by its own source, in the
      next test. A use that it reaches through something it imports is not seen.
    """
    groups = (REFUSES, STARTS_NOTHING, STARTS_PROGRAMS, STARTS_THE_REST)
    listed = [file for group in groups for file in group]
    assert len(listed) == len(set(listed))
    assert _startable() == set(listed)


def test_a_file_without_the_check_is_what_its_group_says() -> None:
    """As far as its own source shows: it neither asks for the home folder nor looks
    up a tool, and it starts a program only in the groups for that."""
    uses = re.compile(
        r"\.home\(|expanduser|getuserbase|[\"'](HOME|USERPROFILE)[\"']"
        r"|find_tool|tool_exists|get_isolated"
    )
    starts = re.compile(
        r"subprocess\.(run|Popen)|webbrowser\.open"
        r"|run_program|open_program|open_in_browser"
    )
    for file in (*STARTS_NOTHING, *STARTS_PROGRAMS, *STARTS_THE_REST):
        source = (ROOT / file).read_text(encoding="utf-8")
        assert not uses.search(source), file
        assert bool(starts.search(source)) == (file not in STARTS_NOTHING), file


def test_the_same_command_scans_when_the_home_folder_is_absolute(work: Path) -> None:
    home = str(work.parent / "home")
    _plant(work, home)

    done = _jmo(work, home, *SCAN)

    assert done.returncode == 0, done.stderr
    assert "home folder" not in done.stderr
    assert scanner_states(work / "scan") == {"shellcheck": "ran"}
    used = _lines(work.parent / "used")
    assert any("shellcheck" in line and "run.sh" in line for line in used)


@pytest.mark.parametrize(
    ("file", "args", "used", "looked"),
    [
        (
            *("scripts/core/normalize_and_report.py", "results --out out"),
            *({"adapter"}, "open {home}/adapters/trivy_adapter.py"),
        ),
        (
            *("scripts/dev/test_wizard_tools.py", ""),
            *({"trivy", "checkov", "zap"}, "subprocess.Popen {home}/bin/trivy"),
        ),
    ],
)
def test_a_use_of_an_absolute_home_folder_is_recorded(
    work: Path, file: str, args: str, used: set[str], looked: str
) -> None:
    """By the stand-ins and by the hook, so that their silence means something."""
    home = str(work.parent / "home")
    _plant(work, home)

    done = _run(work, home, str(ROOT / file), *args.split())

    assert "home folder" not in done.stderr
    lines = _lines(work.parent / "used")
    assert used <= {line.split()[0] for line in lines}, done.stderr
    event, _, path = looked.format(home=f"{home}/.jmo").partition(" ")
    seen = [line.partition(" ") for line in _lines(_looked(work))]
    # On Windows a stand-in has a suffix, and the event names its arguments too.
    assert any(e == event and str(Path(path)) in p for e, _, p in seen), seen


def test_a_library_is_recorded_by_its_path_and_not_by_its_name_alone(
    work: Path,
) -> None:
    """The home folder is the working folder, so a name joined to it would be a path
    there. The child raises the event itself and loads nothing."""
    _plant(work, ".")
    there, elsewhere = str(work / "own.lib"), str(work.parent / "other.lib")
    names = ["kernel32", "libc.so.6", there, elsewhere, "sub/own.lib"]
    code = f"import sys\nfor name in {names}: sys.audit('ctypes.dlopen', name)"

    done = _run(work, ".", "-c", code)

    assert (done.returncode, done.stderr) == (0, "")
    below = work / "sub" / "own.lib"
    assert _lines(_looked(work)) == [f"ctypes.dlopen {p}" for p in (there, below)]


def test_the_rule_needs_only_the_standard_library() -> None:
    """Without `site` (-S) there is no installed package on the import path. The three
    launchers need nothing more to start."""
    launchers = "attest_smoke, mcp_smoke, windows_stop_check"
    code = f"import sys; sys.path.insert(0, {str(ROOT)!r});"
    code += f"import scripts.core.home_folder; from scripts.dev import {launchers}"
    done = subprocess.run(
        [sys.executable, "-I", "-S", "-c", code],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=50,
    )

    assert (done.returncode, done.stderr) == (0, "")
    assert paths.home_folder_refusal is home_folder.home_folder_refusal


@pytest.mark.parametrize(
    ("file", "needs"),
    [
        ("fetch_answer_keys.py", ""),
        ("platform_check.py", ""),
        ("build_rule_bundle.py", "yaml"),
        ("generate_baseline.py", "jsonschema"),
    ],
)
def test_help_starts_with_only_the_package_the_file_itself_needs(
    work: Path, file: str, needs: str
) -> None:
    """A name that is None in `sys.modules` cannot be imported."""
    blocked = [name for name in ("jsonschema", "requests", "yaml") if name != needs]
    path = str(ROOT / "scripts/dev" / file)
    code = (
        f"import runpy, sys; sys.modules.update(dict.fromkeys({blocked}));"
        f"sys.argv = [{path!r}, '--help']; runpy.run_path({path!r}, run_name='__main__')"
    )

    done = _run(work, str(work.parent / "home"), "-c", code)

    assert (done.returncode, done.stderr) == (0, "")
    assert done.stdout.startswith(f"usage: {file}")


@pytest.mark.parametrize("home", ["absolute", "relative", "not determined"])
def test_the_loader_leaves_out_only_a_home_folder_that_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, home: str
) -> None:
    def found() -> Path:
        if home == "not determined":
            raise RuntimeError("Could not determine home directory.")
        return tmp_path if home == "absolute" else Path("rel")

    monkeypatch.setattr(Path, "home", staticmethod(found))
    built_in = Path(plugin_loader.__file__).parent / "adapters"
    own = [tmp_path / ".jmo" / "adapters"] if home == "absolute" else []

    assert plugin_loader.PluginLoader().search_paths == [*own, built_in]


@pytest.mark.parametrize("home", ["rel", "~"])
@pytest.mark.parametrize("args", ["--version", "--help", "scan --help", "tools --help"])
def test_help_and_version_need_no_absolute_home_folder(
    work: Path, args: str, home: str
) -> None:
    before = _tree(work)

    done = _jmo(work, home, *args.split())

    assert (done.returncode, done.stderr) == (0, "")
    assert done.stdout.startswith(("JMo Security v", "usage: jmo"))
    assert _tree(work) == before


def test_every_command_is_refused_before_it_starts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The commands are the parser's own, so a new one is in this test too."""
    [commands] = [
        action.choices
        for action in jmo.build_parser()._actions
        if isinstance(action, argparse._SubParsersAction)
    ]
    assert {"scan", "tools", "wizard", "mcp-server"} <= set(commands)

    def started(args: argparse.Namespace) -> None:
        raise AssertionError(f"{args.cmd} went on")

    # main() calls this just before it hands over to a command.
    monkeypatch.setattr(jmo, "configure_scan_logging", started)
    monkeypatch.setattr(jmo, "home_folder_refusal", lambda: "no home")
    for name in commands:
        monkeypatch.setattr(jmo, "parse_args", lambda n=name: argparse.Namespace(cmd=n))
        assert jmo.main() == 2, name
        assert capsys.readouterr() == ("", "no home\n"), name


RELATIVE, UNKNOWN = "is not an absolute path", "cannot be determined"


@pytest.mark.parametrize(
    ("platform", "env", "problem", "values"),
    [
        ("linux", {"HOME": "/home/me", "USERPROFILE": "rel"}, None, ""),
        ("linux", {"HOME": "/home/me/../you"}, None, ""),
        ("linux", {"HOME": "rel", "USERPROFILE": "/abs"}, RELATIVE, "HOME is 'rel'"),
        ("linux", {}, UNKNOWN, "HOME is not set"),
        ("win32", {"USERPROFILE": r"C:\me", "HOME": "rel"}, None, ""),
        ("win32", {"HOMEDRIVE": "C:", "HOMEPATH": r"\me"}, None, ""),
        (
            *("win32", {"USERPROFILE": "rel", "HOME": r"C:\me"}),
            *(RELATIVE, "USERPROFILE is 'rel'"),
        ),
        ("win32", {"USERPROFILE": r"\me"}, RELATIVE, r"USERPROFILE is '\\me'"),
        (
            *("win32", {"HOMEDRIVE": "C:", "HOMEPATH": "me", "HOME": r"C:\me"}),
            *(RELATIVE, "HOMEDRIVE is 'C:' and HOMEPATH is 'me'"),
        ),
        (
            *("win32", {"HOMEPATH": "me"}),
            *(RELATIVE, "HOMEDRIVE is not set and HOMEPATH is 'me'"),
        ),
        ("win32", {"HOME": r"C:\me"}, UNKNOWN, "USERPROFILE is not set"),
    ],
)
def test_the_message_names_the_variable_that_the_platform_reads(
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
    env: dict[str, str],
    problem: str | None,
    values: str,
) -> None:
    """Each platform's home folder is looked up by Python's own function for it."""

    def home() -> PurePosixPath | PureWindowsPath:
        # Without HOME, POSIX asks the password database: here it has no entry.
        known = platform == "win32" or "HOME" in env
        flavour = ntpath if platform == "win32" else posixpath
        found = flavour.expanduser("~") if known else "~"
        if found == "~":
            raise RuntimeError("Could not determine home directory.")
        return (PureWindowsPath if platform == "win32" else PurePosixPath)(found)

    for name in VARIABLES:
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(home_folder, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(home_folder, "Path", SimpleNamespace(home=home))

    assert home_folder.home_folder_refusal() == (
        problem
        and f"jmo: the home folder {problem}: {values}. It must be an absolute path."
    )
