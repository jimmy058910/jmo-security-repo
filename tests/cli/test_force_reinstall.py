"""`--force` with no tool named reinstalls every installed tool.

`jmo tools install --force` and `jmo setup --auto-install --force-reinstall` read
the option for named tools only. With no name, an installed tool was left as it was,
and the command said "All tools are already installed!" and exited 0.
`jmo setup --force-reinstall` alone printed the table of tools.

The command line goes through the real parser, handlers, `ToolManager` and
`ToolInstaller`. Two methods are replaced: `check_tool`, which says what is
installed, and `install_tool`, which records what it is asked for. Nothing is
started or downloaded. checkov counts as installed in every test: missing, a
parallel install would give it to pip without `install_tool`.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field

import pytest

from scripts.cli import jmo
from scripts.cli.installers.models import InstallProgress, InstallResult
from scripts.cli.tool_commands import cmd_tools_install
from scripts.cli.tool_installer import ToolInstaller
from scripts.cli.tool_manager import ToolManager, ToolStatus
from scripts.core.tool_registry import (
    BUILTIN_TOOLS,
    POLICY_ENGINE,
    TOOL_MATRIX,
    ToolRegistry,
)

#: What a bare `jmo tools install` considers, without what ships inside JMo.
EVERY_TOOL = [n for n in (*TOOL_MATRIX, POLICY_ENGINE) if n not in BUILTIN_TOOLS]

every_form = pytest.mark.parametrize(
    "argv",
    [
        ["tools", "install", "--yes", "--force"],
        ["tools", "install", "--yes", "--force", "--sequential"],
        ["setup", "--auto-install", "--force-reinstall"],
    ],
    ids=["tools-install", "tools-install-sequential", "setup"],
)


@dataclass
class Machine:
    """What is installed on it, and what JMo asked of it."""

    missing: set[str] = field(default_factory=set)
    unreadable: set[str] = field(default_factory=set)
    failing: dict[str, str] = field(default_factory=dict)
    checked: list[str] = field(default_factory=list)
    installs: list[tuple[str, bool]] = field(default_factory=list)

    def check_tool(self, name: str) -> ToolStatus:
        self.checked.append(name)
        if name in self.unreadable:
            raise OSError(f"cannot read {name}")
        if name in self.missing:
            return ToolStatus(name=name, installed=False, execution_ready=False)
        return ToolStatus(name=name, installed=True, installed_version="1.0.0")

    def install_tool(self, name: str, force: bool) -> InstallResult:
        self.installs.append((name, force))
        if name in self.failing:
            return InstallResult(name, success=False, message=self.failing[name])
        return InstallResult(name, success=True, method="binary")


@pytest.fixture
def machine(monkeypatch) -> Machine:
    made = Machine()
    monkeypatch.setattr(
        ToolManager, "check_tool", lambda self, name: made.check_tool(name)
    )
    monkeypatch.setattr(
        ToolInstaller,
        "install_tool",
        lambda self, name, method=None, force=False: made.install_tool(name, force),
    )
    return made


def _run(argv: list[str]) -> int:
    args = jmo.build_parser().parse_args(argv)
    return jmo.cmd_setup(args) if args.cmd == "setup" else cmd_tools_install(args)


def _lines(capsys) -> list[str]:
    return capsys.readouterr().out.splitlines()


# --------------------------------------------------------------------------
# What is reinstalled
# --------------------------------------------------------------------------


@every_form
@pytest.mark.parametrize(
    "missing", [set(), {"hadolint", "opa"}], ids=["all-installed", "some-missing"]
)
def test_every_tool_is_installed_once_in_order(argv, missing, machine, capsys):
    machine.missing = missing

    assert _run(argv) == 0

    assert machine.installs == [(name, True) for name in EVERY_TOOL]
    lines = _lines(capsys)
    assert "Mode: Sequential" in lines
    assert [line for line in lines if "] Installing " in line] == [
        f"[{number}/{len(EVERY_TOOL)}] Installing {name}..."
        for number, name in enumerate(EVERY_TOOL, 1)
    ]


@every_form
def test_an_absent_yara_x_engine_is_left_off(argv, machine):
    """The engine is an extra of JMo, which this command cannot add: asked for,
    yara-x would fail an install that a bare `jmo tools install` passes (#1577)."""
    machine.missing = {"yara-x"}

    assert _run(argv) == 0

    assert "yara-x" in EVERY_TOOL
    assert machine.installs == [(n, True) for n in EVERY_TOOL if n != "yara-x"]


@every_form
def test_one_failed_reinstall_does_not_stop_the_others(argv, machine, capsys):
    machine.failing = {"trivy": "Download failed: no route to host"}

    assert _run(argv) == 1

    assert machine.installs == [(name, True) for name in EVERY_TOOL]
    out = capsys.readouterr().out
    assert "[FAIL] trivy - Download failed: no route to host" in out
    assert "Some tools failed to install." in out


@every_form
def test_a_tool_whose_check_raises_is_installed_with_the_others(argv, machine):
    machine.unreadable = {"trivy"}

    assert _run(argv) == 0

    assert machine.installs == [(name, True) for name in EVERY_TOOL]


# --------------------------------------------------------------------------
# What only shows the list
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["tools", "install", "--force", "--print-script"],
        ["setup", "--force-reinstall", "--print-commands"],
        ["setup", "--force-reinstall", "--print-commands", "--auto-install"],
    ],
    ids=["tools-install", "setup", "setup-auto-install-too"],
)
def test_the_script_reinstalls_every_pinned_tool(argv, machine, capsys):
    pinned = [name for name in EVERY_TOOL if ToolRegistry().get_tool(name)]
    # A registry that read nothing fails here.
    assert {"trivy", "checkov", POLICY_ENGINE} <= set(pinned)

    assert _run(argv) == 0

    lines = [shlex.split(line, comments=True) for line in _lines(capsys)]
    commands = [line for line in lines if line[:3] == ["jmo", "tools", "install"]]
    assert [command[3] for command in commands] == pinned
    assert all("--force" in command[4:] for command in commands), commands
    assert machine.installs == []


def test_a_dry_run_names_every_tool(machine, capsys):
    assert _run(["tools", "install", "--force", "--dry-run"]) == 0

    lines = _lines(capsys)
    would = lines[lines.index("[DRY RUN] Would install:") + 1 :]
    assert [line.split(":")[0].strip() for line in would] == EVERY_TOOL
    assert machine.installs == []


@pytest.mark.parametrize("extra", [[], ["--strict"]], ids=["alone", "strict"])
def test_setup_refuses_force_reinstall_without_auto_install(extra, machine, capsys):
    """It would check the tools, reinstall none, and exit as if it had."""
    assert _run(["setup", "--force-reinstall", *extra]) == 2

    out, err = capsys.readouterr()
    assert out == ""
    [line] = err.splitlines()
    assert line.startswith("ERROR: ")
    assert "--force-reinstall" in line
    assert "--auto-install" in line
    assert machine.checked == []
    assert machine.installs == []


# --------------------------------------------------------------------------
# Guards: what `--force` with no tool named must leave as it is
# --------------------------------------------------------------------------


def test_sequential_without_force_installs_only_what_is_missing(machine):
    machine.missing = {"hadolint", "opa"}

    assert _run(["tools", "install", "--yes", "--sequential"]) == 0

    assert machine.installs == [("hadolint", False), ("opa", False)]


def test_a_bare_install_stays_parallel_with_only_what_is_missing(machine, monkeypatch):
    machine.missing = {"hadolint", "opa"}
    given = []

    def parallel(self, tools, **options):
        given.append((tools, options["skip_installed"]))
        return InstallProgress(total=len(tools))

    monkeypatch.setattr(ToolInstaller, "install_tools_parallel", parallel)

    assert _run(["tools", "install", "--yes"]) == 0

    assert given == [(["hadolint", "opa"], True)]
    assert machine.installs == []


def test_named_tools_are_reinstalled_as_before(machine, capsys):
    """Only the tools named, and without the `[1/2] Installing` lines."""
    assert _run(["tools", "install", "--yes", "--force", "trivy", "opa"]) == 0

    assert machine.installs == [("trivy", True), ("opa", True)]
    assert "] Installing " not in capsys.readouterr().out
