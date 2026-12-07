"""`jmo tools install --print-script` installs each tool at the version
versions.yaml pins, as `jmo tools install` does (#1632).

The script used to print `sudo apt-get install -y shellcheck` on Linux, and
`pip install checkov` and `pip install ruff` on every platform; none of those
lines enforces that version. Now:

- ShellCheck and Checkov are lines `jmo tools install <name>`, as every other
  tool already was. Each such line calls `jmo` by its bare name, whatever
  started the JMo that printed the script, so the script needs `jmo` on PATH
  where it runs.
- Such a line carries `--force` when the script was printed with `--force`.
  Without it, a tool that is present in an older version reads "already
  installed", and the script installs nothing.
- It carries `--yes` when the script was printed with `--yes`, and on the lines
  that replace an apt or pip line, which never asked. Every other line asks
  "Proceed with installation?" at a terminal, as it did before, and can be
  declined.
- A tool with a PyPI package that JMo does not keep in an environment of its
  own (`ISOLATED_TOOLS`), today ruff alone, is a line
  `pip install <package>==<pin>`, with neither flag. `jmo tools install ruff`
  puts ruff into JMo's own Python environment, where JMo does not find it when
  that environment's programs are not on PATH (pipx); the base's
  `pip install ruff` put it where the script ran, and this line still does.

The commands are read from the real registry and given to the real parser, not
compared with a list written beside the code. The pins are read from
versions.yaml here, not through the registry the script is made from.
"""

from __future__ import annotations

import io
import re
import shlex
import sys
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from scripts.cli import jmo
from scripts.cli.tool_commands import (
    _generate_install_script,
    _refuse_unknown_tools,
    cmd_tools_install,
)
from scripts.cli.tool_installer import InstallResult
from scripts.cli.tool_manager import ToolStatus
from scripts.core.install_config import ISOLATED_TOOLS
from scripts.core.tool_registry import POLICY_ENGINE, TOOL_MATRIX, ToolRegistry

#: What `jmo tools install` with no names installs: every scanner and OPA.
EVERY_TOOL = (*TOOL_MATRIX, POLICY_ENGINE)

PLATFORMS = ("linux", "macos", "windows")

#: versions.yaml as the repository holds it.
VERSIONS = yaml.safe_load(
    (Path(__file__).resolve().parents[2] / "versions.yaml").read_text(encoding="utf-8")
)


def _pin(name):
    """The version versions.yaml pins for this Python tool."""
    pin = str(VERSIONS["python_tools"][name]["version"])
    # A version, so that a line `ruff==None` or `ruff==unknown` cannot pass.
    assert re.fullmatch(r"\d+(\.\d+)+", pin), (name, pin)
    return pin


def _missing(names):
    return [ToolStatus(name=name, installed=False) for name in names]


def _known():
    """The tools of `EVERY_TOOL` that versions.yaml pins. The flags are checked
    on their lines only: what a line for another tool carries is left to the
    change that gives it one."""
    registry = ToolRegistry()
    known = [name for name in EVERY_TOOL if registry.get_tool(name)]
    # The tools that had another route are among them: a registry that read
    # nothing fails here.
    assert {"shellcheck", "checkov", "trivy", POLICY_ENGINE} <= set(known)
    return known


def _takes_pip(name):
    """Whether this tool's line is `pip install <package>==<pin>`: it has a
    PyPI package, and JMo does not keep it in an environment of its own."""
    tool = ToolRegistry().get_tool(name)
    return bool(tool.pypi_package) and name not in ISOLATED_TOOLS


def _never_asked(name, platform):
    """Whether this tool's `jmo tools install` line carries `--yes` when the
    script was printed without it: its line at the base never asked, `sudo
    apt-get install -y` on Linux, else `pip install`, decided as the base
    decided, in its order. Every other line was `jmo tools install <name>`,
    which asks. For a tool the registry knows whose line is `jmo tools
    install`: ruff's is a `pip` line, which carries no flag."""
    assert not _takes_pip(name), name
    tool = ToolRegistry().get_tool(name)
    return bool((platform == "linux" and tool.apt_package) or tool.pypi_package)


def _commands(script):
    """The lines of the script that run something: not empty, not a comment
    (the shebang is one), not `set -e`."""
    return [
        line
        for line in script.splitlines()
        if line.strip() and not line.startswith("#") and line.strip() != "set -e"
    ]


def _install_lines(out):
    """The lines whose second and third words are `tools install`, as a shell
    splits them, whatever their first word; the tests check that word. A `pip`
    line is not among them: the tests of ruff read `_commands`."""
    found = []
    for line in out.splitlines():
        if line.startswith("#"):
            continue
        try:
            argv = shlex.split(line)
        except ValueError:
            continue
        if argv[1:3] == ["tools", "install"]:
            found.append(line)
    return found


def _argvs(out):
    return [shlex.split(line) for line in _install_lines(out)]


def _print_script(argv, statuses, capsys):
    """`jmo <argv>` through the real parser and the real handler, with the
    tools in `statuses` as the manager reports them, on Linux, where the
    script once took apt. Returns the exit code and standard output."""
    args = jmo.build_parser().parse_args(argv)
    manager = MagicMock()
    manager.platform = "linux"
    manager.check_tool.side_effect = lambda name: statuses[name]
    with (
        patch("scripts.cli.tool_commands.ToolManager", return_value=manager),
        patch("scripts.cli.tool_installer.ToolInstaller") as installer,
    ):
        code = cmd_tools_install(args)
    installer.assert_not_called()
    return code, capsys.readouterr().out


# --------------------------------------------------------------------------
# What the script installs
# --------------------------------------------------------------------------


@pytest.mark.parametrize("platform", PLATFORMS)
def test_each_tool_of_the_whole_script_has_one_jmo_tools_install_line(platform):
    """The script printed with no tool named: every scanner and OPA. None of
    them gets a `pip` line."""
    known = _known()

    script = _generate_install_script(_missing(EVERY_TOOL), platform)

    argvs = _argvs(script)
    named = [argv[3] for argv in argvs]
    for name in known:
        assert named.count(name) == 1, name
    for argv in argvs:
        assert argv[:3] == ["jmo", "tools", "install"], argv
        assert argv[3] in EVERY_TOOL, argv
    # Nothing else runs: no apt, pip or brew line beside them.
    assert len(_commands(script)) == len(argvs)
    for word in ("apt", "pip install", "brew", "sudo"):
        assert word not in script


@pytest.mark.parametrize("force", [True, False], ids=["force", "no-force"])
def test_force_is_on_every_install_line_only_when_given(force):
    known = _known()

    script = _generate_install_script(_missing(EVERY_TOOL), "linux", force=force)

    lines = _install_lines(script)
    if force:
        assert "jmo tools install shellcheck --force --yes" in lines
        assert "jmo tools install trivy --force" in lines
    else:
        assert "jmo tools install shellcheck --yes" in lines
        assert "jmo tools install trivy" in lines
    assert len(lines) >= len(known)
    for argv in _argvs(script):
        if argv[3] in known:
            assert ("--force" in argv) is force, argv


@pytest.mark.parametrize("started", ["a-jmo-off-path", "python-m"])
def test_each_line_starts_with_the_bare_word_jmo(started, tmp_path, monkeypatch):
    """Whatever started the JMo that prints the script: a virtual
    environment's `jmo` called by its path, with no `jmo` on PATH, or
    `python -m scripts.cli.jmo`. The script needs `jmo` on PATH where it runs.
    The first word is checked, not the text: `/some/path/jmo tools install
    trivy` holds `jmo tools install`."""
    empty = tmp_path / "empty-path"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    if started == "a-jmo-off-path":
        launcher = tmp_path / "venv" / "bin" / "jmo"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        launcher.chmod(0o755)
        monkeypatch.setattr(sys, "argv", [str(launcher)])
    else:
        monkeypatch.setattr(sys, "argv", [jmo.__file__])

    script = _generate_install_script(_missing(EVERY_TOOL), "linux")

    first = [shlex.split(line)[0] for line in _install_lines(script)]
    assert first == ["jmo"] * len(_known())


def test_force_reinstalls_a_tool_present_in_an_older_version(capsys):
    """Printed with `--force`, the line for a tool that is installed in an older
    version carries `--force`: without it that line says "already installed"
    and installs nothing. Printed without `--force`, a tool that is there gets
    no install line."""
    pin = ToolRegistry().get_tool("shellcheck").version
    older = ToolStatus(
        name="shellcheck",
        installed=True,
        installed_version="0.9.0",
        expected_version=pin,
        is_outdated=True,
    )
    assert pin != "0.9.0"

    code, out = _print_script(
        ["tools", "install", "--force", "--print-script", "shellcheck"],
        {"shellcheck": older},
        capsys,
    )
    assert code == 0
    assert _install_lines(out) == ["jmo tools install shellcheck --force --yes"]

    code, out = _print_script(
        ["tools", "install", "--print-script", "shellcheck"],
        {"shellcheck": older},
        capsys,
    )
    assert code == 0
    assert _install_lines(out) == []


# --------------------------------------------------------------------------
# Which lines ask "Proceed with installation?"
# --------------------------------------------------------------------------


@pytest.mark.parametrize("platform", PLATFORMS)
def test_a_line_says_yes_only_where_its_line_at_the_base_never_asked(platform):
    """Printed without `--yes`, the lines that replace an apt or pip line carry
    `--yes`, because those never asked; the others do not, because at the base
    they were `jmo tools install <name>`, which asks at a terminal."""
    known = _known()

    script = _generate_install_script(_missing(EVERY_TOOL), platform)

    with_yes = {
        argv[3] for argv in _argvs(script) if argv[3] in known and "--yes" in argv[4:]
    }
    assert with_yes == {name for name in known if _never_asked(name, platform)}
    assert ("shellcheck" in with_yes) is (platform == "linux")
    assert "checkov" in with_yes
    assert "trivy" not in with_yes


@pytest.mark.parametrize("force", [True, False], ids=["force", "no-force"])
@pytest.mark.parametrize("platform", PLATFORMS)
def test_yes_given_puts_yes_on_every_jmo_tools_install_line(platform, force):
    script = _generate_install_script(
        _missing(EVERY_TOOL), platform, force=force, yes=True
    )

    known = _known()
    argvs = [argv for argv in _argvs(script) if argv[3] in known]
    assert len(argvs) == len(known)
    flags = ["--force", "--yes"] if force else ["--yes"]
    for argv in argvs:
        assert argv[4:] == flags, argv


@pytest.mark.parametrize(
    ("given", "line"),
    [
        (["--print-script", "trivy"], "jmo tools install trivy"),
        (["--yes", "--print-script", "trivy"], "jmo tools install trivy --yes"),
        (["--print-script", "checkov"], "jmo tools install checkov --yes"),
        (["--yes", "--print-script", "checkov"], "jmo tools install checkov --yes"),
        (
            ["--force", "--print-script", "checkov"],
            "jmo tools install checkov --force --yes",
        ),
        (["--print-script", "ruff"], f"pip install ruff=={_pin('ruff')}"),
        (
            ["--force", "--yes", "--print-script", "trivy"],
            "jmo tools install trivy --force --yes",
        ),
    ],
    ids=[
        "trivy",
        "trivy-yes",
        "checkov",
        "checkov-yes",
        "checkov-force",
        "ruff",
        "trivy-force-yes",
    ],
)
def test_the_command_passes_the_callers_yes(given, line, capsys):
    """Every command the output holds is read, so that a `pip` line beside or
    instead of a `jmo tools install` line is seen."""
    name = given[-1]
    code, out = _print_script(
        ["tools", "install", *given],
        {name: ToolStatus(name=name, installed=False)},
        capsys,
    )

    assert code == 0
    assert _commands(out) == [line]


@pytest.mark.parametrize(
    "name", sorted(tool.name for tool in ToolRegistry().get_all_tools())
)
def test_each_tool_the_registry_knows_can_be_named(name, capsys):
    """Also the tools no scan runs, such as ruff and shfmt. ruff's line is
    `pip install ruff==<pin>`; every other tool's is `jmo tools install`."""
    code, out = _print_script(
        ["tools", "install", "--print-script", name],
        {name: ToolStatus(name=name, installed=False)},
        capsys,
    )

    assert code == 0
    [line] = _commands(out)
    if _takes_pip(name):
        package = ToolRegistry().get_tool(name).pypi_package
        assert line == f"pip install {package}=={_pin(name)}"
    else:
        argv = shlex.split(line)
        assert argv[:4] == ["jmo", "tools", "install", name]
        assert argv[4:] == (["--yes"] if _never_asked(name, "linux") else [])


# --------------------------------------------------------------------------
# A PyPI tool JMo does not isolate (ruff): a `pip` line at the pinned version
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "flags",
    [[], ["--yes"], ["--force"], ["--force", "--yes"]],
    ids=["no-flag", "yes", "force", "force-yes"],
)
def test_ruff_is_a_pip_line_at_its_pinned_version_whatever_the_flags(flags, capsys):
    """pip does not ask, so the line needs no `--yes`. With the pin, pip does
    nothing when exactly that version is there and replaces any other version,
    a newer one included, so it needs no `--force` either."""
    code, out = _print_script(
        ["tools", "install", *flags, "--print-script", "ruff"],
        {"ruff": ToolStatus(name="ruff", installed=False)},
        capsys,
    )

    assert code == 0
    assert _commands(out) == [f"pip install ruff=={_pin('ruff')}"]


@pytest.mark.parametrize("platform", PLATFORMS)
def test_the_tools_with_a_pip_line_are_the_pypi_tools_jmo_does_not_isolate(
    platform,
):
    """Over the real registry: a tool with a PyPI package outside
    `ISOLATED_TOOLS` gets `pip install <package>==<pin>`; every other tool,
    Checkov among them, `jmo tools install <name>`."""
    registry = ToolRegistry()
    names = sorted(tool.name for tool in registry.get_all_tools())

    with_pip = set()
    for name in names:
        [line] = _commands(_generate_install_script(_missing([name]), platform))
        if line.startswith("pip "):
            with_pip.add(name)
            package = registry.get_tool(name).pypi_package
            assert line == f"pip install {package}=={_pin(name)}"
        else:
            assert shlex.split(line)[:4] == ["jmo", "tools", "install", name]

    assert with_pip == {
        name
        for name in names
        if registry.get_tool(name).pypi_package and name not in ISOLATED_TOOLS
    }
    assert "ruff" in with_pip
    assert "checkov" not in with_pip


@pytest.mark.parametrize("version", ["unknown", "None", ""])
def test_a_pypi_tool_without_a_valid_pin_keeps_its_jmo_tools_install_line(version):
    """No unpinned `pip` line. The registry reads `unknown` for a tool with no
    version, and `None` for an empty one; such a tool keeps its
    `jmo tools install` line, `--yes` and all."""
    registry = MagicMock()
    registry.get_tool.return_value = replace(
        ToolRegistry().get_tool("ruff"), version=version
    )

    with patch("scripts.cli.tool_commands.ToolRegistry", return_value=registry):
        script = _generate_install_script(_missing(["ruff"]), "linux")

    assert _commands(script) == ["jmo tools install ruff --yes"]


def test_setup_print_commands_keeps_the_question_too(capsys):
    """`jmo setup --print-commands` prints the same script and has no `--yes`
    of its own: a Trivy line in it asks, as at the base."""
    args = jmo.build_parser().parse_args(["setup", "--print-commands"])
    manager = MagicMock()
    manager.platform = "linux"
    manager.get_missing_tools.return_value = _missing(["trivy", "checkov"])
    with (
        patch("scripts.cli.tool_commands.ToolManager", return_value=manager),
        patch("scripts.cli.tool_installer.ToolInstaller") as installer,
    ):
        code = jmo.cmd_setup(args)

    installer.assert_not_called()
    assert code == 0
    assert _install_lines(capsys.readouterr().out) == [
        "jmo tools install trivy",
        "jmo tools install checkov --yes",
    ]


def test_setup_auto_install_is_a_bare_jmo_tools_install_yes():
    """`jmo setup --auto-install` runs `jmo tools install --yes` with no tool
    names, in parallel, so what a bare install does for yara-x's rules (#1696)
    it does too."""
    args = jmo.build_parser().parse_args(["setup", "--auto-install"])
    with patch(
        "scripts.cli.tool_commands.cmd_tools_install", return_value=0
    ) as install:
        code = jmo.cmd_setup(args)

    assert code == 0
    (given,) = install.call_args.args
    assert not given.tools
    assert given.sequential is False
    assert given.yes is True
    assert not given.print_script and not given.dry_run


class _Tty(io.StringIO):
    """A text stream that is a terminal."""

    def isatty(self) -> bool:
        return True


@pytest.fixture
def at_a_terminal(monkeypatch):
    """Standard input is a terminal and nothing marks the run unattended
    (`CI`, `JMO_NON_INTERACTIVE` and `DOCKER_CONTAINER` each skip the question),
    so `jmo tools install` asks. Each question is recorded and answered `n`."""
    for var in ("CI", "JMO_NON_INTERACTIVE", "DOCKER_CONTAINER"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(sys, "stdin", _Tty())
    asked: list[str] = []

    def answer_no(prompt: str = "") -> str:
        asked.append(prompt)
        return "n"

    monkeypatch.setattr("builtins.input", answer_no)
    return asked


def _run_printed_line(name, capsys):
    """Print the script for one missing tool, then run its install line through
    the real parser and handler, with a stand-in installer: nothing is
    downloaded. Returns the exit code and the installer."""
    statuses = {name: ToolStatus(name=name, installed=False)}
    _, out = _print_script(
        ["tools", "install", "--print-script", name], statuses, capsys
    )
    [line] = _install_lines(out)

    args = jmo.build_parser().parse_args(shlex.split(line)[1:])
    manager = MagicMock()
    manager.platform = "linux"
    manager.check_tool.side_effect = lambda tool: statuses[tool]
    installer = MagicMock()
    installer.install_tool.return_value = InstallResult(
        tool_name=name, success=True, method="binary", version_installed="1.0.0"
    )
    with (
        patch("scripts.cli.tool_commands.ToolManager", return_value=manager),
        patch("scripts.cli.tool_installer.ToolInstaller", return_value=installer),
    ):
        code = cmd_tools_install(args)
    return code, installer


def test_a_printed_trivy_line_asks_and_can_be_declined(at_a_terminal, capsys):
    code, installer = _run_printed_line("trivy", capsys)

    assert code == 0
    assert at_a_terminal == ["Proceed with installation? [Y/n] "]
    installer.install_tool.assert_not_called()


def test_a_printed_checkov_line_installs_without_asking(at_a_terminal, capsys):
    """Its line at the base was `pip install checkov`, which never asked."""
    code, installer = _run_printed_line("checkov", capsys)

    assert code == 0
    assert at_a_terminal == []
    installer.install_tool.assert_called_once_with("checkov", force=True)


@pytest.mark.parametrize("yes", [True, False], ids=["yes", "no-yes"])
@pytest.mark.parametrize("force", [True, False], ids=["force", "no-force"])
@pytest.mark.parametrize("platform", PLATFORMS)
def test_the_real_parser_accepts_each_line_as_printed(platform, force, yes):
    """Split as a shell splits it, each line is a `jmo tools install` of one
    tool JMo knows; on the lines of the tools versions.yaml pins, `--force` is
    as given and `--yes` where the rule puts it."""
    known = _known()
    parser = jmo.build_parser()

    script = _generate_install_script(
        _missing(EVERY_TOOL), platform, force=force, yes=yes
    )

    installed = []
    for argv in _argvs(script):
        assert argv[0] == "jmo", argv
        args = parser.parse_args(argv[1:])
        assert (args.cmd, args.tools_command) == ("tools", "install"), argv
        assert len(args.tools) == 1, argv
        assert _refuse_unknown_tools(args.tools) is None, argv
        assert not args.print_script and not args.dry_run, argv
        if args.tools[0] in known:
            assert args.force is force, argv
            assert args.yes is (yes or _never_asked(args.tools[0], platform)), argv
        installed += args.tools
    assert set(known) <= set(installed)
