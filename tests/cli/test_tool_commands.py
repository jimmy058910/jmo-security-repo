#!/usr/bin/env python3
"""Tests for scripts/cli/tool_commands.py module.

This test suite validates CLI tool commands:
1. Colors class and colorize function
2. cmd_tools dispatcher
3. cmd_tools_check for status verification (the scan matrix plus the policy engine)
4. cmd_tools_list for tool listing
5. cmd_tools_outdated for detecting stale tools
6. install script generation
7. cmd_tools_debug for version detection debugging

Target Coverage: >= 85%
"""

import argparse
import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli.tool_commands import cmd_tools_uninstall
from scripts.core.tool_registry import POLICY_ENGINE, TOOL_MATRIX
from tests.conftest import needs_permissions, path_mode


@pytest.fixture
def attended(monkeypatch):
    """Clear the variables that mark a run unattended. Any of them skips the
    install and update confirmations (test_closed_stdin_prompts.py), so a CI
    runner's own ``CI=true`` would otherwise decide the tests that answer one."""
    for var in ("CI", "JMO_NON_INTERACTIVE", "DOCKER_CONTAINER"):
        monkeypatch.delenv(var, raising=False)


# ========== Category 1: Colors Class ==========


def test_colors_has_expected_constants():
    """Test Colors class has expected color constants."""
    from scripts.cli.tool_commands import Colors

    assert hasattr(Colors, "RED")
    assert hasattr(Colors, "GREEN")
    assert hasattr(Colors, "YELLOW")
    assert hasattr(Colors, "BLUE")
    assert hasattr(Colors, "CYAN")
    assert hasattr(Colors, "NC")


def test_colors_supports_color_non_tty():
    """Test supports_color returns False when not a TTY."""
    from scripts.cli.tool_commands import Colors

    with patch.object(sys.stdout, "isatty", return_value=False):
        assert Colors.supports_color() is False


def test_colors_supports_color_tty_unix():
    """Test supports_color returns True on Unix TTY."""
    from scripts.cli.tool_commands import Colors

    with patch.object(sys.stdout, "isatty", return_value=True):
        with patch.object(sys, "platform", "linux"):
            assert Colors.supports_color() is True


def test_colors_supports_color_windows_with_term():
    """Test supports_color on Windows with TERM set."""
    import os

    from scripts.cli.tool_commands import Colors

    with patch.object(sys.stdout, "isatty", return_value=True):
        with patch.object(sys, "platform", "win32"):
            with patch.dict(os.environ, {"TERM": "xterm-256color"}):
                assert Colors.supports_color() is True


def test_colors_supports_color_windows_with_wt_session():
    """Test supports_color on Windows Terminal."""
    import os

    from scripts.cli.tool_commands import Colors

    with patch.object(sys.stdout, "isatty", return_value=True):
        with patch.object(sys, "platform", "win32"):
            with patch.dict(os.environ, {"WT_SESSION": "123"}, clear=True):
                assert Colors.supports_color() is True


def test_colors_supports_color_windows_no_env():
    """Test supports_color on Windows without terminal env vars."""
    import os

    from scripts.cli.tool_commands import Colors

    with patch.object(sys.stdout, "isatty", return_value=True):
        with patch.object(sys, "platform", "win32"):
            # Clear both TERM and WT_SESSION
            env_copy = {
                k: v for k, v in os.environ.items() if k not in ("TERM", "WT_SESSION")
            }
            with patch.dict(os.environ, env_copy, clear=True):
                assert Colors.supports_color() is False


# ========== Category 2: colorize Function ==========


def test_colorize_no_color_support():
    """Test colorize returns plain text when color not supported."""
    from scripts.cli.tool_commands import Colors, colorize

    with patch.object(Colors, "supports_color", return_value=False):
        result = colorize("test", "red")
        assert result == "test"


def test_colorize_with_color_support():
    """Test colorize returns colored text when supported."""
    from scripts.cli.tool_commands import Colors, colorize

    with patch.object(Colors, "supports_color", return_value=True):
        result = colorize("test", "red")
        assert Colors.RED in result
        assert "test" in result
        assert Colors.NC in result


def test_colorize_green():
    """Test colorize with green color."""
    from scripts.cli.tool_commands import Colors, colorize

    with patch.object(Colors, "supports_color", return_value=True):
        result = colorize("success", "green")
        assert Colors.GREEN in result


def test_colorize_unknown_color():
    """Test colorize with unknown color returns plain text."""
    from scripts.cli.tool_commands import Colors, colorize

    with patch.object(Colors, "supports_color", return_value=True):
        result = colorize("test", "purple")  # Not in color_map
        assert result == "test"


# ========== Category 3: cmd_tools Dispatcher ==========


def test_cmd_tools_no_subcommand():
    """Test cmd_tools with no subcommand defaults to check."""
    from scripts.cli.tool_commands import cmd_tools

    args = argparse.Namespace(tools_command=None)

    with patch(
        "scripts.cli.tool_commands.cmd_tools_check", return_value=0
    ) as mock_check:
        result = cmd_tools(args)

        mock_check.assert_called_once_with(args)
        assert result == 0


def test_cmd_tools_check_subcommand():
    """Test cmd_tools routes to check handler."""
    from scripts.cli.tool_commands import cmd_tools

    args = argparse.Namespace(tools_command="check")

    with patch(
        "scripts.cli.tool_commands.cmd_tools_check", return_value=0
    ) as mock_check:
        result = cmd_tools(args)

        mock_check.assert_called_once_with(args)
        assert result == 0


def test_cmd_tools_install_subcommand():
    """Test cmd_tools routes to install handler."""
    from scripts.cli.tool_commands import cmd_tools

    args = argparse.Namespace(tools_command="install")

    with patch(
        "scripts.cli.tool_commands.cmd_tools_install", return_value=0
    ) as mock_install:
        result = cmd_tools(args)

        mock_install.assert_called_once_with(args)
        assert result == 0


def test_cmd_tools_list_subcommand():
    """Test cmd_tools routes to list handler."""
    from scripts.cli.tool_commands import cmd_tools

    args = argparse.Namespace(tools_command="list")

    with patch("scripts.cli.tool_commands.cmd_tools_list", return_value=0) as mock_list:
        result = cmd_tools(args)

        mock_list.assert_called_once_with(args)
        assert result == 0


def test_cmd_tools_outdated_subcommand():
    """Test cmd_tools routes to outdated handler."""
    from scripts.cli.tool_commands import cmd_tools

    args = argparse.Namespace(tools_command="outdated")

    with patch(
        "scripts.cli.tool_commands.cmd_tools_outdated", return_value=0
    ) as mock_outdated:
        result = cmd_tools(args)

        mock_outdated.assert_called_once_with(args)
        assert result == 0


def test_cmd_tools_debug_subcommand():
    """Test cmd_tools routes to debug handler."""
    from scripts.cli.tool_commands import cmd_tools

    args = argparse.Namespace(tools_command="debug")

    with patch(
        "scripts.cli.tool_commands.cmd_tools_debug", return_value=0
    ) as mock_debug:
        result = cmd_tools(args)

        mock_debug.assert_called_once_with(args)
        assert result == 0


# ========== Category 4: cmd_tools_check ==========


def test_cmd_tools_check_specific_tools():
    """Test cmd_tools_check with specific tools argument."""
    from scripts.cli.tool_commands import cmd_tools_check

    mock_status = MagicMock()
    mock_status.installed = True
    mock_status.installed_version = "1.0.0"
    mock_status.expected_version = "1.0.0"
    mock_status.is_outdated = False
    mock_status.is_critical = False
    mock_status.binary_path = "/usr/bin/tool"

    mock_manager = MagicMock()
    mock_manager.check_tool.return_value = mock_status

    args = argparse.Namespace(
        tools=["trivy", "opengrep"],
        json=False,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("scripts.cli.tool_commands.print_tool_status_table"):
            with patch("builtins.print"):
                result = cmd_tools_check(args)

    assert mock_manager.check_tool.call_count == 2
    assert result == 0


def test_cmd_tools_check_json_output_reports_missing_matrix_tools_through_exit_code():
    """The no-argument JSON form still fails when a matrix tool is missing.

    This asserted `result == 0` while mocking two *missing* tools, which pinned
    the defect fixed in #788: the no-argument form returned 0 no matter what it
    found, so `jmo tools check || exit 1` passed with scanners missing. The JSON
    is still printed; the exit code reports the missing tool.

    Real ToolStatus objects, not MagicMocks: a MagicMock's `execution_ready` is
    truthy, and its `installed` is whatever the mock says, so the exit code
    would be an artefact of the mock rather than of the input.
    """
    from scripts.cli.tool_commands import cmd_tools_check

    mock_manager = MagicMock()
    mock_manager.check_matrix.return_value = {
        "trivy": _status("trivy"),
        "opengrep": _status("opengrep", installed=False, installed_version=None),
    }
    mock_manager.check_tool.return_value = _status(POLICY_ENGINE)

    args = argparse.Namespace(tools=None, json=True)

    captured: list[str] = []
    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch(
            "builtins.print",
            side_effect=lambda *a, **k: captured.append(" ".join(str(x) for x in a)),
        ):
            result = cmd_tools_check(args)

    payload = json.loads("\n".join(captured))
    assert payload["tools"]["opengrep"]["installed"] is False
    assert payload["tools"]["trivy"]["installed"] is True
    assert result == 1


def test_cmd_tools_check_missing_tools_returns_error():
    """Test cmd_tools_check returns 1 when tools are missing."""
    from scripts.cli.tool_commands import cmd_tools_check

    mock_status = MagicMock()
    mock_status.installed = False  # Missing
    mock_status.is_outdated = False
    mock_status.is_critical = False

    mock_manager = MagicMock()
    mock_manager.check_tool.return_value = mock_status

    args = argparse.Namespace(
        tools=["missing-tool"],
        json=False,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("scripts.cli.tool_commands.print_tool_status_table"):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("builtins.print"):
                    result = cmd_tools_check(args)

    assert result == 1


def test_cmd_tools_check_json_for_named_tools_keys_each_tool_under_tools():
    """`jmo tools check <names> --json` reports each named tool, and only those.

    Named tools get no policy-engine entry: the engine is reported only when the
    whole matrix is checked. A missing tool still fails the check.
    """
    from scripts.cli.tool_commands import cmd_tools_check

    statuses = {
        "trivy": _status("trivy", installed_version="0.70.0"),
        "opengrep": _status("opengrep", installed=False, installed_version=None),
    }
    mock_manager = MagicMock()
    mock_manager.check_tool.side_effect = lambda name: statuses[name]

    args = argparse.Namespace(tools=["trivy", "opengrep"], json=True)

    captured: list[str] = []
    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch(
            "builtins.print",
            side_effect=lambda *a, **k: captured.append(" ".join(str(x) for x in a)),
        ):
            result = cmd_tools_check(args)

    payload = json.loads("\n".join(captured))
    assert set(payload["tools"]) == {"trivy", "opengrep"}
    assert payload["tools"]["trivy"]["installed_version"] == "0.70.0"
    assert payload["tools"]["opengrep"]["installed"] is False
    assert "policy_engine" not in payload
    assert result == 1  # opengrep still triggers rc=1 (not installed)


def _matrix_check(capsys, json_output=False):
    """Run `jmo tools check` over the real TOOL_MATRIX with every tool OK.

    Only `ToolManager.check_tool` is stubbed, so `check_matrix` and the table
    printer are the real ones. osv-scanner's offline databases are a real
    filesystem check (`present_ecosystems`), not something `ToolManager`
    knows about, so it is stubbed too here -- otherwise this test's "all
    installed and up to date" outcome would depend on whatever `~/.jmo/osv-db`
    happens to hold on the machine running it.
    """
    from scripts.cli.tool_commands import cmd_tools_check
    from scripts.cli.tool_manager import ToolManager
    from scripts.core.osv_database import ECOSYSTEMS

    checked: list[str] = []

    def ok(_self, name):
        checked.append(name)
        return _status(name)

    with patch.object(ToolManager, "check_tool", ok):
        with patch(
            "scripts.core.osv_database.present_ecosystems",
            return_value=frozenset(ECOSYSTEMS),
        ):
            result = cmd_tools_check(argparse.Namespace(tools=None, json=json_output))
    return result, capsys.readouterr().out, checked


def test_tools_check_lists_each_matrix_tool_once_and_the_policy_engine_below(capsys):
    """The table is the scan matrix; opa gets its own line, not a row.

    opa evaluates policy in the report phase and scans nothing, so it is not
    one of the scanners the table counts - but it is installed and checked, so
    it must be reported somewhere.
    """
    assert TOOL_MATRIX, "an empty matrix would make every assertion below vacuous"

    result, out, checked = _matrix_check(capsys)

    lines = out.splitlines()
    rule = next(i for i, line in enumerate(lines) if line and set(line) == {"-"})
    rows = []
    for line in lines[rule + 1 :]:
        if not line.strip():
            break
        rows.append(line.split()[0])

    assert sorted(rows) == sorted(TOOL_MATRIX), rows
    assert len(rows) == len(set(rows)), f"a tool is listed twice: {rows}"
    assert POLICY_ENGINE not in rows, "the policy engine is not a scanner row"
    assert f"Tool Status ({len(TOOL_MATRIX)} scanners)" in out

    engine_lines = [line for line in lines if line.startswith("Policy engine:")]
    assert len(engine_lines) == 1, out
    assert POLICY_ENGINE in engine_lines[0]
    assert "OK" in engine_lines[0]

    assert sorted(checked) == sorted([*TOOL_MATRIX, POLICY_ENGINE])
    assert result == 0
    assert "All tools installed and up to date!" in out


def test_tools_check_json_lists_each_matrix_tool_and_the_policy_engine(capsys):
    """`--json` carries the same split: `tools` is the matrix, and the engine
    is a separate `policy_engine` object."""
    assert TOOL_MATRIX, "an empty matrix would make every assertion below vacuous"

    result, out, _ = _matrix_check(capsys, json_output=True)

    payload = json.loads(out)
    assert sorted(payload["tools"]) == sorted(TOOL_MATRIX)
    assert POLICY_ENGINE not in payload["tools"]
    assert payload["policy_engine"]["name"] == POLICY_ENGINE
    assert payload["policy_engine"]["installed"] is True
    assert payload["policy_engine"]["execution_ready"] is True
    assert result == 0


# ========== Category 5: cmd_tools_list ==========


def test_cmd_tools_list_all_tools():
    """Test cmd_tools_list shows all tools."""
    from scripts.cli.tool_commands import cmd_tools_list

    mock_tool = MagicMock()
    mock_tool.name = "trivy"
    mock_tool.version = "0.50.0"
    mock_tool.category = "binary_tools"
    mock_tool.critical = False
    mock_tool.description = "Test tool"

    mock_registry = MagicMock()
    mock_registry.get_all_tools.return_value = [mock_tool]

    args = argparse.Namespace(json=False)

    with patch("scripts.cli.tool_commands.ToolRegistry", return_value=mock_registry):
        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                result = cmd_tools_list(args)

    assert result == 0
    mock_registry.get_all_tools.assert_called_once()


def test_cmd_tools_list_json_output():
    """Test cmd_tools_list with JSON output."""
    from scripts.cli.tool_commands import cmd_tools_list

    mock_tool = MagicMock()
    mock_tool.name = "trivy"
    mock_tool.version = "0.50.0"
    mock_tool.category = "binary_tools"
    mock_tool.critical = True
    mock_tool.description = "Scanner"

    mock_registry = MagicMock()
    mock_registry.get_all_tools.return_value = [mock_tool]

    args = argparse.Namespace(json=True)

    with patch("scripts.cli.tool_commands.ToolRegistry", return_value=mock_registry):
        with patch("builtins.print") as mock_print:
            result = cmd_tools_list(args)

    assert result == 0
    output = mock_print.call_args[0][0]
    data = json.loads(output)
    assert len(data) == 1
    assert data[0]["name"] == "trivy"


# ========== Category 6: cmd_tools_outdated ==========


def test_cmd_tools_outdated_no_outdated():
    """Test cmd_tools_outdated when all tools up to date."""
    from scripts.cli.tool_commands import cmd_tools_outdated

    mock_manager = MagicMock()
    mock_manager.get_outdated_tools.return_value = []

    args = argparse.Namespace(
        critical_only=False,
        json=False,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                result = cmd_tools_outdated(args)

    assert result == 0


def test_cmd_tools_outdated_with_outdated():
    """Test cmd_tools_outdated shows outdated tools."""
    from scripts.cli.tool_commands import cmd_tools_outdated

    mock_status = MagicMock()
    mock_status.name = "trivy"
    mock_status.installed_version = "0.49.0"
    mock_status.expected_version = "0.50.0"
    mock_status.is_critical = False

    mock_manager = MagicMock()
    mock_manager.get_outdated_tools.return_value = [mock_status]

    args = argparse.Namespace(
        critical_only=False,
        json=False,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                result = cmd_tools_outdated(args)

    # Non-critical outdated returns 0
    assert result == 0


def test_cmd_tools_outdated_critical_returns_error():
    """Test cmd_tools_outdated returns 1 for critical outdated tools."""
    from scripts.cli.tool_commands import cmd_tools_outdated

    mock_status = MagicMock()
    mock_status.name = "trivy"
    mock_status.installed_version = "0.49.0"
    mock_status.expected_version = "0.50.0"
    mock_status.is_critical = True  # Critical!

    mock_manager = MagicMock()
    mock_manager.get_outdated_tools.return_value = [mock_status]

    args = argparse.Namespace(
        critical_only=False,
        json=False,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                result = cmd_tools_outdated(args)

    assert result == 1


def test_cmd_tools_outdated_critical_only():
    """Test cmd_tools_outdated with --critical-only."""
    from scripts.cli.tool_commands import cmd_tools_outdated

    mock_manager = MagicMock()
    mock_manager.get_critical_outdated.return_value = []

    args = argparse.Namespace(
        critical_only=True,
        json=False,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                result = cmd_tools_outdated(args)

    mock_manager.get_critical_outdated.assert_called_once()
    assert result == 0


def test_cmd_tools_outdated_json_output():
    """Test cmd_tools_outdated with JSON output."""
    from scripts.cli.tool_commands import cmd_tools_outdated

    mock_status = MagicMock()
    mock_status.name = "trivy"
    mock_status.installed_version = "0.49.0"
    mock_status.expected_version = "0.50.0"
    mock_status.is_critical = False

    mock_manager = MagicMock()
    mock_manager.get_outdated_tools.return_value = [mock_status]

    args = argparse.Namespace(
        critical_only=False,
        json=True,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("builtins.print") as mock_print:
            result = cmd_tools_outdated(args)

    output = mock_print.call_args[0][0]
    data = json.loads(output)
    assert len(data) == 1
    assert data[0]["name"] == "trivy"
    assert result == 0


@pytest.mark.parametrize("critical_only", [False, True])
def test_cmd_tools_outdated_json_empty_returns_empty_list(critical_only, capsys):
    """Up-to-date tool set with --json emits [] and exit 0."""
    from scripts.cli.tool_commands import cmd_tools_outdated

    mock_manager = MagicMock()
    mock_manager.get_outdated_tools.return_value = []
    mock_manager.get_critical_outdated.return_value = []

    args = argparse.Namespace(critical_only=critical_only, json=True)

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        result = cmd_tools_outdated(args)

    out = capsys.readouterr().out
    assert result == 0
    assert json.loads(out) == []


# ========== Category 7: Install Script Generation ==========


def test_generate_install_script_basic():
    """A tool with neither an apt nor a pip package falls back to `jmo tools install`.

    That is the pinned-binary route on every platform, macOS included: brew
    never honoured the pinned version and is no longer suggested (v2.0.0).
    """
    from scripts.cli.tool_commands import _generate_install_script

    mock_status = MagicMock()
    mock_status.name = "trivy"
    mock_status.install_hint = "jmo tools install trivy"

    mock_tool = MagicMock()
    mock_tool.apt_package = None
    mock_tool.pypi_package = None

    mock_registry = MagicMock()
    mock_registry.get_tool.return_value = mock_tool

    with patch("scripts.cli.tool_commands.ToolRegistry", return_value=mock_registry):
        script = _generate_install_script([mock_status], "macos")

    assert "#!/bin/bash" in script
    assert "jmo tools install trivy" in script
    assert "brew" not in script


def test_generate_install_script_linux_apt_package_takes_jmo_route():
    """On Linux, a tool with an apt package is installed by `jmo tools install`.

    apt installed the distribution's version, not the one versions.yaml pins,
    and `jmo tools install` never uses apt (#1632).
    """
    from scripts.cli.tool_commands import _generate_install_script

    mock_status = MagicMock()
    mock_status.name = "shellcheck"
    mock_status.install_hint = "apt install shellcheck"

    mock_tool = MagicMock()
    mock_tool.apt_package = "shellcheck"
    mock_tool.pypi_package = None

    mock_registry = MagicMock()
    mock_registry.get_tool.return_value = mock_tool

    with patch("scripts.cli.tool_commands.ToolRegistry", return_value=mock_registry):
        script = _generate_install_script([mock_status], "linux")

    assert "jmo tools install shellcheck" in script
    assert "apt" not in script


def test_generate_install_script_pypi_package_takes_jmo_route():
    """Checkov, a PyPI tool that JMo keeps isolated (`ISOLATED_TOOLS`), is
    installed by `jmo tools install`.

    pip installed any version into the environment the script ran in;
    `jmo tools install` puts the pinned checkov in a venv of its own (#1632).
    """
    from scripts.cli.tool_commands import _generate_install_script

    mock_status = MagicMock()
    mock_status.name = "checkov"
    mock_status.install_hint = "pip install checkov"

    mock_tool = MagicMock()
    mock_tool.apt_package = None
    mock_tool.pypi_package = "checkov"

    mock_registry = MagicMock()
    mock_registry.get_tool.return_value = mock_tool

    with patch("scripts.cli.tool_commands.ToolRegistry", return_value=mock_registry):
        script = _generate_install_script([mock_status], "linux")

    assert "jmo tools install checkov" in script
    assert "pip install" not in script


def test_generate_install_script_unknown_tool():
    """Test _generate_install_script handles unknown tools."""
    from scripts.cli.tool_commands import _generate_install_script

    mock_status = MagicMock()
    mock_status.name = "unknown-tool"
    mock_status.install_hint = "Manual installation required"

    mock_registry = MagicMock()
    mock_registry.get_tool.return_value = None

    with patch("scripts.cli.tool_commands.ToolRegistry", return_value=mock_registry):
        script = _generate_install_script([mock_status], "linux")

    assert "unknown-tool: Unknown tool" in script


# ========== Category 8: cmd_tools_debug ==========


def test_cmd_tools_debug_no_tools():
    """Test cmd_tools_debug returns 1 when no tools specified."""
    from scripts.cli.tool_commands import cmd_tools_debug

    args = argparse.Namespace(tools=[])

    with patch("builtins.print"):
        result = cmd_tools_debug(args)

    assert result == 1


def test_cmd_tools_debug_unknown_tool():
    """Test cmd_tools_debug handles unknown tools."""
    from scripts.cli.tool_commands import cmd_tools_debug

    mock_manager = MagicMock()
    mock_manager.registry.get_tool.return_value = None
    mock_manager._find_binary.return_value = None

    args = argparse.Namespace(tools=["unknown-tool"])

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                result = cmd_tools_debug(args)

    assert result == 0


def test_cmd_tools_debug_with_binary():
    """Test cmd_tools_debug shows debug info for found binary."""
    from scripts.cli.tool_commands import cmd_tools_debug

    mock_tool = MagicMock()
    mock_tool.version = "0.50.0"
    mock_tool.get_binary_name.return_value = "trivy"

    mock_manager = MagicMock()
    mock_manager.registry.get_tool.return_value = mock_tool
    mock_manager._find_binary.return_value = "/usr/bin/trivy"
    mock_manager._get_clean_env.return_value = {}

    mock_result = MagicMock()
    mock_result.returncode = 0
    mock_result.stdout = "Trivy Version: 0.50.0"
    mock_result.stderr = ""

    args = argparse.Namespace(tools=["trivy"])

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("subprocess.run", return_value=mock_result):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("builtins.print"):
                    result = cmd_tools_debug(args)

    assert result == 0


# ========== Category 9: cmd_tools_install ==========


def test_cmd_tools_install_all_installed():
    """Test cmd_tools_install when all tools already installed."""
    from scripts.cli.tool_commands import cmd_tools_install

    mock_manager = MagicMock()
    mock_manager.get_missing_tools.return_value = []

    args = argparse.Namespace(
        tools=None,
        dry_run=False,
        print_script=False,
        yes=True,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                result = cmd_tools_install(args)

    assert result == 0


def test_cmd_tools_install_print_script():
    """Test cmd_tools_install with --print-script."""
    from scripts.cli.tool_commands import cmd_tools_install

    mock_status = MagicMock()
    mock_status.name = "trivy"
    mock_status.is_critical = False
    mock_status.install_hint = "jmo tools install trivy"

    mock_manager = MagicMock()
    mock_manager.get_missing_tools.return_value = [mock_status]
    mock_manager.platform = "macos"

    args = argparse.Namespace(
        tools=None,
        dry_run=False,
        print_script=True,
        yes=True,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch(
            "scripts.cli.tool_commands._generate_install_script",
            return_value="#!/bin/bash\n",
        ):
            with patch("builtins.print") as mock_print:
                result = cmd_tools_install(args)

    assert result == 0
    # Script should be printed
    mock_print.assert_called()


def test_cmd_tools_install_dry_run():
    """Test cmd_tools_install with --dry-run."""
    from scripts.cli.tool_commands import cmd_tools_install

    mock_status = MagicMock()
    mock_status.name = "trivy"
    mock_status.is_critical = False
    mock_status.install_hint = "jmo tools install trivy"

    mock_manager = MagicMock()
    mock_manager.get_missing_tools.return_value = [mock_status]
    mock_manager.platform = "macos"

    args = argparse.Namespace(
        tools=None,
        dry_run=True,
        print_script=False,
        yes=True,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                result = cmd_tools_install(args)

    assert result == 0


# ========== A removed tool is named as removed (v2.0.0) ==========


class TestARemovedToolIsNamedAsRemoved:
    """`--tools semgrep` says semgrep was removed and that opengrep replaced it.
    `jmo tools check semgrep` said "semgrep MISSING ... See JMo documentation
    for semgrep", and `jmo tools install semgrep --dry-run` printed "Would
    install semgrep" and exited 0: two commands that sent a user to install a
    tool JMo no longer has. They say what `--tools` says, exit 2 as a usage
    error does, and touch nothing."""

    @staticmethod
    def _never_asked():
        manager = MagicMock()
        manager.check_tool.side_effect = AssertionError("a removed tool was checked")
        manager.get_missing_tools.side_effect = AssertionError("looked for a tool")
        return manager

    def test_check_names_the_replacement(self, capsys):
        from scripts.cli.tool_commands import cmd_tools_check

        manager = self._never_asked()
        args = argparse.Namespace(tools=["semgrep"], json=False)
        with patch("scripts.cli.tool_commands.ToolManager", return_value=manager):
            result = cmd_tools_check(args)

        said = capsys.readouterr().err
        assert result == 2
        assert "semgrep: removed in v2.0.0" in said
        assert "opengrep replaced semgrep" in said
        assert "MISSING" not in said
        manager.check_tool.assert_not_called()

    def test_check_json_is_refused_the_same_way(self, capsys):
        from scripts.cli.tool_commands import cmd_tools_check

        args = argparse.Namespace(tools=["trivy", "semgrep"], json=True)
        with patch(
            "scripts.cli.tool_commands.ToolManager", return_value=self._never_asked()
        ):
            result = cmd_tools_check(args)

        captured = capsys.readouterr()
        assert result == 2
        assert captured.out == ""
        assert "opengrep replaced semgrep" in captured.err

    def test_install_of_yara_names_yara_x(self, capsys):
        """`jmo tools install yara` is what the v1 docs said to type."""
        from scripts.cli.tool_commands import cmd_tools_install

        manager = self._never_asked()
        args = argparse.Namespace(
            tools=["yara"], dry_run=False, print_script=False, yes=True
        )
        with patch("scripts.cli.tool_commands.ToolManager", return_value=manager):
            result = cmd_tools_install(args)

        assert result == 2
        assert "yara-x replaced yara" in capsys.readouterr().err
        manager.check_tool.assert_not_called()

    def test_install_dry_run_does_not_offer_it(self, capsys):
        from scripts.cli.tool_commands import cmd_tools_install

        manager = self._never_asked()
        args = argparse.Namespace(
            tools=["semgrep"], dry_run=True, print_script=False, yes=True
        )
        with patch("scripts.cli.tool_commands.ToolManager", return_value=manager):
            result = cmd_tools_install(args)

        captured = capsys.readouterr()
        assert result == 2
        assert "Would install" not in captured.out + captured.err
        assert "opengrep replaced semgrep" in captured.err
        manager.check_tool.assert_not_called()

    def test_install_installs_nothing_when_one_name_is_removed(self, capsys):
        from scripts.cli.tool_commands import cmd_tools_install

        args = argparse.Namespace(
            tools=["trivy", "semgrep"], dry_run=False, print_script=False, yes=True
        )
        with (
            patch(
                "scripts.cli.tool_commands.ToolManager",
                return_value=self._never_asked(),
            ),
            patch("scripts.cli.tool_installer.ToolInstaller") as installer,
        ):
            result = cmd_tools_install(args)

        assert result == 2
        installer.assert_not_called()

    def test_a_removed_tool_with_no_successor_says_only_that(self, capsys):
        from scripts.cli.tool_commands import cmd_tools_check

        args = argparse.Namespace(tools=["bandit"], json=False)
        with patch(
            "scripts.cli.tool_commands.ToolManager", return_value=self._never_asked()
        ):
            result = cmd_tools_check(args)

        said = capsys.readouterr().err
        assert result == 2
        assert "bandit: removed in v2.0.0 (see docs/TOOLS.md)" in said
        assert "replaced" not in said

    def test_the_wording_is_the_one_tools_flag_uses(self):
        """One sentence, said once: `parse_tool_names` and the two commands."""
        from scripts.core.tool_descriptors import (
            UnknownToolError,
            parse_tool_names,
            removed_tools_message,
        )

        with pytest.raises(UnknownToolError) as exc:
            parse_tool_names(["semgrep"])

        assert removed_tools_message(["semgrep"]) in str(exc.value)

    def test_the_policy_engine_and_unknown_names_are_not_refused(self):
        """`check` refuses only a removed name: `opa` is no scanner and is
        checked by name, and an unknown name keeps its old behaviour."""
        from scripts.cli.tool_commands import cmd_tools_check

        mock_status = MagicMock()
        mock_status.installed = True
        mock_status.execution_ready = True
        mock_manager = MagicMock()
        mock_manager.check_tool.return_value = mock_status
        args = argparse.Namespace(tools=["opa", "no-such-tool"], json=True)
        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with (
                patch("scripts.cli.tool_commands._status_json", return_value={}),
                patch("builtins.print"),
            ):
                result = cmd_tools_check(args)

        assert result == 0
        assert mock_manager.check_tool.call_count == 2


class TestInstallRefusesAnUnknownName:
    """Naming a tool that does not exist is a usage error, exit 2
    (docs/CLI_REFERENCE.md, Exit Codes). `jmo tools install --dry-run
    no-such-tool` printed "Would install" and exited 0, so a script with a typo
    in a tool's name read it as a tool that can be installed."""

    @staticmethod
    def _install(tools, **options):
        """Run the handler: its exit code, the manager and the installer class.

        Every tool the manager is asked about reads as installed, so a name that
        is accepted exits 0 and installs nothing. The registry is the real one:
        a mocked `get_tool` knows every name.
        """
        from scripts.cli.tool_commands import cmd_tools_install

        flags = {"dry_run": False, "print_script": False, "force": False, **options}
        manager = MagicMock()
        manager.check_tool.side_effect = _status
        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=manager),
            patch("scripts.cli.tool_installer.ToolInstaller") as installer,
        ):
            result = cmd_tools_install(
                argparse.Namespace(tools=tools, yes=True, **flags)
            )
        return result, manager, installer

    @pytest.mark.parametrize(
        "options",
        [{}, {"dry_run": True}, {"print_script": True}, {"force": True}],
        ids=["install", "dry-run", "print-script", "force"],
    )
    def test_every_mode_exits_2_and_does_nothing(self, options, capsys):
        result, manager, installer = self._install(["no-such-tool"], **options)

        captured = capsys.readouterr()
        assert result == 2
        assert captured.out == ""
        assert "error: unknown tool 'no-such-tool'" in captured.err
        manager.check_tool.assert_not_called()
        installer.assert_not_called()

    def test_a_known_name_beside_it_is_not_installed(self, capsys):
        result, manager, installer = self._install(
            ["trivy", "no-such-tool"], force=True
        )

        said = capsys.readouterr().err
        assert result == 2
        assert "unknown tool 'no-such-tool'." in said
        manager.check_tool.assert_not_called()
        installer.assert_not_called()

    def test_a_removed_name_and_an_unknown_one_are_both_named(self, capsys):
        result, _, _ = self._install(["semgrep", "no-such-tool"])

        said = capsys.readouterr().err
        assert result == 2
        assert "opengrep replaced semgrep" in said
        assert "unknown tool 'no-such-tool'." in said

    def test_every_tool_jmo_knows_is_accepted_and_listed(self, capsys):
        """No one list holds them all: the matrix lacks `opa`, and versions.yaml
        lacks the tools it does not pin (`jmo-native`, `yara-x`)."""
        from scripts.core.tool_registry import ToolRegistry

        pinned = {t.name for t in ToolRegistry().get_all_tools()}
        names = sorted({*TOOL_MATRIX, POLICY_ENGINE} | pinned)
        assert {"opa", "jmo-native", "yara-x", "shfmt"} <= set(names)

        result, _, _ = self._install(names, dry_run=True)
        assert result == 0
        assert capsys.readouterr().err == ""

        self._install(["no-such-tool"], dry_run=True)
        listed = capsys.readouterr().err.split("The tools are: ")[1]
        assert sorted(listed.strip().split(", ")) == names


# ========== Category: Helper Functions ==========


class TestFormatSize:
    """Tests for _format_size function."""

    def test_bytes(self):
        """Test formatting bytes."""
        from scripts.cli.tool_commands import _format_size

        assert _format_size(500) == "500 B"

    def test_kilobytes(self):
        """Test formatting kilobytes."""
        from scripts.cli.tool_commands import _format_size

        assert _format_size(2048) == "2.0 KB"
        assert _format_size(5120) == "5.0 KB"

    def test_megabytes(self):
        """Test formatting megabytes."""
        from scripts.cli.tool_commands import _format_size

        assert _format_size(2 * 1024 * 1024) == "2.0 MB"

    def test_gigabytes(self):
        """Test formatting gigabytes."""
        from scripts.cli.tool_commands import _format_size

        assert _format_size(3 * 1024 * 1024 * 1024) == "3.0 GB"


class TestCheckPipPackage:
    """Tests for _check_pip_package function."""

    def test_package_installed(self):
        """Test checking an installed package."""
        from scripts.cli.tool_commands import _check_pip_package

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)

            result = _check_pip_package("pytest")

        assert result is True

    def test_package_not_installed(self):
        """Test checking a non-installed package."""
        from scripts.cli.tool_commands import _check_pip_package

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1)

            result = _check_pip_package("nonexistent-package")

        assert result is False

    def test_subprocess_exception(self):
        """Test handling subprocess exception."""
        from scripts.cli.tool_commands import _check_pip_package

        with patch("subprocess.run") as mock_run:
            mock_run.side_effect = Exception("Subprocess failed")

            result = _check_pip_package("pytest")

        assert result is False


class TestGetInstalledTools:
    """Tests for _get_installed_tools function."""

    def test_returns_installed_tools(self):
        """Test getting list of installed tools."""
        from scripts.cli.tool_commands import _get_installed_tools

        # Mock tool statuses
        mock_status1 = MagicMock()
        mock_status1.installed = True
        mock_status2 = MagicMock()
        mock_status2.installed = False
        mock_status3 = MagicMock()
        mock_status3.installed = True

        # Mock tool info
        mock_tool_info1 = MagicMock()
        mock_tool_info1.pypi_package = "semgrep"

        mock_tool_info2 = MagicMock()
        mock_tool_info2.pypi_package = None

        mock_manager = MagicMock()
        mock_manager.check_all_tools.return_value = {
            "semgrep": mock_status1,
            "trivy": mock_status2,
            "trufflehog": mock_status3,
        }
        mock_manager.registry.get_tool.side_effect = lambda x: {
            "semgrep": mock_tool_info1,
            "trufflehog": mock_tool_info2,
        }.get(x)

        # Patch ToolManager in tool_manager module where it's imported from
        with patch("scripts.cli.tool_manager.ToolManager", return_value=mock_manager):
            tools = _get_installed_tools()

        # Should return installed tools with their install method; trivy is
        # not installed, so it is not listed.
        assert len(tools) == 2
        assert ("semgrep", "pip") in tools
        assert ("trufflehog", "binary") in tools


class TestUninstallTools:
    """Tests for _uninstall_tools function."""

    def test_uninstall_pip_tools(self, tmp_path, monkeypatch, capsys):
        """Pip-installed tools are reported for manual removal without spawning pip."""
        from scripts.cli.tool_commands import _uninstall_tools

        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))

        with (
            patch("scripts.core.tool_registry.ToolRegistry") as mock_core_registry_cls,
            patch("scripts.cli.tool_commands.ToolRegistry") as mock_registry_cls,
            patch("subprocess.run") as mock_run,
        ):
            errors = []
            _uninstall_tools([("checkov", "pip")], errors)

        assert errors == []
        mock_core_registry_cls.assert_not_called()
        mock_registry_cls.assert_not_called()
        mock_run.assert_not_called()
        out = capsys.readouterr().out
        assert "manual removal" in out.lower()
        assert "pip uninstall <package>" in out
        assert "~/.jmo/tools/" in out
        assert "pip uninstall checkov" not in out

    def test_uninstall_binary_tools_removes_the_bin_directory(
        self, tmp_path, monkeypatch
    ):
        """Uninstalling a binary tool removes `~/.jmo/bin`, and spawns nothing.

        `Path.home()` is redirected. `_uninstall_tools` ends with

            jmo_bin = Path.home() / ".jmo" / "bin"
            shutil.rmtree(jmo_bin)

        so without redirection this test **deleted the developer's real
        installed security tools** and still passed. Verified by dropping a
        sentinel file into `~/.jmo/bin` and running this test alone: it passed,
        and the directory was gone.

        Both this test and its sibling `test_uninstall_pip_tools` redirect
        `Path.home()` rather than patching `shutil.rmtree`: the real code path
        still runs against a temporary tree instead of touching the real home
        directory or stubbing deletion out.
        """
        from scripts.cli.tool_commands import _uninstall_tools

        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
        jmo_bin = tmp_path / ".jmo" / "bin"
        jmo_bin.mkdir(parents=True)
        (jmo_bin / "trufflehog").write_text("binary", encoding="utf-8")

        mock_tool = MagicMock()
        mock_tool.pypi_package = None

        mock_registry = MagicMock()
        mock_registry.get_tool.return_value = mock_tool

        with (
            patch("scripts.cli.tool_commands.ToolRegistry", return_value=mock_registry),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0)
            with patch("builtins.print"):
                errors = []
                _uninstall_tools([("trufflehog", "binary")], errors)

        # A binary tool has no package manager to call: removal is the rmtree.
        mock_run.assert_not_called()
        assert errors == []
        assert not jmo_bin.exists(), "uninstall must remove the bin directory"


class TestCmdToolsUninstall:
    """Tests for cmd_tools_uninstall function."""

    def test_dry_run_no_jmo_dir(self, tmp_path, monkeypatch):
        """Test dry run when .jmo doesn't exist."""
        from scripts.cli.tool_commands import cmd_tools_uninstall

        # Use a non-existent home directory
        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)

        args = argparse.Namespace(all=False, dry_run=True, yes=False)

        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                with patch(
                    "scripts.cli.tool_commands._check_pip_package", return_value=False
                ):
                    result = cmd_tools_uninstall(args)

        # Dry run should return 0
        assert result == 0

    def test_dry_run_with_jmo_dir(self, tmp_path, monkeypatch):
        """Test dry run when .jmo exists."""
        from scripts.cli.tool_commands import cmd_tools_uninstall

        # Create .jmo directory with contents
        jmo_dir = tmp_path / ".jmo"
        jmo_dir.mkdir()
        (jmo_dir / "history.db").write_text("test")
        (jmo_dir / "cache").mkdir()

        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)

        args = argparse.Namespace(all=False, dry_run=True, yes=False)

        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                with patch(
                    "scripts.cli.tool_commands._check_pip_package", return_value=True
                ):
                    result = cmd_tools_uninstall(args)

        assert result == 0

    def test_dry_run_all_with_tools(self, tmp_path, monkeypatch):
        """Test dry run --all with installed tools."""
        from scripts.cli.tool_commands import cmd_tools_uninstall

        jmo_dir = tmp_path / ".jmo"
        jmo_dir.mkdir()

        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)

        args = argparse.Namespace(all=True, dry_run=True, yes=False)

        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                with patch(
                    "scripts.cli.tool_commands._check_pip_package", return_value=False
                ):
                    with patch(
                        "scripts.cli.tool_commands._get_installed_tools",
                        return_value=[("semgrep", "pip"), ("trivy", "binary")],
                    ):
                        result = cmd_tools_uninstall(args)

        assert result == 0


class TestCmdToolsUpdate:
    """Tests for cmd_tools_update function.

    `cmd_tools_update` asks `get_outdated_tools()`. These tests used to stub
    `check_all_tools()` instead, so the real call returned an unconfigured
    MagicMock - truthy, iterating as empty - and the command went on to build
    a real `ToolInstaller` aimed at the developer's `~/.jmo/bin`. They passed
    only because that empty iteration installed nothing. Every path here now
    either stops before the installer or gets a mock one.
    """

    def test_update_all_tools(self):
        """Every outdated tool is reinstalled with force=True."""
        from scripts.cli.installers.models import InstallResult
        from scripts.cli.tool_commands import cmd_tools_update

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = True
        mock_status.installed_version = "0.50.0"
        mock_status.expected_version = "0.74.0"
        mock_status.is_outdated = True
        mock_status.is_critical = False

        mock_manager = MagicMock()
        mock_manager.get_outdated_tools.return_value = [mock_status]
        # cmd_tools_update also asks whether osv-scanner is installed, to
        # decide whether to refresh its offline databases (Task O2); an
        # unconfigured MagicMock's `.installed` is truthy, which would make
        # this test fetch ~280 MB for real.
        mock_manager.check_tool.return_value = MagicMock(installed=False)

        mock_installer = MagicMock()
        mock_installer.install_tool.return_value = InstallResult(
            tool_name="trivy", success=True, method="binary", version_installed="0.74.0"
        )

        args = argparse.Namespace(tools=None, critical_only=False, yes=True)

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch(
                    "scripts.cli.tool_installer.ToolInstaller",
                    return_value=mock_installer,
                ):
                    with patch("builtins.print"):
                        result = cmd_tools_update(args)

        mock_installer.install_tool.assert_called_once_with("trivy", force=True)
        assert result == 0

    def test_update_no_tools_installed(self):
        """Nothing outdated: the command stops before building an installer."""
        from scripts.cli.tool_commands import cmd_tools_update

        mock_manager = MagicMock()
        mock_manager.get_outdated_tools.return_value = []
        # See test_update_all_tools above: an unconfigured check_tool()
        # defaults to a truthy `.installed`, which would trigger a real
        # osv-scanner database fetch from this test.
        mock_manager.check_tool.return_value = MagicMock(installed=False)

        args = argparse.Namespace(tools=None, critical_only=False, yes=True)

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("scripts.cli.tool_installer.ToolInstaller") as installer_cls:
                    with patch("builtins.print"):
                        result = cmd_tools_update(args)

        installer_cls.assert_not_called()
        assert result == 0


class TestCmdToolsDebugAdditional:
    """Additional tests for cmd_tools_debug function."""

    def test_debug_tool_not_found(self):
        """Test debug command when tool is not found."""
        from scripts.cli.tool_commands import cmd_tools_debug

        mock_status = MagicMock()
        mock_status.name = "nonexistent"
        mock_status.installed = False
        mock_status.binary_path = None

        mock_manager = MagicMock()
        mock_manager.check_tool.return_value = mock_status

        args = argparse.Namespace(
            tool="nonexistent",
            json=False,
        )

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("builtins.print"):
                    result = cmd_tools_debug(args)

        # Should return 1 for not installed
        assert result == 1


class TestCmdToolsUninstallExecution:
    """Tests for cmd_tools_uninstall actual execution (not dry_run)."""

    def test_uninstall_yes_removes_jmo_dir(self, tmp_path, monkeypatch):
        """Test actual uninstall with yes=True removes .jmo dir."""
        from scripts.cli.tool_commands import cmd_tools_uninstall

        # Create .jmo directory
        jmo_dir = tmp_path / ".jmo"
        jmo_dir.mkdir()
        (jmo_dir / "config.yml").write_text("test")

        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)

        args = argparse.Namespace(all=False, dry_run=False, yes=True)

        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                with patch(
                    "scripts.cli.tool_commands._check_pip_package", return_value=False
                ):
                    result = cmd_tools_uninstall(args)

        # Nothing but JMo's data was in it, so .jmo itself is gone
        assert not jmo_dir.exists()
        assert result == 0

    def test_uninstall_yes_all_with_tools(self, tmp_path, monkeypatch):
        """Test uninstall --all --yes removes tools."""
        from scripts.cli.tool_commands import cmd_tools_uninstall

        jmo_dir = tmp_path / ".jmo"
        jmo_dir.mkdir()

        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)

        args = argparse.Namespace(all=True, dry_run=False, yes=True)

        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                with patch(
                    "scripts.cli.tool_commands._check_pip_package", return_value=True
                ):
                    with patch(
                        "scripts.cli.tool_commands._get_installed_tools",
                        return_value=[("semgrep", "pip")],
                    ):
                        with patch("scripts.cli.tool_commands._uninstall_tools"):
                            with patch("shutil.rmtree"):
                                with patch("subprocess.run") as mock_run:
                                    mock_run.return_value = MagicMock(returncode=0)
                                    result = cmd_tools_uninstall(args)

        assert result == 0

    def test_uninstall_with_errors(self, tmp_path, monkeypatch):
        """Test uninstall with removal errors."""
        from scripts.cli.tool_commands import cmd_tools_uninstall

        jmo_dir = tmp_path / ".jmo"
        jmo_dir.mkdir()
        (jmo_dir / "cache").mkdir()

        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)

        args = argparse.Namespace(all=False, dry_run=False, yes=True)

        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                with patch(
                    "scripts.cli.tool_commands._check_pip_package", return_value=False
                ):
                    with patch("shutil.rmtree") as mock_rmtree:
                        mock_rmtree.side_effect = PermissionError("Access denied")
                        result = cmd_tools_uninstall(args)

        # Should return 1 due to error
        assert result == 1

    def test_uninstall_cancelled_by_user(self, tmp_path, monkeypatch):
        """Test uninstall cancelled by user input."""
        from scripts.cli.tool_commands import cmd_tools_uninstall

        jmo_dir = tmp_path / ".jmo"
        jmo_dir.mkdir()

        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)

        args = argparse.Namespace(all=False, dry_run=False, yes=False)

        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                with patch(
                    "scripts.cli.tool_commands._check_pip_package", return_value=False
                ):
                    with patch("builtins.input", return_value="n"):
                        result = cmd_tools_uninstall(args)

        # Should return 0 (cancelled)
        assert result == 0

    def test_uninstall_keyboard_interrupt(self, tmp_path, monkeypatch):
        """Test uninstall with keyboard interrupt."""
        from scripts.cli.tool_commands import cmd_tools_uninstall

        jmo_dir = tmp_path / ".jmo"
        jmo_dir.mkdir()

        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)

        args = argparse.Namespace(all=False, dry_run=False, yes=False)

        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                with patch(
                    "scripts.cli.tool_commands._check_pip_package", return_value=False
                ):
                    with patch("builtins.input", side_effect=KeyboardInterrupt):
                        result = cmd_tools_uninstall(args)

        # Should return 0 (cancelled)
        assert result == 0

    def test_uninstall_pip_package(self, tmp_path, monkeypatch):
        """Test uninstall with pip package removal."""
        from scripts.cli.tool_commands import cmd_tools_uninstall

        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)

        args = argparse.Namespace(all=False, dry_run=False, yes=True)

        with patch("scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x):
            with patch("builtins.print"):
                with patch(
                    "scripts.cli.tool_commands._check_pip_package", return_value=True
                ):
                    with patch("subprocess.run") as mock_run:
                        mock_run.return_value = MagicMock(returncode=0)
                        result = cmd_tools_uninstall(args)

        # Should call pip uninstall
        mock_run.assert_called()
        assert result == 0


class TestCmdToolsInstallAdditional:
    """Additional tests for cmd_tools_install function."""

    def test_install_print_script(self):
        """Test install with --print-script."""
        from scripts.cli.tool_commands import cmd_tools_install

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.is_critical = False
        mock_status.install_hint = "jmo tools install trivy"

        mock_manager = MagicMock()
        mock_manager.get_missing_tools.return_value = [mock_status]
        mock_manager.platform = "macos"

        args = argparse.Namespace(
            tools=None,
            dry_run=False,
            print_script=True,
            yes=True,
        )

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("builtins.print"):
                    result = cmd_tools_install(args)

        assert result == 0

    def test_install_no_missing_tools(self):
        """Test install when all tools are present."""
        from scripts.cli.tool_commands import cmd_tools_install

        mock_manager = MagicMock()
        mock_manager.get_missing_tools.return_value = []

        args = argparse.Namespace(
            tools=None,
            dry_run=False,
            print_script=False,
            yes=False,
        )

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("builtins.print"):
                    result = cmd_tools_install(args)

        assert result == 0


class TestCmdToolsCheckComprehensive:
    """`jmo tools check` over the scan matrix: exit code and summary lines.

    Real ToolStatus objects throughout. A MagicMock's `execution_ready` is a
    truthy Mock, so a mocked status can never reach the not-ready branches, and
    an unset `check_matrix` Mock iterates as empty - which let an earlier version
    of the outdated test below pass while checking nothing at all.
    """

    @staticmethod
    def _run(matrix, json_output=False):
        from scripts.cli.tool_commands import cmd_tools_check

        mock_manager = MagicMock()
        mock_manager.check_matrix.return_value = matrix
        mock_manager.check_tool.return_value = _status(POLICY_ENGINE)

        captured: list[str] = []
        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch(
                    "builtins.print",
                    side_effect=lambda *a, **k: captured.append(
                        " ".join(str(x) for x in a)
                    ),
                ):
                    result = cmd_tools_check(
                        argparse.Namespace(tools=None, json=json_output)
                    )

        mock_manager.check_tool.assert_called_once_with(POLICY_ENGINE)
        return result, "\n".join(captured)

    def test_check_matrix_with_missing_tools(self):
        """A missing matrix tool fails the check and is counted in the summary."""
        result, out = self._run(
            {
                "trivy": _status("trivy"),
                "semgrep": _status(
                    "semgrep", installed=False, installed_version=None, is_critical=True
                ),
            }
        )

        assert "1 tool(s) missing" in out
        assert result == 1

    def test_check_matrix_with_outdated_tools(self):
        """Outdated is a warning, not a failure: exit 0, with the notice printed."""
        result, out = self._run(
            {
                "trivy": _status(
                    "trivy",
                    installed_version="0.40.0",
                    expected_version="0.50.0",
                    is_outdated=True,
                    is_critical=True,
                )
            }
        )

        assert "1 tool(s) outdated (1 critical)" in out
        assert "jmo tools update" in out
        assert result == 0

    def test_check_matrix_json_output(self):
        """`--json` over the matrix prints parseable JSON with each tool's fields."""
        result, out = self._run(
            {
                "trivy": _status(
                    "trivy",
                    installed_version="0.50.0",
                    expected_version="0.50.0",
                    binary_path="/usr/local/bin/trivy",
                )
            },
            json_output=True,
        )

        payload = json.loads(out)
        assert payload["tools"]["trivy"]["installed_version"] == "0.50.0"
        assert payload["tools"]["trivy"]["binary_path"] == "/usr/local/bin/trivy"
        assert result == 0


class TestCmdToolsUpdateComprehensive:
    """Comprehensive tests for cmd_tools_update function."""

    def test_update_no_outdated_tools(self):
        """Test update when no tools are outdated."""
        from scripts.cli.tool_commands import cmd_tools_update

        mock_manager = MagicMock()
        mock_manager.get_outdated_tools.return_value = []
        # An unconfigured check_tool() defaults to a truthy `.installed`,
        # which would make this test fetch osv-scanner's real databases
        # (Task O2's `jmo tools update` refresh).
        mock_manager.check_tool.return_value = MagicMock(installed=False)

        args = argparse.Namespace(
            tools=None,
            dry_run=False,
            critical_only=False,
            yes=True,
        )

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("builtins.print"):
                    result = cmd_tools_update(args)

        assert result == 0

    def test_update_critical_only_no_tools(self):
        """Test update with --critical-only but no critical tools."""
        from scripts.cli.tool_commands import cmd_tools_update

        mock_manager = MagicMock()
        mock_manager.get_critical_outdated.return_value = []
        mock_manager.check_tool.return_value = MagicMock(installed=False)

        args = argparse.Namespace(
            tools=None,
            dry_run=False,
            critical_only=True,
            yes=True,
        )

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("builtins.print"):
                    result = cmd_tools_update(args)

        mock_manager.get_critical_outdated.assert_called()
        assert result == 0


class TestCmdToolsDebugComprehensive:
    """Comprehensive tests for cmd_tools_debug function."""

    def test_debug_no_tool_specified(self):
        """Test debug when no tool is specified."""
        from scripts.cli.tool_commands import cmd_tools_debug

        args = argparse.Namespace(
            tools=[],  # Empty list
        )

        with patch("builtins.print"):
            result = cmd_tools_debug(args)

        # Should return 1 (usage error)
        assert result == 1

    def test_debug_tool_found_with_version(self, capsys):
        """Test debug when tool is found and version detected.

        Patches `ToolManager._find_binary` on the class, not the
        `scripts.cli.tool_commands.ToolManager` module attribute. The attribute
        patch is INERT here: `cmd_tools_debug` does its own
        `from scripts.cli.tool_manager import ToolManager` inside the function
        body, so it never reads the module attribute the patch replaced, and
        the real resolver ran (#1021). The assertion is on OUTPUT, because the
        return code is 0 down every one of these paths.
        """
        from scripts.cli.tool_commands import cmd_tools_debug
        from scripts.cli.tool_manager import ToolManager

        args = argparse.Namespace(tools=["trivy"])

        with patch.object(
            ToolManager, "_find_binary", return_value="/usr/local/bin/trivy"
        ):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    mock_run.return_value = MagicMock(
                        returncode=0, stdout="Version: 0.50.0", stderr=""
                    )
                    result = cmd_tools_debug(args)

        out = capsys.readouterr().out
        assert result == 0
        assert "Binary path: /usr/local/bin/trivy" in out
        assert "NOT FOUND" not in out, "took the not-found path while claiming found"
        assert "Version: 0.50.0" in out

    def test_debug_tool_version_timeout(self, capsys):
        """Test debug when version command times out."""
        import subprocess

        from scripts.cli.tool_commands import cmd_tools_debug
        from scripts.cli.tool_manager import ToolManager

        args = argparse.Namespace(tools=["trivy"])

        with patch.object(
            ToolManager, "_find_binary", return_value="/usr/local/bin/trivy"
        ):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    mock_run.side_effect = subprocess.TimeoutExpired("cmd", 10)
                    result = cmd_tools_debug(args)

        out = capsys.readouterr().out
        assert result == 0
        assert "NOT FOUND" not in out, "took the not-found path while claiming found"
        assert "TIMEOUT" in out.upper(), "the timeout branch never reported itself"

    def test_debug_tool_binary_not_found(self, capsys):
        """Test debug when the binary cannot be resolved at all.

        Regression for #1021. This test used to patch
        `scripts.cli.tool_commands.ToolManager` and set `binary_path = None` on
        a mock whose `check_tool` `cmd_tools_debug` never calls. Both were
        inert, so the command resolved and probed the REAL trivy -- the spawn
        recorder caught `['C:\\\\Users\\\\...\\\\trivy.exe', '--version']` -- and
        the single `result == 0` assertion passed either way. On a machine
        without trivy it exercised the not-found path; on one with trivy, the
        found path. Nothing declared which.

        `NOT FOUND` is the discriminator: it is printed only on the branch this
        test is named for, and that branch `continue`s before any spawn.
        """
        from scripts.cli.tool_commands import cmd_tools_debug
        from scripts.cli.tool_manager import ToolManager

        args = argparse.Namespace(tools=["trivy"])

        with patch.object(ToolManager, "_find_binary", return_value=None):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                result = cmd_tools_debug(args)

        out = capsys.readouterr().out
        assert result == 0
        assert "Binary path: NOT FOUND" in out
        assert "could not be found in PATH" in out
        assert "--- Running version command ---" not in out, (
            "the not-found branch must `continue` before the version probe; "
            "reaching it means a real binary was resolved"
        )

    def test_debug_tool_permission_error(self, capsys):
        """Test debug when permission error executing binary."""
        from scripts.cli.tool_commands import cmd_tools_debug
        from scripts.cli.tool_manager import ToolManager

        # cmd_tools_debug makes TWO subprocess calls: `file` on the binary,
        # then the version command.
        mock_file_result = MagicMock(returncode=0, stdout="executable")

        args = argparse.Namespace(tools=["trivy"])

        with patch.object(
            ToolManager, "_find_binary", return_value="/usr/local/bin/trivy"
        ):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    mock_run.side_effect = [
                        mock_file_result,
                        PermissionError("Access denied"),
                    ]
                    result = cmd_tools_debug(args)

        out = capsys.readouterr().out
        assert result == 0
        assert "NOT FOUND" not in out, "took the not-found path while claiming found"
        assert "PERMISSION" in out.upper(), (
            "the permission branch never reported itself"
        )


class TestCmdToolsUpdateWithInstaller:
    """Tests for cmd_tools_update with actual installer logic."""

    @pytest.mark.usefixtures("attended")
    def test_update_cancelled_by_user(self):
        """Test update cancelled via user input."""
        from scripts.cli.tool_commands import cmd_tools_update

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = True
        mock_status.installed_version = "0.40.0"
        mock_status.expected_version = "0.50.0"
        mock_status.is_outdated = True
        mock_status.is_critical = False

        mock_manager = MagicMock()
        mock_manager.get_outdated_tools.return_value = [mock_status]

        args = argparse.Namespace(
            tools=None,
            dry_run=False,
            critical_only=False,
            yes=False,
        )

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("builtins.print"):
                    with patch("builtins.input", return_value="n"):
                        with patch("sys.stdin") as mock_stdin:
                            mock_stdin.isatty.return_value = True
                            result = cmd_tools_update(args)

        # Should return 0 (cancelled)
        assert result == 0

    def test_update_specific_tool_not_installed(self):
        """Test update specific tool that isn't installed."""
        from scripts.cli.tool_commands import cmd_tools_update

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = False

        mock_manager = MagicMock()
        mock_manager.check_tool.return_value = mock_status

        args = argparse.Namespace(
            tools=["trivy"],
            dry_run=False,
            critical_only=False,
            yes=True,
        )

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("builtins.print"):
                    result = cmd_tools_update(args)

        assert result == 0

    def test_update_specific_tool_already_up_to_date(self):
        """Test update specific tool that's already current."""
        from scripts.cli.tool_commands import cmd_tools_update

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = True
        mock_status.installed_version = "0.50.0"
        mock_status.is_outdated = False

        mock_manager = MagicMock()
        # Distinct from the osv-scanner check cmd_tools_update also makes
        # (Task O2): a blanket return_value would answer that check with this
        # same "installed" trivy mock and trigger a real database fetch.
        mock_manager.check_tool.side_effect = lambda name: (
            mock_status if name == "trivy" else MagicMock(installed=False)
        )

        args = argparse.Namespace(
            tools=["trivy"],
            dry_run=False,
            critical_only=False,
            yes=True,
        )

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("builtins.print"):
                    result = cmd_tools_update(args)

        assert result == 0


# ========== Category: cmd_tools_debug Subprocess Execution ==========


class TestCmdToolsDebugSubprocessExecution:
    """Test cmd_tools_debug subprocess execution paths."""

    def test_debug_binary_found_with_file_command(self, capsys):
        """Test debug when binary is found and file command succeeds."""
        from scripts.cli.tool_commands import cmd_tools_debug

        mock_manager = MagicMock()
        mock_manager._find_binary.return_value = "/usr/bin/trivy"
        mock_manager._get_clean_env.return_value = {}

        mock_file_result = MagicMock()
        mock_file_result.returncode = 0
        mock_file_result.stdout = "/usr/bin/trivy: ELF 64-bit LSB executable"

        mock_version_result = MagicMock()
        mock_version_result.returncode = 0
        mock_version_result.stdout = "Version: 0.50.0"
        mock_version_result.stderr = ""

        args = MagicMock()
        args.tools = ["trivy"]

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    mock_run.side_effect = [mock_file_result, mock_version_result]
                    result = cmd_tools_debug(args)

        assert result == 0

    def test_debug_file_command_not_found(self, capsys):
        """Test debug when file command is not available."""
        from scripts.cli.tool_commands import cmd_tools_debug

        mock_manager = MagicMock()
        mock_manager._find_binary.return_value = "/usr/bin/trivy"
        mock_manager._get_clean_env.return_value = {}

        mock_version_result = MagicMock()
        mock_version_result.returncode = 0
        mock_version_result.stdout = "Version: 0.50.0"
        mock_version_result.stderr = ""

        args = MagicMock()
        args.tools = ["trivy"]

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    # First call (file command) raises FileNotFoundError
                    mock_run.side_effect = [FileNotFoundError(), mock_version_result]
                    result = cmd_tools_debug(args)

        assert result == 0

    def test_debug_file_command_timeout(self, capsys):
        """Test debug when file command times out."""
        import subprocess

        from scripts.cli.tool_commands import cmd_tools_debug

        mock_manager = MagicMock()
        mock_manager._find_binary.return_value = "/usr/bin/trivy"
        mock_manager._get_clean_env.return_value = {}

        mock_version_result = MagicMock()
        mock_version_result.returncode = 0
        mock_version_result.stdout = "Version: 0.50.0"
        mock_version_result.stderr = ""

        args = MagicMock()
        args.tools = ["trivy"]

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    # First call times out
                    mock_run.side_effect = [
                        subprocess.TimeoutExpired("file", 5),
                        mock_version_result,
                    ]
                    result = cmd_tools_debug(args)

        assert result == 0

    def test_debug_version_command_timeout(self, capsys):
        """Test debug when version command times out."""
        import subprocess

        from scripts.cli.tool_commands import cmd_tools_debug

        mock_manager = MagicMock()
        mock_manager._find_binary.return_value = "/usr/bin/trivy"
        mock_manager._get_clean_env.return_value = {}

        mock_file_result = MagicMock()
        mock_file_result.returncode = 0
        mock_file_result.stdout = "ELF executable"

        args = MagicMock()
        args.tools = ["trivy"]

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    mock_run.side_effect = [
                        mock_file_result,
                        subprocess.TimeoutExpired("trivy", 10),
                    ]
                    result = cmd_tools_debug(args)

        assert result == 0

    def test_debug_version_command_permission_error(self, capsys):
        """Test debug when version command has permission error."""
        from scripts.cli.tool_commands import cmd_tools_debug

        mock_manager = MagicMock()
        mock_manager._find_binary.return_value = "/usr/bin/trivy"
        mock_manager._get_clean_env.return_value = {}

        mock_file_result = MagicMock()
        mock_file_result.returncode = 0
        mock_file_result.stdout = "ELF executable"

        args = MagicMock()
        args.tools = ["trivy"]

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    mock_run.side_effect = [mock_file_result, PermissionError()]
                    result = cmd_tools_debug(args)

        assert result == 0

    def test_debug_version_command_generic_error(self, capsys):
        """Test debug when version command raises generic exception."""
        from scripts.cli.tool_commands import cmd_tools_debug

        mock_manager = MagicMock()
        mock_manager._find_binary.return_value = "/usr/bin/trivy"
        mock_manager._get_clean_env.return_value = {}

        mock_file_result = MagicMock()
        mock_file_result.returncode = 0
        mock_file_result.stdout = "ELF executable"

        args = MagicMock()
        args.tools = ["trivy"]

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    mock_run.side_effect = [
                        mock_file_result,
                        RuntimeError("Unknown error"),
                    ]
                    result = cmd_tools_debug(args)

        assert result == 0

    def test_debug_version_no_pattern_match(self, capsys):
        """Test debug when version output doesn't match pattern."""
        from scripts.cli.tool_commands import cmd_tools_debug

        mock_manager = MagicMock()
        mock_manager._find_binary.return_value = "/usr/bin/trivy"
        mock_manager._get_clean_env.return_value = {}

        mock_file_result = MagicMock()
        mock_file_result.returncode = 0
        mock_file_result.stdout = "ELF executable"

        mock_version_result = MagicMock()
        mock_version_result.returncode = 0
        mock_version_result.stdout = "no version here"
        mock_version_result.stderr = ""

        args = MagicMock()
        args.tools = ["trivy"]

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    mock_run.side_effect = [mock_file_result, mock_version_result]
                    result = cmd_tools_debug(args)

        assert result == 0

    def test_debug_version_empty_output(self, capsys):
        """Test debug when version command returns empty output."""
        from scripts.cli.tool_commands import cmd_tools_debug

        mock_manager = MagicMock()
        mock_manager._find_binary.return_value = "/usr/bin/trivy"
        mock_manager._get_clean_env.return_value = {}

        mock_file_result = MagicMock()
        mock_file_result.returncode = 0
        mock_file_result.stdout = "ELF executable"

        mock_version_result = MagicMock()
        mock_version_result.returncode = 0
        mock_version_result.stdout = ""
        mock_version_result.stderr = ""

        args = MagicMock()
        args.tools = ["trivy"]

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    mock_run.side_effect = [mock_file_result, mock_version_result]
                    result = cmd_tools_debug(args)

        assert result == 0

    def test_debug_with_known_version_command(self, capsys):
        """Test debug for tool with known VERSION_COMMANDS entry."""
        from scripts.cli.tool_commands import cmd_tools_debug

        # Use 'semgrep' which is known to be in VERSION_COMMANDS
        tool_name = "semgrep"

        mock_manager = MagicMock()
        mock_manager._find_binary.return_value = f"/usr/bin/{tool_name}"
        mock_manager._get_clean_env.return_value = {}

        mock_file_result = MagicMock()
        mock_file_result.returncode = 0
        mock_file_result.stdout = "executable"

        mock_version_result = MagicMock()
        mock_version_result.returncode = 0
        mock_version_result.stdout = "semgrep 1.0.0"
        mock_version_result.stderr = ""

        args = MagicMock()
        args.tools = [tool_name]

        with patch("scripts.cli.tool_manager.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("subprocess.run") as mock_run:
                    mock_run.side_effect = [mock_file_result, mock_version_result]
                    result = cmd_tools_debug(args)

        assert result == 0


# ========== Category: cmd_tools_install Interactive and Execution ==========


class TestCmdToolsInstallInteractive:
    """Test cmd_tools_install interactive confirmation paths."""

    @pytest.mark.usefixtures("attended")
    def test_install_interactive_cancelled(self, capsys, monkeypatch):
        """Test install cancelled via interactive confirmation."""
        from scripts.cli.tool_commands import cmd_tools_install

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = False
        mock_status.is_critical = False

        mock_manager = MagicMock()
        mock_manager.get_missing_tools.return_value = [mock_status]
        mock_manager.platform = "linux"

        args = MagicMock()
        args.tools = None
        args.print_script = False
        args.dry_run = False
        args.yes = False

        # Simulate user typing "n"
        monkeypatch.setattr("builtins.input", lambda _: "n")

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("sys.stdin") as mock_stdin:
                    mock_stdin.isatty.return_value = True
                    result = cmd_tools_install(args)

        assert result == 0
        captured = capsys.readouterr()
        assert "cancelled" in captured.out.lower()

    def test_install_specific_tools_some_installed(self, capsys):
        """Test install specific tools where some are already installed."""
        from scripts.cli.tool_commands import cmd_tools_install

        installed_status = MagicMock()
        installed_status.name = "trivy"
        installed_status.installed = True
        installed_status.installed_version = "0.50.0"

        missing_status = MagicMock()
        missing_status.name = "opengrep"
        missing_status.installed = False
        missing_status.is_critical = False

        mock_manager = MagicMock()
        mock_manager.check_tool.side_effect = lambda t: (
            installed_status if t == "trivy" else missing_status
        )
        mock_manager.platform = "linux"

        args = MagicMock()
        args.tools = ["trivy", "opengrep"]
        args.print_script = False
        args.dry_run = True
        args.yes = True

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                result = cmd_tools_install(args)

        assert result == 0
        captured = capsys.readouterr()
        assert "already installed" in captured.out

    def test_install_executes_installer_for_the_matrix_and_policy_engine(self, capsys):
        """A bare `jmo tools install` asks for every scanner plus the policy
        engine, and installs what is missing in parallel.

        opa is in the request because policy evaluation is on by default
        (`jmo.yml policy.auto_evaluate`); a default install without it would
        leave that step nothing to run.
        """
        from scripts.cli.tool_commands import cmd_tools_install

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = False
        mock_status.is_critical = True
        mock_status.install_hint = "jmo tools install trivy"

        mock_manager = MagicMock()
        mock_manager.get_missing_tools.return_value = [mock_status]
        mock_manager.platform = "macos"

        mock_progress = MagicMock()
        mock_progress.failed = 0
        mock_progress.successful = 1

        mock_installer = MagicMock()
        mock_installer.install_tools_parallel.return_value = mock_progress

        # A Namespace, not a MagicMock: a Mock's `sequential` is truthy, which
        # would route this into the sequential branch.
        args = argparse.Namespace(
            tools=None,
            print_script=False,
            dry_run=False,
            yes=True,
            sequential=False,
            jobs=4,
        )

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch(
                    "scripts.cli.tool_installer.ToolInstaller",
                    return_value=mock_installer,
                ):
                    with patch("scripts.cli.tool_installer.print_install_progress"):
                        result = cmd_tools_install(args)

        assert result == 0
        mock_manager.get_missing_tools.assert_called_once_with(
            [*TOOL_MATRIX, POLICY_ENGINE]
        )
        mock_installer.install_tools_parallel.assert_called_once()
        assert mock_installer.install_tools_parallel.call_args.args[0] == ["trivy"]

    def test_install_executes_installer_for_specific_tools(self, capsys):
        """Test install executes ToolInstaller for specific tools."""
        from scripts.cli.tool_commands import cmd_tools_install

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = False
        mock_status.is_critical = False

        mock_manager = MagicMock()
        mock_manager.check_tool.return_value = mock_status
        mock_manager.platform = "linux"

        mock_result = MagicMock()
        mock_result.success = True

        mock_installer = MagicMock()
        mock_installer.install_tool.return_value = mock_result

        mock_progress_cls = MagicMock()
        mock_progress_instance = MagicMock()
        mock_progress_instance.failed = 0
        mock_progress_instance.successful = 1
        mock_progress_cls.return_value = mock_progress_instance

        args = MagicMock()
        args.tools = ["trivy"]
        args.print_script = False
        args.dry_run = False
        args.yes = True

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch(
                    "scripts.cli.tool_installer.ToolInstaller",
                    return_value=mock_installer,
                ):
                    with patch(
                        "scripts.cli.tool_installer.InstallProgress",
                        mock_progress_cls,
                    ):
                        with patch("scripts.cli.tool_installer.print_install_progress"):
                            result = cmd_tools_install(args)

        assert result == 0
        mock_installer.install_tool.assert_called_once_with("trivy", force=True)

    def test_install_with_failures_returns_error(self, capsys):
        """Test install returns 1 when some tools fail."""
        from scripts.cli.tool_commands import cmd_tools_install

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = False
        mock_status.is_critical = False

        mock_manager = MagicMock()
        mock_manager.get_missing_tools.return_value = [mock_status]
        mock_manager.platform = "linux"

        mock_progress = MagicMock()
        mock_progress.failed = 1
        mock_progress.successful = 0

        mock_installer = MagicMock()
        mock_installer.install_tools_parallel.return_value = mock_progress

        args = argparse.Namespace(
            tools=None,
            print_script=False,
            dry_run=False,
            yes=True,
            sequential=False,
            jobs=4,
        )

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch(
                    "scripts.cli.tool_installer.ToolInstaller",
                    return_value=mock_installer,
                ):
                    with patch("scripts.cli.tool_installer.print_install_progress"):
                        result = cmd_tools_install(args)

        mock_installer.install_tools_parallel.assert_called_once()
        assert result == 1


# ========== Category: cmd_tools_update Interactive and Execution ==========


class TestCmdToolsUpdateInteractive:
    """Test cmd_tools_update interactive confirmation paths."""

    @pytest.mark.usefixtures("attended")
    def test_update_interactive_cancelled(self, capsys, monkeypatch):
        """Test update cancelled via interactive confirmation."""
        from scripts.cli.tool_commands import cmd_tools_update

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = True
        mock_status.installed_version = "0.49.0"
        mock_status.is_outdated = True
        mock_status.required_version = "0.50.0"
        mock_status.expected_version = "0.50.0"  # Needed for f-string formatting
        mock_status.is_critical = False

        mock_manager = MagicMock()
        mock_manager.get_outdated_tools.return_value = [mock_status]
        mock_manager.platform = "linux"

        args = MagicMock()
        args.tools = None
        args.dry_run = False
        args.critical_only = False
        args.yes = False

        # Simulate user typing "n"
        monkeypatch.setattr("builtins.input", lambda _: "n")

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch("sys.stdin") as mock_stdin:
                    mock_stdin.isatty.return_value = True
                    result = cmd_tools_update(args)

        assert result == 0
        captured = capsys.readouterr()
        assert "cancelled" in captured.out.lower()

    def test_update_executes_installer(self, capsys):
        """Test update executes ToolInstaller for outdated tools."""
        from scripts.cli.tool_commands import cmd_tools_update

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = True
        mock_status.installed_version = "0.49.0"
        mock_status.is_outdated = True
        mock_status.required_version = "0.50.0"
        mock_status.expected_version = "0.50.0"  # Needed for f-string formatting
        mock_status.is_critical = False

        mock_manager = MagicMock()
        mock_manager.get_outdated_tools.return_value = [mock_status]
        # An unconfigured check_tool() defaults to a truthy `.installed`,
        # which would make this test fetch osv-scanner's real databases
        # (Task O2's `jmo tools update` refresh).
        mock_manager.check_tool.return_value = MagicMock(installed=False)

        mock_result = MagicMock()
        mock_result.success = True

        mock_installer = MagicMock()
        mock_installer.install_tool.return_value = mock_result

        mock_progress_cls = MagicMock()
        mock_progress_instance = MagicMock()
        mock_progress_instance.failed = 0
        mock_progress_instance.successful = 1
        mock_progress_cls.return_value = mock_progress_instance

        args = MagicMock()
        args.tools = None
        args.dry_run = False
        args.critical_only = False
        args.yes = True

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch(
                    "scripts.cli.tool_installer.ToolInstaller",
                    return_value=mock_installer,
                ):
                    with patch(
                        "scripts.cli.tool_installer.InstallProgress",
                        mock_progress_cls,
                    ):
                        with patch("scripts.cli.tool_installer.print_install_progress"):
                            result = cmd_tools_update(args)

        assert result == 0
        mock_installer.install_tool.assert_called_once_with("trivy", force=True)

    def test_update_with_failures_returns_error(self, capsys):
        """Test update returns 1 when some tools fail."""
        from scripts.cli.tool_commands import cmd_tools_update

        mock_status = MagicMock()
        mock_status.name = "trivy"
        mock_status.installed = True
        mock_status.installed_version = "0.49.0"
        mock_status.is_outdated = True
        mock_status.required_version = "0.50.0"
        mock_status.expected_version = "0.50.0"  # Needed for f-string formatting
        mock_status.is_critical = False

        mock_manager = MagicMock()
        mock_manager.get_outdated_tools.return_value = [mock_status]
        # See test_update_executes_installer above.
        mock_manager.check_tool.return_value = MagicMock(installed=False)

        mock_result = MagicMock()
        mock_result.success = False

        mock_installer = MagicMock()
        mock_installer.install_tool.return_value = mock_result

        mock_progress_cls = MagicMock()
        mock_progress_instance = MagicMock()
        mock_progress_instance.failed = 1
        mock_progress_instance.successful = 0
        mock_progress_cls.return_value = mock_progress_instance

        args = MagicMock()
        args.tools = None
        args.dry_run = False
        args.critical_only = False
        args.yes = True

        with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
            with patch(
                "scripts.cli.tool_commands.colorize", side_effect=lambda x, _: x
            ):
                with patch(
                    "scripts.cli.tool_installer.ToolInstaller",
                    return_value=mock_installer,
                ):
                    with patch(
                        "scripts.cli.tool_installer.InstallProgress",
                        mock_progress_cls,
                    ):
                        with patch("scripts.cli.tool_installer.print_install_progress"):
                            result = cmd_tools_update(args)

        assert result == 1


# ========== osv-scanner's offline database refresh (Task O2, decision 6) ====


class TestCmdToolsUpdateOsvDatabaseRefresh:
    """`jmo tools update` refreshes osv-scanner's offline databases even when
    the binary itself is already current (decision 6), but never twice in one
    run and never for a targeted update of a different tool.
    """

    @staticmethod
    def _manager(outdated, osv_installed: bool):
        mock_manager = MagicMock()
        mock_manager.get_outdated_tools.return_value = outdated
        mock_manager.get_critical_outdated.return_value = outdated
        mock_manager.check_tool.return_value = MagicMock(installed=osv_installed)
        return mock_manager

    def test_bare_update_with_nothing_outdated_still_refreshes_when_installed(self):
        from scripts.cli.tool_commands import cmd_tools_update

        mock_manager = self._manager(outdated=[], osv_installed=True)
        args = argparse.Namespace(tools=None, critical_only=False, yes=True)
        refresh = MagicMock()

        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
            patch("scripts.cli.tool_commands._refresh_osv_databases", refresh),
            patch("builtins.print"),
        ):
            result = cmd_tools_update(args)

        refresh.assert_called_once_with()
        assert result == 0

    def test_bare_update_skips_the_refresh_when_osv_scanner_is_not_installed(self):
        from scripts.cli.tool_commands import cmd_tools_update

        mock_manager = self._manager(outdated=[], osv_installed=False)
        args = argparse.Namespace(tools=None, critical_only=False, yes=True)
        refresh = MagicMock()

        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
            patch("scripts.cli.tool_commands._refresh_osv_databases", refresh),
            patch("builtins.print"),
        ):
            cmd_tools_update(args)

        refresh.assert_not_called()

    def test_a_targeted_update_of_another_tool_never_asks_about_osv_scanner(self):
        """`not tools_arg` short-circuits before `check_tool("osv-scanner")`
        even runs -- a targeted update leaves osv-scanner alone entirely,
        same as it leaves every other unnamed tool alone."""
        from scripts.cli.tool_commands import cmd_tools_update

        trivy = MagicMock(name="trivy")
        trivy.name = "trivy"
        trivy.installed = True
        trivy.is_outdated = False
        mock_manager = MagicMock()
        mock_manager.check_tool.return_value = trivy
        refresh = MagicMock()

        args = argparse.Namespace(
            tools=["trivy"], critical_only=False, yes=True, dry_run=False
        )

        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
            patch("scripts.cli.tool_commands._refresh_osv_databases", refresh),
            patch("builtins.print"),
        ):
            cmd_tools_update(args)

        refresh.assert_not_called()
        mock_manager.check_tool.assert_called_once_with("trivy")

    def test_reinstalling_osv_scanner_itself_does_not_double_fetch(self):
        """When osv-scanner is the outdated tool being reinstalled,
        `ToolInstaller._post_install` already refreshes its databases;
        `cmd_tools_update`'s own explicit refresh must not run too."""
        from scripts.cli.installers.models import InstallResult
        from scripts.cli.tool_commands import cmd_tools_update

        osv_status = MagicMock()
        osv_status.name = "osv-scanner"
        osv_status.installed = True
        osv_status.installed_version = "2.5.1"
        osv_status.expected_version = "2.6.0"
        osv_status.is_outdated = True
        osv_status.is_critical = False

        mock_manager = self._manager(outdated=[osv_status], osv_installed=True)
        mock_installer = MagicMock()
        mock_installer.install_tool.return_value = InstallResult(
            tool_name="osv-scanner",
            success=True,
            method="binary",
            version_installed="2.6.0",
        )
        refresh = MagicMock()

        args = argparse.Namespace(tools=None, critical_only=False, yes=True)

        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
            patch("scripts.cli.tool_commands._refresh_osv_databases", refresh),
            patch(
                "scripts.cli.tool_installer.ToolInstaller",
                return_value=mock_installer,
            ),
            patch("builtins.print"),
        ):
            result = cmd_tools_update(args)

        refresh.assert_not_called()
        assert result == 0

    def test_reinstalling_a_different_outdated_tool_still_refreshes_osv(self):
        """The bare-update refresh survives the install loop: it fires after
        it, not only on the early "nothing outdated" return."""
        from scripts.cli.installers.models import InstallResult
        from scripts.cli.tool_commands import cmd_tools_update

        trivy_status = MagicMock()
        trivy_status.name = "trivy"
        trivy_status.installed = True
        trivy_status.installed_version = "0.40.0"
        trivy_status.expected_version = "0.50.0"
        trivy_status.is_outdated = True
        trivy_status.is_critical = False

        mock_manager = self._manager(outdated=[trivy_status], osv_installed=True)
        mock_installer = MagicMock()
        mock_installer.install_tool.return_value = InstallResult(
            tool_name="trivy", success=True, method="binary", version_installed="0.50.0"
        )
        refresh = MagicMock()

        args = argparse.Namespace(tools=None, critical_only=False, yes=True)

        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
            patch("scripts.cli.tool_commands._refresh_osv_databases", refresh),
            patch(
                "scripts.cli.tool_installer.ToolInstaller",
                return_value=mock_installer,
            ),
            patch("builtins.print"),
        ):
            result = cmd_tools_update(args)

        refresh.assert_called_once_with()
        assert result == 0

    def test_naming_osv_scanner_refreshes_its_databases_when_the_binary_is_current(
        self,
    ):
        """`jmo tools update osv-scanner` is what a user types after a scan
        row said "no offline database for npm ...: run `jmo tools update`".
        With the binary already current it used to print "already up to
        date" and fetch nothing."""
        from scripts.cli.tool_commands import cmd_tools_update

        osv_status = MagicMock()
        osv_status.installed = True
        osv_status.is_outdated = False
        osv_status.installed_version = "2.6.0"
        mock_manager = MagicMock()
        mock_manager.check_tool.return_value = osv_status
        refresh = MagicMock(return_value=True)

        args = argparse.Namespace(
            tools=["osv-scanner"], critical_only=False, yes=True, dry_run=False
        )

        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
            patch("scripts.cli.tool_commands._refresh_osv_databases", refresh),
            patch("builtins.print"),
        ):
            result = cmd_tools_update(args)

        refresh.assert_called_once_with()
        assert result == 0

    @staticmethod
    def _failed_fetch():
        from scripts.core.osv_database import FetchResult

        return [
            FetchResult("npm", True, "fetched"),
            FetchResult(
                "PyPI",
                False,
                "filesystem error: [Errno 13] Permission denied: "
                "'/home/jmo/.jmo/osv-db'",
            ),
        ]

    def test_a_failed_refresh_with_nothing_outdated_exits_1_without_the_all_clear(
        self, capsys
    ):
        """When nothing is outdated the refresh is the command's only work,
        so its failure is the command's failure: a script, a CI step or the
        Docker one-time setup must be able to see it from the exit code."""
        from scripts.cli.tool_commands import cmd_tools_update

        mock_manager = self._manager(outdated=[], osv_installed=True)
        args = argparse.Namespace(tools=None, critical_only=False, yes=True)

        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
            patch(
                "scripts.core.osv_database.fetch_all",
                return_value=self._failed_fetch(),
            ),
        ):
            result = cmd_tools_update(args)

        out = capsys.readouterr().out
        assert result == 1
        assert "All tools are up to date!" not in out
        assert "1/2 refreshed, 1 failed" in out
        assert "PyPI: filesystem error" in out

    def test_a_successful_refresh_with_nothing_outdated_still_gives_the_all_clear(
        self, capsys
    ):
        from scripts.cli.tool_commands import cmd_tools_update
        from scripts.core.osv_database import FetchResult

        mock_manager = self._manager(outdated=[], osv_installed=True)
        args = argparse.Namespace(tools=None, critical_only=False, yes=True)

        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
            patch(
                "scripts.core.osv_database.fetch_all",
                return_value=[FetchResult("npm", True, "fetched")],
            ),
        ):
            result = cmd_tools_update(args)

        out = capsys.readouterr().out
        assert result == 0
        assert "All tools are up to date!" in out

    def test_a_failed_refresh_after_a_successful_tool_update_exits_1(self, capsys):
        """The rc is aggregate: every tool updating does not cover a
        database refresh that failed, and the green all-clear must not
        print."""
        from scripts.cli.installers.models import InstallResult
        from scripts.cli.tool_commands import cmd_tools_update

        trivy_status = MagicMock()
        trivy_status.name = "trivy"
        trivy_status.installed = True
        trivy_status.installed_version = "0.40.0"
        trivy_status.expected_version = "0.50.0"
        trivy_status.is_outdated = True
        trivy_status.is_critical = False

        mock_manager = self._manager(outdated=[trivy_status], osv_installed=True)
        mock_installer = MagicMock()
        mock_installer.install_tool.return_value = InstallResult(
            tool_name="trivy", success=True, method="binary", version_installed="0.50.0"
        )

        args = argparse.Namespace(tools=None, critical_only=False, yes=True)

        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
            patch(
                "scripts.core.osv_database.fetch_all",
                return_value=self._failed_fetch(),
            ),
            patch(
                "scripts.cli.tool_installer.ToolInstaller",
                return_value=mock_installer,
            ),
        ):
            result = cmd_tools_update(args)

        out = capsys.readouterr().out
        assert result == 1
        assert "updated successfully!" not in out
        assert "1/2 refreshed, 1 failed" in out
        assert "PyPI: filesystem error" in out


def test_refresh_osv_databases_prints_a_summary_and_names_each_failure(capsys):
    from scripts.cli.tool_commands import _refresh_osv_databases
    from scripts.core.osv_database import FetchResult

    results = [
        FetchResult("npm", True, "fetched"),
        FetchResult("CRAN", False, "download failed: 503 Service Unavailable"),
    ]

    with patch("scripts.core.osv_database.fetch_all", return_value=results):
        all_ok = _refresh_osv_databases()

    out = capsys.readouterr().out
    assert all_ok is False
    assert "1/2 refreshed, 1 failed" in out
    assert "CRAN" in out
    assert "download failed: 503 Service Unavailable" in out
    assert "jmo tools update" in out


def test_refresh_osv_databases_prints_a_clean_summary_when_everything_succeeds(
    capsys,
):
    from scripts.cli.tool_commands import _refresh_osv_databases
    from scripts.core.osv_database import FetchResult

    results = [
        FetchResult("npm", True, "fetched"),
        FetchResult("PyPI", True, "fetched"),
    ]

    with patch("scripts.core.osv_database.fetch_all", return_value=results):
        all_ok = _refresh_osv_databases()

    out = capsys.readouterr().out
    assert all_ok is True
    assert "2/2 refreshed" in out
    assert "failed" not in out


# ========== Category: cmd_tools_uninstall Tool Types ==========


class TestCmdToolsUninstallToolTypes:
    """`jmo tools uninstall`'s listing, exercised against a real tree.

    These four used to patch `scripts.cli.tool_commands.Path` and assert only
    the return code. **The patch never applied.** `cmd_tools_uninstall` carried
    its own `from pathlib import Path`, which makes `Path` a *local* of the
    function (`"Path" in cmd_tools_uninstall.__code__.co_varnames` is True), so
    the module attribute the patch replaced was never read.

    They passed in CI for the wrong reason: a runner has no `~/.jmo`, so
    `jmo_dir.exists()` was False and the loop under test never ran. On a machine
    that has actually run `jmo tools install`, they walked the real 165,419-file
    tree and tripped `--timeout=60` - and pytest-timeout's `thread` method kills
    the session on Windows, so they took the other 2,153 `tests/cli` tests with
    them (#1207).

    The redundant local import is gone and these now point `Path.home()` at
    `tmp_path` and assert on what is printed.
    """

    @staticmethod
    def _home(tmp_path, monkeypatch):
        """Point `Path.home()` at `tmp_path` and keep the pip probe off the wire."""
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setattr(
            "scripts.cli.tool_commands._check_pip_package", lambda _pkg: False
        )

    @staticmethod
    def _args(**kw):
        args = argparse.Namespace(all=False, dry_run=True, yes=True)
        for k, v in kw.items():
            setattr(args, k, v)
        return args

    def test_a_directory_is_listed_without_a_size_and_a_file_with_one(
        self, capsys, tmp_path, monkeypatch
    ):
        """The size is what cost 89 s, and only for directories.

        A file's size is one `stat()` and exact, so it stays. A directory's
        meant `rglob("*")` over everything beneath it.
        """
        jmo = tmp_path / ".jmo"
        (jmo / "tools").mkdir(parents=True)
        (jmo / "tools" / "vendored.py").write_text("x" * 100)
        (jmo / "config.yml").write_text("a: 1")
        self._home(tmp_path, monkeypatch)

        assert cmd_tools_uninstall(self._args()) == 0

        out = capsys.readouterr().out
        assert "  - tools/" in out, out
        assert "  - config.yml (4 B)" in out, out
        # The directory's own contents must not be summed into a size.
        assert "tools/ (" not in out, out

    def test_the_listing_never_walks_into_a_directory(
        self, capsys, tmp_path, monkeypatch
    ):
        """Make recursion fatal rather than timing it.

        Asserting on wall-clock would be a benchmark, and a benchmark taken on
        one machine is the mistake #1120 was about - it would pass on a CI
        runner with an empty `~/.jmo` no matter what the code did. This asserts
        the *mechanism*: if the listing ever recurses again, `rglob` raises and
        this fails in milliseconds, on any machine.
        """
        jmo = tmp_path / ".jmo"
        (jmo / "tools" / "venvs" / "checkov").mkdir(parents=True)
        (jmo / "tools" / "venvs" / "checkov" / "pkg.py").write_text("x")
        self._home(tmp_path, monkeypatch)

        def _no_recursion(*_a, **_k):
            raise AssertionError(
                "the uninstall listing must not walk directory contents (#1207)"
            )

        monkeypatch.setattr(Path, "rglob", _no_recursion)

        assert cmd_tools_uninstall(self._args()) == 0
        assert "  - tools/" in capsys.readouterr().out

    def test_uninstall_all_groups_installed_tools_by_install_method(
        self, capsys, tmp_path, monkeypatch
    ):
        """--all lists what would go, grouped by how it was installed."""
        (tmp_path / ".jmo").mkdir()
        self._home(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "scripts.cli.tool_commands._get_installed_tools",
            lambda: [
                ("trivy", "binary"),
                ("semgrep", "pip"),
                ("trufflehog", "binary"),
                ("checkov", "pip"),
            ],
        )

        assert cmd_tools_uninstall(self._args(all=True)) == 0

        out = capsys.readouterr().out
        assert "binary: trivy, trufflehog" in out, out
        assert "pip: semgrep, checkov" in out, out

    def test_the_function_does_not_shadow_the_module_level_Path(self):
        """A local `from pathlib import Path` silently disables patching.

        This is not style. `cmd_tools_uninstall` used to re-import `Path`
        inside its own body, which makes `Path` a *local* of the function, so
        `patch("scripts.cli.tool_commands.Path")` replaced a module attribute
        the function never read. Four tests in this class were written against
        that patch and asserted only a return code, so they passed everywhere
        while exercising nothing - and on a machine that had actually run
        `jmo tools install` they walked the real 165,419-file `~/.jmo` and
        tripped the 60 s timeout, taking the whole session with them (#1207).

        The tests above are immune because they patch `Path.home` on the class
        rather than the module attribute, which is why a mutation restoring the
        local import survived them. This asserts the shape directly, so the
        next person who adds one is told why not.
        """
        assert "Path" not in cmd_tools_uninstall.__code__.co_varnames, (
            "cmd_tools_uninstall re-imports Path into its own scope; that makes "
            "patch('scripts.cli.tool_commands.Path') a no-op (#1207)"
        )

    def test_uninstall_all_says_so_when_no_tools_are_found(
        self, capsys, tmp_path, monkeypatch
    ):
        (tmp_path / ".jmo").mkdir()
        self._home(tmp_path, monkeypatch)
        monkeypatch.setattr("scripts.cli.tool_commands._get_installed_tools", list)

        assert cmd_tools_uninstall(self._args(all=True)) == 0
        assert "No JMo-managed tools found" in capsys.readouterr().out


# ========== Category: cmd_tools_uninstall keeps the tools ==========


class TestUninstallKeepsTheTools:
    """Without `--all`, `jmo tools uninstall` keeps the security tools.

    It said so in its banner, its question and its closing message, and then
    deleted the whole of `~/.jmo`, where `jmo tools install` puts nearly every
    tool: the programs in `bin`, checkov's environment in `tools`, YARA-X's
    rules, osv-scanner's database, and ZAP's home. These tests run the command
    on a real tree in a temporary home and look at what is left. Only the
    removal under that `~/.jmo` is real: the pip probe is stubbed, and so is
    `--all`'s tool probe, which would start scanners.
    """

    DATA = ("config.yml", "schedules.json", "cache", "tmp")
    TOOLS = ("bin", "tools", "yara-rules", "osv-db", "zap-home")
    UNKNOWN = ("policies", "notes.txt")
    FILES = ("config.yml", "schedules.json", "notes.txt", "history.db")

    # Sorted by name, as the command lists them. Files are written as bytes,
    # so their sizes are the same on Windows.
    LISTING = (
        "Will be removed:\n"
        "  - cache/\n"
        "  - config.yml (11 B)\n"
        "  - schedules.json (15 B)\n"
        "  - tmp/\n"
        "Will be kept (the security tools):\n"
        "  - bin/\n"
        "  - osv-db/\n"
        "  - tools/\n"
        "  - yara-rules/\n"
        "  - zap-home/\n"
        "Will be left in place:\n"
        "  - notes.txt (10 B)\n"
        "  - policies/\n"
    )

    @pytest.fixture(autouse=True)
    def _home(self, tmp_path, monkeypatch):
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
        monkeypatch.setattr(
            "scripts.cli.tool_commands._check_pip_package", lambda _pkg: False
        )
        monkeypatch.setattr("scripts.cli.tool_commands._get_installed_tools", list)
        self.jmo = home / ".jmo"

    def _tree(self, *names):
        """Lay out `~/.jmo`: each file holds its name, each folder one file."""
        self.jmo.mkdir()
        self._fill(self.jmo, *names)

    def _fill(self, folder, *names):
        for name in names:
            entry = folder / name
            if name in self.FILES:
                entry.write_bytes(f"{name}\n".encode())
            else:
                entry.mkdir()
                (entry / "inside").write_bytes(f"{name}\n".encode())

    def _everything(self):
        self._tree(*self.DATA, *self.TOOLS, *self.UNKNOWN)

    def _snapshot(self):
        """Every path under `~/.jmo`, with the bytes of each file."""
        return {
            path.relative_to(self.jmo).as_posix(): (
                path.read_bytes() if path.is_file() else None
            )
            for path in self.jmo.rglob("*")
        }

    def _names(self):
        return sorted(entry.name for entry in self.jmo.iterdir())

    @staticmethod
    def _run(capsys, **kw):
        args = argparse.Namespace(all=False, dry_run=False, yes=True)
        for k, v in kw.items():
            setattr(args, k, v)
        rc = cmd_tools_uninstall(args)
        return rc, capsys.readouterr().out

    @staticmethod
    def _closing(out):
        """The text between the last two rules: the closing message."""
        return out.rsplit("=" * 60, 2)[-2]

    def test_the_default_removes_jmo_data_and_keeps_everything_else(self, capsys):
        self._everything()
        before = self._snapshot()

        rc, out = self._run(capsys)

        assert rc == 0, out
        assert self._names() == sorted([*self.TOOLS, *self.UNKNOWN]), out
        # The tools and the unknown entries are there with their contents.
        assert self._snapshot() == {
            path: content
            for path, content in before.items()
            if path.split("/")[0] not in self.DATA
        }
        assert self.LISTING in out, out

    def test_a_dry_run_lists_the_same_and_removes_nothing(self, capsys):
        self._everything()
        before = self._snapshot()

        rc, out = self._run(capsys, dry_run=True)

        assert rc == 0, out
        assert self._snapshot() == before
        assert self.LISTING in out, out
        assert "[DRY RUN] No changes made." in out

    def test_all_removes_the_whole_folder_and_lists_every_entry_as_removed(
        self, capsys
    ):
        self._everything()

        rc, out = self._run(capsys, all=True)

        assert rc == 0, out
        assert not self.jmo.exists(), out
        listed = out.split("Will be removed:\n", 1)[1].split("\n\n", 1)[0]
        assert listed.splitlines() == [
            "  - bin/",
            "  - cache/",
            "  - config.yml (11 B)",
            "  - notes.txt (10 B)",
            "  - osv-db/",
            "  - policies/",
            "  - schedules.json (15 B)",
            "  - tmp/",
            "  - tools/",
            "  - yara-rules/",
            "  - zap-home/",
        ], out
        assert "Will be kept" not in out
        assert "Will be left in place" not in out

    def test_the_folder_itself_goes_when_only_jmo_data_was_in_it(self, capsys):
        self._tree(*self.DATA)

        rc, out = self._run(capsys)

        assert rc == 0, out
        assert not self.jmo.exists(), out

    def _assert_only_cache_stayed(self, rc, out):
        """`cache/` is removed first: a removal that stopped at its failure would
        leave `config.yml`, `schedules.json` and `tmp/` behind as well."""
        assert rc == 1, out
        assert self._names() == sorted(["cache", *self.TOOLS, *self.UNKNOWN]), out
        assert (self.jmo / "cache" / "inside").exists()
        assert f"Removing {self.jmo / 'cache'}... failed" in out, out
        assert "Completed with 1 error(s)" in out, out

    @needs_permissions
    def test_an_entry_that_cannot_be_removed_does_not_stop_the_rest(self, capsys):
        self._everything()

        with path_mode(self.jmo / "cache", 0o500):
            rc, out = self._run(capsys)

        self._assert_only_cache_stayed(rc, out)

    def test_a_removal_that_raises_does_not_stop_the_rest(self, capsys, monkeypatch):
        """The same where `chmod` takes nothing away (Windows): the removal raises."""
        from scripts.cli import tool_commands

        real_remove_tree = tool_commands.remove_tree

        def in_use(path, *args, **kwargs):
            if Path(path).name == "cache":
                raise PermissionError(13, "in use", str(path))
            return real_remove_tree(path, *args, **kwargs)

        monkeypatch.setattr(tool_commands, "remove_tree", in_use)
        self._everything()

        rc, out = self._run(capsys)

        self._assert_only_cache_stayed(rc, out)

    def test_a_link_is_removed_as_a_link_and_never_followed(self, capsys, tmp_path):
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "keep.me").write_bytes(b"x")
        self.jmo.mkdir()
        try:
            (self.jmo / "cache").symlink_to(outside, target_is_directory=True)
            (self.jmo / "tmp").symlink_to(tmp_path / "nowhere")
        except OSError:
            pytest.skip("this system does not let the test make a symbolic link")

        rc, out = self._run(capsys)

        assert rc == 0, out
        assert "  - cache (link)\n  - tmp (link)\n" in out, out
        assert not self.jmo.exists(), out
        assert (outside / "keep.me").exists()

    @pytest.mark.parametrize("uninstall_all", [False, True], ids=["default", "all"])
    @pytest.mark.parametrize(
        ("pip_shows_it", "pip_returncode", "removed"),
        [(False, None, False), (True, 1, False), (True, 0, True)],
        ids=["pip-does-not-show-it", "pip-fails", "pip-removes-it"],
    )
    def test_the_closing_message_says_jmo_was_removed_only_when_it_was(
        self, capsys, monkeypatch, uninstall_all, pip_shows_it, pip_returncode, removed
    ):
        monkeypatch.setattr(
            "scripts.cli.tool_commands._check_pip_package", lambda _pkg: pip_shows_it
        )
        self._everything()

        with patch("subprocess.run") as run:
            run.return_value = MagicMock(returncode=pip_returncode)
            rc, out = self._run(capsys, all=uninstall_all)

        assert rc == 0, out
        closing = self._closing(out)
        if removed:
            assert "JMo Security removed" in closing, out
            assert "pip did not remove" not in closing, out
        else:
            assert (
                "pip did not remove the jmo-security package. If it is installed,"
                in closing
            ), out
            # JMo can run from a source folder that pip never installed.
            assert "still installed" not in closing, out
            # Neither today's line nor an older one says JMo went.
            assert "JMo Security" not in closing, out

    # ---- Small trees, and trees with no tool entry ----

    def test_data_and_unknown_entries_with_no_tool_entry_keep_the_unknown(self, capsys):
        """No tool entry is no reason to take the rest: `policies/` keeps its
        file, and `~/.jmo` stays to hold it."""
        self._tree("cache", "config.yml", "policies", "notes.txt")

        rc, out = self._run(capsys)

        assert rc == 0, out
        assert self._names() == ["notes.txt", "policies"], out
        assert (self.jmo / "policies" / "inside").read_bytes() == b"policies\n"
        assert (self.jmo / "notes.txt").read_bytes() == b"notes.txt\n"
        assert "Will be left in place:\n  - notes.txt (10 B)\n  - policies/\n" in out

    def test_a_history_db_in_jmo_is_left_in_place_and_named(self, capsys):
        """The help, the user guide and the code's comment say so."""
        self._tree("config.yml", "history.db", *self.TOOLS)

        rc, out = self._run(capsys)

        assert rc == 0, out
        assert (self.jmo / "history.db").read_bytes() == b"history.db\n"
        assert "Will be left in place:\n  - history.db (11 B)\n" in out, out

    def test_names_are_matched_with_their_case(self, capsys):
        """`CONFIG.YML`, `Cache` and `BIN` are not JMo's names: left and named."""
        self.jmo.mkdir()
        (self.jmo / "CONFIG.YML").write_bytes(b"a\n")
        (self.jmo / "Cache").mkdir()
        (self.jmo / "Cache" / "inside").write_bytes(b"x\n")
        (self.jmo / "BIN").mkdir()
        (self.jmo / "BIN" / "inside").write_bytes(b"x\n")
        before = self._snapshot()

        rc, out = self._run(capsys)

        assert rc == 0, out
        assert self._snapshot() == before
        assert (
            "Will be left in place:\n  - BIN/\n  - CONFIG.YML (2 B)\n  - Cache/\n"
            in out
        ), out
        assert "Will be removed" not in out, out
        assert "Will be kept" not in out, out

    def test_the_listing_reads_nothing_below_the_top_of_jmo(self, capsys, monkeypatch):
        """The tests above patch only `rglob`. Here every way to read a folder
        fails for any folder but `~/.jmo` itself."""
        self._everything()
        top = os.fspath(self.jmo)

        def only_the_top(read):
            def guarded(path=".", *args, **kwargs):
                if os.fspath(path) != top:
                    raise AssertionError(f"the listing read {path}")
                return read(path, *args, **kwargs)

            return guarded

        def no_walk(*_args, **_kwargs):
            raise AssertionError("the listing walked a folder")

        real_iterdir = Path.iterdir

        def iterdir(path):
            if os.fspath(path) != top:
                raise AssertionError(f"the listing read {path}")
            return real_iterdir(path)

        # Only around the command: pytest's own teardown reads folders.
        with monkeypatch.context() as guard:
            guard.setattr(os, "listdir", only_the_top(os.listdir))
            guard.setattr(os, "scandir", only_the_top(os.scandir))
            guard.setattr(os, "walk", no_walk)
            guard.setattr(Path, "iterdir", iterdir)
            rc, out = self._run(capsys, dry_run=True)

        assert rc == 0, out
        assert self.LISTING in out, out

    @pytest.mark.parametrize(
        ("names", "listed"),
        [
            ((), "  (empty)\nWill be removed:\n"),
            (("cache", "config.yml"), "  - config.yml (11 B)\n"),
        ],
        ids=["empty", "only-data"],
    )
    def test_the_listing_says_when_jmo_itself_will_go(self, capsys, names, listed):
        self._tree(*names)

        rc, out = self._run(capsys, dry_run=True)

        assert rc == 0, out
        assert listed + "  - ~/.jmo itself (nothing would be left in it)\n" in out, out
        assert self.jmo.is_dir()

    @pytest.mark.parametrize(
        "names", [("bin",), ("cache", "bin"), ()], ids=["only-bin", "data", "empty"]
    )
    def test_the_question_points_only_at_what_was_printed(
        self, capsys, monkeypatch, names
    ):
        self._tree(*names)
        asked = []
        monkeypatch.setattr(
            "scripts.cli.tool_commands.ask", lambda q: asked.append(q) or "n"
        )
        before = self._snapshot()

        rc, out = self._run(capsys, yes=False)

        assert rc == 0, out
        assert len(asked) == 1, out
        assert ("'Will be removed'" in asked[0]) == ("Will be removed:" in out), (
            asked[0],
            out,
        )
        assert self._snapshot() == before

    @pytest.mark.parametrize(
        ("names", "said", "unsaid"),
        [
            (
                ("cache", "config.yml", "bin"),
                ["Removed JMo's data from ~/.jmo and kept the security tools."],
                ["Removed ~/.jmo itself"],
            ),
            (
                ("cache", "config.yml"),
                [
                    "Removed JMo's data from ~/.jmo.",
                    "Removed ~/.jmo itself: nothing was left in it.",
                ],
                ["kept", "Kept"],
            ),
            (
                ("bin",),
                ["Kept the security tools in ~/.jmo; it held no JMo data."],
                ["Removed"],
            ),
            (
                (),
                ["Removed ~/.jmo itself: nothing was left in it."],
                ["Removed JMo's data", "kept", "Kept"],
            ),
            (
                ("policies", "notes.txt"),
                [],
                ["Removed", "kept", "Kept"],
            ),
            (
                ("cache", "config.yml", "policies"),
                ["Removed JMo's data from ~/.jmo."],
                ["Removed ~/.jmo itself", "kept", "Kept"],
            ),
        ],
        ids=[
            "data-and-bin",
            "only-data",
            "only-bin",
            "empty",
            "only-left-in-place",
            "data-and-left-in-place",
        ],
    )
    def test_the_closing_message_says_only_what_happened(
        self, capsys, names, said, unsaid
    ):
        self._tree(*names)

        rc, out = self._run(capsys)

        assert rc == 0, out
        closing = self._closing(out)
        for words in said:
            assert words in closing, out
        for words in unsaid:
            assert words not in closing, out

    def test_with_no_jmo_folder_the_closing_message_claims_nothing_of_it(self, capsys):
        rc, out = self._run(capsys)

        assert rc == 0, out
        assert "~/.jmo not found (already clean)" in out, out
        closing = self._closing(out)
        assert "Removed" not in closing, out
        assert "Kept" not in closing, out

    # ---- A ~/.jmo that is itself a link ----

    def _linked_jmo(self, tmp_path, *names):
        """`~/.jmo` as a link to a folder elsewhere that holds these entries."""
        target = tmp_path / "elsewhere" / "jmo"
        target.mkdir(parents=True)
        try:
            self.jmo.symlink_to(target, target_is_directory=True)
        except OSError:
            pytest.skip("this system does not let the test make a symbolic link")
        self._fill(target, *names)
        return target

    def test_a_linked_jmo_holding_only_data_keeps_the_link_and_its_folder(
        self, capsys, tmp_path
    ):
        target = self._linked_jmo(tmp_path, "cache", "config.yml")

        rc, dry = self._run(capsys, dry_run=True)

        assert rc == 0, dry
        # The link is kept, so the listing must not say ~/.jmo itself goes.
        assert "~/.jmo itself" not in dry, dry
        assert sorted(entry.name for entry in target.iterdir()) == [
            "cache",
            "config.yml",
        ], dry

        rc, out = self._run(capsys)

        assert rc == 0, out
        assert "~/.jmo itself" not in out, out
        assert self.jmo.is_symlink(), out
        assert target.is_dir(), out
        assert not any(target.iterdir()), out
        assert (
            f"  ~/.jmo is a link to {target.resolve()}: the link is left in place\n"
            in out
        ), out
        assert "Left the link ~/.jmo in place." in self._closing(out), out
        assert "Completed with" not in out, out

    def test_a_linked_jmo_leaves_what_is_neither_data_nor_tools(self, capsys, tmp_path):
        target = self._linked_jmo(
            tmp_path, "cache", "config.yml", "policies", "history.db", "notes.txt"
        )

        rc, out = self._run(capsys)

        assert rc == 0, out
        assert sorted(entry.name for entry in target.iterdir()) == [
            "history.db",
            "notes.txt",
            "policies",
        ], out
        assert (target / "policies" / "inside").read_bytes() == b"policies\n"
        assert (target / "history.db").read_bytes() == b"history.db\n"
        assert (target / "notes.txt").read_bytes() == b"notes.txt\n"
        assert (
            "Will be left in place:\n"
            "  - history.db (11 B)\n"
            "  - notes.txt (10 B)\n"
            "  - policies/\n"
        ) in out, out

    def test_a_linked_jmo_keeps_its_tool_entries(self, capsys, tmp_path):
        target = self._linked_jmo(tmp_path, "cache", "config.yml", "bin")

        rc, out = self._run(capsys)

        assert rc == 0, out
        assert self.jmo.is_symlink(), out
        assert sorted(entry.name for entry in target.iterdir()) == ["bin"], out
        assert (target / "bin" / "inside").read_bytes() == b"bin\n"


# ========== Category: _get_installed_tools Tool Types ==========


class TestGetInstalledToolsTypes:
    """Test _get_installed_tools with different tool types."""

    def test_get_installed_tools_non_pip_tool_is_binary(self):
        """A tool with no PyPI package is JMo's pinned binary download."""
        from scripts.cli.tool_commands import _get_installed_tools

        mock_tool_info = MagicMock()
        mock_tool_info.pypi_package = None

        mock_manager = MagicMock()
        mock_manager.check_all_tools.return_value = {"trivy": MagicMock(installed=True)}
        mock_manager.registry.get_tool.return_value = mock_tool_info

        # Patch at the import location inside the function
        with patch("scripts.cli.tool_manager.ToolManager", return_value=mock_manager):
            tools = _get_installed_tools()

        assert tools == [("trivy", "binary")]

    def test_get_installed_tools_no_tool_info(self):
        """Test _get_installed_tools when tool info is None."""
        from scripts.cli.tool_commands import _get_installed_tools

        mock_manager = MagicMock()
        mock_manager.check_all_tools.return_value = {
            "unknown_tool": MagicMock(installed=True)
        }
        mock_manager.registry.get_tool.return_value = None

        # Patch at the import location inside the function
        with patch("scripts.cli.tool_manager.ToolManager", return_value=mock_manager):
            tools = _get_installed_tools()

        # Tool without info should not be included
        assert len([t for t in tools if t[0] == "unknown_tool"]) == 0


# ========== Category: _uninstall_tools Execution ==========


class TestUninstallToolsExecution:
    """Test _uninstall_tools execution paths."""

    @pytest.fixture(autouse=True)
    def _isolate_home(self, tmp_path, monkeypatch):
        """Keep these tests away from the developer's real installation.

        `_uninstall_tools` ends with
        `shutil.rmtree(Path.home() / ".jmo" / "bin")`. Every test in this class
        calls it, so without redirection the whole class deletes the real tool
        directory - and passes while doing it. Verified by placing a sentinel in
        `~/.jmo/bin` and running this class alone: green, and the directory gone.

        Applied class-wide rather than per test so a test added later is covered
        by construction.

        `monkeypatch.setattr(Path, "home", ...)`, never
        `monkeypatch.setenv("HOME", ...)` - the latter has no effect on
        `Path.home()` on Windows (see
        .claude/rules/testing.cross-platform.rules.md).
        """
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))

    def test_uninstall_tools_pip_partial_failure(self, capsys):
        """Pip-installed tools leave errors empty and report manual removal."""
        from scripts.cli.tool_commands import _uninstall_tools

        errors = []

        with (
            patch("scripts.core.tool_registry.ToolRegistry") as mock_core_registry_cls,
            patch("scripts.cli.tool_commands.ToolRegistry") as mock_registry_cls,
            patch("subprocess.run") as mock_run,
        ):
            _uninstall_tools([("checkov", "pip")], errors)

        assert errors == []
        mock_core_registry_cls.assert_not_called()
        mock_registry_cls.assert_not_called()
        mock_run.assert_not_called()
        captured = capsys.readouterr()
        assert "manual removal" in captured.out.lower()
        assert "pip uninstall <package>" in captured.out
        assert "~/.jmo/tools/" in captured.out
        assert "pip uninstall checkov" not in captured.out

    def test_uninstall_tools_pip_exception(self, capsys):
        """Pip tool reporting does not instantiate ToolRegistry or spawn subprocesses."""
        from scripts.cli.tool_commands import _uninstall_tools

        errors = []

        with (
            patch(
                "scripts.core.tool_registry.ToolRegistry",
                side_effect=FileNotFoundError("versions.yaml not found"),
            ) as mock_core_registry_cls,
            patch(
                "scripts.cli.tool_commands.ToolRegistry",
                side_effect=FileNotFoundError("versions.yaml not found"),
            ) as mock_registry_cls,
            patch(
                "subprocess.run",
                side_effect=AssertionError("subprocess.run should not be called"),
            ) as mock_run,
        ):
            _uninstall_tools([("checkov", "pip")], errors)

        assert errors == []
        mock_core_registry_cls.assert_not_called()
        mock_registry_cls.assert_not_called()
        mock_run.assert_not_called()
        captured = capsys.readouterr()
        assert "manual removal" in captured.out.lower()
        assert "pip uninstall <package>" in captured.out
        assert "~/.jmo/tools/" in captured.out
        assert "pip uninstall checkov" not in captured.out

    def test_uninstall_tools_binary_removal(self, capsys, tmp_path):
        """Test _uninstall_tools binary removal."""
        from scripts.cli.tool_commands import _uninstall_tools

        mock_tool_info = MagicMock()
        mock_tool_info.pypi_package = None

        # Create mock bin directory
        bin_dir = tmp_path / ".jmo" / "bin"
        bin_dir.mkdir(parents=True)
        (bin_dir / "trivy").write_text("binary")

        errors = []

        with patch("scripts.cli.tool_commands.ToolRegistry") as mock_registry_cls:
            mock_registry = MagicMock()
            mock_registry.get_tool.return_value = mock_tool_info
            mock_registry_cls.return_value = mock_registry

            with patch("scripts.cli.tool_commands.Path") as mock_path:
                mock_bin = MagicMock()
                mock_bin.exists.return_value = True
                mock_path.home.return_value.__truediv__.return_value.__truediv__.return_value = mock_bin

                with patch("shutil.rmtree"):
                    _uninstall_tools([("trivy", "binary")], errors)

        assert len(errors) == 0

    def test_uninstall_tools_binary_removal_error(self, capsys):
        """Test _uninstall_tools binary removal with error."""
        from scripts.cli.tool_commands import _uninstall_tools

        mock_tool_info = MagicMock()
        mock_tool_info.pypi_package = None

        errors = []

        with patch("scripts.cli.tool_commands.ToolRegistry") as mock_registry_cls:
            mock_registry = MagicMock()
            mock_registry.get_tool.return_value = mock_tool_info
            mock_registry_cls.return_value = mock_registry

            with patch("scripts.cli.tool_commands.Path") as mock_path:
                mock_bin = MagicMock()
                mock_bin.exists.return_value = True
                mock_path.home.return_value.__truediv__.return_value.__truediv__.return_value = mock_bin

                with patch(
                    "shutil.rmtree", side_effect=PermissionError("Access denied")
                ):
                    _uninstall_tools([("trivy", "binary")], errors)

        assert len(errors) == 1
        assert "binary removal" in errors[0]


def test_a_genuinely_missing_tool_still_reports_missing():
    """A tool that is not installed is counted, named with the installer
    command that fixes it, and fails the check."""
    from scripts.cli.tool_commands import cmd_tools_check
    from scripts.cli.tool_manager import ToolStatus, ToolStatusType

    status = ToolStatus(name="trivy", installed=False)
    assert status.status_type is ToolStatusType.MISSING

    mock_manager = MagicMock()
    mock_manager.check_tool.return_value = status
    args = argparse.Namespace(tools=["trivy"], json=False)

    printed = []
    with (
        patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
        patch("scripts.cli.tool_commands.print_tool_status_table"),
        patch(
            "builtins.print",
            side_effect=lambda *a, **k: printed.append(" ".join(str(x) for x in a)),
        ),
    ):
        result = cmd_tools_check(args)

    text = chr(10).join(printed)
    assert "1 tool(s) missing" in text
    assert "jmo tools install" in text
    assert result == 1


# ========== #1136: installed-but-unable-to-run reaches the summary ==========


def _check_with(statuses):
    """Run cmd_tools_check over real ToolStatus objects, capturing stdout.

    Real objects, not MagicMocks: a MagicMock's `.execution_ready` is a Mock
    and therefore truthy, so a mocked status can never exercise this path.
    """
    import io
    from contextlib import redirect_stdout

    from scripts.cli.tool_commands import cmd_tools_check

    mock_manager = MagicMock()
    mock_manager.check_tool.side_effect = lambda name: statuses[name]

    args = argparse.Namespace(tools=list(statuses), json=False)

    buf = io.StringIO()
    with patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager):
        with redirect_stdout(buf):
            result = cmd_tools_check(args)
    return result, buf.getvalue()


def _status(name, **kw):
    from scripts.cli.tool_manager import ToolStatus

    kw.setdefault("installed", True)
    kw.setdefault("installed_version", "1.0.0")
    kw.setdefault("expected_version", "1.0.0")
    return ToolStatus(name=name, **kw)


def test_tools_check_names_a_tool_that_cannot_run():
    """Measured with `java` hidden from PATH: `jmo tools check` printed a
    Java-dependent tool (dependency-check, since removed) as
    `OK  -  12.1.0`, then `All tools installed and up to date!`, and exited 0 -
    while every scan using it exited 1 and wrote no output. zap is the Java
    tool that remains."""
    statuses = {
        "zap": _status(
            "zap",
            installed_version=None,
            expected_version="2.16.1",
            execution_ready=False,
            execution_warning="Missing: java",
        )
    }

    result, out = _check_with(statuses)

    assert "not able to run" in out
    assert "Missing: java" in out
    assert result == 1


def test_tools_check_does_not_claim_all_is_well():
    """The green all-clear must not print over a tool that cannot run."""
    statuses = {
        "zap": _status(
            "zap",
            execution_ready=False,
            execution_warning="Missing: java",
        )
    }

    _, out = _check_with(statuses)

    assert "All tools installed and up to date!" not in out


def test_tools_check_is_unchanged_when_everything_can_run():
    """The regression guard: a fully working install still exits 0 and still
    prints the all-clear."""
    statuses = {"trivy": _status("trivy")}

    result, out = _check_with(statuses)

    assert result == 0
    assert "All tools installed and up to date!" in out
    assert "not able to run" not in out


# ========== osv-scanner's missing offline databases (Task O2) ==============
#
# Cheap, no-network reporting: `jmo tools check` reads `present_ecosystems()`
# (a filesystem stat, not the mocked ToolManager), so every test here patches
# it directly rather than going through `_check_with`'s manager mock.


def test_check_reports_missing_osv_databases_without_failing_the_check():
    statuses = {"osv-scanner": _status("osv-scanner")}

    with patch(
        "scripts.core.osv_database.present_ecosystems",
        return_value=frozenset({"npm", "PyPI", "Go"}),
    ):
        result, out = _check_with(statuses)

    # osv-scanner itself is installed and execution_ready, so a missing
    # database (only some of the eleven) does not fail the check -- it fails
    # only the lockfiles whose ecosystem has none, at scan time.
    assert result == 0
    assert "offline database(s) missing" in out
    assert "run `jmo tools update`" in out.lower()
    for eco in ("CRAN", "Hex", "Maven", "NuGet"):
        assert eco in out


def test_check_all_clear_requires_no_missing_osv_databases_too():
    from scripts.core.osv_database import ECOSYSTEMS

    statuses = {"osv-scanner": _status("osv-scanner")}

    with patch(
        "scripts.core.osv_database.present_ecosystems",
        return_value=frozenset(ECOSYSTEMS),
    ):
        result, out = _check_with(statuses)

    assert result == 0
    assert "All tools installed and up to date!" in out
    assert "offline database" not in out


def test_check_does_not_claim_all_clear_over_a_missing_osv_database():
    statuses = {"osv-scanner": _status("osv-scanner")}

    with patch(
        "scripts.core.osv_database.present_ecosystems",
        return_value=frozenset(),
    ):
        _, out = _check_with(statuses)

    assert "All tools installed and up to date!" not in out


def test_check_omits_the_osv_section_when_osv_scanner_is_not_checked():
    """No osv-scanner in the tools being checked: no filesystem stat, no
    section -- the check does not go looking for it uninvited."""
    statuses = {"trivy": _status("trivy")}
    present_ecosystems = MagicMock()

    with patch("scripts.core.osv_database.present_ecosystems", present_ecosystems):
        _, out = _check_with(statuses)

    present_ecosystems.assert_not_called()
    assert "offline database" not in out


def test_check_omits_the_osv_section_when_osv_scanner_is_not_installed():
    statuses = {"osv-scanner": _status("osv-scanner", installed=False)}
    present_ecosystems = MagicMock()

    with patch("scripts.core.osv_database.present_ecosystems", present_ecosystems):
        _, out = _check_with(statuses)

    present_ecosystems.assert_not_called()
    assert "offline database" not in out


def test_check_json_output_includes_the_missing_osv_databases_key():
    import json

    from scripts.cli.tool_commands import cmd_tools_check

    mock_manager = MagicMock()
    mock_manager.check_tool.side_effect = lambda name: _status(name)
    args = argparse.Namespace(tools=["osv-scanner"], json=True)

    captured: list[str] = []
    with (
        patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
        patch(
            "scripts.core.osv_database.present_ecosystems",
            return_value=frozenset({"npm"}),
        ),
        patch(
            "builtins.print",
            side_effect=lambda *a, **k: captured.append(" ".join(str(x) for x in a)),
        ),
    ):
        result = cmd_tools_check(args)

    payload = json.loads("\n".join(captured))
    assert "npm" not in payload["osv_scanner_missing_databases"]
    assert "PyPI" in payload["osv_scanner_missing_databases"]
    assert result == 0


def test_check_json_output_omits_the_key_when_nothing_is_missing():
    import json

    from scripts.cli.tool_commands import cmd_tools_check
    from scripts.core.osv_database import ECOSYSTEMS

    mock_manager = MagicMock()
    mock_manager.check_tool.side_effect = lambda name: _status(name)
    args = argparse.Namespace(tools=["osv-scanner"], json=True)

    captured: list[str] = []
    with (
        patch("scripts.cli.tool_commands.ToolManager", return_value=mock_manager),
        patch(
            "scripts.core.osv_database.present_ecosystems",
            return_value=frozenset(ECOSYSTEMS),
        ),
        patch(
            "builtins.print",
            side_effect=lambda *a, **k: captured.append(" ".join(str(x) for x in a)),
        ),
    ):
        cmd_tools_check(args)

    payload = json.loads("\n".join(captured))
    assert "osv_scanner_missing_databases" not in payload


def test_install_does_not_call_a_tool_that_cannot_run_installed(capsys):
    """With nothing on its install list, `jmo tools install` said "All tools
    are already installed!" though a default tool could not run: yara-x without
    its `[yara]` extra (#1577), which this command cannot install. It names
    what is not ready instead."""
    from unittest.mock import MagicMock, patch

    from scripts.cli.tool_commands import cmd_tools_install
    from scripts.cli.tool_manager import ToolStatus

    yara = ToolStatus(
        name="yara-x",
        installed=False,
        execution_ready=False,
        install_hint="pip install 'jmo-security[yara]'",
    )
    trivy = ToolStatus(name="trivy", installed=True, installed_version="0.74.0")
    manager = MagicMock()
    manager.get_missing_tools.return_value = []
    manager.check_matrix.return_value = {"yara-x": yara, "trivy": trivy}
    args = argparse.Namespace(
        tools=None,
        critical_only=False,
        yes=True,
        dry_run=False,
        print_script=False,
        sequential=False,
        jobs=4,
        force=False,
    )

    with patch("scripts.cli.tool_commands.ToolManager", return_value=manager):
        rc = cmd_tools_install(args)

    out = capsys.readouterr().out
    assert rc == 0
    assert "All tools are already installed" not in out
    assert "yara-x" in out and "jmo-security[yara]" in out
    assert "trivy" not in out


# #1696: through the command. A bare `jmo tools install`, which is also what
# `jmo setup --auto-install` runs, printed `[SKIP] yara-x` and exited 0 where
# yara-x's engine was installed and its rules were not.

BOTH_PATHS = pytest.mark.parametrize(
    "sequential", [False, True], ids=["parallel", "sequential"]
)


@pytest.fixture
def every_tool_but_yara_x_ready(tmp_path, monkeypatch):
    """Every tool of a bare install installed and ready, but yara-x.

    yara-x is checked for real: its engine by its import, its rules in a home
    under `tmp_path`, where there are none. Only its version probe, which
    starts a Python of its own, is answered. Returns where the rules go.
    """
    import importlib.metadata
    import tempfile

    from scripts.cli.tool_manager import ToolManager, ToolStatus

    real_check = ToolManager.check_tool
    engine = importlib.metadata.version("yara-x")

    def check_tool(self, tool_name):
        if tool_name == "yara-x":
            return real_check(self, tool_name)
        return ToolStatus(name=tool_name, installed=True, installed_version="1.0.0")

    monkeypatch.setattr(ToolManager, "check_tool", check_tool)
    monkeypatch.setattr(
        ToolManager, "_get_tool_version", lambda self, tool, path: (engine, None)
    )
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
    monkeypatch.setattr(
        "scripts.core.paths.IMAGE_YARA_RULES_DIR", tmp_path / "no-image"
    )
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    return tmp_path / "home" / ".jmo" / "yara-rules"


def _bare_install(sequential: bool) -> argparse.Namespace:
    """`jmo tools install --yes`, with no tool names."""
    return argparse.Namespace(
        tools=[],
        dry_run=False,
        print_script=False,
        yes=True,
        sequential=sequential,
        jobs=4,
        force=False,
    )


@BOTH_PATHS
def test_a_bare_install_reaches_yara_xs_rules_when_the_rest_is_installed(
    every_tool_but_yara_x_ready, sequential, capsys
):
    from dataclasses import replace

    from scripts.cli.tool_commands import cmd_tools_install
    from scripts.cli.tool_installer import ToolInstaller

    def fetched(self, result):
        return replace(result, message=f"{result.message} + rules")

    with patch.object(
        ToolInstaller, "_install_yara_rules", autospec=True, side_effect=fetched
    ) as fetch:
        rc = cmd_tools_install(_bare_install(sequential))

    out = capsys.readouterr().out
    assert rc == 0
    assert [c.args[1].tool_name for c in fetch.call_args_list] == ["yara-x"]
    assert "[OK] yara-x" in out
    assert "[SKIP] yara-x" not in out


def test_without_its_engine_a_bare_install_leaves_yara_x_off_its_list(
    every_tool_but_yara_x_ready, monkeypatch, capsys
):
    """As decided for #1577: the engine is an extra this command cannot add, so
    the install exits 0 and says why yara-x cannot run."""
    from scripts.cli.tool_commands import cmd_tools_install

    monkeypatch.setitem(sys.modules, "yara_x", None)

    with patch("scripts.cli.tool_installer.ToolInstaller") as installer:
        rc = cmd_tools_install(_bare_install(False))

    out = capsys.readouterr().out
    assert rc == 0
    installer.assert_not_called()
    assert "Nothing to install, but these tools cannot run:" in out
    assert "yara-x" in out and "jmo-security[yara]" in out


@BOTH_PATHS
def test_a_bare_install_fails_when_yara_xs_rules_cannot_be_fetched(
    every_tool_but_yara_x_ready, sequential, capsys
):
    """docs/TOOLS.md: the install reports failure rather than leaving a scanner
    that matches nothing. The download is refused; the fetch itself is real."""
    from scripts.cli.tool_commands import cmd_tools_install
    from scripts.cli.tool_installer import ToolInstaller

    refused = [
        sys.executable,
        "-c",
        "import sys; sys.exit('curl: (22) The requested URL returned error: 503')",
    ]
    with (
        patch.object(ToolInstaller, "_get_download_command", return_value=refused),
        patch("scripts.cli.tool_installer.time.sleep"),
    ):
        rc = cmd_tools_install(_bare_install(sequential))

    out = capsys.readouterr().out
    assert rc == 1
    assert (
        "[FAIL] yara-x - engine installed, but its rules did not: download failed: "
        "curl: (22) The requested URL returned error: 503"
    ) in out
    assert "Some tools failed to install." in out
    assert not every_tool_but_yara_x_ready.exists()
