"""
Tests for scripts/cli/jmo.py - Main CLI entry point.

Coverage:
- CLI argument parsing for all subcommands
- Subcommand dispatch logic
- Error handling for invalid arguments
- Helper functions (_merge_dict, etc.)
- Command routing

Test approach:
- Mock external dependencies (subprocess, file I/O, orchestrators)
- Use tmp_path for file-based operations
- Test argument parsing in isolation
- Verify dispatch logic routes to correct handlers
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli.jmo import _merge_dict, main, parse_args

# ========== Category 1: Argument Parsing Tests ==========


def test_parse_args_scan_basic(tmp_path: Path):
    """Test basic scan argument parsing."""
    with patch("sys.argv", ["jmo", "scan", "--repo", str(tmp_path)]):
        args = parse_args()
        assert args.cmd == "scan"
        assert args.repo == str(tmp_path)


def test_parse_args_scan_with_tools(tmp_path: Path):
    """Test scan with explicit tools list."""
    with patch(
        "sys.argv",
        ["jmo", "scan", "--repo", str(tmp_path), "--tools", "trivy", "opengrep"],
    ):
        args = parse_args()
        assert args.cmd == "scan"
        assert args.tools == ["trivy", "opengrep"]


def test_parse_args_scan_with_threads_timeout(tmp_path: Path):
    """Test scan with threads and timeout overrides."""
    with patch(
        "sys.argv",
        ["jmo", "scan", "--repo", str(tmp_path), "--threads", "4", "--timeout", "600"],
    ):
        args = parse_args()
        assert args.cmd == "scan"
        assert args.threads == 4
        assert args.timeout == 600


def test_parse_args_scan_with_allow_missing_tools(tmp_path: Path):
    """Test scan with --allow-missing-tools flag."""
    with patch(
        "sys.argv", ["jmo", "scan", "--repo", str(tmp_path), "--allow-missing-tools"]
    ):
        args = parse_args()
        assert args.cmd == "scan"
        assert args.allow_missing_tools is True


def test_parse_args_report_positional(tmp_path: Path):
    """Test report with positional results directory."""
    with patch("sys.argv", ["jmo", "report", str(tmp_path)]):
        args = parse_args()
        assert args.cmd == "report"
        assert args.results_dir_pos == str(tmp_path)


def test_parse_args_report_optional(tmp_path: Path):
    """Test report with optional --results-dir."""
    with patch("sys.argv", ["jmo", "report", "--results-dir", str(tmp_path)]):
        args = parse_args()
        assert args.cmd == "report"
        assert args.results_dir_opt == str(tmp_path)


def test_parse_args_report_with_fail_on():
    """Test report with --fail-on threshold."""
    with patch("sys.argv", ["jmo", "report", "results", "--fail-on", "HIGH"]):
        args = parse_args()
        assert args.cmd == "report"
        assert args.fail_on == "HIGH"


def test_parse_args_ci_basic(tmp_path: Path):
    """Test CI mode argument parsing."""
    with patch(
        "sys.argv", ["jmo", "ci", "--repo", str(tmp_path), "--fail-on", "CRITICAL"]
    ):
        args = parse_args()
        assert args.cmd == "ci"
        assert args.repo == str(tmp_path)
        assert args.fail_on == "CRITICAL"


def test_parse_args_diff_directories(tmp_path: Path):
    """Test diff with two directories."""
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    baseline.mkdir()
    current.mkdir()

    with patch("sys.argv", ["jmo", "diff", str(baseline), str(current)]):
        args = parse_args()
        assert args.cmd == "diff"
        assert args.directories == [str(baseline), str(current)]


def test_parse_args_diff_auto_mode():
    """Test diff with --auto flag."""
    with patch("sys.argv", ["jmo", "diff", "--auto"]):
        args = parse_args()
        assert args.cmd == "diff"
        assert args.auto is True


def test_parse_args_diff_scan_ids():
    """Test diff with --scan flags."""
    with patch("sys.argv", ["jmo", "diff", "--scan", "abc123", "--scan", "def456"]):
        args = parse_args()
        assert args.cmd == "diff"
        assert args.scan_ids == ["abc123", "def456"]


def test_parse_args_history_list():
    """Test history list command."""
    with patch("sys.argv", ["jmo", "history", "list"]):
        args = parse_args()
        assert args.cmd == "history"
        assert args.history_command == "list"


def test_parse_args_history_show():
    """Test history show command."""
    with patch("sys.argv", ["jmo", "history", "show", "abc123"]):
        args = parse_args()
        assert args.cmd == "history"
        assert args.history_command == "show"
        assert args.scan_id == "abc123"


def test_parse_args_trends_analyze():
    """Test trends analyze command."""
    with patch("sys.argv", ["jmo", "trends", "analyze", "--days", "30"]):
        args = parse_args()
        assert args.cmd == "trends"
        assert args.trends_command == "analyze"
        assert args.days == 30


def test_parse_args_wizard_basic():
    """Test wizard command."""
    with patch("sys.argv", ["jmo", "wizard"]):
        args = parse_args()
        assert args.cmd == "wizard"


def test_parse_args_wizard_yes():
    """Test wizard with --yes flag."""
    with patch("sys.argv", ["jmo", "wizard", "--yes"]):
        args = parse_args()
        assert args.cmd == "wizard"
        assert args.yes is True


def test_parse_args_setup():
    """Test setup command."""
    with patch("sys.argv", ["jmo", "setup"]):
        args = parse_args()
        assert args.cmd == "setup"


def test_parse_args_adapters_list():
    """Test adapters list command."""
    with patch("sys.argv", ["jmo", "adapters", "list"]):
        args = parse_args()
        assert args.cmd == "adapters"
        assert args.adapters_command == "list"


# ========== Profile selection is gone (v2.0.0) ==========

# Every spelling that selected a scan profile before v2.0.0, each with the
# token argparse must name in its error. Removed with no alias (no users), so
# each must fail at the parser -- exit 2, a usage error, no traceback -- rather
# than being accepted and ignored, which would run the whole matrix while the
# user believed they had narrowed it.
_REMOVED_PROFILE_SELECTION = [
    (["scan", "--repo", ".", "--profile-name", "fast"], "--profile-name"),
    (["ci", "--repo", ".", "--profile-name", "fast"], "--profile-name"),
    (["fast", "--repo", "."], "'fast'"),
    (["balanced", "--repo", "."], "'balanced'"),
    (["full", "--repo", "."], "'full'"),
    (["tools", "check", "--profile", "deep"], "--profile"),
    (["tools", "install", "--profile", "balanced"], "--profile"),
    (["tools", "list", "--profile", "fast"], "--profile"),
    (["tools", "list", "--profiles"], "--profiles"),
    (["wizard", "--profile", "fast"], "--profile"),
    (
        [
            "schedule",
            "create",
            "--name",
            "n",
            "--cron",
            "0 2 * * *",
            "--profile",
            "deep",
        ],
        "--profile",
    ),
    (["schedule", "update", "nightly", "--profile", "deep"], "--profile"),
    (["history", "store", "--results-dir", "r", "--profile", "fast"], "--profile"),
    (["history", "list", "--profile", "fast"], "--profile"),
]


@pytest.mark.parametrize(
    ("argv", "offending"),
    _REMOVED_PROFILE_SELECTION,
    ids=[" ".join(a) for a, _ in _REMOVED_PROFILE_SELECTION],
)
def test_profile_selection_is_gone(argv, offending, capsys):
    """Review Focus 4: argparse error, exit 2, no traceback."""
    with patch("sys.argv", ["jmo", *argv]), pytest.raises(SystemExit) as exc:
        parse_args()
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err
    # Exit 2 for a different reason (a missing required argument) would pass
    # the check above while the profile token was silently accepted.
    assert "error:" in err and offending in err, err


@pytest.mark.parametrize(
    "argv",
    [
        ["scan", "--repo", ".", "--profile-name", "fast"],
        ["fast", "--repo", "."],
        ["tools", "check", "--profile", "deep"],
    ],
    ids=lambda a: " ".join(a),
)
def test_profile_selection_fails_cleanly_through_the_real_entry_point(argv, tmp_path):
    """The same three, through `python -m scripts.cli.jmo`.

    `parse_args()` above is only the parser. A user runs `main()`, which does
    work before parsing (console hardening, logging), so a traceback there
    would reach them without any in-process parser test seeing it.

    Run from `tmp_path` with home redirected there: if a regression let one of
    these parse, the scan it started would store its history under
    `./.jmo/history.db` and bump `~/.jmo/config.yml` -- the repository's and
    the developer's real ones, had it run from the repo root.
    """
    import os
    import subprocess
    import sys

    repo_root = Path(__file__).resolve().parents[2]
    env = {
        **os.environ,
        "PYTHONPATH": str(repo_root),
        "USERPROFILE": str(tmp_path),
        "HOME": str(tmp_path),
    }
    proc = subprocess.run(
        [sys.executable, "-m", "scripts.cli.jmo", *argv],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        cwd=str(tmp_path),
        env=env,
    )
    assert proc.returncode == 2, (proc.returncode, proc.stderr)
    assert "Traceback" not in proc.stderr, proc.stderr
    assert "error:" in proc.stderr, proc.stderr


@pytest.mark.parametrize(
    "argv", [["report", "results"], ["ci", "--repo", "."]], ids=["report", "ci"]
)
def test_profile_is_still_the_timing_flag_on_report_and_ci(argv):
    """`--profile` on `jmo report` / `jmo ci` is parse timing, not selection.

    It stays: with scan profiles gone the name no longer collides.
    """
    with patch("sys.argv", ["jmo", *argv, "--profile"]):
        assert parse_args().profile is True
    with patch("sys.argv", ["jmo", *argv]):
        assert parse_args().profile is False


def test_parse_args_multi_target_scanning(tmp_path: Path):
    """Test multi-target scanning arguments."""
    with patch(
        "sys.argv",
        [
            "jmo",
            "scan",
            "--repo",
            str(tmp_path),
            "--image",
            "nginx:latest",
            "--url",
            "https://example.com",
        ],
    ):
        args = parse_args()
        assert args.cmd == "scan"
        assert args.repo == str(tmp_path)
        assert args.image == ["nginx:latest"]  # repeatable (#1704)
        assert args.url == ["https://example.com"]  # repeatable (#1423)


# ========== Category 2: Error Handling Tests ==========


def test_parse_args_invalid_command(capsys):
    """Test error on invalid command."""
    with (
        patch("sys.argv", ["jmo", "invalid-command"]),
        patch("os.getenv", return_value=None),
    ):  # Disable pytest detection in parse_args
        with pytest.raises(SystemExit) as exc_info:
            parse_args()
        assert exc_info.value.code != 0
        captured = capsys.readouterr()
        assert "invalid choice" in captured.err


def test_parse_args_missing_required_subcommand(capsys):
    """Test error when no subcommand provided."""
    with (
        patch("sys.argv", ["jmo"]),
        patch("os.getenv", return_value=None),
    ):  # Disable pytest detection in parse_args
        with pytest.raises(SystemExit) as exc_info:
            parse_args()
        assert exc_info.value.code != 0


def test_parse_args_scan_missing_target():
    """Test scan without any target argument (should succeed, validation happens later)."""
    with patch("sys.argv", ["jmo", "scan"]):
        args = parse_args()
        assert args.cmd == "scan"
        # Validation happens in cmd_scan, not arg parsing


def test_parse_args_help_flag(capsys):
    """Test --help flag (should exit with code 0)."""
    with (
        patch("sys.argv", ["jmo", "--help"]),
        patch("os.getenv", return_value=None),
    ):  # Disable pytest detection in parse_args
        with pytest.raises(SystemExit) as exc_info:
            parse_args()
        assert exc_info.value.code == 0
        captured = capsys.readouterr()
        assert "usage:" in captured.out or "usage:" in captured.err


def test_parse_args_invalid_threads_value(capsys):
    """Test invalid --threads value."""
    with patch("sys.argv", ["jmo", "scan", "--repo", ".", "--threads", "invalid"]):
        with patch(
            "os.getenv", return_value=None
        ):  # Disable pytest detection in parse_args
            with pytest.raises(SystemExit) as exc_info:
                parse_args()
            assert exc_info.value.code != 0
            captured = capsys.readouterr()
            assert "invalid int value" in captured.err


def test_parse_args_invalid_timeout_value(capsys):
    """Test invalid --timeout value."""
    with patch("sys.argv", ["jmo", "scan", "--repo", ".", "--timeout", "invalid"]):
        with patch(
            "os.getenv", return_value=None
        ):  # Disable pytest detection in parse_args
            with pytest.raises(SystemExit) as exc_info:
                parse_args()
            assert exc_info.value.code != 0
            captured = capsys.readouterr()
            assert "invalid int value" in captured.err


# ========== Category 3: Helper Function Tests ==========


def test_merge_dict_basic():
    """Test _merge_dict with basic dictionaries."""
    a = {"key1": "value1", "key2": "value2"}
    b = {"key2": "new_value2", "key3": "value3"}

    result = _merge_dict(a, b)
    assert result["key1"] == "value1"
    assert result["key2"] == "new_value2"  # b overrides a
    assert result["key3"] == "value3"


def test_merge_dict_none_inputs():
    """Test _merge_dict with None inputs."""
    a = {"key1": "value1"}

    result1 = _merge_dict(a, None)
    assert result1 == a

    result2 = _merge_dict(None, a)
    assert result2 == a

    result3 = _merge_dict(None, None)
    assert result3 == {}


# ========== Category 4: Main Dispatch Tests ==========


@patch("scripts.cli.jmo.cmd_scan")
def test_main_dispatch_scan(mock_cmd_scan):
    """Test main dispatches to cmd_scan."""
    mock_cmd_scan.return_value = 0

    with patch("sys.argv", ["jmo", "scan", "--repo", "."]):
        exit_code = main()

    mock_cmd_scan.assert_called_once()
    assert exit_code == 0


@patch("scripts.cli.jmo.cmd_report")
def test_main_dispatch_report(mock_cmd_report):
    """Test main dispatches to cmd_report."""
    mock_cmd_report.return_value = 0

    with patch("sys.argv", ["jmo", "report", "results"]):
        exit_code = main()

    mock_cmd_report.assert_called_once()
    assert exit_code == 0


@patch("scripts.cli.jmo.cmd_ci")
def test_main_dispatch_ci(mock_cmd_ci):
    """Test main dispatches to cmd_ci."""
    mock_cmd_ci.return_value = 0

    with patch("sys.argv", ["jmo", "ci", "--repo", "."]):
        exit_code = main()

    mock_cmd_ci.assert_called_once()
    assert exit_code == 0


@patch("scripts.cli.jmo.cmd_wizard")
def test_main_dispatch_wizard(mock_cmd_wizard):
    """Test main dispatches to cmd_wizard."""
    mock_cmd_wizard.return_value = 0

    with patch("sys.argv", ["jmo", "wizard"]):
        exit_code = main()

    mock_cmd_wizard.assert_called_once()
    assert exit_code == 0


@patch("scripts.cli.jmo.cmd_adapters")
def test_main_dispatch_adapters(mock_cmd_adapters):
    """Test main dispatches to cmd_adapters."""
    mock_cmd_adapters.return_value = 0

    with patch("sys.argv", ["jmo", "adapters", "list"]):
        exit_code = main()

    mock_cmd_adapters.assert_called_once()
    assert exit_code == 0


@patch("scripts.cli.jmo.cmd_history")
def test_main_dispatch_history(mock_cmd_history):
    """Test main dispatches to cmd_history."""
    mock_cmd_history.return_value = 0

    with patch("sys.argv", ["jmo", "history", "list"]):
        exit_code = main()

    mock_cmd_history.assert_called_once()
    assert exit_code == 0


@patch("scripts.cli.jmo.cmd_trends")
def test_main_dispatch_trends(mock_cmd_trends):
    """Test main dispatches to cmd_trends."""
    mock_cmd_trends.return_value = 0

    with patch("sys.argv", ["jmo", "trends", "analyze"]):
        exit_code = main()

    mock_cmd_trends.assert_called_once()
    assert exit_code == 0


@patch("scripts.cli.jmo.cmd_diff")
def test_main_dispatch_diff(mock_cmd_diff):
    """Test main dispatches to cmd_diff."""
    mock_cmd_diff.return_value = 0

    with patch("sys.argv", ["jmo", "diff", "results-a", "results-b"]):
        exit_code = main()

    mock_cmd_diff.assert_called_once()
    assert exit_code == 0


def test_main_unknown_command(capsys):
    """Test main with unknown command."""
    with (
        patch("sys.argv", ["jmo", "unknown-cmd"]),
        patch("os.getenv", return_value=None),
    ):  # Disable pytest detection in parse_args
        with pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code != 0
        captured = capsys.readouterr()
        assert "invalid choice" in captured.err


def test_main_empty_namespace():
    """Test main with empty namespace (e.g., --help during pytest)."""
    args = argparse.Namespace()
    with patch("scripts.cli.jmo.parse_args", return_value=args):
        exit_code = main()
        assert exit_code == 0


# ========== Category 5: Policy and Schedule Commands ==========


def test_parse_args_policy_list():
    """Test policy list command."""
    with patch("sys.argv", ["jmo", "policy", "list"]):
        args = parse_args()
        assert args.cmd == "policy"
        assert args.policy_command == "list"


def test_parse_args_policy_validate():
    """Test policy validate command."""
    with patch("sys.argv", ["jmo", "policy", "validate", "zero-secrets"]):
        args = parse_args()
        assert args.cmd == "policy"
        assert args.policy_command == "validate"
        assert args.policy == "zero-secrets"


def test_parse_args_schedule_create():
    """Test schedule create command."""
    with patch(
        "sys.argv",
        [
            "jmo",
            "schedule",
            "create",
            "--name",
            "nightly-scan",
            "--cron",
            "0 2 * * *",
            "--repos-dir",
            "/srv/repos",
        ],
    ):
        args = parse_args()
        assert args.cmd == "schedule"
        assert args.schedule_action == "create"
        assert args.name == "nightly-scan"
        assert args.cron == "0 2 * * *"
        assert args.repos_dir == "/srv/repos"


def test_parse_args_schedule_list():
    """Test schedule list command."""
    with patch("sys.argv", ["jmo", "schedule", "list"]):
        args = parse_args()
        assert args.cmd == "schedule"
        assert args.schedule_action == "list"


# ========== Category 6: Attestation Commands ==========


def test_parse_args_attest_basic():
    """Test attest command."""
    with patch("sys.argv", ["jmo", "attest", "findings.json"]):
        args = parse_args()
        assert args.cmd == "attest"
        assert args.subject == "findings.json"


def test_parse_args_attest_with_sign():
    """Test attest with --sign flag."""
    with patch("sys.argv", ["jmo", "attest", "findings.json", "--sign"]):
        args = parse_args()
        assert args.cmd == "attest"
        assert args.sign is True


def test_parse_args_verify_basic():
    """Test verify command."""
    with patch("sys.argv", ["jmo", "verify", "findings.json"]):
        args = parse_args()
        assert args.cmd == "verify"
        assert args.subject == "findings.json"


# ========== Category 7: MCP Server Command ==========


def test_parse_args_mcp_server():
    """Test mcp-server command."""
    with patch("sys.argv", ["jmo", "mcp-server"]):
        args = parse_args()
        assert args.cmd == "mcp-server"


def test_parse_args_mcp_server_with_options():
    """Test mcp-server with custom options."""
    with patch(
        "sys.argv",
        [
            "jmo",
            "mcp-server",
            "--results-dir",
            "./results",
            "--repo-root",
            "/tmp/repo",
            "--api-key",
            "test-key",
        ],
    ):
        args = parse_args()
        assert args.cmd == "mcp-server"
        assert args.results_dir == "./results"
        assert args.repo_root == "/tmp/repo"
        assert args.api_key == "test-key"


# ========== Category 8: Logging Arguments ==========


def test_parse_args_logging_human_logs():
    """Test --human-logs flag."""
    with patch("sys.argv", ["jmo", "scan", "--repo", ".", "--human-logs"]):
        args = parse_args()
        assert args.cmd == "scan"
        assert args.human_logs is True


def test_parse_args_logging_log_level():
    """Test --log-level argument."""
    with patch("sys.argv", ["jmo", "scan", "--repo", ".", "--log-level", "DEBUG"]):
        args = parse_args()
        assert args.cmd == "scan"
        assert args.log_level == "DEBUG"


_LOG_LEVEL_SUBCOMMANDS = [
    ["scan", "--repo", "."],
    ["history", "stats"],
    ["attest", "findings.json"],
    ["verify", "findings.json"],
    ["mcp-server"],
]


@pytest.mark.parametrize("subcmd", _LOG_LEVEL_SUBCOMMANDS)
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("debug", "DEBUG"),
        ("INFO", "INFO"),
        ("warn", "WARN"),
        ("warning", "WARN"),
        ("WARNING", "WARN"),
        (" error ", "ERROR"),
    ],
)
def test_log_level_normalized_across_subcommands(subcmd, raw, expected):
    """Lowercase levels and WARNING normalize cleanly across all subcommands."""
    with patch("sys.argv", ["jmo", *subcmd, "--log-level", raw]):
        args = parse_args()
    assert args.log_level == expected


@pytest.mark.parametrize("subcmd", _LOG_LEVEL_SUBCOMMANDS)
@pytest.mark.parametrize("invalid", ["banana", "CRITICAL", "", "trace"])
def test_log_level_rejects_unknown_values_with_exit_2(subcmd, invalid, capsys):
    """Unknown --log-level words are rejected at parse time with exit 2."""
    with patch("sys.argv", ["jmo", *subcmd, "--log-level", invalid]):
        with pytest.raises(SystemExit) as exc:
            parse_args()
    assert exc.value.code == 2
    assert "expected one of DEBUG, INFO, WARN, ERROR" in capsys.readouterr().err


# ========== Category 9: History Database Arguments ==========


def test_parse_args_no_store_history():
    """Test --no-store-history flag."""
    with patch("sys.argv", ["jmo", "scan", "--repo", ".", "--no-store-history"]):
        args = parse_args()
        assert args.cmd == "scan"
        assert args.store_history is False


def test_parse_args_encrypt_findings():
    """Test --encrypt-findings flag."""
    with patch("sys.argv", ["jmo", "scan", "--repo", ".", "--encrypt-findings"]):
        args = parse_args()
        assert args.cmd == "scan"
        assert args.encrypt_findings is True


def test_parse_args_no_store_raw_findings():
    """Test --no-store-raw-findings flag."""
    with patch("sys.argv", ["jmo", "scan", "--repo", ".", "--no-store-raw-findings"]):
        args = parse_args()
        assert args.cmd == "scan"
        assert args.no_store_raw_findings is True


@pytest.fixture
def no_version_probe(monkeypatch):
    """Answer the pre-flight's version check without starting the tool.

    `_check_scan_tools` asks `ToolManager.check_tool` about each tool that is
    present, and that runs `<tool> --version` wherever the tool is installed.
    These tests are about the prompt, so any version will do. The rest of
    `check_tool` stays real: it only looks at the disk.
    """
    monkeypatch.setattr(
        "scripts.cli.tool_manager.ToolManager._get_tool_version",
        lambda self, tool_name, binary_path: ("1.0.0", None),
    )


@pytest.mark.usefixtures("no_version_probe")
class TestScanPreflightAtEOF:
    """A scan must not cancel itself because nobody was there to answer.

    Measured: launching `jmo scan --profile-name deep` as a detached process
    produced no results directory and zero bytes on stderr. Both pre-flight
    prompts guard only on `sys.stdin.isatty()`, which returns True while stdin
    is already at EOF (Git Bash on Windows, and any launcher that inherits a
    console but redirects nothing). `input()` then raises EOFError, and the
    handler returned `[], missing_names` - the *Cancel* branch - while the
    prompt on screen advertises `[2] Continue with available tools` as the
    default.

    `tool_commands.py` already reached the opposite conclusion for the install
    prompt and documents why: "EOF means nobody is there to answer, which is
    the same situation as a non-tty, so it takes the same branch: proceed."
    This pins the scan path to that same rule.
    """

    @staticmethod
    def _missing(name: str):
        status = MagicMock()
        status.name = name
        return status

    def _call(self, monkeypatch, *, isatty: bool, on_input):
        import scripts.cli.tool_manager as tool_manager
        from scripts.cli.jmo import _check_scan_tools

        monkeypatch.setattr(
            tool_manager,
            "get_missing_tools_for_scan",
            lambda tools, manager=None: (["trivy"], [self._missing("noseyparker")]),
        )
        monkeypatch.setattr("sys.stdin.isatty", lambda: isatty)
        monkeypatch.setattr("builtins.input", on_input)
        # Nobody to answer now means the install. A stand-in records what it
        # was asked for and installs nothing, so the tool stays missing.
        installs = self.installs = []

        class _Installer:
            def install_tool(self, name):
                installs.append(name)
                return SimpleNamespace(
                    success=False, message="stand-in installs nothing", warning=None
                )

        monkeypatch.setattr("scripts.cli.tool_installer.ToolInstaller", _Installer)
        # These cases are about what happens AT the prompt, so they have to
        # establish an environment that reaches it. isatty is no longer the
        # only gate: JMO_NON_INTERACTIVE/CI/DOCKER_CONTAINER now skip the
        # prompt outright (#1131). GitHub Actions sets CI=true, so without
        # this every case below took the non-interactive branch and the two
        # cancel tests failed on CI while passing locally.
        for name in ("JMO_NON_INTERACTIVE", "CI", "DOCKER_CONTAINER"):
            monkeypatch.delenv(name, raising=False)

        args = argparse.Namespace(allow_missing_tools=False)
        return _check_scan_tools(args, ["trivy", "noseyparker"])

    def test_eof_at_prompt_proceeds_with_available_tools(self, monkeypatch):
        """EOF must take the advertised default, not the Cancel branch."""

        def _eof(_prompt=""):
            raise EOFError

        to_scan, missing = self._call(monkeypatch, isatty=True, on_input=_eof)

        # Every requested tool goes ahead: the missing one gets a
        # `not installed` row rather than being removed (Phase 3).
        assert to_scan == ["trivy", "noseyparker"], (
            "EOF at the prompt dropped every tool, so the scan produced no "
            "results directory and said nothing about why"
        )
        assert missing == ["noseyparker"]
        assert self.installs == ["noseyparker"]

    def test_non_tty_proceeds_with_available_tools(self, monkeypatch):
        """The established non-interactive path, which now installs first."""

        def _never(_prompt=""):
            raise AssertionError("must not prompt when stdin is not a tty")

        to_scan, missing = self._call(monkeypatch, isatty=False, on_input=_never)

        assert to_scan == ["trivy", "noseyparker"]
        assert missing == ["noseyparker"]
        assert self.installs == ["noseyparker"]

    def test_explicit_cancel_still_cancels(self, monkeypatch):
        """A human typing 3 must still be able to abort - EOF is not consent."""
        available, missing = self._call(
            monkeypatch, isatty=True, on_input=lambda _p="": "3"
        )

        assert available == []

    def test_keyboard_interrupt_still_cancels(self, monkeypatch):
        """Ctrl-C is a person deciding to stop; EOF is the absence of a person.

        None, where [3] gives an empty list: `cmd_scan` exits 130 for Ctrl-C
        and 2 for [3] (#1703)."""

        def _interrupt(_prompt=""):
            raise KeyboardInterrupt

        available, missing = self._call(monkeypatch, isatty=True, on_input=_interrupt)

        assert available is None


@pytest.mark.usefixtures("no_version_probe")
class TestScanPreflightHonoursNonInteractive:
    """A console is not a person.

    A scan launched by a scheduler, a wrapper script or `Start-Process`
    inherits a console, so `sys.stdin.isatty()` is True while nobody will ever
    type into it. `input()` then blocks forever rather than raising EOFError,
    so the EOF guard above cannot help.

    Measured on Windows with `JMO_NON_INTERACTIVE=1` set and stdin attached to
    a hidden console: `jmo scan --profile-name deep` printed
    `6 of 29 tool(s) not installed ... Choice [2]:` and waited indefinitely --
    killed after 60s with no scanner started.

    `JMO_NON_INTERACTIVE` exists for exactly that case, and every other prompt
    in `jmo.py` already honours it (`_collect_email_opt_in`, and the
    dependency-install prompt after #958). This site was the omission against
    the file's own convention. Class of #958 and #789.
    """

    @staticmethod
    def _missing(name: str):
        status = MagicMock()
        status.name = name
        return status

    def _call(self, monkeypatch, env_var: str | None, value: str = "1"):
        import scripts.cli.tool_manager as tool_manager
        from scripts.cli.jmo import _check_scan_tools

        monkeypatch.setattr(
            tool_manager,
            "get_missing_tools_for_scan",
            lambda tools, manager=None: (["trivy"], [self._missing("noseyparker")]),
        )
        # A real console: the TTY check passes, so only the env var can stop
        # the prompt. If it does not, `input` fails the test rather than
        # hanging the suite.
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)

        def _never(_prompt=""):
            raise AssertionError(
                "the missing-tools prompt ran on a machine that declared "
                "itself non-interactive; a scheduled scan blocks here forever"
            )

        monkeypatch.setattr("builtins.input", _never)
        for name in ("JMO_NON_INTERACTIVE", "CI", "DOCKER_CONTAINER"):
            monkeypatch.delenv(name, raising=False)
        if env_var:
            monkeypatch.setenv(env_var, value)
        # Nobody to answer now means the install. A stand-in records what it
        # was asked for and installs nothing, so the tool stays missing.
        installs = self.installs = []

        class _Installer:
            def install_tool(self, name):
                installs.append(name)
                return SimpleNamespace(
                    success=False, message="stand-in installs nothing", warning=None
                )

        monkeypatch.setattr("scripts.cli.tool_installer.ToolInstaller", _Installer)

        args = argparse.Namespace(allow_missing_tools=False)
        return _check_scan_tools(args, ["trivy", "noseyparker"])

    @pytest.mark.parametrize(
        "env_var,value",
        [
            ("JMO_NON_INTERACTIVE", "1"),
            ("CI", "true"),
            ("DOCKER_CONTAINER", "1"),
        ],
    )
    def test_declared_non_interactive_takes_the_advertised_default(
        self, monkeypatch, env_var, value
    ):
        to_scan, missing = self._call(monkeypatch, env_var, value)

        # Nothing is asked. JMO_NON_INTERACTIVE and CI install the missing
        # tool first (tests/cli/test_scan_installs_missing_tools.py); inside
        # JMo's image nothing is installed. Here the install fails, so in each
        # case the missing tool stays in the scan.
        assert self.installs == (
            [] if env_var == "DOCKER_CONTAINER" else ["noseyparker"]
        )
        assert to_scan == ["trivy", "noseyparker"]
        assert missing == ["noseyparker"]

    def test_an_interactive_console_still_prompts(self, monkeypatch):
        """Control: without the variable, a real user still gets the choice.

        Without this, "never prompt" would pass the tests above just as well,
        and would be a much larger behaviour change than the one asked for.
        """
        import scripts.cli.tool_manager as tool_manager
        from scripts.cli.jmo import _check_scan_tools

        monkeypatch.setattr(
            tool_manager,
            "get_missing_tools_for_scan",
            lambda tools, manager=None: (["trivy"], [self._missing("noseyparker")]),
        )
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        for name in ("JMO_NON_INTERACTIVE", "CI", "DOCKER_CONTAINER"):
            monkeypatch.delenv(name, raising=False)

        asked = []
        monkeypatch.setattr("builtins.input", lambda _p="": asked.append(_p) or "3")

        available, _ = _check_scan_tools(
            argparse.Namespace(allow_missing_tools=False), ["trivy", "noseyparker"]
        )

        assert asked, "an interactive user was silently denied the prompt"
        assert available == [], "the user chose [3] Cancel and was overruled"


class TestScanPathLoggingIsReachable:
    """`--log-level` must reach the loggers the scan actually uses.

    `jmo.py` has a hand-rolled `_log()` that emits JSON and honours
    `--log-level`. Everything under `scripts/core` and `scripts/cli/scan_jobs`
    uses stdlib `logging`, which nothing ever configured. Measured:

        root level: WARNING   root handlers: []   isEnabledFor(DEBUG): False
        lastResort: <_StderrHandler <stderr> (WARNING)>

    Two consequences. The `idle` diagnostic added in d2c3641 - "implemented and
    installed, but this repository had nothing for it to look at", the third
    leg of the scanner's own three-state accounting - is logged at DEBUG and so
    was unreachable at every CLI flag setting. And the diagnostics that did
    appear went out through Python's `lastResort` handler, which has no
    formatter, so lines like "its findings are MISSING from this scan" were
    emitted bare while every other line was JSON - invisible to any consumer
    parsing the log stream.
    """

    def test_debug_level_reaches_scan_path_loggers(self, capsys):
        import logging

        from scripts.cli.jmo import configure_scan_logging

        configure_scan_logging(argparse.Namespace(log_level="DEBUG", human_logs=False))
        try:
            logging.getLogger("scripts.cli.scan_jobs.repository_scanner").debug(
                "IDLE-MARKER"
            )
            assert "IDLE-MARKER" in capsys.readouterr().err
        finally:
            configure_scan_logging(argparse.Namespace(log_level=None, human_logs=False))

    def test_default_level_suppresses_debug(self, capsys):
        """Without --log-level DEBUG the debug diagnostics stay out of the way."""
        import logging

        from scripts.cli.jmo import configure_scan_logging

        configure_scan_logging(argparse.Namespace(log_level=None, human_logs=False))
        logging.getLogger("scripts.cli.scan_jobs.repository_scanner").debug(
            "IDLE-MARKER"
        )
        assert "IDLE-MARKER" not in capsys.readouterr().err

    def test_scan_diagnostics_are_json_like_the_rest_of_the_stream(self, capsys):
        """An ERROR from the scan path must not arrive bare via lastResort."""
        import logging

        from scripts.cli.jmo import configure_scan_logging

        configure_scan_logging(argparse.Namespace(log_level=None, human_logs=False))
        try:
            logging.getLogger("scripts.cli.scan_jobs.repository_scanner").error(
                "findings are MISSING"
            )
            err = capsys.readouterr().err
            assert '"level"' in err and '"msg"' in err, (
                f"scan diagnostics are not machine-readable like _log()'s:\n{err}"
            )
        finally:
            configure_scan_logging(argparse.Namespace(log_level=None, human_logs=False))

    def test_reset_lets_caplog_see_info_from_scripts_loggers_again(self, caplog):
        """`configure_scan_logging` must not permanently break `caplog`.

        It puts an explicit level on the shared `scripts` logger. That makes
        every `scripts.*` child drop INFO records **at the source** -
        `logger.info()` checks `isEnabledFor`, which resolves the effective
        level by walking up to the nearest ancestor with an explicit one, and
        stops at `scripts`. `caplog.at_level(INFO)` raises the level of the
        *root* logger, which the walk never reaches, so it cannot compensate.

        Without a restore, one call anywhere in a pytest session empties
        `caplog.text` for every later INFO assertion against a `scripts.*`
        logger, in ordering-dependent ways that read exactly like flakes.

        Not hypothetical: six INFO-asserting tests in
        `tests/reporters/test_policy_reporter.py` failed this way across every
        CI platform while the two WARNING/ERROR-asserting tests beside them
        passed - the asymmetry that identifies the level as the cause. All six
        pass in isolation, and the set was written off as load flakes on that
        evidence before this was found.
        """
        import logging

        from scripts.cli.jmo import configure_scan_logging, reset_scan_logging

        scripts_logger = logging.getLogger("scripts")
        child = logging.getLogger("scripts.core.reporters.policy_reporter")

        # WARN is configure_scan_logging's default, i.e. the ordinary case -
        # every `jmo` subcommand configures logging, not just `scan`.
        configure_scan_logging(argparse.Namespace(log_level=None, human_logs=False))
        assert not child.isEnabledFor(logging.INFO), (
            "precondition: the scan's level does suppress INFO on scripts.* children"
        )

        reset_scan_logging()

        assert scripts_logger.propagate is True
        with caplog.at_level(logging.INFO):
            child.info("CAPLOG-MARKER")
        assert "CAPLOG-MARKER" in caplog.text, (
            "caplog cannot see an INFO record from a scripts.* logger after a "
            "jmo command configured logging - the scan's level leaked past it"
        )


# ========== Scan: nothing scanned is not a success (#806) ==========


class TestScanExitsNonZeroWhenNothingWasScanned:
    """`jmo scan --repo "$REPO" || exit 1` used to pass when $REPO was a typo.

    cmd_scan returned 0 whenever discovery came up empty, so a CI gate reported
    success for a scan that never ran. Same call as #788 made for
    `jmo tools check`.

    It is 2 and not 1 (#1703): 1 says a check ran and the answer is negative,
    and here nothing was checked.
    """

    @staticmethod
    def _run(argv):
        """Run cmd_scan with tool pre-flight neutralised.

        cmd_scan used to bail when no requested tool was installed, before
        discovery ever ran, and return 1 (silently - #811). On a runner without
        trufflehog that made the two exit-code tests below pass for entirely
        the wrong reason: they were green while never reaching the code under
        test. The missing-tool exit now comes after discovery and returns the
        same 2 as these, so the code alone still cannot tell them apart.
        Pinning the pre-flight keeps these tests about target discovery.
        """
        from scripts.cli.jmo import cmd_scan, parse_args

        with patch("sys.argv", argv):
            args = parse_args()

        with patch(
            "scripts.cli.jmo._check_scan_tools",
            side_effect=lambda _a, requested: (list(requested), []),
        ):
            return cmd_scan(args)

    def test_missing_repo_path_fails(self, tmp_path, capsys):
        rc = self._run(
            [
                "jmo",
                "scan",
                "--repo",
                str(tmp_path / "definitely-not-here"),
                "--results-dir",
                str(tmp_path / "out"),
                "--tools",
                "trufflehog",
                "--no-store-history",
            ]
        )
        assert rc == 2, "nothing was scanned, so 2: neither success nor 1"
        # Asserting the exit code alone is not enough: several earlier bail-outs
        # also return non-zero, so this must confirm it failed *here* (#811).
        assert "Every target was rejected" in capsys.readouterr().err

    def test_no_target_flag_at_all_fails(self, tmp_path, capsys):
        rc = self._run(
            [
                "jmo",
                "scan",
                "--results-dir",
                str(tmp_path / "out"),
                "--tools",
                "trufflehog",
                "--no-store-history",
            ]
        )
        assert rc == 2
        # Asking for nothing stays a distinct message from asking for something
        # that does not exist.
        assert "No scan targets provided" in capsys.readouterr().err

    def test_the_rejected_target_is_named_in_the_log(self, tmp_path, caplog):
        import logging

        missing = tmp_path / "typo-here"
        with caplog.at_level(logging.WARNING):
            self._run(
                [
                    "jmo",
                    "scan",
                    "--repo",
                    str(missing),
                    "--results-dir",
                    str(tmp_path / "out"),
                    "--tools",
                    "trufflehog",
                    "--no-store-history",
                ]
            )

        assert "typo-here" in caplog.text, (
            "the rejected path must appear on some stream; the old message named "
            f"no target at all:\n{caplog.text}"
        )

    def test_a_terraform_state_file_alone_fails(self, tmp_path, capsys):
        """No tool JMo runs reads Terraform state: its scan read nothing and
        ended clean. Refused, it was the only target, so nothing was scanned."""
        state = tmp_path / "terraform.tfstate"
        state.write_bytes(b'{"version": 4, "serial": 1, "lineage": "l"}')

        rc = self._run(
            [
                "jmo",
                "scan",
                "--terraform-state",
                str(state),
                "--results-dir",
                str(tmp_path / "out"),
                "--tools",
                "trivy",
                "checkov",
                "--no-store-history",
            ]
        )

        assert rc == 2
        # One JSON record a line: parsed, a Windows path is not escaped.
        errors = [
            record["msg"]
            for line in capsys.readouterr().err.splitlines()
            if line.startswith("{")
            for record in [json.loads(line)]
            if record["level"] == "ERROR"
        ]
        assert errors == [
            "Every target was rejected, so nothing was scanned: "
            f"--terraform-state {state}: is Terraform state, "
            "which no tool JMo runs reads"
        ]
