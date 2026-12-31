"""`jmo wizard --policy NAME` reaches the native command the wizard runs.

The names `--policy` gave never reached the command the wizard ran: that was
`jmo scan`, which has no `--policy`, or `jmo ci` without them when a threshold
was chosen. So with no threshold and no default policies, `jmo wizard --yes
--policy NAME` could exit 0 without evaluating NAME, and say nothing about a
NAME that is no policy's. `jmo ci` has `--policy`, and its report evaluates each
name and warns about one that matches no policy, so a native wizard now runs
`jmo ci` with each name. When policy evaluation is not enabled
(`--skip-policies`, or OPA missing under `--yes`), the command is the one it
was.

A Docker command is left as it was. The container does not mount
`~/.jmo/policies`, so a name there could find the built-in policy that the
user's own one replaces, and an enforced gate could pass on the wrong policy.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Import modules before patching (required for patch decorators to work)
import scripts.cli.tool_manager  # noqa: F401
from scripts.cli import wizard
from scripts.cli.jmo import build_parser
from scripts.cli.wizard import run_wizard
from scripts.cli.wizard_flows.command_builder import build_command_parts
from scripts.cli.wizard_flows.config_models import TargetConfig, WizardConfig

NAMES = ["gatecheck", "zero-secrets"]


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    WizardConfig.set_db_path(None)
    cfg = WizardConfig()
    cfg.results_dir = "results"
    cfg.target.type = "repo"
    cfg.target.repo_mode = "repo"
    cfg.target.repo_path = str(tmp_path / "repo")
    yield cfg
    WizardConfig.set_db_path(None)


def _parsed(parts: list[str]):
    """The native command as `jmo` itself reads it: the parser is the only oracle
    for whether the generated command carries the names where the report finds
    them."""
    return build_parser().parse_args(parts[parts.index("jmo") + 1 :])


def test_each_policy_name_reaches_the_report_of_the_command_run(config):
    config.policies = list(NAMES)

    args = _parsed(build_command_parts(config))

    # `jmo scan` defines no --policy: only `jmo ci` hands names to its report.
    assert args.cmd == "ci"
    assert args.policies == NAMES
    # No threshold was chosen, so none is added with the switch to `jmo ci`.
    assert args.fail_on is None


@pytest.mark.parametrize("fail_on", ["", "high"], ids=["no-threshold", "threshold"])
def test_a_docker_command_is_the_one_it_was(config, fail_on):
    """The container cannot see `~/.jmo/policies`: a `--policy` there would
    evaluate the built-in policy of that name in place of the user's own."""
    config.use_docker = True
    config.fail_on = fail_on
    without = build_command_parts(config)
    config.policies = list(NAMES)

    assert build_command_parts(config) == without


def test_without_a_policy_the_command_is_still_jmo_scan(config):
    args = _parsed(build_command_parts(config))

    assert args.cmd == "scan"
    assert "--policy" not in build_command_parts(config)


def test_a_threshold_and_a_policy_are_both_kept(config):
    config.fail_on = "high"
    config.policies = ["gatecheck"]

    args = _parsed(build_command_parts(config))

    assert args.cmd == "ci"
    assert args.fail_on == "HIGH"
    assert args.policies == ["gatecheck"]


def _run_yes(tmp_path: Path, mock_scan: MagicMock, **kwargs) -> WizardConfig:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    mock_scan.return_value = 0
    result = run_wizard(
        yes=True, target_type="repo", target=str(repo), use_docker=False, **kwargs
    )
    assert result == 0
    mock_scan.assert_called_once()
    return mock_scan.call_args[0][0]


@patch("scripts.cli.wizard.execute_scan")
@patch("scripts.cli.wizard._check_policy_tools", return_value=(True, True))
@patch("scripts.cli.wizard.check_tools_for_matrix", return_value=(True, []))
def test_yes_runs_the_scan_with_the_names_when_opa_is_there(
    _tools, mock_policy, mock_scan, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    config = _run_yes(tmp_path, mock_scan, policies=list(NAMES))

    assert mock_policy.call_args.args[0] == NAMES
    assert config.policies == NAMES
    args = _parsed(build_command_parts(config))
    assert (args.cmd, args.policies) == ("ci", NAMES)


@patch("scripts.cli.wizard.execute_scan")
@patch("scripts.cli.wizard._check_policy_tools", return_value=(True, False))
@patch("scripts.cli.wizard.check_tools_for_matrix", return_value=(True, []))
def test_yes_without_opa_drops_the_names_it_said_it_would_not_evaluate(
    _tools, _policy, mock_scan, tmp_path, monkeypatch
):
    """Under `--yes` with OPA missing, the pre-flight says it continues without
    policy evaluation, so the command does not ask for it."""
    monkeypatch.chdir(tmp_path)
    config = _run_yes(tmp_path, mock_scan, policies=list(NAMES))

    assert config.policies == []
    assert _parsed(build_command_parts(config)).cmd == "scan"


@patch("scripts.cli.wizard.execute_scan")
@patch("scripts.cli.wizard.check_tools_for_matrix", return_value=(True, []))
def test_skip_policies_wins_over_policy(_tools, mock_scan, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = _run_yes(tmp_path, mock_scan, policies=list(NAMES), skip_policies=True)

    assert config.policies == []
    assert "--policy" not in build_command_parts(config)


def test_both_helps_say_the_same_about_skip_policies(monkeypatch, capsys):
    """`jmo wizard` and `python -m scripts.cli.wizard` each define the options
    themselves, so a help text corrected in one can stay wrong in the other."""
    monkeypatch.setenv("COLUMNS", "1000")  # each option on one line
    said = []
    for argv, start in (
        (["jmo", "wizard", "--help"], lambda: build_parser().parse_args()),
        (["wizard.py", "--help"], wizard.main),
    ):
        monkeypatch.setattr("sys.argv", argv)
        with pytest.raises(SystemExit) as ended:
            start()
        assert ended.value.code == 0
        lines = [line.split() for line in capsys.readouterr().out.splitlines()]
        (words,) = [line for line in lines if line[:1] == ["--skip-policies"]]
        assert len(words) > 1, argv
        said.append(words)

    assert said[0] == said[1]


def test_the_wizard_that_asks_questions_runs_the_scan_with_the_names_too(
    tmp_path, monkeypatch
):
    """Without `--yes`, the names reach the scan's command the same way; the
    offer to evaluate more policies after the scan is not what this is about."""
    monkeypatch.chdir(tmp_path)
    target = TargetConfig()
    target.type = "repo"
    target.repo_mode = "repo"
    target.repo_path = str(tmp_path)
    mock_scan = MagicMock(return_value=0)
    for name, value in {
        "stdin_closed": lambda: False,
        "select_execution_mode": lambda force_docker=False: False,
        "select_target_type": lambda: "repo",
        "check_tools_for_matrix": lambda **kwargs: (True, []),
        "_check_policy_tools": lambda *args, **kwargs: (True, True),
        "configure_repo_target": lambda: target,
        "configure_advanced": lambda manager, tools: (None, None, ""),
        "review_and_confirm": lambda config, manager, tools: True,
        "execute_scan": mock_scan,
        "offer_policy_evaluation_after_scan": lambda *args: None,
        "offer_trend_analysis_after_scan": lambda *args: None,
    }.items():
        monkeypatch.setattr(wizard, name, value)
    monkeypatch.setattr(
        "scripts.cli.scan_utils.check_version_drift_before_scan",
        lambda *args, **kwargs: True,
    )

    assert wizard.run_wizard(policies=list(NAMES)) == 0

    config = mock_scan.call_args[0][0]
    args = _parsed(build_command_parts(config))
    assert (args.cmd, args.policies) == ("ci", NAMES)
