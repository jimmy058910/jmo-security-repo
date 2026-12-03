#!/usr/bin/env python3
"""
Unit tests for report_orchestrator.py policy integration.

This test suite verifies that:
1. CLI policies take precedence over config policies
2. Config policies are used when CLI not specified
3. Environment variables override config (via load_config_with_env_overrides)
4. Policy evaluation is skipped when disabled
5. fail_on_violation causes appropriate exit codes
6. auto_evaluate controls automatic policy evaluation

Target Coverage: ≥90%
"""

import argparse
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def sample_findings():
    """Sample findings for testing."""
    return [
        {
            "schemaVersion": "1.2.0",
            "id": "finding-1",
            "ruleId": "secret-001",
            "severity": "HIGH",
            "tool": {"name": "trufflehog", "version": "3.0.0"},
            "location": {"path": "config.py", "startLine": 10},
            "message": "Hardcoded secret detected",
        },
        {
            "schemaVersion": "1.2.0",
            "id": "finding-2",
            "ruleId": "xss-001",
            "severity": "MEDIUM",
            "tool": {"name": "semgrep", "version": "1.0.0"},
            "location": {"path": "app.py", "startLine": 20},
            "message": "Potential XSS vulnerability",
        },
    ]


@pytest.fixture
def mock_log_fn():
    """Mock logging function."""

    def _log(args, level, message):
        print(f"[{level}] {message}")

    return _log


def write_findings_json(tmp_path: Path, findings: list):
    """Helper to write findings.json for testing."""
    results_dir = tmp_path / "results"
    # A target folder, as a scan leaves: `cmd_report` refuses a directory
    # holding no scan output.
    (results_dir / "individual-repos" / "repo").mkdir(parents=True, exist_ok=True)
    summaries_dir = results_dir / "summaries"
    summaries_dir.mkdir(parents=True, exist_ok=True)

    findings_file = summaries_dir / "findings.json"
    findings_file.write_text(
        json.dumps({"meta": {}, "findings": findings}), encoding="utf-8"
    )

    return results_dir


def test_report_uses_config_policy_defaults(
    tmp_path, sample_findings, mock_log_fn, monkeypatch
):
    """Test that config policy defaults are used when CLI not specified."""
    from scripts.cli.report_orchestrator import cmd_report

    # Create jmo.yml with policy config
    jmo_yml = tmp_path / "jmo.yml"
    jmo_yml.write_text(
        """
policy:
  enabled: true
  auto_evaluate: true
  default_policies:
    - owasp-top-10
    - zero-secrets
outputs:
  - json
  - md
""",
        encoding="utf-8",
    )

    results_dir = write_findings_json(tmp_path, sample_findings)

    args = argparse.Namespace(
        config=str(jmo_yml),
        results_dir_pos=str(results_dir),
        results_dir_opt=None,
        results_dir=str(results_dir),
        out=None,
        profile=False,
        threads=None,
        fail_on=None,
        policies=None,  # No CLI policies
        store_history=False,
    )

    # Mock policy evaluation to avoid ImportError
    with patch("scripts.core.reporters.policy_reporter.evaluate_policies") as mock_eval:
        mock_eval.return_value = {
            "owasp-top-10": MagicMock(passed=True),
            "zero-secrets": MagicMock(passed=True),
        }

        with patch("scripts.core.reporters.policy_reporter.write_policy_report"):
            with patch("scripts.core.reporters.policy_reporter.write_policy_json"):
                with patch(
                    "scripts.core.reporters.policy_reporter.write_policy_summary_md"
                ):
                    result = cmd_report(args, mock_log_fn)

    # Should use config policies
    assert mock_eval.called
    call_args = mock_eval.call_args
    assert "owasp-top-10" in call_args[0][1]
    assert "zero-secrets" in call_args[0][1]
    assert result == 0


def test_report_cli_policies_override_config(tmp_path, sample_findings, mock_log_fn):
    """Test that CLI policies take precedence over config."""
    from scripts.cli.report_orchestrator import cmd_report

    # Create jmo.yml with different policies
    jmo_yml = tmp_path / "jmo.yml"
    jmo_yml.write_text(
        """
policy:
  enabled: true
  auto_evaluate: true
  default_policies:
    - owasp-top-10
outputs:
  - json
""",
        encoding="utf-8",
    )

    results_dir = write_findings_json(tmp_path, sample_findings)

    args = argparse.Namespace(
        config=str(jmo_yml),
        results_dir_pos=str(results_dir),
        results_dir_opt=None,
        results_dir=str(results_dir),
        out=None,
        profile=False,
        threads=None,
        fail_on=None,
        policies=["zero-secrets"],  # CLI policy should override
        store_history=False,
    )

    with patch("scripts.core.reporters.policy_reporter.evaluate_policies") as mock_eval:
        mock_eval.return_value = {"zero-secrets": MagicMock(passed=True)}

        with patch("scripts.core.reporters.policy_reporter.write_policy_report"):
            with patch("scripts.core.reporters.policy_reporter.write_policy_json"):
                with patch(
                    "scripts.core.reporters.policy_reporter.write_policy_summary_md"
                ):
                    result = cmd_report(args, mock_log_fn)

    # Should use CLI policy (zero-secrets), not config policy (owasp-top-10)
    assert mock_eval.called
    call_args = mock_eval.call_args
    assert call_args[0][1] == ["zero-secrets"]
    assert result == 0


def test_report_policy_disabled_skips_evaluation(
    tmp_path, sample_findings, mock_log_fn
):
    """Test that policy evaluation is skipped when disabled."""
    from scripts.cli.report_orchestrator import cmd_report

    jmo_yml = tmp_path / "jmo.yml"
    jmo_yml.write_text(
        """
policy:
  enabled: false
  default_policies:
    - owasp-top-10
outputs:
  - json
""",
        encoding="utf-8",
    )

    results_dir = write_findings_json(tmp_path, sample_findings)

    args = argparse.Namespace(
        config=str(jmo_yml),
        results_dir_pos=str(results_dir),
        results_dir_opt=None,
        results_dir=str(results_dir),
        out=None,
        profile=False,
        threads=None,
        fail_on=None,
        policies=None,
        store_history=False,
    )

    with patch("scripts.core.reporters.policy_reporter.evaluate_policies") as mock_eval:
        result = cmd_report(args, mock_log_fn)

    # Should NOT call evaluate_policies
    assert not mock_eval.called
    assert result == 0


def test_report_auto_evaluate_false_skips_evaluation(
    tmp_path, sample_findings, mock_log_fn
):
    """Test that auto_evaluate=false skips automatic policy evaluation."""
    from scripts.cli.report_orchestrator import cmd_report

    jmo_yml = tmp_path / "jmo.yml"
    jmo_yml.write_text(
        """
policy:
  enabled: true
  auto_evaluate: false
  default_policies:
    - owasp-top-10
outputs:
  - json
""",
        encoding="utf-8",
    )

    results_dir = write_findings_json(tmp_path, sample_findings)

    args = argparse.Namespace(
        config=str(jmo_yml),
        results_dir_pos=str(results_dir),
        results_dir_opt=None,
        results_dir=str(results_dir),
        out=None,
        profile=False,
        threads=None,
        fail_on=None,
        policies=None,  # No CLI policies
        store_history=False,
    )

    with patch("scripts.core.reporters.policy_reporter.evaluate_policies") as mock_eval:
        result = cmd_report(args, mock_log_fn)

    # Should NOT call evaluate_policies (auto_evaluate=false)
    assert not mock_eval.called
    assert result == 0


def test_report_fail_on_violation_returns_exit_code_1(
    tmp_path, sample_findings, mock_log_fn
):
    """Test that fail_on_violation causes exit code 1 when policies fail."""
    from scripts.cli.report_orchestrator import cmd_report

    jmo_yml = tmp_path / "jmo.yml"
    jmo_yml.write_text(
        """
policy:
  enabled: true
  auto_evaluate: true
  default_policies:
    - zero-secrets
  fail_on_violation: true
outputs:
  - json
""",
        encoding="utf-8",
    )

    results_dir = write_findings_json(tmp_path, sample_findings)

    args = argparse.Namespace(
        config=str(jmo_yml),
        results_dir_pos=str(results_dir),
        results_dir_opt=None,
        results_dir=str(results_dir),
        out=None,
        profile=False,
        threads=None,
        fail_on=None,
        policies=None,
        store_history=False,
    )

    # Mock policy failure
    with patch("scripts.core.reporters.policy_reporter.evaluate_policies") as mock_eval:
        mock_eval.return_value = {
            "zero-secrets": MagicMock(passed=False)  # Policy FAILED
        }

        with patch("scripts.core.reporters.policy_reporter.write_policy_report"):
            with patch("scripts.core.reporters.policy_reporter.write_policy_json"):
                with patch(
                    "scripts.core.reporters.policy_reporter.write_policy_summary_md"
                ):
                    result = cmd_report(args, mock_log_fn)

    # Should return 1 due to fail_on_violation=true and policy failure
    assert result == 1


def test_report_fail_on_violation_false_returns_exit_code_0(
    tmp_path, sample_findings, mock_log_fn
):
    """Test that fail_on_violation=false returns 0 even when policies fail."""
    from scripts.cli.report_orchestrator import cmd_report

    jmo_yml = tmp_path / "jmo.yml"
    jmo_yml.write_text(
        """
policy:
  enabled: true
  auto_evaluate: true
  default_policies:
    - zero-secrets
  fail_on_violation: false
outputs:
  - json
""",
        encoding="utf-8",
    )

    results_dir = write_findings_json(tmp_path, sample_findings)

    args = argparse.Namespace(
        config=str(jmo_yml),
        results_dir_pos=str(results_dir),
        results_dir_opt=None,
        results_dir=str(results_dir),
        out=None,
        profile=False,
        threads=None,
        fail_on=None,
        policies=None,
        store_history=False,
    )

    # Mock policy failure
    with patch("scripts.core.reporters.policy_reporter.evaluate_policies") as mock_eval:
        mock_eval.return_value = {
            "zero-secrets": MagicMock(passed=False)  # Policy FAILED
        }

        with patch("scripts.core.reporters.policy_reporter.write_policy_report"):
            with patch("scripts.core.reporters.policy_reporter.write_policy_json"):
                with patch(
                    "scripts.core.reporters.policy_reporter.write_policy_summary_md"
                ):
                    result = cmd_report(args, mock_log_fn)

    # Should return 0 (fail_on_violation=false)
    assert result == 0


def test_report_environment_variable_override(
    tmp_path, sample_findings, mock_log_fn, monkeypatch
):
    """Test that environment variables override config."""
    from scripts.cli.report_orchestrator import cmd_report

    jmo_yml = tmp_path / "jmo.yml"
    jmo_yml.write_text(
        """
policy:
  enabled: true
  auto_evaluate: true
  default_policies:
    - owasp-top-10
outputs:
  - json
""",
        encoding="utf-8",
    )

    # Override with environment variable
    monkeypatch.setenv("JMO_POLICY_DEFAULT_POLICIES", "pci-dss,hipaa-compliance")

    results_dir = write_findings_json(tmp_path, sample_findings)

    args = argparse.Namespace(
        config=str(jmo_yml),
        results_dir_pos=str(results_dir),
        results_dir_opt=None,
        results_dir=str(results_dir),
        out=None,
        profile=False,
        threads=None,
        fail_on=None,
        policies=None,  # No CLI policies
        store_history=False,
    )

    with patch("scripts.core.reporters.policy_reporter.evaluate_policies") as mock_eval:
        mock_eval.return_value = {
            "pci-dss": MagicMock(passed=True),
            "hipaa-compliance": MagicMock(passed=True),
        }

        with patch("scripts.core.reporters.policy_reporter.write_policy_report"):
            with patch("scripts.core.reporters.policy_reporter.write_policy_json"):
                with patch(
                    "scripts.core.reporters.policy_reporter.write_policy_summary_md"
                ):
                    result = cmd_report(args, mock_log_fn)

    # Should use env var policies (pci-dss, hipaa-compliance), not config (owasp-top-10)
    assert mock_eval.called
    call_args = mock_eval.call_args
    assert "pci-dss" in call_args[0][1]
    assert "hipaa-compliance" in call_args[0][1]
    assert result == 0


def test_report_combined_exit_code(tmp_path, sample_findings, mock_log_fn):
    """Test that both severity threshold and policy violations combine exit codes."""
    from scripts.cli.report_orchestrator import cmd_report

    jmo_yml = tmp_path / "jmo.yml"
    jmo_yml.write_text(
        """
policy:
  enabled: true
  auto_evaluate: true
  default_policies:
    - zero-secrets
  fail_on_violation: true
fail_on: HIGH
outputs:
  - json
""",
        encoding="utf-8",
    )

    # Findings include HIGH severity (should trigger fail_on threshold)
    results_dir = write_findings_json(tmp_path, sample_findings)

    args = argparse.Namespace(
        config=str(jmo_yml),
        results_dir_pos=str(results_dir),
        results_dir_opt=None,
        results_dir=str(results_dir),
        out=None,
        profile=False,
        threads=None,
        fail_on=None,  # Use config fail_on
        policies=None,
        store_history=False,
    )

    # Mock policy failure
    with patch("scripts.core.reporters.policy_reporter.evaluate_policies") as mock_eval:
        mock_eval.return_value = {
            "zero-secrets": MagicMock(passed=False)  # Policy FAILED
        }

        with patch("scripts.core.reporters.policy_reporter.write_policy_report"):
            with patch("scripts.core.reporters.policy_reporter.write_policy_json"):
                with patch(
                    "scripts.core.reporters.policy_reporter.write_policy_summary_md"
                ):
                    result = cmd_report(args, mock_log_fn)

    # Should return 1 (both severity threshold and policy violation triggered)
    assert result == 1


# ========== COVERAGE TARGET: ≥90% ====================
# Run: pytest tests/unit/test_report_orchestrator_policy.py -v --cov=scripts.cli.report_orchestrator --cov-report=term-missing


# --- Fail closed: an enforced policy with no verdict is not a pass ----------
#
# With enforcement on, every requested policy that produced no verdict used to
# log a warning and exit 0: OPA missing, a name matching no policy, an
# evaluation error. Measured from an installed v1.1.1 wheel, which shipped no
# policy at all, a verified secret under `zero-secrets` exited 0. These run the
# real `evaluate_policies` where they can, so the reason it records is the one
# the user reads.


def _policy_args(tmp_path, findings, *, enforce, policies):
    jmo_yml = tmp_path / "jmo.yml"
    jmo_yml.write_text(
        "policy:\n  enabled: true\noutputs:\n  - json\n", encoding="utf-8"
    )
    results_dir = write_findings_json(tmp_path, findings)
    return argparse.Namespace(
        config=str(jmo_yml),
        results_dir_pos=str(results_dir),
        results_dir_opt=None,
        results_dir=str(results_dir),
        out=None,
        profile=False,
        threads=None,
        fail_on=None,
        policies=policies,
        fail_on_policy_violation=enforce,
        store_history=False,
    )


class _Log:
    """A `_log_fn` that keeps what it was given."""

    def __init__(self):
        self.lines = []

    def __call__(self, args, level, message):
        self.lines.append((level, message))

    def at(self, level):
        return [m for lv, m in self.lines if lv == level]


@pytest.fixture
def no_user_policies(tmp_path, monkeypatch):
    """Keep the developer's ~/.jmo/policies out of discovery."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))


def _engine(evaluate):
    """A PolicyEngine stand-in: OPA is not needed to reach the verdict logic."""
    engine = MagicMock()
    engine.evaluate.side_effect = evaluate
    return MagicMock(return_value=engine)


def test_enforced_report_fails_when_opa_is_missing(
    tmp_path, sample_findings, no_user_policies
):
    from scripts.cli.report_orchestrator import cmd_report
    from scripts.core.exceptions import OPANotFoundException

    args = _policy_args(
        tmp_path, sample_findings, enforce=True, policies=["zero-secrets"]
    )
    log = _Log()
    with patch(
        "scripts.core.reporters.policy_reporter.PolicyEngine",
        side_effect=OPANotFoundException(),
    ):
        result = cmd_report(args, log)

    assert result == 2
    errors = log.at("ERROR")
    assert any("'zero-secrets' could not be evaluated" in e for e in errors), errors
    assert any("OPA not installed" in e for e in errors), errors


def test_enforced_report_fails_on_a_policy_name_that_matches_nothing(
    tmp_path, sample_findings, no_user_policies
):
    from scripts.cli.report_orchestrator import cmd_report

    args = _policy_args(
        tmp_path, sample_findings, enforce=True, policies=["zero-secret"]
    )
    log = _Log()
    with patch("scripts.core.reporters.policy_reporter.PolicyEngine", _engine(None)):
        result = cmd_report(args, log)

    assert result == 2
    errors = log.at("ERROR")
    assert any(
        "'zero-secret' could not be evaluated: no such policy" in e for e in errors
    ), errors
    # The reason lists what would have worked, so the missing "s" is visible.
    assert any("zero-secrets" in e for e in errors), errors


def test_enforced_report_fails_when_one_of_two_policies_errors(
    tmp_path, sample_findings, no_user_policies
):
    """The other policy ran and passed; that must not carry the pair."""
    from scripts.cli.report_orchestrator import cmd_report
    from scripts.core.policy_engine import PolicyResult

    def evaluate(findings, policy_path):
        if policy_path.stem == "owasp-top-10":
            raise RuntimeError("Policy evaluation error: rego_parse_error")
        return PolicyResult(policy_name=policy_path.stem, passed=True)

    args = _policy_args(
        tmp_path,
        sample_findings,
        enforce=True,
        policies=["zero-secrets", "owasp-top-10"],
    )
    log = _Log()
    with patch(
        "scripts.core.reporters.policy_reporter.PolicyEngine", _engine(evaluate)
    ):
        result = cmd_report(args, log)

    assert result == 2
    errors = log.at("ERROR")
    assert any(
        "'owasp-top-10' could not be evaluated" in e and "rego_parse_error" in e
        for e in errors
    ), errors
    assert not any("'zero-secrets' could not" in e for e in errors), errors


def test_enforced_failed_verdict_survives_a_report_that_cannot_be_written(
    tmp_path, sample_findings, no_user_policies
):
    """The reports were written before the verdict was read, so an OSError on
    the write skipped the verdict and a FAILED policy exited 0."""
    from scripts.cli.report_orchestrator import cmd_report
    from scripts.core.policy_engine import PolicyResult

    def evaluate(findings, policy_path):
        return PolicyResult(policy_name=policy_path.stem, passed=False)

    args = _policy_args(
        tmp_path, sample_findings, enforce=True, policies=["zero-secrets"]
    )
    with (
        patch("scripts.core.reporters.policy_reporter.PolicyEngine", _engine(evaluate)),
        patch(
            "scripts.core.reporters.policy_reporter.write_policy_report",
            side_effect=PermissionError("read-only summaries"),
        ),
    ):
        result = cmd_report(args, _Log())

    assert result == 1


@pytest.mark.parametrize(
    ("allow", "expected", "kind"),
    [
        (True, 0, None),
        (False, 1, None),
        ("false", 2, "string"),
        (1, 2, "number"),
        (0, 2, "number"),
        (None, 2, "null"),
    ],
)
def test_enforced_report_passes_only_on_true_and_fails_only_on_false(
    tmp_path, sample_findings, no_user_policies, allow, expected, kind
):
    """`allow` was read by its truthiness, so an enforced gate passed on "false"
    or 1 and failed on 0 or null (#1778). Any value but true or false is no
    verdict: exit 2, with an error that names the policy and the value's type.

    Only OPA itself is replaced, so the engine's own parsing decides."""
    from scripts.cli.report_orchestrator import cmd_report
    from scripts.core.policy_engine import PolicyEngine

    opa = subprocess.CompletedProcess(
        args=["opa", "eval"],
        returncode=0,
        stdout=json.dumps({"result": [{"expressions": [{"value": {"allow": allow}}]}]}),
        stderr="",
    )
    args = _policy_args(
        tmp_path, sample_findings, enforce=True, policies=["zero-secrets"]
    )
    log = _Log()
    with (
        patch.object(PolicyEngine, "_verify_opa_available"),
        patch.object(PolicyEngine, "_run_opa", return_value=opa),
    ):
        result = cmd_report(args, log)

    assert result == expected, log.lines
    if kind is not None:
        assert any(
            "'zero-secrets' could not be evaluated" in e and f"type {kind}" in e
            for e in log.at("ERROR")
        ), log.lines


def test_without_enforcement_missing_opa_only_warns(
    tmp_path, sample_findings, no_user_policies
):
    """The other half of the contract, kept from before: warn and exit 0."""
    from scripts.cli.report_orchestrator import cmd_report
    from scripts.core.exceptions import OPANotFoundException

    args = _policy_args(
        tmp_path, sample_findings, enforce=False, policies=["zero-secrets"]
    )
    log = _Log()
    with patch(
        "scripts.core.reporters.policy_reporter.PolicyEngine",
        side_effect=OPANotFoundException(),
    ):
        result = cmd_report(args, log)

    assert result == 0
    assert any("Policy evaluation skipped" in w for w in log.at("WARN")), log.lines
    assert not log.at("ERROR"), log.lines


def test_without_enforcement_an_unknown_policy_name_only_warns(
    tmp_path, sample_findings, no_user_policies, caplog
):
    from scripts.cli.report_orchestrator import cmd_report

    args = _policy_args(
        tmp_path, sample_findings, enforce=False, policies=["no-such-policy"]
    )
    log = _Log()
    with (
        caplog.at_level("WARNING"),
        patch("scripts.core.reporters.policy_reporter.PolicyEngine", _engine(None)),
    ):
        result = cmd_report(args, log)

    assert result == 0
    assert "Policy 'no-such-policy' not found" in caplog.text
    assert not log.at("ERROR"), log.lines


# #1773, decided 2026-12-01: a gate with no policy has nothing to fail. With
# --fail-on-policy-violation that exits 2; `fail_on_violation` alone only warns,
# because projects with no policy may share a jmo.yml that has it on.

# case: (jmo.yml's policy section, environment variables)
_NO_POLICY_SELECTED = {
    "disabled": ("  enabled: false\n  default_policies: [zero-secrets]\n", {}),
    "not-automatic": (
        "  auto_evaluate: false\n  default_policies: [zero-secrets]\n",
        {},
    ),
    "disabled-by-variable": (
        "  default_policies: [zero-secrets]\n",
        {"JMO_POLICY_ENABLED": "0"},
    ),
    "none-configured": ("  default_policies: []\n", {}),
}


def _no_policy_args(tmp_path, findings, monkeypatch, *, settings, env, flag):
    for name in (
        "JMO_POLICY_ENABLED",
        "JMO_POLICY_AUTO_EVALUATE",
        "JMO_POLICY_DEFAULT_POLICIES",
        "JMO_POLICY_FAIL_ON_VIOLATION",
    ):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    args = _policy_args(tmp_path, findings, enforce=flag, policies=None)
    Path(args.config).write_text(
        f"policy:\n{settings}outputs:\n  - json\n", encoding="utf-8"
    )
    return args


@pytest.mark.parametrize("case", sorted(_NO_POLICY_SELECTED))
def test_the_flag_with_no_policy_to_evaluate_exits_2(
    case, tmp_path, sample_findings, monkeypatch
):
    """Each setting that leaves nothing to evaluate used to exit 0 in silence,
    which a CI job reads as a policy gate that passed."""
    from scripts.cli.report_orchestrator import cmd_report

    settings, env = _NO_POLICY_SELECTED[case]
    args = _no_policy_args(
        tmp_path, sample_findings, monkeypatch, settings=settings, env=env, flag=True
    )
    log = _Log()
    with patch("scripts.core.reporters.policy_reporter.evaluate_policies") as ev:
        result = cmd_report(args, log)

    assert result == 2
    assert not ev.called
    assert any(
        "--fail-on-policy-violation" in e and "no policy to evaluate" in e
        for e in log.at("ERROR")
    ), log.lines


def test_fail_on_violation_with_no_policy_to_evaluate_only_warns(
    tmp_path, sample_findings, monkeypatch
):
    from scripts.cli.report_orchestrator import cmd_report

    args = _no_policy_args(
        tmp_path,
        sample_findings,
        monkeypatch,
        settings="  fail_on_violation: true\n  default_policies: []\n",
        env={},
        flag=False,
    )
    log = _Log()
    result = cmd_report(args, log)

    assert result == 0
    assert any(
        "fail_on_violation" in w and "no policy to evaluate" in w
        for w in log.at("WARN")
    ), log.lines
    assert not log.at("ERROR"), log.lines


def test_no_policy_and_no_enforcement_says_nothing(
    tmp_path, sample_findings, monkeypatch
):
    from scripts.cli.report_orchestrator import cmd_report

    args = _no_policy_args(
        tmp_path,
        sample_findings,
        monkeypatch,
        settings="  default_policies: []\n",
        env={},
        flag=False,
    )
    log = _Log()
    result = cmd_report(args, log)

    assert result == 0
    complaints = log.at("WARN") + log.at("ERROR")
    assert not [c for c in complaints if "polic" in c.lower()], log.lines


def test_the_flag_with_a_named_policy_still_evaluates_it(
    tmp_path, sample_findings, monkeypatch
):
    """`--policy` selects a policy even with `enabled: false`, so the flag has a
    gate to run and the verdict decides the exit code."""
    from scripts.cli.report_orchestrator import cmd_report
    from scripts.core.policy_engine import PolicyResult

    args = _no_policy_args(
        tmp_path,
        sample_findings,
        monkeypatch,
        settings=_NO_POLICY_SELECTED["disabled"][0],
        env={},
        flag=True,
    )
    args.policies = ["zero-secrets"]
    log = _Log()
    with patch(
        "scripts.core.reporters.policy_reporter.evaluate_policies",
        return_value={"zero-secrets": PolicyResult("zero-secrets", passed=False)},
    ) as ev:
        result = cmd_report(args, log)

    assert ev.called
    assert result == 1
    assert not [e for e in log.at("ERROR") if "no policy to evaluate" in e]


# #1790: the custom-policy guide gates with `jmo report results/ --policy <name>
# --fail-on-policy-violation`, and `jmo report` refused the option. These go
# through the real parser, so the flag must land where `cmd_report` reads it: an
# option parsed under another name would leave a failed policy at exit 0.


def _report_argv(tmp_path, findings, monkeypatch, *extra):
    for name in (
        "JMO_POLICY_ENABLED",
        "JMO_POLICY_AUTO_EVALUATE",
        "JMO_POLICY_DEFAULT_POLICIES",
        "JMO_POLICY_FAIL_ON_VIOLATION",
    ):
        monkeypatch.delenv(name, raising=False)
    args = _policy_args(tmp_path, findings, enforce=False, policies=None)
    Path(args.config).write_text(
        "policy:\n  default_policies: []\noutputs:\n  - json\n", encoding="utf-8"
    )
    return ["report", args.results_dir, "--config", args.config, *extra]


@pytest.mark.parametrize(
    ("extra", "expected"),
    [(("--fail-on-policy-violation",), 1), ((), 0)],
    ids=["flag", "no-flag"],
)
def test_report_flag_fails_the_run_on_a_failed_policy(
    extra, expected, tmp_path, sample_findings, monkeypatch
):
    """With the flag a failed policy exits 1; without it, and with
    `fail_on_violation` off, the same verdict leaves the exit code at 0."""
    from scripts.cli import jmo
    from scripts.core.policy_engine import PolicyResult

    argv = _report_argv(
        tmp_path, sample_findings, monkeypatch, "--policy", "gate", *extra
    )
    args = jmo.build_parser().parse_args(argv)
    with patch(
        "scripts.core.reporters.policy_reporter.evaluate_policies",
        return_value={"gate": PolicyResult("gate", passed=False)},
    ) as ev:
        result = jmo.cmd_report(args)

    assert ev.called
    assert result == expected


def test_report_flag_with_no_policy_to_evaluate_exits_2(
    tmp_path, sample_findings, monkeypatch
):
    from scripts.cli import jmo

    argv = _report_argv(
        tmp_path, sample_findings, monkeypatch, "--fail-on-policy-violation"
    )
    args = jmo.build_parser().parse_args(argv)
    with patch("scripts.core.reporters.policy_reporter.evaluate_policies") as ev:
        result = jmo.cmd_report(args)

    assert result == 2
    assert not ev.called


def test_report_help_lists_the_flag(capsys):
    from scripts.cli import jmo

    with pytest.raises(SystemExit) as stopped:
        jmo.build_parser().parse_args(["report", "--help"])

    assert stopped.value.code == 0
    assert "--fail-on-policy-violation" in capsys.readouterr().out


_STARTS_OF_FAIL_ON = ["--fail-on"[:n] for n in range(3, len("--fail-on") + 1)]


@pytest.mark.parametrize("separate", [True, False], ids=["space", "equals"])
@pytest.mark.parametrize("option", _STARTS_OF_FAIL_ON)
def test_report_takes_each_start_of_fail_on_as_before(option, separate):
    """`jmo report` took `--fail HIGH`, and each start of `--fail-on` from `--f`,
    as `--fail-on`. Each is also the start of `--fail-on-policy-violation`, so
    argparse would call it ambiguous and exit 2 before any report was written."""
    from scripts.cli import jmo

    words = [option, "HIGH"] if separate else [f"{option}=HIGH"]
    args = jmo.build_parser().parse_args(["report", "results", *words])

    assert args.fail_on == "HIGH"
    assert args.fail_on_policy_violation is False
