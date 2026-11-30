"""A policy setting JMo cannot understand must not turn a gate off (#1757).

`JMO_POLICY_FAIL_ON_VIOLATION=1` read as off, because anything but `true` did,
and `default_policies: zero-secrets` read as no policies at all. `jmo report`
then exited 0 with a policy that fails. A bad `opa.timeout`, which nothing
reads, reset the whole section, `fail_on_violation: true` included.

These run without OPA. tests/integration/test_builtin_policy_decisions.py runs
the real one, which alone shows that a policy was enforced.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from scripts.cli import jmo
from scripts.cli.wizard_flows import policy_flow
from scripts.core.config import PolicyConfig, load_config_with_env_overrides

SWITCHES = ["enabled", "auto_evaluate", "fail_on_violation"]
ON = ["true", "True", "TRUE", "1", "yes", "Yes", "on", "ON", " true "]
OFF = ["false", "False", "FALSE", "0", "no", "No", "off", "OFF", " false "]
NEITHER = ["ture", "2", "-1", "y", "enabled", "1.0", "none", "true,false"]


def load(tmp_path: Path, text: str) -> PolicyConfig:
    path = tmp_path / "jmo.yml"
    path.write_text(text, encoding="utf-8")
    return load_config_with_env_overrides(str(path)).policy


# --- Switches ----------------------------------------------------------------


@pytest.mark.parametrize("setting", SWITCHES)
@pytest.mark.parametrize(
    ("text", "expected"), [(t, True) for t in ON] + [(t, False) for t in OFF]
)
def test_every_spelling_reads_the_same_in_both_places(
    setting, text, expected, tmp_path, monkeypatch
):
    """Each starts from the opposite value, so one that is ignored fails."""
    opposite = f"policy:\n  {setting}: {str(not expected).lower()}\n"

    assert getattr(load(tmp_path, opposite), setting) is not expected  # control
    quoted = load(tmp_path, f'policy:\n  {setting}: "{text}"\n')
    bare = load(tmp_path, f"policy:\n  {setting}: {text}\n")
    monkeypatch.setenv(f"JMO_POLICY_{setting.upper()}", text)
    variable = load(tmp_path, opposite)

    for policy in (quoted, bare, variable):
        assert (getattr(policy, setting), policy.invalid) == (expected, [])


@pytest.mark.parametrize("setting", SWITCHES)
@pytest.mark.parametrize("text", NEITHER)
def test_a_variable_that_is_neither_on_nor_off_is_named(
    setting, text, tmp_path, monkeypatch
):
    variable = f"JMO_POLICY_{setting.upper()}"
    monkeypatch.setenv(variable, text)

    policy = load(tmp_path, f"policy:\n  {setting}: true\n")

    assert getattr(policy, setting) is True, "jmo.yml turned it on, and it stays on"
    (problem,) = policy.invalid
    assert problem.startswith(f"{variable} is {text!r}")


@pytest.mark.parametrize("setting", SWITCHES)
@pytest.mark.parametrize("value", ["ture", "2", "1.0", "[]", "{}", "[true]", '"y"'])
def test_a_jmo_yml_switch_that_is_neither_on_nor_off_is_named(setting, value, tmp_path):
    policy = load(tmp_path, f"policy:\n  {setting}: {value}\n")

    assert getattr(policy, setting) is getattr(PolicyConfig(), setting)
    (problem,) = policy.invalid
    assert problem.startswith(f"policy.{setting} in {tmp_path / 'jmo.yml'} is ")


@pytest.mark.parametrize("setting", SWITCHES)
@pytest.mark.parametrize("blank", ["", " ", "\t"])
def test_a_blank_variable_leaves_jmo_yml_in_charge(
    setting, blank, tmp_path, monkeypatch
):
    monkeypatch.setenv(f"JMO_POLICY_{setting.upper()}", blank)

    for value in (True, False):
        policy = load(tmp_path, f"policy:\n  {setting}: {str(value).lower()}\n")
        assert (getattr(policy, setting), policy.invalid) == (value, [])


@pytest.mark.parametrize("setting", SWITCHES)
@pytest.mark.parametrize("blank", ["", "null", "~", '""', '" "'])
def test_a_blank_jmo_yml_switch_keeps_its_default(setting, blank, tmp_path):
    """`enabled:` with nothing after it turned policies off."""
    policy = load(tmp_path, f"policy:\n  {setting}: {blank}\n")

    assert getattr(policy, setting) is getattr(PolicyConfig(), setting)
    assert policy.invalid == []


# --- Policy names --------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("zero-secrets", ["zero-secrets"]),
        ("zero-secrets, pci-dss", ["zero-secrets", "pci-dss"]),
        ('" zero-secrets ,, pci-dss, "', ["zero-secrets", "pci-dss"]),
        ("[zero-secrets, pci-dss]", ["zero-secrets", "pci-dss"]),
        ("[]", []),
        ("", []),
    ],
)
def test_default_policies_may_be_a_list_or_a_string(value, expected, tmp_path):
    policy = load(tmp_path, f"policy:\n  default_policies: {value}\n")

    assert (policy.default_policies, policy.invalid) == (expected, [])


@pytest.mark.parametrize(
    "value",
    ["5", "true", "{zero-secrets: true}", '","', "[null]", '[""]', "[zero-secrets, 5]"],
)
def test_default_policies_that_name_no_policy_are_named(value, tmp_path):
    """Part of a list is not enough: the rest was asked for too."""
    policy = load(tmp_path, f"policy:\n  default_policies: {value}\n")

    assert policy.default_policies == []
    (problem,) = policy.invalid
    assert problem.startswith(f"policy.default_policies in {tmp_path / 'jmo.yml'} is ")


@pytest.mark.parametrize("text", [",", " , ,"])
def test_a_variable_that_names_no_policy_does_not_clear_the_list(
    text, tmp_path, monkeypatch
):
    monkeypatch.setenv("JMO_POLICY_DEFAULT_POLICIES", text)

    policy = load(tmp_path, "policy:\n  default_policies: [zero-secrets]\n")

    assert policy.default_policies == ["zero-secrets"]
    (problem,) = policy.invalid
    assert problem.startswith(f"JMO_POLICY_DEFAULT_POLICIES is {text!r}")


@pytest.mark.parametrize("blank", ["", "  "])
def test_a_blank_list_of_policies_leaves_jmo_yml_in_charge(
    blank, tmp_path, monkeypatch
):
    monkeypatch.setenv("JMO_POLICY_DEFAULT_POLICIES", blank)

    policy = load(tmp_path, "policy:\n  default_policies: [zero-secrets]\n")

    assert (policy.default_policies, policy.invalid) == (["zero-secrets"], [])


# --- The section ---------------------------------------------------------------


@pytest.mark.parametrize(
    "timeout", ['"30"', "0", "-1", "true", "[]", "null", ".nan", "soon"]
)
def test_a_bad_opa_timeout_changes_no_other_setting(timeout, tmp_path):
    policy = load(
        tmp_path,
        "policy:\n"
        "  auto_evaluate: false\n"
        "  fail_on_violation: true\n"
        "  default_policies: [zero-secrets]\n"
        f"  opa: {{binary: /opt/opa, timeout: {timeout}}}\n",
    )

    assert policy.opa["timeout"] == 30
    assert policy.opa["binary"] == "/opt/opa"
    assert policy.fail_on_violation is True
    assert policy.auto_evaluate is False
    assert policy.default_policies == ["zero-secrets"]
    assert policy.invalid == []


@pytest.mark.parametrize("value", ["true", "zero-secrets", "5", '""'])
def test_a_section_that_is_not_settings_is_named(value, tmp_path):
    (problem,) = load(tmp_path, f"policy: {value}\n").invalid
    assert problem.startswith(f"policy in {tmp_path / 'jmo.yml'} is ")


def test_a_section_written_as_a_list_is_named(tmp_path):
    (problem,) = load(tmp_path, "policy:\n  - fail_on_violation: true\n").invalid
    assert problem.startswith(f"policy in {tmp_path / 'jmo.yml'} is ")


@pytest.mark.parametrize("text", ["policy:\n", "policy: null\n", "threads: 2\n"])
def test_an_absent_or_empty_section_is_the_defaults(text, tmp_path):
    assert load(tmp_path, text) == PolicyConfig()


def test_every_problem_is_listed(tmp_path, monkeypatch):
    monkeypatch.setenv("JMO_POLICY_ENABLED", "ture")

    policy = load(
        tmp_path, "policy:\n  fail_on_violation: ture\n  default_policies: 5\n"
    )

    assert [p.split(" ")[0] for p in policy.invalid] == [
        "policy.fail_on_violation",
        "policy.default_policies",
        "JMO_POLICY_ENABLED",
    ]


# --- Values no message can quote -----------------------------------------------

HUGE_INT = "0x" + "f" * 5000  # more digits than Python turns into text


def _aliases(levels: int) -> str:
    """YAML whose last anchor prints as about 9 ** levels items."""
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x]"]
    for n in range(1, levels):
        lines.append(f"a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 9)}]")
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("setting", [*SWITCHES, "default_policies"])
@pytest.mark.parametrize("value", [HUGE_INT, f"[{HUGE_INT}]", "2026-11-29", "*a6"])
def test_a_value_no_message_can_quote_is_still_refused(setting, value, tmp_path):
    """`load_config` never raises. Quoting one of these raised ValueError, or
    wrote 25 MB for the aliases."""
    policy = load(tmp_path, f"{_aliases(7)}policy:\n  {setting}: {value}\n")

    (problem,) = policy.invalid
    assert problem.startswith(f"policy.{setting} in ")
    assert len(problem) < 300 + len(str(tmp_path))


@pytest.mark.parametrize("value", [HUGE_INT, "*a6", "[{opa: {token: s3cr3t-value}}]"])
def test_a_section_no_message_can_quote_is_still_refused(value, tmp_path):
    (problem,) = load(tmp_path, f"{_aliases(7)}policy: {value}\n").invalid

    assert "s3cr3t-value" not in problem
    assert len(problem) < 300 + len(str(tmp_path))


def test_a_long_value_is_cut_short(tmp_path, monkeypatch):
    monkeypatch.setenv("JMO_POLICY_ENABLED", "x" * 10_000)

    (problem,) = load(tmp_path, "policy:\n").invalid
    assert "xxx..." in problem
    assert len(problem) < 300


# --- The commands --------------------------------------------------------------

GOOD = "policy:\n  fail_on_violation: yes\n"
BAD = "policy:\n  fail_on_violation: ture\n"


class Reached(Exception):
    """Raised by whatever a refused command must never get to."""


@pytest.fixture
def run(tmp_path, monkeypatch):
    """Runs `jmo <command>` on a config, in a folder of its own."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "repo").mkdir()
    (tmp_path / "results" / "individual-repos" / "repo").mkdir(parents=True)

    def reached(*args, **kwargs):
        raise Reached

    # What a scan does first that a user could see or wait for.
    monkeypatch.setattr(jmo, "_check_first_run", reached)
    monkeypatch.setattr(
        "scripts.cli.report_orchestrator.gather_results", reached, raising=True
    )

    def command(name: str, text: str, *extra: str) -> int:
        (tmp_path / "jmo.yml").write_text(text, encoding="utf-8")
        target = ["results"] if name == "report" else ["--repo", "repo"]
        argv = ["jmo", name, *target, "--config", "jmo.yml", "--human-logs", *extra]
        monkeypatch.setattr(sys, "argv", argv)
        return getattr(jmo, f"cmd_{name}")(jmo.parse_args())

    return command


@pytest.mark.parametrize("command", ["report", "scan", "ci"])
def test_a_bad_setting_stops_the_command_before_it_starts(
    command, run, tmp_path, capsys
):
    """Exit 2, nothing checked (decided 2026-11-18). A scan stops before its
    tools run, not at its report, and `jmo ci` runs no report at all."""
    assert run(command, BAD) == 2

    assert "policy.fail_on_violation in jmo.yml is 'ture'" in capsys.readouterr().err
    assert not (tmp_path / "results" / "summaries").exists()


@pytest.mark.parametrize("command", ["report", "scan", "ci"])
def test_a_bad_variable_stops_the_command_before_it_starts(
    command, run, monkeypatch, capsys
):
    monkeypatch.setenv("JMO_POLICY_FAIL_ON_VIOLATION", "ture")

    assert run(command, GOOD) == 2
    assert "JMO_POLICY_FAIL_ON_VIOLATION is 'ture'" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["report", "scan", "ci"])
def test_every_bad_setting_is_an_error_at_any_log_level(
    command, run, monkeypatch, capsys
):
    """At INFO, `--log-level ERROR` would exit 2 and not say why."""
    monkeypatch.setenv("JMO_POLICY_ENABLED", "ture")

    assert run(command, BAD, "--log-level", "ERROR") == 2

    said = capsys.readouterr().err
    assert "policy.fail_on_violation in jmo.yml is 'ture'" in said
    assert "JMO_POLICY_ENABLED is 'ture'" in said


def test_the_flag_does_not_hide_a_bad_setting(run, capsys):
    """Only `jmo ci` has the flag. The file is still wrong for the next run."""
    assert run("ci", BAD, "--fail-on-policy-violation") == 2
    assert "policy.fail_on_violation" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["report", "scan", "ci"])
def test_a_good_setting_does_not_stop_the_command(command, run):
    """The control: without it, the refusals above could come from anything."""
    with pytest.raises(Reached):
        run(command, GOOD)


def test_the_wizard_says_which_setting_it_cannot_read(tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "jmo.yml").write_text(
        "policy:\n  fail_on_violation: ture\n  default_policies: zero-secrets\n",
        encoding="utf-8",
    )

    assert policy_flow._configured_default_policies() == ["zero-secrets"]
    assert "policy.fail_on_violation in jmo.yml is 'ture'" in caplog.text
