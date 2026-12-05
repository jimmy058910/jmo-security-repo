"""The `policy.opa` settings in jmo.yml: `binary`, `version` and `timeout` (#1791).

JMo's own jmo.yml set all three. The loader kept them and checked only that
`timeout` was a positive number, and the engine that evaluates the policies read
none of them. Now:

- `binary` and `version` are refused: `jmo scan`, `jmo ci` and `jmo report`
  exit 2 and name the key. A jmo.yml can come with the repository being
  scanned, so it must not choose a program for JMo to run. `version` could only
  ever cause a warning, and JMo warns by itself about an OPA older than 0.70.0.
  No message holds the value, which is the repository's text.
- `timeout` is used by `jmo scan`, `jmo ci` and `jmo report`, from 1 to 3600
  seconds. Any other value is ignored and 30 is used, as a bad value was before.
  `jmo policy` and the wizard's own policy menu keep 30.

OPA is a stand-in here, which records the time limit each OPA command is
started with, so no test waits. A real OPA that is slow, an evaluation of 33
seconds under a limit of 60 and one of 4 seconds under a limit of 1, is the
acceptance gate's journey for J12.1791.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from scripts.cli import jmo, policy_commands
from scripts.cli.wizard_flows import policy_flow
from scripts.core.config import PolicyConfig, load_config_with_env_overrides
from scripts.core.policy_engine import PolicyEngine

SHIPPED = Path(__file__).parents[2] / "jmo.yml"
PASSING = '{"result": [{"expressions": [{"value": {"allow": true}}]}]}'
# A word that is in no message and no path, so a message that holds it printed
# the value.
WORD = "plumtree"
REFUSED = ["binary", "version"]


def load(tmp_path: Path, text: str) -> PolicyConfig:
    path = tmp_path / "jmo.yml"
    path.write_bytes(text.encode())
    return load_config_with_env_overrides(str(path)).policy


def named(messages: list[str], key: str) -> list[str]:
    return [m for m in messages if f"'{key}' is under policy.opa" in m]


# --- binary and version are refused --------------------------------------------


@pytest.mark.parametrize("key", REFUSED)
def test_a_refused_key_gets_one_message_that_says_what_to_remove(key, tmp_path):
    policy = load(tmp_path, f"policy:\n  opa:\n    {key}: x\n")

    (message,) = policy.unread
    assert message.startswith(f"'{key}' is under policy.opa in {tmp_path / 'jmo.yml'}")
    assert "Remove the line" in message
    assert policy.invalid == []


def test_the_binary_message_says_which_opa_runs_and_why(tmp_path):
    (message,) = load(tmp_path, "policy:\n  opa:\n    binary: opa\n").unread

    assert "PATH" in message
    assert "~/.jmo/bin" in message
    assert "repository" in message


def test_the_version_message_says_jmo_warns_by_itself(tmp_path):
    (message,) = load(tmp_path, "policy:\n  opa:\n    version: '>=0.70.0'\n").unread

    assert "0.70.0" in message


def test_both_refused_keys_get_a_message_each(tmp_path):
    policy = load(
        tmp_path, "policy:\n  opa:\n    binary: opa\n    version: '>=0.70.0'\n"
    )

    assert len(policy.unread) == 2
    for key in REFUSED:
        assert len(named(policy.unread, key)) == 1, key


@pytest.mark.parametrize(
    "text", ["timeout: 30", "x: 1"], ids=["timeout-alone", "another-key"]
)
def test_other_keys_under_opa_are_accepted(text, tmp_path):
    assert load(tmp_path, f"policy:\n  opa:\n    {text}\n").unread == []


def test_a_refused_value_is_not_printed(tmp_path):
    """The value is the repository's text: a new line and an escape character
    could fake a log line or drive the terminal. The word is checked, not only
    those characters, since an escaped rendering would hide them and still
    print the value."""
    policy = load(
        tmp_path,
        "policy:\n  opa:\n"
        f'    binary: "{WORD}\\n\\e[31mERROR {WORD}"\n'
        f'    version: "{WORD}\\n\\e[2J"\n',
    )
    # The value does hold a new line and an escape character.
    assert "\n" in policy.opa["binary"] and "\x1b" in policy.opa["binary"]

    for key in REFUSED:
        assert len(named(policy.unread, key)) == 1, key
    for message in policy.unread:
        assert WORD not in message
        assert "\n" not in message and "\x1b" not in message


class Reached(Exception):
    """Raised by whatever a refused command must never get to."""


@pytest.fixture
def run(tmp_path, monkeypatch):
    """Runs `jmo <command>` on a jmo.yml, in a folder of its own, as the
    #1772 tests in test_policy_unread_keys.py do."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "results" / "individual-repos" / "repo").mkdir(parents=True)

    def reached(*args, **kwargs):
        raise Reached

    monkeypatch.setattr("scripts.cli.report_orchestrator.gather_results", reached)

    def command(text: str) -> int:
        (tmp_path / "jmo.yml").write_bytes(text.encode())
        argv = ["jmo", "report", "results", "--config", "jmo.yml", "--human-logs"]
        monkeypatch.setattr(sys, "argv", argv)
        return jmo.cmd_report(jmo.parse_args())

    return command


@pytest.mark.parametrize("key", REFUSED)
def test_jmo_report_exits_2_and_names_a_refused_key(key, run, capsys):
    # The control: with the timeout alone, the command goes on to read the
    # results, so the 2 below comes from the key.
    with pytest.raises(Reached):
        run("policy:\n  opa:\n    timeout: 45\n")
    capsys.readouterr()

    # Not Reached: it stops before it reads the results.
    assert run(f"policy:\n  opa:\n    timeout: 45\n    {key}: {WORD}\n") == 2

    err = capsys.readouterr().err
    assert f"'{key}' is under policy.opa" in err
    assert WORD not in err


def test_the_shipped_jmo_yml_has_no_refused_key():
    opa = yaml.safe_load(SHIPPED.read_text(encoding="utf-8"))["policy"]["opa"]

    for key in REFUSED:
        assert key not in opa, key
    assert opa["timeout"] == 30
    assert load_config_with_env_overrides(str(SHIPPED)).policy.unread == []


# --- timeout, from 1 to 3600 seconds -------------------------------------------


@pytest.mark.parametrize("value", ["1", "1.5", "60", "3600"])
def test_a_timeout_from_1_to_3600_is_kept(value, tmp_path):
    policy = load(tmp_path, f"policy:\n  opa:\n    timeout: {value}\n")

    assert policy.opa["timeout"] == yaml.safe_load(value)
    assert (policy.invalid, policy.unread) == ([], [])


@pytest.mark.parametrize(
    "value",
    [".inf", ".nan", "0.5", "0", "-1", "3601", "2147483647", '"5"', "true", "null"],
)
def test_a_timeout_jmo_cannot_use_is_ignored(value, tmp_path):
    """subprocess.run raises OverflowError for infinity and for 2147483647,
    so every evaluation would fail at once."""
    policy = load(tmp_path, f"policy:\n  opa:\n    timeout: {value}\n")

    assert policy.opa["timeout"] == 30
    assert policy.invalid == []


def test_the_variable_sets_a_timeout_in_the_range(tmp_path, monkeypatch):
    monkeypatch.setenv("JMO_POLICY_OPA_TIMEOUT", "60")

    assert load(tmp_path, "policy:\n  opa:\n    timeout: 45\n").opa["timeout"] == 60


@pytest.mark.parametrize("value", ["0", "3601", "2147483647", "0.5", "soon"])
def test_a_variable_jmo_cannot_use_leaves_the_timeout_as_it_was(
    value, tmp_path, monkeypatch
):
    monkeypatch.setenv("JMO_POLICY_OPA_TIMEOUT", value)

    assert load(tmp_path, "policy:\n  opa:\n    timeout: 45\n").opa["timeout"] == 45


# --- the timeout reaches the evaluation -----------------------------------------


@pytest.fixture
def opa(tmp_path, monkeypatch) -> list[tuple[list[str], float]]:
    """Stands in for OPA, and records each command with the time limit it was
    started with. The home is empty, so the policies are the built-in ones."""
    calls: list[tuple[list[str], float]] = []

    def run(argv, **kwargs):
        calls.append((list(argv[1:]), kwargs["timeout"]))
        out = "Version: 1.21.4\n" if argv[1:] == ["version"] else PASSING
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    monkeypatch.setattr("scripts.core.policy_engine.find_tool", lambda name: "/opa")
    # The engine's own name for the module, as in test_policy_engine.py.
    fake = SimpleNamespace(**{**vars(subprocess), "run": run})
    monkeypatch.setattr("scripts.core.policy_engine.subprocess", fake)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    return calls


def evaluations(calls: list[tuple[list[str], float]]) -> list[float]:
    """The limits of the policy evaluations: `opa eval` with an input."""
    return [limit for argv, limit in calls if argv[0] == "eval" and "-i" in argv]


def limits(calls: list[tuple[list[str], float]], command: str) -> list[float]:
    return [limit for argv, limit in calls if argv[0] == command]


@pytest.fixture
def policy(tmp_path: Path) -> Path:
    path = tmp_path / "example.rego"
    path.write_bytes(b"package jmo.policy.example\n\ndefault allow := true\n")
    return path


def test_the_engine_evaluates_with_the_timeout_it_is_given(opa, policy):
    """45: between 30 and 60, so neither the old limit nor a doubled one
    passes by accident."""
    engine = PolicyEngine(timeout=45)
    engine.evaluate([], policy)
    engine.validate_policy(policy)
    engine.get_metadata(policy)

    assert evaluations(opa) == [45]
    # The other limits stay as they were: the metadata is an `opa eval` too.
    assert limits(opa, "version") == [5]
    assert limits(opa, "check") == [10]
    assert sorted(limits(opa, "eval")) == [10, 45]


def test_by_default_the_engine_evaluates_with_30_seconds(opa, policy):
    PolicyEngine().evaluate([], policy)

    assert evaluations(opa) == [30]


def test_the_version_probe_has_5_seconds(opa):
    PolicyEngine()

    assert limits(opa, "version") == [5]


def report(tmp_path: Path, monkeypatch, text: str) -> int:
    """`jmo report --policy zero-secrets` on an empty results folder, with
    `text` as its jmo.yml, through JMo's own parser."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "results" / "individual-repos" / "repo").mkdir(parents=True)
    (tmp_path / "jmo.yml").write_bytes(text.encode())
    argv = ["jmo", "report", "results", "--config", "jmo.yml"]
    monkeypatch.setattr(sys, "argv", [*argv, "--policy", "zero-secrets"])
    return jmo.cmd_report(jmo.parse_args())


def test_jmo_report_evaluates_with_the_timeout_in_jmo_yml(opa, tmp_path, monkeypatch):
    assert report(tmp_path, monkeypatch, "policy:\n  opa:\n    timeout: 45\n") == 0

    assert evaluations(opa) == [45]


def test_an_infinite_timeout_is_30_and_reaches_the_evaluation_as_30(
    opa, tmp_path, monkeypatch
):
    text = "policy:\n  opa:\n    timeout: .inf\n"
    assert load(tmp_path, text).opa["timeout"] == 30

    assert report(tmp_path, monkeypatch, text) == 0
    assert evaluations(opa) == [30]


# --- jmo policy and the wizard's policy menu keep 30 ----------------------------

WITH_45 = "policy:\n  default_policies: [zero-secrets]\n  opa:\n    timeout: 45\n"


def test_jmo_policy_test_keeps_30_seconds(opa, tmp_path, monkeypatch):
    """It reads no `policy.opa`, even from a jmo.yml beside it."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "jmo.yml").write_bytes(WITH_45.encode())
    findings = tmp_path / "findings.json"
    findings.write_bytes(json.dumps({"findings": []}).encode())
    argv = ["jmo", "policy", "test", "zero-secrets", "--findings-file", str(findings)]
    monkeypatch.setattr(sys, "argv", argv)

    assert policy_commands.cmd_policy_test(jmo.parse_args()) == 0
    assert evaluations(opa) == [30]


def test_the_wizards_policy_menu_keeps_30_seconds(opa, tmp_path, monkeypatch):
    """The menu reads `default_policies` from jmo.yml, and not its timeout.
    The scan the wizard starts is a `jmo scan` or `jmo ci`, which does."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "jmo.yml").write_bytes(WITH_45.encode())

    results = policy_flow.policy_evaluation_menu(
        tmp_path / "results", [], non_interactive=True
    )

    assert list(results) == ["zero-secrets"]
    assert evaluations(opa) == [30]
