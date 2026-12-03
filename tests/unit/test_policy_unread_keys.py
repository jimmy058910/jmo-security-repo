"""A key of `policy:` that JMo does not read must not leave the gate off (#1772).

`fail_on_violations: true`, with one letter too many, was not read, so
`jmo report` exited 0 on a policy that failed, and nothing said why. Such keys
are listed in `PolicyConfig.unread`, apart from `invalid`, and the commands that
evaluate policies exit 2 for them. Other keys under `opa:` are not decided, and
are accepted.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from scripts.cli import jmo
from scripts.core import config
from scripts.core.config import PolicyConfig, load_config_with_env_overrides

ENFORCED = "policy:\n  fail_on_violation: true\n"
DOCUMENTED = (
    "policy:\n  enabled: true\n  auto_evaluate: true\n"
    "  default_policies: [zero-secrets]\n  fail_on_violation: true\n"
    "  opa:\n    binary: opa\n    version: '>=0.70.0'\n    timeout: 30\n"
)
# The cases of #1772: (jmo.yml, the key a message must name)
MISSPELLED = {
    "extra-letter": ("policy:\n  fail_on_violations: true\n", "'fail_on_violations'"),
    "hyphens": ("policy:\n  fail-on-violation: true\n", "'fail-on-violation'"),
    "missing-plural": (
        ENFORCED + "  default_policy: [zero-secrets]\n",
        "'default_policy'",
    ),
}
WRONG_PLACE = "policy:\n  opa:\n    fail_on_violation: true\n"
# Each setting with a value that is not its default, so a misplaced one that
# was used would show.
NOT_DEFAULT = {
    "enabled": "false",
    "auto_evaluate": "false",
    "default_policies": "[zero-secrets]",
    "fail_on_violation": "true",
    "opa": "{timeout: 5}",
}
SETTINGS = ["enabled", "auto_evaluate", "default_policies", "fail_on_violation"]


def load(tmp_path: Path, text: str) -> PolicyConfig:
    path = tmp_path / "jmo.yml"
    path.write_text(text, encoding="utf-8")
    return load_config_with_env_overrides(str(path)).policy


@pytest.mark.parametrize("case", MISSPELLED)
def test_a_key_jmo_does_not_read_is_named(case, tmp_path):
    text, shown = MISSPELLED[case]
    policy = load(tmp_path, text)

    (problem,) = policy.unread
    assert problem.startswith(f"policy: in {tmp_path / 'jmo.yml'} has key(s) JMo")
    assert shown in problem
    assert policy.invalid == []


@pytest.mark.parametrize("key", NOT_DEFAULT)
def test_a_setting_under_opa_is_named_and_not_used(key, tmp_path):
    policy = load(tmp_path, f"policy:\n  opa:\n    {key}: {NOT_DEFAULT[key]}\n")

    assert policy.unread == [
        f"'{key}' is under policy.opa in {tmp_path / 'jmo.yml'}, where JMo does not "
        "read it. Write it under policy:, beside opa:"
    ]
    # Read there, `fail_on_violation` would turn the gate on with nothing to say
    # it moved.
    default = PolicyConfig()
    for setting in SETTINGS:
        assert getattr(policy, setting) == getattr(default, setting), setting


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(DOCUMENTED, id="documented"),
        pytest.param(
            "policy:\n  opa: {binary: /usr/bin/opa, version: '1', timeout: 5, x: 1}\n",
            id="other-keys-under-opa",
        ),
        pytest.param(
            Path(__file__).parents[2].joinpath("jmo.yml").read_text(encoding="utf-8"),
            id="shipped-jmo-yml",
        ),
        # #1799's merges: `<<` is applied, and no key of that name is left.
        pytest.param(
            "a: &a {fail_on_violation: true}\nb: &b {enabled: true}\n"
            "policy:\n  <<: [*a, *b]\n",
            id="merge-list",
        ),
        pytest.param(
            "z: &z\n  policy: {fail_on_violation: false}\n"
            "m: &m\n  <<: [*m, *z]\n  policy: {fail_on_violation: true}\n<<: *m\n",
            id="merges-itself",
        ),
    ],
)
def test_the_keys_jmo_reads_are_accepted(text, tmp_path):
    assert load(tmp_path, text).unread == []


@pytest.mark.parametrize(
    ("key", "shown"),
    [("on", "True"), ("2026", "2026"), ("null", "a NoneType value"), ("1.5", "1.5")],
)
def test_a_key_that_is_not_text_is_named(key, shown, tmp_path):
    policy = load(tmp_path, f"policy:\n  {key}: 1\n  2026-01-01: 1\n")

    (problem,) = policy.unread
    assert f"read: {shown}, a date value. " in problem


@pytest.mark.parametrize(
    ("text", "named"),
    [
        ("policy:\n  enabled: true\n  opa: {enabled: true}\n", "'enabled' is under"),
        ("opa: &opa {timeout: 5}\npolicy: {opa: *opa, other: *opa}\n", "'other'"),
        ("threads: 2\npolicy:\n  other:\n  other:\n", "'other'"),
    ],
)
def test_invalid_is_as_it_was(text, named, tmp_path, monkeypatch):
    """Fixtures of test_policy_settings.py, which pin `invalid` exactly."""
    policy = load(tmp_path, text)
    monkeypatch.setattr(config, "_unread_policy_keys", lambda section, path: [])

    assert policy.invalid == load(tmp_path, text).invalid
    (problem,) = policy.unread
    assert named in problem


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

    monkeypatch.setattr(jmo, "_check_first_run", reached)
    monkeypatch.setattr("scripts.cli.report_orchestrator.gather_results", reached)

    def command(name: str, text: str) -> int:
        (tmp_path / "jmo.yml").write_text(text, encoding="utf-8")
        target = ["results"] if name == "report" else ["--repo", "repo"]
        argv = ["jmo", name, *target, "--config", "jmo.yml", "--human-logs"]
        monkeypatch.setattr(sys, "argv", argv)
        return getattr(jmo, f"cmd_{name}")(jmo.parse_args())

    return command


@pytest.mark.parametrize("command", ["report", "scan", "ci"])
@pytest.mark.parametrize("case", [*MISSPELLED, "wrong-place"])
def test_a_key_jmo_does_not_read_stops_the_command(
    command, case, run, tmp_path, capsys
):
    text, shown = MISSPELLED.get(case, (WRONG_PLACE, "'fail_on_violation' is under"))

    assert run(command, text) == 2
    assert shown in capsys.readouterr().err
    assert not (tmp_path / "results" / "summaries").exists()


@pytest.mark.parametrize("command", ["report", "scan", "ci"])
def test_the_documented_keys_do_not_stop_the_command(command, run):
    """The control: without it, the refusals above could come from anything."""
    with pytest.raises(Reached):
        run(command, DOCUMENTED)
