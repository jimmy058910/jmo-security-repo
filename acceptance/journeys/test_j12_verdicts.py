"""The J12 rows about whether a policy was evaluated, and by what rules.

Each is one open issue, and the issue says what should happen. The policy is the
user's own, in ~/.jmo/policies, so each row sets exactly what it decides.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from jmo_gate.policies import ENFORCED, OWN, Bench, names, said
from jmo_gate.process import Command
from jmo_gate.record import RowRecord

# case: (the settings in jmo.yml's policy section, environment variables)
NOT_EVALUATED: dict[str, tuple[str, dict[str, str]]] = {
    "disabled": (f"  enabled: false\n  default_policies: [{OWN}]\n", {}),
    "not-automatic": (f"  auto_evaluate: false\n  default_policies: [{OWN}]\n", {}),
    "disabled-by-variable": (
        f"  default_policies: [{OWN}]\n",
        {"JMO_POLICY_ENABLED": "0"},
    ),
    "none-configured": ("  default_policies: []\n", {}),
}

# case: (the value, the words that name its type in Rego, in Python or in JMo)
NOT_A_VERDICT = {
    "string": ('"false"', ("string", "str")),
    "zero": ("0", ("number", "int", "integer")),
    "one": ("1", ("number", "int", "integer")),
    "list": ('["a"]', ("list", "array")),
    "object": ('{"a": 1}', ("object", "dict", "mapping")),
    "null": ("null", ("null", "None", "NoneType")),
}


@pytest.mark.row("J12.1773")
def test_the_flag_does_not_pass_with_no_policy_evaluated(
    row: RowRecord, bench: Bench
) -> None:
    """The issue accepts an exit 0 only if an error or a warning says that no
    policy was evaluated, so `-silent` holds whatever is decided. It suggests
    exit 2, which is what `-exit` expects. Whether `fail_on_violation: true`
    in jmo.yml does the same is open too, and the issue suggests no answer, so
    it is not judged."""
    bench.own_policy("allow := false")
    flag = "--fail-on-policy-violation"
    config = f"policy:\n  default_policies: [{OWN}]\n"
    control = bench.scan("ci", "control", flag, config=config)
    row.expect_exit(control, 1, "evaluated-control")

    for key, (settings, setting) in NOT_EVALUATED.items():
        config = f"policy:\n{settings}"
        done = bench.scan("ci", key, flag, config=config, setting=setting)
        row.expect_exit(done, 2, f"{key}-exit")
        warned = any(
            re.search(r"\b(?:WARN|WARNING|ERROR)\b", line) and "polic" in line.lower()
            for line in said(done)
        )
        if done.exit_code == 0 and not warned:
            row.problem(
                f"{key}-silent",
                f"{key}: no policy was evaluated, and `jmo ci` exited 0 with no "
                "error or warning about it",
                command=done,
            )


@pytest.mark.row("J12.1778")
def test_only_true_passes_and_only_false_fails(row: RowRecord, bench: Bench) -> None:
    def judge(key: str, value: str) -> Command:
        bench.own_policy(f"allow := {value}", key)
        return bench.report(key, "--policy", OWN, config=ENFORCED)

    row.expect_exit(judge("true", "true"), 0, "true-control")
    row.expect_exit(judge("false", "false"), 1, "false-control")
    for key, (value, types) in NOT_A_VERDICT.items():
        done = judge(key, value)
        row.expect_exit(done, 2, f"{key}-exit")
        if not any(
            names(line, OWN) and any(names(line, word) for word in types)
            for line in said(done)
        ):
            row.problem(
                f"{key}-unnamed",
                f"{key}: with `allow := {value}`, no line names both {OWN} and the "
                f"value's type ({' or '.join(types)})",
                detail=list(types),
                command=done,
            )


@pytest.mark.row("J12.1779")
def test_no_opa_variable_changes_a_result(
    row: RowRecord, bench: Bench, folder: Path
) -> None:
    """The bundle sets `allow := true` in the failing policy's own package, as
    in the issue. The schema folder does not exist, which makes `opa check`
    refuse a valid policy. Each command must give the same exit code with the
    variable as without it. No variable was found that changes `policy show`,
    so it is not judged."""
    bench.own_policy("default allow := false")
    bundle = folder / "bundle"
    bundle.mkdir()
    rule = f"package jmo.policy.{OWN}\n\nallow := true\n"
    (bundle / "bundle.rego").write_bytes(rule.encode())
    row.keep("bundle.rego", rule)
    with_bundle = {"OPA_EVAL_BUNDLE": str(bundle)}
    with_schema = {"OPA_CHECK_SCHEMA": str(folder / "no-such-folder")}

    def report(name: str, setting: dict[str, str]) -> Command:
        return bench.report(name, "--policy", OWN, config=ENFORCED, setting=setting)

    def gate(name: str, setting: dict[str, str]) -> Command:
        flags = ("--policy", OWN, "--fail-on-policy-violation")
        return bench.scan("ci", name, *flags, setting=setting)

    def policy_test(name: str, setting: dict[str, str]) -> Command:
        place = bench.step(name)
        (place / "findings.json").write_bytes(b'{"findings": []}\n')
        args = ("policy", "test", OWN, "--findings-file", "findings.json")
        return bench.run(*args, place=place, setting=setting)

    def validate(name: str, setting: dict[str, str]) -> Command:
        place = bench.step(name)
        return bench.run("policy", "validate", OWN, place=place, setting=setting)

    for key, command, expected, setting in (
        ("report", report, 1, with_bundle),
        ("ci", gate, 1, with_bundle),
        ("test", policy_test, 1, with_bundle),
        ("validate", validate, 0, with_schema),
    ):
        row.expect_exit(command(f"{key}-control", {}), expected, f"{key}-control")
        row.expect_exit(command(key, setting), expected, f"{key}-exit")
