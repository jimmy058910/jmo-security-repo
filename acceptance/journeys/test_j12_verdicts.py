"""The J12 rows about whether a policy was evaluated, and by what rules.

Each is one open issue, and the issue says what should happen. The policy is the
user's own, in ~/.jmo/policies, so each row sets exactly what it decides.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from jmo_gate.policies import ENFORCED, OWN, Bench, complaints, names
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
    """Decided on 2026-12-01, on the issue:

    - With the flag and no policy to evaluate, JMo exits 2. If it exits 0 with no
      error or warning about it, `-silent` says so as well.
    - `fail_on_violation: true` in jmo.yml with no policy to evaluate only warns,
      because projects that have no policy may share that file. `unflagged`
      expects exit 0 and a warning."""
    bench.own_policy("allow := false")
    flag = "--fail-on-policy-violation"
    config = f"policy:\n  default_policies: [{OWN}]\n"
    control = bench.scan("ci", "control", flag, config=config)
    row.expect_exit(control, 1, "evaluated-control")

    for key, (settings, setting) in NOT_EVALUATED.items():
        config = f"policy:\n{settings}"
        done = bench.scan("ci", key, flag, config=config, setting=setting)
        row.expect_exit(done, 2, f"{key}-exit")
        warned = any("polic" in text.lower() for text in complaints(done, control))
        if done.exit_code == 0 and not warned:
            row.problem(
                f"{key}-silent",
                f"{key}: no policy was evaluated, and `jmo ci` exited 0 with no "
                "error or warning about it",
                command=done,
            )

    none = bench.scan("ci", "no-policy-control")
    row.expect_exit(none, 0, "no-policy-control")
    config = f"{ENFORCED}  default_policies: []\n"
    unflagged = bench.scan("ci", "unflagged", config=config)
    row.expect_exit(unflagged, 0, "unflagged-exit")
    if not any("polic" in text.lower() for text in complaints(unflagged, none)):
        row.problem(
            "unflagged-silent",
            "with `fail_on_violation: true` in jmo.yml and no policy to evaluate, "
            "`jmo ci` gave no error or warning about it",
            command=unflagged,
        )


@pytest.mark.row("J12.1778")
def test_only_true_passes_and_only_false_fails(row: RowRecord, bench: Bench) -> None:
    def judge(key: str, value: str) -> Command:
        bench.own_policy(f"allow := {value}", key)
        return bench.report(key, "--policy", OWN, config=ENFORCED)

    row.expect_exit(judge("true", "true"), 0, "true-control")
    control = judge("false", "false")
    row.expect_exit(control, 1, "false-control")
    for key, (value, types) in NOT_A_VERDICT.items():
        done = judge(key, value)
        row.expect_exit(done, 2, f"{key}-exit")
        if not any(
            names(text, OWN) and any(names(text, word) for word in types)
            for text in complaints(done, control)
        ):
            row.problem(
                f"{key}-unnamed",
                f"{key}: with `allow := {value}`, no warning or error names both "
                f"{OWN} and the value's type ({' or '.join(types)})",
                detail=list(types),
                command=done,
            )


@pytest.mark.row("J12.1779")
def test_no_opa_variable_changes_a_result(
    row: RowRecord, bench: Bench, folder: Path
) -> None:
    """Each command must give the same exit code with a variable as without it.
    Two unrelated ones are tried on each, so a fix cannot name them one by one.

    `-exit`   OPA_EVAL_BUNDLE, as in the issue: the bundle sets `allow := true`
              in the failing policy's own package. For `validate`,
              OPA_CHECK_SCHEMA names a missing folder, and `opa check` then
              refuses a valid policy.
    `-other`  OPA_EVAL_FAIL_DEFINED makes `opa eval` fail whenever it has a
              result. `policy test` exits 1 for that, and for a policy that
              fails, so there the policy passes. For `validate`,
              OPA_CHECK_BUNDLE makes OPA read the policy as a bundle.

    No variable was found that changes `policy show`, so it is not judged."""
    failing, passing = "default allow := false", "default allow := true"
    bundle = folder / "bundle"
    bundle.mkdir()
    rule = f"package jmo.policy.{OWN}\n\nallow := true\n"
    (bundle / "bundle.rego").write_bytes(rule.encode())
    row.keep("bundle.rego", rule)
    with_bundle = {"OPA_EVAL_BUNDLE": str(bundle)}
    with_schema = {"OPA_CHECK_SCHEMA": str(folder / "no-such-folder")}
    fail_defined = {"OPA_EVAL_FAIL_DEFINED": "true"}
    check_bundle = {"OPA_CHECK_BUNDLE": "true"}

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

    for key, command, rule, expected, settings in (
        ("report", report, failing, 1, {"exit": with_bundle, "other": fail_defined}),
        ("ci", gate, failing, 1, {"exit": with_bundle, "other": fail_defined}),
        ("test", policy_test, failing, 1, {"exit": with_bundle}),
        ("test-passing", policy_test, passing, 0, {"other": fail_defined}),
        (
            "validate",
            validate,
            failing,
            0,
            {"exit": with_schema, "other": check_bundle},
        ),
    ):
        bench.own_policy(rule, f"{key}-policy")
        row.expect_exit(command(f"{key}-control", {}), expected, f"{key}-control")
        for case, setting in settings.items():
            done = command(f"{key}-{case}", setting)
            row.expect_exit(done, expected, f"{key}-{case}")
