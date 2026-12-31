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
import tracemalloc
from pathlib import Path

import pytest
import yaml

from scripts.cli import jmo
from scripts.cli.wizard_flows import policy_flow
from scripts.core.config import (
    PolicyConfig,
    _repeated_policy_keys,
    load_config_with_env_overrides,
)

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


# --- Keys written more than once (#1771) ---------------------------------------
#
# PyYAML uses one of two equal keys, usually the last, and says nothing, so a later
# line could turn the gate off. Two `<<` both apply, but only one value is used where they
# conflict, and which one depends on the file and the PyYAML version.

LOOSE = "base: &base {fail_on_violation: true, fail_on_violation: false}\n"
TWO = (
    "strict: &strict {fail_on_violation: true}\n"
    "loose: &loose {fail_on_violation: false}\n"
)
TWO_SECTIONS = (
    "x: &x\n  policy: {fail_on_violation: true}\n"
    "y: &y\n  policy: {fail_on_violation: false}\n"
)


@pytest.mark.parametrize("setting", [*SWITCHES, "default_policies", "opa", "other"])
def test_a_setting_written_twice_is_named(setting, tmp_path):
    policy = load(tmp_path, f"threads: 2\npolicy:\n  {setting}:\n  {setting}:\n")

    (problem,) = policy.invalid
    assert problem.startswith(
        f"{setting!r} inside policy: in {tmp_path / 'jmo.yml'} is written 2 times, "
        "first on line 3 and last on line 4."
    )


@pytest.mark.parametrize(
    ("text", "start"),
    [
        pytest.param(
            "policy:\n  fail_on_violation: true\npolicy:\n  opa: {timeout: 5}\n",
            "'policy' in ",
            id="second-section",
        ),
        pytest.param(
            "policy:\n  fail_on_violation: true\n  'fail_on_violation': false\n",
            "'fail_on_violation' inside policy:",
            id="quoted",
        ),
        pytest.param(
            "policy: {enabled: true, enabled: false}\n",
            "'enabled' inside policy:",
            id="one-line",
        ),
        pytest.param(
            "policy:\n  opa: {timeout: 5, timeout: 6}\n",
            "'timeout' inside policy:",
            id="under-opa",
        ),
        pytest.param(
            LOOSE + "policy: *base\n",
            "'fail_on_violation' inside policy:",
            id="alias",
        ),
        pytest.param(
            LOOSE + "policy:\n  <<: *base\n",
            "'fail_on_violation' inside policy:",
            id="merged-into-policy",
        ),
        pytest.param(
            LOOSE + "policy:\n  <<: [*base]\n",
            "'fail_on_violation' inside policy:",
            id="list-merged-into-policy",
        ),
        pytest.param(
            "policy:\n  fail_on_violation: true\n  !!value fail_on_violation: false\n",
            "'fail_on_violation' inside policy:",
            id="value-tag",
        ),
        pytest.param(
            "policy:\n  fail_on_violation: true\n"
            "  ? !!str {=: fail_on_violation}\n  : false\n",
            "'fail_on_violation' inside policy:",
            id="mapping-read-as-text",
        ),
        pytest.param(
            "policy: {enabled: true}\n!!value policy: {enabled: false}\n",
            "'policy' in ",
            id="second-section-value-tag",
        ),
        pytest.param(
            "z: &z\n  policy: {enabled: true, enabled: false}\n"
            "m: &m\n  <<: [*m, *z]\n  policy: {enabled: true}\n<<: *m\n",
            "'enabled' inside policy:",
            id="under-a-merged-mapping-with-its-own-section",
        ),
        pytest.param(
            "k: &k policy\nz: &z\n  *k : {enabled: true, enabled: false}\n"
            "x: &x\n  <<: *z\n  *k : {enabled: true}\n<<: *x\n",
            "'enabled' inside policy:",
            id="under-a-merged-mapping-with-an-alias-for-a-key",
        ),
        pytest.param(
            "? !!str {=: policy}\n: {enabled: true, enabled: false}\n",
            "'enabled' inside policy:",
            id="section-name-is-a-mapping-read-as-text",
        ),
        pytest.param(
            "base: &base {policy: {enabled: true, enabled: false}}\n<<: *base\n",
            "'enabled' inside policy:",
            id="section-merged-into-the-file",
        ),
        pytest.param(
            "base: &base\n  policy: {enabled: true}\n  policy: {enabled: false}\n"
            "<<: [*base]\n",
            "'policy' in ",
            id="second-section-merged-into-the-file",
        ),
    ],
)
def test_a_repeated_key_is_found_wherever_the_settings_come_from(text, start, tmp_path):
    (problem,) = load(tmp_path, text).invalid

    assert problem.startswith(start)
    # Sections replace each other whole, so keeping one would drop settings.
    section = start.startswith("'policy'")
    assert ("Write one policy: section at the top level" in problem) is section
    assert ("Keep the one you want" in problem) is not section
    assert "The last one wins" not in problem


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(TWO + "policy:\n  <<: *strict\n  <<: *loose\n", id="two"),
        pytest.param(
            TWO + "policy: {<<: *strict, !!merge again: *loose}\n", id="merge-tag"
        ),
    ],
)
def test_a_repeated_merge_inside_policy_is_refused(text, tmp_path):
    """Keeping one `<<`, the advice for any other key, would drop settings."""
    (problem,) = load(tmp_path, text).invalid

    assert problem.startswith("'<<' inside policy: in ")
    assert "Use one '<<' with a list" in problem
    assert "set each key they share yourself, next to that '<<'" in problem


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("<<: *x\n<<: *y\n", id="file"),
        pytest.param("<<: [*x]\n<<: [*y]\n", id="lists"),
        pytest.param("<<: [*x, *none]\n<<: *y\n", id="first-in-a-list"),
        pytest.param("<<: [*none, *x]\n<<: *y\n", id="last-in-a-list"),
        pytest.param("z: &z\n  <<: *x\n  <<: *y\n<<: *z\n", id="one-level-down"),
        pytest.param("z: &z {<<: *y}\n<<: *x\n<<: *z\n", id="through-a-merge"),
    ],
)
def test_two_merges_that_each_bring_in_a_section_are_refused(text, tmp_path):
    """Sections replace each other whole, so the advice for `<<` inside
    `policy:`, a list and the keys they share, would drop settings here."""
    none = "none: &none {threads: 2}\n"

    (problem,) = load(tmp_path, TWO_SECTIONS + none + text).invalid

    assert problem.startswith("'<<' with a policy: section in ")
    assert "Write one policy: section at the top level" in problem
    assert "list" not in problem


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            TWO + "policy:\n  default_policies: [zero-secrets]\n"
            "  <<: [*strict, *loose]\n  fail_on_violation: true\n",
            id="one-list-and-the-key-they-share",
        ),
        pytest.param(
            TWO + "policy:\n  default_policies: [zero-secrets]\n"
            "  <<: [*loose, *strict]\n  fail_on_violation: true\n",
            id="the-list-the-other-way-round",
        ),
        pytest.param(
            TWO + "base: &base\n  policy:\n    default_policies: [zero-secrets]\n"
            "    <<: [*strict, *loose]\n    fail_on_violation: true\n<<: *base\n",
            id="the-key-beside-the-list-in-a-merged-section",
        ),
        pytest.param(
            TWO_SECTIONS + "<<: *x\n<<: *y\n"
            "policy:\n  fail_on_violation: true\n  default_policies: [zero-secrets]\n",
            id="one-section-for-two-merged-ones",
        ),
        pytest.param(
            "policy:\n  opa: {timeout: 60}\n"
            "  fail_on_violation: true\n  default_policies: [zero-secrets]\n",
            id="one-section-for-two-written-ones",
        ),
        pytest.param(
            "policy:\n  fail_on_violation: true\n  default_policies: [zero-secrets]\n",
            id="the-value-you-want-for-a-repeated-key",
        ),
    ],
)
def test_following_the_advice_keeps_the_gate_on(text, tmp_path):
    """Whatever order PyYAML merges in (6.0.3 and 6.0.4 differ)."""
    policy = load(tmp_path, text)

    assert policy.invalid == []
    assert (policy.fail_on_violation, policy.default_policies) == (
        True,
        ["zero-secrets"],
    )


def test_each_repeated_key_is_named_once_in_file_order(tmp_path):
    """`opa:` is read after the keys beside it, though it comes first here."""
    policy = load(
        tmp_path,
        "policy:\n  opa: {timeout: 5, timeout: 6}\n"
        "  enabled: true\n  enabled: true\n  enabled: true\n",
    )

    first, second = policy.invalid
    assert "'timeout'" in first
    assert "'enabled'" in second
    assert "3 times, first on line 3 and last on line 5." in second


@pytest.mark.parametrize(("repeats", "named"), [(10, 10), (11, 10), (1000, 10)])
def test_only_the_first_repeated_keys_are_named(repeats, named, tmp_path):
    """A 6 KB file had 1,000, and each message loads the file again."""
    text = f"policy: {{x: [{', '.join(['{a, a}'] * repeats)}]}}\n"

    messages = load(tmp_path, text).invalid

    assert sum("is written 2 times" in m for m in messages) == named
    rest = [m for m in messages if "is written" not in m]
    assert rest == (
        []
        if repeats == named
        else [
            f"Other repeated keys in the policy settings of {tmp_path / 'jmo.yml'}: "
            f"{repeats - named}"
        ]
    )


def test_a_shared_merge_list_is_stored_once():
    """Stored once for each mapping that used it, 4,500 of each took 800 MB.

    Only this check is measured: PyYAML builds the merged mappings itself.
    """
    size = 1000
    mappings = "".join(f"m{n}: &m{n} {{<<: *l}}\n" for n in range(size))
    text = (
        "p: &p {policy: {enabled: true}}\na: &a {x: 1}\n"
        f"l: &l [{', '.join(['*a'] * size)}]\n{mappings}"
        f"<<: [*p, {', '.join(f'*m{n}' for n in range(size))}]\n"
    )

    tracemalloc.start()
    try:
        assert _repeated_policy_keys(yaml.SafeLoader(text), Path("jmo.yml")) == []
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 15_000_000  # 2 MB, or 43 MB stored once for each


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param("", {}, id="empty"),
        pytest.param("# only a comment\n", {}, id="comment"),
        pytest.param(
            "base: &base {fail_on_violation: false}\n"
            "policy:\n  <<: *base\n  fail_on_violation: true\n",
            {"fail_on_violation": True},
            id="overrides-a-merged-key",
        ),
        pytest.param(
            "a: &a {enabled: true}\nb: &b {fail_on_violation: true}\n"
            "policy:\n  <<: [*a, *b]\n",
            {"fail_on_violation": True},
            id="merges-a-list",
        ),
        pytest.param(
            "policy:\n  enabled: true\n  opa: {enabled: true}\n",
            {},
            id="same-name-in-two-mappings",
        ),
        pytest.param(
            "opa: &opa {timeout: 5}\npolicy: {opa: *opa, other: *opa}\n",
            {},
            id="same-alias-twice",
        ),
        pytest.param(
            "base: &base {policy: {enabled: false}}\n"
            "<<: *base\npolicy: {enabled: true}\n",
            {},
            id="overrides-a-merged-section",
        ),
        pytest.param(
            TWO_SECTIONS + "<<: *x\n<<: *y\npolicy: {enabled: true}\n",
            {},
            id="overrides-two-merged-sections",
        ),
        pytest.param(
            "base: &base {policy: {enabled: true, enabled: false}}\n"
            "<<: *base\npolicy: {enabled: true}\n",
            {},
            id="repeats-a-key-in-a-section-that-is-not-used",
        ),
        pytest.param(
            "a: &a {policy: {enabled: false}}\nb: &b {threads: 2}\n<<: *a\n<<: *b\n",
            {"enabled": False},
            id="only-one-of-two-merges-has-a-section",
        ),
        pytest.param(
            "policy: {other: !!pairs [{[1]: 2}, {[1]: 3}]}\n",
            {},
            id="a-list-where-a-key-would-be",
        ),
        pytest.param(
            "threads: 2\nthreads: 4\npolicy: {enabled: true}\n", {}, id="outside-policy"
        ),
    ],
)
def test_a_file_that_repeats_no_policy_key_loads_as_before(text, expected, tmp_path):
    """Keys repeated elsewhere in the file are still allowed. The switches that are
    not at their default are written out, not read with `yaml.safe_load`: PyYAML's
    versions differ on two `<<` in one mapping (6.0.5 applies only the last)."""
    policy = load(tmp_path, text)

    assert policy.invalid == []
    for setting in SWITCHES:
        default = getattr(PolicyConfig(), setting)
        assert getattr(policy, setting) is expected.get(setting, default)


def test_a_section_that_contains_itself_is_read_to_the_end(tmp_path):
    text = "policy: &p\n  self: *p\n  enabled: true\n  enabled: false\n"

    (problem,) = load(tmp_path, text).invalid
    assert "'enabled'" in problem


@pytest.mark.timeout(20)
def test_a_file_that_merges_itself_is_read_to_the_end(tmp_path):
    """Its section comes from a merge, so every `<<` is followed."""
    text = "&file\nx: &x {policy: {fail_on_violation: true}}\n<<: [*x, *file]\n"

    policy = load(tmp_path, text)

    assert (policy.fail_on_violation, policy.invalid) == (True, [])


def test_aliases_of_aliases_are_read_once_each(tmp_path):
    """Followed every time, 64 levels of two would never finish."""
    lines = ["a0: &a0 {enabled: true, enabled: false}"]
    lines += [f"a{n}: &a{n} {{x: *a{n - 1}, y: *a{n - 1}}}" for n in range(1, 65)]

    (problem,) = load(tmp_path, "\n".join([*lines, "policy: *a64\n"])).invalid
    assert "'enabled'" in problem


def test_a_long_repeated_key_is_cut_short(tmp_path):
    key = "x" * 500

    (problem,) = load(tmp_path, f"policy:\n  {key}: 1\n  {key}: 2\n").invalid
    assert "xxx..." in problem
    assert len(problem) < 400 + len(str(tmp_path))


# --- The commands --------------------------------------------------------------

GOOD = "policy:\n  fail_on_violation: yes\n"
BAD = "policy:\n  fail_on_violation: ture\n"
REPEATED = "policy:\n  fail_on_violation: true\n  fail_on_violation: false\n"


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
def test_a_repeated_setting_stops_the_command_before_it_starts(
    command, run, tmp_path, capsys
):
    assert run(command, REPEATED, "--log-level", "ERROR") == 2

    said = capsys.readouterr().err
    assert "'fail_on_violation' inside policy: in jmo.yml is written 2 times" in said
    assert not (tmp_path / "results" / "summaries").exists()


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
