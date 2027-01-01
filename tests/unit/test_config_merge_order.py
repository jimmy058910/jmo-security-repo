"""In a `<<` list in jmo.yml, the earlier mapping wins, with every PyYAML (#1799).

YAML's merge rule: a mapping's own key beats a merged one, and in a `<<` list a
mapping beats those after it. PyYAML 6.0.3 follows it. 6.0.4 uses the last
mapping of a list, and in a mapping merged into another it can use a merged key
over that mapping's own, so `fail_on_violation: false` turned the policy gate
off where the file said true. Of several `<<` in one mapping, 6.0.5 applies only
the last. JMo applies `<<` itself, so a user gets the same gate whichever PyYAML
their install resolved.
"""

from __future__ import annotations

import tracemalloc
from pathlib import Path

import pytest
import yaml

from scripts.core.config import Config, _ConfigLoader, load_config

ANCHORS = (
    "strict: &strict {fail_on_violation: true}\n"
    "loose: &loose {fail_on_violation: false}\n"
)
# case: (jmo.yml, fail_on_violation)
MERGES = {
    "strict-first": (f"{ANCHORS}policy:\n  <<: [*strict, *loose]\n", True),
    "loose-first": (f"{ANCHORS}policy:\n  <<: [*loose, *strict]\n", False),
    # A merged mapping's own `policy:` beats the one it merges in.
    "merges-itself": (
        "z: &z\n  policy: {fail_on_violation: false}\n"
        "m: &m\n  <<: [*m, *z]\n  policy: {fail_on_violation: true}\n<<: *m\n",
        True,
    ),
    "alias-as-key": (
        "k: &k policy\nz: &z\n  *k : {fail_on_violation: false}\n"
        "x: &x\n  <<: *z\n  *k : {fail_on_violation: true}\n<<: *x\n",
        True,
    ),
    "strict-alone": (f"{ANCHORS}policy:\n  <<: *strict\n", True),
    "loose-alone": (f"{ANCHORS}policy:\n  <<: *loose\n", False),
    "own-key": (f"{ANCHORS}policy:\n  <<: *loose\n  fail_on_violation: true\n", True),
}

SECTION = "a: &a {policy: {fail_on_violation: true}}\nb: &b {threads: 2}\n"
# Two `<<` in one mapping.
# case: (jmo.yml, (policy.fail_on_violation, threads, fail_on, per_tool))
SEVERAL_MERGES = {
    "section-first": (f"{SECTION}<<: *a\n<<: *b\n", (True, 2, "", {})),
    "section-last": (f"{SECTION}<<: *b\n<<: *a\n", (True, 2, "", {})),
    "a-list-each": (f"{SECTION}<<: [*a]\n<<: [*b]\n", (True, 2, "", {})),
    "in-a-merged-mapping": (
        f"{SECTION}z: &z\n  <<: *a\n  <<: *b\n<<: *z\n",
        (True, 2, "", {}),
    ),
    "threshold-first": (
        "a: &a {fail_on: LOW}\nb: &b {threads: 2}\n<<: *a\n<<: *b\n",
        (False, 2, "LOW", {}),
    ),
    "below-the-top-level": (
        "a: &a {timeout: 5}\nb: &b {flags: [-x]}\n"
        "per_tool:\n  trivy:\n    <<: *a\n    <<: *b\n",
        (False, None, "", {"trivy": {"timeout": 5, "flags": ["-x"]}}),
    ),
    "the-later-one-wins": (
        "a: &a {threads: 2}\nb: &b {threads: 4}\n<<: *a\n<<: *b\n",
        (False, 4, "", {}),
    ),
}


def load(tmp_path: Path, text: str) -> Config:
    path = tmp_path / "jmo.yml"
    path.write_text(text, encoding="utf-8")
    return load_config(str(path))


@pytest.mark.parametrize("case", MERGES)
def test_the_earlier_mapping_and_the_own_key_win(case, tmp_path):
    text, expected = MERGES[case]

    config = load(tmp_path, text)

    assert (config.policy.fail_on_violation, config.policy.invalid) == (expected, [])


def test_the_installed_pyyaml_does_not_decide(tmp_path, monkeypatch):
    """CI installs one PyYAML. Its merge must not be the one used, or the
    result on another version could differ from what this suite saw."""

    def refuse(self, node):
        raise AssertionError("PyYAML's own merge was used")

    monkeypatch.setattr(yaml.constructor.SafeConstructor, "flatten_mapping", refuse)

    config = load(tmp_path, MERGES["strict-first"][0])

    assert config.policy.fail_on_violation is True


@pytest.mark.parametrize("case", SEVERAL_MERGES)
def test_each_of_several_merge_keys_applies(case, tmp_path, monkeypatch):
    """PyYAML 6.0.5 applies only the last one, which can turn a gate off. The second
    reading shows, whichever PyYAML is installed, that its merge is not used."""
    text, expected = SEVERAL_MERGES[case]

    def refuse(self, node):
        raise AssertionError("PyYAML's own merge was used")

    as_installed = load(tmp_path, text)
    monkeypatch.setattr(yaml.constructor.SafeConstructor, "flatten_mapping", refuse)
    without_its_merge = load(tmp_path, text)

    for config in (as_installed, without_its_merge):
        gate = config.policy.fail_on_violation
        assert (gate, config.threads, config.fail_on, config.per_tool) == expected
        assert (config.invalid, config.policy.invalid) == ([], [])


def test_a_fail_on_written_twice_in_one_merged_mapping_is_still_refused(tmp_path):
    """PyYAML 6.0.4 used the first of the two, and 6.0.3 and JMo use the
    last. Neither is a threshold the file states once, so JMo refuses it."""
    config = load(tmp_path, "k: &k fail_on\n<<: {*k : HIGH, *k : CRITICAL}\n")

    (problem,) = config.invalid
    assert problem.startswith("fail_on is written 2 times in a mapping that '<<'")


def test_a_mapping_merged_twice_at_each_level_stays_small(tmp_path):
    """PyYAML 6.0.3 kept every copy, so each level doubled them: 20 levels held
    3 million and took 33 MB. A pair merged again is kept once."""
    lines = ["m0: &m0 {threads: 2, timeout: 60}"]
    lines += [f"m{n}: &m{n} {{<<: [*m{n - 1}, *m{n - 1}]}}" for n in range(1, 21)]

    tracemalloc.start()
    try:
        config = load(tmp_path, "\n".join([*lines, "<<: *m20\n"]))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert (config.threads, config.timeout) == (2, 60)
    assert peak < 5_000_000  # 0.1 MB, or 33 MB with every copy


def load_measured(tmp_path: Path, text: str) -> tuple[Config, int]:
    """The config, and the most memory that reading it took. `-X tracemalloc` may
    be tracing already, with what was allocated before."""
    already = tracemalloc.is_tracing()
    if not already:
        tracemalloc.start()
    try:
        before, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        config = load(tmp_path, text)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        if not already:
            tracemalloc.stop()
    return config, peak - before


def test_mappings_that_share_a_merged_one_stay_small(tmp_path):
    """`m<n-1>` and `s<n>` hold the same pairs in two lists, so each level would
    double the copies if a repeated pair were not taken out."""
    lines = ["m0: &m0 {threads: 2, timeout: 60}"]
    for n in range(1, 19):
        lines.append(f"s{n}: &s{n} {{<<: *m{n - 1}}}")
        lines.append(f"m{n}: &m{n} {{<<: [*m{n - 1}, *s{n}]}}")

    config, peak = load_measured(tmp_path, "\n".join([*lines, "<<: *m18\n"]))

    assert (config.threads, config.timeout) == (2, 60)
    assert peak < 5_000_000  # 0.1 MB, or 27 MB with every copy


@pytest.mark.parametrize(
    "merges",
    [f"    <<: [{', '.join(['*a'] * 1000)}]\n", "    <<: *a\n" * 1000],
    ids=["one-list", "a-key-each"],
)
def test_a_mapping_merged_many_times_is_held_once(merges, tmp_path):
    """A copy of its 1,001 pairs for each mention filled the memory while the
    `<<` keys were read, before the repeats were taken out."""
    keys = "".join(f"  k{n}: 0\n" for n in range(1000))
    text = f"a: &a\n{keys}  timeout: 60\nper_tool:\n  trivy:\n{merges}"

    config, peak = load_measured(tmp_path, text)

    assert config.per_tool["trivy"]["timeout"] == 60
    assert peak < 5_000_000  # Under 2 MB, or nearly 18 MB with a copy each


@pytest.mark.parametrize(
    "merges",
    ["<<: *a\n<<: *b\n<<: *a\n", "<<: [*a, *b, *a]\n"],
    ids=["a-key-each", "one-list"],
)
def test_a_mapping_named_again_counts_at_its_last_place(merges, tmp_path):
    text = f"a: &a {{threads: 2}}\nb: &b {{threads: 4}}\n{merges}"

    assert load(tmp_path, text).threads == 2


@pytest.mark.parametrize("named", ["*many", "*a"], ids=["the-list", "the-mapping"])
def test_a_merged_mapping_is_gone_into_once(named, tmp_path, monkeypatch):
    """500 `<<` keys name one mapping, or a list that names it 500 times. Going into
    it for each mention of the list took seconds: every call walks its 500 pairs."""
    calls = 0
    original = _ConfigLoader.flatten_mapping

    def counted(self, node):
        nonlocal calls
        calls += 1
        original(self, node)

    monkeypatch.setattr(_ConfigLoader, "flatten_mapping", counted)
    keys = "".join(f"  k{n}: 0\n" for n in range(499))
    text = (
        f"a: &a\n{keys}  timeout: 60\nmany: &many [{', '.join(['*a'] * 500)}]\n"
        f"per_tool:\n  trivy:\n{f'    <<: {named}\n' * 500}"
    )

    config = load(tmp_path, text)

    assert config.per_tool["trivy"]["timeout"] == 60
    assert calls < 100  # Or 250,000 for the list, and 500 for the mapping


# case: (jmo.yml, (threads, timeout, retries))
SELF_MERGES = {
    "itself": ("a: &a {<<: *a, threads: 2}\n<<: *a\n", (2, None, 0)),
    "a-cycle-of-two": (
        "a: &a {<<: &b {<<: *a, timeout: 60}, threads: 2}\n<<: *a\n",
        (2, 60, 0),
    ),
    # `b` merges `a`, whose second `<<` is then still to be read. `b` must get what
    # that one brings in, or `w` keeps its `retries` at the top.
    "a-cycle-with-another-merge": (
        "z: &z {retries: 3}\nw: &w {retries: 1}\n"
        "a: &a {<<: &b {<<: *a, timeout: 60}, <<: *z, threads: 2}\n"
        "<<: *a\n<<: *w\n<<: *b\n",
        (2, 60, 3),
    ),
}


@pytest.mark.parametrize("case", SELF_MERGES)
def test_a_mapping_that_merges_itself_is_read(case, tmp_path):
    text, expected = SELF_MERGES[case]

    config = load(tmp_path, text)

    assert (config.threads, config.timeout, config.retries) == expected


@pytest.mark.parametrize(
    "text", ["<<: 1\n", "<<: [1]\n"], ids=["scalar", "scalar-in-a-list"]
)
def test_merging_what_is_not_a_mapping_is_the_error_it_was(text, tmp_path):
    with pytest.raises(yaml.constructor.ConstructorError, match="for merging"):
        load(tmp_path, text)


def test_a_value_the_earlier_mapping_hides_is_still_checked(tmp_path):
    """Both mappings set `timeout` with one alias, and the first wins. The
    second's value is still built, so its broken `<<` is an error, as it is
    when `timeout` is spelled out twice."""
    text = "<<: [{&k timeout: 30}, {*k : {<<: 7}}]\n"

    with pytest.raises(yaml.constructor.ConstructorError, match="for merging"):
        load(tmp_path, text)
