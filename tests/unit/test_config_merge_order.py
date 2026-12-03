"""In a `<<` list in jmo.yml, the earlier mapping wins, with every PyYAML (#1799).

YAML's merge rule: a mapping's own key beats a merged one, and in a `<<` list a
mapping beats those after it. PyYAML 6.0.3 follows it. 6.0.4 uses the last
mapping of a list, and in a mapping merged into another it can use a merged key
over that mapping's own, so `fail_on_violation: false` turned the policy gate
off where the file said true. JMo applies `<<` itself, so a user gets the same
gate whichever PyYAML their install resolved.
"""

from __future__ import annotations

import tracemalloc
from pathlib import Path

import pytest
import yaml

from scripts.core.config import Config, load_config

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
