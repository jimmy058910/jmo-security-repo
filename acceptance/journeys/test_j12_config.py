"""The J12 rows about what JMo reads from jmo.yml.

Each is one open issue, and the issue says what should happen. In each row the
policy fails on the planted secret, or the severity gate does, so a config that
turned the gate off would exit 0. Each row's controls show that the same command
gives the documented result when the config is right.

Issues #1772 and #1803 say the mistake must be named, and leave open whether JMo
exits 2 or only warns. They suggest 2. So each case has two problems:

  -unnamed  the output does not name the mistake. This holds either way
  -exit     the exit code is not 2. This holds only for the suggestion
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from jmo_gate.policies import ENFORCED, ZERO_SECRETS, Bench, expect_named
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import Blocked, RowRecord

ASKED = ("--policy", ZERO_SECRETS)
# Every key in docs/POLICY_AS_CODE.md's Configuration Reference, and the `opa:`
# section of the jmo.yml that JMo ships.
DOCUMENTED = """\
policy:
  enabled: true
  auto_evaluate: true
  default_policies:
    - zero-secrets
  fail_on_violation: true
  opa:
    binary: opa
    version: ">=0.70.0"
    timeout: 30
"""
# case: (jmo.yml, the key to name, whether the policy is asked for by name)
MISSPELLED = {
    "extra-letter": (
        "policy:\n  fail_on_violations: true\n",
        "fail_on_violations",
        True,
    ),
    "hyphens": ("policy:\n  fail-on-violation: true\n", "fail-on-violation", True),
    "wrong-place": (
        "policy:\n  opa:\n    fail_on_violation: true\n",
        "fail_on_violation",
        True,
    ),
    "missing-plural": (
        f"{ENFORCED}  default_policy: [zero-secrets]\n",
        "default_policy",
        False,
    ),
}

# The PyYAML in which #1799 was measured.
REVERSES = "6.0.4"
ANCHORS = """\
strict: &strict {fail_on_violation: true}
loose: &loose {fail_on_violation: false}
"""
# case: (jmo.yml, the exit code: 1 when the policy is enforced)
MERGES = {
    "strict-first": (f"{ANCHORS}policy:\n  <<: [*strict, *loose]\n", 1),
    "loose-first": (f"{ANCHORS}policy:\n  <<: [*loose, *strict]\n", 0),
    # The issue's two added cases. Both must read as `true`.
    "merges-itself": (
        "z: &z\n  policy: {fail_on_violation: false}\n"
        "m: &m\n  <<: [*m, *z]\n  policy: {fail_on_violation: true}\n<<: *m\n",
        1,
    ),
    "alias-as-key": (
        "k: &k policy\nz: &z\n  *k : {fail_on_violation: false}\n"
        "x: &x\n  <<: *z\n  *k : {fail_on_violation: true}\n<<: *x\n",
        1,
    ),
    "strict-control": (f"{ANCHORS}policy:\n  <<: *strict\n", 1),
    "loose-control": (f"{ANCHORS}policy:\n  <<: *loose\n", 0),
    "own-key-control": (
        f"{ANCHORS}policy:\n  <<: *loose\n  fail_on_violation: true\n",
        1,
    ),
}


def expect_refused(row: RowRecord, done: Command, key: str, word: str) -> None:
    row.expect_exit(done, 2, f"{key}-exit")
    expect_named(row, done, word, f"{key}-unnamed")


@pytest.mark.row("J12.1772")
def test_a_misspelled_policy_key_is_named(row: RowRecord, bench: Bench) -> None:
    documented = bench.report("documented", config=DOCUMENTED)
    row.expect_exit(documented, 1, "documented-keys-control")
    for key, (config, word, by_name) in MISSPELLED.items():
        done = bench.report(key, *(ASKED if by_name else ()), config=config)
        expect_refused(row, done, key, word)


@pytest.mark.row("J12.1774")
def test_a_config_file_that_cannot_be_used_is_refused(
    row: RowRecord, bench: Bench
) -> None:
    given = bench.report("given", "--config", "jmo.yml", *ASKED, config=ENFORCED)
    row.expect_exit(given, 1, "given-control")
    row.expect_exit(bench.report("none", *ASKED), 0, "no-config-control")
    row.expect_exit(bench.report("empty", *ASKED, config=""), 0, "empty-file-control")

    absent = ("--config", "absent.yml")
    done = bench.report("absent", *absent, *ASKED, config=ENFORCED)
    expect_refused(row, done, "absent", "absent.yml")
    done = bench.report("empty-option", "--config", "", *ASKED, config=ENFORCED)
    expect_refused(row, done, "empty-option", "--config")
    done = bench.report("list", *ASKED, config="- policy\n- fail_on_violation\n")
    expect_refused(row, done, "list", "jmo.yml")

    place = bench.step("dangling")
    (place / "jmo.yml").symlink_to("gone.yml")
    done = bench.report("dangling", *ASKED, place=place)
    expect_refused(row, done, "dangling", "jmo.yml")

    for command in ("scan", "ci"):
        control = bench.scan(command, f"{command}-control")
        row.expect_exit(control, 0, f"{command}-control")
        done = bench.scan(command, command, *absent)
        expect_refused(row, done, command, "absent.yml")

    if os.geteuid() == 0:
        raise Blocked(
            "runs-as-root",
            "root can read a folder with mode 000, so that case cannot be tried",
        )
    place = bench.step("locked")
    folder = place / "locked"
    folder.mkdir()
    (folder / "settings.yml").write_bytes(ENFORCED.encode())
    folder.chmod(0)
    try:
        option = ("--config", "locked/settings.yml")
        done = bench.report("locked", *option, *ASKED, place=place)
    finally:
        folder.chmod(0o700)  # or the gate could not remove it
    expect_refused(row, done, "locked", "settings.yml")


@pytest.mark.row("J12.1799")
def test_the_earlier_mapping_in_a_merge_list_wins(
    run: Run, row: RowRecord, bench: Bench
) -> None:
    """The result must be the same with each PyYAML, so it is judged with the
    one a user gets today and with the one that reverses the order."""
    installed = run.installed_pyyaml()
    row.keep("pyyaml-installed.txt", f"{installed}\n")
    for version in sorted({installed, REVERSES}):
        bin_dir: Path = run.install_with_pyyaml(version)
        for key, (config, expected) in MERGES.items():
            name = f"{key}-{version}"
            done = bench.report(name, *ASKED, config=config, bin_dir=bin_dir)
            row.expect_exit(done, expected, key)


@pytest.mark.row("J12.1803")
def test_a_repeated_fail_on_is_named(row: RowRecord, bench: Bench) -> None:
    """The planted secret is HIGH, so LOW fails on it and CRITICAL does not."""
    for level, expected in (("LOW", 1), ("CRITICAL", 0)):
        done = bench.report(level, config=f"fail_on: {level}\n", verified=False)
        row.expect_exit(done, expected, f"{level.lower()}-control")
    for key, first, second in (
        ("loosened", "LOW", "CRITICAL"),
        ("tightened", "CRITICAL", "LOW"),
    ):
        config = f"fail_on: {first}\nfail_on: {second}\n"
        done = bench.report(key, config=config, verified=False)
        expect_refused(row, done, key, "fail_on")
