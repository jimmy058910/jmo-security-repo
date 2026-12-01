"""The J12 rows about what JMo reads from jmo.yml.

Each is one open issue, and the issue says what should happen. In each row the
policy fails on the planted secret, or the severity gate does, so a config that
turned the gate off would exit 0. Each row's controls show that the same command
gives the documented result when the config is right.

Issues #1772 and #1803 say the mistake must be named, and leave open whether JMo
exits 2 or only warns. They suggest 2. So each case has two problems:

  -unnamed  no warning or error names the mistake. This holds either way
  -exit     the exit code is not the one rows.toml chooses with `on_mistake`:
            2 for "refuse", and for "warn" what the issue measured, since a
            warning does not change the exit code
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from jmo_gate.policies import (
    ENFORCED,
    ZERO_SECRETS,
    Bench,
    decided_exit,
    expect_named,
)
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

# Where #1799 was measured: 6.0.3 follows YAML's rule, and 6.0.4 reverses it. A
# fix that only undoes 6.0.4's order would reverse 6.0.3's.
PYYAML = ("6.0.3", "6.0.4")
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


@pytest.mark.row("J12.1772")
def test_a_misspelled_policy_key_is_named(
    run: Run, row: RowRecord, bench: Bench
) -> None:
    expected = decided_exit(run.inputs.rows, row, warned=0)
    documented = bench.report("documented", config=DOCUMENTED)
    row.expect_exit(documented, 1, "documented-keys-control")
    for key, (config, word, by_name) in MISSPELLED.items():
        done = bench.report(key, *(ASKED if by_name else ()), config=config)
        row.expect_exit(done, expected, f"{key}-exit")
        expect_named(row, done, word, f"{key}-unnamed", documented)


@pytest.mark.row("J12.1774")
def test_a_config_file_that_cannot_be_used_is_refused(
    row: RowRecord, bench: Bench
) -> None:
    """`--config X` and `--config=X` are one option, so both are tried: a fix
    that looks for the word `--config` on the command line misses the second."""
    given = bench.report("given", "--config", "jmo.yml", *ASKED, config=ENFORCED)
    row.expect_exit(given, 1, "given-control")
    place = bench.step("equals")
    (place / "settings.yml").write_bytes(ENFORCED.encode())
    equals = bench.report("equals", "--config=settings.yml", *ASKED, place=place)
    row.expect_exit(equals, 1, "equals-control")
    default = bench.report("default", *ASKED, config=ENFORCED)
    row.expect_exit(default, 1, "default-control")
    row.expect_exit(bench.report("none", *ASKED), 0, "no-config-control")
    row.expect_exit(bench.report("empty", *ASKED, config=""), 0, "empty-file-control")

    def refused(done: Command, key: str, word: str, control: Command = given) -> None:
        row.expect_exit(done, 2, f"{key}-exit")
        expect_named(row, done, word, f"{key}-unnamed", control)

    absent = {"": ("--config", "absent.yml"), "-equals": ("--config=absent.yml",)}
    empty = {"": ("--config", ""), "-equals": ("--config=",)}
    for form in ("", "-equals"):
        for name, option, word in (
            ("absent", absent[form], "absent.yml"),
            ("empty-option", empty[form], "--config"),
        ):
            key = f"{name}{form}"
            done = bench.report(key, *option, *ASKED, config=ENFORCED)
            refused(done, key, word)
    done = bench.report("list", *ASKED, config="- policy\n- fail_on_violation\n")
    refused(done, "list", "jmo.yml")

    place = bench.step("dangling")
    (place / "jmo.yml").symlink_to("gone.yml")
    refused(bench.report("dangling", *ASKED, place=place), "dangling", "jmo.yml")

    for command in ("scan", "ci"):
        control = bench.scan(command, f"{command}-control")
        row.expect_exit(control, 0, f"{command}-control")
        for form, option in absent.items():
            key = f"{command}{form}"
            refused(bench.scan(command, key, *option), key, "absent.yml", control)

    if os.geteuid() == 0:
        raise Blocked(
            "runs-as-root",
            "root can read a file or a folder with mode 000, so those cases "
            "cannot be tried",
        )
    place = bench.step("unreadable", ENFORCED)
    (place / "jmo.yml").chmod(0)
    done = bench.report("unreadable", *ASKED, place=place)
    refused(done, "unreadable", "jmo.yml", default)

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
    refused(done, "locked", "settings.yml")


@pytest.mark.row("J12.1799")
def test_the_earlier_mapping_in_a_merge_list_wins(
    run: Run, row: RowRecord, bench: Bench
) -> None:
    """The result must be the same with each PyYAML, so it is judged with the
    one a user gets today and with `PYYAML`. Each problem's key has the version,
    so a failure that moves to another version has another signature."""
    installed = run.installed_pyyaml()
    row.keep("pyyaml-installed.txt", f"{installed}\n")
    for version in sorted({installed, *PYYAML}):
        bin_dir: Path = run.install_with_pyyaml(version)
        for name, (config, expected) in MERGES.items():
            key = f"{name}-{version}"
            done = bench.report(key, *ASKED, config=config, bin_dir=bin_dir)
            row.expect_exit(done, expected, key)


@pytest.mark.row("J12.1803")
def test_a_repeated_fail_on_is_named(run: Run, row: RowRecord, bench: Bench) -> None:
    """The planted secret is HIGH, so LOW fails on it and CRITICAL does not. The
    issue measured that the last `fail_on` is used, which is what a warning
    would leave."""
    codes = {"LOW": 1, "CRITICAL": 0}
    controls = {}
    for level, code in codes.items():
        done = bench.report(level, config=f"fail_on: {level}\n", verified=False)
        row.expect_exit(done, code, f"{level.lower()}-control")
        controls[level] = done
    for key, first, last in (
        ("loosened", "LOW", "CRITICAL"),
        ("tightened", "CRITICAL", "LOW"),
    ):
        config = f"fail_on: {first}\nfail_on: {last}\n"
        done = bench.report(key, config=config, verified=False)
        expected = decided_exit(run.inputs.rows, row, warned=codes[last])
        row.expect_exit(done, expected, f"{key}-exit")
        expect_named(row, done, "fail_on", f"{key}-unnamed", controls[last])
