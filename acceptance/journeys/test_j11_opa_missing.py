"""J11: with policy on and OPA missing, the gate fails closed.

docs/POLICY_AS_CODE.md: with enforcement on, a requested policy that could not be
evaluated exits 2, and OPA missing is its first example. 1 is for a policy that
ran and failed.

Exit 2 has other causes, such as an option JMo does not know. So each command is
also run with OPA installed. Nothing in it fails the policy, so it must exit 0.
Both homes have a ~/.jmo/bin, so OPA is the only difference.

The same document, Troubleshooting, says the error is "OPA binary not found". JMo
words it differently, but both name OPA, so an error or a warning must name it.

If this host has OPA in /usr/bin or /bin, where `jmo` would find it, the row is
`blocked`.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.policies import ENFORCED, ZERO_SECRETS, Bench, expect_named
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord


@pytest.mark.row("J11")
def test_an_enforced_policy_without_opa_exits_2(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    run.need_absent("opa")

    def judge(bench: Bench, expected: int, key: str) -> None:
        config = f"{ENFORCED}  default_policies: [{ZERO_SECRETS}]\n"
        report = bench.report(f"report-{key}", config=config, verified=False)
        flags = ("--policy", ZERO_SECRETS, "--fail-on-policy-violation")
        gate = bench.scan("ci", f"ci-{key}", *flags)
        for command, done in (("report", report), ("ci", gate)):
            row.expect_exit(done, expected, f"{command}-{key}")
            if expected == 2:
                expect_named(row, done, "OPA", f"{command}-unnamed")

    empty = folder / "empty-home"
    (empty / ".jmo" / "bin").mkdir(parents=True)
    judge(Bench(row, folder, jmo, empty), 2, "exit")
    home = run.home_with(folder / "home", "opa")
    judge(Bench(row, folder, jmo, home), 0, "control")
