"""J11: with policy on and OPA missing, the gate fails closed.

docs/POLICY_AS_CODE.md: with enforcement on, a requested policy that could not be
evaluated exits 2, and OPA missing is its first example. 1 is for a policy that
ran and failed.

Exit 2 has other causes, such as an option JMo does not know. So each command is
also run with OPA installed. Nothing in it fails the policy, so it must exit 0,
and OPA is then the only difference.

If this host has OPA in /usr/bin or /bin, where `jmo` would find it, the row is
`blocked`.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.policies import ENFORCED, ZERO_SECRETS, Bench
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
        row.expect_exit(report, expected, f"report-{key}")
        flags = ("--policy", ZERO_SECRETS, "--fail-on-policy-violation")
        gate = bench.scan("ci", f"ci-{key}", *flags)
        row.expect_exit(gate, expected, f"ci-{key}")

    judge(Bench(row, folder, jmo, folder / "empty-home"), 2, "exit")
    home = run.home_with(folder / "home", "opa")
    judge(Bench(row, folder, jmo, home), 0, "control")
