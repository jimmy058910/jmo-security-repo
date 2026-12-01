"""J12: the policy gate holds. A verified secret fails it.

docs/POLICY_AS_CODE.md: zero-secrets fails on a verified secret and passes when
there is none. A failed policy changes the exit code only when it is enforced,
and then to 1. jmo.yml or an environment variable can enforce it.

Two controls each change one thing. The same secret, not verified, must exit 0.
So must the verified secret when nothing is enforced. Together they show that
the 1 comes from the policy gate and from that secret.

The J12 rows with a dotted id each judge one open issue. Every J12 row needs OPA
and is `blocked` without it. J12.1803 is too, so that they change together, but
it does not use OPA.
"""

from __future__ import annotations

import pytest
from jmo_gate.policies import ENFORCED, ZERO_SECRETS, Bench
from jmo_gate.record import RowRecord


@pytest.mark.row("J12")
def test_a_verified_secret_fails_the_gate(row: RowRecord, bench: Bench) -> None:
    asked = ("--policy", ZERO_SECRETS)
    verified = bench.report("verified", *asked, config=ENFORCED)
    row.expect_exit(verified, 1, "verified-exit")
    variable = {"JMO_POLICY_FAIL_ON_VIOLATION": "true"}
    by_variable = bench.report("by-variable", *asked, setting=variable)
    row.expect_exit(by_variable, 1, "by-variable-exit")

    unverified = bench.report("unverified", *asked, config=ENFORCED, verified=False)
    row.expect_exit(unverified, 0, "unverified-control")
    unenforced = bench.report("unenforced", *asked)
    row.expect_exit(unenforced, 0, "unenforced-control")
