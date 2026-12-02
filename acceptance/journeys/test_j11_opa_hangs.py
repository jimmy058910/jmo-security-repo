"""J11.1792: an OPA that hangs exits 2, with a clear message and no traceback.

docs/CLI_REFERENCE.md, Exit Codes: 2 means that nothing was checked. Issue #1792
found that `jmo policy validate` exits 1 with a traceback instead. The signed
triage says that this row judges that command and `jmo ci
--fail-on-policy-violation`, because the exit code of `jmo ci` gates builds. It
was decided on 2026-12-01 that `jmo policy test` exits 2 too: there, 1 says that
the policy failed.

The stand-in is the OPA that JMo installed, except that everything but
`opa version` takes longer than any time limit of JMo's. The same commands run
with the real one first.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.policies import OWN, Bench, complaints, names, stand_in
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord


@pytest.mark.row("J11.1792")
def test_an_opa_that_hangs_exits_2(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    run.need_platform("linux", "Linux, for its stand-in")
    works = run.home_with(folder / "works-home", "opa")
    real = works / ".jmo" / "bin" / "opa"
    hangs = folder / "hangs-home"
    stand_in(
        hangs / ".jmo" / "bin" / "opa",
        f'[ "$1" = version ] && exec "{real}" version\nexec sleep 300',
    )
    for key, home, expected in (("works", works, 0), ("hangs", hangs, 2)):
        bench = Bench(row, folder, jmo, home)
        bench.own_policy("allow := true")
        validate = jmo("policy", "validate", OWN, home=home)
        ci = bench.scan(
            *("ci", f"{key}-ci", "--policy", OWN, "--fail-on-policy-violation")
        )
        place = bench.step(f"{key}-test")
        (place / "findings.json").write_bytes(b'{"findings": []}\n')
        test = bench.run(
            *("policy", "test", OWN, "--findings-file", "findings.json"), place=place
        )
        for name, done in (("validate", validate), ("ci", ci), ("test", test)):
            row.expect_exit(done, expected, f"{key}-{name}-exit")
            if expected == 2 and not any(
                names(text, "opa") or "timed out" in text.lower()
                for text in complaints(done)
            ):
                row.problem(
                    f"{key}-{name}-unnamed",
                    f"{name}: no warning or error names OPA or says it timed out",
                    command=done,
                )
