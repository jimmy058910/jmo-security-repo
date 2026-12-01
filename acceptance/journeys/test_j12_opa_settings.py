"""J12.1791: each `policy.opa` setting changes what JMo does, or is refused.

The settings are `binary`, `timeout` and `version`. JMo's own jmo.yml has all
three, and no document says more. Issue #1791 found that none of them does
anything, and leaves open whether to make them work or to take them away. So each
setting is first used with the value that JMo ships:

- If that is refused, it must exit 2 and name the setting, and the jmo.yml that
  JMo ships must not have it. Nothing else is judged.
- If not, the setting must do what its comment in that file says. Another OPA must
  run when `binary` names one, and no other may stand in for a missing one. A
  shorter or a longer `timeout` must be used. The longer one is more than the 30
  seconds that is JMo's own limit. A `version` that the OPA does not have must be
  named in a warning or an error. The issue does not say that JMo must stop.

The policy always fails and is enforced, so it exits 1 when it is evaluated, and 2
when it cannot be (docs/POLICY_AS_CODE.md).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.policies import ENFORCED, OWN, Bench, complaints, names, stand_in
from jmo_gate.process import Command
from jmo_gate.product import Run, shipped_opa
from jmo_gate.record import RowRecord

DEFAULTS = {"binary": "opa", "timeout": 30, "version": ">=0.70.0"}
SLOW = 4  # seconds, for a timeout of 1
LONG = 33  # more than JMo's own limit of 30


@pytest.mark.row("J12.1791")
def test_each_opa_setting_is_used_or_refused(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command], bench: Bench
) -> None:
    run.need_platform("linux", "Linux, for its stand-ins")
    shipped = {**DEFAULTS, **shipped_opa(run.build)}
    real = bench.home / ".jmo" / "bin" / "opa"
    log = folder / "opa-calls.txt"

    def opa_after(path: Path, seconds: int) -> Path:
        """The real OPA, which writes its call down. Then, unless it is asked
        for its version, it waits first."""
        return stand_in(
            path,
            f'echo "$*" >> "{log}"\n[ "$1" = version ] || sleep {seconds}\n'
            f'exec "{real}" "$@"',
        )

    def judge(
        name: str, setting: str, value: object, where: Bench = bench
    ) -> tuple[Command, list[str]]:
        config = f"{ENFORCED}  opa:\n    {setting}: {json.dumps(value)}\n"
        done = where.report(name, "--policy", OWN, config=config)
        return done, complaints(done)

    bench.own_policy("allow := false")
    control = bench.report("control", "--policy", OWN, config=ENFORCED)
    row.expect_exit(control, 1, "control")
    used = []
    for setting in DEFAULTS:
        done, said = judge(f"{setting}-shipped", setting, shipped[setting])
        if done.exit_code != 2 or not any(names(text, setting) for text in said):
            row.expect_exit(done, 1, f"{setting}-shipped-exit")
            used.append(setting)
        elif setting in shipped_opa(run.build):
            row.problem(
                f"{setting}-refused-but-shipped",
                f"JMo refuses `{setting}`, and its own jmo.yml has it",
                command=done,
            )

    if "binary" in used:
        other = opa_after(folder / "other" / "opa", 0)
        done, _ = judge("binary-other", "binary", str(other))
        row.expect_exit(done, 1, "binary-other-exit")
        calls = log.read_text(encoding="utf-8") if log.is_file() else ""
        if not any(not line.startswith("version") for line in calls.splitlines()):
            row.problem(
                "binary-ignored",
                "another OPA is set as `binary`, and it was not the one that ran",
                command=done,
            )
        done, said = judge("binary-missing", "binary", str(folder / "no-such-opa"))
        row.expect_exit(done, 2, "binary-missing-exit")
        if not any(
            names(text, "no-such-opa") or names(text, "binary") for text in said
        ):
            row.problem(
                "binary-missing-unnamed",
                "`binary` names no file, and no warning or error says so",
                command=done,
            )
    if "version" in used:
        _, said = judge("version-newer", "version", ">=99.0")
        if not any(names(text, "99.0") for text in said):
            row.problem(
                "version-ignored",
                "`version` is >=99.0, which no OPA is, and nothing says so",
            )
    if "timeout" in used:
        for name, seconds, limit, expected in (
            ("short", SLOW, 1, 2),
            ("long", LONG, 60, 1),
        ):
            home = folder / f"{name}-home"
            opa_after(home / ".jmo" / "bin" / "opa", seconds)
            slow = Bench(row, folder, jmo, home)
            slow.own_policy("allow := false")
            done, _ = judge(f"timeout-{name}", "timeout", limit, slow)
            row.expect_exit(done, expected, f"timeout-{name}-exit")
