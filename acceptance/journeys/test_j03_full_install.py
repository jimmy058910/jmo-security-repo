"""J03: the full tool install works.

README.md promises 14 scanners, and OPA with them. docs/TOOLS.md says where
`jmo tools install` puts each one. Each must be there, at the version that
versions.yaml pins, or for YARA-X the `yara` extra in pyproject.toml. Each is
asked for its own version, as in J02. `jmo tools check` is never the source.

docs/TOOLS.md also says that YARA-X finds nothing without its rules, and that
they go in ~/.jmo/yara-rules. JMo's own checks need no install, and J04 is the
row that runs them.

The row needs a Linux runner, where it takes about a minute. The tools the host
has are hidden, as in every row: see `Run.host_path`.
"""

from __future__ import annotations

import json
from collections.abc import Callable

import pytest
from jmo_gate.process import Command
from jmo_gate.product import Run, declared_yara
from jmo_gate.promised import PROGRAMS, expect_pinned
from jmo_gate.record import RowRecord


@pytest.mark.row("J03")
def test_the_full_install_gives_each_promised_tool(run: Run, row: RowRecord) -> None:
    run.need_platform("linux", "Linux")
    tools = run.full_tools
    row.ran(tools.install)
    row.expect_exit(tools.install, 0, "install-exit")

    pins = {tool: run.pinned(tool) for tool in (*PROGRAMS, "zap")}
    expect_pinned(row, pins, tools.versions)

    engine = row.save(
        run.product_python("import importlib.metadata as m; print(m.version('yara-x'))")
    )
    with row.reading("pyproject.toml"):
        pin = declared_yara(run.build)
    got = engine.stdout.strip() if engine.exit_code == 0 else None
    if pin is None or got != pin:
        row.problem(
            "yara-engine",
            f"YARA-X is {got}, and pyproject.toml's yara extra pins {pin}",
            detail={"expected": pin, "got": got},
            command=engine,
        )
    rules = tools.home / ".jmo" / "yara-rules"
    if not any(rules.rglob("*.yar")):
        row.problem(
            "no-yara-rules",
            "YARA-X has no rules in ~/.jmo/yara-rules, so it would find nothing",
        )


@pytest.mark.row("J03.1696")
def test_the_full_install_leaves_yara_x_ready(
    run: Run, row: RowRecord, jmo: Callable[..., Command]
) -> None:
    """Issue #1696: after a bare `jmo tools install --yes`, `jmo tools check` says
    that YARA-X is ready. The rules are looked for too, so the check cannot say
    so without them."""
    run.need_platform("linux", "Linux")
    home = run.full_tools.home
    row.ran(run.full_tools.install)
    check = jmo("tools", "check", "--json", home=home)
    row.expect_no_crash(check, "check-crash")
    with row.reading("`jmo tools check --json`"):
        ready = json.loads(check.stdout)["tools"]["yara-x"]["execution_ready"]
    if ready is not True:
        row.problem(
            "not-ready",
            "after `jmo tools install --yes`, `jmo tools check` says that yara-x "
            "is not ready",
            command=check,
        )
    if not any((home / ".jmo" / "yara-rules").rglob("*.yar*")):
        row.problem(
            "no-yara-rules",
            "`jmo tools install --yes` did not install YARA-X's rules",
            command=check,
        )
