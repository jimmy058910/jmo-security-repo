"""J02: a named subset of tools installs at the pinned versions.

Each installed file is asked for its own version. `jmo tools check` must then
agree, but it is never the source: JMo does not grade itself.
"""

from __future__ import annotations

import json
from collections.abc import Callable

import pytest
from jmo_gate.process import Command
from jmo_gate.product import TOOLS, Run
from jmo_gate.record import RowRecord


@pytest.mark.row("J02")
def test_the_light_set_installs_at_its_pinned_versions(
    run: Run, row: RowRecord, jmo: Callable[..., Command]
) -> None:
    tools = run.tools
    row.ran(tools.install)
    row.expect_exit(tools.install, 0, "install-exit")

    pins = {tool: run.pinned(tool) for tool in TOOLS}
    for tool, pin in pins.items():
        got = tools.versions.get(tool)
        detail = {"tool": tool, "expected": pin, "got": got}
        if pin is None:
            row.problem("no-pin", f"versions.yaml does not pin {tool}", detail=detail)
        elif got is None:
            row.problem("not-installed", f"{tool} was not installed", detail=detail)
        elif got != pin:
            row.problem(
                "wrong-version",
                f"{tool} is {got}, and versions.yaml pins {pin}",
                detail=detail,
            )

    check = jmo("tools", "check", "--json", *TOOLS, home=tools.home)
    if not row.expect_exit(check, 0, "check-exit"):
        return
    with row.reading("`jmo tools check --json`"):
        listed = json.loads(check.stdout)["tools"]
        claimed = {tool: listed[tool]["installed_version"] for tool in TOOLS}
    for tool, claim in claimed.items():
        if claim != tools.versions.get(tool):
            real = tools.versions.get(tool)
            row.problem(
                "check-disagrees",
                f"`jmo tools check` says {tool} is {claim}, and {tool} says {real}",
                detail={"tool": tool, "claimed": claim, "got": real},
            )
