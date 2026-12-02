"""J16.b: no document teaches an install route that v2 removed.

Issue #1632 lists the removed routes and where they still are. All of them are
looked for in every Markdown file but the changelog and the dated plans, which
say what was true at the time. That is the guard the issue suggests.

It also says that `jmo tools install --print-script` should print what
`jmo tools install` does. That installs each tool at the version that
versions.yaml pins. So each command in the script must be `jmo tools install`, or
name one of those tools and its pinned version. Each tool must be in the script,
so that leaving one out is no fix.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.policies import names
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.promised import PROGRAMS
from jmo_gate.record import RowRecord

HISTORY = ("CHANGELOG.md", "docs/superpowers/")
REMOVED = {
    "brew": re.compile(r"brew install jmo-security"),
    # A release job. No workflow has it.
    "homebrew-bump": re.compile(r"homebrew-bump"),
    "apt-shellcheck": re.compile(r"\bapt(?:-get)? install (?:-y )?shellcheck"),
    # A row of USER_GUIDE.md's tables of install methods.
    "method-table": re.compile(r"^\| *(?:Linux|macOS) *\|.*\binstall script\b"),
    # RELEASE.md stages this script with a tool update. It holds no versions.
    "release-step": re.compile(r"git add .*\binstall_tools\.sh"),
}
SCRIPT_TOOLS = (*PROGRAMS, "zap")
OWN_ROUTE = re.compile(r"^(?:[\w./-]*/)?jmo tools install\b")


def has_version(text: str, pin: str) -> bool:
    """Whether `text` has this version, such as `==1.2.3`, `/v1.2.3/` or
    `_1.2.3_`, and not a longer one that holds it."""
    found = rf"(?<![0-9A-Za-z.])v?{re.escape(pin)}(?![0-9A-Za-z]|\.\d)"
    return re.search(found, text) is not None


def unpinned(script: str, pins: dict[str, str | None]) -> list[str]:
    """The commands that are not JMo's own route, and are not pinned."""
    wrong = []
    for line in script.splitlines():
        text = line.strip()
        if not text or text.startswith(("#", "set ")) or OWN_ROUTE.match(text):
            continue
        if not any(
            pin and names(text, tool) and has_version(text, pin)
            for tool, pin in pins.items()
        ):
            wrong.append(text)
    return wrong


@pytest.mark.row("J16.b")
def test_no_document_teaches_a_removed_install_route(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    source = run.source_copy(folder / "source")
    places: dict[str, list[tuple[str, int, str]]] = {}
    for path in sorted(source.rglob("*.md")):
        name = path.relative_to(source).as_posix()
        if name.startswith(HISTORY):
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for number, line in enumerate(lines, 1):
            for route, pattern in REMOVED.items():
                if pattern.search(line):
                    places.setdefault(route, []).append((name, number, line.strip()))
    for route, found in places.items():
        row.problem(
            f"taught-{route}",
            f"{len(found)} lines still have {route}: "
            + ", ".join(f"{name}:{number}" for name, number, _ in found),
            detail=sorted([name, line] for name, _, line in found),
        )

    pins = {tool: run.pinned(tool) for tool in SCRIPT_TOOLS}
    whole = jmo("tools", "install", "--print-script")
    named = jmo("tools", "install", "--print-script", "shellcheck", "checkov")
    for key, done, tools in (
        ("script", whole, SCRIPT_TOOLS),
        ("named-script", named, ("shellcheck", "checkov")),
    ):
        if not row.expect_exit(done, 0, f"{key}-exit"):
            continue
        wrong = unpinned(done.stdout, pins)
        if wrong:
            row.problem(
                f"{key}-route",
                f"{key}: these are not what `jmo tools install` does: "
                + "; ".join(wrong),
                detail=sorted(wrong),
                command=done,
            )
        absent = [tool for tool in tools if not names(done.stdout, tool)]
        if absent:
            row.problem(
                f"{key}-without",
                f"{key}: the script does not install {', '.join(absent)}",
                detail=absent,
                command=done,
            )
