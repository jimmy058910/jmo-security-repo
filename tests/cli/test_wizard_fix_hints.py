"""The wizard's hint for a missing tool (#1698).

For each tool the wizard can list, missing, under each platform value, the
pre-flight's `Fix:` lines and the commands option [3] gives to copy are the
pinned `jmo tools install <tool>`, and none of them installs an unpinned version
(`curl | sh`, `releases/latest`, a `pip`, `brew`, `apt`, `go` or `choco`
install). zap's Java line is the one exception, and comes first when it is shown:
JMo installs no Java by default.

Only a missing tool is judged here. The hint for an installed copy that does not
run is left to #1849.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli.tool_manager import ToolManager, ToolStatus, ToolStatusType
from scripts.cli.wizard_flows.tool_checker import check_tools_for_matrix
from scripts.core.tool_registry import BUILTIN_TOOLS, TOOL_MATRIX

PLATFORMS = ("linux", "macos", "windows")
# Every tool the wizard can list: a built-in one is never missing.
TOOLS = tuple(tool for tool in TOOL_MATRIX if tool not in BUILTIN_TOOLS)
# The Java line zap's hint may start with: JMo installs no Java by default.
JAVA_LINE = {
    "linux": "sudo apt install openjdk-17-jre -y",
    "macos": "brew install openjdk@17",
    "windows": "choco install openjdk17 -y",
}

# An install that takes an unpinned version: the pattern of row J15.1698's
# journey, acceptance/journeys/test_j15_wizard.py.
UNPINNED = re.compile(
    r"\b(?:curl|wget)\b|install\.sh|releases/latest|@latest|"
    r"\b(?:pip3?|pipx|apt|apt-get|brew|go|npm|choco|winget|scoop) install\b"
)
COLOUR = re.compile(r"\x1b\[[0-9;]*m")
# The line naming a tool in the pre-flight: "  [X] trivy: NOT INSTALLED".
HEADING = re.compile(r"^\s+\[[^\]]*\] (?P<tool>[\w-]+): ")
# A tool's heading in option [3]: "# trivy: NOT INSTALLED".
OPTION_3_HEADING = re.compile(r"^# (?P<tool>[\w-]+): ")


@pytest.fixture(autouse=True)
def _never_install_for_real() -> Iterator[MagicMock]:
    """Nothing here may install a tool."""
    with patch("scripts.cli.tool_installer.ToolInstaller") as installer:
        yield installer


@pytest.fixture(autouse=True)
def _home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A home of the test's own, so no real `~/.jmo` is read."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))


class _Planted(ToolManager):
    """A manager whose statuses are given, not probed: `check_tool` answers
    from its memo, so the counts and lists are the real code's."""

    def __init__(self, *statuses: ToolStatus) -> None:
        super().__init__()
        self._status_cache.update({status.name: status for status in statuses})


def missing(tool: str) -> ToolStatus:
    status = ToolStatus(name=tool, installed=False, execution_ready=False)
    assert status.status_type == ToolStatusType.MISSING
    return status


def is_own_hint(tool: str, platform: str, lines: list[str]) -> bool:
    """The tool's pinned install, preceded for zap, and only for zap, by the
    platform's Java line. That line is not required: whether zap should show it
    when Java is present is a separate question."""
    own = [f"jmo tools install {tool}"]
    return lines == own or (tool == "zap" and lines == [JAVA_LINE[platform], *own])


def preflight(platform: str, tool: str, answers: tuple[str, ...] = ()) -> str:
    """What the pre-flight prints for a missing tool, without colour. With
    answers it is interactive, and they are its choices."""
    with (
        patch("scripts.core.tool_registry.detect_platform", return_value=platform),
        patch("builtins.input", side_effect=list(answers)),
        patch("builtins.print") as printer,
    ):
        check_tools_for_matrix(
            yes=not answers, tools=[tool], manager=_Planted(missing(tool))
        )
    calls = [" ".join(map(str, call.args)) for call in printer.call_args_list]
    # The pre-flight turns any exception into "continuing anyway".
    assert not [call for call in calls if "Tool check failed" in call]
    return COLOUR.sub("", "\n".join(calls))


def fix_blocks(out: str) -> dict[str, list[str]]:
    """Each listed tool's `Fix:` command and the lines continuing it."""
    blocks: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in out.splitlines():
        heading = HEADING.match(line)
        if heading:
            current = blocks.setdefault(heading["tool"], [])
        elif current is not None and line.startswith("     Fix: "):
            current.append(line.removeprefix("     Fix: ").strip())
        elif current and line.startswith(" " * 10) and line.strip():
            current.append(line.strip())
        else:
            current = None
    return blocks


def option_3(out: str) -> dict[str, list[str]]:
    """The lines [3] gives to copy, under each tool's heading."""
    section = out.partition("FIX COMMANDS")[2].partition("After running")[0]
    listed: dict[str, list[str]] = {}
    commands: list[str] = []
    for line in section.splitlines()[1:]:
        heading = OPTION_3_HEADING.match(line)
        if heading:
            commands = listed.setdefault(heading["tool"], [])
        elif line.strip() and not line.startswith("═"):
            commands.append(line.strip())
    return listed


def unpinned(lines: list[str], platform: str) -> list[str]:
    """Lines that install an unpinned version, other than the Java line."""
    stripped = (line.strip().removeprefix("Fix: ") for line in lines)
    return [
        line
        for line in stripped
        if UNPINNED.search(line) and line != JAVA_LINE[platform]
    ]


@pytest.mark.parametrize("platform", PLATFORMS)
@pytest.mark.parametrize("tool", TOOLS)
def test_a_missing_tools_fix_lines_are_jmo_tools_install(
    tool: str, platform: str
) -> None:
    """What `jmo wizard --yes` shows."""
    out = preflight(platform, tool)
    blocks = fix_blocks(out)
    assert list(blocks) == [tool]
    assert is_own_hint(tool, platform, blocks[tool]), blocks[tool]
    assert unpinned(out.splitlines(), platform) == []


@pytest.mark.parametrize("platform", PLATFORMS)
@pytest.mark.parametrize("tool", TOOLS)
def test_option_3_gives_a_missing_tool_jmo_tools_install(
    tool: str, platform: str
) -> None:
    """[3] lists the commands to copy; [2] then goes on without the tool."""
    out = preflight(platform, tool, answers=("3", "2"))
    listed = option_3(out)
    assert list(listed) == [tool]
    assert is_own_hint(tool, platform, listed[tool]), listed[tool]
    assert unpinned(out.splitlines(), platform) == []
