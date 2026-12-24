"""The option tables of three guides name the options that the parser has.

`docs/TRENDS_GUIDE.md` gave `jmo trends compare` a `--format` that it rejects, and left
out three options that it takes; `docs/DIFF_GUIDE.md` left out three of `jmo diff`
(#2039). In these two guides, the options of a command are exactly those of the parser.

`docs/CLI_REFERENCE.md` is held to less: every option in a table is one that the command
has. An option that it leaves out is no failure: it leaves out many, such as the logging
options of most subcommands.

A table counts when its first head cell is `Option` or `Flag`. It belongs to the command
that was named last above it: by a heading (`### jmo diff`), by a line that starts with
`**jmo ...**`, or by a usage line with `[OPTIONS]`.
"""

from __future__ import annotations

import argparse
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

from scripts.cli import jmo

DOCS = Path(__file__).resolve().parents[2] / "docs"
CLI_REFERENCE = "CLI_REFERENCE.md"

# The guides that name every option, and the commands whose tables they must have.
COMPLETE = {
    "DIFF_GUIDE.md": {"diff"},
    "TRENDS_GUIDE.md": {
        "trends analyze",
        "trends show",
        "trends regressions",
        "trends score",
        "trends compare",
        "trends insights",
    },
}

# Commands of each kind that the reference must have a table for. Not all of them.
IN_THE_REFERENCE = {
    "scan",
    "report",
    "ci",
    "wizard",
    "diff",
    "attest",
    "policy install",
    "tools install",
    "history store",
    "trends analyze",
    "trends compare",
    "schedule create",
    "build",
    "mcp-server",
    "validate",
}

# The table of the reference that is about no single command.
COMMON = "Common Flags"

_NAMED = (r"#+ +`?jmo (.*)", r"\*\*`?jmo (.*?)`?\*\*", r"jmo (.*\[OPTIONS\].*)")


def subcommands(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


def options_of_all(
    parser: argparse.ArgumentParser, name: str = ""
) -> Iterator[tuple[str, set[str]]]:
    """Each command with its own options, without `--help` and the hidden ones."""
    yield (
        name,
        {
            option
            for action in parser._actions
            if action.help != argparse.SUPPRESS
            for option in action.option_strings
            if option.startswith("--") and option != "--help"
        },
    )
    for word, child in subcommands(parser).items():
        yield from options_of_all(child, f"{name} {word}".strip())


OPTIONS = dict(options_of_all(jmo.build_parser()))


def command_in(text: str) -> str:
    """The command that the words after `jmo` name: `trends show SCAN_ID [OPTIONS]` is
    `trends show`."""
    name = ""
    for word in re.split(r"[\s`]+", text):
        if f"{name} {word}".strip() not in OPTIONS:
            break
        name = f"{name} {word}".strip()
    assert name, f"no command of the parser: jmo {text}"
    return name


def tables_of(guide: str) -> dict[str, set[str]]:
    """The options in the tables of each command, and of `COMMON`."""
    lines = (DOCS / guide).read_text(encoding="utf-8").splitlines()
    found: dict[str, set[str]] = {}
    command, fenced, in_table = "", False, False
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            fenced = not fenced
        heading, bold, usage = (re.match(pattern, line) for pattern in _NAMED)
        named = usage if fenced else heading or bold
        if named:
            command = command_in(named[1])
        elif not fenced and re.fullmatch(rf"#+ +{COMMON}", line):
            command = COMMON
        if fenced or not line.startswith("|"):
            in_table = False
            continue
        first = re.split(r"(?<!\\)\|", line)[1].strip()
        if first in ("Option", "Flag"):
            assert command, f"docs/{guide}:{number}: this table is under no command"
            in_table = True
        elif in_table:
            options = re.findall(r"(?<![\w-])--[a-z][\w-]*", first)
            found.setdefault(command, set()).update(options)
    return found


@pytest.mark.parametrize("guide", COMPLETE)
def test_the_guide_has_each_option_of_its_commands(guide: str) -> None:
    tables = tables_of(guide)
    assert set(tables) == COMPLETE[guide]
    for command, options in tables.items():
        assert options == OPTIONS[command], (
            f"docs/{guide}, `jmo {command}`: not in the parser: "
            f"{sorted(options - OPTIONS[command])}; not in the guide: "
            f"{sorted(OPTIONS[command] - options)}"
        )


def test_the_reference_names_no_option_that_a_command_lacks() -> None:
    tables = tables_of(CLI_REFERENCE)
    common = tables.pop(COMMON)
    assert common, f"docs/{CLI_REFERENCE} has no option under {COMMON!r}"
    assert set(tables) >= IN_THE_REFERENCE
    assert common <= set().union(*OPTIONS.values())
    absent = {
        f"jmo {command}": sorted(options - OPTIONS[command])
        for command, options in tables.items()
        if options - OPTIONS[command]
    }
    assert not absent, f"docs/{CLI_REFERENCE} names options that do not exist: {absent}"
