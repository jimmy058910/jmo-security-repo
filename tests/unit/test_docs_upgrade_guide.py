"""What the upgrade guide tells a user of v1.1.1 is true of this program.

`UPGRADE.md` left out options that were renamed or removed, and it said that no
path changed. Each test reads one statement from the document, and what is true from
the program or from a recorded scanner output: a name or a number that is wrong in
the document fails here, and so does one that changes in the program later.

No scanner runs here. Hadolint and ShellCheck have a stand-in that names the files
it was handed.
"""

from __future__ import annotations

import argparse
import json
import re
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from scripts.cli.jmo import build_parser
from scripts.cli.scan_jobs import repository_scanner
from scripts.cli.scan_jobs.tool_loop import collect_files
from scripts.core import normalize_and_report as nr
from scripts.core.adapters.trivy_adapter import TrivyAdapter
from scripts.core.config import DeduplicationConfig
from scripts.core.scan_timings import TARGET_FOLDERS
from scripts.core.suppress import Suppression
from scripts.core.tool_descriptors import DESCRIPTORS
from scripts.core.tool_runner import ToolDefinition, ToolResult

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"

# What the extra that is gone was: v1.1.1's pyproject.toml holds
# `reporting = ["jsonschema>=4.0"]` under [project.optional-dependencies]
# (`git show v1.1.1:pyproject.toml`). Any package that JMo depends on today would
# pass for it otherwise.
EXTRA_OF_V1_1_1 = {"extra": "reporting", "package": "jsonschema"}


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _the_one(pattern: str, text: str) -> re.Match[str]:
    """Where `pattern` stands in `text`, which has to be exactly one place."""
    found = list(re.finditer(pattern, text, re.MULTILINE))
    assert len(found) == 1, f"{len(found)} places read {pattern!r}"
    return found[0]


def _bullet(start: str) -> str:
    """The one bullet of the upgrade guide that begins so. Each is one line."""
    return _the_one(rf"^- {re.escape(start)}.*$", _text("UPGRADE.md"))[0]


def _commands(text: str) -> set[str]:
    """`scan` and `ci` for a text that names `jmo scan` and `jmo ci`."""
    return set(re.findall(r"`jmo ([a-z-]+)`", text))


def _options() -> dict[str, set[str]]:
    """Each command of `jmo`, such as `history list`, with its options."""

    def walk(
        parser: argparse.ArgumentParser, name: str
    ) -> Iterator[tuple[str, set[str]]]:
        yield name, {o for action in parser._actions for o in action.option_strings}
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                for word, inner in action.choices.items():
                    yield from walk(inner, f"{name} {word}".strip())

    return dict(walk(build_parser(), ""))


def _commands_with(option: str) -> set[str]:
    """The commands that take `option`, themselves or in a subcommand."""
    return {name.split()[0] for name, has in _options().items() if option in has}


def _commands_that_read(option: str) -> set[str]:
    """The commands that take `option`, or a longer one that it shortens: argparse
    would read it as that one."""
    return {
        name
        for name, has in _options().items()
        if any(known.startswith(option) for known in has)
    }


def test_the_history_option_has_its_new_name_on_the_named_commands():
    said = _the_one(
        r"^- `--db` on (?P<renamed>.+) is now `(?P<new>--[a-z-]+)`, "
        r"the name that (?P<had_it>.+) already used\.",
        _bullet("`--db`"),
    )

    assert _commands_that_read("--db") == set()
    # `jmo trends explain` opens no database and has no such option, so a command
    # counts when any of its subcommands takes it.
    covered = _commands(said["renamed"]) | _commands(said["had_it"])
    assert _commands_with(said["new"]) == covered


def test_the_group_option_is_gone_and_its_replacement_is_on_the_named_commands():
    said = _the_one(
        r"^- `--gitlab-group` on (?P<commands>.+) is gone\..* "
        r"with `(?P<instead>--[a-z-]+)`",
        _bullet("`--gitlab-group`"),
    )

    assert _commands_that_read("--gitlab-group") == set()
    assert _commands_with(said["instead"]) == _commands(said["commands"])


def test_the_extras_that_the_guide_names_are_as_it_says():
    said = _the_one(
        r"^- The extra `jmo-security\[(?P<extra>[a-z-]+)\]` is gone\. "
        r"The package that it added, `(?P<package>[a-z-]+)`, is now installed with JMo",
        _bullet("The extra "),
    )
    project = tomllib.loads(_text("pyproject.toml"))["project"]
    extras = set(project["optional-dependencies"])
    named = set(re.findall(r"jmo-security\[([^\]]+)\]", _text("UPGRADE.md")))

    assert said["extra"] not in extras
    assert named - {said["extra"]} <= extras
    required = {re.split(r"[^\w.-]", line)[0] for line in project["dependencies"]}
    assert said["package"] in required
    assert said.groupdict() == EXTRA_OF_V1_1_1


def _names_what_it_was_handed(definition: ToolDefinition) -> str:
    """One finding for each file on the command line, in the JSON list that both
    Hadolint and ShellCheck print."""
    code = {"hadolint": "DL3006", "shellcheck": 2086}[definition.name]
    said = {"line": 1, "column": 1, "level": "warning", "code": code, "message": "m"}
    files = [arg for arg in definition.command if arg.endswith(("Dockerfile", ".sh"))]
    return json.dumps([{**said, "file": name} for name in files])


class _StandIn:
    """`ToolRunner` for the scan loop, with no program behind it."""

    def __init__(self, tools: list[ToolDefinition], **_: Any) -> None:
        self.tools = tools

    def run_all_parallel(self) -> list[ToolResult]:
        return [
            ToolResult(
                tool=d.name,
                status="success",
                returncode=0,
                stdout=_names_what_it_was_handed(d),
                output_file=d.output_file,
                capture_stdout=d.capture_stdout,
            )
            for d in self.tools
        ]


def test_a_relative_repo_gives_the_path_and_the_suppression_of_the_guide(
    tmp_path, monkeypatch
):
    bullet = _bullet("**Some paths change.**")
    paths = _the_one(
        r"With `--repo (?P<repo>[^`]+)`, a finding could then have the path "
        r"`(?P<old>[^`]+)`\. v2\.0\.0 gives the path below the repository, "
        r"`(?P<new>[^`]+)`",
        bullet,
    )
    entries = _the_one(
        r"A suppression with `path: (?P<old>[^`]+)` does not match that finding, and "
        r"no warning says so: write `path: (?P<new>[^`]+)`\.",
        bullet,
    )
    assert entries.groupdict() == {"old": paths["old"], "new": paths["new"]}

    repo = tmp_path / paths["repo"]
    repo.mkdir()
    (repo / "Dockerfile").write_text("FROM alpine\n", encoding="utf-8")
    (repo / "run.sh").write_text("echo $1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(repository_scanner, "ToolRunner", _StandIn)
    monkeypatch.setattr(nr, "_enrich_with_priority", lambda findings: None)
    results = tmp_path / "results"
    # JMo makes Hadolint's file names absolute by itself, so only ShellCheck shows
    # whether the scan loop resolves the target.
    repository_scanner.scan_repository(
        repo=Path(paths["repo"]),
        results_dir=results / TARGET_FOLDERS["repo"],
        tools=["hadolint", "shellcheck"],
        timeout=60,
        retries=0,
        per_tool_config={},
        allow_missing_tools=False,
        find_tool_func=lambda name: name,
    )

    found = {f["tool"]["name"]: f for f in nr.gather_results(results)}

    reported = {tool: f["location"]["path"] for tool, f in found.items()}
    assert reported == {"hadolint": paths["new"], "shellcheck": "run.sh"}
    assert Suppression(path=entries["new"]).matches(found["hadolint"])
    assert not Suppression(path=entries["old"]).matches(found["hadolint"])


def test_trivys_rule_ids_are_those_of_its_recorded_outputs():
    said = _the_one(
        r"v1\.1\.1 put the title there, such as `(?P<title>[^`]+)`\. It is now "
        r"Trivy's own id, such as `(?P<rule>[^`]+)`, or `(?P<secret>[^`]+)` for a "
        r"secret\.",
        _bullet("**Trivy's `ruleId` changes"),
    )
    [golden] = (FIXTURES / "golden" / "trivy").glob("v*/raw-output.json")
    findings = TrivyAdapter().parse(golden)
    secrets = TrivyAdapter().parse(
        FIXTURES / "samples" / "trivy" / "github-pat-0.74.json"
    )

    assert {f.ruleId for f in findings if f.title == said["title"]} == {said["rule"]}
    assert [f.ruleId for f in secrets] == [said["secret"]]
    by_title = Suppression(rule_id=said["title"])
    # Each finding whole, as the report hands it over: its title is there to be
    # taken for the rule id.
    assert not [f for f in findings if by_title.matches(f.to_dict())]


def test_the_default_threshold_is_that_of_the_program():
    said = _the_one(
        r"a number from 0\.5 to 1\.0 other than (?P<default>\d\.\d+), the default,",
        _text("UPGRADE.md"),
    )

    assert float(said["default"]) == DeduplicationConfig().similarity_threshold


def test_shellcheck_is_handed_the_files_that_the_limits_page_names(tmp_path):
    said = _the_one(
        r"When JMo collects files for ShellCheck, for example, it selects "
        r"(?P<selects>.+?), ignoring case on Windows\. A script named "
        r"`(?P<left_out>[^`]+)` is left out of that collection\.",
        " ".join(_text("docs/KNOWN_LIMITATIONS.md").split()),
    )
    # Only after the count: a statement with a list of another form counts as well.
    assert re.fullmatch(r"`[^`]+`(?:, `[^`]+`)* and `[^`]+`", said["selects"])
    selects = re.findall(r"`([^`]+)`", said["selects"])
    patterns = DESCRIPTORS["shellcheck"].file_patterns
    handed_over = sorted(name.replace("*", "build") for name in selects)
    for name in (*handed_over, said["left_out"]):
        (tmp_path / name).write_text("#!/bin/sh\necho $1\n", encoding="utf-8")

    collected = collect_files(tmp_path, patterns, "shellcheck")

    assert sorted(f"**/{name}" for name in selects) == sorted(patterns)
    assert sorted(Path(name).name for name in collected) == handed_over
