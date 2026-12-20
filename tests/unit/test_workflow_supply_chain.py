"""The workflows run other people's code only at a version this repo names.

An action's tag, `@v4` or even `@v4.8.0`, can be moved by whoever controls that
repository, so a hijacked action would run in the next release with no change
here to review. A full commit SHA cannot be moved. The same goes for a package
installed as "whatever is newest today" in a job that can publish or write.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
GITHUB = ROOT / ".github"
WORKFLOWS = sorted((GITHUB / "workflows").glob("*.yml"))
FILES = [*WORKFLOWS, *sorted((GITHUB / "actions").glob("*/action.yml"))]

USES = re.compile(r"^\s*(?:- )?uses:\s*(?P<ref>\S+)(?P<rest>.*)$")
# Dependabot reads the version from the comment and moves both together.
PINNED = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}  # v\d+\.\d+\.\d+")


def _uses(path: Path) -> list[tuple[int, str]]:
    return [
        (number, match["ref"] + match["rest"])
        for number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        )
        if (match := USES.match(line)) and not match["ref"].startswith("./")
    ]


def _refs(node: object) -> list[str]:
    """Every `uses` value in parsed YAML, however the file spells it."""
    if isinstance(node, dict):
        own = [node["uses"]] if isinstance(node.get("uses"), str) else []
        return own + [ref for value in node.values() for ref in _refs(value)]
    if isinstance(node, list):
        return [ref for value in node for ref in _refs(value)]
    return []


@pytest.mark.parametrize("path", FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_every_action_is_pinned_to_a_commit_and_names_its_version(path: Path) -> None:
    loose = [
        f"line {n}: {text}" for n, text in _uses(path) if not PINNED.fullmatch(text)
    ]
    assert loose == []

    # The line reader above must not be what hides one.
    parsed = _refs(yaml.safe_load(path.read_text(encoding="utf-8")))
    assert len([ref for ref in parsed if not ref.startswith("./")]) == len(_uses(path))


def test_one_action_has_one_version_everywhere() -> None:
    """Two copies of one action at different commits means one was forgotten."""
    versions: dict[str, set[str]] = {}
    for path in FILES:
        for _, text in _uses(path):
            name, _, version = text.partition("@")
            versions.setdefault(name, set()).add(version)
    assert len(versions) > 15
    assert {name: v for name, v in versions.items() if len(v) > 1} == {}


@pytest.mark.parametrize("name", ["release.yml", "maintenance.yml"])
def test_a_workflow_that_can_publish_or_write_installs_only_locked_packages(
    name: str,
) -> None:
    runs = re.findall(
        r"^\s*(?!#)\S*(?:python3? -m )?pip install .+$",
        (GITHUB / "workflows" / name).read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    loose = [
        line.strip()
        for line in runs
        if "--require-hashes" not in line
        # The wheel this run built, installed the way a user gets it: the SBOM
        # lists what that brings.
        and not line.strip().endswith("dist/*.whl")
    ]
    assert len(runs) > 1
    assert loose == []


def _shown_to_users() -> list[Path]:
    """What writes a workflow for a user, and the guides they copy one from."""
    docs = [
        path
        for path in (ROOT / "docs").rglob("*")
        if path.suffix in {".md", ".yml"} and "superpowers" not in path.parts
    ]
    return [
        ROOT / "README.md",
        ROOT / "scripts" / "cli" / "wizard_generators.py",
        *(ROOT / "scripts" / "core" / "workflow_generators").glob("*.py"),
        *docs,
    ]


def test_users_get_the_major_versions_this_repository_runs() -> None:
    """Dependabot updates `.github/`, and nothing updates what JMo writes.

    The generated workflows fell up to three majors behind that way. When this
    fails after a major bump here, read that release's breaking changes, then
    move the generators, their tests and the guides to the same major.
    """
    ours = {
        text.partition("@")[0]: text.partition("  # v")[2].partition(".")[0]
        for path in FILES
        for _, text in _uses(path)
    }
    shown = [
        (path.relative_to(ROOT).as_posix(), action, major)
        for path in _shown_to_users()
        for action, major in re.findall(
            r"uses\W+([\w.-]+/[\w./-]+)@v(\d+)", path.read_text(encoding="utf-8")
        )
        if action in ours
    ]
    generated = {action for path, action, _ in shown if path.startswith("scripts/")}
    assert {"actions/checkout", "github/codeql-action/upload-sarif"} <= generated
    assert [item for item in shown if item[2] != ours[item[1]]] == []
