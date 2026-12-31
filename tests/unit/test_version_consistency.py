#!/usr/bin/env python3
"""The two places the version is written by hand must agree.

A release bumps `pyproject.toml` and `__version__` in
`scripts/core/jmo_version.py` **by hand**. Everything that names JMo's own
version takes it from that constant. A partial bump is not loud: the package
publishes under the new version while `jmo --version`, the reports and the MCP
server's `get_server_info` keep naming the old one, and every consumer that pins
behaviour to a reported version - support triage, the docs' compatibility table,
a client that asks `get_server_info` - works from a number that is wrong in a way
nothing announces.

Two tests hold this, because each sees what the other cannot:

- One reads the source text of every module under `scripts/` with `ast` and
  imports none of them. It finds a second literal in any module and at any depth,
  also one that holds the right number today and goes stale at the next bump;
  `_version_assignments` lists the forms it sees. A missing dependency cannot
  switch it off: an ImportError once turned into 235 silently uncollected tests
  during the mcp 2.0 rename, and a guard that a dependency problem can switch
  off is not a guard.
- The other imports the program and asks it. It sees a version that is looked up
  or computed and not written as a literal, which the source text does not show.

## The prose headers (#750)

The code was never the whole surface. Documentation states the version too, in a
header or a footer, and nothing checked those - so `README.md` said
**v1.0.1** and `QUICKSTART.md` said **v1.0.0** while the project shipped 1.0.8,
across four releases. #750 was filed against `docs/CLI_REFERENCE.md`; by the
time Phase 8 reached it that one header had been corrected by hand at `92650ec`
and annotated as tracking `__version__`, while **eight others had gone stale**.
Fixing a header without a guard buys one release.

Only *current-release* claims are checked, and only in their three anchored
shapes. A **floor** is a different statement and stays exempt:
`docs/SAMPLE_OUTPUTS.md`'s `**Version:** v1.0.0+` says "1.0.0 or later", which
is still true and would be wrong to bump. Archival records are exempt for the
same reason they are in `check_doc_links` - a dated plan quoting the README's
v1.0.0 subtitle is reporting history, not claiming a version.
"""

from __future__ import annotations

import ast
import importlib.util
import inspect
import re
import tomllib
from collections.abc import Iterator
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DOC_CHECKER = REPO_ROOT / "scripts" / "dev" / "check_doc_links.py"

# The only module that writes the version down.
VERSION_HOME = "scripts/core/jmo_version.py"

# Anchored to the line shape, because prose legitimately names old versions:
# CLAUDE.md discusses v1.0.4 release archaeology, and CHANGELOG.md is nothing
# but old version numbers. Each of these says "this document describes the
# current release" and nothing else does.
_CURRENT_VERSION_CLAIMS = (
    re.compile(r"^\*\*Version:\*\*\s+v?(\d+\.\d+\.\d+)(?!\+)"),
    re.compile(r"^\*\*v(\d+\.\d+\.\d+)\*\*\s*\|"),
    re.compile(r"\|\s*\*\*JMo Security v(\d+\.\d+\.\d+)\*\*"),
    # Three more shapes that said "current release" and were never checked
    # (#1102): SECURITY.md's status heading read "(v1.0.0)" for eight
    # releases, and ROADMAP.md's two lines were correct only until the next
    # bump, which nothing would have caught.
    re.compile(r"^### Current Status \(v(\d+\.\d+\.\d+)\)"),
    re.compile(r"^\*\*Latest Stable Release:\*\*\s+v(\d+\.\d+\.\d+)"),
    re.compile(r"^\*\*Last Updated:\*\*.*\(v(\d+\.\d+\.\d+)\)"),
)


def _given_to_the_version(
    target: ast.expr, value: ast.expr
) -> Iterator[ast.expr | None]:
    """What an assignment to `target` gives the name `__version__`, if it does.

    A tuple or list is taken apart by position. None stands for a value that
    cannot be told that way.
    """
    if not any(
        isinstance(name, ast.Name)
        and name.id == "__version__"
        and isinstance(name.ctx, ast.Store)
        for name in ast.walk(target)
    ):
        return
    if isinstance(target, ast.Name):
        yield value
    elif (
        isinstance(target, ast.Tuple | ast.List)
        and isinstance(value, ast.Tuple | ast.List)
        and len(target.elts) == len(value.elts)
        and not any(isinstance(e, ast.Starred) for e in target.elts + value.elts)
    ):
        for item, item_value in zip(target.elts, value.elts, strict=True):
            yield from _given_to_the_version(item, item_value)
    else:
        yield None


def _version_assignments(source: bytes) -> tuple[list[str], list[int]]:
    """The literals the source assigns to `__version__`, and the lines not read.

    At any depth, it reads four forms: `__version__ = "1"`,
    `__version__: str = "1"`, `(__version__ := "1")`, and the name in a tuple or
    list, as in `__version__, other = "1", 2`. It does not guess about a tuple or
    list with a starred item, or with a value that is no tuple or list of the
    same length: it gives the line of such an assignment instead. It does not see
    other ways to bind the name, such as `for`, `with ... as` or an augmented
    assignment.
    """
    literals: list[str] = []
    unread: list[int] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign | ast.NamedExpr) and node.value:
            targets = [node.target]
        else:
            continue
        for target in targets:
            for value in _given_to_the_version(target, node.value):
                if value is None:
                    unread.append(node.lineno)
                elif isinstance(value, ast.Constant):
                    literals.append(str(value.value))
    return literals, unread


def _pyproject_version() -> str:
    # tomllib needs bytes or a text handle; read_text keeps the encoding
    # explicit, which the repo requires everywhere.
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def test_the_package_writes_its_version_down_once() -> None:
    """One literal in the whole package, and it is the version of `pyproject.toml`.

    Compared as one list, so that a literal that is missing, a second one and a
    wrong number each fail. `_version_assignments` says which assignments it sees.
    """
    literals: list[tuple[str, str]] = []
    unread: list[str] = []
    for path in sorted((REPO_ROOT / "scripts").rglob("*.py")):
        if "node_modules" in path.parts:
            continue
        rel = path.relative_to(REPO_ROOT).as_posix()
        found, lines = _version_assignments(path.read_bytes())
        literals += [(rel, literal) for literal in found]
        unread += [f"{rel}:{line}" for line in lines]

    assert not unread, (
        f"__version__ is assigned in a form that this test cannot read, at "
        f"{', '.join(unread)}. Assign it in a statement of its own."
    )
    assert literals == [(VERSION_HOME, _pyproject_version())], (
        f"{VERSION_HOME} must hold the only __version__ literal under scripts/, "
        f"with the version in pyproject.toml, {_pyproject_version()!r}; found "
        f"{literals}.\n"
        f"A release bumps pyproject.toml and {VERSION_HOME} together. Any other "
        f"module imports the version from there."
    )


def test_the_program_names_the_version_of_pyproject() -> None:
    """What each name gives when it is imported, whatever its source says.

    The imports stand in the test, so that one that fails cannot take the test
    of the source text with it.
    """
    import scripts.cli.jmo
    import scripts.core.jmo_version
    import scripts.jmo_mcp

    named = {
        "get_jmo_version()": scripts.core.jmo_version.get_jmo_version(),
        "scripts.core.jmo_version": scripts.core.jmo_version.__version__,
        "scripts.cli.jmo": scripts.cli.jmo.__version__,
        "scripts.jmo_mcp": scripts.jmo_mcp.__version__,
    }

    canonical = _pyproject_version()
    wrong = {name: got for name, got in named.items() if got != canonical}
    assert not wrong, f"pyproject.toml declares {canonical!r}, but {wrong}"


def test_the_version_is_not_cached() -> None:
    """The constant is all there is to read. A cache came with the old lookup."""
    from scripts.core.jmo_version import get_jmo_version

    assert inspect.isfunction(get_jmo_version) and not hasattr(
        get_jmo_version, "cache_info"
    )


def test_a_version_that_is_not_known_is_stored_as_unknown() -> None:
    """`history.db` holds this word for old scans, so the constant cannot change.

    Written out here, because the tests of the migration import the constant.
    """
    from scripts.core.jmo_version import UNKNOWN_VERSION

    assert UNKNOWN_VERSION == "unknown"


def test_the_release_validator_names_the_two_places(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After a partial bump, its message says where the other number stands."""
    from scripts.core.validators import release_validator

    monkeypatch.setattr(release_validator, "_get_jmo_version", lambda: "9.8.7")
    result = release_validator._check_version_match()

    assert result is not None
    assert result.message == (
        f"pyproject.toml ({_pyproject_version()}) != {VERSION_HOME} (9.8.7)"
    )


def _doc_link_checker():
    """Reuse the repo's own "tracked" and "archival" definitions, not a copy."""
    spec = importlib.util.spec_from_file_location("check_doc_links", str(DOC_CHECKER))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _documented_versions() -> list[tuple[str, int, str]]:
    """Every (file, line, version) where a tracked doc states a current release."""
    mod = _doc_link_checker()
    docs = sorted(
        p
        for p in mod.tracked_paths()
        if p.endswith(".md") and not p.startswith(mod.ARCHIVAL_PREFIXES)
    )
    # Coverage comes from git, so a gitignored file cannot make this red locally
    # and green in CI - the failure mode the #855 guard hit on its first run.
    # The floor only tells a working discovery from a broken one (a handful of
    # files, or none). It is not a count to maintain: removing the seven persona
    # agents took the real number from 104 to 96 and tripped a floor of 100.
    assert len(docs) >= 80, f"doc discovery looks wrong: {len(docs)}"

    claims: list[tuple[str, int, str]] = []
    for rel in docs:
        text = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for pattern in _CURRENT_VERSION_CLAIMS:
                match = pattern.search(line)
                if match:
                    claims.append((rel, lineno, match.group(1)))
    return claims


def test_documentation_version_headers_match_pyproject() -> None:
    """Regression for #750: a prose version header nothing checked."""
    canonical = _pyproject_version()
    claims = _documented_versions()

    # Meta-guard: an extractor that matches nothing passes on everything. These
    # three files are the ones whose headers were verified by hand.
    covered = {rel for rel, _, _ in claims}
    for expected in (
        "CLAUDE.md",
        "README.md",
        "docs/CLI_REFERENCE.md",
        "SECURITY.md",
        "ROADMAP.md",
    ):
        assert expected in covered, f"no version header found in {expected}"

    stale = [
        f"{rel}:{lineno}: states {found}, project is {canonical}"
        for rel, lineno, found in claims
        if found != canonical
    ]
    assert not stale, (
        "documentation states a project version that is not the current one. "
        "A release bumps these with pyproject.toml; a floor claim (v1.0.0+) is "
        "a different statement and is not matched here:\n" + "\n".join(stale)
    )
