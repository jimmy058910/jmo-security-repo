"""The Docker image's build context keeps every license file the wheel ships.

The image installs JMo from `COPY . /opt/jmo-security/`, so what `.dockerignore`
leaves out is not in the image. Its `*.md` rule left out `THIRD_PARTY_LICENSES.md`,
the notice for `scripts/jmo_rules/`, while the rule bundle itself went in, and
nothing failed: setuptools records only the license files it finds, so the
editable install succeeded with three of the four (#1830).

The check needs no Docker. A license file sits at the repository root, where
Docker anchors `.dockerignore` patterns, and the last pattern that matches a
path decides whether it is excluded, a `!` pattern bringing it back.
"""

from __future__ import annotations

import fnmatch
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _patterns() -> list[str]:
    text = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    lines = (line.strip() for line in text.splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def _excluded(name: str, patterns: list[str]) -> bool:
    """Whether Docker leaves out `name`, a file at the context root."""
    excluded = False
    for pattern in patterns:
        negated = pattern.startswith("!")
        body = pattern.removeprefix("!").strip("/")
        while body.startswith("**/"):  # `**/` also matches no directory at all
            body = body[3:]
        if "/" not in body and fnmatch.fnmatchcase(name, body):
            excluded = not negated
    return excluded


def _license_files() -> list[str]:
    config = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return config["tool"]["setuptools"]["license-files"]


def test_the_build_context_keeps_every_license_file() -> None:
    patterns = _patterns()
    listed = _license_files()
    assert "THIRD_PARTY_LICENSES.md" in listed, listed
    for name in listed:
        assert "/" not in name, f"{name}: the check reads root-level names only"
    left_out = [name for name in listed if _excluded(name, patterns)]
    assert not left_out, (
        f".dockerignore leaves out {left_out}, so the image carries the code "
        "they are the notices for without them"
    )


def test_the_check_reads_the_rules_that_matter() -> None:
    """The matcher applies the `*.md` rule and its exception, so a pass above
    is not a parser that matched nothing."""
    patterns = _patterns()
    assert _excluded("CHANGELOG.md", patterns)
    assert not _excluded("README.md", patterns)
    assert not _excluded("pyproject.toml", patterns)
