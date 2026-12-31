"""The dashboard bundle ships with the licence notices of what it inlines (#1830).

`scripts/dashboard/dist/index.html` inlines code from about fifty npm packages,
MIT and ISC, whose licences ask that their notice travel with copies. Vite's
`build.license` writes those notices to a file beside the bundle, and that file
is committed and shipped as package data exactly as the bundle is.

`dashboard-smoke` rebuilds both files and compares them byte for byte, but it
reads them with `git diff`, which cannot see a file git does not track: a
notices file left out of the commit would pass that gate, and no wheel would
carry it. These checks need no Node, so they run on every shard. The wheel's
copy is compared in `tests/integration/test_wheel_install.py`.
"""

from __future__ import annotations

import re
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DASHBOARD = REPO_ROOT / "scripts" / "dashboard"


def _notices_path() -> Path:
    """The file the build writes, read from vite.config.ts rather than restated."""
    config = (DASHBOARD / "vite.config.ts").read_text(encoding="utf-8")
    found = re.findall(r"license:\s*\{\s*fileName:\s*'([^']+)'", config)
    assert len(found) == 1, (
        f"vite.config.ts sets build.license's fileName {len(found)} times"
    )
    return DASHBOARD / "dist" / found[0]


def test_the_notices_file_is_tracked_and_holds_the_notices() -> None:
    notices = _notices_path()
    assert notices.is_file(), (
        f"{notices} is missing; run `npm run build` in scripts/dashboard/"
    )
    text = notices.read_bytes().decode("utf-8")
    assert text.startswith("# Licenses\n"), "not the file vite's build.license writes"
    for package in ("react", "recharts", "d3-scale"):
        assert re.search(rf"^## {re.escape(package)} - ", text, re.MULTILINE), package
    assert "Permission is hereby granted" in text

    if not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout, so tracking cannot be verified here")
    rel = notices.relative_to(REPO_ROOT).as_posix()
    listed = subprocess.run(
        ["git", "ls-files", "--error-unmatch", "--", rel],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert listed.returncode == 0, (
        f"{rel} exists but git does not track it, so no clone, sdist or wheel has "
        "it. Check the dist/ negations in .gitignore."
    )
    attrs = subprocess.run(
        ["git", "check-attr", "text", "--", rel],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    assert attrs.stdout.strip().endswith(": text: unset"), (
        f"{rel} must be -text in .gitattributes: it holds CRLF lines, and an "
        "autocrlf checkout would change the bytes CI compares"
    )


def test_the_wheel_is_told_to_carry_it() -> None:
    config = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = config["tool"]["setuptools"]["package-data"]["scripts"]
    rel = _notices_path().relative_to(REPO_ROOT / "scripts").as_posix()
    assert rel in patterns, (
        f"[tool.setuptools.package-data] scripts = {patterns} lacks {rel}"
    )


def test_the_es_toolkit_section_carries_the_lodash_attribution() -> None:
    """The wheel ships a bundle that holds code es-toolkit derived from Lodash.

    es-toolkit keeps the attribution for it in a `NOTICE` file, which vite's
    `build.license` does not copy: a plugin in `vite.config.ts` adds it. The
    dashboard's own `tests/notices.test.ts` checks every bundled package, but it
    needs the packages installed. This one reads the tracked file alone, so it
    also runs where Node is not installed. Without an es-toolkit heading there is
    nothing to attribute, and it passes.
    """
    text = _notices_path().read_bytes().decode("utf-8")
    sections = re.findall(
        r"^## es-toolkit - .*?(?=^## |\Z)", text, re.MULTILINE | re.DOTALL
    )
    for section in sections:
        for name in ("Lodash", "OpenJS Foundation"):
            assert name in section, (
                f"the es-toolkit section of the notices does not name {name}; "
                "rebuild with `npm run build` in scripts/dashboard/"
            )
