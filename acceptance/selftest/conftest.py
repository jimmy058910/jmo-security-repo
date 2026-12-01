"""The gate's tests of itself. README.md says how to run them."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

ACCEPTANCE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ACCEPTANCE))

JOURNEYS_COMMIT = "a" * 40


def git(where: Path, *args: str) -> str:
    who = ["-c", "user.name=selftest", "-c", "user.email=selftest@example.invalid"]
    done = subprocess.run(
        ["git", "-C", str(where), *who, *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return done.stdout.strip()


@pytest.fixture
def exported(tmp_path: Path) -> Path:
    """A copy of the gate as `git archive` leaves it: outside any checkout,
    with the commit filled in."""
    target = tmp_path / "journeys" / "acceptance"
    skip = shutil.ignore_patterns("__pycache__", "selftest")
    shutil.copytree(ACCEPTANCE, target, ignore=skip)
    (target / "journeys-commit.txt").write_text(f"{JOURNEYS_COMMIT}\n")
    return target


@pytest.fixture
def fake_repo(tmp_path: Path) -> Path:
    """A git repository whose wheel builds and installs a `jmo` command."""
    repo = tmp_path / "fake-repo"
    (repo / "acceptance").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        "[build-system]\n"
        'requires = ["setuptools>=64"]\n'
        'build-backend = "setuptools.build_meta"\n'
        '[project]\nname = "jmo-security"\nversion = "9.9.9"\n'
        "[project.optional-dependencies]\nyara = []\n"
        '[project.scripts]\njmo = "fake_jmo:main"\n'
        '[tool.setuptools]\npy-modules = ["fake_jmo"]\n'
    )
    (repo / "fake_jmo.py").write_text("def main():\n    print('JMo Security v9.9.9')\n")
    git(repo.parent, "init", "--quiet", str(repo))
    git(repo, "add", "--all")
    git(repo, "commit", "--quiet", "--message", "fake")
    return repo


@pytest.fixture
def stub_journeys(exported: Path) -> Callable[..., None]:
    """Replace the journeys with one line each: `pass` unless it is given."""

    def replace(**bodies: str) -> None:
        from jmo_gate.scorecard import load_rows, local_ids

        for path in (exported / "journeys").glob("test_*.py"):
            path.unlink()
        lines = ["import pytest", "from jmo_gate.record import Blocked", ""]
        for row_id in local_ids(load_rows()):
            lines += [
                f"@pytest.mark.row({row_id!r})",
                f"def test_{row_id.replace('.', '_')}(row, run, request):",
                f"    {bodies.get(row_id, 'pass')}",
                "",
            ]
        (exported / "journeys" / "test_stub.py").write_text("\n".join(lines))

    return replace
