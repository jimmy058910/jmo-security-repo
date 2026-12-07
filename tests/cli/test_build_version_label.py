"""`jmo build` gives the image the version of the tree it builds (#1341).

The image's version label is made from the build argument JMO_VERSION, and
`jmo build --push` publishes what it built, so the command passes the version
in the tree's own pyproject.toml. Not the installed jmo's version: a checkout
of another version builds that version. Where the tree has no version to give,
the argument is left out, since an empty one would leave the label empty
rather than saying that no version was given.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli.build_commands import DOCKERFILE, _build_image
from scripts.core.jmo_version import get_jmo_version

# A version no installed jmo has, so a value taken from it shows.
TREE_VERSION = "9.9.9"


def _build_command(repo_root: Path) -> list[str]:
    """The `docker build` command `jmo build` runs for `repo_root`."""
    (repo_root / DOCKERFILE).touch()
    done = MagicMock(returncode=0)
    with patch("subprocess.run", return_value=done) as run:
        rc = _build_image(
            tag="latest",
            repo_root=repo_root,
            registry="ghcr.io",
            org="test",
            image_name="jmo-security",
        )
    assert rc == 0
    cmd = run.call_args_list[0][0][0]
    assert cmd[:2] == ["docker", "build"]
    return cmd


def _tree(folder: Path, pyproject: str | None) -> Path:
    folder.mkdir()
    if pyproject is not None:
        (folder / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    return folder


WITH_VERSION = f'[project]\nname = "jmo-security"\nversion = "{TREE_VERSION}"\n'


def test_jmo_build_labels_the_image_with_the_trees_version(tmp_path: Path) -> None:
    assert get_jmo_version() != TREE_VERSION

    cmd = _build_command(_tree(tmp_path / "tree", WITH_VERSION))

    assert [arg for arg in cmd if "JMO_VERSION" in arg] == [
        f"JMO_VERSION={TREE_VERSION}"
    ], cmd
    assert cmd[cmd.index(f"JMO_VERSION={TREE_VERSION}") - 1] == "--build-arg", cmd


@pytest.mark.parametrize(
    "pyproject",
    [
        None,
        '[project]\nname = "jmo-security"\n',
        '[project]\nname = "jmo-security"\nversion = ""\n',
        "[project\nversion = 1.2.3\n",
    ],
    ids=["missing", "no-version", "empty-version", "not-toml"],
)
def test_jmo_build_passes_a_version_only_for_a_tree_that_has_one(
    tmp_path: Path, pyproject: str | None
) -> None:
    """Beside a tree whose pyproject.toml gives a version, the same build of a
    tree without one gives no JMO_VERSION at all, not an empty one."""
    given = _build_command(_tree(tmp_path / "with", WITH_VERSION))
    none = _build_command(_tree(tmp_path / "without", pyproject))

    assert f"JMO_VERSION={TREE_VERSION}" in given, given
    assert not [arg for arg in none if "JMO_VERSION" in arg], none
