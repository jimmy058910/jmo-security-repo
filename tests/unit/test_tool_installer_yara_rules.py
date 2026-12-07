"""The rule-bundle fetch behind `jmo tools install` (v2.0.0 Phase 6, PR Y,
Task Y1).

The bundle is pinned by commit *and* by git's ids for its `yara/` tree and its
LICENSE, checked before anything is extracted (#1573: GitHub does not promise
an archive's bytes, only the commit's content); what lands is only what
`scripts.core.yara_rules` lets through, with a manifest of what it dropped and
why; and a bundle the filter refuses leaves the rules already installed where
they were.

The download is a real subprocess that copies a local tarball, so nothing
here touches the network.
"""

from __future__ import annotations

import importlib.metadata
import json
import sys
import tarfile
import tempfile
from collections.abc import Callable
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli.installers.models import InstallProgress, InstallResult
from scripts.cli.tool_installer import ToolInstaller
from scripts.cli.tool_manager import ToolManager, ToolStatus
from scripts.core.git_archive import object_ids
from scripts.core.install_config import YARA_RULES_BUNDLE
from scripts.core.tool_registry import ToolRegistry

DRL = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
CC_BY_NC = "https://creativecommons.org/licenses/by-nc/4.0/"
ENGINE = InstallResult(
    tool_name="yara-x", success=True, method="dependency", version_installed="1.22.1"
)


def _rule(name: str, license: str | None = None) -> str:
    meta = f'        license = "{license}"\n' if license else ""
    return f'rule {name} {{\n    meta:\n{meta}        author = "a"\n    condition:\n        true\n}}\n'


Pins = dict[str, str]


def _bundle(tmp_path: Path, files: dict[str, str]) -> tuple[Path, Pins]:
    """A GitHub-shaped archive and its pins, read by `object_ids`, which
    tests/unit/test_git_archive.py checks against git itself."""
    root = tmp_path / "src" / "signature-base-abc"
    (root / "yara").mkdir(parents=True)
    (root / "LICENSE").write_bytes(b"# Detection Rule License (DRL) 1.1\n")
    for name, text in files.items():
        (root / "yara" / name).write_bytes(text.encode("utf-8"))
    tarball = tmp_path / "bundle.tar.gz"
    with tarfile.open(tarball, "w:gz") as tar:
        tar.add(root, arcname=root.name)
    ids = object_ids(tarball, ["yara", "LICENSE"])
    return tarball, {"tree": ids["yara"], "license_blob": ids["LICENSE"]}


def _copy(tarball: Path, fail_first: int = 0) -> Callable[[str, Path], list[str]]:
    """A download command that copies `tarball`, failing its first calls."""
    calls = tarball.with_suffix(".calls")

    def command(url: str, out: Path) -> list[str]:
        script = (
            "import pathlib, shutil, sys\n"
            "calls = pathlib.Path(sys.argv[3])\n"
            "n = int(calls.read_text()) if calls.exists() else 0\n"
            "calls.write_text(str(n + 1))\n"
            "if n < int(sys.argv[4]):\n"
            "    sys.exit('curl: (56) Recv failure: Connection reset by peer')\n"
            "shutil.copyfile(sys.argv[1], sys.argv[2])\n"
        )
        return [
            sys.executable,
            "-c",
            script,
            str(tarball),
            str(out),
            str(calls),
            str(fail_first),
        ]

    return command


def _install(
    tmp_path: Path,
    tarball: Path,
    pins: Pins,
    reviewed: dict | None = None,
    fail_first: int = 0,
) -> tuple[InstallResult, Path]:
    # The home, not the destination function, is redirected: where the fetch
    # writes is part of what these tests check (Task Y4).
    home = tmp_path / "home"
    rules_dir = home / ".jmo" / "yara-rules"
    installer = ToolInstaller(manager=MagicMock())
    bundle = {
        "repo": "Neo23x0/signature-base",
        "ref": "abc",
        "url": "https://example.invalid/bundle.tar.gz",
        **pins,
        "subdir": "yara",
        "license": "DRL 1.1",
    }

    with (
        patch.dict("scripts.cli.tool_installer.YARA_RULES_BUNDLE", bundle, clear=True),
        patch("scripts.cli.tool_installer.YARA_RULES_REVIEWED", reviewed or {}),
        patch.object(Path, "home", staticmethod(lambda: home)),
        patch.object(
            installer, "_get_download_command", side_effect=_copy(tarball, fail_first)
        ),
        patch("scripts.cli.tool_installer.time.sleep"),
    ):
        return installer._install_yara_rules(ENGINE), rules_dir


def test_rules_that_are_not_the_pinned_tree_are_refused(tmp_path: Path) -> None:
    tarball, pins = _bundle(tmp_path, {"a.yar": _rule("Mine", DRL)})

    result, rules_dir = _install(tmp_path, tarball, {**pins, "tree": "0" * 40})

    assert not result.success
    assert "pinned" in result.message and "0" * 40 in result.message
    assert not rules_dir.exists()


def test_a_licence_that_is_not_the_pinned_one_is_refused(tmp_path: Path) -> None:
    # DRL binds whoever shares the rules to keep it: it is part of the pin.
    tarball, pins = _bundle(tmp_path, {"a.yar": _rule("Mine", DRL)})

    result, rules_dir = _install(tmp_path, tarball, {**pins, "license_blob": "1" * 40})

    assert not result.success
    assert "LICENSE" in result.message
    assert not rules_dir.exists()


def test_a_download_that_fails_twice_is_retried(tmp_path: Path) -> None:
    # GitHub's transient errors failed image builds until every Dockerfile
    # download retried (#1573); the image installs the rules through this.
    tarball, pins = _bundle(tmp_path, {"a.yar": _rule("Mine", DRL)})

    result, rules_dir = _install(tmp_path, tarball, pins, fail_first=2)

    assert result.success, result.message
    assert (rules_dir / "a.yar").is_file()
    assert tarball.with_suffix(".calls").read_text() == "3"


def test_a_download_is_given_up_after_four_attempts(tmp_path: Path) -> None:
    tarball, pins = _bundle(tmp_path, {"a.yar": _rule("Mine", DRL)})

    result, rules_dir = _install(tmp_path, tarball, pins, fail_first=99)

    assert not result.success
    assert "Connection reset" in result.message
    assert tarball.with_suffix(".calls").read_text() == "4"
    assert not rules_dir.exists()


def test_only_redistributable_rules_land_with_a_manifest(tmp_path: Path) -> None:
    tarball, pins = _bundle(
        tmp_path, {"a.yar": _rule("Mine", DRL) + _rule("NonCommercial", CC_BY_NC)}
    )

    result, rules_dir = _install(tmp_path, tarball, pins)

    assert result.success, result.message
    text = (rules_dir / "a.yar").read_bytes().decode("utf-8")
    assert "rule Mine" in text
    assert "NonCommercial" not in text
    assert (rules_dir / "LICENSE").is_file()
    manifest = json.loads((rules_dir / "manifest.json").read_bytes())
    assert manifest["ref"] == "abc"
    assert manifest["tree"] == pins["tree"]
    assert "sha256" not in manifest
    assert manifest["kept_rules"] == 1
    assert manifest["dropped"] == [
        {"file": "a.yar", "rule": "NonCommercial", "reason": CC_BY_NC}
    ]


def test_an_unreviewed_rule_file_fails_and_keeps_the_installed_rules(
    tmp_path: Path,
) -> None:
    tarball, pins = _bundle(
        tmp_path, {"gpl.yar": "/*\n License: GPL\n*/\n" + _rule("Mine", DRL)}
    )
    installed = tmp_path / "home" / ".jmo" / "yara-rules"
    installed.mkdir(parents=True)
    (installed / "old.yar").write_bytes(_rule("Old").encode("utf-8"))

    result, rules_dir = _install(tmp_path, tarball, pins)

    assert not result.success
    assert "gpl.yar" in result.message
    assert (rules_dir / "old.yar").is_file()


# Task Y2: the engine is a dependency of JMo, so `install` provides the rules.


def _routed(tmp_path: Path, *, pinned: bool, force: bool = False) -> tuple:
    installer = ToolInstaller(manager=MagicMock())
    # Never "already installed" by the manager: only the pinned rules may skip.
    installer.manager.check_tool.return_value = ToolStatus(
        name="yara-x", installed=False
    )
    fetched = InstallResult(tool_name="yara-x", success=True, method="dependency")
    with (
        patch("scripts.cli.tool_installer.pinned_rules_installed", return_value=pinned),
        patch.object(installer, "_install_yara_rules", return_value=fetched) as fetch,
    ):
        result = installer.install_tool("yara-x", force=force)
    return result, fetch


def test_yara_x_installs_its_rules_with_no_versions_yaml_row(tmp_path: Path) -> None:
    result, fetch = _routed(tmp_path, pinned=False)

    assert result.success, result.message
    fetch.assert_called_once()
    engine = fetch.call_args.args[0]
    assert engine.method == "dependency"
    assert engine.version_installed == importlib.metadata.version("yara-x")


def test_a_second_install_at_the_pin_fetches_nothing(tmp_path: Path) -> None:
    result, fetch = _routed(tmp_path, pinned=True)

    assert result.success
    assert result.method == "existing"
    fetch.assert_not_called()


def test_force_fetches_the_rules_again(tmp_path: Path) -> None:
    _, fetch = _routed(tmp_path, pinned=True, force=True)

    fetch.assert_called_once()


def test_without_its_engine_yara_x_install_says_which_extra_adds_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A bare install has no engine (#1577), and `jmo tools install` cannot add
    # a package to the environment JMo itself runs in: say how, fetch nothing.
    monkeypatch.setitem(sys.modules, "yara_x", None)

    result, fetch = _routed(tmp_path, pinned=False)

    assert not result.success
    assert 'install "jmo-security[yara]"' in result.message
    fetch.assert_not_called()


# Task Y4: the image carries pinned rules outside ~/.jmo (#1282), so in a
# container what a scan reads and where an install writes are two paths.


def _pinned(where: Path, ref: str) -> Path:
    where.mkdir(parents=True)
    (where / "a.yar").write_bytes(_rule("Image").encode("utf-8"))
    (where / "manifest.json").write_bytes(json.dumps({"ref": ref}).encode())
    return where


def _tree(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in root.rglob("*")
        if p.is_file()
    }


def test_an_unforced_install_takes_the_images_rules_as_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The wizard and `jmo scan`'s offer to install missing tools call
    # install_tool without force; in the image a scan already reads the
    # pinned rules, so there is nothing to fetch.
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    image = _pinned(tmp_path / "opt" / "yara-rules", YARA_RULES_BUNDLE["ref"])
    monkeypatch.setattr("scripts.core.paths.IMAGE_YARA_RULES_DIR", image)
    installer = ToolInstaller(manager=MagicMock())

    with patch.object(
        installer,
        "_get_download_command",
        side_effect=AssertionError("fetched rules the image already carries"),
    ):
        result = installer.install_tool("yara-x")

    assert result.success, result.message
    assert result.method == "existing"
    assert not home.exists()


def test_a_forced_install_writes_under_home_and_leaves_the_images_rules_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The fallback a scan reads is not where an install writes. The image's
    # tree is root's (the container user cannot replace it) and would not
    # outlive a `--rm` container; the user's own install lands under ~/.jmo,
    # the persistence mount, which is also the path that wins on read.
    image = _pinned(tmp_path / "opt" / "yara-rules", "the-images-pin")
    monkeypatch.setattr("scripts.core.paths.IMAGE_YARA_RULES_DIR", image)
    before = _tree(image)
    tarball, pins = _bundle(tmp_path, {"a.yar": _rule("Mine", DRL)})

    result, rules_dir = _install(tmp_path, tarball, pins)

    assert result.success, result.message
    assert json.loads((rules_dir / "manifest.json").read_bytes())["ref"] == "abc"
    assert _tree(image) == before


# #1696: a bare `jmo tools install` installs the rules too. Its list holds
# yara-x when the pinned rules are missing, but both install paths then skipped
# every tool that was installed, and yara-x's engine is installed as soon as it
# imports. So the bare install printed `[SKIP] yara-x`, exited 0, and left
# yara-x unable to find anything.

BOTH_PATHS = pytest.mark.parametrize(
    "sequential", [False, True], ids=["parallel", "sequential"]
)


def _bare(
    tmp_path: Path,
    tarball: Path,
    pins: Pins,
    *,
    sequential: bool,
    fail_first: int = 0,
) -> tuple[InstallProgress, Path, MagicMock]:
    """A bare `jmo tools install`, `--sequential` or not, of yara-x with its
    engine installed, in a home under `tmp_path`.

    yara-x is checked as `jmo tools check` checks it: the engine by its import,
    the rules by the manifest in that home. Only the version probe, which starts
    a Python of its own, is answered here. The registry is the real one, which
    has no row for yara-x. Nothing may install a package: the engine is an extra
    of JMo, which this command cannot add to the environment JMo runs in.
    """
    home = tmp_path / "home"
    (tmp_path / "tmp").mkdir()
    manager = ToolManager(ToolRegistry())
    installer = ToolInstaller(registry=manager.registry, manager=manager)
    bundle = {
        "repo": "Neo23x0/signature-base",
        "ref": "abc",
        "url": "https://example.invalid/bundle.tar.gz",
        **pins,
        "subdir": "yara",
        "license": "DRL 1.1",
    }
    engine = importlib.metadata.version("yara-x")
    no_package = AssertionError("tried to install a package for yara-x")

    with (
        patch.dict("scripts.cli.tool_installer.YARA_RULES_BUNDLE", bundle, clear=True),
        patch("scripts.cli.tool_installer.YARA_RULES_REVIEWED", {}),
        patch.object(Path, "home", staticmethod(lambda: home)),
        patch("scripts.core.paths.IMAGE_YARA_RULES_DIR", tmp_path / "no-image"),
        patch.object(tempfile, "tempdir", str(tmp_path / "tmp")),
        patch.object(manager, "_get_tool_version", return_value=(engine, None)),
        patch.object(
            installer, "_get_download_command", side_effect=_copy(tarball, fail_first)
        ),
        patch("scripts.cli.tool_installer.time.sleep"),
        patch("scripts.cli.tool_installer.pip_install_command", side_effect=no_package),
        patch.object(installer, "_isolated_pip_install", side_effect=no_package),
        patch.object(
            installer, "_install_yara_rules", wraps=installer._install_yara_rules
        ) as fetch,
    ):
        if sequential:
            progress = installer.install_tools(["yara-x"])
        else:
            progress = installer.install_tools_parallel(
                ["yara-x"], skip_installed=True, show_progress=False
            )
    return progress, home / ".jmo" / "yara-rules", fetch


@BOTH_PATHS
def test_a_bare_install_fetches_the_rules_an_installed_engine_lacks(
    tmp_path: Path, sequential: bool
) -> None:
    tarball, pins = _bundle(tmp_path, {"a.yar": _rule("Mine", DRL)})

    progress, rules_dir, fetch = _bare(tmp_path, tarball, pins, sequential=sequential)

    (result,) = progress.results
    assert result.success, result.message
    assert result.method == "dependency"
    assert progress.skipped == 0
    fetch.assert_called_once()
    assert (rules_dir / "a.yar").is_file()
    assert json.loads((rules_dir / "manifest.json").read_bytes())["ref"] == "abc"


@BOTH_PATHS
def test_a_bare_install_replaces_rules_of_an_older_pin(
    tmp_path: Path, sequential: bool
) -> None:
    # UPGRADE.md: the rules v1 left in ~/.jmo/yara-rules are not the pinned
    # bundle, and `jmo tools install` with no names replaces them.
    _pinned(tmp_path / "home" / ".jmo" / "yara-rules", "an-older-pin")
    tarball, pins = _bundle(tmp_path, {"a.yar": _rule("Mine", DRL)})

    progress, rules_dir, _ = _bare(tmp_path, tarball, pins, sequential=sequential)

    assert progress.results[0].success, progress.results[0].message
    assert json.loads((rules_dir / "manifest.json").read_bytes())["ref"] == "abc"
    assert "rule Mine" in (rules_dir / "a.yar").read_bytes().decode("utf-8")


@BOTH_PATHS
def test_with_the_pinned_rules_a_bare_install_fetches_nothing(
    tmp_path: Path, sequential: bool
) -> None:
    _pinned(tmp_path / "home" / ".jmo" / "yara-rules", "abc")
    tarball, pins = _bundle(tmp_path, {"a.yar": _rule("Mine", DRL)})

    progress, _, fetch = _bare(tmp_path, tarball, pins, sequential=sequential)

    engine = importlib.metadata.version("yara-x")
    assert progress.results == [
        InstallResult(
            tool_name="yara-x",
            success=True,
            method="skipped",
            message=f"Already installed (v{engine})",
            version_installed=engine,
        )
    ]
    fetch.assert_not_called()
    assert not tarball.with_suffix(".calls").exists()


@BOTH_PATHS
def test_a_bare_install_fails_when_the_rules_cannot_be_fetched(
    tmp_path: Path, sequential: bool
) -> None:
    # docs/TOOLS.md: if the rule bundle download fails, the install reports
    # failure rather than leaving a scanner that silently matches nothing.
    tarball, pins = _bundle(tmp_path, {"a.yar": _rule("Mine", DRL)})

    progress, rules_dir, _ = _bare(
        tmp_path, tarball, pins, sequential=sequential, fail_first=99
    )

    (result,) = progress.results
    assert not result.success
    assert "its rules did not" in result.message
    assert "Connection reset" in result.message
    assert progress.failed == 1
    assert tarball.with_suffix(".calls").read_text() == "4"
    assert not rules_dir.exists()
