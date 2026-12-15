"""Tests for jmo tools uninstall ordering, ToolRegistry lookup, and remove_tree."""

from __future__ import annotations

import argparse
import errno
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

import scripts.cli.jmo as jmo_cli
import scripts.cli.tool_commands as tool_commands
import scripts.core.secure_temp as secure_temp
import scripts.core.tool_registry as tool_registry
from tests.conftest import needs_permissions, path_mode

_MINIMAL_VERSIONS_YAML = (
    'python_tools:\n  checkov:\n    version: "3.4.6"\n    description: "IaC"\n'
    '    pypi_package: checkov\nbinary_tools:\n  trivy:\n    version: "0.74.0"\n'
    '    description: "Container"\n'
)


def _setup_uninstall_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, packaged: bool
) -> tuple[Path, Path, list[str]]:
    """Create isolated ~/.jmo, fake site-packages, and a spurious cwd versions.yaml."""
    home, site_core, cwd_dir = (
        tmp_path / "home",
        tmp_path / "site-packages" / "scripts" / "core",
        tmp_path / "workdir",
    )
    jmo_dir = home / ".jmo"
    venv_bin = "Scripts" if sys.platform == "win32" else "bin"
    exe = ".exe" if sys.platform == "win32" else ""
    for rel, data in (
        (Path("bin") / f"trivy{exe}", b"bin"),
        (Path("tools/checkov/marker.txt"), b"tool"),
        (Path("tools/venvs/checkov") / venv_bin / f"checkov{exe}", b"venv"),
        (Path("config.yml"), b"config: true\n"),
    ):
        target = jmo_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    site_core.mkdir(parents=True)
    packaged_versions = site_core / "versions.yaml"
    if packaged:
        packaged_versions.write_text(_MINIMAL_VERSIONS_YAML, encoding="utf-8")
    cwd_dir.mkdir()
    (cwd_dir / "versions.yaml").write_text(_MINIMAL_VERSIONS_YAML, encoding="utf-8")

    events: list[str] = []
    real_rmtree = shutil.rmtree

    def tracked_rmtree(path: Path | str, *args: object, **kwargs: object) -> None:
        if Path(path) == jmo_dir:
            events.append("rmtree_jmo")
        real_rmtree(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.chdir(cwd_dir)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(tool_registry, "__file__", str(site_core / "tool_registry.py"))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(shutil, "rmtree", tracked_rmtree)
    monkeypatch.setattr(
        tool_commands, "_check_pip_package", lambda pkg: pkg == "jmo-security"
    )
    return jmo_dir, packaged_versions, events


def test_tool_registry_ignores_cwd_versions_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ToolRegistry() without versions_path ignores versions.yaml in Path.cwd()."""
    core_dir, cwd_dir = tmp_path / "pkg" / "scripts" / "core", tmp_path / "cwd"
    core_dir.mkdir(parents=True)
    cwd_dir.mkdir()
    cwd_versions = cwd_dir / "versions.yaml"
    cwd_versions.write_text(_MINIMAL_VERSIONS_YAML, encoding="utf-8")

    monkeypatch.chdir(cwd_dir)
    monkeypatch.setattr(tool_registry, "__file__", str(core_dir / "tool_registry.py"))

    with pytest.raises(FileNotFoundError) as exc_info:
        tool_registry.ToolRegistry()
    assert str(cwd_versions) not in str(exc_info.value)


def test_tool_registry_requires_versions_yaml_to_be_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory named versions.yaml is skipped in favor of a real file."""
    repo_root = tmp_path / "repo"
    core_dir = repo_root / "scripts" / "core"
    (core_dir / "versions.yaml").mkdir(parents=True)
    monkeypatch.setattr(tool_registry, "__file__", str(core_dir / "tool_registry.py"))

    with pytest.raises(FileNotFoundError):
        tool_registry.ToolRegistry()

    repo_versions = repo_root / "versions.yaml"
    repo_versions.write_text(_MINIMAL_VERSIONS_YAML, encoding="utf-8")
    assert tool_registry.ToolRegistry()._versions_path == repo_versions


def test_uninstall_all_succeeds_when_versions_yaml_is_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Missing versions.yaml with a cwd decoy still deletes ~/.jmo and uninstalls jmo-security last."""
    jmo_dir, _, events = _setup_uninstall_env(tmp_path, monkeypatch, packaged=False)
    pip_calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        argv = [str(part) for part in cmd]
        pip_calls.append(argv)
        if "jmo-security" in argv:
            events.append("pip_uninstall_jmo")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    rc = tool_commands.cmd_tools_uninstall(
        argparse.Namespace(all=True, dry_run=False, yes=True)
    )
    out = capsys.readouterr().out

    assert rc == 0, out
    assert not jmo_dir.exists() and events == ["rmtree_jmo", "pip_uninstall_jmo"]
    assert pip_calls == [
        [sys.executable, "-P", "-m", "pip", "uninstall", "-y", "jmo-security"]
    ]
    assert "Removed the whole ~/.jmo folder" in out
    assert "JMo Security removed: pip uninstalled the jmo-security package." in out


def test_uninstall_all_discovers_tools_orders_package_last_and_skips_tool_pip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Real _get_installed_tools() runs before ~/.jmo removal, _uninstall_tools, and jmo-security uninstall."""
    jmo_dir, packaged_versions, events = _setup_uninstall_env(
        tmp_path, monkeypatch, packaged=True
    )
    received_tools: list[tuple[str, str]] = []
    pip_uninstall_calls: list[list[str]] = []
    real_uninstall_tools = tool_commands._uninstall_tools

    def tracked_uninstall_tools(
        tools: list[tuple[str, str]], errors: list[str]
    ) -> None:
        events.append("uninstall_tools")
        received_tools.extend(tools)
        with (
            patch(
                "scripts.core.tool_registry.ToolRegistry",
                side_effect=AssertionError("ToolRegistry must not be called"),
            ) as core_reg,
            patch(
                "scripts.cli.tool_commands.ToolRegistry",
                side_effect=AssertionError("ToolRegistry must not be called"),
            ) as cmd_reg,
        ):
            real_uninstall_tools(tools, errors)
        core_reg.assert_not_called()
        cmd_reg.assert_not_called()

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        argv = [str(part) for part in cmd]
        if "pip" in argv and "uninstall" in argv:
            pip_uninstall_calls.append(argv)
            if "jmo-security" in argv:
                events.append("pip_uninstall_jmo")
                packaged_versions.unlink(missing_ok=True)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="3.4.6\n", stderr="")

    monkeypatch.setattr(tool_commands, "_uninstall_tools", tracked_uninstall_tools)
    monkeypatch.setattr(subprocess, "run", fake_run)

    discovered = tool_commands._get_installed_tools()
    assert ("checkov", "pip") in discovered and ("trivy", "binary") in discovered

    rc = tool_commands.cmd_tools_uninstall(
        argparse.Namespace(all=True, dry_run=False, yes=True)
    )
    out = capsys.readouterr().out

    assert rc == 0, out
    assert events == ["rmtree_jmo", "uninstall_tools", "pip_uninstall_jmo"]
    assert ("checkov", "pip") in received_tools
    assert ("trivy", "binary") in received_tools
    assert not jmo_dir.exists() and not packaged_versions.exists()
    assert pip_uninstall_calls == [
        [sys.executable, "-P", "-m", "pip", "uninstall", "-y", "jmo-security"]
    ]
    assert "  pip: checkov" in out and "pip uninstall checkov" not in out
    _before, heading, after_heading = out.partition("Removing JMo-managed tools...")
    assert heading == "Removing JMo-managed tools..."
    assert "manual removal" in after_heading.lower()
    assert "pip uninstall <package>" in after_heading
    assert "~/.jmo/tools/" in after_heading
    assert "Removed the whole ~/.jmo folder" in out
    assert "JMo Security removed: pip uninstalled the jmo-security package." in out
    with pytest.raises(FileNotFoundError):
        tool_registry.ToolRegistry()


def test_uninstall_all_dry_run_and_help_describe_manual_pip_removal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--all --dry-run prints pip tools with the manual-removal note and --help matches."""
    jmo_dir = tmp_path / "home" / ".jmo"
    jmo_dir.mkdir(parents=True)
    (jmo_dir / "config.yml").write_bytes(b"config: true\n")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
    monkeypatch.setattr(tool_commands, "_check_pip_package", lambda _pkg: True)
    monkeypatch.setattr(
        tool_commands,
        "_get_installed_tools",
        lambda: [("checkov", "pip"), ("trivy", "binary")],
    )

    rc = tool_commands.cmd_tools_uninstall(
        argparse.Namespace(all=True, dry_run=True, yes=False)
    )
    dry_run_out = capsys.readouterr().out
    assert rc == 0 and (jmo_dir / "config.yml").exists()
    assert "  pip: checkov" in dry_run_out and "manual removal" in dry_run_out.lower()
    assert "pip uninstall <package>" in dry_run_out and "~/.jmo/tools/" in dry_run_out
    assert "pip uninstall checkov" not in dry_run_out
    assert "[DRY RUN] No changes made." in dry_run_out

    with pytest.raises(SystemExit) as exc_info:
        jmo_cli.build_parser().parse_args(["tools", "uninstall", "--help"])
    normalized_help = " ".join(capsys.readouterr().out.split()).lower()
    assert exc_info.value.code == 0
    assert "~/.jmo/tools/" in normalized_help
    assert "pip uninstall <package>" in normalized_help
    assert "manual removal" in normalized_help and "isolated venvs" in normalized_help


@needs_permissions
@pytest.mark.parametrize("mode", [0o000, 0o500], ids=["mode-000", "mode-500"])
def test_plain_uninstall_preserves_cache_mode_and_removes_siblings(
    mode: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Unremovable cache/ reports Permission denied, preserves mode, and removes siblings."""
    home = tmp_path / "home"
    jmo_dir, cache_dir, tmp_dir = home / ".jmo", home / ".jmo/cache", home / ".jmo/tmp"
    cache_dir.mkdir(parents=True)
    tmp_dir.mkdir(parents=True)
    (cache_dir / "entry.dat").write_bytes(b"cached")
    (tmp_dir / "work.txt").write_bytes(b"temp")
    (jmo_dir / "config.yml").write_bytes(b"config: true\n")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(tool_commands, "_check_pip_package", lambda _pkg: False)

    with path_mode(cache_dir, mode):
        rc = tool_commands.cmd_tools_uninstall(
            argparse.Namespace(all=False, dry_run=False, yes=True)
        )
        observed_mode = stat.S_IMODE(cache_dir.lstat().st_mode)

    out = capsys.readouterr().out
    assert rc == 1 and observed_mode == mode
    assert cache_dir.exists() and (cache_dir / "entry.dat").exists()
    assert not (jmo_dir / "config.yml").exists() and not tmp_dir.exists()
    assert "[Errno 13] Permission denied" in out and "Completed with 1 error(s)" in out
    assert "TypeError" not in out and "flags" not in out


def test_remove_tree_deletes_0400_file_in_writable_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """remove_tree deletes a 0o400 file inside a writable dir and returns exact True."""
    target = tmp_path / "writable"
    target.mkdir()
    ro_file = target / "readonly.txt"
    ro_file.write_bytes(b"content")
    os.chmod(ro_file, 0o400)
    assert secure_temp.remove_tree(target) is True and not target.exists()

    combo_target = tmp_path / "combo"
    combo_target.mkdir()
    retry_file, failing_file = combo_target / "retry.txt", combo_target / "stuck.txt"
    for f in (retry_file, failing_file):
        f.write_bytes(b"content")
        os.chmod(f, 0o400)
    orig_mode = stat.S_IMODE(failing_file.lstat().st_mode)
    expected_mode = 0o400 if os.name != "nt" else orig_mode
    assert not (expected_mode & stat.S_IWRITE)
    orig_err = PermissionError(errno.EACCES, "original stuck failure")

    def failing_unlink(_path: str) -> None:
        raise OSError(errno.EIO, "retry io failure")

    def simulate_retry_then_fail(
        _path: Path | str, onexc: object = None, **_kwargs: object
    ) -> None:
        assert callable(onexc)
        transient = PermissionError(errno.EACCES, "transient read-only")
        onexc(os.unlink, str(retry_file), transient)
        onexc(failing_unlink, str(failing_file), orig_err)

    monkeypatch.setattr(secure_temp.shutil, "rmtree", simulate_retry_then_fail)
    with pytest.raises(PermissionError) as exc_info:
        secure_temp.remove_tree(combo_target, raise_on_error=True)
    assert exc_info.value is orig_err
    assert not retry_file.exists() and failing_file.exists()
    assert stat.S_IMODE(failing_file.lstat().st_mode) == expected_mode


@needs_permissions
def test_remove_tree_preserves_modes_on_failed_removals(tmp_path: Path) -> None:
    """Failed removals keep targets and 0o555/0o500 modes intact and honor raise_on_error."""
    locked_555 = tmp_path / "locked_555"
    child_dir = locked_555 / "sub"
    child_dir.mkdir(parents=True)
    with path_mode(child_dir, 0o555), path_mode(locked_555, 0o555):
        result = secure_temp.remove_tree(locked_555)
        locked_555_mode = stat.S_IMODE(locked_555.lstat().st_mode)
        child_dir_mode = stat.S_IMODE(child_dir.lstat().st_mode)
    assert result is False and locked_555.exists() and child_dir.exists()
    assert locked_555_mode == 0o555 and child_dir_mode == 0o555

    locked_500 = tmp_path / "locked_500"
    locked_500.mkdir()
    child_file = locked_500 / "item.txt"
    child_file.write_bytes(b"locked")
    with path_mode(child_file, 0o400), path_mode(locked_500, 0o500):
        with pytest.raises(PermissionError):
            secure_temp.remove_tree(locked_500, raise_on_error=True)
        locked_500_mode = stat.S_IMODE(locked_500.lstat().st_mode)
        child_file_mode = stat.S_IMODE(child_file.lstat().st_mode)
    assert locked_500.exists() and child_file.exists()
    assert locked_500_mode == 0o500 and child_file_mode == 0o400
