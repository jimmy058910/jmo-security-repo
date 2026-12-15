"""Tests for starting pip and venv Python subprocesses with ``-P``."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

import scripts.cli.jmo as jmo
from scripts.cli import tool_commands, tool_installer
from scripts.cli.installers import pip_installer
from scripts.cli.installers.pip_installer import pip_install_command, python_command
from scripts.cli.tool_installer import ParallelInstallProgress, ToolInstaller
from tests.conftest import installer_argv_match

BIN = "Scripts" if sys.platform == "win32" else "bin"
EXE = ".exe" if sys.platform == "win32" else ""


def _clean_env(cwd: Path) -> dict[str, str]:
    """Copy parent env without PYTHONSAFEPATH or cwd entries in PYTHONPATH."""
    env = os.environ.copy()
    env.pop("PYTHONSAFEPATH", None)
    raw = env.get("PYTHONPATH")
    if raw is not None:
        cwd_resolved = cwd.resolve()
        kept: list[str] = []
        for entry in raw.split(os.pathsep):
            if entry in ("", ".", "./", ".\\"):
                continue
            candidate = Path(entry) if Path(entry).is_absolute() else cwd / entry
            try:
                if candidate.resolve() == cwd_resolved:
                    continue
            except OSError:
                pass
            kept.append(entry)
        if kept:
            env["PYTHONPATH"] = os.pathsep.join(kept)
        else:
            env.pop("PYTHONPATH", None)
    return env


def _write_package(cwd: Path, name: str, marker: Path) -> None:
    """Create a package under ``cwd`` that writes ``marker`` when imported."""
    pkg = cwd / name
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('imported', encoding='utf-8')\n",
        encoding="utf-8",
    )


def _run_child(
    cmd: list[str], cwd: Path, env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )


def _assert_safe_call(
    cmd: list[str], kwargs: dict[str, object], expected: list[str]
) -> None:
    assert cmd == expected
    assert cmd[1] == "-P"
    assert "cwd" not in kwargs
    assert "env" not in kwargs


def test_python_command_enables_safe_path_and_preserves_env(tmp_path: Path) -> None:
    env = _clean_env(tmp_path)
    env["JMO_CHILD_ENV_CHECK"] = "kept"
    code = (
        "import os, sys; "
        "print(os.environ.get('JMO_CHILD_ENV_CHECK', '')); "
        "print(sys.flags.safe_path)"
    )

    result = _run_child(python_command("-c", code), tmp_path, env)

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["kept", "True"]


def test_interpreter_has_pip_with_dash_p(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "pip.marker"
    _write_package(tmp_path, "pip", marker)
    clean_env = _clean_env(tmp_path)

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
    if "PYTHONPATH" in clean_env:
        monkeypatch.setenv("PYTHONPATH", clean_env["PYTHONPATH"])
    else:
        monkeypatch.delenv("PYTHONPATH", raising=False)
    monkeypatch.setattr(pip_installer, "_PIP_AVAILABLE", {})

    pip_installer._interpreter_has_pip(sys.executable)
    assert not marker.exists()

    control = _run_child([sys.executable, "-c", "import pip"], tmp_path, clean_env)
    assert control.returncode == 0, control.stderr
    assert marker.exists()


def test_python_command_venv_help_with_dash_p(tmp_path: Path) -> None:
    marker = tmp_path / "venv.marker"
    _write_package(tmp_path, "venv", marker)
    clean_env = _clean_env(tmp_path)

    safe_run = _run_child(python_command("-m", "venv", "--help"), tmp_path, clean_env)
    assert safe_run.returncode == 0, safe_run.stderr
    assert not marker.exists()

    _run_child([sys.executable, "-m", "venv", "--help"], tmp_path, clean_env)
    assert marker.exists()


def test_pip_install_command_uses_dash_p_for_pip_and_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected = [sys.executable, "-P", "-m", "pip", "install", "--quiet", "pkg==1.0"]

    monkeypatch.setattr(pip_installer, "_interpreter_has_pip", lambda _interp: True)
    assert pip_install_command(["pkg==1.0"]) == expected

    monkeypatch.setattr(pip_installer, "_interpreter_has_pip", lambda _interp: False)
    monkeypatch.setattr(pip_installer.shutil, "which", lambda _name: None)
    assert pip_install_command(["pkg==1.0"]) == expected

    monkeypatch.setattr(pip_installer.shutil, "which", lambda _name: "/usr/bin/uv")
    assert pip_install_command(["pkg==1.0"]) == [
        "/usr/bin/uv",
        "pip",
        "install",
        "--python",
        sys.executable,
        "--quiet",
        "pkg==1.0",
    ]


def test_interpreter_has_pip_subprocess_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd, **kwargs):
        calls.append(([str(c) for c in cmd], kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(pip_installer, "_PIP_AVAILABLE", {})
    monkeypatch.setattr(
        pip_installer,
        "subprocess",
        types.SimpleNamespace(run=fake_run, SubprocessError=subprocess.SubprocessError),
    )

    assert pip_installer._interpreter_has_pip("/custom/python") is True
    assert len(calls) == 1
    _assert_safe_call(
        calls[0][0], calls[0][1], ["/custom/python", "-P", "-c", "import pip"]
    )


@pytest.mark.parametrize("has_pip", [True, False])
def test_tool_installer_pip_install_consumers_contract(
    has_pip: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(pip_installer, "_PIP_AVAILABLE", {})
    monkeypatch.setattr(pip_installer, "_interpreter_has_pip", lambda _interp: has_pip)
    monkeypatch.setattr(pip_installer.shutil, "which", lambda _name: None)

    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd, **kwargs):
        calls.append(([str(c) for c in cmd], kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(
        tool_installer,
        "subprocess",
        types.SimpleNamespace(
            run=fake_run,
            TimeoutExpired=subprocess.TimeoutExpired,
            SubprocessError=subprocess.SubprocessError,
        ),
    )

    info = types.SimpleNamespace(pypi_package="sample", version="1.0")
    installer = ToolInstaller(install_dir=tmp_path / ".jmo" / "bin")
    monkeypatch.setattr(installer.registry, "get_tool", lambda _name: info)
    monkeypatch.setattr(installer.manager, "invalidate_status_cache", lambda _n: None)
    monkeypatch.setattr(
        installer.manager,
        "check_tool",
        lambda _n: types.SimpleNamespace(installed_version="1.0"),
    )
    monkeypatch.setattr(installer, "_post_install", lambda _n, res: res)

    expected = [sys.executable, "-P", "-m", "pip", "install", "--quiet", "sample==1.0"]

    single = installer._install_pip("sample", info, time.time())
    assert single.success is True and len(calls) == 1
    _assert_safe_call(calls[0][0], calls[0][1], expected)

    calls.clear()
    batch = installer._batch_pip_install(["sample"], ParallelInstallProgress(total=1))
    assert len(batch) == 1 and batch[0].success is True and len(calls) == 1
    _assert_safe_call(calls[0][0], calls[0][1], expected)


def test_isolated_pip_install_into_subprocess_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    venv_dir = tmp_path / ".jmo" / "tools" / "venvs" / "checkov"
    bin_dir = venv_dir / BIN
    python_path = bin_dir / f"python{EXE}"
    pip_path = bin_dir / f"pip{EXE}"
    tool_path = bin_dir / f"checkov{EXE}"
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd, **kwargs):
        argv = [str(c) for c in cmd]
        calls.append((argv, kwargs))
        if "-m" in argv and argv[argv.index("-m") + 1] == "venv":
            bin_dir.mkdir(parents=True, exist_ok=True)
            python_path.touch()
            pip_path.touch()
        elif "install" in argv and argv[-1] == "checkov==3.4.6":
            tool_path.touch()
        return subprocess.CompletedProcess(cmd, 0, stdout="3.4.6\n", stderr="")

    monkeypatch.setattr(
        tool_installer,
        "subprocess",
        types.SimpleNamespace(run=fake_run, TimeoutExpired=subprocess.TimeoutExpired),
    )

    installer = ToolInstaller(install_dir=tmp_path / ".jmo" / "bin")
    result = installer._isolated_pip_install_into("checkov", "checkov==3.4.6")

    assert result.success is True
    assert len(calls) == 4
    expected_venv = [sys.executable, "-P", "-m", "venv", str(venv_dir)]
    if sys.platform == "win32":
        expected_venv.append("--copies")
    _assert_safe_call(calls[0][0], calls[0][1], expected_venv)
    _assert_safe_call(
        calls[1][0],
        calls[1][1],
        [str(python_path), "-P", "-m", "pip", "install", "--upgrade", "pip"],
    )
    _assert_safe_call(
        calls[2][0],
        calls[2][1],
        [str(python_path), "-P", "-m", "pip", "install", "--quiet", "checkov==3.4.6"],
    )
    assert calls[3][0] == [str(tool_path), "--version"]


def test_tool_commands_and_jmo_pip_subprocess_contracts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd, **kwargs):
        calls.append(([str(c) for c in cmd], kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    assert tool_commands._check_pip_package("jmo-security") is True
    cmd, kwargs = calls.pop()
    _assert_safe_call(
        cmd, kwargs, [sys.executable, "-P", "-m", "pip", "show", "jmo-security"]
    )

    calls.clear()
    monkeypatch.setattr(tool_commands, "_check_pip_package", lambda _pkg: True)
    rc = tool_commands.cmd_tools_uninstall(
        argparse.Namespace(all=False, dry_run=False, yes=True)
    )
    assert rc == 0 and len(calls) == 1
    _assert_safe_call(
        calls[0][0],
        calls[0][1],
        [sys.executable, "-P", "-m", "pip", "uninstall", "-y", "jmo-security"],
    )

    calls.clear()
    errors: list[str] = []
    tool_commands._uninstall_tools([("checkov", "pip")], errors)
    assert errors == [] and len(calls) == 1
    _assert_safe_call(
        calls[0][0],
        calls[0][1],
        [sys.executable, "-P", "-m", "pip", "uninstall", "-y", "checkov"],
    )

    calls.clear()
    monkeypatch.setattr(jmo, "stream_is_tty", lambda _stream: True)
    monkeypatch.delenv("JMO_NON_INTERACTIVE", raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "y")
    assert jmo._prompt_install_dependency("mcp_missing") is True
    assert len(calls) == 1
    _assert_safe_call(
        calls[0][0],
        calls[0][1],
        [sys.executable, "-P", "-m", "pip", "install", "mcp[cli]>=2.2.0"],
    )


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["python", "-P", "-m", "pip", "install", "bandit"], "python -m pip install"),
        (["python", "-Pmpip", "install", "bandit"], "python -m pip install"),
        (
            [
                "python3",
                "--check-hash-based-pycs=always",
                "-I",
                "-OO",
                "-W",
                "ignore",
                "-X",
                "utf8",
                "-m",
                "pip",
                "install",
            ],
            "python -m pip install",
        ),
        (
            ["python", "--check-hash-based-pycs", "always", "-Pm", "pip", "install"],
            "python -m pip install",
        ),
        (["python", "-Pc", "import pip"], None),
        (["python", "-P", "-m", "pip", "show", "jmo-security"], None),
        (["python", "--", "-m", "pip", "install", "x"], None),
    ],
)
def test_installer_argv_match_handles_python_flags(
    argv: list[str], expected: str | None
) -> None:
    assert installer_argv_match(argv) == expected
