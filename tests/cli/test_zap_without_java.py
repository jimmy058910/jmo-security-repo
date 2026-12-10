"""An installed zap that cannot run because Java is missing says so.

ZAP as `jmo tools install` lays it out has no version file, so the tool check
reads its version by running its launcher, which needs Java. Without Java the
probe reads no version, and the check used to stop there: it said that zap
"did not report a version", advised a reinstall that cannot help, left
`missing_deps` empty, and so the wizard's re-check counted zap in no "need
attention" and `--install-deps` installed no Java. Now the branch for a tool
with no version looks up the commands the tool needs, as `_verify_execution`
does, and names the one it cannot find.

The host's Java is never seen here: each test sets PATH to an empty folder of
its own and points the home at its temporary folder, and the version probe is
replaced, so no process is started. Where a test decides whether Java is found,
it answers for `tool_exists` and `_find_binary` by name.
"""

from __future__ import annotations

import os
import re
import shlex
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.cli import tool_manager
from scripts.cli.tool_manager import ToolManager
from scripts.cli.wizard_flows.tool_checker import check_tools_for_matrix

_COLOUR = re.compile(r"\x1b\[[0-9;]*m")

TODAYS_WARNING = (
    "zap is installed but did not report a version; it may not run. "
    "Try: jmo tools install zap --force"
)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty home, and a PATH of one empty folder, `tmp_path / "path"`."""
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    path_dir = tmp_path / "path"
    path_dir.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home_dir))
    monkeypatch.setenv("PATH", str(path_dir))
    return home_dir


def _manager(
    monkeypatch: pytest.MonkeyPatch, versions: dict[str, str] | None = None
) -> ToolManager:
    """A real ToolManager whose version probe runs nothing: zap reports no
    version, and each tool in `versions` reports the one given."""
    manager = ToolManager()
    known = dict(versions or {})

    def probe(tool_name: str, binary_path: str) -> tuple[str | None, str | None]:
        return known.get(tool_name), None

    monkeypatch.setattr(manager, "_get_tool_version", probe)
    return manager


def _answer(
    monkeypatch: pytest.MonkeyPatch,
    manager: ToolManager,
    exists: dict[str, object],
    found: dict[str, str | None],
) -> None:
    """`tool_exists` and the manager's `_find_binary` answer for the names
    given (an exception given is raised) and ask the real lookup for any other."""
    real_exists = tool_manager.tool_exists
    real_find = manager._find_binary

    def tool_exists(name: str, warn: bool = True) -> bool:
        if name in exists:
            answer = exists[name]
            if isinstance(answer, BaseException):
                raise answer
            return bool(answer)
        return real_exists(name, warn=warn)

    def find_binary(name: str) -> str | None:
        if name in found:
            return found[name]
        return real_find(name)

    monkeypatch.setattr(tool_manager, "tool_exists", tool_exists)
    monkeypatch.setattr(manager, "_find_binary", find_binary)


_ZAP = {"zap.sh": "/stand-in/zap/zap.sh", "zap.bat": "/stand-in/zap/zap.bat"}
_NUCLEI = {"nuclei": "/stand-in/bin/nuclei"}


def _zap_without_java(monkeypatch, manager: ToolManager) -> None:
    """zap's launcher is found, and Java by neither lookup."""
    _answer(monkeypatch, manager, {"java": False}, {**_ZAP, **_NUCLEI, "java": None})


def _zap_with_java_found_by_find_binary(monkeypatch, manager: ToolManager) -> None:
    """zap's launcher is found; Java only by `_find_binary`, as one in
    ~/.local/bin or /usr/local/bin is."""
    _answer(
        monkeypatch,
        manager,
        {"java": False},
        {**_ZAP, **_NUCLEI, "java": "/stand-in/local/bin/java"},
    )


def _nuclei_version() -> str:
    """The version versions.yaml pins, so nuclei never reads as outdated."""
    info = ToolManager().registry.get_tool("nuclei")
    assert info is not None and info.version, "versions.yaml no longer pins nuclei"
    return info.version


# ---------------------------------------------------------------------------
# The check of one tool
# ---------------------------------------------------------------------------


def test_an_installed_zap_without_java_is_missing_java(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _manager(monkeypatch)
    _zap_without_java(monkeypatch, manager)

    status = manager.check_tool("zap")

    assert status.installed is True
    assert status.execution_ready is False
    assert status.status_text == "NOT READY"
    assert status.missing_deps == ["java"]
    assert status.execution_warning == "Missing: java"


def test_java_found_by_find_binary_alone_keeps_the_version_warning(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Java is found, so it is not what is wrong: the check must not blame it,
    and must look where `_find_binary` looks, not only on PATH."""
    manager = _manager(monkeypatch)
    _zap_with_java_found_by_find_binary(monkeypatch, manager)

    status = manager.check_tool("zap")

    assert status.execution_ready is False
    assert status.missing_deps == []
    assert status.execution_warning == TODAYS_WARNING


def _stand_in_zap(home: Path) -> None:
    """ZAP laid out as `jmo tools install` leaves it: launchers and a jar, and
    no version file."""
    zap = home / ".jmo" / "bin" / "zap"
    zap.mkdir(parents=True)
    (zap / "zap.sh").write_bytes(b"#!/bin/sh\n")
    (zap / "zap.bat").write_bytes(b"@echo off\r\n")
    (zap / "zap-2.17.0.jar").write_bytes(b"")


@pytest.mark.skipif(
    Path("/usr/local/bin/java").exists(),
    reason="_find_binary also looks at /usr/local/bin/java, which this host has",
)
def test_the_real_lookup_on_a_stand_in_zap_finds_no_java(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stand_in_zap(home)
    manager = _manager(monkeypatch)

    status = manager.check_tool("zap")

    assert status.installed is True
    assert status.missing_deps == ["java"]
    assert status.execution_warning == "Missing: java"


def test_the_real_lookup_finds_a_java_on_path_and_runs_none(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A `java` in the PATH folder is found by looking, not by running it: the
    stand-in leaves a marker if it is ever started."""
    _stand_in_zap(home)
    marker = tmp_path / "java-was-run"
    path_dir = Path(os.environ["PATH"])
    if sys.platform == "win32":
        (path_dir / "java.exe").write_bytes(b"")
    else:
        java = path_dir / "java"
        # Shell built-ins only: PATH holds this folder alone.
        java.write_bytes(
            (
                "#!/bin/sh\n"
                f"echo ran > {shlex.quote(str(marker))}\n"
                "echo 'openjdk version \"17.0.2\"'\n"
                "exit 0\n"
            ).encode()
        )
        java.chmod(0o755)
    manager = _manager(monkeypatch)

    status = manager.check_tool("zap")

    assert not marker.exists(), "the check ran java to decide"
    assert status.installed is True
    assert status.missing_deps == []
    assert status.execution_warning == TODAYS_WARNING


def test_a_lookup_that_raises_leaves_the_version_warning(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Raised on purpose: what the check does with an OSError from the lookup."""
    manager = _manager(monkeypatch)
    _answer(
        monkeypatch,
        manager,
        {"java": PermissionError(13, "Permission denied")},
        {**_ZAP, "java": None},
    )

    status = manager.check_tool("zap")

    assert status.execution_ready is False
    assert status.missing_deps == []
    assert status.execution_warning == TODAYS_WARNING


def test_yara_x_with_no_version_keeps_its_version_warning(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No rules under the home either: the rules' warning, which
    `_verify_execution` would give, is not this branch's."""
    manager = _manager(monkeypatch)
    _answer(monkeypatch, manager, {}, {"yara-x": "/stand-in/yara_x.so"})

    status = manager.check_tool("yara-x")

    assert status.execution_ready is False
    assert status.missing_deps == []
    assert status.execution_warning == (
        "yara-x is installed but did not report a version; it may not run. "
        "Try: jmo tools install yara-x --force"
    )


def test_verify_execution_answers_as_before(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    without = _manager(monkeypatch)
    _zap_without_java(monkeypatch, without)
    assert without._verify_execution("zap") == (False, "Missing: java", ["java"])

    with_java = _manager(monkeypatch)
    _zap_with_java_found_by_find_binary(monkeypatch, with_java)
    assert with_java._verify_execution("zap") == (True, None, [])


# ---------------------------------------------------------------------------
# The summary the wizard's re-check prints
# ---------------------------------------------------------------------------


def test_the_summary_counts_a_zap_without_java_as_needing_attention(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _manager(monkeypatch, {"nuclei": _nuclei_version()})
    _zap_without_java(monkeypatch, manager)

    summary = manager.get_tool_summary(["zap", "nuclei"])

    assert summary.missing_dependency == ["zap"]
    assert summary.version_issues == []
    assert summary.execution_ready == 1
    assert summary.format_status_line() == "1/2 tools ready (1 need attention)"


def test_the_summary_still_counts_a_zap_with_java_in_no_list(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Java found, zap still reads no version: as before, in no list."""
    manager = _manager(monkeypatch, {"nuclei": _nuclei_version()})
    _zap_with_java_found_by_find_binary(monkeypatch, manager)

    summary = manager.get_tool_summary(["zap", "nuclei"])

    assert summary.missing_dependency == []
    assert summary.execution_ready == 1
    assert summary.format_status_line() == "1/2 tools ready (0 need attention)"


# ---------------------------------------------------------------------------
# The wizard's pre-flight, with nothing installed for real
# ---------------------------------------------------------------------------


@pytest.fixture
def stand_ins(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """`ToolInstaller` installs nothing and reports success for each tool;
    `install_dependency` records its dependency. Asking anything fails."""
    made = SimpleNamespace(installs=[], deps=[])

    class Installer:
        def install_tools_parallel(self, tools: list[str], **kwargs):
            made.installs.append(list(tools))
            return SimpleNamespace(
                results=[
                    SimpleNamespace(
                        tool_name=name, success=True, method="binary", message=""
                    )
                    for name in tools
                ]
            )

    def install_dependency(dep_name: str, platform: str, console=None):
        made.deps.append(dep_name)
        return True, "installed by the stand-in"

    def ask(prompt: str = "") -> str:
        pytest.fail(f"asked with nobody to answer: {prompt!r}")

    monkeypatch.setattr("scripts.cli.tool_installer.ToolInstaller", Installer)
    monkeypatch.setattr(
        "scripts.cli.tool_installer.install_dependency", install_dependency
    )
    monkeypatch.setattr("builtins.input", ask)
    return made


def _preflight(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    run: Callable[[ToolManager], object],
) -> list[str]:
    manager = _manager(monkeypatch, {"nuclei": _nuclei_version()})
    _zap_without_java(monkeypatch, manager)
    run(manager)
    captured = capsys.readouterr()
    return _COLOUR.sub("", captured.out + "\n" + captured.err).splitlines()


def test_the_preflight_installs_java_for_an_installed_zap_with_install_deps(
    home: Path,
    stand_ins: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lines = _preflight(
        monkeypatch,
        capsys,
        lambda manager: check_tools_for_matrix(
            yes=True,
            auto_fix=True,
            install_deps=True,
            tools=["zap", "nuclei"],
            manager=manager,
        ),
    )

    assert not [line for line in lines if "Tool check failed" in line]
    assert "  [!] zap: Missing: java" in lines
    assert stand_ins.deps == ["java"]


def test_the_preflight_without_install_deps_says_so_and_counts_zap(
    home: Path,
    stand_ins: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lines = _preflight(
        monkeypatch,
        capsys,
        lambda manager: check_tools_for_matrix(
            yes=True, auto_fix=True, tools=["zap", "nuclei"], manager=manager
        ),
    )
    text = "\n".join(lines)

    assert "Tool check failed" not in text
    assert "  [!] zap: Missing: java" in lines
    assert stand_ins.deps == []
    assert "Not installing these dependencies (no --install-deps)" in text
    assert "1/2 tools ready (1 need attention)" in text
