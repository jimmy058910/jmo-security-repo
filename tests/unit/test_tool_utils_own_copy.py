"""JMo runs its own copy of a tool it installed, before one on PATH (#1863).

`find_tool` asked PATH before ~/.jmo/bin. With ShellCheck 0.9.0 on PATH, `jmo
tools install --force shellcheck` put the pinned 0.11.0 in ~/.jmo/bin, asked the
0.9.0 for its version and exited 1; `jmo tools check` reported the 0.9.0, and a
scan ran it and lost a finding (measured). Scans and `jmo tools` now share one
order, and an install is judged by the copy it made.

So an install that fails has to leave the program there as it was. Each test has a home
of its own: patching only `shutil.which` would find a developer's real tools.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import stat
import subprocess
import tarfile
import zipfile
from collections.abc import Callable
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from scripts.cli import jmo, tool_commands
from scripts.cli.installers.models import InstallProgress, InstallResult
from scripts.cli.scan_jobs import tool_loop
from scripts.cli.tool_installer import ToolInstaller, print_install_progress
from scripts.cli.tool_manager import ToolManager
from scripts.core import tool_utils
from scripts.core.install_config import (
    BINARY_URLS,
    EXTRACT_APP_URLS,
    PINNED_SHA256,
)
from scripts.core.tool_descriptors import DESCRIPTORS, ScanContext, zap_java
from scripts.core.tool_registry import ToolRegistry
from tests.conftest import needs_permissions, path_mode, skip_on_windows, unix_only
from tests.unit.test_zizmor_wiring import _link_directory

Patch, Capsys = pytest.MonkeyPatch, pytest.CaptureFixture[str]


@pytest.fixture
def jmo_bin(tmp_path: Path, monkeypatch: Patch) -> Path:
    """An empty ~/.jmo/bin on Linux or macOS, and nothing on PATH or in the
    folders of this machine that `_find_binary` looks in after it."""
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    exists = Path.exists
    monkeypatch.setattr(
        Path,
        "exists",
        lambda self, **kw: (
            not self.as_posix().startswith(("/usr/", "/opt/")) and exists(self, **kw)
        ),
    )
    monkeypatch.setattr(tool_utils, "_is_windows", lambda: False)
    monkeypatch.setattr(tool_utils.shutil, "which", lambda _name: None)
    folder = home / ".jmo" / "bin"
    folder.mkdir(parents=True)
    return folder


@pytest.fixture
def on_path(jmo_bin: Path, tmp_path: Path, monkeypatch: Patch) -> Path:
    """The folder PATH finds every program in, asked for or not."""
    folder = tmp_path / "on-path"
    folder.mkdir()
    monkeypatch.setattr(tool_utils.shutil, "which", lambda name: str(folder / name))
    return folder


def _put(path: Path, mode: int = 0o755, content: bytes = b"#!/bin/sh\n") -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)
    return str(path)


def _both(name: str) -> str | None:
    """What a scan runs, once `jmo tools` is seen to name the same file."""
    found = tool_utils.find_tool(name)
    assert ToolManager()._find_binary(name) == found
    return found


@pytest.mark.parametrize("tool", sorted(BINARY_URLS))
def test_jmo_s_own_copy_wins_over_the_one_on_path(
    jmo_bin: Path, on_path: Path, tool: str
) -> None:
    own = _put(jmo_bin / tool)

    assert _both(tool) == own


@pytest.mark.parametrize("name", ["zap.sh", "zap.bat", "zap"])
@pytest.mark.parametrize(
    ("windows", "launcher"), [(False, "zap.sh"), (True, "zap.bat")]
)
def test_zap_in_its_folder_wins_with_this_platform_s_launcher(
    jmo_bin, on_path, monkeypatch, name, windows, launcher
):
    monkeypatch.setattr(tool_utils, "_is_windows", lambda: windows)
    for each in ("zap", "zap.sh", "zap.bat", "zap.cmd", "zap.exe"):
        _put(jmo_bin / "zap" / each)

    assert _both(name) == str(jmo_bin / "zap" / launcher)


@pytest.mark.parametrize("windows", [False, True])
def test_a_name_with_exe_is_the_tool_itself(
    jmo_bin: Path, on_path: Path, monkeypatch: Patch, tmp_path: Path, windows: bool
) -> None:
    monkeypatch.setattr(tool_utils, "_is_windows", lambda: windows)
    venv = tmp_path / "venv" / "checkov"
    monkeypatch.setattr(
        tool_utils,
        "get_isolated_tool_path",
        lambda name: venv if name == "checkov" else None,
    )
    own = _put(jmo_bin / ("trivy.exe" if windows else "trivy"))
    _put(jmo_bin / ("checkov.exe" if windows else "checkov"))  # the venv comes first

    assert _both("trivy.exe") == _both("trivy") == own
    assert _both("checkov.exe") == _both("checkov") == str(venv)
    # Any other program is looked for by the name it was given.
    assert _both("java.exe") == str(on_path / "java.exe")


def test_an_extracted_app_is_looked_for_by_its_own_names_only(
    jmo_bin: Path, on_path: Path, monkeypatch: Patch
) -> None:
    monkeypatch.setitem(EXTRACT_APP_URLS, "new", "https://example.invalid/new.zip")
    own = _put(jmo_bin / "new" / "new.sh")
    _put(jmo_bin / "zap" / "zap.sh")

    assert tool_utils.find_tool("new") == tool_utils.find_tool("new.sh") == own
    for name in ("zap.bat.sh", "zap.sh.bat", "zap.py"):
        assert _both(name) == str(on_path / name)


@pytest.mark.parametrize("name", ["java", "docker", "curl", "kubectl", "sudo"])
def test_any_other_program_is_still_taken_from_path(
    jmo_bin: Path, on_path: Path, monkeypatch: Patch, name: str
) -> None:
    planted = _put(jmo_bin / name)

    assert _both(name) == str(on_path / name)

    monkeypatch.setattr(tool_utils.shutil, "which", lambda _name: None)
    assert _both(name) == planted


def test_an_absolute_path_is_returned_as_given(
    jmo_bin: Path, tmp_path: Path, monkeypatch: Patch
) -> None:
    _put(jmo_bin / "opa")
    chosen = _put(tmp_path / "elsewhere" / "opa")
    monkeypatch.setattr(tool_utils.shutil, "which", lambda name: name)  # as it does

    assert tool_utils.find_tool(chosen) == chosen


# Not on Windows: JMo cannot ask it whether a file may be run. `os.access` reads the
# file's attributes there, not its access rules (docs/KNOWN_LIMITATIONS.md).
@skip_on_windows
def test_a_file_that_cannot_be_run_does_not_hide_the_one_on_path(
    jmo_bin: Path, on_path: Path, monkeypatch: Patch
) -> None:
    broken = _put(jmo_bin / "trivy", mode=0o644)

    assert _both("trivy") == str(on_path / "trivy")

    # Alone, it is still found: `jmo tools check` then says that it cannot be
    # run, and not that trivy is not installed.
    monkeypatch.setattr(tool_utils.shutil, "which", lambda _name: None)
    assert _both("trivy") == broken


@unix_only
def test_a_link_that_leads_nowhere_does_not_hide_the_one_on_path(
    jmo_bin: Path, on_path: Path
) -> None:
    (jmo_bin / "trivy").symlink_to(jmo_bin / "gone")

    assert _both("trivy") == str(on_path / "trivy")


@needs_permissions
def test_a_bin_folder_that_cannot_be_searched_leaves_path(
    jmo_bin: Path, on_path: Path
) -> None:
    """`Path.is_file` raises here on Python 3.12 and 3.13, which would end a
    scan that has a working trivy on PATH."""
    _put(jmo_bin / "trivy")

    with path_mode(jmo_bin, 0o000):
        found = tool_utils.find_tool("trivy")

    assert found == str(on_path / "trivy")


@pytest.mark.parametrize("suffix", ["", ".exe", ".cmd", ".bat"])
@pytest.mark.parametrize("folder", ["", "trivy"])
def test_its_own_copy_wins_by_each_suffix_and_in_a_folder_of_its_own(
    jmo_bin: Path, on_path: Path, monkeypatch: Patch, folder: str, suffix: str
) -> None:
    monkeypatch.setattr(tool_utils, "_is_windows", lambda: bool(suffix))
    own = _put(jmo_bin / folder / f"trivy{suffix}")

    assert _both("trivy") == own


def test_windows_prefers_the_exe_and_cannot_run_a_bare_name(
    jmo_bin: Path, on_path: Path, monkeypatch: Patch
) -> None:
    monkeypatch.setattr(tool_utils, "_is_windows", lambda: True)
    _put(jmo_bin / "trivy")

    assert _both("trivy") == str(on_path / "trivy")

    for suffix in (".bat", ".cmd", ".exe"):
        own = _put(jmo_bin / f"trivy{suffix}")
        assert _both("trivy") == own


# --- With a relative HOME ---------------------------------------------------


@pytest.fixture
def relative_home(jmo_bin: Path, tmp_path: Path, monkeypatch: Patch) -> Path:
    """`HOME=home jmo ...`, started in the folder that home is in."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: Path("home")))
    return jmo_bin


@pytest.mark.parametrize("tool", ["hadolint", "trivy", "shellcheck"])
def test_a_scan_runs_the_copy_that_was_found_from_every_folder(
    relative_home: Path, on_path: Path, tmp_path: Path, monkeypatch: Patch, tool: str
) -> None:
    """hadolint and trivy start in the repository, where a relative path is a file
    of the repository, or none: a scan ran another program than the one checked."""
    own = _put(relative_home / tool)
    repo = tmp_path / "repo"
    _put(repo / "home" / ".jmo" / "bin" / tool)

    assert _both(tool) == own
    binary = tool_loop._resolve(DESCRIPTORS[tool], tool_utils.find_tool)
    context = ScanContext(tool, "repo", repo, tmp_path, binary or "", files=("a",))
    [invocation] = DESCRIPTORS[tool].invocations["repo"](context)

    assert (invocation.cwd == repo) == (tool != "shellcheck")
    monkeypatch.chdir(repo)
    assert invocation.command[0] == own
    assert Path(invocation.command[0]).samefile(own)


def test_a_file_that_only_the_last_steps_find_has_an_absolute_path_too(
    relative_home: Path,
) -> None:
    baseline = _put(relative_home / "zap" / "zap-baseline.py")

    assert tool_utils.find_tool("zap-baseline.py") == baseline


def test_an_install_puts_the_program_where_the_lookup_finds_it(
    relative_home: Path, installer: ToolInstaller, tmp_path: Path
) -> None:
    _answer(installer, {NEW: _pin("opengrep")})

    result = installer.install_tool("opengrep", force=True)

    own = relative_home / "opengrep"
    assert result.message == f"Installed binary to {own}"
    assert result.warning and "does not use the copy" not in result.warning
    assert _both("opengrep") == str(own)
    given = ToolInstaller(install_dir=Path("given"))
    assert given.install_dir == tmp_path / "given"


# `..` after a link is the parent of the folder that the link leads to. Windows takes
# `..` out by itself, before it follows a link, so there the two readings are one.


def _past_a_link(tmp_path: Path, monkeypatch: Patch, relative: bool) -> Path:
    """HOME is `link/../home`, which names `real/home`. Read without `link/..` it
    would be the `home` of the other tests, beside the link. Gives ~/.jmo/bin in
    `real/home`."""
    (tmp_path / "real" / "inner").mkdir(parents=True)
    (tmp_path / "link").symlink_to(tmp_path / "real" / "inner")
    monkeypatch.chdir(tmp_path)
    home = (Path() if relative else tmp_path) / "link" / ".." / "home"
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    return tmp_path / "real" / "home" / ".jmo" / "bin"


@unix_only
@pytest.mark.parametrize("relative", [False, True])
def test_a_home_past_a_link_is_the_folder_that_its_path_names(
    jmo_bin: Path, on_path: Path, tmp_path: Path, monkeypatch: Patch, relative: bool
) -> None:
    own = _put(_past_a_link(tmp_path, monkeypatch, relative) / "trivy")
    other = _put(jmo_bin / "trivy")

    found = _both("trivy")

    assert found == tool_utils._own_copy("trivy")
    monkeypatch.chdir(tmp_path / "real")
    assert Path(found or "").samefile(own) and not Path(found or "").samefile(other)
    # Nothing but the working folder was added to it.
    assert found == str(tmp_path / "link" / ".." / "home" / ".jmo" / "bin" / "trivy")


@unix_only
@pytest.mark.parametrize("relative", [False, True])
@pytest.mark.parametrize("given", [False, True])
@pytest.mark.parametrize("tool", ["opengrep", "zap"])
def test_an_install_past_a_link_touches_nothing_in_the_other_folder(
    installer, jmo_bin, tmp_path, monkeypatch, tool, given, relative
):
    """It replaced a program there, and ZAP's install removed a folder there."""
    program = "zap/zap.sh" if tool == "zap" else tool
    named = _past_a_link(tmp_path, monkeypatch, relative)
    for folder in (jmo_bin, named):
        _put_old(folder / program)
    _put_old(jmo_bin / "zap" / "theirs")
    before = {path: _state(path) for path in jmo_bin.rglob("*") if path.is_file()}
    folder = Path.home() / ".jmo" / "bin" if given else None
    made = ToolInstaller(install_dir=folder)
    made.platform, made._download = "linux", installer._download
    _answer(made, {NEW: _pin(tool)})

    result = made.install_tool(tool, force=True)

    assert result.success, result.message
    assert (named / program).read_bytes() == NEW
    assert before == {p: _state(p) for p in jmo_bin.rglob("*") if p.is_file()}
    said = tmp_path / "link" / ".." / "home" / ".jmo" / "bin" / tool
    assert result.message.endswith(f" to {said}")


# --- An install is judged by the copy it made -------------------------------

NEW = b"#!/bin/sh\n# the download\n"
OLD = b"#!/bin/sh\n# there before\n"


def _pin(tool: str) -> str:
    return ToolRegistry().get_tool(tool).version


@pytest.fixture
def installer(jmo_bin: Path, monkeypatch: Patch) -> ToolInstaller:
    """An installer with a real manager, served opengrep and ZAP, which nothing
    checks, and a ShellCheck archive that its pin accepts. No program is started:
    `_answer` says which version each file reports."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tar:
        info = tarfile.TarInfo(f"shellcheck-v{_pin('shellcheck')}/shellcheck")
        info.size, info.mode = len(NEW), 0o755
        tar.addfile(info, io.BytesIO(NEW))
    archive = buf.getvalue()
    name = f"shellcheck-v{_pin('shellcheck')}.linux.x86_64.tar.xz"
    monkeypatch.setitem(
        PINNED_SHA256["shellcheck"], name, hashlib.sha256(archive).hexdigest()
    )
    with zipfile.ZipFile(zap := io.BytesIO(), "w") as app:
        app.writestr("ZAP/zap.sh", NEW)
        app.writestr(f"ZAP/zap-{_pin('zap')}.jar", b"")
    served = {name: archive, "opengrep_linux_x86": NEW}
    served[f"ZAP_{_pin('zap')}_Crossplatform.zip"] = zap.getvalue()
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    made = ToolInstaller()
    made.platform = "linux"

    def download(url: str, out: Path, timeout: int = 0) -> subprocess.CompletedProcess:
        out.write_bytes(served[url.rsplit("/", 1)[1]])
        return subprocess.CompletedProcess([url], 0, "", "")

    monkeypatch.setattr(made, "_download", download)
    return made


def _answer(installer: ToolInstaller, versions: dict[bytes, str]) -> None:
    """The version probe answers by the content of the file it is asked about."""
    installer.manager._get_tool_version = lambda _tool, path: (  # type: ignore[method-assign]
        versions[Path(path).read_bytes()],
        None,
    )


def _printed(result: InstallResult, capsys: Capsys) -> str:
    """What `jmo tools install` prints for this result."""
    progress = InstallProgress(total=1)
    progress.add_result(result)
    print_install_progress(progress)
    return capsys.readouterr().out


def _state(path: Path) -> tuple[bytes, int]:
    return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)


def _put_old(path: Path, mode: int = 0o755) -> tuple[bytes, int]:
    _put(path, mode, OLD)
    return _state(path)


def test_a_forced_install_is_judged_by_jmo_s_copy_not_an_older_one_on_path(
    installer: ToolInstaller, jmo_bin: Path, on_path: Path
) -> None:
    pin = _pin("shellcheck")
    before = _put_old(on_path / "shellcheck")
    _answer(installer, {NEW: pin, OLD: "0.9.0"})
    assert installer.manager.check_tool("shellcheck").is_outdated  # and remembered

    result = installer.install_tool("shellcheck", force=True)

    assert result.success, result.message
    assert result.version_installed == pin
    status = installer.manager.check_tool("shellcheck")
    assert status.binary_path == str(jmo_bin / "shellcheck")
    assert status.installed_version == pin
    assert not status.is_outdated
    # The older copy is someone else's: preferred over, never touched.
    assert _state(on_path / "shellcheck") == before


@pytest.mark.parametrize(
    "install",
    [
        pytest.param(lambda i: i.install_tool("opengrep", force=True), id="forced"),
        pytest.param(lambda i: i.install_tool("opengrep"), id="wizard-and-scan"),
        pytest.param(lambda i: i.install_tools(["opengrep"]), id="sequential"),
        pytest.param(
            lambda i: i.install_tools_parallel(["opengrep"], show_progress=False),
            id="bare",
        ),
    ],
)
def test_a_download_of_another_version_is_never_what_jmo_runs(
    installer: ToolInstaller, jmo_bin: Path, install: Callable
) -> None:
    """The version is compared after every install, forced or not, and the copy
    that failed was left in ~/.jmo/bin: a scan said it went on without opengrep
    and then ran it, and the next install found it "already installed"."""
    _answer(installer, {NEW: "0.0.1"})

    result = install(installer)
    result = getattr(result, "results", [result])[0]

    assert not result.success
    assert list(jmo_bin.iterdir()) == []
    assert _both("opengrep") is None
    assert not installer.manager.check_tool("opengrep").installed
    assert result.version_mismatch
    assert f"reports 0.0.1, versions.yaml pins {_pin('opengrep')}" in result.message
    assert "Nothing was installed" in result.message


@pytest.mark.parametrize("stopped", [False, True])
@pytest.mark.parametrize(
    ("mode", "linked"),
    [(0o755, False), (0o644, False), pytest.param(0o755, True, marks=unix_only)],
)
def test_a_refused_version_or_ctrl_c_leaves_the_copy_there_before(
    installer, jmo_bin, tmp_path, mode, linked, stopped
):
    own = jmo_bin / "opengrep"
    before = _put_old(tmp_path / "theirs" if linked else own, mode)
    if linked:
        own.symlink_to(tmp_path / "theirs")
    if stopped:
        installer.manager._get_tool_version = MagicMock(side_effect=KeyboardInterrupt)
        with pytest.raises(KeyboardInterrupt):
            installer.install_tool("opengrep", force=True)
    _answer(installer, {NEW: "0.0.1", OLD: "1.0.0"})
    if not stopped:
        assert not installer.install_tool("opengrep", force=True).success

    assert _state(own) == before
    assert own.is_symlink() == linked
    assert list(jmo_bin.iterdir()) == [own]
    assert _both("opengrep") == str(own)
    assert installer.manager.check_tool("opengrep").installed_version == "1.0.0"


def test_a_scan_whose_own_install_fails_does_not_run_the_tool(
    installer: ToolInstaller, monkeypatch: Patch, capsys: Capsys
) -> None:
    _answer(installer, {NEW: "0.0.1"})
    monkeypatch.setattr("scripts.cli.tool_installer.ToolInstaller", lambda: installer)
    args = argparse.Namespace(human_logs=True, log_level="INFO")

    missing = jmo._install_missing_tools(args, installer.manager, ["opengrep"], [])

    assert missing == ["opengrep"]
    assert tool_loop._resolve(DESCRIPTORS["opengrep"], tool_utils.find_tool) is None
    said = " ".join(capsys.readouterr().err.split())
    assert "Nothing was installed. The scan goes on without it." in said


def test_the_tool_s_name_never_holds_an_unfinished_or_unchecked_file(
    installer: ToolInstaller, jmo_bin: Path, monkeypatch: Patch
) -> None:
    """Whenever the install is stopped, JMo runs a whole file: the one before
    until the new one is finished and its version read, then the new one."""
    own = jmo_bin / "opengrep"
    before = _put_old(own)
    steps: list[str] = []

    def watch(what: str, real: Callable) -> Callable:
        def step(*args: object) -> object:
            assert _state(own) == before, f"changed before {what}"
            steps.append(what)
            return real(*args)

        return step

    probe = watch("probe", lambda _tool, _path: (_pin("opengrep"), None))
    monkeypatch.setattr(installer.manager, "_get_tool_version", probe)
    monkeypatch.setattr(Path, "chmod", watch("chmod", Path.chmod))
    monkeypatch.setattr(os, "replace", watch("replace", os.replace))

    result = installer.install_tool("opengrep", force=True)

    assert result.success, result.message
    assert steps == ["chmod", "probe", "replace"]
    assert own.read_bytes() == NEW


def test_a_copy_in_a_folder_of_its_own_is_replaced_there(
    installer: ToolInstaller, jmo_bin: Path
) -> None:
    own = jmo_bin / "opengrep" / "opengrep"
    _put_old(own)
    _answer(installer, {NEW: _pin("opengrep")})

    result = installer.install_tool("opengrep", force=True)

    assert result.success, result.message
    assert own.read_bytes() == NEW
    assert _both("opengrep") == str(own)


@pytest.mark.parametrize(
    ("windows", "in_the_way"),
    [
        (True, "a folder"),
        (True, "a link to a folder"),
        (True, "a junction to nothing"),
        (False, "a folder in the tool's folder"),
    ],
)
def test_an_install_fails_where_the_program_would_not_be_found(
    installer, jmo_bin, on_path, tmp_path, monkeypatch, windows, in_the_way
):
    """On Windows the program went into a folder named opengrep.exe, where no
    lookup reads it: the install succeeded, and scans ran an older one or none."""
    installer.platform = "windows" if windows else "linux"
    monkeypatch.setattr(tool_utils, "_is_windows", lambda: windows)
    monkeypatch.setattr(installer, "_download", MagicMock(side_effect=AssertionError))
    (theirs := tmp_path / "theirs").mkdir()
    place = jmo_bin / ("opengrep.exe" if windows else "opengrep")
    if in_the_way == "a link to a folder":
        _link_directory(place, theirs)
    elif in_the_way == "a junction to nothing":
        monkeypatch.setattr(Path, "is_junction", lambda self: self == place)
    else:
        place.mkdir()
    if not windows:
        place /= "opengrep"
        place.mkdir()
    there = sorted(jmo_bin.rglob("*"))

    result = installer.install_tool("opengrep", force=True)

    assert not result.success
    assert f"{place} is a folder, or a link to one" in result.message
    assert "Nothing was installed" in result.message
    assert sorted(jmo_bin.rglob("*")) == there
    assert list(theirs.iterdir()) == []
    assert _both("opengrep") == str(on_path / "opengrep")


@pytest.mark.parametrize(
    ("tool", "because"),
    [("opengrep", "a venv"), ("opengrep", "noexec"), ("zap", "noexec")],
)
def test_an_installed_copy_that_jmo_does_not_use_says_so(
    installer, jmo_bin, on_path, monkeypatch, capsys, tool, because
):
    used = _put(on_path / ("zap.sh" if tool == "zap" else tool), content=OLD)
    if because == "a venv":
        monkeypatch.setattr(tool_utils, "get_isolated_tool_path", lambda _n: Path(used))
    else:  # as access() answers there; nothing in it can be run for its version
        monkeypatch.setattr(tool_utils.os, "access", lambda *_a, **_kw: False)
    _answer(installer, {NEW: _pin(tool), OLD: _pin(tool)})

    result = installer.install_tool(tool, force=True)

    assert result.success, result.message
    assert result.message.endswith(f", but JMo runs {used}")
    printed = _printed(result, capsys)
    [warning] = [line for line in printed.splitlines() if "[WARN]" in line]
    assert "not verified: " in warning
    assert f"{jmo_bin / tool}: it runs {used}" in warning


@pytest.mark.parametrize("known", [True, False])
@pytest.mark.parametrize("tool", ["opengrep", "zap"])
def test_the_same_folder_spelled_in_two_ways_gets_no_warning(
    installer, jmo_bin, monkeypatch, tool, known
):
    """The paths were compared as text. With `bin/auxiliary/..` as the folder, the
    install said that JMo runs another copy, and it was the one just placed. When
    nothing can tell that the two are one file, it still says so."""
    (jmo_bin / "auxiliary").mkdir()
    installer.install_dir = jmo_bin / "auxiliary" / ".."
    _answer(installer, {NEW: _pin(tool)})
    if not known:
        no_answer = MagicMock(side_effect=PermissionError(13, "no answer"))
        monkeypatch.setattr(os.path, "samefile", no_answer)

    result = installer.install_tool(tool, force=True)

    used = jmo_bin / ("zap/zap.sh" if tool == "zap" else tool)
    assert result.success, result.message
    assert used.read_bytes() == NEW
    placed = installer.install_dir / tool
    other = "" if known else f", but JMo runs {used}"
    assert result.message.endswith(f" to {placed}{other}")
    unused = f"JMo does not use the copy it installed, {placed}: it runs {used}"
    assert result.warning and (unused in result.warning) == (not known)
    assert "not verified: " in result.warning
    assert "no answer" not in result.warning


def test_a_path_through_the_new_zap_s_folder_can_lead_to_another_zap(
    installer, jmo_bin, tmp_path, monkeypatch
):
    """`bin/zap/../../../../other` begins with `bin/zap` as text and is not in it.
    That was taken for the copy just placed, and nothing said that JMo runs another."""
    _put(tmp_path / "other" / "zap.sh", content=OLD)
    used = os.path.join(jmo_bin, "zap", "..", "..", "..", "..", "other", "zap.sh")
    monkeypatch.setattr(tool_utils.shutil, "which", lambda _name: used)
    monkeypatch.setattr(tool_utils.os, "access", lambda *_a, **_kw: False)  # noexec
    _answer(installer, {NEW: _pin("zap"), OLD: _pin("zap")})

    result = installer.install_tool("zap", force=True)

    assert result.success, result.message
    assert result.message.endswith(f", but JMo runs {used}")
    assert result.warning and f"{jmo_bin / 'zap'}: it runs {used}" in result.warning


@pytest.mark.parametrize("tool", ["opengrep", "zap"])
def test_a_link_to_the_new_program_is_the_new_copy_but_not_for_zap(
    installer, jmo_bin, on_path, monkeypatch, tool
):
    """A release binary is one file, by any name. ZAP's launcher is not ZAP: a scan
    on Windows runs the jar beside it, and here that is an earlier one."""
    name = "zap.sh" if tool == "zap" else tool
    placed, used = jmo_bin / tool, on_path / name
    earlier = _put(on_path / "zap-2.0.0.jar")

    def which(asked: str) -> str:
        new = placed / name if tool == "zap" else placed
        if asked == name and new.is_file() and not used.exists():
            used.hardlink_to(new)
        return str(on_path / asked)

    monkeypatch.setattr(tool_utils.shutil, "which", which)
    monkeypatch.setattr(tool_utils.os, "access", lambda *_a, **_kw: False)  # noexec
    _answer(installer, {NEW: _pin(tool)})

    result = installer.install_tool(tool, force=True)

    assert result.success, result.message
    assert used.read_bytes() == NEW
    assert tool_utils.find_tool(name) == str(used)
    assert result.warning and "not verified: " in result.warning
    unused = f"JMo does not use the copy it installed, {placed}: it runs {used}"
    assert (unused in result.warning) == (tool == "zap")
    assert earlier in zap_java(used)[0]


@pytest.mark.parametrize("fails", ["the lookup", "the remembered status"])
def test_an_install_is_a_success_when_jmo_cannot_tell_which_copy_it_will_run(
    installer, jmo_bin, monkeypatch, capsys, fails
):
    """The program is there by then. `Path.exists` can raise in the lookup, on
    Python 3.12 and 3.13, and the install was reported as failed: a scan said it
    went on without a tool that it then ran."""
    _answer(installer, {NEW: _pin("opengrep")})
    error = MagicMock(side_effect=PermissionError(13, "Permission denied"))
    if fails == "the lookup":
        monkeypatch.setattr(tool_utils, "get_isolated_tool_path", error)
    else:
        monkeypatch.setattr(installer.manager, "invalidate_status_cache", error)

    result = installer.install_tool("opengrep", force=True)

    assert result.success, result.message
    assert (jmo_bin / "opengrep").read_bytes() == NEW
    printed = _printed(result, capsys)
    assert "[OK] opengrep" in printed
    [warning] = [line for line in printed.splitlines() if "[WARN]" in line]
    assert "not verified: " in warning
    assert "could not tell which copy of opengrep it will run: [Errno 13]" in warning


@pytest.mark.parametrize(("fails", "on"), [("mkdir", Path), ("replace", os)])
def test_an_error_is_never_taken_for_a_method_that_does_not_apply(
    installer: ToolInstaller, tmp_path: Path, monkeypatch: Patch, fails: str, on: object
) -> None:
    """The words "not available" in a message told the two apart. An error before the
    download got them, and one after it can name a path that holds them: the install
    said that there was no method, without the error or the warning."""
    installer.install_dir = tmp_path / "not available"
    _answer(installer, {NEW: _pin("opengrep")})
    denied = PermissionError(13, "Permission denied", str(installer.install_dir))
    with monkeypatch.context() as patched:
        patched.setattr(on, fails, MagicMock(side_effect=denied))
        result = installer.install_tool("opengrep", force=True)

    assert not result.success
    assert result.message == f"Tried binary. Last error: {denied}"
    if fails == "replace":  # the program had run by then
        assert result.warning and "not verified" in result.warning

    result = installer.install_tool("opengrep", force=True, method="pip")
    assert result.message == "No installation methods available (tried: pip)"


@pytest.mark.parametrize("fails", ["the version", "os.replace"])
def test_a_failed_install_still_says_that_nothing_checked_the_download(
    installer: ToolInstaller, monkeypatch: Patch, capsys: Capsys, fails: str
) -> None:
    """The program has run by then, for its version."""
    _answer(installer, {NEW: "0.0.1" if fails == "the version" else _pin("opengrep")})
    if fails == "os.replace":
        monkeypatch.setattr(os, "replace", MagicMock(side_effect=OSError("no")))

    printed = _printed(installer.install_tool("opengrep", force=True), capsys)

    assert "[FAIL] opengrep" in printed
    assert "[WARN] not verified: opengrep publishes signatures" in printed


@unix_only
@pytest.mark.parametrize(
    ("command", "leads_to"),
    # `update` is only for a tool that is found, and it is found by its file.
    [
        ("install", "theirs/shellcheck"),
        ("update", "theirs/shellcheck"),
        ("install", "theirs"),
        ("install", "gone"),
    ],
)
def test_a_link_is_replaced_and_what_it_leads_to_is_not_touched(
    installer, jmo_bin, tmp_path, monkeypatch, command, leads_to
):
    """`~/.jmo/bin/shellcheck` can be a link to a program JMo did not install.
    It is older than the pin, so JMo offers to update it, and the update wrote
    the new version into that program's own file."""
    theirs, link = tmp_path / "theirs" / "shellcheck", jmo_bin / "shellcheck"
    before = _put_old(theirs, 0o775)  # writable, and not the mode an install sets
    link.symlink_to(tmp_path / leads_to)
    _answer(installer, {NEW: _pin("shellcheck"), OLD: "0.9.0"})

    if command == "update":
        monkeypatch.setattr(tool_commands, "ToolManager", lambda: installer.manager)
        monkeypatch.setattr(
            "scripts.cli.tool_installer.ToolInstaller", lambda: installer
        )
        args = argparse.Namespace(tools=["shellcheck"], critical_only=False, yes=True)
        assert tool_commands.cmd_tools_update(args) == 0
    else:
        assert installer.install_tool("shellcheck", force=True).success

    assert _state(theirs) == before
    assert list(theirs.parent.iterdir()) == [theirs]
    assert not (tmp_path / "gone").exists()
    assert not link.is_symlink()
    assert _state(link) == (NEW, 0o755)


def test_a_pip_install_that_is_not_forced_is_compared_with_the_pin_too(
    installer: ToolInstaller, on_path: Path, monkeypatch: Patch
) -> None:
    """`check_tool` had answered "not installed" before the install, and that
    answer was read again after it: no version, so nothing was compared."""
    _put_old(on_path / "ruff")
    manager = installer.manager
    _answer(installer, {OLD: "0.0.1"})
    monkeypatch.setattr(manager, "_find_binary", lambda _name: None)

    def pip(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        monkeypatch.setattr(manager, "_find_binary", lambda name: str(on_path / name))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("scripts.cli.tool_installer.subprocess.run", pip)

    result = installer.install_tool("ruff")

    assert result.version_installed == "0.0.1"
    assert not result.success
    assert "version mismatch after pip install" in result.message
