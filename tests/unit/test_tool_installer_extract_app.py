"""`ToolInstaller._install_extract_app`, the path that installs ZAP.

ZAP is a folder, `~/.jmo/bin/zap`. Its install removed the ZAP that was there and
then unpacked the new one, so an archive that did not unpack left none; an error
after that left the new one behind a failed install, which a scan then ran while it
said that it went on without it (#2004). Now the new ZAP is unpacked and looked at
beside the old one, and takes its place in two renames.

An install also ends by forgetting what the manager remembered. `jmo tools install`
first asks `check_tool` which tools are missing, and a ZAP just put on disk was still
"not installed" after its own install (measured 2026-10-21, the first `jmo tools
install` on a Debian host).

The download is a stand-in and each test has a home of its own. A program that is
started fails the test: an install of ZAP starts none of ZAP's. The manager's lookup is
JMo's own alone, without the folders of this machine that it asks after it, and without
what is on `PATH`.
"""

from __future__ import annotations

import argparse
import io
import os
import subprocess
import time
import zipfile
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli import jmo, tool_installer
from scripts.cli.installers.models import InstallResult
from scripts.cli.scan_jobs import tool_loop
from scripts.cli.tool_installer import ToolInstaller
from scripts.cli.tool_manager import ToolManager
from scripts.core import tool_utils
from scripts.core.install_config import EXTRACT_APP_URLS
from scripts.core.tool_descriptors import DESCRIPTORS
from scripts.core.tool_registry import ToolRegistry
from tests.conftest import IS_WINDOWS, needs_permissions, path_mode, unix_only
from tests.unit.test_zizmor_wiring import _link_directory

Patch = pytest.MonkeyPatch
Tree = dict[str, bytes | None]

PIN = ToolRegistry().get_tool("zap").version
JAR = f"zap-{PIN}.jar"
OLD: Tree = {"zap.sh": b"old", "zap-2.0.0.jar": b"old", "plugin": None}
NEW: Tree = {"zap.sh": b"new", "zap.bat": b"new", JAR: b"new"}
AGAIN = "`jmo tools install zap --force`"


def _zipped(*names: str) -> bytes:
    with zipfile.ZipFile(archive := io.BytesIO(), "w") as app:
        for name in names:
            app.writestr(f"ZAP_{PIN}/{name}", b"new")
    return archive.getvalue()


def _tree(folder: Path) -> Tree:
    """Everything in a folder: a file by its content, anything else by None."""
    return {
        p.relative_to(folder).as_posix(): p.read_bytes() if p.is_file() else None
        for p in folder.rglob("*")
    }


def _put(folder: Path, tree: Tree) -> None:
    folder.mkdir(parents=True)
    for name, content in tree.items():
        if content is None:
            (folder / name).mkdir()
        else:
            (folder / name).write_bytes(content)
            (folder / name).chmod(0o755)


class _Zap:
    """~/.jmo/bin of a test, and an installer that is served one archive."""

    def __init__(self, home: Path) -> None:
        self.bin = home / ".jmo" / "bin"
        self.place, self.earlier = self.bin / "zap", self.bin / ".jmo_earlier_zap"
        self.installer = ToolInstaller()
        self.installer.platform = "linux"
        self.serve(_zipped(*NEW))
        self.there_before = False

    def put_old(self) -> None:
        _put(self.place, OLD)
        self.there_before = True

    def names(self) -> list[str]:
        return sorted(p.name for p in self.bin.iterdir())

    def serve(self, archive: bytes | None, error: BaseException | None = None) -> None:
        """What the download gives: an archive, an error, or an HTTP error."""

        def download(url: str, out: Path, timeout: int = 0) -> object:
            if error:
                raise error
            if archive is None:
                return subprocess.CompletedProcess([url], 22, "", "curl: (22) 404")
            out.write_bytes(archive)
            return subprocess.CompletedProcess([url], 0, "", "")

        self.installer._download = download  # type: ignore[method-assign,assignment]

    def refuse_a_download(self) -> None:
        self.serve(None, pytest.fail.Exception("something was downloaded"))

    def install(self) -> InstallResult:
        return self.installer.install_tool("zap", force=True)

    def ending(self) -> str:
        """How the message ends when what was there before is there now."""
        if self.there_before:
            return f". The ZAP at {self.place} is version 2.0.0."
        return f". There is no ZAP at {self.place}."

    def no_version(self) -> str:
        return (
            f". There is a ZAP at {self.place}; its version cannot be read from the "
            "name of its jar."
        )

    def assert_as_before(self) -> None:
        """What was at the place is there, and no folder of the install is left."""
        assert self.names() == (["zap"] if self.there_before else [])
        if self.there_before:
            assert _tree(self.place) == OLD


def _only_jmo_s_own_lookup(monkeypatch: Patch, tmp_path: Path) -> None:
    """`ToolManager._find_binary` without /usr/local/bin, /opt/zaproxy and the like,
    where this machine can have a real ZAP, which a test would then start. It can have
    one on `PATH` too, whose files a lookup would read. So `shutil.which` finds nothing,
    and `PATH` is an empty folder for what does not ask it. The folder alone does not
    do: with a `:` in its own path it is two entries, and the first can hold a ZAP."""
    monkeypatch.setattr(tool_utils.shutil, "which", lambda _name: None)
    (tmp_path / "empty-path").mkdir()
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))
    monkeypatch.setattr(
        ToolManager, "_find_binary", lambda _self, name: tool_utils.find_tool(name)
    )


@pytest.fixture
def zap(tmp_path: Path, monkeypatch: Patch) -> _Zap:
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(tool_utils, "_is_windows", lambda: False)
    _only_jmo_s_own_lookup(monkeypatch, tmp_path)
    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda *a, **_kw: pytest.fail(f"a program was started: {a}"),
    )
    made = _Zap(home)
    made.bin.mkdir(parents=True)
    return made


@pytest.fixture(params=[True, False], ids=["an-earlier-zap", "no-zap"])
def before(zap: _Zap, request: pytest.FixtureRequest) -> _Zap:
    """`zap`, with a ZAP there before the install, and with none."""
    if request.param:
        zap.put_old()
    return zap


def _on_rename(monkeypatch: Patch, zap: _Zap, act: Callable) -> list[str]:
    """Each rename of an install, by what it is for, through `act(step, rename)`.
    Returns the steps, as they are tried."""
    real, steps = os.rename, []

    def rename(source: Path, target: Path) -> None:
        if target == zap.earlier:
            step = "aside"
        elif target == zap.place:
            step = "back" if source == zap.earlier else "in"
        else:
            step = "away" if source == zap.earlier else "unpacked"
        steps.append(step)
        act(step, lambda: real(source, target))

    monkeypatch.setattr(os, "rename", rename)
    return steps


def _failing(errors: dict[str, BaseException], done: bool = False) -> Callable:
    """An `act` that raises at a step, before the rename or when it is done."""

    def act(step: str, rename: Callable) -> None:
        if done or step not in errors:
            rename()
        if step in errors:
            raise errors[step]

    return act


def _denied() -> PermissionError:
    return PermissionError(13, "Permission denied")


def _unread() -> OSError:
    return OSError(5, "I/O error")


def _note_looks(monkeypatch: Patch, steps: list[str]) -> None:
    """Puts each look of an install among its steps."""
    real = tool_installer._standing_at

    def look(path: Path) -> str:
        steps.append(f"look at {path.name}")
        return real(path)

    monkeypatch.setattr(tool_installer, "_standing_at", look)


def _break_a_look(
    monkeypatch: Patch, path: Path, steps: list[str], after: str, error: BaseException
) -> None:
    """The first look at `path` ends with this error, once a step was tried or, for
    `after=""`, at once."""
    real, errors = os.lstat, [error]

    def lstat(asked: object, *args: object, **kwargs: object) -> object:
        if str(asked) == str(path) and errors and (not after or after in steps):
            raise errors.pop()
        return real(asked, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "lstat", lstat)


def test_the_lookup_of_these_tests_finds_no_zap_on_path(tmp_path, monkeypatch):
    """`PATH` leads to a ZAP here, as it can when the empty folder is two entries."""
    name = "zap.bat" if IS_WINDOWS else "zap.sh"
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
    theirs = str(tmp_path / "theirs")
    if os.pathsep in theirs:
        pytest.skip(f"PATH cannot name this folder: {theirs}")
    _put(tmp_path / "theirs", {name: b"theirs"})
    monkeypatch.setenv("PATH", theirs)
    assert tool_utils.find_tool(name), "nothing would be found without the helper"

    _only_jmo_s_own_lookup(monkeypatch, tmp_path)
    monkeypatch.setenv("PATH", theirs)

    assert ToolManager()._find_binary(name) is None


# --- The new ZAP is unpacked and looked at beside the old one ----------------


def test_a_first_install_is_seen_by_the_manager_that_remembered_none(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    _only_jmo_s_own_lookup(monkeypatch, tmp_path)
    install_dir = tmp_path / ".jmo" / "bin"
    installer = ToolInstaller(install_dir=install_dir)
    info = installer.registry.get_tool("zap")
    assert info is not None and info.version

    # The pre-install question `jmo tools install` asks, memoised.
    with patch.object(ToolManager, "_find_binary", return_value=None):
        assert installer.manager.check_tool("zap").installed is False

    def fake_run(cmd, **kwargs):
        assert cmd[0] == "curl", f"the install started a program: {cmd}"
        with zipfile.ZipFile(cmd[cmd.index("-o") + 1], "w") as archive:
            for name in ("zap.sh", "zap.bat", f"zap-{info.version}.jar"):
                archive.writestr(f"ZAP_{info.version}/{name}", "")
        return MagicMock(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(
        installer,
        "_get_download_command",
        lambda url, out: ["curl", "-fsSL", "-o", str(out), url],
    )
    with patch("subprocess.run", side_effect=fake_run):
        result = installer._install_extract_app("zap", info, time.time())

    assert result.success, result.message
    assert result.version_installed == info.version
    assert (install_dir / "zap" / "zap.sh").is_file()
    probe = MagicMock(returncode=0, stdout=f"{info.version}\n", stderr="")
    with patch("subprocess.run", return_value=probe):
        assert installer.manager.check_tool("zap").installed


def test_the_place_holds_a_whole_zap_or_none_at_each_step(before, monkeypatch):
    """Whenever the install is killed, no half of a ZAP is at the place, and the
    earlier one is whole under one of its two names until the new one is there."""
    zap = before

    def look() -> None:
        at_place = _tree(zap.place) if zap.place.exists() else None
        aside = _tree(zap.earlier) if zap.earlier.exists() else None
        assert at_place in (None, OLD, NEW) and aside in (None, OLD)
        if zap.there_before:
            assert at_place in (OLD, NEW) or aside == OLD

    def act(_step: str, rename: Callable) -> None:
        look()
        rename()
        look()

    steps = _on_rename(monkeypatch, zap, act)
    chmod = Path.chmod

    def set_mode(path: Path, mode: int) -> None:
        steps.append(f"{path.name} {mode:o}")
        look()
        chmod(path, mode)

    monkeypatch.setattr(Path, "chmod", set_mode)

    result = zap.install()

    assert result.success, result.message
    assert result.message == f"Installed to {zap.place}"
    assert result.version_installed == PIN
    swap = ["aside", "in", "away"] if zap.there_before else ["in"]
    assert steps == ["unpacked", "zap.sh 755", "zap.sh 755", *swap]
    assert zap.names() == ["zap"]
    assert _tree(zap.place) == NEW


@pytest.mark.parametrize(
    ("archive", "said"),
    [
        (b"<html>no archive</html>", "File is not a zip file"),
        (_zipped(JAR, "zap.bat"), "no launcher for this platform (no zap.sh or zap)"),
        (_zipped(JAR, "zap.sh/readme"), "no launcher for this platform"),
        (_zipped("zap.sh"), "a file named zap-<version>.jar (found: none)"),
        (_zipped("zap.sh", JAR, "zap-1.jar"), f"(found: zap-1.jar, {JAR})"),
        (_zipped("zap.sh", f"{JAR}/note"), f"(found: {JAR}, which is no file)"),
        (
            _zipped("zap.sh", JAR, "zap-1.jar/note"),
            "The unpacked ZAP must have exactly one jar, a file named "
            f"zap-<version>.jar (found: zap-1.jar, which is no file, {JAR})",
        ),
        (_zipped("zap.sh", "zap-.jar"), "(found: zap-.jar)"),
        (_zipped("zap.sh", "zap-latest.jar"), "(found: zap-latest.jar)"),
        (_zipped("zap.sh", f"zap-vv{PIN}.jar"), f"(found: zap-vv{PIN}.jar)"),
        (_zipped("zap.sh", f"zap-v{PIN}.jar"), f"(found: zap-v{PIN}.jar)"),
        (
            _zipped("zap.sh", "zap-0.0.1.jar"),
            "version mismatch: the downloaded zap is 0.0.1 by the name of its jar, "
            f"versions.yaml pins {PIN}. Nothing was installed",
        ),
    ],
    ids=[
        *("no-zip", "no-launcher", "launcher-is-a-folder"),
        *("no-jar", "two-jars", "jar-is-a-folder", "jar-beside-such-a-folder"),
        *("no-version", "latest", "vv", "v", "0.0.1"),
    ],
)
def test_an_archive_that_is_not_the_pinned_zap_changes_nothing(before, archive, said):
    before.serve(archive)

    result = before.install()

    assert not result.success
    assert said in result.message
    assert result.message.endswith(before.ending())
    assert "reports" not in result.message, "ZAP was not started"
    assert result.version_mismatch == ("0.0.1" in said)
    assert result.warning, "what the download returned was dropped"
    before.assert_as_before()


def test_a_line_break_is_no_part_of_a_version():
    assert tool_installer._zap_version(JAR) == PIN
    assert tool_installer._zap_version(f"zap-{PIN}\n.jar") is None


@pytest.mark.parametrize("launcher", ["zap.sh", "zap"])
def test_each_launcher_is_made_executable_by_its_name(before, monkeypatch, launcher):
    """`zap` is a launcher too, and no `*.sh`; and `rglob` gives nothing for a folder
    that it cannot list. On Windows a mode has no such bit, so the call is looked at."""
    chmod = Path.chmod
    set_: list[tuple[str, int]] = []
    monkeypatch.setattr(
        Path, "chmod", lambda p, mode: (set_.append((p.name, mode)), chmod(p, mode))
    )
    monkeypatch.setattr(Path, "rglob", lambda _self, _pattern: iter(()))
    before.serve(_zipped(launcher, JAR))

    assert before.install().success

    assert set_ == [(launcher, 0o755)]
    if not IS_WINDOWS:
        assert (before.place / launcher).stat().st_mode & 0o777 == 0o755


@pytest.mark.parametrize("launcher", ["zap.sh", "zap"])
def test_an_error_while_permissions_are_set_changes_nothing(
    before, monkeypatch, launcher
):
    before.serve(_zipped(launcher, JAR))
    monkeypatch.setattr(Path, "chmod", MagicMock(side_effect=_denied()))

    result = before.install()

    assert not result.success
    assert result.message == f"{_denied()}{before.ending()}"
    before.assert_as_before()


def test_an_install_folder_that_cannot_be_made_is_a_failed_install(zap, tmp_path):
    (tmp_path / "file").write_bytes(b"")
    zap.installer.install_dir = tmp_path / "file" / "bin"

    result = zap.install()

    assert not result.success
    assert str(tmp_path / "file") in result.message


# --- It takes the place in two renames, and a failure puts the old one back --


@pytest.mark.parametrize("windows", [False, True], ids=["linux", "windows"])
def test_a_zap_that_cannot_be_moved_aside_stays(zap, monkeypatch, request, windows):
    """On Windows a ZAP that is running holds its folder, and the message says so."""
    zap.put_old()
    advice = ""
    if windows:
        request.getfixturevalue("on_windows")
        advice = ". Close ZAP, if it is running, and install again"
    steps = _on_rename(monkeypatch, zap, _failing({"aside": _denied()}))

    result = zap.install()

    assert not result.success
    said = f"An error came while the ZAP at {zap.place} was moved aside: {_denied()}"
    assert result.message == said + advice + zap.ending()
    assert steps == ["unpacked", *["aside"] * (3 if windows else 1)]
    zap.assert_as_before()


def test_a_new_zap_that_cannot_take_the_place_leaves_the_old_one(before, monkeypatch):
    """A put-back that returned is believed: the one look after it is the message's."""
    steps = _on_rename(monkeypatch, before, _failing({"in": _denied()}))
    _note_looks(monkeypatch, steps)

    result = before.install()

    assert not result.success
    said = f"An error came while the new ZAP was moved to {before.place}: {_denied()}"
    assert result.message == said + before.ending()
    before.assert_as_before()
    if before.there_before:
        assert steps[steps.index("back") :] == ["back", "look at zap"]


@pytest.mark.parametrize(
    "error", [_denied(), KeyboardInterrupt()], ids=["error", "ctrl-c"]
)
@pytest.mark.parametrize(
    "way_back", [_denied(), KeyboardInterrupt()], ids=["error", "ctrl-c"]
)
def test_an_old_zap_that_cannot_be_put_back_is_kept_and_named(
    zap, monkeypatch, caplog, error, way_back
):
    _put(zap.place, OLD)
    with monkeypatch.context() as patched:
        _on_rename(patched, zap, _failing({"in": error, "back": way_back}))
        if isinstance(error, Exception) and isinstance(way_back, Exception):
            said = zap.install().message
            assert "is version" not in said
        else:  # no result carries the message
            with pytest.raises(KeyboardInterrupt):
                zap.install()
            said = ""

    [logged] = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
    assert said in ("", logged)
    said = logged
    assert f"It is whole in {zap.earlier}, and there is no ZAP at {zap.place}" in said
    assert f"{AGAIN} puts it back" in said
    assert zap.names() == [zap.earlier.name]
    assert _tree(zap.earlier) == OLD

    # It does, also when that install fails.
    zap.serve(None)
    zap.there_before = True
    assert zap.install().message.endswith(zap.ending())
    zap.assert_as_before()


@pytest.mark.parametrize("done", [False, True], ids=["before", "after"])
@pytest.mark.parametrize(
    ("there", "step"),
    [
        *((True, step) for step in ("unpacked", "aside", "in", "away")),
        *((False, step) for step in ("unpacked", "in")),  # it has no other
    ],
)
def test_ctrl_c_leaves_a_whole_zap(zap, monkeypatch, there, step, done):
    """Ctrl-C can arrive when a rename is done and nothing has counted it."""
    if there:
        zap.put_old()
    _on_rename(monkeypatch, zap, _failing({step: KeyboardInterrupt()}, done))

    with pytest.raises(KeyboardInterrupt):
        zap.install()

    if step in ("unpacked", "aside") or (step, done) == ("in", False):
        zap.assert_as_before()
        return
    assert _tree(zap.place) == NEW
    kept = there and (step, done) != ("away", True)
    names = [zap.earlier.name, "zap"] if kept else ["zap"]
    assert zap.names() == names
    assert not kept or _tree(zap.earlier) == OLD


@pytest.fixture
def on_windows(zap: _Zap, monkeypatch: Patch) -> list[float]:
    """What JMo does on Windows. Returns the waits between two tries of a step."""
    waited: list[float] = []
    zap.installer.platform = "windows"
    monkeypatch.setattr(tool_utils, "_is_windows", lambda: True)
    clock = SimpleNamespace(sleep=waited.append)
    monkeypatch.setattr(tool_installer, "time", clock)
    return waited


def test_on_windows_each_rename_is_tried_three_times(zap, on_windows, monkeypatch):
    _put(zap.place, OLD)
    tried: list[str] = []

    def act(step: str, rename: Callable) -> None:
        tried.append(step)
        if tried.count(step) < 3:
            raise _denied()
        rename()

    _on_rename(monkeypatch, zap, act)

    assert zap.install().success
    assert tried == [s for s in ("unpacked", "aside", "in", "away") for _ in range(3)]
    assert on_windows == [0.5, 1.0] * 4
    assert _tree(zap.place) == NEW


def test_on_windows_the_launcher_is_zap_bat(before, on_windows):
    before.serve(_zipped("zap.sh", JAR))

    result = before.install()

    assert not result.success
    assert "(no zap.bat or zap.cmd or zap.exe)" in result.message
    before.assert_as_before()

    before.serve(_zipped("zap.bat", JAR))
    assert before.install().success


# --- The disk decides, and not the statement that raised ---------------------


def test_an_error_when_the_new_zap_is_in_place_is_a_warning(before, monkeypatch):
    """The install failed then, with the new ZAP at the place, and said that it was
    the one that had been there."""
    _on_rename(monkeypatch, before, _failing({"in": _denied()}, True))

    result = before.install()

    assert result.success, result.message
    assert _tree(before.place) == NEW
    assert before.names() == ["zap"], "the earlier ZAP was not removed"
    said = f"the new ZAP is at {before.place}, and then came an error: {_denied()}"
    assert result.warning and result.warning.endswith(said)


@pytest.mark.parametrize("at", ["place", "earlier"])
def test_ctrl_c_in_a_look_after_a_failed_step_still_puts_the_old_one_back(
    zap, monkeypatch, caplog, at
):
    zap.put_old()
    steps = _on_rename(monkeypatch, zap, _failing({"in": _denied()}))
    _break_a_look(monkeypatch, getattr(zap, at), steps, "in", KeyboardInterrupt())

    with pytest.raises(KeyboardInterrupt):
        zap.install()

    assert steps == ["unpacked", "aside", "in", "back"]
    zap.assert_as_before()
    assert not [r for r in caplog.records if r.levelname == "ERROR"]


def test_ctrl_c_on_a_first_install_loses_no_zap_and_logs_none(zap, monkeypatch, caplog):
    steps = _on_rename(monkeypatch, zap, _failing({"in": KeyboardInterrupt()}))
    _break_a_look(monkeypatch, zap.earlier, steps, "in", _unread())

    with pytest.raises(KeyboardInterrupt):
        zap.install()

    zap.assert_as_before()
    assert not [r for r in caplog.records if r.levelname == "ERROR"]


def test_a_failed_step_and_a_failed_look_say_no_more_than_was_seen(before, monkeypatch):
    """It said that a ZAP was whole in `.jmo_earlier_zap`, where nothing was."""
    zap = before
    steps = _on_rename(monkeypatch, zap, _failing({"in": _denied()}))
    _break_a_look(monkeypatch, zap.earlier, steps, "in", _unread())

    result = zap.install()  # the look finds an error, and no put-back is tried

    assert not result.success
    assert "whole" not in result.message and "ZAP at" not in result.message
    said = f": a ZAP. At {zap.place}: nothing. {zap.earlier} could not be looked at: "
    said += f"{_unread()}. The first is the folder where the new ZAP was unpacked."
    assert result.message.endswith(said)
    assert zap.names() == ([zap.earlier.name] if zap.there_before else [])
    if zap.there_before:  # and the next install puts it back
        assert _tree(zap.earlier) == OLD
        zap.serve(None)
        assert zap.install().message.endswith(zap.ending())


def test_an_earlier_zap_that_cannot_be_looked_at_is_a_warning(zap, monkeypatch):
    zap.put_old()
    steps = _on_rename(monkeypatch, zap, _failing({}))
    _break_a_look(monkeypatch, zap.earlier, steps, "in", _unread())

    result = zap.install()

    assert result.success, result.message
    assert _tree(zap.place) == NEW and _tree(zap.earlier) == OLD
    said = f"{zap.earlier} could not be looked at: [Errno 5] I/O error. If it is there"
    assert result.warning and said in result.warning


@pytest.mark.parametrize(
    "at",
    [["place"], ["earlier"], ["place", "earlier"]],
    ids=["place", "earlier", "both"],
)
def test_what_cannot_be_looked_at_before_the_swap_fails_it(zap, monkeypatch, at):
    """When neither can be, both errors are told, the place's first."""
    zap.put_old()
    _put(zap.earlier, {"zap.sh": b"older"})
    steps = _on_rename(monkeypatch, zap, _failing({}))
    said = []
    for name in at:
        path, error = (
            getattr(zap, name),
            {"place": _unread(), "earlier": _denied()}[name],
        )
        _break_a_look(monkeypatch, path, steps, "unpacked", error)
        said.append(f"{path} could not be looked at: {error}")

    result = zap.install()

    assert not result.success
    assert result.message == ". ".join(said) + zap.ending()
    assert steps == ["unpacked"], "something was moved"
    assert _tree(zap.place) == OLD and _tree(zap.earlier) == {"zap.sh": b"older"}


def test_an_error_when_a_leftover_has_moved_away_is_no_error(zap, monkeypatch):
    """Of both moves into the staging folder: before the swap, and after it."""
    zap.put_old()
    _put(zap.earlier, {"zap.sh": b"older"})
    steps = _on_rename(monkeypatch, zap, _failing({"away": _denied()}, True))

    result = zap.install()

    assert result.success, result.message
    assert steps == ["unpacked", "away", "aside", "in", "away"]
    assert result.warning and str(zap.earlier) not in result.warning
    assert zap.names() == ["zap"] and _tree(zap.place) == NEW


def test_an_error_before_anything_changed_is_a_failed_install(before):
    before.refuse_a_download()
    info = MagicMock(version=PIN)
    info.get_binary_name.side_effect = _denied()

    result = before.installer._install_extract_app("zap", info, 0.0)

    assert not result.success
    assert result.message == f"{_denied()}{before.ending()}"
    before.assert_as_before()


@unix_only
def test_a_link_in_its_path_that_cannot_be_read_unpacks_nothing(
    zap, tmp_path, monkeypatch
):
    """`link/..` is the parent of the folder that the link leads to. Without the link
    it is another, where this put a whole ZAP: into the other `home`, of `zap`."""
    (tmp_path / "real" / "inner").mkdir(parents=True)
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "real" / "inner")
    home = link / ".." / "home"
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    past = _Zap(home)
    past.put_old()
    was = _tree(tmp_path)
    assert "real/home/.jmo/bin/zap/zap.sh" in was
    _break_a_look(monkeypatch, link, [], "", _unread())

    result = past.install()

    assert not result.success
    assert result.message == f"{_unread()}{past.ending()}"
    assert _tree(tmp_path) == was


# --- Once it is in place, the install is a success ---------------------------


@pytest.mark.parametrize("fails", ["the lookup", "the remembered status"])
def test_an_error_after_the_swap_is_a_warning(before, monkeypatch, fails):
    error = MagicMock(side_effect=_denied())
    if fails == "the lookup":
        monkeypatch.setattr(tool_utils, "get_isolated_tool_path", error)
    else:
        monkeypatch.setattr(before.installer.manager, "invalidate_status_cache", error)

    result = before.install()

    assert result.success, result.message
    assert _tree(before.place) == NEW
    said = f"JMo could not tell which copy of zap it will run: {_denied()}"
    assert result.warning and result.warning.endswith(said)
    assert before.names() == ["zap"]


def test_an_earlier_zap_that_cannot_be_moved_away_is_kept_and_named(zap, monkeypatch):
    _put(zap.place, OLD)
    with monkeypatch.context() as patched:
        _on_rename(patched, zap, _failing({"away": _denied()}))
        result = zap.install()

    assert result.success, result.message
    assert _tree(zap.place) == NEW
    assert _tree(zap.earlier) == OLD
    assert len(list(zap.bin.iterdir())) == 2
    said = f"JMo saw a ZAP at {zap.earlier} and could not remove it: {_denied()}. "
    said += f"Delete it, or run {AGAIN}, which removes it"
    assert result.warning and result.warning.endswith(f"; {said}")

    assert zap.install().success  # it does
    assert zap.names() == ["zap"]


@pytest.mark.parametrize("leftover", [True, False], ids=["before-the-swap", "after-it"])
def test_what_was_moved_away_and_not_seen_is_not_said_to_be_there(
    zap, monkeypatch, leftover
):
    """The rename was done, and the look after its error failed. The message told the
    user to delete "the earlier copy", which was gone."""
    zap.put_old()
    if leftover:
        _put(zap.earlier, {"zap.sh": b"older"})
    steps = _on_rename(monkeypatch, zap, _failing({"away": _denied()}, True))
    _break_a_look(monkeypatch, zap.earlier, steps, "away", _unread())

    result = zap.install()

    said = (
        f"{zap.earlier} could not be looked at: {_unread()}, after an error while it "
    )
    said += f"was moved away: {_denied()}. If it is there, delete it"
    if leftover:
        assert not result.success
        assert result.message == f"{said} and install again{zap.ending()}"
        assert steps == ["unpacked", "away"], "something else was moved"
        zap.assert_as_before()
    else:
        assert result.success, result.message
        said += f", or run {AGAIN}, which removes it"
        assert result.warning and result.warning.endswith(f"; {said}")
        assert zap.names() == ["zap"] and _tree(zap.place) == NEW


@pytest.mark.parametrize("goes", [False, True], ids=["stays", "goes-at-the-second-try"])
def test_an_error_while_the_install_s_folder_is_removed_is_told_once(
    zap, monkeypatch, goes
):
    """A second try follows, so the warning does not say that the folder is there."""
    _put(zap.place, OLD)
    real, folders = tool_installer.remove_tree, []

    def remove(path: Path, *, raise_on_error: bool = False) -> bool:
        folders.append(path)
        if raise_on_error:
            raise _denied()
        return goes and real(path)

    monkeypatch.setattr(tool_installer, "remove_tree", remove)

    result = zap.install()

    assert result.success, result.message
    assert _tree(zap.place) == NEW
    left = folders[0]
    assert folders == [left, left] and left.name.startswith(".jmo_install_")
    assert zap.names() == (["zap"] if goes else [left.name, "zap"])
    assert goes or _tree(left / "earlier") == OLD
    said = f"an error came while {left} was removed: {_denied()}. If it is still "
    assert result.warning and result.warning.endswith(
        f"; {said}there, it can be deleted"
    )
    assert result.warning.count(str(left)) == 1


def test_where_nothing_may_be_run_a_scan_still_finds_the_new_zap(before, monkeypatch):
    """On a filesystem mounted `noexec`, with no ZAP on PATH, the launcher is found
    as `zap.sh`, the name a scan asks for first, and not as `zap`."""
    monkeypatch.setattr(tool_utils.os, "access", lambda *_a, **_kw: False)

    result = before.install()

    assert result.success, result.message
    assert result.message == f"Installed to {before.place}"
    only = before.installer._verify_release_asset("zap", PIN, Path())[1]
    assert result.warning == only


# --- What may stand at the place ---------------------------------------------


@pytest.mark.parametrize(
    ("there", "version"),
    [
        ({"zap.sh": b"old"}, False),
        ({"zap.bat": b"old"}, False),
        ({"zap-2.0.0.jar": b"old"}, True),
        ({"zap.sh": b"old", "zap-2.0.0.jar": None}, False),
        ({"zap-.jar": b"old"}, False),
        ({"zap-1.0.jar": b"old", "zap-2.0.0.jar": b"old"}, False),
    ],
    ids=["sh", "bat", "jar", "jar-is-a-folder", "no-version", "two-jars"],
)
def test_a_damaged_zap_is_named_as_it_is_and_replaced(zap, there, version):
    _put(zap.place, there | {"mine.txt": b"mine"})
    zap.serve(None)
    zap.there_before = True
    said = zap.ending() if version else zap.no_version()
    assert zap.install().message.endswith(said)
    assert _tree(zap.place) == there | {"mine.txt": b"mine"}

    zap.serve(_zipped(*NEW))
    assert zap.install().success
    assert _tree(zap.place) == NEW


@pytest.mark.parametrize(
    ("there", "said"),
    [
        ("their-folder", "a folder with no ZAP in it"),
        ("an-empty-folder", "a folder with no ZAP in it"),
        ("a-link-to-a-zap", "a link"),
        ("a-link-to-nothing", "a link"),
        ("a-junction", "a link"),
        ("a-file", "a file"),
    ],
)
def test_anything_but_a_zap_is_refused_before_the_download(
    zap, tmp_path, monkeypatch, there, said
):
    _put(theirs := tmp_path / "theirs", OLD)
    if there.startswith("a-link"):
        _link_directory(zap.place, theirs)
        if there == "a-link-to-nothing":
            theirs.rename(theirs := tmp_path / "moved")
    elif there == "a-file":
        zap.place.write_bytes(b"mine")
    else:
        has: dict[str, Tree] = {"their-folder": {"mine": b""}, "a-junction": OLD}
        _put(zap.place, has.get(there, {}))
    if there == "a-junction":
        monkeypatch.setattr(Path, "is_junction", lambda self: self == zap.place)
    was = (_tree(zap.bin), zap.place.is_symlink())
    zap.refuse_a_download()

    result = zap.install()

    assert not result.success
    assert result.message == (
        f"{zap.place} is {said}, and JMo puts the folder of ZAP there. Move it away "
        "and install again. Nothing was installed."
    )
    assert (_tree(zap.bin), zap.place.is_symlink()) == was
    assert _tree(theirs) == OLD


@needs_permissions
def test_a_folder_that_cannot_be_listed_fails_the_install(zap):
    _put(zap.place, OLD)
    zap.refuse_a_download()

    with path_mode(zap.place, 0o000):
        result = zap.install()

    assert not result.success
    assert f". {zap.place} could not be looked at: [Errno 13]" in result.message
    assert "ZAP at" not in result.message, "it says what it did not see"
    assert _tree(zap.bin / "zap") == OLD


# --- What a killed install leaves --------------------------------------------


@pytest.fixture
def others(zap: _Zap) -> Path:
    """The folder of another install, which may be running."""
    _put(zap.bin / ".jmo_install_other", {"trivy": b"another install"})
    return zap.bin / ".jmo_install_other"


@pytest.mark.parametrize("late", [False, True], ids=["no-error", "error-when-done"])
@pytest.mark.parametrize("fails", [True, False], ids=["then-fails", "then-works"])
@pytest.mark.parametrize("damaged", [False, True], ids=["whole", "damaged"])
def test_a_zap_left_aside_is_put_back_before_the_download(
    zap, others, monkeypatch, damaged, fails, late
):
    """The error can come after the rename: the ZAP is back then, and stays."""
    old: Tree = {"zap.sh": b"old"} if damaged else OLD
    _put(zap.earlier, old)
    zap.there_before = True
    _on_rename(monkeypatch, zap, _failing({"back": _denied()} if late else {}, True))
    if fails:
        zap.serve(None)

    result = zap.install()

    assert result.success != fails, result.message
    said = "Download failed: curl: (22) 404"
    said += zap.no_version() if damaged else zap.ending()
    assert result.message == (said if fails else f"Installed to {zap.place}")
    assert _tree(zap.place) == (old if fails else NEW)
    assert zap.names() == [others.name, "zap"]
    assert _tree(others) == {"trivy": b"another install"}


def test_a_zap_left_aside_that_cannot_be_put_back_is_named(zap, others, monkeypatch):
    _put(zap.earlier, OLD)
    zap.refuse_a_download()
    _on_rename(monkeypatch, zap, _failing({"back": _denied()}))

    result = zap.install()

    assert not result.success
    assert result.message == (
        f"JMo found a ZAP in {zap.earlier} and nothing at {zap.place}, and could not "
        f"put it back: {_denied()}. JMo then looked, and found this. At {zap.earlier}: "
        f"a ZAP. At {zap.place}: nothing. Move that ZAP to {zap.place} yourself, or "
        "delete it, and install again. Nothing was installed."
    )
    assert _tree(zap.earlier) == OLD
    assert zap.names() == [zap.earlier.name, others.name]


def test_an_error_of_the_put_back_and_one_of_its_look_are_both_told(zap, monkeypatch):
    """The ZAP is back, and the install went on and told of neither."""
    _put(zap.earlier, OLD)
    zap.refuse_a_download()
    steps = _on_rename(monkeypatch, zap, _failing({"back": _denied()}, True))
    _break_a_look(monkeypatch, zap.earlier, steps, "back", _unread())

    result = zap.install()

    assert not result.success
    assert result.message == (
        f"JMo found a ZAP in {zap.earlier} and nothing at {zap.place}, and an error "
        f"came while it was put back: {_denied()}. JMo then looked, and found this. "
        f"{zap.earlier} could not be looked at: {_unread()}. At {zap.place}: a ZAP. "
        "Nothing was installed."
    )
    assert _tree(zap.place) == OLD and zap.names() == ["zap"]


@pytest.mark.parametrize("unread", [False, True], ids=["seen", "not-seen"])
def test_a_put_back_that_returned_is_followed_by_the_next_look_alone(
    zap, monkeypatch, unread
):
    """Two more looks were asked, and their errors dropped. The error of the one that
    is asked fails the install, and the ZAP stays where it was put back."""
    _put(zap.earlier, OLD)
    zap.there_before = True
    zap.serve(None)
    steps = _on_rename(monkeypatch, zap, _failing({}))
    _note_looks(monkeypatch, steps)
    if unread:
        _break_a_look(monkeypatch, zap.place, steps, "back", _unread())

    result = zap.install()

    assert not result.success
    said = str(_unread()) if unread else "Download failed: curl: (22) 404"
    assert result.message == said + zap.ending()
    looks = ["look at zap", "look at .jmo_earlier_zap", "back", "look at zap"]
    assert steps == [*looks, "look at zap"], "the last is the message's"
    zap.assert_as_before()


@pytest.mark.parametrize(
    ("rename", "done", "look", "told"),
    [
        (None, False, "place", 0),
        (None, False, "earlier", 0),
        (KeyboardInterrupt(), False, None, 1),
        (KeyboardInterrupt(), True, None, 0),
        (_denied(), False, "earlier", 1),
        (_denied(), False, "place", 1),
        (_denied(), True, "earlier", 0),
    ],
    ids=[
        *("first-look-at-the-place", "first-look-at-the-other", "rename-not-done"),
        *("rename-done", "look-after-an-error", "last-look-after-an-error"),
        "look-after-an-error-when-done",
    ],
)
def test_ctrl_c_in_the_put_back_is_told_when_it_leaves_no_zap(
    zap, monkeypatch, caplog, rename, done, look, told
):
    """No result carries it. The two looks before the rename change nothing."""
    _put(zap.earlier, OLD)
    zap.refuse_a_download()
    act = _failing({"back": rename} if rename else {}, done)
    steps = _on_rename(monkeypatch, zap, act)
    if look:
        after = "back" if rename else ""
        path = getattr(zap, look)
        _break_a_look(monkeypatch, path, steps, after, KeyboardInterrupt())

    with pytest.raises(KeyboardInterrupt):
        zap.install()

    kept = zap.place if done else zap.earlier
    assert zap.names() == [kept.name] and _tree(kept) == OLD
    said = f"The install was stopped. There is a ZAP in {zap.earlier}, and nothing at "
    said += f"{zap.place}. {AGAIN} puts it back."
    logged = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
    assert logged == [said] * told


def test_a_zap_put_back_by_an_install_that_failed_is_seen_by_the_manager(
    zap, monkeypatch, caplog
):
    """It remembered that there was none, and would have installed one again."""
    _put(zap.earlier, OLD)
    zap.there_before = True
    zap.serve(None)
    manager = zap.installer.manager
    assert not manager.check_tool("zap").installed

    assert not zap.install().success

    version = MagicMock(returncode=0, stdout="2.0.0\n", stderr="")
    with patch("subprocess.run", return_value=version):
        assert manager.check_tool("zap").installed

    # An error of it is no part of the result.
    broken = MagicMock(side_effect=_denied())
    monkeypatch.setattr(manager, "invalidate_status_cache", broken)
    with caplog.at_level("DEBUG"):
        result = zap.install()
    assert result.message == "Download failed: curl: (22) 404" + zap.ending()
    [record] = [r for r in caplog.records if "was not forgotten" in r.getMessage()]
    assert record.levelname == "DEBUG" and str(_denied()) in record.getMessage()


@pytest.fixture(params=["a folder with no ZAP in it", "a link", "a file"])
def no_zap_aside(zap: _Zap, tmp_path: Path, request: pytest.FixtureRequest) -> str:
    """Something of the user's own at `.jmo_earlier_zap`, by the words for it."""
    _put(theirs := tmp_path / "theirs", OLD)
    if request.param == "a link":
        _link_directory(zap.earlier, theirs)
    elif request.param == "a file":
        zap.earlier.write_bytes(b"mine")
    else:
        _put(zap.earlier, {"mine": b""})
    return request.param


def test_what_is_left_aside_and_is_no_zap_goes_when_the_new_one_is_there(
    zap, others, tmp_path, monkeypatch, no_zap_aside
):
    was = _tree(zap.bin)

    with monkeypatch.context() as patched:
        _on_rename(patched, zap, _failing({"in": _denied()}))
        result = zap.install()
    assert not result.success
    said = f" At {zap.place}: nothing. At {zap.earlier}: {no_zap_aside}. The first is "
    assert said in result.message
    assert _tree(zap.bin) == was, "it was taken for a ZAP and put at the place"

    assert zap.install().success
    assert _tree(zap.place) == NEW
    assert zap.names() == [others.name, "zap"]
    assert _tree(tmp_path / "theirs") == OLD


def test_what_cannot_be_moved_away_is_named_as_it_was_seen(
    zap, monkeypatch, no_zap_aside
):
    """No install had put it there, and it was "the earlier copy". First with nothing
    at the place, and then beside the new ZAP."""
    _on_rename(monkeypatch, zap, _failing({"away": _denied()}))

    first, second = zap.install(), zap.install()

    saw = f"JMo saw {no_zap_aside} at {zap.earlier} and could not "
    assert first.success, first.message
    said = f"{saw}remove it: {_denied()}. Delete it, or run {AGAIN}, which removes it"
    assert first.warning and first.warning.endswith(f"; {said}")
    assert not second.success
    said = f"{saw}move it away: {_denied()}. Delete it and install again"
    assert second.message == f"{said}. The ZAP at {zap.place} is version {PIN}."
    assert _tree(zap.place) == NEW


@pytest.mark.parametrize("stuck", [False, True])
def test_what_is_left_aside_beside_a_zap_goes_before_the_swap(
    zap, others, monkeypatch, stuck
):
    _put(zap.place, OLD)
    _put(zap.earlier, {"zap.sh": b"older"})
    zap.there_before = True
    steps = _on_rename(monkeypatch, zap, _failing({"away": _denied()} if stuck else {}))

    result = zap.install()

    names = [others.name, "zap"]
    if stuck:
        assert not result.success
        said = f"JMo saw a ZAP at {zap.earlier} and could not move it away: {_denied()}"
        said += ". Delete it and install again"
        assert result.message == said + zap.ending()
        assert steps == ["unpacked", "away"]
        assert _tree(zap.earlier) == {"zap.sh": b"older"}
        names.insert(0, zap.earlier.name)
    else:
        assert result.success, result.message
        assert result.message == f"Installed to {zap.place}"
        assert steps == ["unpacked", "away", "aside", "in", "away"]
    assert _tree(zap.place) == (OLD if stuck else NEW)
    assert zap.names() == names


# --- A failed install says which ZAP is there, and the scan which one it runs -


@pytest.mark.parametrize(
    ("version", "urls", "said"),
    [
        ("unknown", {}, "Invalid version format: 'unknown'"),
        (PIN, {}, "No extract app URL defined for zap"),
        (PIN, {"zap": {"macos": "https://x"}}, "No linux URL defined for zap"),
    ],
    ids=["version", "no-url", "no-url-for-the-platform"],
)
def test_an_install_that_cannot_begin_says_which_zap_is_there(
    before, monkeypatch, version, urls, said
):
    before.refuse_a_download()
    monkeypatch.delitem(EXTRACT_APP_URLS, "zap")
    for name, url in urls.items():
        monkeypatch.setitem(EXTRACT_APP_URLS, name, url)
    info = replace(ToolRegistry().get_tool("zap"), version=version)

    result = before.installer._install_extract_app("zap", info, 0.0)

    assert not result.success
    assert result.message == said + before.ending()
    before.assert_as_before()


def test_it_does_not_say_that_there_is_no_zap_behind_a_link(zap, tmp_path):
    """JMo runs that ZAP, and an install does not look at it."""
    _put(tmp_path / "theirs", OLD)
    _link_directory(zap.place, tmp_path / "theirs")
    info = replace(ToolRegistry().get_tool("zap"), version="unknown")

    result = zap.installer._install_extract_app("zap", info, 0.0)

    said = f"'. {zap.place} is a link, and an install replaces no ZAP through a link."
    assert result.message.endswith(said)


@pytest.mark.parametrize("why", ["failed", "timed out", "no tool"])
def test_a_download_that_does_not_come_says_which_zap_is_there(
    before, monkeypatch, why
):
    said = {
        "failed": "Download failed: curl: (22) 404",
        "timed out": (
            "Download failed: the last of 4 attempts timed out after 600 seconds"
        ),
        "no tool": "No download tool available (curl/wget)",
    }
    before.serve(None)
    if why == "no tool":
        monkeypatch.setattr(before.installer, "_download", lambda *_a, **_kw: None)
    if why == "timed out":  # the real `_download`, whose program always hangs
        monkeypatch.delattr(before.installer, "_download")
        monkeypatch.setattr(
            before.installer, "_get_download_command", lambda url, _out: ["curl", url]
        )
        late = MagicMock(side_effect=subprocess.TimeoutExpired(["curl"], 600))
        monkeypatch.setattr(tool_installer, "run_program", late)
        no_wait = SimpleNamespace(time=time.time, sleep=lambda _seconds: None)
        monkeypatch.setattr(tool_installer, "time", no_wait)

    result = before.install()

    assert not result.success
    assert result.message == said[why] + before.ending()
    before.assert_as_before()


def test_a_scan_says_that_it_uses_the_zap_its_failed_install_put_back(
    zap, monkeypatch, capsys
):
    _put(zap.earlier, OLD)
    zap.serve(None)
    monkeypatch.setattr(tool_installer, "ToolInstaller", lambda: zap.installer)
    args = argparse.Namespace(human_logs=True, log_level="INFO")

    missing = jmo._install_missing_tools(args, zap.installer.manager, ["zap"], [])

    runs = tool_loop._resolve(DESCRIPTORS["zap"], tool_utils.find_tool)
    assert runs == str(zap.place / "zap.sh")
    assert missing == []
    said = capsys.readouterr().err
    assert f"version 2.0.0. The scan uses the copy at {runs}.\n" in said
    assert "goes on without it" not in said
