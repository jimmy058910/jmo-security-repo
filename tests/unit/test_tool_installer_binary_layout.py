"""Where `jmo tools install` puts a downloaded binary, and under what name.

On Windows every installed binary is named `<tool>.exe`, whatever the release
packed: trufflehog ships a .tar.gz whose binary has no extension, and installed
without `.exe` it was never found, so it silently never scanned (measured).
Keyed on the platform JMo installs for, not on the archive. These tests guarded
the BinaryInstaller copy of this logic until that class, which nothing ran, was
deleted; they now run ToolInstaller._install_binary, the code that ships.
"""

from __future__ import annotations

import hashlib
import io
import os
import subprocess
import tarfile
import zipfile
from collections.abc import Callable
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from scripts.cli.tool_installer import ToolInstaller
from scripts.core.install_config import PINNED_SHA256
from scripts.core.tool_registry import ToolRegistry
from tests.conftest import needs_permissions

BINARY = b"MZ a scanner, as released"


@pytest.fixture
def installer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ToolInstaller:
    inst = ToolInstaller(manager=MagicMock(), install_dir=tmp_path / "bin")
    inst.manager._get_tool_version.return_value = (None, None)

    def find_tool(tool: str) -> str | None:  # with this folder as ~/.jmo/bin
        name = f"{tool}.exe" if inst.platform == "windows" else tool
        found = inst.install_dir / name
        return str(found) if found.is_file() else None

    monkeypatch.setattr(
        "scripts.cli.tool_installer.find_tool", find_tool, raising=False
    )
    monkeypatch.setattr(inst, "_get_arch", lambda: "x86_64")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    return inst


def _serve(installer: ToolInstaller, asset: str, body: bytes, sums: str | None) -> None:
    """Serve the asset, and its release's checksum file under `sums`."""
    files = {asset: body}
    if sums:
        files[sums] = f"{hashlib.sha256(body).hexdigest()}  {asset}\n".encode()

    def download(
        url: str, out: Path, timeout: int = 0
    ) -> subprocess.CompletedProcess[str]:
        name = url.rsplit("/", 1)[1]
        if name not in files:
            return subprocess.CompletedProcess([url], 22, "", "curl: (22) 404")
        out.write_bytes(files[name])
        return subprocess.CompletedProcess([url], 0, "", "")

    installer._download = download  # type: ignore[method-assign]


def _serve_shellcheck(
    installer: ToolInstaller, body: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Serve a made-up archive for Linux x86_64 as the one JMo pins (#1587)."""
    version = ToolRegistry().get_tool("shellcheck").version
    asset = f"shellcheck-v{version}.linux.x86_64.tar.xz"
    monkeypatch.setitem(
        PINNED_SHA256["shellcheck"], asset, hashlib.sha256(body).hexdigest()
    )
    _serve(installer, asset, body, None)


def _tar(name: str, mode: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tar:
        info = tarfile.TarInfo(name)
        info.size = len(BINARY)
        info.mode = 0o755
        tar.addfile(info, io.BytesIO(BINARY))
    return buf.getvalue()


def _install(installer: ToolInstaller, tool: str):
    return installer._install_binary(tool, ToolRegistry().get_tool(tool), 0.0)


def test_a_windows_binary_packed_without_exe_is_installed_as_exe(
    installer: ToolInstaller, tmp_path: Path
) -> None:
    installer.platform = "windows"
    version = ToolRegistry().get_tool("trufflehog").version
    _serve(
        installer,
        f"trufflehog_{version}_windows_amd64.tar.gz",
        _tar("trufflehog", "w:gz"),
        f"trufflehog_{version}_checksums.txt",
    )

    result = _install(installer, "trufflehog")

    assert result.success, result.message
    assert (tmp_path / "bin" / "trufflehog.exe").read_bytes() == BINARY
    assert not (tmp_path / "bin" / "trufflehog").exists()


def test_a_zip_is_extracted_and_its_exe_installed(
    installer: ToolInstaller, tmp_path: Path
) -> None:
    installer.platform = "windows"
    version = ToolRegistry().get_tool("gitleaks").version
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("LICENSE", "MIT")
        zf.writestr("gitleaks.exe", BINARY)
    _serve(
        installer,
        f"gitleaks_{version}_windows_x64.zip",
        buf.getvalue(),
        f"gitleaks_{version}_checksums.txt",
    )

    result = _install(installer, "gitleaks")

    assert result.success, result.message
    assert (tmp_path / "bin" / "gitleaks.exe").read_bytes() == BINARY


@pytest.mark.parametrize("newest_name_first", [False, True])
def test_the_checksum_file_saved_beside_the_archive_is_never_installed(
    installer: ToolInstaller,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    newest_name_first: bool,
) -> None:
    """The checksum check saves `<asset>.checksums` beside the download. The
    binary search took the first file whose name holds the tool's, in the
    order the filesystem lists them, and searched the download's directory,
    so on CI's runner `gitleaks.exe` was installed holding the checksum line.
    Both orders, so this fails on any filesystem."""
    real_rglob = Path.rglob

    def ordered(self: Path, pattern: str, *args, **kwargs):
        found = real_rglob(self, pattern, *args, **kwargs)
        return iter(sorted(found, reverse=newest_name_first))

    monkeypatch.setattr(Path, "rglob", ordered)
    installer.platform = "windows"
    version = ToolRegistry().get_tool("gitleaks").version
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("gitleaks.exe", BINARY)
    _serve(
        installer,
        f"gitleaks_{version}_windows_x64.zip",
        buf.getvalue(),
        f"gitleaks_{version}_checksums.txt",
    )

    result = _install(installer, "gitleaks")

    assert result.success, result.message
    assert (tmp_path / "bin" / "gitleaks.exe").read_bytes() == BINARY


def test_a_raw_windows_exe_keeps_its_exe_name(
    installer: ToolInstaller, tmp_path: Path
) -> None:
    installer.platform = "windows"
    _serve(installer, "hadolint-windows-x86_64.exe", BINARY, "checksums.sha256")

    result = _install(installer, "hadolint")

    assert result.success, result.message
    assert (tmp_path / "bin" / "hadolint.exe").read_bytes() == BINARY


def test_a_linux_tar_xz_is_extracted_to_a_bare_name(
    installer: ToolInstaller, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    installer.platform = "linux"
    version = ToolRegistry().get_tool("shellcheck").version
    body = _tar(f"shellcheck-v{version}/shellcheck", "w:xz")
    _serve_shellcheck(installer, body, monkeypatch)

    result = _install(installer, "shellcheck")

    assert result.success, result.message
    assert result.warning is None  # its archive matched the pin (#1587)
    installed = tmp_path / "bin" / "shellcheck"
    assert installed.read_bytes() == BINARY
    assert not (tmp_path / "bin" / "shellcheck.exe").exists()


def _opengrep_zip(*members: str, folder: str = "") -> bytes:
    """opengrep 2.0.0's Windows asset: opengrep.exe and the DLLs it loads."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(f"{folder}opengrep.exe", BINARY)
        for name in members:
            zf.writestr(f"{folder}{name}", f"dll {name}")
    return buf.getvalue()


def test_a_windows_zip_s_dlls_are_installed_beside_its_exe(
    installer: ToolInstaller, tmp_path: Path
) -> None:
    """opengrep.exe imports libstdc++-6, libgmp-10, libpcre2-8-0 and libzstd-1
    (read from its PE import table, 2.0.0), which its zip ships beside it.
    Installed alone, the exe cannot start; Windows finds a DLL in the exe's
    own directory, so the DLLs have to land in the same one."""
    installer.platform = "windows"
    dlls = ["libgmp-10.dll", "libstdc++-6.dll", "libwinpthread-1.dll"]
    _serve(installer, "opengrep_windows_x86.zip", _opengrep_zip(*dlls), None)

    result = _install(installer, "opengrep")

    assert result.success, result.message
    bin_dir = tmp_path / "bin"
    assert (bin_dir / "opengrep.exe").read_bytes() == BINARY
    for name in dlls:
        assert (bin_dir / name).read_text(encoding="utf-8") == f"dll {name}"


# An exe beside the DLLs of another version may not start, and Windows refuses to
# replace a file in use, which can be any of them. Nothing is put back, so what an
# install that stops half-way says of the files has to be what is there.
IN_USE = PermissionError(13, "Access is denied")
ORDER = ["a.dll", "b.dll", "c.dll", "new.dll", "opengrep.exe"]
REPAIR = "runs opengrep.exe, then run `jmo tools install opengrep --force`"
Earlier = tuple[Path, dict[str, BaseException | str]]
Patch, Caplog = pytest.MonkeyPatch, pytest.LogCaptureFixture


def _files(folder: Path) -> dict[str, tuple[bytes, int, int]]:
    """Each file there: its content, its permissions, and which file it is."""
    return {
        path.name: (path.read_bytes(), path.stat().st_mode, path.stat().st_ino)
        for path in folder.iterdir()
    }


@pytest.fixture
def an_earlier_opengrep(
    installer: ToolInstaller, tmp_path: Path, monkeypatch: Patch
) -> Earlier:
    """opengrep.exe with a.dll, b.dll and c.dll in ~/.jmo/bin, and an archive that
    replaces them and adds new.dll. The dictionary says what happens to a file as it
    gets its name: an error, or "gone" first; and after "after ", once it has it.
    The system's own error is kept there as "raised": each has words of its own."""
    installer.platform = "windows"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("opengrep.exe", "a.dll", "b.dll", "c.dll"):
        (bin_dir / name).write_bytes(b"before " + name.encode())
    archive = _opengrep_zip("a.dll", "b.dll", "c.dll", "new.dll")
    _serve(installer, "opengrep_windows_x86.zip", archive, None)
    happens: dict[str, BaseException | str] = {}
    replace = os.replace

    def _replace(src: Path, dst: Path) -> None:
        what = happens.get(src.name)
        if isinstance(what, BaseException):
            raise what
        if what == "gone":
            src.unlink()
        try:
            replace(src, dst)
        except OSError as error:
            happens["raised"] = error
            raise
        if isinstance(after := happens.get(f"after {src.name}"), BaseException):
            raise after

    monkeypatch.setattr(os, "replace", _replace)
    monkeypatch.setattr("scripts.cli.tool_installer.time.sleep", lambda _s: None)
    return bin_dir, happens


def _only_new(bin_dir: Path, before: dict, names: list[str]) -> bool:
    """These are the release's files, and nothing else there changed or stayed."""
    after = _files(bin_dir)
    release = {name: f"dll {name}".encode() for name in ORDER} | {ORDER[-1]: BINARY}
    return all(after.pop(name)[0] == release[name] for name in names) and after == {
        name: was for name, was in before.items() if name not in names
    }


@pytest.mark.parametrize("first", [False, True])
@pytest.mark.parametrize("how", ["in use", "gone", "ctrl-c", "ctrl-c after"])
@pytest.mark.parametrize("at", ORDER)
def test_what_an_install_that_stops_half_way_says_of_the_files_is_true(
    installer, an_earlier_opengrep, caplog, at, how, first
):
    """The DLLs first and the program last. When antivirus took the new program
    away ("gone"), the install named no file and no way out. Ctrl-C can come when
    a file has its name and the install does not know: then it "may be new"."""
    bin_dir, happens = an_earlier_opengrep
    for path in bin_dir.iterdir() if first else ():
        path.unlink()
    before, new = _files(bin_dir), ORDER[: ORDER.index(at)]
    stopped, done = how.startswith("ctrl-c"), how == "ctrl-c after"
    what = KeyboardInterrupt() if stopped else "gone" if how == "gone" else IN_USE
    happens[f"after {at}" if done else at] = what

    result = None
    try:
        result = installer.install_tool("opengrep", force=True)
    except KeyboardInterrupt:
        pass

    assert (result is None) == stopped
    assert _only_new(bin_dir, before, [*new, at] if done else new)
    said = "".join(r.getMessage() for r in caplog.records if r.levelname == "ERROR")
    if new or stopped:
        assert said.endswith(REPAIR)
        names = f"Already the new ones in {bin_dir}: {', '.join(new)}. "
        assert (names in said) == ("the new ones" in said) == bool(new)
        assert (f"{at} may be new" in said) == ("may be new" in said) == stopped
        # Nothing here knows if there is an earlier program, or what became of it.
        unknown = stopped and at == "opengrep.exe"
        assert ("opengrep.exe was not replaced" in said) == (not unknown)
        assert ("an earlier one, if it is there, may not" in said) == (not unknown)
    else:
        assert said == ""
    if result:
        assert not result.success
        assert result.message.endswith(said)
        assert str(happens["raised"] if how == "gone" else IN_USE) in result.message
        assert result.warning and "not verified" in result.warning

    happens.clear()
    assert installer.install_tool("opengrep", force=True).success
    assert _only_new(bin_dir, before, ORDER)


def test_ctrl_c_says_nothing_of_a_program_without_dlls(
    installer: ToolInstaller, an_earlier_opengrep: Earlier, caplog: Caplog
) -> None:
    """It is the old one or the new one, and either is whole."""
    _serve(installer, "opengrep_windows_x86.zip", _opengrep_zip(), None)
    an_earlier_opengrep[1]["opengrep.exe"] = KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        installer.install_tool("opengrep", force=True)

    assert "ERROR" not in [record.levelname for record in caplog.records]


def test_an_earlier_program_that_cannot_be_written_stops_the_install_at_once(
    installer: ToolInstaller, an_earlier_opengrep: Earlier, monkeypatch: Patch
) -> None:
    """As Windows answers for a program that runs. Held for a moment only, it is
    asked again."""
    bin_dir, _ = an_earlier_opengrep
    before, asked, real_open = _files(bin_dir), [], Path.open

    def _open(self: Path, mode: str = "r", *args, **kwargs):
        if self == bin_dir / "opengrep.exe" and "+" in mode:
            asked.append(mode)
            if len(asked) != 6:  # three times for each install
                raise IN_USE
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _open)

    result = installer.install_tool("opengrep", force=True)

    assert not result.success
    assert _only_new(bin_dir, before, [])
    assert "opengrep.exe is in use or cannot be written" in result.message
    assert "Nothing was changed" in result.message
    assert installer.install_tool("opengrep", force=True).success
    assert _only_new(bin_dir, before, ORDER)


def test_a_refused_version_changes_no_file_of_an_earlier_opengrep(
    installer: ToolInstaller, an_earlier_opengrep: Earlier
) -> None:
    before = _files(an_earlier_opengrep[0])
    installer.manager._get_tool_version.return_value = ("0.0.1", None)

    assert not installer.install_tool("opengrep", force=True).success

    assert _only_new(an_earlier_opengrep[0], before, [])


def _after_unpacking(installer: ToolInstaller, then: Callable) -> None:
    """Do something to the unpacked program, once the installer has found it."""
    find = installer._extract_and_find_binary

    def found(*args: Path) -> Path:
        moved = then(program := find(*args))
        return moved if isinstance(moved, Path) else program

    installer._extract_and_find_binary = found  # type: ignore[method-assign]


@pytest.mark.parametrize("real", [False, pytest.param(True, marks=needs_permissions)])
def test_dlls_that_cannot_be_listed_fail_the_install(
    installer, an_earlier_opengrep, tmp_path, monkeypatch, real
):
    """`glob` gives nothing for a folder it cannot read, on Python 3.13 and later:
    the new program went beside the earlier DLLs, and the install succeeded."""
    before, folders = _files(an_earlier_opengrep[0]), []
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    scandir = os.scandir

    def refuse(program: Path) -> None:
        folders.append(program.parent)
        if real:
            program.parent.chmod(0o300)  # its files can be read, and not listed

    def _scandir(path: str | Path | int = "."):
        if not real and path in folders:
            raise PermissionError(13, "Permission denied")
        return scandir(path)

    _after_unpacking(installer, refuse)
    monkeypatch.setattr(os, "scandir", _scandir)

    result = installer.install_tool("opengrep", force=True)
    folders[0].parent.exists() and folders[0].chmod(0o700)  # for pytest to remove

    assert not result.success
    assert "[Errno 13] Permission denied" in result.message
    assert _only_new(an_earlier_opengrep[0], before, [])


@pytest.mark.parametrize(("listed", "unpacked"), [(4, 3), (3, 4)])
def test_dlls_that_are_not_those_of_the_archive_fail_the_install(
    installer, an_earlier_opengrep, listed, unpacked
):
    """One that was lost on the way, or that nothing in the archive explains."""
    before = _files(an_earlier_opengrep[0])
    archive = _opengrep_zip(*ORDER[:listed])
    _serve(installer, "opengrep_windows_x86.zip", archive, None)

    def change(program: Path) -> None:
        program.with_name("new.dll").unlink(missing_ok=True)
        if unpacked == 4:
            program.with_name("new.dll").write_bytes(b"not in the archive")

    _after_unpacking(installer, change)

    result = installer.install_tool("opengrep", force=True)

    assert not result.success
    lost, extra = ("new.dll", "none") if listed == 4 else ("none", "new.dll")
    assert (
        f"lists {listed} DLLs beside opengrep.exe, and {unpacked} were unpacked. Only "
        f"in the archive: {lost}. Only unpacked: {extra}. Nothing was installed"
    ) in result.message
    assert _only_new(an_earlier_opengrep[0], before, [])


def _without_dlls(program: Path) -> None:
    for name in ORDER[:4]:
        program.with_name(name).unlink()


def _in_another_folder(program: Path) -> Path:
    _without_dlls(program)
    return program.parent.rename(program.parent.with_name("other")) / program.name


@pytest.mark.parametrize(
    ("folder", "change", "refused"),
    [
        ("Release/", _without_dlls, "lists 4 DLLs beside opengrep.exe, and 0 were"),
        ("x/../Release/", _without_dlls, "lists 4 DLLs beside opengrep.exe, and 0"),
        ("Release/", _in_another_folder, "lists no opengrep.exe in the folder where"),
        ("x/../Release/", None, None),
        ("./Release/", None, None),
        ("Release//", None, None),
    ],
)
def test_no_dlls_is_right_only_for_a_folder_the_archive_has_the_program_in(
    installer, an_earlier_opengrep, folder, change, refused
):
    """A zip can spell a folder in more ways than one, and `x/../Release` is unpacked
    to `x/Release`. The names were compared as they are spelled: such a zip listed
    nothing in the program's folder, so when every DLL was lost, the new program went
    beside the earlier ones, and the install succeeded."""
    before = _files(an_earlier_opengrep[0])
    archive = _opengrep_zip(*ORDER[:4], folder=folder)
    _serve(installer, "opengrep_windows_x86.zip", archive, None)
    if change:
        _after_unpacking(installer, change)

    result = installer.install_tool("opengrep", force=True)

    assert result.success == (refused is None), result.message
    if refused:
        assert refused in result.message
        assert result.message.endswith("Nothing was installed")
    assert _only_new(an_earlier_opengrep[0], before, [] if refused else ORDER)


@pytest.mark.parametrize(
    ("listed", "unpacked"), [("A.DLL", "a.dll"), ("a.dll", "A.DLL")]
)
def test_only_the_dlls_in_the_program_s_folder_count_and_their_case_does_not(
    installer: ToolInstaller, tmp_path: Path, listed: str, unpacked: str
) -> None:
    installer.platform = "windows"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name in ("Release/opengrep.exe", f"RELEASE/{listed}", "docs/b.dll"):
            zf.writestr(name, BINARY)
    _serve(installer, "opengrep_windows_x86.zip", buf.getvalue(), None)
    # As Windows unpacks it: one folder, by the first name it had.
    _after_unpacking(installer, lambda exe: exe.with_name(unpacked).write_bytes(BINARY))

    result = installer.install_tool("opengrep", force=True)

    assert result.success, result.message
    there = {path.name.lower() for path in (tmp_path / "bin").iterdir()}
    assert there == {"opengrep.exe", "a.dll"}


@pytest.mark.parametrize("folder", [".jmo_install_", "jmo_install_"])
@pytest.mark.parametrize("outcome", ["installed", "half-way", "refused", "ctrl-c"])
def test_an_error_in_the_cleanup_never_changes_the_result(
    installer, an_earlier_opengrep, monkeypatch, caplog, tmp_path, folder, outcome
):
    """`exists()` can raise, on Python 3.12 and 3.13, for a folder that cannot be
    asked about. An install that had worked was then reported as failed."""
    if outcome == "refused":
        installer.manager._get_tool_version.return_value = ("0.0.1", None)
    elif outcome != "installed":
        error = IN_USE if outcome == "half-way" else KeyboardInterrupt()
        an_earlier_opengrep[1]["b.dll"] = error
    exists, find_tool = Path.exists, MagicMock(return_value=None)
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))  # one of them stays

    def _exists(self: Path, **kwargs: bool) -> bool:
        if self.name.startswith(folder):
            raise PermissionError(13, "no answer")
        return exists(self, **kwargs)

    monkeypatch.setattr(Path, "exists", _exists)
    monkeypatch.setattr("scripts.cli.tool_installer.find_tool", find_tool)

    try:
        result = installer.install_tool("opengrep", force=True)
    except KeyboardInterrupt:
        assert outcome == "ctrl-c"
    else:
        assert result.success == (outcome == "installed"), result.message
        assert {
            "installed": "Installed binary to",
            "half-way": ": a.dll. opengrep.exe was not replaced",
            "refused": "opengrep reports 0.0.1",
        }[outcome] in result.message
        assert "no answer" not in f"{result.message} {result.warning}"
        assert "None" not in result.message
        lost = f"it just installed, {installer.install_dir / 'opengrep.exe'}"
        assert (lost in result.warning) == result.success  # the lookup found none
        assert find_tool.called == result.success
        assert installer.manager.invalidate_status_cache.called == result.success

    logged = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("Could not remove" in m and "no answer" in m for m in logged)


def test_a_program_windows_holds_for_a_moment_is_still_installed(
    installer: ToolInstaller, an_earlier_opengrep: Earlier, monkeypatch: Patch
) -> None:
    """Antivirus reads a program that has just run, as the version check runs it."""
    bin_dir, happens = an_earlier_opengrep
    before = _files(bin_dir)
    happens["opengrep.exe"] = IN_USE

    monkeypatch.setattr(  # the second wait, of a second, is the last
        "scripts.cli.tool_installer.time.sleep", lambda s: s == 1.0 and happens.clear()
    )

    assert installer.install_tool("opengrep", force=True).success
    assert _only_new(bin_dir, before, ORDER)


def test_dlls_are_kept_only_for_windows(
    installer: ToolInstaller, tmp_path: Path, monkeypatch: Patch
) -> None:
    """Off Windows a DLL is dead weight in ~/.jmo/bin: only the binary goes."""
    installer.platform = "linux"
    version = ToolRegistry().get_tool("shellcheck").version
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tar:
        for name, body in (("shellcheck", BINARY), ("helper.dll", b"dll")):
            info = tarfile.TarInfo(f"shellcheck-v{version}/{name}")
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    _serve_shellcheck(installer, buf.getvalue(), monkeypatch)

    result = _install(installer, "shellcheck")

    assert result.success, result.message
    assert sorted(p.name for p in (tmp_path / "bin").iterdir()) == ["shellcheck"]
