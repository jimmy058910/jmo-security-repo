"""`jmo tools install` checks each binary against its release's sha256 (#1374).

The image and CI verified osv-scanner's download; the product's own installer
verified nothing, so an interrupted, redirected or tampered download was
installed and run as it was. Where a project publishes a checksum file, the
download is checked before anything is extracted or installed, and a mismatch
fails without touching the binary already installed. ShellCheck publishes none,
so its archives are checked against sha256 values pinned in JMo (#1587). For the
other three the install says that nothing was checked.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from scripts.cli.tool_installer import ToolInstaller
from scripts.core.checksums import parse_sha256sums
from scripts.core.install_config import (
    BINARY_URLS,
    CHECKSUM_URLS,
    EXTRACT_APP_URLS,
    PINNED_SHA256,
    UNCHECKSUMMED,
)
from scripts.core.tool_registry import ToolRegistry
from scripts.dev import update_versions

# Lines as each release format writes them, read at the pinned tags.
GORELEASER = (
    "bdbea0508e439b144f49de14e775908de5f902f3d14ea7ae8354bae72b0b72ef  "
    "trufflehog_3.99.7_linux_amd64.tar.gz\n"
)
HADOLINT = (
    "c7187db94eeeeca956519a6af171adc31453941a1e777961f6e680f697c8c507 "
    "*hadolint-linux-x86_64\n"
)
OPA = "5ae411b3ae2cb093ac1f70cc20df4b372eead7be61f7de989b33a3dbd6cbe09b  opa_linux_amd64\n"


@pytest.mark.parametrize(
    ("text", "name", "digest"),
    [
        (GORELEASER, "trufflehog_3.99.7_linux_amd64.tar.gz", "bdbea050"),
        (HADOLINT, "hadolint-linux-x86_64", "c7187db9"),
        (OPA, "opa_linux_amd64", "5ae411b3"),
    ],
)
def test_each_release_format_is_read(text: str, name: str, digest: str) -> None:
    sums = parse_sha256sums(text)

    assert list(sums) == [name]
    assert sums[name].startswith(digest)


def test_every_downloaded_tool_is_checked_or_says_why_not() -> None:
    """A tool added to BINARY_URLS has to choose one: the checksum file of its
    release, values pinned here, or the reason nothing checks it, which the
    install then prints."""
    downloaded = {*BINARY_URLS, *EXTRACT_APP_URLS}
    choices = [*CHECKSUM_URLS, *PINNED_SHA256, *UNCHECKSUMMED]

    assert sorted(choices) == sorted(downloaded)
    assert set(UNCHECKSUMMED) == {"zizmor", "opengrep", "zap"}


@pytest.fixture
def installer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ToolInstaller:
    inst = ToolInstaller(manager=MagicMock(), install_dir=tmp_path / "bin")
    inst.manager._get_tool_version.return_value = (None, None)
    monkeypatch.setattr(  # with this folder as ~/.jmo/bin
        "scripts.cli.tool_installer.find_tool",
        lambda tool: str(inst.install_dir / tool),
        raising=False,
    )
    inst.platform = "linux"
    monkeypatch.setattr(inst, "_get_arch", lambda: "x86_64")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    return inst


def _serve(installer: ToolInstaller, files: dict[str, bytes]) -> list[str]:
    """Answer each download from `files`, keyed by the URL's last segment."""
    fetched: list[str] = []

    def download(
        url: str, out: Path, timeout: int = 0
    ) -> subprocess.CompletedProcess[str]:
        name = url.rsplit("/", 1)[1]
        fetched.append(name)
        if name not in files:
            return subprocess.CompletedProcess([url], 22, "", "curl: (22) 404")
        out.write_bytes(files[name])
        return subprocess.CompletedProcess([url], 0, "", "")

    installer._download = download  # type: ignore[method-assign]
    return fetched


def _sums(name: str, body: bytes) -> bytes:
    return f"{hashlib.sha256(body).hexdigest()}  {name}\n".encode()


BINARY = b"\x7fELF osv-scanner, as released"


def test_a_download_matching_its_published_sha256_installs(
    installer: ToolInstaller, tmp_path: Path
) -> None:
    asset = "osv-scanner_linux_amd64"
    fetched = _serve(
        installer, {asset: BINARY, "osv-scanner_SHA256SUMS": _sums(asset, BINARY)}
    )

    result = installer._install_binary(
        "osv-scanner", ToolRegistry().get_tool("osv-scanner"), 0.0
    )

    assert result.success, result.message
    assert (tmp_path / "bin" / "osv-scanner").read_bytes() == BINARY
    assert fetched == [asset, "osv-scanner_SHA256SUMS"]
    assert result.warning is None


def test_a_mismatch_fails_and_leaves_the_installed_binary(
    installer: ToolInstaller, tmp_path: Path
) -> None:
    asset = "osv-scanner_linux_amd64"
    installed = tmp_path / "bin" / "osv-scanner"
    installed.parent.mkdir(parents=True)
    installed.write_bytes(b"the version installed before")
    _serve(
        installer,
        {asset: b"tampered", "osv-scanner_SHA256SUMS": _sums(asset, BINARY)},
    )

    result = installer._install_binary(
        "osv-scanner", ToolRegistry().get_tool("osv-scanner"), 0.0
    )

    assert not result.success
    assert "sha256" in result.message
    assert hashlib.sha256(BINARY).hexdigest() in result.message
    assert installed.read_bytes() == b"the version installed before"


def test_an_asset_its_checksum_file_does_not_list_fails(
    installer: ToolInstaller,
) -> None:
    asset = "osv-scanner_linux_amd64"
    _serve(installer, {asset: BINARY, "osv-scanner_SHA256SUMS": _sums("other", BINARY)})

    result = installer._install_binary(
        "osv-scanner", ToolRegistry().get_tool("osv-scanner"), 0.0
    )

    assert not result.success
    assert asset in result.message


def test_a_checksum_file_that_cannot_be_fetched_fails(installer: ToolInstaller) -> None:
    _serve(installer, {"osv-scanner_linux_amd64": BINARY})

    result = installer._install_binary(
        "osv-scanner", ToolRegistry().get_tool("osv-scanner"), 0.0
    )

    assert not result.success
    assert "osv-scanner_SHA256SUMS" in result.message


def test_a_per_asset_checksum_file_is_read(
    installer: ToolInstaller, tmp_path: Path
) -> None:
    # opa publishes one `<asset>.sha256` beside each asset.
    asset = "opa_linux_amd64"
    _serve(installer, {asset: BINARY, f"{asset}.sha256": _sums(asset, BINARY)})

    result = installer._install_binary("opa", ToolRegistry().get_tool("opa"), 0.0)

    assert result.success, result.message
    assert (tmp_path / "bin" / "opa").read_bytes() == BINARY


def test_zap_installs_and_says_it_was_not_verified(
    installer: ToolInstaller, tmp_path: Path
) -> None:
    # ZAP is an app archive, installed by its own path, with its checksums
    # only in its release notes.
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("ZAP_2.17.0/zap.sh", "#!/bin/sh\n")
        zf.writestr("ZAP_2.17.0/zap.bat", "@echo off\n")
    asset = "ZAP_2.17.0_Crossplatform.zip"
    fetched = _serve(installer, {asset: buf.getvalue()})
    installer.manager.check_tool.return_value = MagicMock(
        installed=True,
        installed_version="2.17.0",
        binary_path=str(tmp_path / "bin" / "zap" / "zap.sh"),
    )

    result = installer._install_extract_app("zap", ToolRegistry().get_tool("zap"), 0.0)

    assert result.success, result.message
    assert result.warning and "not verified" in result.warning
    assert fetched == [asset]


def test_a_project_with_no_checksum_installs_and_says_it_was_not_verified(
    installer: ToolInstaller,
) -> None:
    fetched = _serve(installer, {"opengrep_linux_x86": BINARY})

    result = installer._install_binary(
        "opengrep", ToolRegistry().get_tool("opengrep"), 0.0
    )

    assert result.success, result.message
    assert result.warning and "not verified" in result.warning
    assert fetched == ["opengrep_linux_x86"]


# --- Pinned in JMo: ShellCheck (#1587) --------------------------------------

SHELLCHECK = "shellcheck-v{version}.linux.x86_64.tar.xz"


def _pinned_version() -> str:
    return ToolRegistry().get_tool("shellcheck").version


def _archive(program: bytes) -> bytes:
    """A ShellCheck release archive, laid out as the real one."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tar:
        for name, body in (("README.txt", b"readme"), ("shellcheck", program)):
            info = tarfile.TarInfo(f"shellcheck-v{_pinned_version()}/{name}")
            info.size, info.mode = len(body), 0o755
            tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def _asked_for(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> set[str]:
    """Every ShellCheck file name the installer makes, over the platforms and
    machine names Python reports. Most of the odd ones have no release file."""
    tool = ToolRegistry().get_tool("shellcheck")
    machines = "x86_64 AMD64 aarch64 arm64 armv6l armv7l riscv64 ppc64le s390x i686"
    asked: set[str] = set()
    for platform in ("linux", "macos", "windows"):
        for machine in machines.split():
            monkeypatch.setattr("platform.machine", lambda name=machine: name)
            inst = ToolInstaller(manager=MagicMock(), install_dir=tmp_path / "bin")
            inst.platform = platform
            fetched = _serve(inst, {})
            inst._install_binary("shellcheck", tool, 0.0)
            asked.update(fetched)
    return asked


def test_every_shellcheck_file_the_installer_can_get_is_pinned(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Fails when versions.yaml moves ShellCheck and the pins stay: the file
    names carry the version, and `jmo tools install` refuses one with no pin.
    `update_versions.py` prints the files to hash; replace the old entries."""
    version = _pinned_version()
    listing = Path(__file__).parents[1] / "fixtures" / "release_asset_names.json"
    released = {
        name.format(version=version)
        for name in json.loads(listing.read_bytes())["shellcheck"]["assets"]
    }

    can_get = _asked_for(monkeypatch, tmp_path) & released

    assert SHELLCHECK.format(version=version) in can_get
    assert set(PINNED_SHA256["shellcheck"]) == can_get
    for digest in PINNED_SHA256["shellcheck"].values():
        assert re.fullmatch("[0-9a-f]{64}", digest)


@pytest.mark.parametrize("installed_before", [False, True])
def test_a_changed_shellcheck_download_is_refused_before_it_is_unpacked(
    installer: ToolInstaller,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    installed_before: bool,
) -> None:
    asset, body = SHELLCHECK.format(version=_pinned_version()), _archive(b"changed")
    bin_dir = tmp_path / "bin"
    if installed_before:
        bin_dir.mkdir()
        (bin_dir / "shellcheck").write_bytes(b"the version installed before")
    _serve(installer, {asset: body})
    unpacked: list[Path] = []
    monkeypatch.setattr(
        installer, "_extract_and_find_binary", lambda *args: unpacked.append(args[0])
    )

    result = installer.install_tool("shellcheck", force=True)

    assert not result.success
    assert (
        f"sha256 mismatch for {asset}: JMo pins {PINNED_SHA256['shellcheck'][asset]}, "
        f"the download is {hashlib.sha256(body).hexdigest()}"
    ) in result.message
    assert unpacked == []
    left = {path.name: path.read_bytes() for path in bin_dir.iterdir()}
    before = {"shellcheck": b"the version installed before"}
    assert left == (before if installed_before else {})


def test_a_shellcheck_version_without_pins_is_refused(
    installer: ToolInstaller, tmp_path: Path
) -> None:
    """A version bump alone: the new names have no pin, and the install does not
    fall back to "not verified"."""
    asset = SHELLCHECK.format(version="99.0.0")
    _serve(installer, {asset: _archive(BINARY)})
    bumped = replace(ToolRegistry().get_tool("shellcheck"), version="99.0.0")

    result = installer._install_binary("shellcheck", bumped, 0.0)

    assert not result.success
    assert f"JMo pins no sha256 for {asset}" in result.message
    assert not (tmp_path / "bin" / "shellcheck").exists()


@pytest.mark.parametrize(
    ("tool", "warning"),
    [
        ("zizmor", "not verified: zizmor publishes no checksums"),
        (
            "opengrep",
            "not verified: opengrep publishes signatures (.sig), no checksums",
        ),
        ("zap", "not verified: ZAP publishes its checksums only in its release notes"),
    ],
)
def test_the_three_tools_nothing_checks_are_installed_with_the_same_words(
    installer: ToolInstaller, tmp_path: Path, tool: str, warning: str
) -> None:
    asset = tmp_path / "asset"
    asset.write_bytes(BINARY)
    fetched = _serve(installer, {})

    assert installer._verify_release_asset(tool, "1.0.0", asset) == (None, warning)
    assert fetched == []


def test_a_tool_that_no_table_names_is_refused(
    installer: ToolInstaller, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With ShellCheck's whole entry gone from the pins, its download was
    installed with a warning: only UNCHECKSUMMED may say that is allowed."""
    monkeypatch.delitem(PINNED_SHA256, "shellcheck")
    _serve(installer, {SHELLCHECK.format(version=_pinned_version()): _archive(BINARY)})

    result = installer.install_tool("shellcheck", force=True)

    assert not result.success
    assert "no checksum source is known for shellcheck" in result.message
    assert list((tmp_path / "bin").iterdir()) == []


def test_update_versions_names_the_shellcheck_files_to_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    versions = tmp_path / "versions.yaml"
    versions.write_bytes(update_versions.VERSIONS_YAML.read_bytes())
    monkeypatch.setattr(update_versions, "VERSIONS_YAML", versions)

    assert update_versions.update_tool_version("shellcheck", "99.0.0")

    printed = capsys.readouterr().out
    assert "PINNED_SHA256" in printed
    named = set(re.findall(r"https://\S+", printed))
    url = "https://github.com/koalaman/shellcheck/releases/download/v99.0.0/"
    assert named == {
        url + name.replace(_pinned_version(), "99.0.0")
        for name in PINNED_SHA256["shellcheck"]
    }

    # Moved again with no pins added: the old names are not this version's, so
    # there is no address to give, but the pins are still missing.
    assert update_versions.update_tool_version("shellcheck", "99.1.0")
    printed = capsys.readouterr().out
    assert "PINNED_SHA256" in printed
    assert "https://" not in printed

    # Back to the version that has its pins, and a tool that needs none.
    assert update_versions.update_tool_version("shellcheck", _pinned_version())
    assert update_versions.update_tool_version("trivy", "99.0.0")
    assert "PINNED_SHA256" not in capsys.readouterr().out


def test_update_versions_replaces_the_whole_old_version_in_a_file_name(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pinned = {"shellcheck-v0.12.0-rc.1.linux.x86_64.tar.xz": "0" * 64}
    monkeypatch.setitem(PINNED_SHA256, "shellcheck", pinned)

    update_versions._print_sha256_to_pin("shellcheck", "0.12.0-rc.1", "2.0", "k/s")
    assert (
        "https://github.com/k/s/releases/download/v2.0/"
        "shellcheck-v2.0.linux.x86_64.tar.xz\n"
    ) in capsys.readouterr().out

    # Pins of another version, which holds the old or the new one's digits.
    pinned["shellcheck-v0.11.0.zip"] = pinned.popitem()[1]
    for old, new in (("0.11", "0.12"), ("1.0", "0.11"), ("11.0", "0.11.0.1")):
        update_versions._print_sha256_to_pin("shellcheck", old, new, "k/s")
        printed = capsys.readouterr().out
        assert f"refuses {new} until PINNED_SHA256" in printed
        assert "https://" not in printed

    # A tool with no repository on GitHub has pins to renew and no address.
    update_versions._print_sha256_to_pin("shellcheck", "0.11.0", "2.0", None)
    printed = capsys.readouterr().out
    assert "PINNED_SHA256" in printed
    assert "https://" not in printed


def test_update_versions_needs_only_pyyaml_and_packaging(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Its documented requirements. The pins' module brings in requests, which
    `sys.modules[name] = None` makes impossible to import."""
    script = Path(update_versions.__file__)
    start = (
        "import runpy, sys\n"
        "sys.modules['requests'] = None\n"
        "sys.argv = [sys.argv[1], '--help']\n"
        "runpy.run_path(sys.argv[0], run_name='__main__')\n"
    )
    ran = subprocess.run(
        [sys.executable, "-c", start, str(script)], capture_output=True, timeout=60
    )
    assert ran.returncode == 0, ran.stderr
    assert b"--update-all" in ran.stdout

    # And a version can still be changed; the pins are then said to be unread.
    monkeypatch.setitem(sys.modules, "scripts.core.install_config", None)
    update_versions._print_sha256_to_pin("trivy", "1.0.0", "1.1.0", "a/trivy")
    assert "could not read whether JMo pins" in capsys.readouterr().out
