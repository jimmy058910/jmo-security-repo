"""The image build pins a sha256 for each file it downloads from a GitHub release.

`scripts/dev/image_downloads.sha256` has one `<sha256>  <url>` line for each GitHub
release file the Dockerfile downloads. `scripts/dev/fetch_image_download.sh` does the
download and the comparison, and `update_versions.py --sync` writes the table from the
Dockerfile's download steps. Nothing here reaches the network or Docker: `curl` and `gh`
are stand-ins. That the image builds is for CI's `docker-smoke` job to show.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from scripts.core.checksums import parse_sha256sums
from scripts.core.install_config import PINNED_SHA256
from scripts.dev import update_versions

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "dev" / "fetch_image_download.sh"
TABLE = ROOT / "scripts" / "dev" / "image_downloads.sha256"
FLAGS = (
    "-fsSL --retry 3 --retry-delay 5 --retry-all-errors "
    "--connect-timeout 30 --max-time 600"
)

# --- The Dockerfile and the table ------------------------------------------------


def _dockerfile() -> str:
    return (ROOT / "Dockerfile").read_text(encoding="utf-8")


def _downloads() -> list[update_versions.ImageDownload]:
    """The real Dockerfile's download steps, as `--sync` reads them."""
    downloads = update_versions.image_downloads(_dockerfile())
    # The reading found the programs, so an empty one cannot pass.
    assert len(downloads) == 13, downloads
    return downloads


def _table() -> dict[str, str]:
    return parse_sha256sums(TABLE.read_text(encoding="utf-8"))


def _repo(url: str) -> str:
    return "/".join(url.split("/")[3:5])


def test_the_table_has_a_line_for_each_github_release_file_the_dockerfile_downloads() -> (
    None
):
    urls = {
        arch: {download.urls[arch] for download in _downloads()}
        for arch in ("amd64", "arm64")
    }
    assert [len(each) for each in urls.values()] == [13, 13]
    # ZAP has one file for both, every other program one for each.
    both = urls["amd64"] & urls["arm64"]
    assert [_repo(url) for url in both] == ["zaproxy/zaproxy"]

    downloaded = urls["amd64"] | urls["arm64"]
    assert sorted(downloaded - set(_table())) == [], "downloaded, but not in the table"
    assert sorted(set(_table()) - downloaded) == [], "in the table, but not downloaded"


#: The line below a download step's call, and the output file it belongs to.
NEXT_LINES = {
    "    gzip -t {} && \\": r"/tmp/[^/]+\.tar\.gz",
    "    xz -t {} && \\": r"/tmp/[^/]+\.tar\.xz",
    "    unzip -t {} > /dev/null && \\": r"/tmp/[^/]+\.zip",
    "    chmod +x {} && \\": r"/usr/local/bin/[^/]+",
}


def test_each_github_release_file_is_downloaded_with_the_script() -> None:
    """And the next line tests the archive, or makes the program executable."""
    release_file = r"https://github\.com/[^/]+/[^/]+/releases/download/[^/]+/[^/]+"
    script = f"    sh /image-downloads/{SCRIPT.name} "
    assert [ROOT / copied for copied in COPY.split()[1:3]] == [SCRIPT, TABLE]
    lines = _dockerfile().split("\n")
    kinds = []
    for step in _downloads():
        call, output, following = lines[step.call - 1 : step.call + 2]
        assert re.fullmatch(re.escape(script) + r'"https://[^"\s]+" \\', call), step
        for url in step.urls.values():
            assert re.fullmatch(release_file, url), step

        output = output.removeprefix("    ").removesuffix(" && \\")
        kind = [line for line in NEXT_LINES if re.fullmatch(NEXT_LINES[line], output)]
        assert [line.format(output) for line in kind] == [following], step
        kinds += kind
    assert [kinds.count(line) for line in NEXT_LINES] == [6, 1, 1, 5]


def test_each_architecture_gets_its_own_file() -> None:
    """By the names the projects give them, so a selection turned round shows."""
    names = [
        [download.urls[arch].rsplit("/", 1)[1] for arch in ("amd64", "arm64")]
        for download in _downloads()
    ]
    own = [(amd, arm) for amd, arm in names if amd != arm]
    assert len(own) == 12
    for amd, arm in own:
        assert re.search("arm64|aarch64", arm, re.IGNORECASE), arm
        assert not re.search("arm64|aarch64", amd, re.IGNORECASE), amd


def test_the_table_is_well_formed() -> None:
    raw = TABLE.read_bytes()
    lines = raw.decode("ascii").splitlines()
    form = r"[0-9a-f]{64}  https://github\.com/[^/\s]+/[^/\s]+/releases/download/\S+"
    assert [line for line in lines if not re.fullmatch(form, line)] == []
    # `parse_sha256sums` passes over a line it cannot read, and joins a double one.
    assert len(_table()) == len(lines)
    assert [line[66:] for line in lines] == sorted(line[66:] for line in lines)
    assert raw.endswith(b"\n") and b"\r" not in raw

    # A checkout that turns LF into CRLF leaves these two alone.
    attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
    for path in (SCRIPT, TABLE):
        assert f"{path.relative_to(ROOT).as_posix()} text eol=lf" in attributes


def test_the_table_has_the_versions_of_versions_yaml() -> None:
    """Pairs, since two tools can be files of one repository at two versions."""
    data = yaml.safe_load((ROOT / "versions.yaml").read_text(encoding="utf-8"))
    listed = {
        (info["github_repo"], str(info["version"]))
        for section in ("python_tools", "binary_tools", "special_tools")
        for info in data[section].values()
        if "github_repo" in info
    }
    in_table = {(_repo(url), url.split("/")[7].removeprefix("v")) for url in _table()}
    assert in_table == listed


def test_shellchecks_values_are_the_ones_the_installer_pins() -> None:
    """`jmo tools install` has its own table; the files in both have one value."""
    values = {
        url.rsplit("/", 1)[1]: value
        for url, value in _table().items()
        if _repo(url) == "koalaman/shellcheck"
    }
    assert len(values) == 2
    assert values.items() <= PINNED_SHA256["shellcheck"].items()


# --- The script ------------------------------------------------------------------

on_linux = pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="the script runs in the image's builder stage, with Linux's sh",
)

URL = "https://github.com/acme/tool/releases/download/v1.2.3/tool_1.2.3_linux.tar.gz"
SERVED = b"the file of the release\n"
SHA256 = hashlib.sha256(SERVED).hexdigest()
GOOD = f"{SHA256}  {URL}\n"
TABLE_NAME = "scripts/dev/image_downloads.sha256"
MALFORMED = (
    f"the line for {URL} in {TABLE_NAME} is not `<64 lower-case hex digits>  <url>`"
)

#: Writes one argument per line, then "downloads" what the test prepared to the last.
FAKE_CURL = """\
here=$(dirname "$0")
printf '%s\\n' "$@" >>"$here/curl.log"
for output; do :; done
cp "$here/served" "$output"
exit "$(cat "$here/exit")"\
"""


class Fetch:
    """The real script in a folder with the test's own table and a stand-in curl.

    Its PATH is one folder: the stand-in, and links to the programs the script and
    the stand-in use. No other program, the machine's `curl` included, is on it.
    """

    def __init__(self, tmp_path: Path) -> None:
        self.folder = tmp_path / "image-downloads"
        self.bin = tmp_path / "bin"
        assert os.pathsep not in str(self.bin), "PATH would read this as two folders"
        self.folder.mkdir()
        self.bin.mkdir()
        shutil.copyfile(SCRIPT, self.folder / SCRIPT.name)
        for name in ("sh", "awk", "sha256sum", "dirname", "rm", "cp", "cat"):
            program = shutil.which(name, path=os.defpath)
            assert program, f"no {name} in {os.defpath}"
            (self.bin / name).symlink_to(program)
        self.stand_in("curl", FAKE_CURL)
        self.output = tmp_path / "downloaded"

    def __call__(
        self,
        table: str | None,
        url: str = URL,
        served: bytes = SERVED,
        curl_exit: int = 0,
    ) -> tuple[int, str]:
        if table is not None:
            (self.folder / TABLE.name).write_bytes(table.encode())
        (self.bin / "served").write_bytes(served)
        (self.bin / "exit").write_text(str(curl_exit), encoding="utf-8")
        return self.run(url, str(self.output))

    def stand_in(self, program: str, does: str) -> None:
        """From now on `program` is a script that does this."""
        (self.bin / program).unlink(missing_ok=True)
        (self.bin / program).write_bytes(f"#!/bin/sh\n{does}\n".encode())
        (self.bin / program).chmod(0o755)

    def run(self, *arguments: str, **env: str) -> tuple[int, str]:
        result = subprocess.run(
            [str(self.bin / "sh"), str(self.folder / SCRIPT.name), *arguments],
            env={"PATH": str(self.bin), **env},
            cwd=self.output.parent,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        return result.returncode, result.stderr

    @property
    def curl_arguments(self) -> list[str]:
        log = self.bin / "curl.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


@pytest.fixture
def fetch(tmp_path: Path) -> Fetch:
    return Fetch(tmp_path)


@on_linux
def test_a_file_with_the_pinned_sha256_is_kept(fetch: Fetch) -> None:
    other = f"{'0' * 64}  https://github.com/acme/other/releases/download/v1/other\n"
    assert fetch(other + GOOD) == (0, "")
    assert fetch.output.read_bytes() == SERVED

    assert fetch.curl_arguments == [*FLAGS.split(), URL, "-o", str(fetch.output)]
    rules = ROOT / ".claude" / "rules" / "docker.rules.md"
    assert f'curl {FLAGS} "$URL" -o /path' in rules.read_text(encoding="utf-8")


@on_linux
def test_only_the_stand_in_answers_to_curl(fetch: Fetch) -> None:
    """Without it the script finds no `curl` at all, so no test here can ask GitHub."""
    (fetch.bin / "curl").unlink()
    code, stderr = fetch(GOOD)
    assert code != 0
    assert "not found" in stderr, stderr
    assert stderr.endswith(f"could not download {URL}: curl exited with 127\n")


NONE, MORE, BAD = "no sha256 for", "more than one line for", "is not `<64"
LOOKUPS = {
    "no line": ("", URL, NONE),
    "two lines": (GOOD * 2, URL, MORE),
    "63 digits": (GOOD[1:], URL, BAD),
    "65 digits": (f"0{GOOD}", URL, BAD),
    "upper case": (GOOD.replace(SHA256, SHA256.upper()), URL, BAD),
    "not hex": (GOOD.replace(SHA256, "g" * 64), URL, BAD),
    # The shell drops a NUL byte from what a command prints: 64 good digits.
    "a NUL": (f"{GOOD[:9]}\0{GOOD[9:]}", URL, BAD),
    "three fields": (f"{GOOD[:-1]} x\n", URL, BAD),
    "a good line and one of three fields": (f"{GOOD}{GOOD[:-1]} x\n", URL, MORE),
    "CRLF": (f"{GOOD[:-1]}\r\n", URL, NONE),
    # A lookup that reads the URL as a pattern finds this line.
    "a URL that matches as a pattern": (GOOD.replace("1.2.3", "1x2.3"), URL, NONE),
    # One for a part of the line finds the first of these, and one for a line whose URL
    # begins the requested one finds the others.
    "the start of a listed URL": (GOOD, URL[:-3], NONE),
    "a listed URL and .sig": (GOOD, f"{URL}.sig", NONE),
    "a listed URL and a character": (GOOD, f"{URL}2", NONE),
}


@on_linux
@pytest.mark.parametrize("case", LOOKUPS)
def test_a_url_without_one_good_line_is_not_downloaded(fetch: Fetch, case: str) -> None:
    table, url, message = LOOKUPS[case]
    fetch.output.write_bytes(b"there before\n")
    code, stderr = fetch(table, url=url)
    assert code == 1
    assert fetch.curl_arguments == [], "it asked for the file before the value"
    assert message in stderr and f" {url} " in stderr, stderr
    assert TABLE_NAME in stderr
    assert stderr.count("\n") == 1
    assert ("--sync writes a line for each URL" in stderr) is (message == NONE)
    assert not fetch.output.exists()


@on_linux
@pytest.mark.parametrize(
    ("table", "served", "curl_exit", "message"),
    [
        (None, SERVED, 0, f"could not read {TABLE_NAME} for {URL}"),
        (GOOD, SERVED[:5], 18, f"could not download {URL}: curl exited with 18"),
        (
            GOOD,
            b"another\n",
            0,
            f"sha256 mismatch for {URL}: pinned {SHA256}, "
            f"the download is {hashlib.sha256(b'another\n').hexdigest()}",
        ),
    ],
    ids=["no table", "curl breaks off", "another sha256"],
)
def test_a_failure_leaves_no_output_file(
    fetch: Fetch, table: str | None, served: bytes, curl_exit: int, message: str
) -> None:
    """An output file that was there before the call is gone too."""
    fetch.output.write_bytes(b"there before\n")
    code, stderr = fetch(table, served=served, curl_exit=curl_exit)
    assert code == 1
    assert stderr.splitlines()[-1] == message
    assert not fetch.output.exists()


@on_linux
@pytest.mark.parametrize("closed", ["standard error", "its reading end"])
def test_a_message_that_cannot_be_written_does_not_stop_the_removal(
    fetch: Fetch, closed: str
) -> None:
    fetch.output.write_bytes(b"there before\n")
    (fetch.folder / TABLE.name).write_bytes(b"")
    sh = str(fetch.bin / "sh")
    call = [sh, str(fetch.folder / SCRIPT.name), URL, str(fetch.output)]
    reader, writer = os.pipe()
    os.close(reader)
    if closed == "standard error":
        call = [sh, "-c", 'exec "$0" "$@" 2>&-', *call]
    try:
        result = subprocess.run(
            call, env={"PATH": str(fetch.bin)}, stderr=writer, timeout=30
        )
    finally:
        os.close(writer)
    assert result.returncode == 1
    assert not fetch.output.exists()


@on_linux
@pytest.mark.parametrize(
    ("program", "does", "message"),
    [
        ("dirname", "exit 1", f"could not read {TABLE_NAME} for {URL}"),
        ("awk", "echo 0123", MALFORMED),
        ("awk", f"echo {'g' * 64}", MALFORMED),
        # It prints the pinned value and fails, so the value is not to be used.
        (
            "sha256sum",
            f"echo '{SHA256}  -'; exit 1",
            f"could not read the download of {URL}",
        ),
    ],
    ids=["no folder", "awk prints 4 digits", "awk prints no hex", "sha256sum fails"],
)
def test_a_program_that_fails_leaves_no_output_file(
    fetch: Fetch, program: str, does: str, message: str
) -> None:
    fetch.output.write_bytes(b"there before\n")
    fetch.stand_in(program, does)
    code, stderr = fetch(GOOD)
    assert code == 1
    assert stderr.splitlines()[-1] == message
    assert not fetch.output.exists()
    assert (fetch.curl_arguments == []) is (program != "sha256sum")


@on_linux
def test_the_message_comes_before_the_removal(fetch: Fetch) -> None:
    """`rm` ends the script when the path is a folder; the reason is out by then."""
    fetch.output.mkdir()
    code, stderr = fetch("")
    assert code != 0
    assert stderr.startswith(f"no sha256 for {URL} in "), stderr


@on_linux
@pytest.mark.parametrize("arguments", [[], [URL], [URL, "a", "b"]], ids=len)
def test_a_call_without_two_arguments_removes_nothing(
    fetch: Fetch, arguments: list[str]
) -> None:
    """It has read no output path, and one in the environment is not its own."""
    fetch.output.write_bytes(b"not its own\n")
    code, stderr = fetch.run(*arguments, output=str(fetch.output))
    assert code == 1
    assert stderr == "usage: fetch_image_download.sh <url> <output file>\n"
    assert fetch.output.read_bytes() == b"not its own\n"


# --- `update_versions.py --sync` -------------------------------------------------

FROM = "FROM ubuntu:24.04 AS builder\n"
ARG = "ARG TARGETARCH\n"
COPY = (
    "COPY scripts/dev/fetch_image_download.sh scripts/dev/image_downloads.sha256 "
    "/image-downloads/\n"
)
ALPHA_FIRST = 'RUN ALPHA_VERSION="1.2.3" && \\\n'
ALPHA_ARCH = 'ALPHA_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "arm64" || echo "amd64")'
ALPHA_CALL = (
    "    sh /image-downloads/fetch_image_download.sh "
    '"https://github.com/acme/alpha/releases/download/v${ALPHA_VERSION}'
    '/alpha-v${ALPHA_VERSION}.linux.${ALPHA_ARCH}.tar.gz" \\\n'
)
ALPHA = f"""\
{ALPHA_FIRST}\
    {ALPHA_ARCH} && \\
{ALPHA_CALL}\
    /tmp/alpha.tar.gz && \\
    tar -xzf /tmp/alpha.tar.gz -C /usr/local/bin alpha
"""
BETA_CALL = (
    "    sh /image-downloads/fetch_image_download.sh "
    '"https://github.com/acme/beta/releases/download/v${BETA_VERSION}/beta_linux" \\\n'
)
BETA_OUTPUT = "    /usr/local/bin/beta && \\\n"
BETA_END = "    chmod +x /usr/local/bin/beta\n"
BETA = f"""\
RUN BETA_VERSION="4.5.6" && \\
{BETA_CALL}{BETA_OUTPUT}{BETA_END}"""
#: The two shapes the real Dockerfile has, below a comment that names a release.
DOCKERFILE = f"""\
{FROM}{ARG}\
# https://github.com/acme/alpha/releases/latest names the newest one
{COPY}
{ALPHA}
{BETA}"""


def _url(repo: str, tag: str, name: str) -> str:
    return f"https://github.com/{repo}/releases/download/{tag}/{name}"


def _alpha(version: str, arch: str) -> str:
    name = f"alpha-v{version}.linux.{arch}.tar.gz"
    return _url("acme/alpha", f"v{version}", name)


def _line(digit: str, url: str) -> str:
    return f"{digit * 64}  {url}\n"


ALPHA_AMD = _line("a", _alpha("1.2.3", "amd64"))
ALPHA_ARM = _line("b", _alpha("1.2.3", "arm64"))
BETA_LINE = _line("c", _url("acme/beta", "v4.5.6", "beta_linux"))
IN_SYNC = ALPHA_AMD + ALPHA_ARM + BETA_LINE

ALPHA_130 = "repos/acme/alpha/releases/tags/v1.3.0"
BETA_500 = "repos/acme/beta/releases/tags/v5.0.0"


def _alpha_files(version: str) -> dict[str, str]:
    """A release's files and digests, one the Dockerfile does not ask for included."""
    return {
        f"alpha-v{version}.linux.amd64.tar.gz": f"sha256:{'e' * 64}",
        f"alpha-v{version}.linux.arm64.tar.gz": f"sha256:{'f' * 64}",
        f"alpha-v{version}.darwin.arm64.tar.gz": f"sha256:{'0' * 64}",
    }


class Sync:
    """`--sync` over files of the test's own, with a stand-in for `gh api`."""

    def __init__(self, tmp_path: Path, monkeypatch, capsys) -> None:
        self.dockerfile = tmp_path / "Dockerfile"
        self.table = tmp_path / "scripts" / "dev" / "image_downloads.sha256"
        self.table.parent.mkdir(parents=True)
        self.capsys = capsys
        self.versions = {"alpha": "1.2.3", "beta": "4.5.6"}
        self.repos = {"alpha": "acme/alpha", "beta": "acme/beta"}
        #: address -> the release's files and digests, or what `gh` does instead
        self.releases: dict[str, Any] = {}
        self.asked: list[str] = []
        self.printed = ""
        self.write(IN_SYNC, DOCKERFILE)
        monkeypatch.setattr(update_versions, "DOCKERFILE", self.dockerfile)
        monkeypatch.setattr(update_versions, "WORKFLOWS_DIR", tmp_path / "workflows")
        monkeypatch.setattr(update_versions, "ACTIONS_DIR", tmp_path / "actions")
        monkeypatch.setattr(update_versions, "load_versions", self.registry)
        gh = SimpleNamespace(run=self.gh, TimeoutExpired=subprocess.TimeoutExpired)
        monkeypatch.setattr(update_versions, "subprocess", gh)

    def registry(self) -> dict:
        tools = {
            tool: {"version": version, "github_repo": self.repos[tool]}
            for tool, version in self.versions.items()
        }
        return {"binary_tools": tools}

    def write(self, table: str, dockerfile: str) -> None:
        self.table.write_bytes(table.encode())
        self.dockerfile.write_bytes(dockerfile.encode())

    def move(self, *tools: str) -> None:
        """Move tools to the version of a release that GitHub has."""
        if "alpha" in tools:
            self.versions["alpha"] = "1.3.0"
            self.releases[ALPHA_130] = _alpha_files("1.3.0")
        if "beta" in tools:
            self.versions["beta"] = "5.0.0"
            self.releases[BETA_500] = {"beta_linux": f"sha256:{'9' * 64}"}

    def files(self) -> tuple[str | None, str]:
        """Both files as they are, bytes and all; None for a table that is not there."""
        table = self.table.read_bytes().decode() if self.table.exists() else None
        return table, self.dockerfile.read_bytes().decode()

    def temporary(self) -> list[Path]:
        """What a sync left behind."""
        return list(self.dockerfile.parent.rglob("*.tmp"))

    def gh(self, command: list[str], **options) -> subprocess.CompletedProcess:
        assert command[:2] == ["gh", "api"] and len(command) == 3, command
        assert options.get("timeout") == 30
        self.asked.append(command[2])
        answer = self.releases[command[2]]
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, dict):
            assets = [{"name": n, "digest": d} for n, d in answer.items()]
            answer = (0, json.dumps({"assets": assets}), "")
        return subprocess.CompletedProcess(command, *answer)

    def __call__(self, dry_run: bool = False) -> tuple[bool, str]:
        self.capsys.readouterr()
        done = update_versions.sync_dockerfiles(dry_run=dry_run)
        self.printed, errors = self.capsys.readouterr()
        return done, errors


@pytest.fixture
def sync(tmp_path: Path, monkeypatch, capsys) -> Sync:
    return Sync(tmp_path, monkeypatch, capsys)


both_modes = pytest.mark.parametrize("dry_run", [False, True], ids=["write", "dry"])


@pytest.mark.parametrize("end", ["\n", "\r\n"], ids=["LF", "CRLF"])
def test_a_moved_version_moves_its_lines_and_the_dockerfile(
    sync: Sync, end: str
) -> None:
    """The Dockerfile is read with either line end, and written with LF."""
    sync.write(IN_SYNC, DOCKERFILE.replace("\n", end))
    assert sync(dry_run=True) == (True, "")
    sync.move("alpha")
    assert sync() == (True, "")

    amd, arm = _alpha("1.3.0", "amd64"), _alpha("1.3.0", "arm64")
    assert sync.files() == (
        _line("e", amd) + _line("f", arm) + BETA_LINE,
        DOCKERFILE.replace('ALPHA_VERSION="1.2.3"', 'ALPHA_VERSION="1.3.0"'),
    )
    assert sync.asked == [ALPHA_130], "one request for the release, not one per file"
    # Whoever reads the update sees each line that came and each that went.
    for url in (amd, arm):
        assert f"added the line for {url}\n" in sync.printed
    for arch in ("amd64", "arm64"):
        assert f"left out the line for {_alpha('1.2.3', arch)}\n" in sync.printed


@both_modes
def test_a_table_with_every_line_asks_for_nothing(sync: Sync, dry_run: bool) -> None:
    assert sync(dry_run) == (True, "")
    assert (sync.files(), sync.asked) == ((IN_SYNC, DOCKERFILE), [])


@pytest.mark.parametrize(
    ("table", "missing"),
    [
        pytest.param(ALPHA_AMD + BETA_LINE, ["arm64"], id="one arm64 line"),
        pytest.param(BETA_LINE, ["amd64", "arm64"], id="a tool's two lines"),
    ],
)
def test_a_missing_line_is_written(sync: Sync, table: str, missing: list[str]) -> None:
    """As for a new tool: the version is right everywhere, and only the lines lack."""
    sync.write(table, DOCKERFILE)
    done, errors = sync(dry_run=True)
    assert done is False
    named = re.findall(r"has no line for (\S+)", errors)
    assert named == [_alpha("1.2.3", arch) for arch in missing]
    assert (sync.files(), sync.asked) == ((table, DOCKERFILE), [])

    sync.releases["repos/acme/alpha/releases/tags/v1.2.3"] = _alpha_files("1.2.3")
    assert sync() == (True, "")
    amd = ALPHA_AMD.replace("a" * 64, "e" * 64) if "amd64" in missing else ALPHA_AMD
    arm = ALPHA_ARM.replace("b" * 64, "f" * 64)
    assert sync.files() == (amd + arm + BETA_LINE, DOCKERFILE)
    assert len(sync.asked) == 1


def test_a_table_that_is_not_there_is_written(sync: Sync) -> None:
    sync.table.unlink()
    sync.releases = {
        "repos/acme/alpha/releases/tags/v1.2.3": _alpha_files("1.2.3"),
        "repos/acme/beta/releases/tags/v4.5.6": {"beta_linux": f"sha256:{'c' * 64}"},
    }
    assert sync(dry_run=True)[0] is False
    assert not sync.table.exists()
    assert sync() == (True, "")
    table = sync.files()[0]
    assert table and [line[:1] for line in table.splitlines()] == ["e", "f", "c"]


def test_a_dockerfile_behind_a_current_table_moves_alone(
    sync: Sync, monkeypatch
) -> None:
    table = (
        ALPHA_AMD + ALPHA_ARM + _line("9", _url("acme/beta", "v5.0.0", "beta_linux"))
    )
    sync.write(table, DOCKERFILE)
    sync.versions["beta"] = "5.0.0"
    moved = _fail_replace(monkeypatch)

    done, errors = sync(dry_run=True)
    assert done is False
    assert "The Dockerfile is out of sync with versions.yaml" in errors
    assert (sync.files(), moved) == ((table, DOCKERFILE), [])

    assert sync() == (True, "")
    assert sync.files() == (table, DOCKERFILE.replace("4.5.6", "5.0.0"))
    assert [path.name.split(".")[1] for path in moved] == ["Dockerfile"]
    assert "image_downloads.sha256 already in sync" in sync.printed
    assert sync.asked == []


def test_a_line_whose_file_is_not_downloaded_is_left_out(sync: Sync) -> None:
    url = _url("acme/gamma", "v7.8.9", "gamma")
    sync.write(IN_SYNC + _line("d", url), DOCKERFILE)
    done, errors = sync(dry_run=True)
    assert done is False
    assert f"has a line for {url}, which is not downloaded" in errors
    assert errors.count("https://") == 1

    assert sync() == (True, "")
    assert (sync.files(), sync.asked) == ((IN_SYNC, DOCKERFILE), [])
    assert f"left out the line for {url}\n" in sync.printed


@pytest.mark.parametrize("command", [True, False], ids=["command", "function"])
def test_a_dry_run_fails_over_a_table_of_the_right_length_with_a_wrong_url(
    sync: Sync, monkeypatch, command: bool
) -> None:
    """One URL has no line and one line has no URL, so there are as many of both."""
    needed = _url("acme/beta", "v4.5.6", "beta_linux")
    left_over = _url("acme/beta", "v4.4.0", "beta_linux")
    table = ALPHA_AMD + ALPHA_ARM + _line("d", left_over)
    sync.write(table, DOCKERFILE)
    # A sync that is no dry run would find its answer, and succeed.
    release = "repos/acme/beta/releases/tags/v4.5.6"
    sync.releases[release] = {"beta_linux": f"sha256:{'c' * 64}"}

    if command:
        monkeypatch.setattr(sys, "argv", ["update_versions.py", "--sync", "--dry-run"])
        assert update_versions.main() == 1
        errors = sync.capsys.readouterr().err
    else:
        done, errors = sync(dry_run=True)
        assert done is False

    assert f"has no line for {needed}\n" in errors
    assert f"has a line for {left_over}, which is not downloaded\n" in errors
    assert errors.count("https://") == 2
    assert sync.files() == (table, DOCKERFILE)
    assert (sync.asked, sync.temporary()) == ([], [])


def test_a_release_tag_needs_no_v(sync: Sync) -> None:
    dockerfile = DOCKERFILE.replace("download/v${ALPHA_", "download/${ALPHA_")
    table = IN_SYNC.replace("download/v1.2.3", "download/1.2.3")
    sync.write(table, dockerfile)
    sync.versions["alpha"] = "1.3.0"
    sync.releases["repos/acme/alpha/releases/tags/1.3.0"] = _alpha_files("1.3.0")
    assert sync() == (True, "")
    assert sync.asked == ["repos/acme/alpha/releases/tags/1.3.0"]
    table_now, _ = sync.files()
    assert table_now and table_now.count("/releases/download/1.3.0/alpha-v1.3.0.") == 2


def test_two_tools_of_one_repository_keep_their_own_lines(sync: Sync) -> None:
    """At two versions, each moved in turn: the other's lines stay byte for byte."""
    for tool in ("alpha", "beta"):
        sync.repos[tool] = "acme/suite"
    names = re.compile("acme/(alpha|beta)")
    sync.write(names.sub("acme/suite", IN_SYNC), names.sub("acme/suite", DOCKERFILE))
    beta = names.sub("acme/suite", BETA_LINE)

    sync.versions["alpha"] = "1.3.0"
    release = "repos/acme/suite/releases/tags"
    sync.releases[f"{release}/v1.3.0"] = _alpha_files("1.3.0")
    assert sync() == (True, "")
    table, _ = sync.files()
    assert table and table.count("/v1.3.0/") == 2 and table.endswith(beta)

    sync.versions["beta"] = "5.0.0"
    sync.releases[f"{release}/v5.0.0"] = {"beta_linux": f"sha256:{'9' * 64}"}
    assert sync() == (True, "")
    new_beta = _line("9", _url("acme/suite", "v5.0.0", "beta_linux"))
    assert sync.files()[0] == table.replace(beta, new_beta)
    assert sync.asked == [f"{release}/v1.3.0", f"{release}/v5.0.0"]


@both_modes
def test_a_pin_that_does_not_move_keeps_its_lines(sync: Sync, dry_run: bool) -> None:
    """`1.2.3-rc1` is a version of a download step, and not one `--sync` replaces."""
    before = tuple(text.replace("1.2.3", "1.2.3-rc1") for text in (IN_SYNC, DOCKERFILE))
    sync.write(*before)
    sync.versions["alpha"] = "1.3.0"
    done, errors = sync(dry_run)
    assert done is False
    assert "match no pin in the Dockerfile" in errors and "alpha" in errors
    # The pin is the only thing wrong.
    assert "Dockerfile line" not in errors
    assert "image_downloads.sha256 already in sync" in sync.printed
    assert (sync.files(), sync.asked) == (before, [])


def test_another_failure_does_not_part_the_two_files(sync: Sync) -> None:
    """A package versions.yaml does not list fails `--sync`; both files still move."""
    leftover = "RUN python3 -m pip install leftover==1.0\n"
    sync.write(IN_SYNC, DOCKERFILE + leftover)
    sync.move("alpha")
    done, errors = sync()
    assert done is False and "leftover==" in errors
    table, dockerfile = sync.files()
    assert table and table.count("/v1.3.0/") == 2
    assert 'ALPHA_VERSION="1.3.0"' in dockerfile


# --- What `--sync` takes for a download step -------------------------------------

GAMMA = "https://github.com/acme/gamma/releases/download/v1/gamma"
SCRIPT_CALL = "    sh /image-downloads/fetch_image_download.sh"
ALPHA_ARCH_LINE = f"    {ALPHA_ARCH} && \\\n"
#: What stands in the first line of a step, in its architecture line and in its call.
FIRST, CHOICE = "RUN ALPHA_VERSION", "ALPHA_ARCH=$(["
IN_ALPHA, IN_BETA = "acme/alpha/releases/download", "acme/beta/releases/"


def _above(line: str, *lines: str) -> tuple[str, str]:
    """An edit that puts lines above `line`."""
    return line, "".join(lines) + line


def _last(*lines: str) -> tuple[str, str]:
    """An edit that puts lines below the last step."""
    return BETA_END, BETA_END + "".join(lines)


#: An edit of DOCKERFILE, and what stands in each line that is then refused.
REFUSED: dict[str, tuple[str, ...]] = {
    # A line that names a GitHub release file, the script or the table, and is no call.
    "a marker cut by quotes": (
        *_last(f"RUN curl {GAMMA}\n".replace("releases/", 'releases/""')),
        "acme/gamma",
    ),
    "an ADD of a release file": (*_last(f"ADD {GAMMA} /g\n"), "acme/gamma"),
    "an address behind a command": (*_last(f"RUN true # {GAMMA}\n"), "acme/gamma"),
    "an address in a heredoc": (
        *_last("COPY <<EOF /g\n", f"{GAMMA}\n", "EOF\n"),
        *("COPY <<EOF", "acme/gamma"),
    ),
    "a command on the table": (
        *_last("RUN rm /image-downloads/image_downloads.sha256\n"),
        "RUN rm",
    ),
    "a copy to the script's folder": (*_last("COPY o/ image-downloads/\n"), "COPY o/"),
    "the newest release": ("download/v${BETA_VERSION}/", "latest/download/", IN_BETA),
    # A step of another form.
    "an assignment on the call's line": (
        *(ALPHA_CALL, ALPHA_CALL.replace("sh ", "ALPHA_ARCH=amd64 && sh ", 1)),
        *(CHOICE, IN_ALPHA),
    ),
    "an assignment in an if": (
        *_above(ALPHA_CALL, '    if true; then ALPHA_ARCH="amd64"; fi && \\\n'),
        *(CHOICE, IN_ALPHA),
    ),
    "an assignment in a group": (
        *_above(ALPHA_CALL, '    { ALPHA_ARCH="amd64"; } && \\\n'),
        *(CHOICE, IN_ALPHA),
    ),
    "an unset above the call": (
        *_above(ALPHA_CALL, "    unset ALPHA_ARCH && \\\n"),
        *(CHOICE, IN_ALPHA),
    ),
    "a name the shell acts on": (
        *_above(ALPHA_ARCH_LINE, '    PATH="bin" && \\\n'),
        IN_ALPHA,
    ),
    "a name with two values": (
        *_above(ALPHA_CALL, '    ALPHA_VERSION="2.0" && \\\n'),
        'ALPHA_VERSION="2.0"',
    ),
    "a name without a value": ("${ALPHA_ARCH}", "${OTHER_ARCH}", IN_ALPHA),
    "an architecture from a case": (
        ALPHA_ARCH,
        'ALPHA_ARCH=$(case $TARGETARCH in arm64) echo "arm64";; *) echo "amd64";; esac)',
        *("$(case", IN_ALPHA),
    ),
    "an architecture from uname": (ALPHA_ARCH, "ALPHA_ARCH=$(uname -m)", IN_ALPHA),
    "a version in single quotes": ('"1.2.3"', "'1.2.3'", IN_ALPHA),
    "a word that echo takes for an option": ('"1.2.3"', '"-n"', IN_ALPHA),
    "an empty line in a step": (*_above(ALPHA_ARCH_LINE, "\n"), IN_ALPHA),
    "a comment in a step": (*_above(ALPHA_ARCH_LINE, "# now\n"), IN_ALPHA),
    "a comment above the output file": (*_above(BETA_OUTPUT, "# now\n"), "# now"),
    "a second call in one RUN": (
        *_above(BETA_END, f'{SCRIPT_CALL} "{GAMMA}" \\\n', "    /g && \\\n"),
        "acme/gamma",
    ),
    "no output file": (BETA_OUTPUT, "", BETA_END.strip()),
    "an output file that ends the chain": ("beta && \\", "beta \\", "bin/beta \\"),
    "apostrophes in the quotes": ("beta_linux", "'beta_linux'", IN_BETA),
    "a file name that goes on": ("/beta_linux", "/beta\\\n_linux", IN_BETA),
    "a tag that is a parent folder": ("v${BETA_VERSION}/", "../", IN_BETA),
    "an address in a variable": (
        BETA_CALL,
        '    BASE="https://github.com/acme/beta/releases" && \\\n'
        '    URL="${BASE}/download/v${BETA_VERSION}/beta_linux" && \\\n'
        f'{SCRIPT_CALL} "${{URL}}" \\\n',
        '"${URL}"',
    ),
    # The stage, and the script's files.
    "no FROM": (FROM, "", FIRST),
    "no COPY of the script": (COPY, "", FIRST),
    "a second COPY of the script": (*_last(COPY), COPY.strip()),
    "the COPY below the first step": (f"{COPY}\n{ALPHA}", f"{ALPHA}\n{COPY}", FIRST),
    # TARGETARCH.
    "no ARG TARGETARCH": (ARG, "", FIRST),
    "the ARG in another stage": (f"{FROM}{ARG}", f"{FROM}{ARG}{FROM}", FIRST),
    "a value for TARGETARCH": (*_above(COPY, "ENV TARGETARCH=amd64\n"), "ENV"),
    "a value in quotes": (*_above(COPY, 'ENV TARGET"ARCH"=amd64\n'), "ENV"),
    # How Docker reads lines.
    "a step in the RUN above": ("bin alpha\n", "bin alpha && \\\n", "RUN BETA_VERSION"),
    "the ARG in the RUN above": (*_above(ARG, "RUN echo hi \\\n"), ARG.strip()),
    "the COPY in the RUN above": (*_above(COPY, "RUN echo hi \\\n"), COPY.strip()),
    "a FROM in the RUN above": (
        *_last("RUN echo hi \\\n", "\n", "# next\n", "FROM ubuntu:24.04 AS next\n"),
        "AS next",
    ),
    "a space behind a backslash": (*_last("RUN echo a \\ \n", "    b\n"), "RUN echo a"),
    "a marker cut by a line's end": (
        *_last(f"RUN wget {GAMMA}\n".replace("releases/", "releases/\\\n")),
        "acme/gamma",
    ),
    "a stage in small letters": (*_last("from ubuntu:24.04\n"), "from ubuntu"),
    "a stage behind a space": (*_last(" FROM ubuntu:24.04\n"), " FROM ubuntu"),
    "the ARG in a heredoc": (ARG, f"COPY <<EOF /x\n{ARG}EOF\n", "COPY <<EOF"),
    "a SHELL": (*_above(COPY, 'shell ["/bin/bash", "-c"]\n'), "shell"),
    "an escape directive": (*_above(FROM, "# escape=`\n"), "# escape"),
    "one behind a byte-order mark": (*_above(FROM, "\ufeff# Escape = `\n"), "# Escape"),
    "a syntax directive": (*_above(FROM, "#syntax=acme/other\n"), "#syntax"),
    "one of the other kind": (*_above(FROM, "// syntax=acme/other\n"), "// syntax"),
    "the ARG behind a carriage return": (ARG, f"# now\r{ARG}", "# now", FIRST),
    "the ARG behind a form feed": (ARG, f"# now\f{ARG}", FIRST),
    "the ARG behind a line separator": (ARG, f"# now\u2028{ARG}", FIRST),
    # Docker passes over such a line, and the RUN takes in the ARG.
    "a form feed above the ARG": (*_above(ARG, "RUN echo hi \\\n", "\f\n"), "\f"),
    "a no-break space above the ARG": (
        *_above(ARG, "RUN echo hi \\\n", "\u00a0# now\n"),
        "\u00a0",
    ),
}


@both_modes
@pytest.mark.parametrize("case", REFUSED)
def test_a_dockerfile_of_another_form_is_refused(
    sync: Sync, case: str, dry_run: bool
) -> None:
    """Each line that makes it one is named, and no other; nothing is written."""
    old, new, *named = REFUSED[case]
    assert DOCKERFILE.count(old) == 1
    dockerfile = DOCKERFILE.replace(old, new)
    sync.write(IN_SYNC, dockerfile)
    sync.move("alpha", "beta")

    done, errors = sync(dry_run)

    assert done is False
    lines = dockerfile.split("\n")
    expected = {
        max(n for n, line in enumerate(lines, 1) if part in line) for part in named
    }
    numbers = {int(n) for n in re.findall(r"Dockerfile line (\d+): ", errors)}
    assert numbers == expected, errors
    assert (sync.files(), sync.asked) == ((IN_SYNC, dockerfile), [])


#: What DOCKERFILE becomes, and what alpha's URL has for amd64 and for arm64.
ACCEPTED = {
    "as it is": (DOCKERFILE, "amd64", "arm64"),
    "one file for both": (
        DOCKERFILE.replace(ALPHA_ARCH, 'ALPHA_ARCH="amd64"'),
        *("amd64", "amd64"),
    ),
    "a second word": (
        DOCKERFILE.replace(
            *_above(ALPHA_CALL, '    ALPHA_BUILD_VERSION="7" && \\\n')
        ).replace("${ALPHA_ARCH}", "${ALPHA_ARCH}-${ALPHA_BUILD_VERSION}"),
        *("amd64-7", "arm64-7"),
    ),
    "tabs": (DOCKERFILE.replace("    ", "\t"), "amd64", "arm64"),
    "CRLF": (DOCKERFILE.replace("\n", "\r\n"), "amd64", "arm64"),
    "a byte-order mark": (f"\ufeff{DOCKERFILE}", "amd64", "arm64"),
}


@pytest.mark.parametrize("case", ACCEPTED)
def test_what_a_download_step_may_hold(case: str) -> None:
    text, amd64, arm64 = ACCEPTED[case]
    alpha, beta = update_versions.image_downloads(text)
    expected = [_alpha("1.2.3", amd64), _alpha("1.2.3", arm64)]
    assert [alpha.urls[arch] for arch in ("amd64", "arm64")] == expected
    assert set(beta.urls.values()) == {_url("acme/beta", "v4.5.6", "beta_linux")}


@on_linux
@pytest.mark.parametrize("case", ["the real Dockerfile", *ACCEPTED])
def test_a_step_gives_what_the_shell_makes_of_it(tmp_path: Path, case: str) -> None:
    """Its lines above the call are run by `sh`, which then prints the call's URL.

    They are assignments in the forms above, and there is no program on the PATH.
    """
    text = ACCEPTED[case][0] if case in ACCEPTED else _dockerfile()
    lines = text.replace("\r\n", "\n").split("\n")
    sh = shutil.which("sh", path=os.defpath)
    steps = update_versions.image_downloads(text)
    assert sh and steps
    for step in steps:
        *assignments, call = lines[step.first - 1 : step.call]
        url = call.split(" ")[-2]
        script = "\n".join([*assignments, f"printf '%s\\n' {url}"]).removeprefix("RUN ")
        for arch, given in step.urls.items():
            shell = subprocess.run(
                [sh, "-c", script],
                env={"PATH": str(tmp_path), "TARGETARCH": arch},
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert (shell.stdout, shell.stderr) == (f"{given}\n", "")


def test_the_documents_show_steps_that_are_read() -> None:
    for name in ("docs/VERSION_MANAGEMENT.md", ".claude/rules/docker.rules.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        runs = re.findall(r"(?ms)^RUN .*?[^\\]\n", text)
        examples = [run for run in runs if SCRIPT.name in run]
        assert len(examples) == 1, name
        text = f"{FROM}{ARG}{COPY}{examples[0]}"
        assert len(update_versions.image_downloads(text)) == 1, name


# --- The table, GitHub's answers and the two writes -------------------------------


def _arm(old: str, new: str) -> bytes:
    """ALPHA_ARM with one thing changed."""
    assert ALPHA_ARM.count(old) == 1
    return ALPHA_ARM.replace(old, new).encode()


BAD_LINES = {
    "63 digits": ALPHA_ARM[1:].encode(),
    "upper case": _arm("b" * 64, "B" * 64),
    "a NUL": _arm("b" * 64, "b" * 9 + "\0" + "b" * 55),
    "one space": _arm("  ", " "),
    "a CR": _arm("\n", "\r\n"),
    "an empty line": b"\n" + ALPHA_ARM.encode(),
    "a comment": b"# alpha\n" + ALPHA_ARM.encode(),
    "no release URL": b"b" * 64 + b"  https://?\n",
    "a query": _arm(".tar.gz", ".tar.gz?a=b"),
    "a percent sign": _arm(".linux.", "%2Elinux."),
    "a third field": _arm(".tar.gz", ".tar.gz x"),
    "not UTF-8": b"\xff" + ALPHA_ARM.encode(),
    "a second line": ALPHA_AMD.encode(),
    "a second value": ALPHA_AMD.replace("a" * 64, "0" * 64).encode(),
}


@both_modes
@pytest.mark.parametrize("case", BAD_LINES)
def test_a_bad_line_in_the_table_stops_the_sync(
    sync: Sync, case: str, dry_run: bool
) -> None:
    table = ALPHA_AMD.encode() + BAD_LINES[case] + BETA_LINE.encode()
    sync.table.write_bytes(table)
    sync.move("beta")
    done, errors = sync(dry_run)
    assert done is False
    why = "is a second line for" if case.startswith("a second") else "is not `<64"
    assert f"image_downloads.sha256 line 2 {why}" in errors, errors
    assert sync.table.read_bytes() == table
    assert sync.dockerfile.read_bytes() == DOCKERFILE.encode()
    assert sync.asked == []


@both_modes
@pytest.mark.parametrize(
    ("old", "new", "named"),
    [
        (b"COPY", b"ENV TARGETARCH=amd64\nCOPY", {4: ": only `ARG TARGETARCH`"}),
        (b"COPY", b"# caf\xe9\nCOPY", {4: " is not UTF-8\n"}),
        (b"beta_linux", b"beta\xe9_linux", {13: " is not UTF-8\n"}),
        (
            b"COPY",
            b"# caf\xe9\nENV TARGETARCH=amd64\nCOPY",
            {4: " is not UTF-8\n", 5: ": only `ARG TARGETARCH`"},
        ),
    ],
    ids=["another form", "not UTF-8", "not UTF-8 in a call", "both"],
)
def test_the_refused_lines_of_both_files_are_named_in_one_run(
    sync: Sync, monkeypatch, old: bytes, new: bytes, named: dict, dry_run: bool
) -> None:
    dockerfile = DOCKERFILE.encode().replace(old, new)
    table = ALPHA_AMD.encode() + b"# alpha\n" + BETA_LINE.encode() + b"\xff\n"
    sync.dockerfile.write_bytes(dockerfile)
    sync.table.write_bytes(table)
    options = ["--sync", "--dry-run"] if dry_run else ["--sync"]
    monkeypatch.setattr(sys, "argv", ["update_versions.py", *options])

    assert update_versions.main() == 1

    errors = sync.capsys.readouterr().err
    lines = re.findall(r"(Dockerfile|image_downloads\.sha256) line (\d+)", errors)
    expected = [("Dockerfile", str(number)) for number in named]
    assert lines == [*expected, (TABLE.name, "2"), (TABLE.name, "4")], errors
    for number, why in named.items():
        assert f"Dockerfile line {number}{why}" in errors
    assert "Traceback" not in errors and "match no pin" not in errors
    assert sync.dockerfile.read_bytes() == dockerfile
    assert (sync.table.read_bytes(), sync.asked) == (table, [])


@pytest.mark.parametrize(
    ("answer", "why"),
    [
        pytest.param(FileNotFoundError(2, "gh"), "gh could not be run", id="no gh"),
        pytest.param(PermissionError(13, "gh"), "gh could not be run", id="not ours"),
        pytest.param(subprocess.TimeoutExpired("gh", 30), "30 seconds", id="timeout"),
        pytest.param((1, "{}", "HTTP 404"), "exited with 1: HTTP 404", id="error"),
        pytest.param((0, "<html>", ""), "listed no release files", id="not JSON"),
        pytest.param((0, "{}", ""), "listed no release files", id="no assets"),
        pytest.param({"beta_other": f"sha256:{'e' * 64}"}, "no file of", id="no file"),
        pytest.param({"beta_linux": None}, "None", id="no digest"),
        pytest.param({"beta_linux": f"sha512:{'e' * 64}"}, "sha512", id="other hash"),
        pytest.param({"beta_linux": f"sha256:{'e' * 63}"}, "eee'", id="63 digits"),
    ],
)
@pytest.mark.parametrize("alpha_moves_too", [False, True])
def test_a_version_does_not_move_without_its_values(
    sync: Sync, answer: object, why: str, alpha_moves_too: bool
) -> None:
    """Neither file changes, also not for another tool whose values are there."""
    sync.move("beta", *(["alpha"] if alpha_moves_too else []))
    sync.releases[BETA_500] = answer

    done, errors = sync()

    assert done is False
    assert sync.files() == (IN_SYNC, DOCKERFILE)
    url = _url("acme/beta", "v5.0.0", "beta_linux")
    assert f"No sha256 for {url}: " in errors and why in errors, errors
    assert "Wrote neither Dockerfile nor image_downloads.sha256" in errors


def test_an_upper_case_digest_is_written_in_lower_case(sync: Sync) -> None:
    sync.versions["beta"] = "5.0.0"
    sync.releases[BETA_500] = {"beta_linux": f"sha256:{'E' * 64}"}
    assert sync() == (True, "")
    beta = _line("e", _url("acme/beta", "v5.0.0", "beta_linux"))
    assert sync.files()[0] == ALPHA_AMD + ALPHA_ARM + beta


def _both_move(sync: Sync, with_table: bool = True) -> tuple[str | None, str]:
    """Versions that change both files; what the files are before."""
    sync.move("alpha", "beta")
    if not with_table:
        sync.table.unlink()
    return sync.files()


def _fill_the_disk(monkeypatch, name: str = "") -> None:
    """From now on a write stops half way: each one, or each new file for `name`."""
    write_bytes = Path.write_bytes

    def half(path: Path, content: bytes) -> int:
        if name and not path.name.startswith(f".{name}."):
            return write_bytes(path, content)
        write_bytes(path, content[: len(content) // 2])
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "write_bytes", half)


def _fail_replace(monkeypatch, *failing: int, then=None) -> list[Path]:
    """The given calls of `os.replace` fail, counted from 1. What each one moves."""
    moved: list[Path] = []

    def replace(source: Path, target: Path) -> None:
        moved.append(source)
        if len(moved) in failing:
            if then:
                then(monkeypatch)
            raise OSError(5, "Input/output error")
        os.replace(source, target)

    monkeypatch.setattr(update_versions, "os", SimpleNamespace(replace=replace))
    return moved


def _refuse_removal(monkeypatch, name: str = "") -> None:
    """From now on no file can be removed: none at all, or none of this name."""
    unlink = Path.unlink

    def refuse(path: Path, missing_ok: bool = False) -> None:
        if name and path.name != name:
            return unlink(path, missing_ok)
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(Path, "unlink", refuse)


@pytest.mark.parametrize("with_table", [True, False])
@pytest.mark.parametrize("name", ["image_downloads.sha256", "Dockerfile"])
@pytest.mark.parametrize("what", ["write", "replace"])
def test_a_failure_leaves_both_files_as_they_were(
    sync: Sync, monkeypatch, what: str, name: str, with_table: bool
) -> None:
    before = _both_move(sync, with_table)
    if what == "write":
        _fill_the_disk(monkeypatch, name)
        moved = _fail_replace(monkeypatch)
    else:
        # The disk is full by then: to put the first file back takes no write.
        failing = 2 if name == "Dockerfile" else 1
        moved = _fail_replace(monkeypatch, failing, then=_fill_the_disk)
    done, errors = sync()
    assert done is False
    assert f"Could not write {name}: " in errors and "new content" not in errors
    assert (sync.files(), sync.temporary()) == (before, [])
    assert (moved == []) is (what == "write"), "it moved a file before all were written"
    # `Dockerfile*`, which tests and .dockerignore look for, does not match them.
    form = r"\.(Dockerfile|image_downloads\.sha256)\.\w+\.tmp"
    assert [path.name for path in moved if not re.fullmatch(form, path.name)] == []


@pytest.mark.parametrize("with_table", [True, False])
def test_a_file_that_cannot_be_put_back_is_named(
    sync: Sync, monkeypatch, with_table: bool
) -> None:
    """And so is the copy of its old content, which stays, if there was one."""
    table, dockerfile = _both_move(sync, with_table)
    _fail_replace(monkeypatch, 2, 3)
    if not with_table:
        _refuse_removal(monkeypatch, TABLE.name)
    done, errors = sync()
    assert done is False
    (told,) = re.findall(r"(?m)^.* has its new content .*$", errors)
    assert str(sync.table.resolve()) in told
    copies = sync.temporary()
    assert [copy.read_bytes().decode() for copy in copies] == ([table] if table else [])
    assert told.endswith(
        "".join(f"; its old content is in {c.resolve()}" for c in copies)
    )
    assert ("old content" in told) is with_table
    # Both are whole: the table is the new one, to its last line.
    new_table, same = sync.files()
    assert new_table and new_table != table and new_table.count("\n") == 3
    assert new_table.endswith("/releases/download/v5.0.0/beta_linux\n")
    assert same == dockerfile


@pytest.mark.parametrize("removable", [True, False], ids=["one failure", "nor removed"])
def test_a_message_that_cannot_be_printed_stops_nothing(
    sync: Sync, monkeypatch, removable: bool
) -> None:
    """Standard error may be a pipe that nobody reads."""
    before = _both_move(sync)
    _fail_replace(monkeypatch, 2)
    if not removable:
        _refuse_removal(monkeypatch)
    messages = []

    def err(message: str) -> None:
        messages.append(message)
        assert sync.files() == before, "it speaks before both files are put back"
        raise BrokenPipeError(32, "Broken pipe")

    monkeypatch.setattr(update_versions, "err", err)
    assert sync() == (False, "")
    assert sync.files() == before
    assert messages[0].startswith("Could not write Dockerfile: ")
    # The table's old and new content are moved by then, and the Dockerfile's are not.
    left = [] if removable else ["Dockerfile"] * 2
    assert [path.name.split(".")[1] for path in sync.temporary()] == left
    assert (len(messages) == 1) is removable


def test_a_temporary_file_that_stays_is_told(sync: Sync, monkeypatch) -> None:
    """And it does not hide why the sync failed."""
    _both_move(sync)
    _fail_replace(monkeypatch, 1)
    _refuse_removal(monkeypatch)
    done, errors = sync()
    assert done is False
    assert "Could not write image_downloads.sha256: " in errors
    assert len(sync.temporary()) == 4
    for path in sync.temporary():
        assert f"Could not remove the temporary file {path.resolve()}: " in errors


@pytest.mark.skipif(os.name != "posix", reason="needs links and modes")
def test_a_file_keeps_its_mode_and_a_link_stays_a_link(sync: Sync) -> None:
    _both_move(sync, with_table=False)
    real = sync.dockerfile.with_name("Dockerfile.real")
    sync.dockerfile.rename(real)
    real.chmod(0o640)
    sync.dockerfile.symlink_to(real)
    ordinary = sync.table.with_name("ordinary")
    ordinary.touch()

    assert sync() == (True, "")

    assert sync.dockerfile.is_symlink()
    assert 'BETA_VERSION="5.0.0"' in real.read_text(encoding="utf-8")
    assert real.stat().st_mode & 0o777 == 0o640
    assert sync.table.stat().st_mode == ordinary.stat().st_mode


@pytest.mark.parametrize("copy", ["", COPY], ids=["no COPY", "the script's COPY"])
def test_a_dockerfile_without_a_github_release_file_needs_no_table(
    sync: Sync, copy: str
) -> None:
    sync.table.unlink()
    sync.table.parent.rmdir()
    sync.dockerfile.write_bytes(f'{copy}RUN ALPHA_VERSION="1.2.3"\n'.encode())
    sync.versions = {"alpha": "1.3.0"}
    assert sync() == (True, "")
    assert sync(dry_run=True) == (True, "")
    assert not sync.table.parent.exists()


@both_modes
def test_without_a_dockerfile_the_table_is_left_alone(
    sync: Sync, dry_run: bool
) -> None:
    sync.dockerfile.unlink()
    sync.versions["alpha"] = "1.3.0"
    assert sync(dry_run)[0] is False
    assert sync.table.read_bytes() == IN_SYNC.encode()
    assert sync.asked == []
