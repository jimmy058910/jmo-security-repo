"""osv-scanner wired as a descriptor row (v2.0.0 Phase 4, PR O, task O1).

Measured before any of this was written (the Phase 4 plan, and O1's own):

- Given a directory on Windows, osv-scanner walks nothing (rc 128, "No package
  sources found", 2.5.1 and 2.6.0). So JMo walks the tree, pruning what it
  prunes for every walk-fed tool, and hands over each lockfile with `-L`.
- One name osv-scanner rejects in the `-L` list (`go.sum`) aborts the whole
  run: rc 127, no output, every other lockfile's findings lost. The walk's
  patterns are therefore exactly the names it accepts.
- One lockfile it cannot extract (a truncated `package-lock.json` in a
  subdirectory) does the same: rc 127, "extraction failed on specified
  lockfile", no output. So a run that fails that way is split into one run
  per lockfile, which costs the database load each time (npm ~11 s).
- A lockfile whose ecosystem has no offline database, beside one that has:
  rc **1** and NodeGoat's 304 results became **40**, deterministically (three
  runs). osv-scanner's own exit code cannot be trusted there, so the check
  is JMo's and runs before osv-scanner does.
- `--offline-vulnerabilities` alone still resolves `pom.xml` and
  `requirements.txt` transitively over the network (deps.dev; under an
  unroutable proxy: "failed resolution ... dial tcp 127.0.0.1:9"); with
  `--no-resolve` nothing is dialled and NodeGoat's 304 are unchanged.

- Go's call analysis is on by default and runs only where a Go toolchain is
  installed ("Skipping call analysis on Go code since Go is not installed"
  otherwise), hiding what it finds uncalled. `--no-call-analysis=all` removes
  that line and wins over a later `--call-analysis=rust`; an unknown value is
  accepted silently (measured, 2.6.0), so the value is pinned here.

The real-binary tests read `tests/fixtures/osv-db`: three synthetic advisories
(`JMO-TEST-2026-0001`, npm `left-pad` < 1.3.0; `JMO-TEST-2026-0002`, PyPI
`urllib3` < 1.26.5; `JMO-TEST-2026-0003`, Go `golang.org/x/text` < 0.3.8), so
they run offline and download nothing.
"""

from __future__ import annotations

import contextlib
import json
import logging
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from scripts.cli.scan_jobs import tool_loop
from scripts.cli.tool_installer import ToolInstaller
from scripts.core import osv_database, tool_runner
from scripts.core.normalize_and_report import tool_of_output
from scripts.core.osv_database import LOCKFILE_ECOSYSTEMS, database_path
from scripts.core.scan_timings import FAIL_REASONS, SKIP_REASONS, Reason, State
from scripts.core.tool_descriptors import DESCRIPTORS, VENDORED_DIRS, ExclusionStyle
from scripts.core.tool_registry import ToolInfo
from scripts.core.tool_runner import ToolResult, ToolRunner

ROOT = Path(__file__).resolve().parents[2]
FROZEN_DB = ROOT / "tests" / "fixtures" / "osv-db"

# osv-scanner v2.6.0's release assets, listed with `gh api
# repos/google/osv-scanner/releases/tags/v2.6.0 --jq '.assets[].name'` on
# 2026-09-28. A URL the installer builds must be one of these.
RELEASE_ASSETS_2_6_0 = frozenset(
    {
        "osv-scanner_darwin_amd64",
        "osv-scanner_darwin_arm64",
        "osv-scanner_linux_amd64",
        "osv-scanner_linux_arm64",
        "osv-scanner_windows_amd64.exe",
        "osv-scanner_windows_arm64.exe",
    }
)

CACHE_ENV = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"
MARKER = "extraction failed on specified lockfile"

NPM_LOCK = json.dumps(
    {
        "name": "app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {"name": "app", "version": "1.0.0"},
            # `resolved`, as npm writes it for a registry package: from 2.7.0
            # osv-scanner skips an entry without one as a local package and
            # finds nothing (osv-scalibr#2414, measured).
            "node_modules/left-pad": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
            },
        },
    }
).encode()


class TestInstallUrl:
    """Through `ToolInstaller._install_binary`, the path `jmo tools install`
    takes, stopped at the download so nothing is fetched. The release ships
    raw binaries, so there is nothing to extract."""

    @pytest.mark.parametrize(
        ("platform_key", "machine", "asset"),
        [
            ("linux", "x86_64", "osv-scanner_linux_amd64"),
            ("linux", "aarch64", "osv-scanner_linux_arm64"),
            ("macos", "x86_64", "osv-scanner_darwin_amd64"),
            ("macos", "arm64", "osv-scanner_darwin_arm64"),
            ("windows", "AMD64", "osv-scanner_windows_amd64.exe"),
            ("windows", "ARM64", "osv-scanner_windows_arm64.exe"),
        ],
    )
    def test_the_url_names_a_real_asset(
        self, tmp_path, platform_key, machine, asset
    ) -> None:
        installer = ToolInstaller(install_dir=tmp_path)
        installer.platform = platform_key
        urls: list[str] = []

        def capture(url: str, dest: Path) -> None:
            urls.append(url)
            return None  # "no download tool": _install_binary stops here

        info = ToolInfo(
            name="osv-scanner",
            version="2.6.0",
            description="",
            category="binary_tools",
        )
        with (
            patch("platform.machine", return_value=machine),
            patch.object(installer, "_get_download_command", side_effect=capture),
        ):
            installer._install_binary("osv-scanner", info, time.time())

        assert urls == [
            "https://github.com/google/osv-scanner/releases/download/v2.6.0/" + asset
        ]
        assert asset in RELEASE_ASSETS_2_6_0


class TestDescriptor:
    def test_it_is_walk_fed_with_exactly_the_names_osv_scanner_accepts(self) -> None:
        """Derived from the lockfile map, so a pattern cannot name a file the
        map has no ecosystem for, or the reverse."""
        d = DESCRIPTORS["osv-scanner"]
        assert d.exclusion_style is ExclusionStyle.WALK
        assert d.exclusion_flag is None
        assert d.file_patterns == tuple(f"**/{name}" for name in LOCKFILE_ECOSYSTEMS)
        assert d.excluded_vendored == VENDORED_DIRS
        assert d.target_types == frozenset({"repo", "gitlab"})

    def test_no_lockfile_is_a_skip_and_a_missing_database_a_failure(self) -> None:
        """G8: a repository with no lockfile is not clean, it was not read."""
        assert DESCRIPTORS["osv-scanner"].no_files_reason is Reason.NO_LOCKFILE
        assert Reason.NO_LOCKFILE.value == "no lockfile"
        assert Reason.NO_LOCKFILE in SKIP_REASONS
        assert Reason.NO_OFFLINE_DB.value == "offline database missing"
        assert Reason.NO_OFFLINE_DB in FAIL_REASONS
        assert Reason.NO_OFFLINE_DB not in SKIP_REASONS

    def test_its_empty_result_is_an_empty_sarif_document(self) -> None:
        assert DESCRIPTORS["osv-scanner"].stub == {"version": "2.1.0", "runs": []}

    def test_the_probe_reads_osv_scanners_own_version(self) -> None:
        """`osv-scanner --version` prints its library's version on the next
        line; the probe must not take that one."""
        pattern = DESCRIPTORS["osv-scanner"].version_probe.pattern
        printed = (
            "osv-scanner version: 2.6.0\nosv-scalibr version: 0.5.2\n"
            "commit: e840a6e8\nbuilt at: 2026-09-14T01:44:58Z\n"
        )
        assert pattern.search(printed).group(1) == "2.6.0"
        assert DESCRIPTORS["osv-scanner"].version_probe.command is None

    def test_it_follows_yara_x_now_grype_has_left(self) -> None:
        names = list(DESCRIPTORS)
        assert names[names.index("yara-x") + 1] == "osv-scanner"


# --- through the scan loop ------------------------------------------------------


def _cache(tmp_path: Path, monkeypatch, *ecosystems: str) -> Path:
    """A cache holding a (placeholder) database for each of `ecosystems`."""
    cache = tmp_path / "osv-db"
    cache.mkdir()
    for ecosystem in ecosystems:
        path = database_path(ecosystem, cache)
        path.parent.mkdir(parents=True)
        path.write_bytes(b"PK")
    monkeypatch.setattr(osv_database, "cache_dir", lambda: cache)
    return cache


def _plant(repo: Path, files) -> None:
    for rel in files:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(NPM_LOCK if rel.endswith(".json") else b"x==1.0\n")


class Scripted:
    """A runner whose results a test scripts, round by round."""

    def __init__(self, respond=None):
        self.rounds: list[list] = []
        self.respond = respond or (lambda definition, round_no: _ok(definition))

    def __call__(self, tools, progress_callback=None):
        self.rounds.append(list(tools))
        round_no = len(self.rounds)
        respond = self.respond

        class Runner:
            def run_all_parallel(self_inner):
                return [respond(d, round_no) for d in tools]

        return Runner()


def _ok(definition, seconds: float = 1.0) -> ToolResult:
    return ToolResult(
        tool=definition.name,
        status="success",
        returncode=1,
        duration=seconds,
        output_file=definition.output_file,
    )


def _failed(definition, stderr: str, seconds: float = 1.0) -> ToolResult:
    return ToolResult(
        tool=definition.name,
        status="error",
        returncode=127,
        stderr=stderr,
        duration=seconds,
        output_file=definition.output_file,
        error_message="Return code 127 not in (0, 1)",
        failure="crash",
    )


def _lockfiles(definition) -> list[str]:
    """The lockfile paths a definition hands osv-scanner, each `-L :<path>`:
    osv-scanner reads `-L` as `[parse-as:]path`, so without the leading colon
    `-L a:b/package-lock.json` is `b/package-lock.json` parsed as `a` (rc 127,
    no output, measured on Linux)."""
    command = definition.command
    values = [command[i + 1] for i, tok in enumerate(command) if tok == "-L"]
    assert all(v.startswith(":") for v in values), values
    return [v[1:] for v in values]


def _run(repo: Path, out: Path, runner, results_tree=None, per_tool_config=None):
    return tool_loop.run_tools(
        tools=["osv-scanner"],
        target_type="repo",
        target=repo,
        target_label="t",
        out_dir=out,
        timeout=60,
        retries=0,
        per_tool_config=per_tool_config or {},
        allow_missing_tools=False,
        runner_cls=runner,
        find_tool_func=lambda name: (
            "/bin/osv-scanner" if name == "osv-scanner" else None
        ),
        repo_root=repo,
        results_name="results" if results_tree else None,
        results_tree=results_tree,
    )


# Relative path -> whether osv-scanner must be handed it.
PLANTED = {
    "package-lock.json": True,
    "services/api/requirements.txt": True,
    "services/api/requirements-dev.txt": True,
    "tools/go.mod": True,
    # Vendored trees: pruned by the walk, as for every walk-fed tool.
    "node_modules/left-pad/package-lock.json": False,
    "vendor/lib/requirements.txt": False,
    ".venv/lib/requirements.txt": False,
    # JMo's own results directory inside the tree (#1156, Review Focus 2).
    "results/individual-repos/old/package-lock.json": False,
    # Names osv-scanner rejects: one of them aborts the whole run.
    "package.json": False,
    "tools/go.sum": False,
    "pyproject.toml": False,
    "services/api/requirements.in": False,
}


def test_one_run_reads_every_lockfile_relative_to_the_root(
    tmp_path, monkeypatch
) -> None:
    """A relative repository and out_dir, so every path the command carries
    must survive osv-scanner running from the repository."""
    cache = _cache(tmp_path, monkeypatch, "npm", "PyPI", "Go")
    monkeypatch.chdir(tmp_path)
    repo = Path("repo")
    _plant(repo, PLANTED)
    out = Path("repo") / "results" / "individual-repos" / "repo"
    out.mkdir(parents=True)
    runner = Scripted()

    rows = _run(repo, out, runner, results_tree=(tmp_path / "repo/results").resolve())

    ((definition,),) = runner.rounds
    assert definition.command[:11] == [
        "/bin/osv-scanner",
        "scan",
        "source",
        "--format",
        "sarif",
        "--output-file",
        # Absolute: the tool runs from the repository, not from here.
        str((tmp_path / out / "osv-scanner.json").absolute()),
        # Scans never download (decision 6), and never resolve over the
        # network: `pom.xml` and `requirements.txt` dial deps.dev without it.
        "--offline-vulnerabilities",
        "--no-resolve",
        # A lockfile with no packages is rc 128 and no report without it
        # (measured); JMo has already found the lockfile, so it is clean.
        "--allow-no-lockfiles",
        # Call analysis runs only where a Go toolchain is installed and hides
        # what it finds uncalled: a result that depends on the machine.
        "--no-call-analysis=all",
    ]
    lockfiles = _lockfiles(definition)
    assert definition.command[11:] == [a for f in lockfiles for a in ("-L", ":" + f)]
    assert sorted(lockfiles) == sorted(rel for rel, kept in PLANTED.items() if kept)
    assert all(not Path(f).is_absolute() and "\\" not in f for f in lockfiles)
    assert definition.cwd == (tmp_path / "repo").resolve()
    assert definition.env == {CACHE_ENV: str(cache)}
    assert definition.output_file == out / "osv-scanner.json"
    assert definition.capture_stdout is False
    # 1 is findings; 127 is an error and 128 "no package sources found".
    assert definition.ok_return_codes == (0, 1)
    assert rows["osv-scanner"].state is State.RAN


def test_the_users_flags_come_before_the_lockfiles(tmp_path, monkeypatch) -> None:
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json"])
    runner = Scripted()

    _run(
        repo,
        tmp_path,
        runner,
        per_tool_config={"osv-scanner": {"flags": ["--verbosity", "error"]}},
    )

    command = runner.rounds[0][0].command
    assert command.index("--verbosity") < command.index("-L")


def test_a_user_flag_cannot_move_its_report_or_download_mid_scan() -> None:
    from scripts.cli.scan_utils import tool_flags

    flags = [
        "--output-file",
        "elsewhere.sarif",
        "--download-offline-databases",
        "--verbosity",
        "error",
    ]

    assert tool_flags({"osv-scanner": {"flags": flags}}, "osv-scanner") == [
        "--verbosity",
        "error",
    ]


@pytest.mark.parametrize(
    "files",
    [
        # juice-shop at 1618a611: package.json and `package-lock=false`.
        {"package.json": b"{}", ".npmrc": b"package-lock=false\n"},
        {"lib.py": b"x = 1\n"},
        # Only names osv-scanner rejects.
        {"pyproject.toml": b"[project]\n", "go.sum": b"", "Pipfile": b""},
        # Lockfiles that are not the repository's own.
        {"lib.py": b"x = 1\n", "node_modules/x/package-lock.json": NPM_LOCK},
    ],
)
def test_a_repository_without_a_lockfile_is_skipped_and_says_why(
    tmp_path, monkeypatch, files
) -> None:
    """G8: `skipped:no lockfile`, honest, not a clean run."""
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    for rel, data in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(data)
    out = tmp_path / "out"
    out.mkdir()
    runner = Scripted()

    rows = _run(repo, out, runner)

    assert runner.rounds == [[]]
    assert rows["osv-scanner"].label == "skipped:no lockfile"
    assert json.loads((out / "osv-scanner.json").read_bytes()) == {
        "version": "2.1.0",
        "runs": [],
    }


def test_a_name_it_does_not_read_exactly_is_never_handed_over(
    tmp_path, monkeypatch, caplog
) -> None:
    """Review I1. On Windows the walk's glob ignores case, so it found
    `Requirements.txt`; handed over beside a `package-lock.json` it cost both
    files' findings (rc 127, "could not determine extractor", no output, no
    split: measured, 2.6.0). Only exactly spelled names reach osv-scanner, and
    what is left out is named."""
    _cache(tmp_path, monkeypatch, "npm", "PyPI")
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json", "a/Requirements.txt", "b/requirements.TXT"])
    runner = Scripted()

    with caplog.at_level(logging.WARNING, logger="scripts.cli.scan_jobs.tool_loop"):
        _run(repo, tmp_path, runner)

    ((definition,),) = runner.rounds
    assert _lockfiles(definition) == ["package-lock.json"]
    if sys.platform == "win32":  # the only platform whose glob found them
        assert "a/Requirements.txt" in caplog.text
        assert "b/requirements.TXT" in caplog.text
        assert "NOT scanned" in caplog.text


@pytest.mark.parametrize(
    ("refused", "read"),
    [
        ("Requirements.txt", "requirements.txt"),
        ("requirements.TXT", "requirements-dev.txt"),
        ("Package-Lock.json", "package-lock.json"),
        ("cargo.lock", "Cargo.lock"),
    ],
)
def test_only_the_exact_spelling_is_a_name_it_reads(refused, read) -> None:
    """The row's name test, on every platform: osv-scanner picks its extractor
    by the exact name, so the scan loop must too."""
    reads = DESCRIPTORS["osv-scanner"].accepts_name
    assert reads(refused) is False
    assert reads(read) is True


def test_the_walk_names_a_file_its_patterns_found_only_by_ignoring_case(
    tmp_path, caplog
) -> None:
    """Windows' glob ignores case, so `**/requirements*.txt` found
    `Requirements.txt`, which osv-scanner rejects: it is left out and named.
    A case-blind glob stands in for Windows', so every platform runs this."""

    class CaseBlind(type(tmp_path)):
        def glob(self, pattern, **kwargs):
            return super().glob(pattern, case_sensitive=False)

    for rel in ("a/requirements.txt", "b/Requirements.txt"):
        (tmp_path / rel).parent.mkdir()
        (tmp_path / rel).write_bytes(b"x==1\n")

    with caplog.at_level(logging.WARNING, logger="scripts.cli.scan_jobs.tool_loop"):
        found = tool_loop.collect_files(
            CaseBlind(tmp_path),
            ("**/requirements*.txt",),
            "osv-scanner",
            accepts_name=DESCRIPTORS["osv-scanner"].accepts_name,
        )

    assert [Path(f).relative_to(tmp_path).as_posix() for f in found] == [
        "a/requirements.txt"
    ]
    assert "b/Requirements.txt" in caplog.text
    assert "NOT scanned" in caplog.text


def test_the_walk_leaves_out_what_the_name_test_refuses_as_spelled(
    tmp_path, caplog
) -> None:
    """A file the patterns match exactly as spelled, which the name test
    refuses, is one the tool does not read by design: left out, without the
    WARNING, which says a name was spelled with another case."""
    for name in ("requirements.txt", "notes.txt"):
        (tmp_path / name).write_bytes(b"x==1\n")

    with caplog.at_level(logging.WARNING, logger="scripts.cli.scan_jobs.tool_loop"):
        found = tool_loop.collect_files(
            tmp_path,
            ("**/*.txt",),
            "osv-scanner",
            accepts_name=DESCRIPTORS["osv-scanner"].accepts_name,
        )

    assert [Path(f).name for f in found] == ["requirements.txt"]
    assert "NOT scanned" not in caplog.text


@pytest.mark.parametrize(
    "files",
    [
        # OSV publishes no ConanCenter database.
        ["conan.lock"],
        # Only names osv-scanner would reject for their case.
        ["Requirements.txt"],
    ],
)
def test_nothing_it_reads_exactly_is_no_lockfile(tmp_path, monkeypatch, files) -> None:
    _cache(tmp_path, monkeypatch, "npm", "PyPI")
    repo = tmp_path / "repo"
    _plant(repo, files)
    (repo / "lib.py").write_bytes(b"x = 1\n")
    runner = Scripted()

    rows = _run(repo, tmp_path, runner)

    assert runner.rounds == [[]]
    assert rows["osv-scanner"].label == "skipped:no lockfile"


def test_a_lockfile_in_the_results_directory_is_not_read(tmp_path, monkeypatch) -> None:
    """Review Focus 2: an earlier scan's `results/` inside the repository,
    scanned with `--results-dir <repo>/results`. Its lockfile-shaped file is
    JMo's own output, not the repository's."""
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["results/individual-repos/old/package-lock.json"])
    (repo / "lib.py").write_bytes(b"x = 1\n")
    out = repo / "results" / "individual-repos" / "repo"
    out.mkdir(parents=True)
    runner = Scripted()

    rows = _run(repo, out, runner, results_tree=(repo / "results").resolve())

    assert runner.rounds == [[]]
    assert rows["osv-scanner"].label == "skipped:no lockfile"


# --- the offline database, checked before the run (osv-scanner's own exit code can't be trusted) ------------------


def test_with_no_database_osv_scanner_does_not_run(tmp_path, monkeypatch) -> None:
    _cache(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json", "api/requirements.txt"])
    out = tmp_path / "out"
    out.mkdir()
    runner = Scripted()

    row = _run(repo, out, runner)["osv-scanner"]

    assert runner.rounds == [[]]
    assert row.label == "failed:offline database missing"
    assert "npm (package-lock.json)" in row.detail
    assert "PyPI (api/requirements.txt)" in row.detail
    assert "jmo tools update" in row.detail
    # Nothing that reads like a clean run: no empty result was written.
    assert not (out / "osv-scanner.json").exists()


def test_with_a_partial_database_the_lockfiles_it_covers_still_run(
    tmp_path, monkeypatch
) -> None:
    """Handed to osv-scanner together, a Cargo.lock with no crates.io database
    cost 264 of NodeGoat's 304 npm results with rc 1 (measured). So it is kept
    out of the run, and the row says what was not read."""
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json", "native/Cargo.lock"])
    runner = Scripted(lambda d, n: _ok(d, seconds=4.0))

    row = _run(repo, tmp_path, runner)["osv-scanner"]

    ((definition,),) = runner.rounds
    assert _lockfiles(definition) == ["package-lock.json"]
    assert row.label == "failed:offline database missing"
    assert "crates.io (native/Cargo.lock)" in row.detail
    assert "jmo tools update" in row.detail
    assert "npm" not in row.detail
    assert (row.seconds, row.invocations) == (4.0, 1)


def test_a_partial_database_and_a_failed_run_are_both_named(
    tmp_path, monkeypatch
) -> None:
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json", "Cargo.lock"])
    runner = Scripted(lambda d, n: _failed(d, "something else went wrong"))

    row = _run(repo, tmp_path, runner)["osv-scanner"]

    assert row.label == "failed:offline database missing"
    assert "crates.io (Cargo.lock)" in row.detail
    assert "Return code 127" in row.detail


# --- one broken lockfile (Review Focus 1) ---------------------------------------


EXTRACTION_ERROR = (
    "Error during extraction: (extracting as javascript/packagelockjson) "
    "C:/r/sub/package-lock.json: could not extract: unexpected end of JSON "
    "input\n" + MARKER + "\n"
)


def test_one_broken_lockfile_costs_only_its_own_findings(tmp_path, monkeypatch) -> None:
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json", "sub/package-lock.json"])
    out = tmp_path / "out"
    out.mkdir()

    def respond(d, round_no):
        if round_no == 1:
            return _failed(d, EXTRACTION_ERROR, seconds=10.0)
        if _lockfiles(d) == ["sub/package-lock.json"]:
            return _failed(d, EXTRACTION_ERROR)
        return _ok(d)

    runner = Scripted(respond)

    row = _run(repo, out, runner)["osv-scanner"]

    combined, each = runner.rounds
    assert sorted(_lockfiles(combined[0])) == [
        "package-lock.json",
        "sub/package-lock.json",
    ]
    assert sorted(_lockfiles(d)[0] for d in each) == [
        "package-lock.json",
        "sub/package-lock.json",
    ]
    assert all(len(_lockfiles(d)) == 1 for d in each)
    outputs = [d.output_file for d in each]
    assert len(set(outputs)) == 2
    assert out / "osv-scanner.json" not in outputs
    # The report reads each one with osv-scanner's adapter.
    assert all(p.parent == out and tool_of_output(p) == "osv-scanner" for p in outputs)
    assert all(d.env == combined[0].env and d.cwd == combined[0].cwd for d in each)
    assert all(d.command[:6] == combined[0].command[:6] for d in each)
    # Failed, naming only the lockfile that could not be read.
    assert row.state is State.FAILED
    assert row.reason is Reason.EXIT_CODE
    assert row.detail == (
        "sub/package-lock.json: Return code 127 not in (0, 1); "
        f"stderr: {EXTRACTION_ERROR.strip()}"
    )
    # The combined run's time is part of what the row cost.
    assert (row.invocations, row.seconds) == (3, 12.0)


def test_each_run_of_the_split_costs_the_gate_its_database(
    tmp_path, monkeypatch
) -> None:
    """Each run of the per-lockfile round loads its ecosystem's whole database
    (#1373): 21 npm lockfiles with one truncated held 2,447 MB, 4 runs at once
    of about 600 MB each (measured, Phase 7 B1). Each is a run the scan's
    memory gate admits at osv-scanner's measured cost, as the combined run is,
    so a 700 MB budget holds the round to one at a time."""
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json", "a/package-lock.json", "b/package-lock.json"])
    out = tmp_path / "out"
    out.mkdir()

    def respond(d, round_no):
        return _failed(d, EXTRACTION_ERROR) if round_no == 1 else _ok(d)

    runner = Scripted(respond)
    _run(repo, out, runner)

    combined, each = runner.rounds
    assert len(each) == 3
    cost = DESCRIPTORS["osv-scanner"].memory_mb
    assert cost >= 600
    assert [d.memory_mb for d in [*combined, *each]] == [cost] * 4


def test_a_split_leaves_no_output_of_an_earlier_scan_behind(
    tmp_path, monkeypatch
) -> None:
    """The report reads every `osv-scanner.*.json` in the directory. The
    combined run failed, so an `osv-scanner.json` there is an earlier scan's;
    a numbered output this scan did not write is too."""
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json", "sub/package-lock.json"])
    out = tmp_path / "out"
    out.mkdir()
    (out / "osv-scanner.json").write_bytes(b"earlier")
    (out / "osv-scanner.part9.json").write_bytes(b"earlier")
    (out / "trivy.json").write_bytes(b"another tool's")

    runner = Scripted(lambda d, n: _failed(d, EXTRACTION_ERROR) if n == 1 else _ok(d))
    _run(repo, out, runner)

    assert sorted(p.name for p in out.glob("*.json")) == [
        "scan-timings.json",
        "trivy.json",
    ]


def test_an_earlier_splits_outputs_go_when_one_run_reads_everything(
    tmp_path, monkeypatch
) -> None:
    """A later scan whose one run succeeds, or which has a single lockfile, must
    not also report what an earlier scan's split runs wrote."""
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json"])
    out = tmp_path / "out"
    out.mkdir()
    (out / "osv-scanner.part1.json").write_bytes(b"earlier")
    (out / "osv-scanner.part2.json").write_bytes(b"earlier")

    _run(repo, out, Scripted())

    assert not list(out.glob("osv-scanner.part*.json"))


@pytest.mark.parametrize(
    ("returncode", "stderr"),
    [
        (127, "could not load db for npm ecosystem"),
        # The marker under another exit code is not the failure it marks.
        (2, EXTRACTION_ERROR),
    ],
)
def test_a_failure_that_is_not_a_broken_lockfile_is_not_split(
    tmp_path, monkeypatch, returncode, stderr
) -> None:
    """osv-scanner exits 127 for any error; a split costs a database load per
    lockfile, so only the failure a split can recover from is split."""
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json", "sub/package-lock.json"])

    def respond(d, round_no):
        result = _failed(d, stderr)
        result.returncode = returncode
        return result

    runner = Scripted(respond)

    row = _run(repo, tmp_path, runner)["osv-scanner"]

    assert len(runner.rounds) == 1
    assert row.label == "failed:unaccepted exit code"
    assert row.invocations == 1


def test_a_single_broken_lockfile_has_nothing_to_split_and_is_named(
    tmp_path, monkeypatch
) -> None:
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["app/package-lock.json"])
    runner = Scripted(lambda d, n: _failed(d, EXTRACTION_ERROR))

    row = _run(repo, tmp_path, runner)["osv-scanner"]

    assert len(runner.rounds) == 1
    assert row.state is State.FAILED
    assert row.detail == (
        "app/package-lock.json: Return code 127 not in (0, 1); "
        f"stderr: {EXTRACTION_ERROR.strip()}"
    )


# --- what a failed row still kept (#1369) ---------------------------------------


def _sarif(results: int) -> bytes:
    """A report of `results` findings, in the shape osv-scanner's adapter reads."""
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "osv-scanner",
                            "rules": [{"id": "JMO-TEST-2026-0001"}],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "JMO-TEST-2026-0001",
                            "ruleIndex": 0,
                            "message": {
                                "text": f"Package 'left-pad@1.0.{n}' is vulnerable "
                                "to 'JMO-TEST-2026-0001'."
                            },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "package-lock.json"}
                                    }
                                }
                            ],
                        }
                        for n in range(results)
                    ],
                }
            ],
        }
    ).encode()


def _writing(report: bytes):
    """A run that succeeded and wrote `report`."""

    def ok(definition) -> ToolResult:
        Path(definition.output_file).write_bytes(report)
        return _ok(definition)

    return ok


def _split(repo: Path, out: Path, readable):
    """The broken-lockfile shape: the combined run and `sub/`'s fail, the
    readable lockfile's run answers with `readable`."""

    def respond(d, round_no):
        if round_no == 1 or _lockfiles(d) == ["sub/package-lock.json"]:
            return _failed(d, EXTRACTION_ERROR)
        return readable(d)

    _plant(repo, ["package-lock.json", "sub/package-lock.json"])
    return _run(repo, out, Scripted(respond))["osv-scanner"]


def test_a_broken_lockfile_leaves_the_others_findings_on_the_row(
    tmp_path, monkeypatch, caplog
) -> None:
    """NodeGoat with a truncated lockfile beside its own: the row is failed,
    and the 292 findings the other lockfile produced reached the report while
    the target read as having contributed none. The row now carries them."""
    _cache(tmp_path, monkeypatch, "npm")
    out = tmp_path / "out"
    out.mkdir()

    with caplog.at_level(logging.ERROR, logger="scripts.cli.scan_utils"):
        row = _split(tmp_path / "repo", out, _writing(_sarif(2)))

    assert row.label == "failed:unaccepted exit code"
    assert row.detail == (
        "sub/package-lock.json: Return code 127 not in (0, 1); "
        f"stderr: {EXTRACTION_ERROR.strip()}"
    )
    assert row.kept_findings == 2
    # The failed run's line speaks for that run: the tool's other run's
    # findings are in this scan.
    (line,) = [r.getMessage() for r in caplog.records if "127" in r.getMessage()]
    assert "did NOT contribute findings" not in line, line
    assert "MISSING from this scan" in line, line


@pytest.mark.parametrize(
    "report",
    [_sarif(0), b"not a report", b'{"not": "sarif"}'],
    ids=["clean", "not-json", "not-sarif"],
)
def test_a_readable_lockfile_that_found_nothing_keeps_nothing(
    tmp_path, monkeypatch, report
) -> None:
    """What reaches the report is what counts: a clean report, or one its
    adapter cannot read, adds nothing to it. JSON that is not SARIF is one
    its adapter raises on, and must not take the scan down with it."""
    _cache(tmp_path, monkeypatch, "npm")
    out = tmp_path / "out"
    out.mkdir()

    row = _split(tmp_path / "repo", out, _writing(report))

    assert row.state is State.FAILED
    assert row.kept_findings == 0


@pytest.mark.parametrize("found", [2, 0], ids=["vulnerable", "clean"])
def test_a_readable_lockfile_beside_a_truncated_one_makes_the_target_partial(
    tmp_path, monkeypatch, found
) -> None:
    """The pair measured through `jmo scan --repo`: the readable lockfile's
    run worked either way. Vulnerable, the target was partial and exited 0;
    clean, it exited 1, said "every tool failed" and was not stored. A run
    that worked makes the target partial, whatever it found."""
    from scripts.cli.scan_orchestrator import TARGET_PARTIAL, classify_target_outcome

    _cache(tmp_path, monkeypatch, "npm")
    out = tmp_path / "out"
    out.mkdir()

    row = _split(tmp_path / "repo", out, _writing(_sarif(found)))

    assert row.label == "failed:unaccepted exit code"
    assert row.kept_findings == found
    assert classify_target_outcome({"osv-scanner": row}) == TARGET_PARTIAL


def test_a_partial_database_keeps_what_the_covered_lockfiles_found(
    tmp_path, monkeypatch
) -> None:
    """The run itself succeeded; the row is failed for the lockfile it could
    not read, decided before the run."""
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["package-lock.json", "Cargo.lock"])

    row = _run(repo, tmp_path, Scripted(lambda d, n: _writing(_sarif(3))(d)))[
        "osv-scanner"
    ]

    assert row.label == "failed:offline database missing"
    assert row.kept_findings == 3


def test_a_file_no_adapter_reads_adds_no_findings(tmp_path) -> None:
    """The report skips it, so a failed row's count skips it too."""
    from scripts.core.normalize_and_report import count_findings

    (tmp_path / "osv-scanner.json").write_bytes(_sarif(2))
    (tmp_path / "no-such-tool.json").write_bytes(_sarif(2))

    assert count_findings(tmp_path / "osv-scanner.json") == 2
    assert count_findings(tmp_path / "no-such-tool.json") == 0


def test_an_adapter_lookup_that_raises_does_not_end_the_scan(
    tmp_path, monkeypatch
) -> None:
    """Counting runs inside the target's scan. Python 3.12 raises
    PermissionError from the adapter discovery's `Path.exists()` on an
    unreadable directory (a UID-mismatched bind mount); the row is still
    written, counting nothing."""
    from scripts.core import normalize_and_report

    class Unreadable:
        def get(self, name):
            raise PermissionError(13, "Permission denied", "adapters")

    monkeypatch.setattr(normalize_and_report, "get_plugin_registry", Unreadable)
    _cache(tmp_path, monkeypatch, "npm")
    out = tmp_path / "out"
    out.mkdir()

    row = _split(tmp_path / "repo", out, _writing(_sarif(2)))

    assert row.label == "failed:unaccepted exit code"
    assert row.kept_findings == 0


def test_an_earlier_scans_report_is_not_kept(tmp_path, monkeypatch, caplog) -> None:
    """Only this scan's runs that succeeded count. A report on disk from an
    earlier scan is not a finding of this one."""
    _cache(tmp_path, monkeypatch, "npm")
    repo = tmp_path / "repo"
    _plant(repo, ["app/package-lock.json"])
    out = tmp_path / "out"
    out.mkdir()
    (out / "osv-scanner.json").write_bytes(_sarif(3))

    with caplog.at_level(logging.ERROR, logger="scripts.cli.scan_utils"):
        row = _run(repo, out, Scripted(lambda d, n: _failed(d, EXTRACTION_ERROR)))[
            "osv-scanner"
        ]

    assert row.state is State.FAILED
    assert row.kept_findings is None
    # With no run that worked, the tool contributed nothing, and says so.
    assert "did NOT contribute findings" in caplog.text


# --- npm packages with no `resolved` (#1472) ------------------------------------
#
# osv-scanner 2.7.0 read a package-lock.json entry with no `resolved` as a local
# package and never matched it: rc 0, no word of it. npm leaves `resolved` out
# of a bundled dependency, and of every registry entry under its
# `omit-lockfile-registry-resolved` setting. JMo named such lockfiles on the row
# as partly audited until 2.7.1 checked those packages again (upstream #3216,
# "Scan npm registry packages with omitted `resolved` URLs while skipping local
# workspace and `file:`/`link:` packages"). Measured 2026-11-25 against the
# frozen database: each shape in NO_RESOLVED gave no finding on 2.7.0 and the
# advisory on 2.7.1, and each in LOCAL gave none on either.

REGISTRY = "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz"
PARENT = {
    "version": "2.0.0",
    "resolved": "https://registry.npmjs.org/parent/-/parent-2.0.0.tgz",
}
OMITTED = {"node_modules/left-pad": {"version": "1.0.0", "integrity": "sha512-x"}}


def _lock(packages=None, *, v1=None) -> bytes:
    """A lockfileVersion 3 `package-lock.json`, or a version 1 one, which has
    only the nested `dependencies` npm 6 wrote."""
    if v1 is not None:
        doc = {"name": "app", "lockfileVersion": 1, "dependencies": v1}
    else:
        root = {"": {"name": "app", "version": "1.0.0"}}
        doc = {"name": "app", "lockfileVersion": 3, "packages": root | (packages or {})}
    return json.dumps(doc).encode()


# Registry packages npm wrote no `resolved` for: checked from 2.7.1.
NO_RESOLVED = {
    "omitted": ("package-lock.json", _lock(OMITTED)),
    "shrinkwrap": ("npm-shrinkwrap.json", _lock(OMITTED)),
    "bundled": (
        "package-lock.json",
        _lock(
            {
                "node_modules/parent": PARENT,
                "node_modules/parent/node_modules/left-pad": {
                    "version": "1.0.0",
                    "inBundle": True,
                },
            }
        ),
    ),
    "lockfile-v1": (
        "package-lock.json",
        _lock(v1={"left-pad": {"version": "1.0.0", "integrity": "sha512-x"}}),
    ),
    "lockfile-v1-nested": (
        "package-lock.json",
        _lock(
            v1={
                "parent": PARENT
                | {"dependencies": {"left-pad": {"version": "1.0.0", "bundled": True}}}
            }
        ),
    ),
}
# Packages that are local in fact: checked by no version.
LOCAL = {
    "workspace": _lock(
        {
            "packages/left-pad": {"name": "left-pad", "version": "1.0.0"},
            "node_modules/left-pad": {"resolved": "packages/left-pad", "link": True},
        }
    ),
    "file-tarball": _lock(
        {
            "node_modules/left-pad": {
                "version": "1.0.0",
                "resolved": "file:vendor/left-pad-1.0.0.tgz",
            }
        }
    ),
    "lockfile-v1-file": _lock(v1={"left-pad": {"version": "file:../left-pad"}}),
}


def _noting(monkeypatch, note: str) -> None:
    """osv-scanner's row with a `partly_read` of its own, so the scan loop's
    joining of that note can be read beside osv-scanner's other details. zap's
    row is the one with a real `partly_read`; osv-scanner's went with #1472."""
    from dataclasses import replace

    monkeypatch.setitem(
        DESCRIPTORS,
        "osv-scanner",
        replace(
            DESCRIPTORS["osv-scanner"],
            partly_read=lambda ctx: {"package-lock.json": note},
        ),
    )


def test_a_shortfall_and_a_partly_read_note_are_both_on_the_row(
    tmp_path, monkeypatch
) -> None:
    _cache(tmp_path, monkeypatch, "npm")
    _noting(monkeypatch, "left this out")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_bytes(_lock(OMITTED))
    (repo / "Cargo.lock").write_bytes(b"version = 3\n")

    row = _run(repo, tmp_path, Scripted())["osv-scanner"]

    assert row.label == "failed:offline database missing"
    assert "crates.io (Cargo.lock)" in row.detail
    assert "partly audited: package-lock.json (left this out)" in row.detail


def test_a_failed_run_keeps_its_own_detail_beside_the_partly_read_note(
    tmp_path, monkeypatch
) -> None:
    _cache(tmp_path, monkeypatch, "npm")
    _noting(monkeypatch, "left this out")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_bytes(_lock(OMITTED))

    row = _run(repo, tmp_path, Scripted(lambda d, n: _failed(d, "it broke")))[
        "osv-scanner"
    ]

    assert row.state is State.FAILED
    # The run's own failure first, named by its lockfile, with what the tool
    # said; then what it left out.
    failure, partial = row.detail.split("; partly audited: ")
    assert (
        failure == "package-lock.json: Return code 127 not in (0, 1); stderr: it broke"
    )
    assert partial == "package-lock.json (left this out)"


def test_osv_scanners_row_reads_no_lockfile_before_the_run() -> None:
    """Nothing it reads is left unchecked by the pinned osv-scanner, so the row
    has nothing to say before the run (#1472's note went with 2.7.0)."""
    assert DESCRIPTORS["osv-scanner"].partly_read is None


# --- a dependency installed from git (#1985) ------------------------------------
#
# osv-scanner looks one up in OSV's `GIT` database, which JMo does not download. What
# it then does was recorded with 2.7.1 (tests/fixtures/osv_scanner_git): with no other
# package vulnerable it exits 127, which read `failed:unaccepted exit code`, and beside
# a vulnerable one it exits 1, and nothing was said of the dependency it had not checked.

RECORDED = ROOT / "tests" / "fixtures" / "osv_scanner_git"
GIT_ERROR = (
    "could not load db for GIT ecosystem: unable to fetch OSV database: "
    "no offline version of the OSV database is available"
)
NPM_ERROR = GIT_ERROR.replace("GIT", "npm")
WHY = "it was installed from git, and JMo has no vulnerability database for git dependencies"
LIBSIGNAL = (
    "libsignal@6.0.0",
    f"{WHY} (source: git+ssh://github.com/whiskeysockets/libsignal-node.git"
    "#bcea72df9ec34d9d9140ab30619cf479c7c144c7)",
)
UNNAMED = (
    "a git dependency",
    "osv-scanner reported a dependency installed from git, for which JMo has no "
    "vulnerability database; it does not say which, and this lockfile may hold it",
)


def _recorded(run: str, name: str) -> str:
    return (RECORDED / run / name).read_text(encoding="utf-8")


GIT_LOCK = _recorded("a", "package-lock.json").encode()


def _standing_in(monkeypatch, respond) -> list[list[str]]:
    """osv-scanner replaced below the real `ToolRunner`, which judges the exit code.
    `respond` is given a run's lockfiles and returns its exit code, its stderr and its
    report, or None for no report. Returns the lockfiles of every run."""
    runs: list[list[str]] = []

    def run(command, *, cwd, **kwargs):
        lockfiles = _lockfiles(SimpleNamespace(command=command))
        runs.append(lockfiles)
        code, stderr, report = respond(lockfiles)
        if report is not None:
            here = report.replace("file:///work/app", cwd.as_uri())
            output = Path(command[command.index("--output-file") + 1])
            output.write_bytes(here.replace("/work/app", cwd.as_posix()).encode())
        stderr = stderr.replace("/work/app", cwd.as_posix())
        return subprocess.CompletedProcess(command, code, None, stderr)

    monkeypatch.setattr(tool_runner, "_run_bounded", run)
    return runs


def _as_recorded(run: str, stderr=None, code=None, report=None):
    """The recorded run, with what a test changes in it: such a run is built from the
    recording and was never seen."""
    said = _recorded(run, "stderr.txt")
    return (
        {"a": 127, "b": 1}[run] if code is None else code,
        said if stderr is None else stderr(said),
        _recorded(run, "osv-scanner.json") if report is None else report,
    )


def _git_scan(tmp_path, monkeypatch, files: dict[str, bytes], runner=ToolRunner):
    _cache(tmp_path, monkeypatch, "npm")
    repo, out = tmp_path / "repo", tmp_path / "out"
    out.mkdir()
    for rel, data in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(data)
    return _run(repo, out, runner)["osv-scanner"], out


def _not_checked(caplog) -> list[str]:
    said = (r.getMessage() for r in caplog.records if r.levelname == "WARNING")
    return [line for line in said if "was NOT checked" in line]


def _line(item: str, file: str, reason: str) -> str:
    return f"osv-scanner: {item} in {file} was NOT checked: {reason}"


@pytest.mark.parametrize(
    ("run", "code", "found"), [("a", 127, []), ("b", 1, ["JMO-TEST-2026-0001"])]
)
def test_a_git_dependency_is_named_and_the_rest_was_checked(
    tmp_path, monkeypatch, caplog, run, code, found
) -> None:
    """The two recorded runs. The first was a failed row, and `jmo ci` exited 1."""
    runs = _standing_in(monkeypatch, lambda lockfiles: _as_recorded(run))
    lock = _recorded(run, "package-lock.json").encode()

    row, out = _git_scan(tmp_path, monkeypatch, {"package-lock.json": lock})

    assert runs == [["package-lock.json"]]
    assert (row.label, row.exit_code, row.detail) == ("ran", code, None)
    assert _rule_ids(out / "osv-scanner.json") == found
    item, why = LIBSIGNAL
    assert _not_checked(caplog) == [_line(item, "package-lock.json", why)]
    assert row.left_out == ((item, "package-lock.json", why),)


@pytest.mark.parametrize(
    "stderr",
    [
        lambda said: said.replace("\n", "\r\n"),
        # The first four lines are known by their form: a folder can have any name.
        lambda said: said.replace("/work/app/", "/work/app/errors: failed/"),
        lambda said: said.replace("/work/app/", "/work/app/a\u2028error/"),
        lambda said: said.replace("/work/db/", "/cannot/"),
        lambda said: said.replace("for root: /", "for root: /invalid"),
        lambda said: said.replace("End status:", "End status: 0 errors,"),
        lambda said: said.replace("app/package-lock.json", "error/x").replace(
            "found 2 packages", "found 1 package"
        ),
        lambda said: said + "\n  \nSkipped a lockfile with no packages\n",
        # Each of the two `GIT` lines without the other.
        lambda said: said.replace(f"\n{GIT_ERROR}\n", "\n"),
        lambda said: said[: said.index("Error during extraction")],
    ],
    ids=[
        *("crlf", "errors", "line-separator", "cannot", "root", "status", "one"),
        *("other-line", "long-only", "short-only"),
    ],
)
def test_a_run_that_says_nothing_worse_is_accepted(
    tmp_path, monkeypatch, stderr
) -> None:
    changed = stderr(_recorded("a", "stderr.txt"))
    assert changed != _recorded("a", "stderr.txt")
    _standing_in(monkeypatch, lambda lockfiles: _as_recorded("a", stderr))

    row, _ = _git_scan(tmp_path, monkeypatch, {"package-lock.json": GIT_LOCK})

    assert (row.label, row.exit_code) == ("ran", 127)
    assert [entry.item for entry in row.left_out] == ["libsignal@6.0.0"]


def _adding(line: str):
    return lambda said: f"{said}{line}\n"


# Each alone on a line keeps the failure, in any letter case.
TROUBLE = (
    *("Error", "Failed", "Failure", "Could not", "Cannot", "Unable", "Invalid"),
    *("PANIC", "FATAL", "No offline version"),
)
NO_RESULTS = json.loads(_recorded("a", "osv-scanner.json"))
del NO_RESULTS["runs"][0]["results"]


@pytest.mark.parametrize(
    "changed",
    [
        {"stderr": lambda said: said.replace("GIT", "npm")},
        {"stderr": _adding(NPM_ERROR)},
        *({"stderr": _adding(f"yarn.lock: {word}!")} for word in TROUBLE),
        {"stderr": _adding("Scanned /x/yarn.lock file and failed to read it")},
        {"stderr": _adding("Scanned x file and found 2 packages, and failed on 1")},
        # More on the line than the message that is known.
        {"stderr": lambda said: said.replace(GIT_ERROR, f"{GIT_ERROR}; {NPM_ERROR}")},
        {"stderr": lambda said: said.replace(GIT_ERROR, f"{GIT_ERROR}; {MARKER}")},
        # And beside the two that are known.
        {"stderr": _adding(f"{GIT_ERROR}; {NPM_ERROR}")},
        {"stderr": _adding(f"{GIT_ERROR}; {MARKER}")},
        {"stderr": lambda said: ""},
        {"stderr": lambda said: said[: said.index("could not load")]},
        {"code": 128},
        {"report": "not a report"},
        {"report": "[" * 100_000},
        {"report": "[]"},
        {"report": '{"runs": []}'},
        {"report": json.dumps(NO_RESULTS)},
        {"report": json.dumps({"runs": [{"results": []}, *NO_RESULTS["runs"]]})},
        {"report": None},
    ],
    ids=[
        *("npm", "git-and-npm", *TROUBLE, "scanned-and-failed", "found-and-failed"),
        *("npm-appended", "marker-appended", "npm-beside", "marker-beside"),
        *("no-stderr", "no-git-line", "128"),
        *("not-json", "deep", "a-list", "no-runs", "no-results", "one-without"),
        "no-output-file",
    ],
)
def test_any_other_failure_stays_the_failure_it_was(
    tmp_path, monkeypatch, caplog, changed
) -> None:
    """Built from the recorded run, not recorded. All of these pass without the fix
    too: they are what accepting one kind of exit 127 must not take in."""

    def respond(lockfiles):
        code, stderr, report = _as_recorded("a", **changed)
        return code, stderr, None if changed == {"report": None} else report

    runs = _standing_in(monkeypatch, respond)

    row, out = _git_scan(tmp_path, monkeypatch, {"package-lock.json": GIT_LOCK})

    code = changed.get("code", 127)
    assert (row.label, row.exit_code) == ("failed:unaccepted exit code", code)
    assert row.detail.startswith(
        f"package-lock.json: Return code {code} not in (0, 1)"
    ), row.detail
    assert row.kept_findings is None
    assert len(runs) == 1
    assert _not_checked(caplog) == []
    assert (out / "osv-scanner.json").exists() is (changed != {"report": None})


class LastFirst(ToolRunner):
    """The runs one after another, and their results from the last to the first: a
    scan's come in the order in which they end."""

    def run_all_parallel(self):
        return self.run_all_serial()[::-1]


def test_one_run_for_two_lockfiles_names_the_one_that_holds_it(
    tmp_path, monkeypatch
) -> None:
    runs = _standing_in(monkeypatch, lambda lockfiles: _as_recorded("a"))
    files = {"api/package-lock.json": NPM_LOCK, "web/npm-shrinkwrap.json": GIT_LOCK}

    row, _ = _git_scan(tmp_path, monkeypatch, files)

    assert [sorted(run) for run in runs] == [sorted(files)]
    assert row.label == "ran"
    item, why = LIBSIGNAL
    assert row.left_out == ((item, "web/npm-shrinkwrap.json", why),)


def test_a_row_that_fails_for_another_lockfile_keeps_the_notes(
    tmp_path, monkeypatch, caplog
) -> None:
    """The truncated lockfile splits the run, and only its own run fails. Each other
    run is asked about its own lockfile, once, in the order of the lockfiles."""
    files = {
        "a/package-lock.json": GIT_LOCK,
        "b/package-lock.json": GIT_LOCK[:90],
        "c/package-lock.json": GIT_LOCK,
    }

    def respond(lockfiles):
        if "b/package-lock.json" in lockfiles:
            # The combined run names the git dependency too, and is not asked.
            return 127, _recorded("a", "stderr.txt") + EXTRACTION_ERROR, None
        return _as_recorded("a")

    runs = _standing_in(monkeypatch, respond)

    row, _ = _git_scan(tmp_path, monkeypatch, files, LastFirst)

    assert runs == [list(files), *([name] for name in files)]
    assert row.label == "failed:unaccepted exit code"
    assert row.detail.startswith("b/package-lock.json: Return code 127")
    assert "a/package-lock.json" not in row.detail
    assert row.kept_findings == 0
    item, why = LIBSIGNAL
    named = ("a/package-lock.json", "c/package-lock.json")
    assert row.left_out == tuple((item, name, why) for name in named)
    assert _not_checked(caplog) == [_line(item, name, why) for name in named]


def test_a_lockfile_with_no_database_does_not_hide_the_note(
    tmp_path, monkeypatch
) -> None:
    """That row has failed before the run, which worked."""
    _standing_in(monkeypatch, lambda lockfiles: _as_recorded("a"))
    files = {"Cargo.lock": b"version = 3\n", "package-lock.json": GIT_LOCK}

    row, _ = _git_scan(tmp_path, monkeypatch, files)

    assert row.label == "failed:offline database missing"
    assert [entry.item for entry in row.left_out] == ["libsignal@6.0.0"]


@pytest.mark.parametrize("lock", [NPM_LOCK, GIT_LOCK], ids=["none", "not-reported"])
def test_nothing_is_noted_unless_the_scanner_says_so(
    tmp_path, monkeypatch, caplog, lock
) -> None:
    """A lockfile with no git dependency, and one whose git dependency the scanner
    did not complain of: a later version may check it."""
    said = _recorded("a", "stderr.txt")
    clean = 0, said[: said.index("could not load")], _recorded("a", "osv-scanner.json")
    _standing_in(monkeypatch, lambda lockfiles: clean)

    row, _ = _git_scan(tmp_path, monkeypatch, {"package-lock.json": lock})

    assert (row.label, row.exit_code, row.left_out) == ("ran", 0, None)
    assert _not_checked(caplog) == []


@pytest.mark.parametrize(
    ("files", "named"),
    [
        ({"yarn.lock": b"x"}, ["yarn.lock"]),
        # JMo reads the names of the first, and there is no git dependency in it.
        ({"package-lock.json": NPM_LOCK, "yarn.lock": b"x"}, ["yarn.lock"]),
        ({"package-lock.json": NPM_LOCK, "npm-shrinkwrap.json": b"{"}, ["npm-s"]),
        ({"package-lock.json": b'{"packages": []}'}, ["package-lock.json"]),
        # Every lockfile can be read, and none holds one that JMo knows as one.
        ({"a/package-lock.json": NPM_LOCK, "b/package-lock.json": NPM_LOCK}, "ab"),
        # The gap that docs/KNOWN_LIMITATIONS.md names: only the npm one is.
        ({"package-lock.json": GIT_LOCK, "yarn.lock": b"x"}, None),
    ],
    ids=["yarn", "beside-npm", "broken", "other-shape", "none-found", "gap"],
)
def test_a_lockfile_whose_names_jmo_cannot_read_is_named_itself(
    tmp_path, monkeypatch, files, named
) -> None:
    _standing_in(monkeypatch, lambda lockfiles: _as_recorded("a"))

    row, _ = _git_scan(tmp_path, monkeypatch, files)

    if named is None:
        expected = [(LIBSIGNAL[0], "package-lock.json", LIBSIGNAL[1])]
    else:
        those = [f for f in files if f.startswith(tuple(named))]
        assert len(those) == len(named)
        expected = [(UNNAMED[0], f, UNNAMED[1]) for f in those]
    assert sorted(row.left_out) == sorted(expected)


def test_only_osv_scanner_has_such_notes() -> None:
    assert [name for name, d in DESCRIPTORS.items() if d.left_out] == ["osv-scanner"]


COMMIT = "bcea72df9ec34d9d9140ab30619cf479c7c144c7"
GIT = {"version": "1.2.3", "resolved": f"git+https://h/x.git#{COMMIT}"}
SHOWN = f"git+https://h/x.git#{COMMIT}"


def _nested_v1(levels: int) -> bytes:
    """A version 1 lockfile whose git dependencies are nested `levels` deep."""
    opening = b'{"a":{"version":"git://h/a","dependencies":'
    return b'{"dependencies":' + opening * levels + b"{}" + b"}}" * levels + b"}"


def _npm(packages) -> bytes:
    return json.dumps({"lockfileVersion": 3, "packages": packages}).encode()


@pytest.mark.parametrize(
    ("lock", "found"),
    [
        (_npm({"node_modules/x": GIT}), [("x@1.2.3", SHOWN)]),
        (_npm({"node_modules/@s/x": GIT}), [("@s/x@1.2.3", SHOWN)]),
        (_npm({"node_modules/x": GIT | {"name": "real"}}), [("real@1.2.3", SHOWN)]),
        (_npm({"node_modules/p/node_modules/x": GIT}), [("x@1.2.3", SHOWN)]),
        (_npm({"libs/x": GIT}), [("libs/x@1.2.3", SHOWN)]),
        (
            _npm({"node_modules/x": GIT, "node_modules/p/node_modules/x": GIT}),
            [("x@1.2.3", SHOWN)],
        ),
        (
            _npm(
                {
                    "node_modules/x": GIT,
                    "node_modules/p/node_modules/x": GIT | {"resolved": "git://h/y"},
                }
            ),
            [("x@1.2.3", SHOWN), ("x@1.2.3", "git://h/y")],
        ),
        (_npm({"node_modules/x": {"resolved": "git://h/x"}}), [("x", "git://h/x")]),
        (
            _npm({"node_modules/x\n1": {"resolved": "git://h/x", "version": "1\r2"}}),
            [("x 1@1 2", "git://h/x")],
        ),
        # Entries of the wrong type, beside one that is right.
        (
            _npm(
                {
                    "node_modules/a": 7,
                    "node_modules/b": {"resolved": ["git+https://h/b"]},
                    "node_modules/": {"resolved": "git://h/nameless"},
                    "node_modules/x": GIT | {"name": 7, "version": 7},
                }
            ),
            [("x", SHOWN)],
        ),
        # Not from git. `github:` is what version 1 writes.
        (_npm({"node_modules/x": {"resolved": REGISTRY}}), []),
        (_npm({"node_modules/x": {"resolved": "github:u/x"}}), []),
        (b"{}", []),
        # Version 1, whose `version` is the address.
        (
            _lock(
                v1={
                    "a": {"version": f"git+ssh://git@h/a.git#{COMMIT}"},
                    "p": PARENT
                    | {"dependencies": {"b": {"version": "github:u/b"}, "c": 7}},
                    "d": {"version": "git://h/d", "dependencies": []},
                    "e": 7,
                }
            ),
            [
                ("a", f"git+ssh://h/a.git#{COMMIT}"),
                ("b", "github:u/b"),
                ("d", "git://h/d"),
            ],
        ),
        # Version 2 has both, and its `packages` counts.
        (
            json.dumps(
                {
                    "packages": {"node_modules/x": GIT},
                    "dependencies": {"y": {"version": "git://h/y"}},
                }
            ).encode(),
            [("x@1.2.3", SHOWN)],
        ),
        # What JMo cannot read.
        (b"{", None),
        (b"\xff\xfe\xff", None),
        (b"[]", None),
        (b'{"packages": []}', None),
        (b'{"dependencies": []}', None),
        # Nested deeper than Python calls, and deeper than its JSON reader goes.
        (_nested_v1(2_000), None),
        (_nested_v1(100_000), None),
    ],
    ids=[
        *("plain", "scoped", "alias", "nested", "outside-node-modules", "twice"),
        *("two-sources", "no-version", "line-breaks", "wrong-types", "registry"),
        *("github-in-packages", "empty", "version-1", "version-2", "not-json"),
        *("not-text", "a-list", "packages-a-list", "dependencies-a-list"),
        *("deep", "deeper"),
    ],
)
def test_the_git_dependencies_of_an_npm_lockfile(tmp_path, lock, found) -> None:
    path = tmp_path / "package-lock.json"
    path.write_bytes(lock)

    try:
        got = osv_database.git_dependencies(path)
    except RecursionError:  # pytest would take minutes to print it.
        got = "RecursionError"

    assert got == (None if found is None else tuple(found))


def test_the_names_of_another_lockfile_are_not_read(tmp_path) -> None:
    (tmp_path / "yarn.lock").write_bytes(GIT_LOCK)
    assert osv_database.git_dependencies(tmp_path / "yarn.lock") is None
    # One that is not there.
    assert osv_database.git_dependencies(tmp_path / "package-lock.json") is None


# An address with a secret in it, and how it is shown.
ADDRESSES = {
    "user": (f"git+ssh://S3CR3T@h/x.git#{COMMIT}", f"git+ssh://h/x.git#{COMMIT}"),
    "password": ("git+https://u:S3CR3T@h/x.git", "git+https://h/x.git"),
    "token": ("git+https://S3CR3T@h/x.git#abcdef1", "git+https://h/x.git#abcdef1"),
    "at": ("git+https://u:S3C@R3T@h/x.git", "git+https://h/x.git"),
    "hash": ("git+https://u:S3CR3T#?S3CR3T@h/x.git", "git+https://h/x.git"),
    "slash": ("git+https://u:S3CR3T/a?b#c@h/x.git", ""),
    "slash-at": ("git+https://u:S3CR3T@a/S3CR3T@h/x.git", ""),
    "query": (f"git+https://h/x?token=S3CR3T#{COMMIT}", f"git+https://h/x#{COMMIT}"),
    "fragment": ("git+https://h/x.git#S3CR3T", "git+https://h/x.git"),
    "hex-and-more": ("git+https://h/x.git#abcdef1?t=S3CR3T", "git+https://h/x.git"),
    "no-scheme": ("git+u:S3CR3T@h:x/y.git", "h:x/y.git"),
    "line-break": (
        "git+https://u:S3CR3T\n@h/x\n\u2028\ud800.git",
        "git+https://h/x   .git",
    ),
}


@pytest.mark.parametrize("shape", sorted(ADDRESSES))
def test_a_source_is_shown_without_a_secret(shape) -> None:
    address, shown = ADDRESSES[shape]
    assert osv_database.git_source(address) == shown


@pytest.mark.parametrize(
    ("fragment", "kept"),
    [
        *(("abcdef", False), ("abcdef1", True), ("ABCDEF1", True)),
        *(("a" * 64, True), ("a" * 65, False), ("semver:^1.0", False), ("", False)),
        ("abcdef1\n", False),
    ],
)
def test_a_fragment_is_shown_when_it_is_a_commit(fragment, kept) -> None:
    shown = "git+https://h/x.git" + (f"#{fragment}" if kept else "")
    assert osv_database.git_source(f"git+https://h/x.git#{fragment}") == shown


@pytest.fixture
def ci(tmp_path, monkeypatch, capsys, caplog):
    """`jmo ci --tools osv-scanner --fail-on INFO` on one lockfile, with the recorded
    run in the scanner's place and no way to the network. Returns the exit code, the
    results directory and all that was logged and printed."""
    from scripts.cli import jmo

    dialled = []

    def refuse(self, address):
        dialled.append(address)
        raise OSError("no network in this test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
    monkeypatch.setattr(jmo, "_check_scan_tools", lambda args, tools: (tools, []))
    monkeypatch.setattr(
        "scripts.cli.tool_manager.ToolManager._find_binary", lambda *a, **k: None
    )
    monkeypatch.setattr(tool_loop, "find_tool", lambda name: f"/bin/{name}")
    monkeypatch.setenv("CI", "true")
    monkeypatch.chdir(tmp_path)
    _cache(tmp_path, monkeypatch, "npm")
    (tmp_path / "jmo.yml").write_bytes(b"outputs: [json, md]\n")
    repo = tmp_path / "app"
    repo.mkdir()

    def scan(run: str, name: str, lock: bytes | None = None):
        _standing_in(monkeypatch, lambda lockfiles: _as_recorded(run))
        (repo / "package-lock.json").write_bytes(
            lock or _recorded(run, "package-lock.json").encode()
        )
        argv = ["ci", "--repo", str(repo), "--tools", "osv-scanner"]
        argv += ["--results-dir", str(tmp_path / name), "--fail-on", "INFO"]
        argv += ["--config", "jmo.yml", "--history-db", str(tmp_path / f"{name}.db")]
        code = jmo.cmd_ci(jmo.build_parser().parse_args(argv))
        printed = capsys.readouterr()
        return code, tmp_path / name, caplog.text + printed.out + printed.err

    yield scan
    assert dialled == []


def test_jmo_ci_passes_and_the_report_names_the_git_dependency(ci, tmp_path) -> None:
    """The issue's lockfile. It exited 1 with "every tool failed", on a scan that had
    checked the one package that can be checked."""
    code, results, printed = ci("a", "results")

    assert code == 0, printed
    summary = (results / "summaries" / "SUMMARY.md").read_text(encoding="utf-8")
    item, why = LIBSIGNAL
    assert f"| `osv-scanner` | `package-lock.json: {item}` | `{why}` |" in summary
    assert "1 item(s) could not be analysed, reported by osv-scanner" in printed
    findings = json.loads((results / "summaries" / "findings.json").read_bytes())
    assert findings["findings"] == []
    entry = {"item": item, "file": "package-lock.json", "reason": why}
    timings = results / "individual-repos" / "app" / "scan-timings.json"
    for record, key in (
        (timings, "tools"),
        (results / ".scan_metadata.json", "tool_runs"),
    ):
        (row,) = json.loads(record.read_bytes())[key]
        assert (row["state"], row["left_out"]) == ("ran", [entry]), record.name
    # The history has no column for it, and keeps the row.
    with contextlib.closing(sqlite3.connect(tmp_path / "results.db")) as db:
        assert db.execute("SELECT tool, state FROM scan_tool_runs").fetchall() == [
            ("osv-scanner", "ran")
        ]


def test_no_part_of_a_secret_leaves_the_lockfile(ci) -> None:
    lock = _npm(
        {
            f"node_modules/{shape}": {"version": "1.0.0", "resolved": address}
            for shape, (address, _) in ADDRESSES.items()
        }
    )

    code, results, printed = ci("a", "results", lock)

    assert code == 0, printed
    summary = (results / "summaries" / "SUMMARY.md").read_text(encoding="utf-8")
    for shape in ADDRESSES:
        assert f"{shape}@1.0.0" in summary and f"{shape}@1.0.0" in printed
    # No source is shown for this one, and the reason ends without it.
    assert f"| `package-lock.json: slash@1.0.0` | `{WHY}` |" in summary
    written = [p for p in results.rglob("*") if p.is_file()]
    assert len(written) >= 4
    for text in (printed, *(p.read_text(encoding="utf-8") for p in written)):
        assert "S3C" not in text and "R3T" not in text, text


def test_two_scans_with_the_note_compare_as_checked(ci) -> None:
    """The note is no finding, and the row that has it counts as checked: when the
    vulnerable package is gone, its finding is resolved."""
    from scripts.core.diff_engine import DiffEngine

    (code, first, _), (_, second, _) = ci("b", "first"), ci("b", "second")
    assert code == 1, "--fail-on INFO and one finding"
    _, third, _ = ci("a", "third")

    def compared(one: Path, other: Path) -> list[int]:
        diff = DiffEngine().compare_directories(one, other)
        parts = (diff.new, diff.resolved, diff.unchecked, diff.modified, diff.unchanged)
        return [len(part) for part in parts]

    assert compared(first, second) == [0, 0, 0, 0, 1]
    assert compared(second, third) == [0, 1, 0, 0, 0]


# --- the frozen database and the real binary ----------------------------------


def test_the_frozen_database_is_three_synthetic_advisories() -> None:
    """What the real-binary and contract tests read. Synthetic, so it is no
    advisory's copy and matches nothing in a real lockfile by accident."""
    assert osv_database.present_ecosystems(cache=FROZEN_DB) == {"npm", "PyPI", "Go"}
    held = {}
    for ecosystem in ("npm", "PyPI", "Go"):
        with zipfile.ZipFile(database_path(ecosystem, FROZEN_DB)) as z:
            (name,) = z.namelist()
            record = json.loads(z.read(name))
        (affected,) = record["affected"]
        held[ecosystem] = (record["id"], affected["package"]["name"])
        assert affected["package"]["ecosystem"] == ecosystem
        assert record["summary"].startswith("Synthetic advisory")
    assert held == {
        "npm": ("JMO-TEST-2026-0001", "left-pad"),
        "PyPI": ("JMO-TEST-2026-0002", "urllib3"),
        "Go": ("JMO-TEST-2026-0003", "golang.org/x/text"),
    }


def _real_scan(tmp_path, monkeypatch, files: dict[str, bytes], *, db: Path = FROZEN_DB):
    """The real binary through the scan loop, against the frozen database `db`,
    with every proxy pointed at a closed port: a network call is an error."""
    if shutil.which("osv-scanner") is None:
        pytest.skip("osv-scanner is not on PATH")
    monkeypatch.setattr(osv_database, "cache_dir", lambda: db)
    for var in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        monkeypatch.setenv(var, "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "")
    results: list[ToolResult] = []

    class Keeping(ToolRunner):
        def run_all_parallel(self):
            got = super().run_all_parallel()
            results.extend(got)
            return got

    repo = tmp_path / "vendor" / "app"  # under a `vendor` of its own (B5)
    for rel, data in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(data)
    out = repo / "results" / "individual-repos" / "app"
    out.mkdir(parents=True)
    rows = tool_loop.run_tools(
        tools=["osv-scanner"],
        target_type="repo",
        target=repo,
        target_label="app",
        out_dir=out,
        timeout=120,
        retries=0,
        per_tool_config={},
        allow_missing_tools=False,
        runner_cls=Keeping,
        repo_root=repo,
        results_name="results",
        results_tree=(repo / "results").resolve(),
    )
    return rows["osv-scanner"], out, results


def _rule_ids(path: Path) -> list[str]:
    return sorted(
        r["ruleId"] for r in json.loads(path.read_bytes())["runs"][0]["results"]
    )


@pytest.mark.requires_tools
def test_real_osv_scanner_keeps_its_findings_beside_a_miscased_name(
    tmp_path, monkeypatch
) -> None:
    """Review I1 against the binary: on Windows, where the walk found it,
    `Requirements.txt` handed over beside `package-lock.json` was rc 127 and
    no output at all."""
    row, out, _ = _real_scan(
        tmp_path,
        monkeypatch,
        {"package-lock.json": NPM_LOCK, "api/Requirements.txt": b"urllib3==1.25.0\n"},
    )

    assert row.state is State.RAN, row
    assert _rule_ids(out / "osv-scanner.json") == ["JMO-TEST-2026-0001"]


@pytest.mark.requires_tools
def test_real_osv_scanner_reads_every_lockfile_offline(tmp_path, monkeypatch) -> None:
    row, out, results = _real_scan(
        tmp_path,
        monkeypatch,
        {
            "package-lock.json": NPM_LOCK,
            "api/requirements.txt": b"urllib3==1.25.0\n",
            "node_modules/x/package-lock.json": NPM_LOCK,
        },
    )

    assert row.state is State.RAN, row
    assert _rule_ids(out / "osv-scanner.json") == [
        "JMO-TEST-2026-0001",
        "JMO-TEST-2026-0002",
    ]
    # `--no-resolve`: without it, `requirements.txt` dials deps.dev (measured
    # "failed resolution ... dial tcp 127.0.0.1:9" under this proxy).
    (result,) = results
    assert "failed resolution" not in result.stderr, result.stderr


@pytest.mark.requires_tools
def test_real_osv_scanner_keeps_the_readable_lockfile_when_one_is_truncated(
    tmp_path, monkeypatch
) -> None:
    row, out, _ = _real_scan(
        tmp_path,
        monkeypatch,
        {
            "package-lock.json": NPM_LOCK,
            "examples/old/package-lock.json": NPM_LOCK[: len(NPM_LOCK) // 2],
        },
    )

    assert row.state is State.FAILED
    assert row.detail.startswith("examples/old/package-lock.json: "), row.detail
    assert not (out / "osv-scanner.json").exists()
    kept = list(out.glob("osv-scanner.part*.json"))
    assert [_rule_ids(p) for p in kept] == [["JMO-TEST-2026-0001"]]


@pytest.mark.requires_tools
def test_real_osv_scanner_reads_a_lockfile_with_no_packages_as_clean(
    tmp_path, monkeypatch
) -> None:
    """A lockfile whose project has no dependencies is a clean read, not a
    failure (measured: rc 128, "No package sources found", no report without
    `--allow-no-lockfiles`)."""
    empty = {
        "name": "app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {"": {"name": "app", "version": "1.0.0"}},
    }
    row, out, _ = _real_scan(
        tmp_path, monkeypatch, {"package-lock.json": json.dumps(empty).encode()}
    )

    assert row.state is State.RAN, row
    assert _rule_ids(out / "osv-scanner.json") == []


@pytest.mark.requires_tools
def test_real_osv_scanner_runs_no_call_analysis(tmp_path, monkeypatch) -> None:
    """Every vulnerable version is reported, called or not, on any machine.
    Without `--no-call-analysis=all` osv-scanner starts Go's call analysis:
    with no toolchain it says "Skipping call analysis on Go code since Go is
    not installed" (measured, 2.6.0); with one, it builds the module and hides
    what is uncalled."""
    row, out, results = _real_scan(
        tmp_path,
        monkeypatch,
        {
            "go.mod": (
                b"module example.com/app\n\ngo 1.21\n\n"
                b"require golang.org/x/text v0.3.0\n"
            ),
            "main.go": b"package main\n\nfunc main() {}\n",
        },
    )

    assert row.state is State.RAN, row
    (result,) = results
    assert "call analysis" not in result.stderr.lower(), result.stderr
    assert _rule_ids(out / "osv-scanner.json") == ["JMO-TEST-2026-0003"]


@pytest.mark.requires_tools
def test_real_osv_scanner_reads_what_has_a_database_and_names_the_rest(
    tmp_path, monkeypatch
) -> None:
    row, out, _ = _real_scan(
        tmp_path,
        monkeypatch,
        {"package-lock.json": NPM_LOCK, "native/Cargo.lock": b"version = 3\n"},
    )

    assert row.label == "failed:offline database missing"
    assert "crates.io (native/Cargo.lock)" in row.detail
    assert _rule_ids(out / "osv-scanner.json") == ["JMO-TEST-2026-0001"]


@pytest.mark.requires_tools
@pytest.mark.parametrize("shape", sorted(NO_RESOLVED))
def test_real_osv_scanner_checks_an_npm_package_with_no_resolved(
    tmp_path, monkeypatch, shape
) -> None:
    """2.7.0 read each of these as a local package: rc 0, no finding, nothing
    said (#1472), so JMo named the lockfile on the row. If this fails because
    the advisory is missing, osv-scanner skips such packages again, and no row
    says so any more."""
    name, lockfile = NO_RESOLVED[shape]
    row, out, _ = _real_scan(tmp_path, monkeypatch, {name: lockfile})

    assert row.state is State.RAN, row
    assert _rule_ids(out / "osv-scanner.json") == ["JMO-TEST-2026-0001"]
    assert row.detail is None


@pytest.mark.requires_tools
@pytest.mark.parametrize("shape", sorted(LOCAL))
def test_real_osv_scanner_does_not_check_a_package_that_is_local(
    tmp_path, monkeypatch, shape
) -> None:
    """A workspace's own source and a `file:` package are local in fact: no
    registry version to match (2.6.0's finding on a workspace was the false
    positive 2.7.0 fixed)."""
    row, out, _ = _real_scan(tmp_path, monkeypatch, {"package-lock.json": LOCAL[shape]})

    assert row.state is State.RAN, row
    assert _rule_ids(out / "osv-scanner.json") == []
    assert row.detail is None


@pytest.mark.requires_tools
def test_real_osv_scanner_checks_a_package_another_copy_resolves(
    tmp_path, monkeypatch
) -> None:
    """The other side of the line: a bundled copy with no `resolved` beside the
    same version with one is checked, and nothing is said."""
    lock = _lock(
        {
            "node_modules/left-pad": {"version": "1.0.0", "resolved": REGISTRY},
            "node_modules/parent": PARENT,
            "node_modules/parent/node_modules/left-pad": {
                "version": "1.0.0",
                "inBundle": True,
            },
        }
    )
    row, out, _ = _real_scan(tmp_path, monkeypatch, {"package-lock.json": lock})

    assert row.state is State.RAN, row
    assert _rule_ids(out / "osv-scanner.json") == ["JMO-TEST-2026-0001"]
    assert row.detail is None


@pytest.mark.requires_tools
def test_real_osv_scanner_leaves_a_git_dependency_unchecked(
    tmp_path, monkeypatch, caplog
) -> None:
    """The first recorded run (tests/fixtures/osv_scanner_git), with the binary."""
    row, out, (result,) = _real_scan(
        tmp_path, monkeypatch, {"package-lock.json": GIT_LOCK}
    )

    assert (row.label, row.exit_code) == ("ran", 127), result.stderr
    assert _rule_ids(out / "osv-scanner.json") == []
    item, why = LIBSIGNAL
    assert row.left_out == ((item, "package-lock.json", why),)
    assert _not_checked(caplog) == [_line(item, "package-lock.json", why)]


@pytest.mark.requires_tools
@pytest.mark.parametrize("order", [1, -1], ids=["git-first", "git-last"])
def test_real_osv_scanner_checks_the_packages_beside_a_git_dependency(
    tmp_path, monkeypatch, order
) -> None:
    """The second recorded run, and the same with the two packages the other way
    round: the missing database does not end the check of what follows."""
    lock = json.loads(_recorded("b", "package-lock.json"))
    root, *packages = lock["packages"].items()
    lock["packages"] = dict([root, *packages[::order]])

    row, out, (result,) = _real_scan(
        tmp_path, monkeypatch, {"package-lock.json": json.dumps(lock).encode()}
    )

    assert (row.label, row.exit_code) == ("ran", 1), result.stderr
    assert _rule_ids(out / "osv-scanner.json") == ["JMO-TEST-2026-0001"]
    assert [entry.item for entry in row.left_out] == ["libsignal@6.0.0"]
