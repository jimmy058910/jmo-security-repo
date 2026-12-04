"""opengrep installs as a static binary (v2.0.0 Phase 5, PR B, task B1).

Measured before any of this was written:

- The release names its assets `opengrep_<flavour>_<arch>` with no version in
  the name and no archive around them, and spells the architecture three ways:
  `x86` for Intel, `aarch64` on Linux, `arm64` on macOS. The installer's
  `{arch}` is `arm64` for both ARM spellings, so the URL takes its own
  placeholder, `{arch_x86}`, read from the platform's own machine name.
- It ships no Windows arm64 build: the x86 `.exe` is fetched there, as it is
  for hadolint, shellcheck and zizmor.
- Its checksum is a cosign `.sig` and `.cert` beside each asset, not a file of
  sums; the download is made without one, as zizmor's is.
- The first run unpacks 255,465,660 bytes (104 files) into
  `$XDG_CACHE_HOME/opengrep/v1.32.0/` and takes 1.1 s, the same as the second
  (v1.32.0, x86_64, fresh `HOME`, 2026-10-29), so the Dockerfile has no
  warm-up step.

The descriptor row (task B3), measured on v1.32.0 the same day:

- A run whose files carry errors exits 0 with every other file's results in
  the output: a syntax error, a `Timeout` and a `Stack overflow` each gave rc 0
  and an entry in `errors`. An invalid `--config` exits 7 and still writes the
  output, with no results and the cause in `errors`. A usage error (`-j` given
  twice) exits 2 and writes nothing. rc 1 comes only from `--error` and rc 3
  only from `--strict`, which a user may not set.
- It has no `--metrics` flag, so nothing in the command turns telemetry off.

On v2.0.0 (2026-11-17): the Linux binary is static and unpacks nothing, the
Windows asset is a zip of `opengrep.exe` and six DLLs, the rc codes above hold,
an invalid `--config` reads "unable to find a config" (not "invalid
configuration"), `--disable-version-check` is warned about and ignored (so JMo
no longer passes it), and the log below holds the run's summary only.

Its debug log (task B5), measured on v1.32.0 the same day under a scratch
`HOME`:

- Every run truncates and rewrites `$HOME/.opengrep/semgrep.log`, and the log
  holds each match's source text: a line `KEY = "<a PEM header and its body>"`
  matched by a rule appears whole, in a `semgrep.rule_match` line.
- `SEMGREP_LOG_FILE` moves it. It names the file itself, opengrep creates the
  missing parent directories, and with it set nothing at all is written under
  `HOME`. `OPENGREP_LOG_FILE`, `SEMGREP_USER_DATA_FOLDER` and
  `OPENGREP_USER_DATA_FOLDER` change nothing: the log stayed in `~/.opengrep`.
- A relative value is opened from the working directory, which is the target
  (R35): `SEMGREP_LOG_FILE=rel.log` left `rel.log` in the scanned repository.
  An empty value is rc 1 and no output.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import time
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from scripts.cli.scan_jobs import tool_loop
from scripts.cli.tool_installer import ToolInstaller
from scripts.cli.tool_manager import ToolManager
from scripts.core.adapters.common import normalize_finding_path
from scripts.core.rule_bundle import BUNDLE_DIR
from scripts.core.scan_timings import SKIP_REASONS, Reason, State
from scripts.core.tool_descriptors import (
    DESCRIPTORS,
    VENDORED_DIRS,
    ExclusionStyle,
    FlagGrammar,
    Reserved,
)
from scripts.core.tool_diagnostics import extract_tool_diagnostics
from scripts.core.tool_registry import ToolInfo
from tests.conftest import IS_WINDOWS

# opengrep v2.0.0's release assets, listed with `gh release view v2.0.0 -R
# opengrep/opengrep --json assets --jq '.assets[].name'` on 2026-11-17. A URL
# the installer builds must be one of these, or it downloads a 404 page. 2.0.0
# renamed `opengrep_manylinux_*` to `opengrep_linux_*`, dropped the musllinux
# builds, and zips the Windows exe with the DLLs it loads.
RELEASE_ASSETS_2_0_0 = frozenset(
    {
        "opengrep_linux_aarch64",
        "opengrep_linux_aarch64.cert",
        "opengrep_linux_aarch64.sig",
        "opengrep_linux_x86",
        "opengrep_linux_x86.cert",
        "opengrep_linux_x86.sig",
        "opengrep_osx_arm64",
        "opengrep_osx_arm64.cert",
        "opengrep_osx_arm64.sig",
        "opengrep_osx_x86",
        "opengrep_osx_x86.cert",
        "opengrep_osx_x86.sig",
        "opengrep_windows_x86.zip",
        "opengrep_windows_x86.zip.cert",
        "opengrep_windows_x86.zip.sig",
    }
)


class TestInstallUrl:
    """Through `ToolInstaller._install_binary`, the path `jmo tools install`
    takes, stopped at the download so nothing is fetched."""

    @pytest.mark.parametrize(
        ("platform_key", "machine", "asset"),
        [
            ("linux", "x86_64", "opengrep_linux_x86"),
            ("linux", "aarch64", "opengrep_linux_aarch64"),
            ("macos", "x86_64", "opengrep_osx_x86"),
            ("macos", "arm64", "opengrep_osx_arm64"),
            ("windows", "AMD64", "opengrep_windows_x86.zip"),
            # No Windows arm64 build exists: the x86 one is fetched there.
            ("windows", "ARM64", "opengrep_windows_x86.zip"),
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
            name="opengrep", version="2.0.0", description="", category="binary_tools"
        )
        with (
            patch("platform.machine", return_value=machine),
            patch.object(installer, "_get_download_command", side_effect=capture),
        ):
            installer._install_binary("opengrep", info, time.time())

        assert urls == [
            "https://github.com/opengrep/opengrep/releases/download/v2.0.0/" + asset
        ]
        assert asset in RELEASE_ASSETS_2_0_0


def test_jmo_tools_check_says_there_is_no_windows_arm64_build() -> None:
    """The hint `jmo tools check` prints for a missing opengrep."""
    manager = ToolManager()
    with patch.object(manager, "_find_binary", return_value=None):
        status = manager.check_tool("opengrep")

    assert status.installed is False
    # versions.yaml's pin, read rather than restated: the weekly update moves it.
    pin = yaml.safe_load(Path("versions.yaml").read_text(encoding="utf-8"))
    assert status.expected_version == pin["binary_tools"]["opengrep"]["version"]
    assert status.install_hint.startswith("jmo tools install opengrep")
    assert "no Windows arm64 build" in status.install_hint


# --- the descriptor row (task B3) ------------------------------------------------


class TestDescriptor:
    def test_it_sits_in_the_slot_semgrep_had(self) -> None:
        names = list(DESCRIPTORS)
        assert "semgrep" not in names
        assert names[names.index("gitleaks") + 1] == "opengrep"

    def test_it_takes_the_exclusion_flag_it_always_had(self) -> None:
        d = DESCRIPTORS["opengrep"]
        assert d.exclusion_style is ExclusionStyle.INLINE
        assert d.exclusion_flag == "--exclude"
        assert d.excluded_vendored == VENDORED_DIRS
        assert d.target_types == frozenset({"repo", "gitlab"})
        assert d.flag_grammar is FlagGrammar.CMDLINER

    def test_the_probe_reads_what_opengrep_version_prints(self) -> None:
        """`opengrep --version` prints the bare version (measured, 1.32.0)."""
        probe = DESCRIPTORS["opengrep"].version_probe
        assert probe.pattern.search("1.32.0\n").group(1) == "1.32.0"
        assert probe.command is None

    def test_no_rule_languages_is_a_skip_reason(self) -> None:
        d = DESCRIPTORS["opengrep"]
        assert d.trigger is not None
        assert d.file_patterns == ()
        assert Reason.NO_RULE_LANGUAGES in SKIP_REASONS
        assert (
            Reason.NO_RULE_LANGUAGES.value
            == "no files in a language the rule bundle reads"
        )

    def test_its_empty_result_has_no_results(self) -> None:
        assert DESCRIPTORS["opengrep"].stub == {"results": []}

    def test_examined_files_are_read_from_paths_scanned(self, tmp_path) -> None:
        reader = DESCRIPTORS["opengrep"].scanned_count
        assert reader is not None
        out = tmp_path / "opengrep.json"
        out.write_text(json.dumps({"paths": {"scanned": ["a.py", "b.py"]}}))
        assert reader(out) == 2
        out.write_text(json.dumps({"paths": {"scanned": []}}))
        assert reader(out) == 0
        out.write_text(json.dumps({"results": []}))
        assert reader(out) is None
        assert reader(tmp_path / "missing.json") is None

    def test_it_reserves_what_it_owns(self) -> None:
        reserved = DESCRIPTORS["opengrep"].reserved_flags
        for flag in ("-o", "--output", "--json", "--sarif", "--text"):
            assert reserved[flag] is Reserved.OUTPUT
        for flag in ("--error", "--strict"):
            assert reserved[flag] is Reserved.EXIT_CODE
        for flag in ("-j", "--jobs", "--rewrite-rule-ids", "--no-rewrite-rule-ids"):
            assert reserved[flag] is Reserved.PASSED
        # A rule file is a list option: a user's own pack adds to JMo's.
        assert "--config" not in reserved
        assert "-c" not in reserved


# --- the command line, through the scan loop -------------------------------------

PYTHON = b"import os\nos.system(input())\n"


def _plant(repo: Path, paths) -> None:
    for rel in paths:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(PYTHON)


def _recorded(repo: Path, out: Path, per_tool_config=None, results_tree=None):
    captured: list = []

    class Recorder:
        def __init__(self, tools, progress_callback=None):
            captured.extend(tools)

        def run_all_parallel(self):
            return []

    rows = tool_loop.run_tools(
        tools=["opengrep"],
        target_type="repo",
        target=repo,
        target_label="t",
        out_dir=out,
        timeout=60,
        retries=0,
        per_tool_config=per_tool_config or {},
        allow_missing_tools=False,
        runner_cls=Recorder,
        find_tool_func=lambda name: "/bin/opengrep" if name == "opengrep" else None,
        repo_root=repo,
        results_name="results" if results_tree else None,
        results_tree=results_tree,
    )
    return rows, captured


def _bundle(*stems: str) -> list[str]:
    return [arg for s in stems for arg in ("--config", str(BUNDLE_DIR / f"{s}.yaml"))]


def test_the_command_line(tmp_path) -> None:
    """A TypeScript repository: opengrep runs JavaScript rules on `.ts`, so
    both files and `generic.yaml` (every scan gets it) are named."""
    repo = tmp_path / "repo"
    _plant(repo, ["src/app.ts", "README.md"])
    out = repo / "results" / "individual-repos" / "repo"
    out.mkdir(parents=True)

    _, (definition,) = _recorded(repo, out, results_tree=(repo / "results").resolve())

    assert definition.command == [
        "/bin/opengrep",
        "scan",
        *_bundle("generic", "javascript", "typescript"),
        # The id is the YAML's, whatever the working directory (B7): without
        # this opengrep prefixes it with the path it was run from.
        "--no-rewrite-rule-ids",
        "--json",
        "--output",
        str((out / "opengrep.json").resolve()),
        "-j",
        "2",
        # Per file and rule. opengrep's own 5 s cut a large minified file's
        # parse short under load, and dropped the file (#1591).
        "--timeout",
        "30",
        *(f"--exclude={d}" for d in VENDORED_DIRS),
        "--exclude=/results",
        # Run from inside the target, which is named `.`: see
        # `test_a_target_under_a_directory_the_default_ignore_list_names_is_scanned`.
        ".",
    ]
    assert definition.cwd == repo.resolve()
    assert definition.output_file == out / "opengrep.json"
    assert definition.capture_stdout is False
    assert definition.ok_return_codes == (0,)
    assert definition.timeout == 900


def test_user_configs_replace_the_bundle(tmp_path) -> None:
    """`per_tool.opengrep.configs` is the user's own packs, offline: it takes
    the bundle's place, and the languages present no longer pick the files."""
    repo = tmp_path / "repo"
    _plant(repo, ["app.py"])
    out = tmp_path / "out"
    out.mkdir()
    mine = ["/rules/mine.yaml", "/rules/more.yaml"]

    _, (definition,) = _recorded(repo, out, {"opengrep": {"configs": mine}})

    command = definition.command
    assert command[:6] == [
        "/bin/opengrep",
        "scan",
        *("--config", "/rules/mine.yaml"),
        *("--config", "/rules/more.yaml"),
    ]
    assert command[6] == "--no-rewrite-rule-ids"
    assert str(BUNDLE_DIR) not in " ".join(command)


def test_a_bare_string_or_a_tuple_of_configs_is_accepted(tmp_path) -> None:
    repo = tmp_path / "repo"
    _plant(repo, ["app.py"])
    out = tmp_path / "out"
    out.mkdir()

    for own in ("/rules/mine.yaml", ("/rules/mine.yaml",), ["/rules/mine.yaml"]):
        _, (definition,) = _recorded(repo, out, {"opengrep": {"configs": own}})
        assert definition.command[2:4] == ["--config", "/rules/mine.yaml"], own


@pytest.mark.parametrize(
    ("configs", "said"),
    [
        (5, "int"),
        (0, "int"),
        (True, "bool"),
        (False, "bool"),
        ({"a": 1}, "dict"),
        ({}, "dict"),
        (1.5, "float"),
        ([5], "int"),
        (["ok.yaml", None], "NoneType"),
        ([["nested.yaml"]], "list"),
    ],
)
def test_a_malformed_configs_fails_only_the_opengrep_row_and_names_its_key(
    tmp_path, caplog, configs, said
) -> None:
    """`configs: 5` raised "'int' object is not iterable" out of the command
    builder, which failed the whole target: every tool on it, with a message
    that names no key (measured: "Scan failed for repo t7"). The row alone
    fails, `could not be run`, naming `per_tool.opengrep.configs` and the type
    it got; the tool beside it still runs."""
    repo = tmp_path / "repo"
    _plant(repo, ["app.py"])
    out = tmp_path / "out"
    out.mkdir()
    captured: list = []
    scanner = _scanning(["app.py"])

    class Recorder(scanner):
        def __init__(self, tools, progress_callback=None):
            super().__init__(tools, progress_callback)
            captured.extend(tools)

    caplog.set_level(logging.ERROR)
    rows = tool_loop.run_tools(
        tools=["opengrep", "syft"],
        target_type="repo",
        target=repo,
        target_label="t",
        out_dir=out,
        timeout=60,
        retries=0,
        per_tool_config={"opengrep": {"configs": configs}},
        allow_missing_tools=False,
        runner_cls=Recorder,
        find_tool_func=lambda name: f"/bin/{name}",
        repo_root=repo,
    )

    row = rows["opengrep"]
    assert row.state is State.FAILED
    assert row.reason is Reason.COULD_NOT_RUN
    assert "per_tool.opengrep.configs" in (row.detail or "")
    assert said in (row.detail or "")
    assert "per_tool.opengrep.configs" in caplog.text
    # The other tool on the same target was planned and ran.
    assert [d.name for d in captured] == ["syft"]
    assert rows["syft"].state is State.RAN


def test_a_malformed_configs_is_reported_even_where_the_trigger_would_skip(
    tmp_path,
) -> None:
    """`configs: 0` is falsy, and a repository with no bundle language is
    skipped before the command is built: the user's mistake must still be
    named, not read as `no files in a language the rule bundle reads`."""
    repo = tmp_path / "repo"
    _plant(repo, ["README.md"])
    out = tmp_path / "out"
    out.mkdir()

    rows, definitions = _recorded(repo, out, {"opengrep": {"configs": 0}})

    assert definitions == []
    assert rows["opengrep"].reason is Reason.COULD_NOT_RUN
    assert "per_tool.opengrep.configs" in (rows["opengrep"].detail or "")


def test_it_runs_from_inside_the_target_with_every_other_path_absolute(
    tmp_path, monkeypatch
) -> None:
    """The target is `.` and the working directory is the target (R35), so the
    command must not hold a path that means something only from where JMo is
    run: a relative repository and a relative results directory, as `jmo scan
    --repo app --results-dir out` gives, are made absolute before the
    directory changes."""
    monkeypatch.chdir(tmp_path)
    _plant(Path("repo"), ["app.py"])
    Path("out").mkdir()

    _, (definition,) = _recorded(Path("repo"), Path("out"))

    command = definition.command
    assert definition.cwd == (tmp_path / "repo").resolve()
    assert command[-1] == "."
    assert command[command.index("--output") + 1] == str(
        (tmp_path / "out" / "opengrep.json").resolve()
    )
    configs = [command[i + 1] for i, tok in enumerate(command) if tok == "--config"]
    assert configs and all(Path(c).is_absolute() for c in configs), configs
    # Nothing else names where the scan was started.
    assert str(Path("repo")) not in command


LOG = ".opengrep/semgrep.log"


def test_its_debug_log_is_written_into_the_scans_scratch(tmp_path) -> None:
    """opengrep logs each match's source text to `$HOME/.opengrep/semgrep.log`
    (measured), so a scan of code that holds a key left the key in the user's
    home. `SEMGREP_LOG_FILE` is the one variable that moves it, and the log goes
    where the scan keeps its other scratch: a dot-prefixed name beside the
    outputs, which the report does not read as a tool's."""
    repo = tmp_path / "repo"
    _plant(repo, ["app.py"])
    out = tmp_path / "out"
    out.mkdir()

    _, (definition,) = _recorded(repo, out)

    assert definition.env == {"SEMGREP_LOG_FILE": str((out / LOG).resolve())}
    # The scratch directory is dot-prefixed, as every tool's is.
    assert Path(definition.env["SEMGREP_LOG_FILE"]).parent.name == ".opengrep"


def test_the_log_path_is_absolute_because_the_scan_runs_in_the_target(
    tmp_path, monkeypatch
) -> None:
    """opengrep starts in the target, and opens a relative `SEMGREP_LOG_FILE`
    from there: the log, with its matched code, would be written into the
    repository being scanned (measured). A relative results directory, as
    `jmo scan --results-dir out` gives, must be made absolute first."""
    monkeypatch.chdir(tmp_path)
    _plant(Path("repo"), ["app.py"])
    Path("out").mkdir()

    _, (definition,) = _recorded(Path("repo"), Path("out"))

    log = Path(definition.env["SEMGREP_LOG_FILE"])
    assert log == (tmp_path / "out" / LOG).resolve()
    assert log.is_absolute()
    assert (tmp_path / "repo").resolve() not in log.parents


def test_a_relative_user_config_is_made_absolute_before_the_directory_changes(
    tmp_path, monkeypatch
) -> None:
    """A user's `configs: [rules.yaml]` is relative to where JMo runs, and
    opengrep now starts in the target. A file that exists is made absolute; a
    name that is no file here (a registry pack, a URL) is the user's to
    spell."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "rules.yaml").write_text("rules: []\n", encoding="utf-8")
    _plant(Path("repo"), ["app.py"])
    Path("out").mkdir()
    mine = ["rules.yaml", "p/python", "https://example.invalid/r.yaml"]

    _, (definition,) = _recorded(
        Path("repo"), Path("out"), {"opengrep": {"configs": mine}}
    )

    assert definition.command[2:8] == [
        *("--config", str((tmp_path / "rules.yaml").resolve())),
        *("--config", "p/python"),
        *("--config", "https://example.invalid/r.yaml"),
    ]


def test_a_single_user_config_is_one_config_not_its_characters(tmp_path) -> None:
    """`configs: rules.yaml` in YAML is a string, which iterated as a list is
    one `--config` per letter."""
    repo = tmp_path / "repo"
    _plant(repo, ["app.py"])
    out = tmp_path / "out"
    out.mkdir()

    _, (definition,) = _recorded(repo, out, {"opengrep": {"configs": "rules.yaml"}})

    assert definition.command[2:4] == ["--config", "rules.yaml"]
    assert definition.command[4] == "--no-rewrite-rule-ids"


def test_user_configs_run_on_a_tree_with_no_bundle_language(tmp_path) -> None:
    """The skip is the bundle's: a user's pack may read what the bundle does
    not (Lua, say), so it decides for itself."""
    repo = tmp_path / "repo"
    (repo / "lib").mkdir(parents=True)
    (repo / "lib" / "init.lua").write_bytes(b"print(1)\n")
    out = tmp_path / "out"
    out.mkdir()

    _, definitions = _recorded(repo, out, {"opengrep": {"configs": ["m.yaml"]}})

    assert len(definitions) == 1


@pytest.mark.parametrize(
    "files",
    [
        {"README.md": b"# t\n", "LICENSE": b"MIT\n"},
        # Vendored trees are not the repository's: pruned by the walk.
        {"README.md": b"# t\n", "node_modules/x/index.js": b"x\n"},
        {"README.md": b"# t\n", "vendor/lib.go": b"package x\n"},
        {"README.md": b"# t\n", "a/venv/m.py": b"x = 1\n"},
    ],
)
def test_a_repo_with_no_bundle_language_is_skipped_and_says_why(
    tmp_path, files
) -> None:
    """Review Focus 2: with no file in a language the rule bundle reads,
    opengrep would load `generic.yaml`, scan nothing, and the row would read
    `ran` with 0 findings."""
    repo = tmp_path / "repo"
    for rel, data in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(data)
    out = tmp_path / "out"
    out.mkdir()

    rows, definitions = _recorded(repo, out)

    assert definitions == []
    assert rows["opengrep"].state is State.SKIPPED
    assert rows["opengrep"].reason is Reason.NO_RULE_LANGUAGES
    assert rows["opengrep"].label == (
        "skipped:no files in a language the rule bundle reads"
    )
    # The row's output is the empty result, so the report reads it.
    assert json.loads((out / "opengrep.json").read_bytes()) == {"results": []}


@pytest.mark.parametrize(
    "files",
    [
        {"nginx.conf": b"server { listen 80; }\n"},
        {"infra/main.bicep": b"param adminPassword string\n"},
        {"views/page.hbs": b"{{{ raw }}}\n"},
        {"force-app/Foo.page": b"<apex:page/>\n", "README.md": b"# t\n"},
        {"etc/nginx/sites-enabled/default": b"server {}\n"},
        {"android/app/build.gradle": b"android {}\n"},
    ],
)
def test_a_repo_only_generic_yaml_reads_is_scanned_with_it(tmp_path, files) -> None:
    """A repository of nothing but an nginx config has no bundle language and was
    skipped as having none, though generic.yaml's rules read exactly that file
    (their `paths.include` globs). It runs, with generic.yaml alone."""
    repo = tmp_path / "repo"
    for rel, data in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(data)
    out = tmp_path / "out"
    out.mkdir()

    rows, (definition,) = _recorded(repo, out)

    assert rows["opengrep"].state is not State.SKIPPED
    assert definition.command[2:4] == _bundle("generic")
    assert definition.command[4] == "--no-rewrite-rule-ids"


def test_the_target_s_own_ancestors_do_not_stand_for_its_files(tmp_path) -> None:
    """The patterns read directory names, so the path they are matched against is
    the file's inside the target: a repository cloned into `~/nginx/conf/` whose
    only file is a README has no file generic.yaml reads."""
    repo = tmp_path / "nginx" / "conf" / "sites-enabled" / "repo"
    repo.mkdir(parents=True)
    (repo / "README.md").write_bytes(b"# t\n")
    out = tmp_path / "out"
    out.mkdir()

    rows, definitions = _recorded(repo, out)

    assert definitions == []
    assert rows["opengrep"].reason is Reason.NO_RULE_LANGUAGES


def test_the_results_directory_is_not_a_language_file(tmp_path) -> None:
    """JMo's own earlier output, inside the tree, is not the repository's."""
    repo = tmp_path / "repo"
    (repo / "README.md").parent.mkdir(parents=True)
    (repo / "README.md").write_bytes(b"# t\n")
    _plant(repo, ["results/individual-repos/old/x.py"])
    out = repo / "results" / "individual-repos" / "repo"
    out.mkdir(parents=True)

    rows, definitions = _recorded(repo, out, results_tree=(repo / "results").resolve())

    assert definitions == []
    assert rows["opengrep"].reason is Reason.NO_RULE_LANGUAGES


def test_the_languages_are_chosen_from_the_whole_walk(tmp_path, caplog) -> None:
    """`ctx.files` is a tuple capped at 300 sorted paths (a command-line
    length limit, true of the file-fed tools), so a language whose only file
    sorts after 300 of another would lose its rules without a word. The
    languages are read from the pruned walk, which is not capped, and the cap's
    "NOT scanned" warning, false here since opengrep is handed the directory,
    is never logged."""
    repo = tmp_path / "repo"
    _plant(repo, [f"a/f{i:03d}.py" for i in range(tool_loop.MAX_FILE_ARGS + 1)])
    (repo / "z").mkdir()
    (repo / "z" / "main.go").write_bytes(b"package main\n")
    out = tmp_path / "out"
    out.mkdir()

    with caplog.at_level(logging.WARNING, logger=tool_loop.logger.name):
        _, (definition,) = _recorded(repo, out)

    assert definition.command[2:8] == _bundle("generic", "go", "python")
    assert "NOT scanned" not in caplog.text


@pytest.mark.parametrize(
    "theirs",
    [["--timeout", "9"], ["--timeout=9"]],
    ids=["separate", "attached"],
)
def test_a_users_timeout_is_refused_as_jmos(tmp_path, caplog, theirs) -> None:
    """opengrep refuses `--timeout` twice (rc 2, "option '--timeout' cannot be
    repeated": measured), and JMo passes 30 s (#1591), so a user's is refused
    as `-j` is. `--timeout-threshold` is another flag, and reaches it."""
    repo = tmp_path / "repo"
    _plant(repo, ["app.py"])
    out = tmp_path / "out"
    out.mkdir()
    flags = {"opengrep": {"flags": [*theirs, "--timeout-threshold", "5"]}}

    with caplog.at_level(logging.WARNING):
        _, (definition,) = _recorded(repo, out, flags)

    command = definition.command
    assert [t for t in command if t.startswith("--timeout")] == [
        "--timeout",
        "--timeout-threshold",
    ]
    assert command[command.index("--timeout") + 1] == "30"
    assert command[command.index("--timeout-threshold") + 1] == "5"
    assert any("--timeout" in r.getMessage() for r in caplog.records)


def test_a_user_jobs_flag_is_refused_with_its_reason(tmp_path, caplog) -> None:
    """opengrep refuses a second `-j` (rc 2, "option '-j' cannot be repeated",
    no output: measured) and JMo sets it to 2 (Phase 7's measurement: 507 MB
    against 662 at 4, the same findings, about 1 s slower)."""
    repo = tmp_path / "repo"
    _plant(repo, ["app.py"])
    out = tmp_path / "out"
    out.mkdir()
    flags = ["-j", "2", "--jobs=3", "-j8", "--max-target-bytes", "9"]

    with caplog.at_level(logging.WARNING):
        _, (definition,) = _recorded(repo, out, {"opengrep": {"flags": flags}})

    command = definition.command
    assert command.count("-j") == 1 and command[command.index("-j") + 1] == "2"
    assert not any(tok.startswith(("--jobs", "-j8")) for tok in command)
    # What is not JMo's is the user's, spliced in before the target.
    assert command[-3:-1] == ["--max-target-bytes", "9"]
    assert command[-1] == "."  # the target, from inside it
    for refused in ("-j 2", "--jobs=3", "-j8"):
        assert f"Ignoring `{refused}` in per_tool.opengrep.flags" in caplog.text
    assert Reserved.PASSED.value in caplog.text


@pytest.mark.parametrize("flag", ["--rewrite-rule-ids", "--no-rewrite-rule-ids"])
def test_the_other_flags_jmo_passes_are_refused(tmp_path, flag) -> None:
    repo = tmp_path / "repo"
    _plant(repo, ["app.py"])
    out = tmp_path / "out"
    out.mkdir()

    _, (definition,) = _recorded(repo, out, {"opengrep": {"flags": [flag]}})

    assert definition.command.count(flag) == (
        1 if flag == "--no-rewrite-rule-ids" else 0
    )


GIT_IGNORE_FLAGS = ("--no-git-ignore", "--use-git-ignore")


@pytest.mark.parametrize("git", ["a work tree", "no git on PATH"])
def test_jmo_passes_no_git_ignore_flag_whatever_git_can_do(
    tmp_path, monkeypatch, git
) -> None:
    """Passed always, `--no-git-ignore` read 3,859 files of a developer's
    checkout instead of 494: nested worktrees, caches and private notes a
    `.gitignore` keeps out. Where git cannot list the files, opengrep 2.1.0
    walks them itself (opengrep#931), so the row never passes it, and a
    `.gitignore` keeps out what it ignores wherever git can read it."""
    repo = tmp_path / "repo"
    _plant(repo, ["app.py"])
    out = tmp_path / "out"
    out.mkdir()
    if git == "a work tree":
        if shutil.which("git") is None:
            pytest.skip("git is not installed")
        subprocess.run(["git", "init", "-q", str(repo)], check=True, timeout=60)
    else:
        # Not a stub of subprocess.run: that attribute is the one module every
        # caller shares (testing.rules.md, the time.sleep case).
        monkeypatch.setenv("PATH", str(tmp_path / "no-git-here"))

    _, (definition,) = _recorded(repo, out)

    assert not set(GIT_IGNORE_FLAGS) & set(definition.command)


@pytest.mark.parametrize("flag", GIT_IGNORE_FLAGS)
def test_a_user_s_own_git_ignore_flag_is_passed_once(tmp_path, flag) -> None:
    """opengrep refuses `--no-git-ignore` twice, or beside `--use-git-ignore`
    (rc 2), so a user who names either gets theirs, once, and nothing else."""
    repo = tmp_path / "repo"
    _plant(repo, ["app.py"])
    out = tmp_path / "out"
    out.mkdir()

    _, (definition,) = _recorded(repo, out, {"opengrep": {"flags": [flag]}})

    command = definition.command
    assert command.count(flag) == 1
    assert sum(command.count(f) for f in GIT_IGNORE_FLAGS) == 1


# --- what a run with errors still gives ------------------------------------------

# Copied from runs of 1.32.0 (2026-10-29): a `Timeout` names the rule and the
# file, a `Syntax error` the file, and both are `"level": "warn"`.
TIMEOUT = {
    "code": 2,
    "level": "warn",
    "type": "Timeout",
    "rule_id": "raptor-use-after-free",
    "message": "Timeout when running raptor-use-after-free on src/big.c:\n ",
    "path": "src/big.c",
}


def _result(path: str, line: int) -> dict:
    return {
        "check_id": "python.lang.security.audit.dangerous-system-call.dangerous-system-call",
        "path": path,
        "start": {"line": line, "col": 1, "offset": 0},
        "end": {"line": line, "col": 20, "offset": 19},
        "extra": {
            "message": "Detected a system call.",
            "metadata": {
                "cwe": ["CWE-78: OS Command Injection"],
                "owasp": ["A03:2021 - Injection"],
                "confidence": "HIGH",
                "category": "security",
            },
            "severity": "ERROR",
            "lines": "os.system(input())",
        },
    }


def test_errors_keep_the_other_files_findings(tmp_path) -> None:
    """Review Focus 3: a file opengrep times out on leaves the others' findings
    in the report, and is named. Both come from the one output file."""
    from scripts.core.adapters.opengrep_adapter import OpengrepAdapter

    out = tmp_path / "opengrep.json"
    out.write_text(
        json.dumps(
            {
                "version": "1.32.0",
                "results": [_result("src/a.py", 2), _result("src/b.py", 7)],
                "errors": [TIMEOUT],
                "paths": {"scanned": ["src/a.py", "src/b.py", "src/big.c"]},
            }
        ),
        encoding="utf-8",
    )

    findings = OpengrepAdapter().parse(out)
    diagnostics = extract_tool_diagnostics("opengrep", out)

    assert [(f.location["path"], f.location["startLine"]) for f in findings] == [
        ("src/a.py", 2),
        ("src/b.py", 7),
    ]
    assert [f.severity for f in findings] == ["HIGH", "HIGH"]
    assert [(d.tool, d.path) for d in diagnostics] == [("opengrep", "src/big.c")]
    assert "Timeout" in diagnostics[0].reason


# --- the real binary --------------------------------------------------------------


def _opengrep() -> str:
    found = shutil.which("opengrep")
    if found is None:
        pytest.skip("opengrep is not on PATH")
    return found


def _run(args: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [_opengrep(), "scan", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )


@pytest.mark.requires_tools
def test_a_run_with_errors_is_rc_0_and_keeps_the_other_files(tmp_path) -> None:
    """Why `ok_return_codes` is `(0,)` and a file that does not parse costs
    only itself: a syntax error is rc 0 with the error in the output."""
    (tmp_path / "good.py").write_bytes(PYTHON)
    (tmp_path / "bad.py").write_bytes(b"def broken(:\n  x = (\n")

    done = _run(
        [
            *("--config", str(BUNDLE_DIR / "python.yaml")),
            *("--no-rewrite-rule-ids", "--json", "--output", "o.json"),
            *("-j", "4", "."),
        ],
        tmp_path,
    )

    data = json.loads((tmp_path / "o.json").read_bytes())
    assert done.returncode == 0, done.stderr
    assert [r["path"] for r in data["results"]] == ["good.py"]
    assert [e["path"] for e in data["errors"]] == ["bad.py"]
    assert "bad.py" in data["paths"]["scanned"]


@pytest.mark.requires_tools
def test_an_invalid_config_is_rc_7_with_no_results(tmp_path) -> None:
    """Rc 7, not 0, and the output is written with the cause in `errors`: the
    row fails as `unaccepted exit code` instead of reading `examined 0 files`."""
    (tmp_path / "good.py").write_bytes(PYTHON)

    done = _run(
        [
            *("--config", str(BUNDLE_DIR / "python.yaml")),
            *("--config", str(tmp_path / "no-such-rules.yaml")),
            *("--no-rewrite-rule-ids", "--json", "--output", "o.json"),
            *("-j", "4", "."),
        ],
        tmp_path,
    )

    data = json.loads((tmp_path / "o.json").read_bytes())
    assert done.returncode == 7
    assert data["results"] == []
    # The wording is the version's ("invalid configuration file found" on
    # 1.32.0, "unable to find a config" on 2.0.0); both name the missing path.
    assert any("no-such-rules.yaml" in e["message"] for e in data["errors"])


@pytest.mark.requires_tools
def test_a_second_jobs_flag_is_rc_2_and_writes_nothing(tmp_path) -> None:
    """Why `-j` is JMo's (measured: "option '-j' cannot be repeated")."""
    (tmp_path / "good.py").write_bytes(PYTHON)

    done = _run(
        [
            *("--config", str(BUNDLE_DIR / "python.yaml")),
            *("--json", "--output", "o.json", "-j", "4", "-j", "2", "."),
        ],
        tmp_path,
    )

    assert done.returncode == 2
    assert "cannot be repeated" in done.stderr
    assert not (tmp_path / "o.json").exists()


# --- the real binary, through the scan loop (R35) --------------------------------

# opengrep matches its default ignore list against the path it is given, so a
# target with an ancestor so named scanned 0 files (rc 0, measured on 1.32.0):
# the row read `failed:examined 0 files`, for a repository merely cloned under
# `~/build/` or `~/work/tests/`. JMo's own `--exclude=vendor` and the like hid
# an ancestor of that name the same way. Measured at the commit before R35,
# through this row: each of these hid its target, and `work`, `results` and
# `target` did not.
HIDING_ANCESTORS = [
    "tests",
    "test",
    "build",
    "dist",
    "vendor",
    "node_modules",
    "venv",
    ".venv",
]

TWO_FINDINGS = b"import os\nos.system(input())\neval(input())\n"


def _real_scan(repo: Path, out: Path):
    """The row, run for real through `run_tools`, as `jmo scan` runs it."""
    from scripts.core.tool_runner import ToolRunner

    if shutil.which("opengrep") is None:
        pytest.skip("opengrep is not on PATH")
    out.mkdir(parents=True, exist_ok=True)
    return tool_loop.run_tools(
        tools=["opengrep"],
        target_type="repo",
        target=repo,
        target_label="app",
        out_dir=out,
        timeout=300,
        retries=0,
        per_tool_config={},
        allow_missing_tools=False,
        runner_cls=ToolRunner,
        repo_root=repo,
    )["opengrep"]


# opengrep names a file with the separator of the OS it runs on: `src\a.py` on
# Windows (measured on the windows-opengrep job), `src/a.py` elsewhere. The report
# phase puts every tool's `location.path` through `normalize_finding_path`, so the
# real-binary tests compare paths through it too, never through a `.replace` of
# their own: what they check is the spelling a user's report ends up with.


def _scanned(out: Path) -> list[str]:
    """`paths.scanned` of the scan in `out`, as the report phase spells a path."""
    document = json.loads((out / "opengrep.json").read_bytes())
    return [normalize_finding_path(path) for path in document["paths"]["scanned"]]


def _hits(out: Path) -> list[tuple[str, str, int]]:
    """(rule, path, line) of each result, the path as the report phase spells it."""
    document = json.loads((out / "opengrep.json").read_bytes())
    return sorted(
        (
            r["check_id"].rsplit(".", 1)[-1],
            normalize_finding_path(r["path"]),
            r["start"]["line"],
        )
        for r in document["results"]
    )


@pytest.mark.requires_tools
@pytest.mark.parametrize("ancestor", HIDING_ANCESTORS)
def test_a_target_under_a_directory_the_default_ignore_list_names_is_scanned(
    tmp_path, ancestor
) -> None:
    """The row runs from inside the target, so what lies above it is not matched
    against anything. The files are named relative to the target."""
    repo = tmp_path / ancestor / "app"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_bytes(TWO_FINDINGS)
    out = tmp_path / "out"

    row = _real_scan(repo, out)

    assert row.state is State.RAN, row
    assert _scanned(out) == ["src/a.py"]
    assert {path for _, path, _ in _hits(out)} == {"src/a.py"}
    assert len(_hits(out)) >= 2


# The three opengrep 2.0.0 regressions 2.1.0 fixed, each through the row as a scan
# runs it. Each failed on 2.0.0 with this row and passes on 2.1.0 (2026-11-27):
# with JMo's `git ls-files` probe gone, the first was rc 2 with no results, the
# second examined 0 files, and the third skipped the re-included and force-added
# files.


@pytest.mark.requires_tools
def test_a_repository_git_cannot_read_is_walked_by_opengrep_itself(tmp_path) -> None:
    """opengrep#931: in a folder holding a `.git` that `git ls-files` cannot read
    (here an empty one; git not installed and git refusing a repository another
    user owns fail the same way), 2.0.0 stopped with rc 2 and no results. 2.1.0
    walks the folder, with a warning, and the row passes no flag of its own."""
    repo = tmp_path / "app"
    (repo / ".git").mkdir(parents=True)
    (repo / "src").mkdir()
    (repo / "src" / "a.py").write_bytes(TWO_FINDINGS)
    out = tmp_path / "out"

    row = _real_scan(repo, out)

    assert row.state is State.RAN, row
    assert _scanned(out) == ["src/a.py"]
    assert len(_hits(out)) >= 2


@pytest.mark.requires_tools
@pytest.mark.parametrize("ancestor", ["tests", "test", "build", "dist"])
def test_a_folder_under_an_ignored_name_inside_a_repository_is_scanned(
    tmp_path, ancestor
) -> None:
    """opengrep#932: 2.0.0 matched its built-in ignore list against a target's
    path from the root of the repository holding it, so `<repo>/tests/app`
    examined 0 files however the row named it. 2.1.0 no longer skips a folder
    given as the target; the list still applies to the folders under it."""
    if shutil.which("git") is None:
        pytest.skip("git is not on PATH")
    repo = tmp_path / "repo"
    app = repo / ancestor / "app"
    app.mkdir(parents=True)
    _git(repo, "init", "-q")
    _commit(
        repo,
        {
            f"{ancestor}/app/src/a.py": TWO_FINDINGS,
            f"{ancestor}/app/tests/b.py": TWO_FINDINGS,
        },
        "base",
    )
    out = tmp_path / "out"

    row = _real_scan(app, out)

    assert row.state is State.RAN, row
    assert _scanned(out) == ["src/a.py"]
    assert {path for _, path, _ in _hits(out)} == {"src/a.py"}


@pytest.mark.requires_tools
def test_a_tracked_file_a_gitignore_pattern_matches_is_scanned(tmp_path) -> None:
    """opengrep#922: 2.0.0 skipped a file git tracks when a `.gitignore` pattern
    matched it, whether a later `!` line re-included it or it was added with
    `git add -f`. juice-shop's `.gitignore` re-includes `frontend/src/app` that
    way, and 2.0.0 read 708 of its files where 2.1.0 reads 1,142, and 197
    findings where 2.1.0 reports 223 (2026-11-27). An ignored file git does not
    track stays out."""
    if shutil.which("git") is None:
        pytest.skip("git is not on PATH")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _commit(
        repo,
        {
            ".gitignore": b"app/\n!frontend/src/app\nforced/\n",
            "frontend/src/app/a.py": TWO_FINDINGS,
            "app/ignored.py": TWO_FINDINGS,
        },
        "base",
    )
    forced = repo / "forced" / "b.py"
    forced.parent.mkdir()
    forced.write_bytes(TWO_FINDINGS)
    _git(repo, "add", "-f", "forced/b.py")
    _git(repo, "commit", "-q", "-m", "forced")
    out = tmp_path / "out"

    row = _real_scan(repo, out)

    assert row.state is State.RAN, row
    # generic.yaml reads `.gitignore` too, so the Python files are what is asked.
    scanned = set(_scanned(out))
    assert {"forced/b.py", "frontend/src/app/a.py"} <= scanned
    assert "app/ignored.py" not in scanned
    assert {path for _, path, _ in _hits(out)} == {
        "forced/b.py",
        "frontend/src/app/a.py",
    }


@pytest.mark.requires_tools
def test_outside_any_repository_a_gitignore_keeps_nothing_out(tmp_path) -> None:
    """Outside a git work tree, `git ls-files` fails, and on 2.0.0 the row passed
    `--no-git-ignore` there; it now passes nothing. opengrep reads no `.gitignore`
    of its own, so every file is still read, the one it lists included: 2.0.0
    and 2.1.0 both read `gen/a.py` beside `src/a.py` (2026-11-27)."""
    repo = tmp_path / "app"
    for rel in ("src/a.py", "gen/a.py"):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(TWO_FINDINGS)
    (repo / ".gitignore").write_bytes(b"gen/\n")
    out = tmp_path / "out"

    row = _real_scan(repo, out)

    assert row.state is State.RAN, row
    assert {"gen/a.py", "src/a.py"} <= set(_scanned(out))
    assert {path for _, path, _ in _hits(out)} == {"gen/a.py", "src/a.py"}


@pytest.mark.requires_tools
def test_the_same_scan_from_another_working_directory_gives_the_same_ids(
    tmp_path, monkeypatch
) -> None:
    """A relative target used to be named in every path (`app/src/a.py`,
    `../../app/src/a.py`), and the path is hashed into the finding's id, so one
    repository had an id for each directory it was scanned from. Run from
    inside the target, the paths are the target's own."""
    from scripts.core.adapters.opengrep_adapter import OpengrepAdapter

    work = tmp_path / "work"
    (work / "app" / "src").mkdir(parents=True)
    (work / "app" / "src" / "a.py").write_bytes(TWO_FINDINGS)

    def ids_from(cwd: Path, repo: Path, out: Path) -> tuple[list, list[str]]:
        monkeypatch.chdir(cwd)
        assert _real_scan(repo, out).state is State.RAN
        found = OpengrepAdapter().parse(out / "opengrep.json")
        return _hits(out), sorted(f.id for f in found)

    absolute = ids_from(Path("/"), work / "app", tmp_path / "out-a")
    relative = ids_from(work, Path("app"), Path("out-b"))
    nested = ids_from(work / "app" / "src", Path("../../app"), tmp_path / "out-c")

    assert absolute[0], "no findings to compare"
    assert absolute == relative == nested


@pytest.mark.requires_tools
def test_the_report_keeps_repo_relative_paths_and_the_code_context(
    tmp_path, monkeypatch
) -> None:
    """Through the report phase, as `jmo scan` runs it. Before R35 the raw path
    was absolute (an absolute target) and the report stripped the scan root; now
    the raw path is relative and there is nothing to strip, and the finding must
    still read as `src/a.py`, id and all, and still carry its code context:
    the adapter finds the file under the root the scan recorded."""
    from scripts.core.normalize_and_report import gather_results

    repo = tmp_path / "tests" / "app"  # hidden before R35
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_bytes(TWO_FINDINGS)
    results = tmp_path / "results"
    out = results / "individual-repos" / "app"
    (results / ".scan_metadata.json").parent.mkdir(parents=True)
    (results / ".scan_metadata.json").write_text(
        json.dumps({"repo_paths": [str(repo.resolve())]}), encoding="utf-8"
    )
    # Not the target's own directory, so reading the file by its relative path
    # from here would find nothing.
    monkeypatch.chdir(tmp_path)

    assert _real_scan(repo, out).state is State.RAN
    findings = gather_results(results)

    assert findings
    assert {f["location"]["path"] for f in findings} == {"src/a.py"}
    assert all(f["context"] for f in findings), "the code context was lost"
    assert "os.system" in findings[0]["context"]["snippet"]


@pytest.mark.requires_tools
def test_the_exclusions_and_the_examined_count_hold_from_inside_the_target(
    tmp_path,
) -> None:
    """`--exclude=NAME` is a name, so it needs no path to be right: vendored
    trees and JMo's own in-tree results directory are still left out, and
    `paths.scanned` (what the examined-files reader counts) lists only what was
    read, relative to the target."""
    from scripts.core.tool_runner import ToolRunner

    repo = tmp_path / "build" / "app"  # an ancestor the default list would hide
    for rel in (
        "src/a.py",
        "node_modules/dep/n.py",
        "vendor/v.py",
        ".venv/lib/v.py",
        "results/individual-repos/old/r.py",
    ):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(TWO_FINDINGS)
    out = repo / "results" / "individual-repos" / "app"
    out.mkdir(parents=True, exist_ok=True)
    if shutil.which("opengrep") is None:
        pytest.skip("opengrep is not on PATH")

    row = tool_loop.run_tools(
        tools=["opengrep"],
        target_type="repo",
        target=repo,
        target_label="app",
        out_dir=out,
        timeout=300,
        retries=0,
        per_tool_config={},
        allow_missing_tools=False,
        runner_cls=ToolRunner,
        repo_root=repo,
        results_name="results",
        results_tree=(repo / "results").resolve(),
    )["opengrep"]

    assert row.state is State.RAN, row
    assert _scanned(out) == ["src/a.py"]
    assert DESCRIPTORS["opengrep"].scanned_count(out / "opengrep.json") == 1


# Results directory names, each a pattern in opengrep's `--exclude` glob when
# handed as it is (#1730). A backslash cannot be in a Windows name, and the
# windows-opengrep job runs this file.
RESULTS_NAMES = ["results", "out[1]", "out[1", "!out1"] + (
    [] if IS_WINDOWS else ["a\\b"]
)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("results", "results"),
        ("out[1]", r"out\[1\]"),
        ("ou?1", r"ou\?1"),
        ("ou*", r"ou\*"),
        ("out[1", r"out\[1"),
        ("!out1", r"\!out1"),
        ("#out1", "#out1"),
        ("out{1}", "out{1}"),
    ]
    + ([] if IS_WINDOWS else [("a\\b", r"a\\b")]),
)
def test_the_results_directory_is_its_own_path_with_glob_syntax_escaped(
    tmp_path, name, value
) -> None:
    """Unescaped, opengrep 2.1.0 read `out[1]` as `out1`, `ou?1` and `ou*` as
    patterns `out1` matches, `out[1` as an error (rc 2), and `!out1` as a
    negation, and `a\\b` matched `ab`. Anchored with `/`, the path names the
    results directory and no directory elsewhere of the same name."""
    root = tmp_path / "app"

    flag = DESCRIPTORS["opengrep"].results_exclusion(root, root / "reports" / name)

    assert flag == f"--exclude=/reports/{value}"


@pytest.mark.parametrize("git", ["none", "directory", "file", "own and parent"])
def test_the_path_starts_where_opengrep_anchors_it(tmp_path, git) -> None:
    """opengrep matches an anchored `--exclude` from the nearest directory
    holding a `.git`, the target or one above it, and from the target where
    there is none (measured on 2.1.0, also with an empty `.git` and a `.git`
    file naming no repository). From anywhere else the path names nothing,
    and the results directory is read. Every segment from there is escaped,
    the target's own name too."""
    repo = tmp_path / "repo"
    root = repo / "app[1]"
    root.mkdir(parents=True)
    if git in ("directory", "own and parent"):
        (repo / ".git").mkdir()
    if git == "file":
        (repo / ".git").write_bytes(b"gitdir: /nowhere\n")
    if git == "own and parent":
        (root / ".git").mkdir()
    under_repo = git in ("directory", "file")

    flag = DESCRIPTORS["opengrep"].results_exclusion(root, root / "out" / "r")

    assert flag == (r"--exclude=/app\[1\]/out/r" if under_repo else "--exclude=/out/r")


@pytest.mark.requires_tools
@pytest.mark.parametrize("in_repository", [False, True], ids=["folder", "repository"])
@pytest.mark.parametrize("name", RESULTS_NAMES)
def test_the_results_directory_s_name_hides_no_other_folder(
    tmp_path, name, in_repository
) -> None:
    """opengrep was handed the results directory's bare name (#1730). Measured
    on 2.1.0: with `out[1]` it skipped `out1/` and its findings, with the scan
    still exit 0, and read the results directory; `out[1` failed the row with
    rc 2; `!out1` excluded nothing; and an ordinary name also hid every source
    folder of that name, as any name would once escaped, such as a route
    `app/[id]/` beside results in `reports/[id]`. Now an earlier scan's output in the results directory is
    the only file left out: inside a repository too, where opengrep matches
    the path from the repository's root."""
    from scripts.core.tool_runner import ToolRunner

    if in_repository and shutil.which("git") is None:
        pytest.skip("git is not on PATH")
    repo = tmp_path / "repo"
    target = repo / "app" if in_repository else repo
    source = ["src/a.py", "out1/b.py", "ab/c.py", f"lib/{name}/d.py"]
    for rel in source:
        (target / rel).parent.mkdir(parents=True, exist_ok=True)
        (target / rel).write_bytes(TWO_FINDINGS)
    if in_repository:
        _git(repo, "init", "-q")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "base")
    results = target / "reports" / name
    old = results / "individual-repos" / "old" / "r.py"
    old.parent.mkdir(parents=True)
    old.write_bytes(TWO_FINDINGS)
    out = results / "individual-repos" / "app"
    out.mkdir(parents=True)
    if shutil.which("opengrep") is None:
        pytest.skip("opengrep is not on PATH")

    row = tool_loop.run_tools(
        tools=["opengrep"],
        target_type="repo",
        target=target,
        target_label="app",
        out_dir=out,
        timeout=300,
        retries=0,
        per_tool_config={},
        allow_missing_tools=False,
        runner_cls=ToolRunner,
        repo_root=target,
        results_name=name,
        results_tree=results.resolve(),
    )["opengrep"]

    assert row.state is State.RAN, row
    expected = sorted(normalize_finding_path(rel) for rel in source)
    assert sorted(_scanned(out)) == expected
    assert sorted({path for _, path, _ in _hits(out)}) == expected


# --- a baseline scan that has nothing to read (F1) ---------------------------------

BASELINE_FLAGS = [
    ["--baseline-commit", "HEAD~1"],
    ["--baseline-commit=HEAD~1"],
]


def _scanning(scanned: list[str]):
    """A runner whose opengrep exits 0 and writes `paths.scanned`, as measured on
    1.32.0 for every scan, `scanned` being what the run read."""
    from scripts.core.tool_runner import ToolResult

    class Scanner:
        def __init__(self, tools, progress_callback=None):
            self.tools = tools

        def run_all_parallel(self):
            results = []
            for definition in self.tools:
                definition.output_file.write_text(
                    json.dumps({"results": [], "paths": {"scanned": scanned}}),
                    encoding="utf-8",
                )
                results.append(
                    ToolResult(
                        tool=definition.name,
                        status="success",
                        returncode=0,
                        duration=1.0,
                        output_file=definition.output_file,
                    )
                )
            return results

    return Scanner


def _row_of(repo: Path, out: Path, scanned: list[str], flags: list[str]):
    out.mkdir(exist_ok=True)
    return tool_loop.run_tools(
        tools=["opengrep"],
        target_type="repo",
        target=repo,
        target_label="t",
        out_dir=out,
        timeout=60,
        retries=0,
        per_tool_config={"opengrep": {"flags": flags}} if flags else {},
        allow_missing_tools=False,
        runner_cls=_scanning(scanned),
        find_tool_func=lambda name: "/bin/opengrep",
        repo_root=repo,
    )["opengrep"]


@pytest.mark.parametrize("flags", BASELINE_FLAGS)
def test_a_baseline_scan_that_examined_nothing_is_a_skip(tmp_path, flags) -> None:
    """`--baseline-commit HEAD~1` scans only the files that changed since the
    commit. A commit that deletes files, or touches only paths opengrep's default
    ignore list skips (`tests/`, `*_test.go`, `*.min.js`, `build/`), leaves it
    nothing to read, and `paths.scanned` is `[]` (measured, 1.32.0): the ordinary
    outcome of a test-only commit, and not a scan that did not work. The docs'
    incremental recipe would otherwise exit 1 on it."""
    repo = tmp_path / "repo"
    _plant(repo, ["src/app.py"])

    row = _row_of(repo, tmp_path / "out", [], flags)

    assert row.state is State.SKIPPED
    assert row.reason is Reason.NO_CHANGED_FILES
    # The label names baseline mode; the commit is in the detail.
    assert row.label == (
        "skipped:no changed file opengrep reads since the baseline commit"
    )
    assert "HEAD~1" in (row.detail or "")
    assert row.exit_code == 0
    # The run's own output stays: the report reads it as an empty result.
    assert (
        json.loads((tmp_path / "out" / "opengrep.json").read_bytes())["results"] == []
    )


@pytest.mark.parametrize("flags", BASELINE_FLAGS)
def test_a_baseline_scan_that_read_a_file_is_ran(tmp_path, flags) -> None:
    repo = tmp_path / "repo"
    _plant(repo, ["src/app.py"])

    row = _row_of(repo, tmp_path / "out", ["src/app.py"], flags)

    assert row.state is State.RAN
    assert row.reason is None


def test_zero_files_without_a_baseline_flag_is_still_a_failure(tmp_path) -> None:
    """The skip is for baseline mode only: a target whose walk found nothing
    (a gitignored tree, an ancestor the ignore list names) is the bug the row
    exists to report, and reads `failed:examined 0 files` as before."""
    repo = tmp_path / "repo"
    _plant(repo, ["src/app.py"])

    row = _row_of(repo, tmp_path / "out", [], [])

    assert row.state is State.FAILED
    assert row.reason is Reason.EXAMINED_ZERO


def test_other_flags_do_not_make_zero_files_a_skip(tmp_path) -> None:
    repo = tmp_path / "repo"
    _plant(repo, ["src/app.py"])

    row = _row_of(repo, tmp_path / "out", [], ["--verbose", "--max-memory", "4000"])

    assert row.state is State.FAILED
    assert row.reason is Reason.EXAMINED_ZERO


@pytest.mark.requires_tools
@pytest.mark.parametrize("name", ["nginx.conf", "etc/nginx/sites-enabled/default"])
def test_an_nginx_only_repository_is_scanned_and_its_config_read(
    tmp_path, name
) -> None:
    """Through the real binary: the repository has no file in a language of the
    bundle, so it was skipped, yet generic.yaml's `missing-ssl-version` rule
    reads exactly this file, with or without an extension."""
    repo = tmp_path / "repo"
    (repo / name).parent.mkdir(parents=True)
    (repo / name).write_bytes(b"server {\n  listen 443 ssl;\n  server_name x;\n}\n")
    out = tmp_path / "out"

    row = _real_scan(repo, out)

    assert row.state is State.RAN, row
    assert [(rule, path) for rule, path, _ in _hits(out)] == [
        ("missing-ssl-version", name)
    ]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


def _commit(repo: Path, files: dict[str, bytes | None], message: str) -> None:
    """Write (or, for None, delete) `files` and commit them."""
    for rel, data in files.items():
        path = repo / rel
        if data is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


def _history(tmp_path: Path) -> Path:
    if shutil.which("git") is None:
        pytest.skip("git is not on PATH")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _commit(
        repo,
        {
            "src/a.py": b"x = 1\n",
            "tests/test_a.py": b"x = 1\n",
            "gone.py": b"y = 1\n",
            "README.md": b"# t\n",
        },
        "base",
    )
    return repo


@pytest.mark.requires_tools
@pytest.mark.parametrize(
    ("commit", "scanned"),
    [
        # Each is the last commit of a repository scanned with
        # `--baseline-commit HEAD~1`, as docs/SCAN_OPTIMIZATION.md runs it.
        pytest.param({"tests/test_a.py": TWO_FINDINGS}, None, id="test-only"),
        pytest.param({"gone.py": None}, None, id="deletion-only"),
        pytest.param({"app.min.js": b"var a=1;\n"}, None, id="min-js-only"),
        pytest.param({"src/a.py": TWO_FINDINGS}, ["src/a.py"], id="source"),
        # `generic.yaml` is loaded for every scan, and one of its rules reads any
        # file, so a changed README is read.
        pytest.param({"README.md": b"# changed\n"}, ["README.md"], id="readme-only"),
    ],
)
def test_the_incremental_recipe_through_the_real_binary(
    tmp_path, commit, scanned
) -> None:
    """The recipe in docs/SCAN_OPTIMIZATION.md, run for real on a repository
    whose last commit is each kind. Measured before `Reason.NO_CHANGED_FILES`
    existed: a test-only commit read `failed:examined 0 files` and a
    deletion-only one the same, so a CI job that scanned every push exited 1
    on them; a commit with source still reads `ran`, having read only what the
    commit changed."""
    if shutil.which("opengrep") is None:
        pytest.skip("opengrep is not on PATH")
    repo = _history(tmp_path)
    _commit(repo, commit, "last")
    out = tmp_path / "out"
    out.mkdir()
    from scripts.core.tool_runner import ToolRunner

    row = tool_loop.run_tools(
        tools=["opengrep"],
        target_type="repo",
        target=repo,
        target_label="app",
        out_dir=out,
        timeout=300,
        retries=0,
        per_tool_config={"opengrep": {"flags": ["--baseline-commit", "HEAD~1"]}},
        allow_missing_tools=False,
        runner_cls=ToolRunner,
        repo_root=repo,
    )["opengrep"]

    if scanned is None:
        assert row.state is State.SKIPPED, row
        assert row.reason is Reason.NO_CHANGED_FILES
    else:
        assert row.state is State.RAN, row
        assert _scanned(out) == scanned


def _stat_of(path: Path) -> tuple[int, int] | None:
    """(mtime in ns, size) of a file, or None when it is not there."""
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    return stat.st_mtime_ns, stat.st_size


@pytest.mark.requires_tools
def test_a_bare_run_of_the_binary_in_a_test_leaves_the_real_log_alone() -> None:
    """The suite's own promise (conftest): a test that spawns opengrep without
    thinking about its log, here a version probe, which empties the log of the
    home it runs in (measured, 1.32.0), does not touch the developer's."""
    import os

    home_log = Path.home() / ".opengrep" / "semgrep.log"
    before = _stat_of(home_log)

    done = subprocess.run(
        [_opengrep(), "--version"], capture_output=True, text=True, timeout=120
    )

    assert done.returncode == 0, done.stderr
    assert _stat_of(home_log) == before, f"{home_log} was written by a test"
    # It went where the fixture sent it.
    assert Path(os.environ["SEMGREP_LOG_FILE"]).is_file()


@pytest.mark.requires_tools
def test_a_scan_leaves_no_log_in_the_home_directory(tmp_path, monkeypatch) -> None:
    """opengrep's debug log holds the source text of every match, and its
    default home is the user's `~/.opengrep` (measured, v1.32.0): the log of a
    scan of a repository holding a key sat there after the scan, outside the
    scan, outliving it. It is the scan's scratch now, under the results
    directory. The cache that holds its 255 MB extraction stays in the home.

    The suite sets `SEMGREP_LOG_FILE` for every test (conftest), which would
    move the log whether or not the row did: it is removed here, so the row
    alone has to."""
    monkeypatch.delenv("SEMGREP_LOG_FILE", raising=False)
    repo = tmp_path / "app"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_bytes(TWO_FINDINGS)
    out = tmp_path / "out"
    home_log = Path.home() / ".opengrep" / "semgrep.log"
    before = _stat_of(home_log)

    row = _real_scan(repo, out)

    assert row.state is State.RAN, row
    assert _hits(out), "the scan found nothing, so there was nothing to log"
    assert _stat_of(home_log) == before, f"{home_log} was written by the scan"
    log = out / ".opengrep" / "semgrep.log"
    assert log.is_file(), sorted(p.name for p in out.rglob("*"))
    # The log of THIS scan, which `out` was empty before. 1.32.0's debug lines
    # named the matched file; 2.0.0 writes only the run's summary there.
    assert log.stat().st_size > 0
    # Nothing was left in the repository either.
    assert sorted(p.name for p in repo.iterdir()) == ["src"]


# Planted values: what the test asserts is that none of them reaches a file.
SECRET_SHAPES = {
    "jwt_inline": "planted-inline-jwt-u7y6t5",
    "session": "planted-session-l1k2j3",
    "rds": "planted-rds-pass-a1s2d3",
    "logged": "planted-logtoken-1585-hh88",
}


@pytest.mark.requires_tools
def test_a_secret_a_rule_matched_reaches_no_finding_output_or_log(
    tmp_path, monkeypatch
) -> None:
    """#1585 through the real binary, on the shapes its review measured
    leaking: opengrep reports several rules for one region, so another rule's
    result over a secret (a JWT signed inside a function, an express session,
    an RDS block) carried it, and the logger rule's message renders a `%` call
    as written. The report's reading must leave the secret in no finding, in
    opengrep.json, nor in the log the row writes beside it."""
    from scripts.core.normalize_and_report import gather_results

    monkeypatch.delenv("SEMGREP_LOG_FILE", raising=False)
    s = SECRET_SHAPES
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "index.js").write_bytes(
        (
            'const jwt = require("jsonwebtoken");\n'
            'const session = require("express-session");\n'
            "const app = require('express')();\n"
            "function issue(user) {\n"
            f'  return jwt.sign(user, "{s["jwt_inline"]}");\n'
            "}\n"
            f"app.use(session({{\n  secret: '{s['session']}',\n  resave: false\n}}));\n"
        ).encode()
    )
    (repo / "main.tf").write_bytes(
        (
            'resource "aws_db_instance" "default" {\n'
            '  engine   = "mysql"\n'
            '  username = "foo"\n'
            f'  password = "{s["rds"]}"\n'
            "}\n"
        ).encode()
    )
    (repo / "app.py").write_bytes(
        (
            "import logging\nlogger = logging.getLogger(__name__)\n"
            f'logger.info("token={s["logged"]} for %s" % "x")\n'
        ).encode()
    )
    out = tmp_path / "results" / "individual-repos" / "app"

    row = _real_scan(repo, out)

    assert row.state is State.RAN, row
    rules = {rule for rule, _, _ in _hits(out)}
    # Meta-guard: secret-class rules fired, and other rules over the same code.
    assert {
        "hardcoded-jwt-secret",
        "express-session-hardcoded-secret",
        "rds-insecure-password-storage-in-source-code",
        "python-logger-credential-disclosure",
        "aws-db-instance-no-logging",
    } <= rules, rules
    findings = gather_results(tmp_path / "results")
    leaked = {
        "findings": [n for n, v in s.items() if v in json.dumps(findings)],
        **{
            path.name: [n for n, v in s.items() if v.encode() in path.read_bytes()]
            for path in (out / "opengrep.json", out / ".opengrep" / "semgrep.log")
        },
    }
    assert {where: names for where, names in leaked.items() if names} == {}
