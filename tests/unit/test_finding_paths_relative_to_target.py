"""A finding's path is relative to its target, however the target is named.

`--repo app` gave shellcheck's and yara-x's findings the path `app/run.sh` where
the other scanners said `run.sh`, and `--repo ../par/app` put the scanning
machine's folders into hadolint's. A path is part of a finding's id, so one
finding had an id for each way of naming its repository.

No scanner runs here. A stand-in answers for each: it reads the command line and
the working folder it was handed, and writes what its tool writes for them, in the
form of the recorded outputs in `tests/fixtures/golden/`. So a path in an output is
built from what the scan loop passed on, never from what a test expects. Only
jmo-native, which is JMo's own, runs its real checks.
"""

from __future__ import annotations

import json
import logging
import random
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cache
from itertools import pairwise, product
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from scripts.cli.scan_jobs import repository_scanner
from scripts.cli.scan_orchestrator import ScanConfig, ScanOrchestrator
from scripts.core import native_checks, osv_database, tool_registry, yara_runner
from scripts.core import normalize_and_report as nr
from scripts.core.adapters.common import (
    own_root_pattern,
    scan_root_pattern,
    strip_scan_roots,
)
from scripts.core.scan_timings import TARGET_FOLDERS, State, ToolRun
from scripts.core.tool_descriptors import DESCRIPTORS, ScanContext, _checkov_unc
from scripts.core.tool_runner import ToolDefinition, ToolResult

# --- the stand-ins: what each tool prints or writes for what it was handed -------


def _after(command: list[str], flag: str) -> str:
    return command[command.index(flag) + 1]


def _below(folder: Path, name: str) -> list[str]:
    """The files called `name` in the tree a tool was told to walk."""
    return sorted(p.relative_to(folder).as_posix() for p in folder.rglob(name))


def _sarif(
    tool: str, line: int, message: str, uris: list[str], rule: str = "rule"
) -> str:
    def result(uri: str) -> dict[str, Any]:
        place = {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}
        return {
            "ruleId": rule,
            "level": "warning",
            "message": {"text": message.format(uri)},
            "locations": [{"physicalLocation": place}],
        }

    driver = {"name": tool, "version": "1.0.0", "rules": [{"id": rule}]}
    run = {"tool": {"driver": driver}, "results": [result(uri) for uri in uris]}
    return json.dumps({"version": "2.1.0", "runs": [run]})


def _trufflehog(command: list[str], cwd: Path) -> str:
    root = Path(command[command.index("filesystem") + 1])
    data = [
        {"Filesystem": {"file": str(root / name), "line": 1}}
        for name in _below(root, "run.sh")
    ]
    said = {"DetectorName": "PrivateKey", "Raw": "a key"}
    return "\n".join(json.dumps({**said, "SourceMetadata": {"Data": d}}) for d in data)


def _gitleaks(command: list[str], cwd: Path) -> str:
    uris = _below(cwd / _after(command, "dir"), "run.sh")
    said = _sarif("gitleaks", 2, "jwt has detected secret for file {}.", uris)
    Path(_after(command, "--report-path")).write_text(said, encoding="utf-8")
    return ""


def _opengrep(command: list[str], cwd: Path) -> str:
    names = _below(cwd / command[-1], "run.sh")
    results = [
        {
            "check_id": "bash.curl-pipe",
            "path": name,
            "start": {"line": 3, "col": 1},
            "end": {"line": 3, "col": 9},
            "extra": {"message": "a download is run unread", "severity": "WARNING"},
        }
        for name in names
    ]
    said = {"version": "2.1.0", "results": results, "paths": {"scanned": names}}
    Path(_after(command, "--output")).write_text(json.dumps(said), encoding="utf-8")
    return ""


def _syft(command: list[str], cwd: Path) -> str:
    folder = command[1].removeprefix("dir:")
    artifacts = [
        {"name": "ms", "version": "2.0.0", "locations": [{"path": f"/{name}"}]}
        for name in _below(cwd / folder, "package-lock.json")
    ]
    said = {"artifacts": artifacts, "source": {"metadata": {"path": folder}}}
    return json.dumps(said)


def _trivy(command: list[str], cwd: Path) -> str:
    folder = command[command.index("-o") - 1]
    package = {
        "VulnerabilityID": "CVE-2021-23337",
        "PkgName": "lodash",
        "InstalledVersion": "4.17.15",
        "Severity": "HIGH",
        "Title": "lodash: command injection",
    }
    results = [
        {"Target": name, "Class": "lang-pkgs", "Vulnerabilities": [package]}
        for name in _below(cwd / folder, "package-lock.json")
    ]
    said = {"SchemaVersion": 2, "ArtifactName": folder, "Results": results}
    Path(_after(command, "-o")).write_text(json.dumps(said), encoding="utf-8")
    return ""


def _checkov(command: list[str], cwd: Path) -> str:
    folder = cwd / _after(command, "-d")
    failed = [
        {
            "check_id": "CKV_AWS_18",
            "check_name": "the bucket has no access log",
            "file_path": f"/{name}",
            # A process sees its working folder resolved.
            "file_abs_path": str(folder.resolve() / name),
            "repo_file_path": f"/{name}",
            "file_line_range": [1, 3],
        }
        for name in _below(folder, "main.tf")
    ]
    return json.dumps({"check_type": "terraform", "results": {"failed_checks": failed}})


def _hadolint(command: list[str], cwd: Path) -> str:
    said = {"code": "DL3006", "level": "warning", "line": 1, "message": "no tag"}
    return json.dumps([{**said, "file": f} for f in command if "Dockerfile" in f])


def _shellcheck(command: list[str], cwd: Path) -> str:
    said = {"line": 4, "column": 5, "level": "info", "code": 2086, "message": "quote"}
    return json.dumps([{**said, "file": f} for f in command if f.endswith(".sh")])


def _zizmor(command: list[str], cwd: Path) -> str:
    uris = [arg for arg in command if arg.endswith(".yml")]
    return _sarif("zizmor", 5, "action is not pinned", uris)


def _native(command: list[str], cwd: Path) -> str:
    native_checks.main(command[command.index("--target") :])
    return ""


def _yara_x(command: list[str], cwd: Path) -> str:
    files, _ = yara_runner.iter_target_files(Path(_after(command, "--target")), 1 << 20)
    said = [
        {"rule": "Canary", "meta": {"description": "a canary"}, "file": str(path)}
        for path in files
        if path.name == "run.sh"
    ]
    Path(_after(command, "--output")).write_text(json.dumps(said), encoding="utf-8")
    return ""


def _osv_scanner(command: list[str], cwd: Path) -> str:
    lockfiles = [arg[1:] for flag, arg in pairwise(command) if flag == "-L"]
    uris = [(cwd.resolve() / name).as_uri() for name in lockfiles]
    message = "Package 'left-pad@1.0.0' is vulnerable to 'CVE-2020-0001'."
    said = _sarif("osv-scanner", 1, message, uris, rule="CVE-2020-0001")
    Path(_after(command, "--output-file")).write_text(said, encoding="utf-8")
    return ""


STAND_INS: dict[str, Callable[[list[str], Path], str]] = {
    "trufflehog": _trufflehog,
    "gitleaks": _gitleaks,
    "opengrep": _opengrep,
    "syft": _syft,
    "trivy": _trivy,
    "checkov": _checkov,
    "hadolint": _hadolint,
    "shellcheck": _shellcheck,
    "zizmor": _zizmor,
    "jmo-native": _native,
    "yara-x": _yara_x,
    "osv-scanner": _osv_scanner,
}

# Most adapters ask versions.yaml for a version, and parse the file each time.
REGISTRY = cache(tool_registry.ToolRegistry)

# --- the planted repository, and what each tool's findings are to be called ------

# The target `app` holds a folder `app` with a `run.sh` of its own, so `app/run.sh`
# is both a true path and the wrong name of the top one: no rule applied after the
# scan could tell them apart. checkov's and syft's leading `/` shows below the root.
FILES = {
    "run.sh": b"#!/bin/sh\necho $1\n",
    "app/run.sh": b"#!/bin/sh\necho $1\n",
    "Dockerfile": b"FROM alpine\n",
    "app/main.tf": b'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n',
    "app/package-lock.json": b'{"lockfileVersion": 3, "packages": {}}\n',
    ".github/workflows/ci.yml": b"on: push\n",
    ".env.example": b"NEXT_PUBLIC_STRIPE_SECRET_KEY=\n",
}
SCRIPTS, LOCKFILE = {"run.sh", "app/run.sh"}, {"app/package-lock.json"}
EXPECTED = {
    **dict.fromkeys(["trufflehog", "gitleaks", "opengrep"], SCRIPTS),
    **dict.fromkeys(["shellcheck", "yara-x"], SCRIPTS),
    **dict.fromkeys(["syft", "trivy", "osv-scanner"], LOCKFILE),
    "checkov": {"app/main.tf"},
    "hadolint": {"Dockerfile"},
    "zizmor": {".github/workflows/ci.yml"},
    "jmo-native": {".env.example"},
}


@dataclass(frozen=True)
class Named:
    """One way to name a target: the folder `jmo` runs in, the value it is given
    ({root} is the scratch folder), and the folders that value leads to."""

    cwd: str
    value: str
    option: str = "repo"
    folders: tuple[str, ...] = ("work/app",)
    link: tuple[str, str] | None = None  # a link to make first, and where it leads


BOTH = ("work/many/one", "work/many/two")
LINK, DOOR = ("work/link", "work/app"), ("door", "work")
SPELLINGS = {
    "dot": Named("work/app", "."),
    "name": Named("work", "app"),
    "dot-name": Named("work", "./app"),
    "name-slash": Named("work", "app/"),
    "space": Named("work", "my app", folders=("work/my app",)),
    "repos-dir": Named("work", "many", "repos_dir", BOTH),
    "beside": Named("other", "../work/app"),
    "repos-dir-beside": Named("other", "../work/many", "repos_dir", BOTH),
    "back-and-in": Named("work", "sub/../app"),
    "parent": Named("work/app/app", ".."),
    "absolute": Named("other", "{root}/work/app"),
    "absolute-back": Named("other", "{root}/work/sub/../app"),
    "link": Named("work", "link", link=LINK),
    "absolute-link": Named("other", "{root}/work/link", link=LINK),
    "through-a-link": Named("other", "{root}/door/app", link=DOOR),
}
each_spelling = pytest.mark.parametrize(
    "named", [pytest.param(named, id=name) for name, named in SPELLINGS.items()]
)


def _link(path: Path, target: Path) -> None:
    try:
        path.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"no symbolic links here: {exc}")


@pytest.fixture
def ran(tmp_path: Path, monkeypatch) -> list[ToolDefinition]:
    """The planted folders, with a stand-in for every tool, no network and a home
    folder under `tmp_path`; what comes back is each definition that was run."""
    for folder in ("work/app", "work/my app", *BOTH):
        for name, data in FILES.items():
            path = tmp_path / folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    for folder in ("work/sub", "other", "home"):
        (tmp_path / folder).mkdir()

    definitions: list[ToolDefinition] = []

    class Runner:
        def __init__(self, tools: list[ToolDefinition], **_: Any) -> None:
            self.tools = tools

        def run_all_parallel(self) -> list[ToolResult]:
            definitions.extend(self.tools)
            return [
                ToolResult(
                    tool=d.name,
                    status="success",
                    returncode=0,
                    stdout=STAND_INS[d.name](d.command, d.cwd or Path()),
                    output_file=d.output_file,
                    capture_stdout=d.capture_stdout,
                )
                for d in self.tools
            ]

    monkeypatch.setattr(repository_scanner, "ToolRunner", Runner)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
    monkeypatch.setattr(osv_database, "present_ecosystems", lambda: {"npm"})
    monkeypatch.setattr(nr, "_enrich_with_priority", lambda findings: None)
    monkeypatch.setattr(tool_registry, "ToolRegistry", REGISTRY)
    return definitions


def _discover(named: Named, root: Path, monkeypatch) -> list[Path]:
    """The repositories `jmo scan` finds for this spelling, from its folder."""
    if named.link:
        _link(root / named.link[0], root / named.link[1])
    monkeypatch.chdir(root / named.cwd)
    config = ScanConfig(tools=list(STAND_INS), results_dir=root / "results")
    args = SimpleNamespace(**{named.option: named.value.format(root=root)})
    return ScanOrchestrator(config)._discover_repos(args)


def _scan(
    repos: list[Path], results: Path, target_type: str = "repo"
) -> list[dict[str, Any]]:
    """Every finding of a scan of `repos` with every tool. A results folder has
    its repository's own name, which is part of every id, however it is spelled."""
    for repo in repos:
        _, rows = repository_scanner.scan_repository(
            repo=repo,
            results_dir=results / TARGET_FOLDERS[target_type],
            tools=list(STAND_INS),
            timeout=60,
            retries=0,
            per_tool_config={},
            allow_missing_tools=False,
            find_tool_func=lambda name: name,
            result_name=repo.resolve().name,
            target_type=target_type,
        )
        assert not {t: r for t, r in rows.items() if r.state is not State.RAN}
    if target_type == "repo":  # as `jmo scan` does, for `--repo` targets only
        metadata = {"repo_paths": [str(repo.resolve()) for repo in repos]}
        (results / ".scan_metadata.json").write_text(
            json.dumps(metadata), encoding="utf-8"
        )
    return nr.gather_results(results)


def _paths(findings: list[dict[str, Any]]) -> dict[str, dict[str, set[str]]]:
    """Target, then tool, then the paths its findings name."""
    found: dict[str, dict[str, set[str]]] = {}
    for f in findings:
        tools = found.setdefault(f["target"]["name"], {})
        tools.setdefault(f["tool"]["name"], set()).add(f["location"]["path"])
    return found


def _strings(value: Any) -> Iterator[str]:
    """Every string outside a `raw`, at any depth: a merged finding holds the
    findings it was made of, each with its own."""
    if isinstance(value, dict):
        for key, inner in value.items():
            if key != "raw":
                yield from _strings(inner)
    elif isinstance(value, (list, tuple)):
        for inner in value:
            yield from _strings(inner)
    elif isinstance(value, str):
        yield value


# --- the tests -------------------------------------------------------------------


def test_every_repository_tool_has_a_stand_in():
    """A new scanner fails here until it is held to the paths below."""
    scanners = {name for name, d in DESCRIPTORS.items() if "repo" in d.invocations}

    assert set(STAND_INS) == scanners
    assert set(EXPECTED) == scanners


@each_spelling
def test_the_paths_are_relative_to_the_target(named, ran, tmp_path, monkeypatch):
    repos = _discover(named, tmp_path, monkeypatch)

    findings = _scan(repos, tmp_path / "results")

    names = [Path(folder).name for folder in named.folders]
    assert _paths(findings) == dict.fromkeys(names, EXPECTED)


@each_spelling
def test_no_string_but_raw_names_the_machine(named, ran, tmp_path, monkeypatch):
    """The home folder of these scans is in the scratch folder too, so one search
    finds either."""
    repos = _discover(named, tmp_path, monkeypatch)

    findings = _scan(repos, tmp_path / "results")

    # Without its first slash, which is how the report left one in a path.
    spelled = {str(tmp_path).lstrip("/"), tmp_path.as_posix().lstrip("/")}
    assert findings
    assert not [s for s in _strings(findings) if any(root in s for root in spelled)]


@each_spelling
def test_the_ids_do_not_depend_on_the_spelling(named, ran, tmp_path, monkeypatch):
    repos = _discover(named, tmp_path, monkeypatch)
    plain = [tmp_path / folder for folder in named.folders]

    spelled = _scan(repos, tmp_path / "results")
    absolute = _scan(plain, tmp_path / "plain-results")

    assert {f["id"] for f in spelled} == {f["id"] for f in absolute}


def test_a_gitlab_clone_is_a_repository_here(ran, tmp_path, monkeypatch):
    """A clone's temporary folder can lie behind a link (`/tmp` on macOS), and no
    `repo_paths` names it: the report has only the root the scan loop recorded."""
    _link(tmp_path / "door", tmp_path / "work")
    monkeypatch.chdir(tmp_path / "other")

    findings = _scan([tmp_path / "door" / "app"], tmp_path / "results", "gitlab")

    assert _paths(findings) == {"app": EXPECTED}


def test_checkov_starts_in_the_target_as_named(ran, tmp_path, monkeypatch):
    """`Path.resolve()` turns a mapped drive into its share, where checkov.cmd
    cannot start. A link is what every system has to show that by."""
    _discover(SPELLINGS["link"], tmp_path, monkeypatch)

    _scan([Path("link")], tmp_path / "results")

    (checkov,) = [d for d in ran if d.name == "checkov"]
    assert checkov.cwd == Path("link")


def test_checkovs_own_configuration_is_announced_as_named(
    ran, tmp_path, monkeypatch, caplog
):
    """A configuration that links out of the repository is named by its path, not
    relative to the target: that is not to be the machine's own."""
    shared = tmp_path / "other" / "shared.yaml"
    shared.write_bytes(b"skip-check: []\n")
    _link(tmp_path / "work/app/.checkov.yaml", shared)
    monkeypatch.chdir(tmp_path / "work")

    with caplog.at_level(logging.WARNING):
        _scan([Path("app")], tmp_path / "results")

    (said,) = [m for m in caplog.messages if "checkov reads its" in m]
    assert f"checkov reads its {Path('app', '.checkov.yaml')} (" in said


def _on_a_share(tmp_path: Path, given: str) -> ScanContext:
    """checkov's context on Windows, for a target that resolves to a share."""
    return ScanContext(
        tool="checkov",
        target_type="repo",
        target=Path(r"\\srv\share\app"),
        given=Path(given),
        out_dir=tmp_path,
        binary="checkov.cmd",
    )


def test_a_mapped_drive_is_scanned_from_the_drive(tmp_path):
    """The way round a share that docs/KNOWN_LIMITATIONS.md gives the user."""
    ctx = _on_a_share(tmp_path, "Z:/app")

    assert _checkov_unc(ctx) is None
    (invocation,) = DESCRIPTORS["checkov"].invocations["repo"](ctx)
    assert invocation.command[1:3] == ("-d", ".")
    assert invocation.cwd == Path("Z:/app")


def test_a_share_is_refused_by_the_name_it_was_given(tmp_path):
    shortfall = _checkov_unc(_on_a_share(tmp_path, r"\\nas\team\app"))

    assert shortfall is not None
    assert shortfall.detail.startswith(r"\\nas\team\app is a UNC path")


@pytest.mark.parametrize(
    ("reported", "path"),
    [("/home/u/lib/x.tf", "home/u/lib/x.tf"), ("/srv/app/lib/x.tf", "lib/x.tf")],
)
def test_a_file_outside_the_target_keeps_its_folders(ran, tmp_path, reported, path):
    """Not a promise but a record: docs/KNOWN_LIMITATIONS.md describes it, and a
    change to it is to be seen."""
    target = tmp_path / "results" / "individual-repos" / "app"
    target.mkdir(parents=True)
    failed = {"ID": "AVD-1", "Title": "open", "Severity": "HIGH", "Status": "FAIL"}
    result = {"Target": reported, "Class": "config", "Misconfigurations": [failed]}
    (target / "trivy.json").write_text(
        json.dumps({"SchemaVersion": 2, "Results": [result]}), encoding="utf-8"
    )
    (tmp_path / "results" / ".scan_metadata.json").write_text(
        json.dumps({"repo_paths": ["/srv/app"]}), encoding="utf-8"
    )

    (finding,) = nr.gather_results(tmp_path / "results")

    assert finding["location"]["path"] == path


# --- one target inside another, and a batch launcher ------------------------------

# A finding of `run.sh` differs from the same tool's of `lib/run.sh` in its path alone,
# so a wrong path is a lost finding too. A finding is listed as often as it is reported.
OUTER = [
    ("app", "shellcheck", "lib/run.sh"),
    ("app", "shellcheck", "run.sh"),
    ("app", "yara-x", "lib/run.sh"),
    ("app", "yara-x", "run.sh"),
]
INNER = [("lib", "shellcheck", "run.sh"), ("lib", "yara-x", "run.sh")]


@pytest.fixture
def app(ran, tmp_path: Path, monkeypatch) -> Path:
    """A repository with `run.sh` and `lib/run.sh`, which is where `jmo` runs."""
    root = tmp_path / "nested" / "app"
    (root / "lib").mkdir(parents=True)
    for name in ("run.sh", "lib/run.sh"):
        (root / name).write_bytes(FILES["run.sh"])
    monkeypatch.chdir(root)
    return root


def _scan_scripts(
    repos: list[Path], results: Path, launcher: str = "shellcheck"
) -> list[dict[str, ToolRun]]:
    """The rows of one scan of `repos` with shellcheck and yara-x alone."""
    settings = {"timeout": 60, "retries": 0, "allow_missing_tools": False}
    rows = [
        repository_scanner.scan_repository(
            repo=repo,
            results_dir=results / "individual-repos",
            tools=["shellcheck", "yara-x"],
            per_tool_config={},
            **settings,
            find_tool_func=lambda name: launcher if name == "shellcheck" else name,
            result_name=repo.resolve().name,
        )[1]
        for repo in repos
    ]
    metadata = {"repo_paths": [str(repo.resolve()) for repo in repos]}
    (results / ".scan_metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    return rows


def _found(results: Path, leave_out: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    return sorted(
        (f["target"]["name"], f["tool"]["name"], f["location"]["path"])
        for f in nr.gather_results(results, leave_out=leave_out)
    )


def test_an_earlier_scan_of_a_folder_inside_costs_no_finding(app, tmp_path):
    """The folder of the earlier scan stays in the results directory, and its root
    with it, also where the report leaves its findings out as `jmo scan` does."""
    results = tmp_path / "results"
    _scan_scripts([Path("lib")], results)
    _scan_scripts([Path(".")], results)

    assert _found(results, leave_out=("individual-repos/lib",)) == OUTER
    assert _found(results) == OUTER + INNER


@pytest.mark.parametrize(
    ("outer", "inner"),
    [(".", "{app}/lib"), ("{app}", "{app}/lib"), (".", "{app}/../elsewhere")],
    ids=["mixed", "absolute", "a-link-elsewhere"],
)
def test_a_target_inside_another_costs_no_finding(outer, inner, app, tmp_path):
    if "elsewhere" in inner:
        _link(app.parent / "elsewhere", app / "lib")

    _scan_scripts(
        [Path(name.format(app=app)) for name in (outer, inner)], tmp_path / "results"
    )

    assert _found(tmp_path / "results") == OUTER + INNER


@pytest.mark.parametrize(
    ("own", "other", "named", "expected"),
    [
        ("/srv/app", "/srv/app/lib", "/srv/app/lib/x.sh", "lib/x.sh"),
        ("/srv/app/lib", "/srv/app", "/srv/app/lib/x.sh", "x.sh"),
        ("C:/w/app", "c:\\W\\App\\lib", "C:\\w\\app\\lib\\x", "lib\\x"),
        ("/srv/api", "/srv/app", "file:///srv/api/srv/app/x", "file://srv/app/x"),
        ("/srv/ap", "/srv/app", "file:///srv/ap/srv/app/x", "file://srv/app/x"),
    ],
    ids=["outer", "inner", "outer-in-another-spelling", "apart", "a-longer-name"],
)
def test_a_message_is_read_from_the_findings_own_target(
    own, other, named, expected, ran, tmp_path
):
    """A text inside the own root is named from there, also where the other root is
    longer and matches. A text is read once: the `/` of `file:/` and a `srv/app` that
    comes after it are no root."""
    repos = tmp_path / "results" / "individual-repos"
    for name, root in (("own", own), ("other", other)):
        (repos / name).mkdir(parents=True)
        (repos / name / "scan-timings.json").write_bytes(
            json.dumps({"root": root}).encode()
        )
    said = {"file": f"{own}/run.sh", "line": 4, "code": 1, "message": f"see {named}"}
    (repos / "own" / "shellcheck.json").write_bytes(json.dumps([said]).encode())

    (finding,) = nr.gather_results(tmp_path / "results")

    assert finding["location"]["path"] == "run.sh"
    assert finding["message"] == f"see {expected}"


NESTED = {"app": "/srv/app", "lib": "/srv/app/lib"}
BESIDE = {**NESTED, "copy": "/srv/app copy"}

# The recorded roots, what ShellCheck said (target|file|message), and what the report
# makes of it (target|path|message|id). `As before`: read off a run of the report that
# named each text from the longest root in it.
STORED = {
    "a-longer-name-beside": (
        BESIDE,
        ["app|/srv/app/run.sh|see /srv/app copy/helpers.sh"],
        ["app|run.sh|see helpers.sh|5eaf215596738bd3"],  # As before.
    ),
    "a-longer-name-beside-and-a-nested-file": (
        BESIDE,
        ["app|/srv/app/run.sh|m", "app|/srv/app/lib/run.sh|m"],
        ["app|lib/run.sh|m|000169bd9ac9f0ab", "app|run.sh|m|28fd9b36be7b7057"],
    ),
    # Two folders on Linux, but one for the pattern of the roots, which ignores case.
    "inside-but-for-case": (
        {"app": "/x/app", "lib": "/x/App/lib"},
        ["app|/x/app/lib/run.sh|m"],
        ["app|lib/run.sh|m|000169bd9ac9f0ab"],
    ),
    "a-windows-drive-in-two-cases": (
        {"app": r"C:\src\app", "lib": r"c:\src\app\lib"},
        [r"app|C:\src\app\run.sh|m", r"app|C:\src\app\lib\run.sh|m"],
        ["app|lib/run.sh|m|000169bd9ac9f0ab", "app|run.sh|m|28fd9b36be7b7057"],
    ),
    "a-windows-share-in-two-cases": (
        {"app": r"\\srv\Share\app", "lib": "//srv/share/app/lib"},
        ["app|//srv/Share/app/run.sh|m", "app|//srv/Share/app/lib/run.sh|m"],
        ["app|lib/run.sh|m|000169bd9ac9f0ab", "app|run.sh|m|28fd9b36be7b7057"],
    ),
    "the-whole-disk": (
        {"app": "/", "lib": "/srv/app"},
        ["app|/run.sh|m", "app|/srv/app/run.sh|m"],
        ["app|run.sh|m|28fd9b36be7b7057", "app|srv/app/run.sh|m|5174cb01418cb20d"],
    ),
    # A tool can write the letters of a Windows path in a case of its own.
    "a-windows-drive-in-the-tools-own-case": (
        {"app": r"C:\src\app", "lib": r"c:\src\app\lib"},
        [r"app|c:\SRC\App\run.sh|m", r"app|c:\SRC\App\lib\run.sh|m"],
        ["app|lib/run.sh|m|000169bd9ac9f0ab", "app|run.sh|m|28fd9b36be7b7057"],
    ),
    # A share and a Linux root in one results folder: one was scanned from Windows.
    "a-share-with-a-linux-root-inside": (
        {"app": r"\\srv\git\app", "lib": "/srv/git/app/lib"},
        [r"app|\\srv\git\app\run.sh|m", r"app|\\srv\git\app\lib\run.sh|m"],
        ["app|lib/run.sh|m|000169bd9ac9f0ab", "app|run.sh|m|28fd9b36be7b7057"],
    ),
    "a-linux-root-with-a-share-inside": (
        {"app": "/srv/git/app", "lib": "//srv/git/app/lib"},
        ["app|//srv/git/app/run.sh|m", "app|//srv/git/app/lib/run.sh|m"],
        ["app|lib/run.sh|m|000169bd9ac9f0ab", "app|run.sh|m|28fd9b36be7b7057"],
    ),
    "a-share-with-roots-inside-in-two-forms": (
        {
            "izmir": r"\\srv\git\izmir",
            "lib": "/srv/git/izmir/lib",
            "sub": "\\\\srv\\git\\\u0130zmir\\lib\\sub",
        },
        [
            r"izmir|\\srv\git\izmir\sub\run.sh|m",
            r"izmir|\\srv\git\izmir\lib\sub\run.sh|m",
        ],
        [
            "izmir|lib/sub/run.sh|m|17852bb14d7c8d89",
            "izmir|sub/run.sh|m|5c647927f5e38163",
        ],
    ),
    # JMo records whole paths. By hand a root can be relative, and is taken off too.
    "a-relative-root": (
        {"app": "/srv/app", "lib": "lib"},
        ["app|lib/run.sh|m"],
        ["app|run.sh|m|28fd9b36be7b7057"],  # As before.
    ),
    "a-message-names-the-other-target": (
        NESTED,
        [
            "app|/srv/app/run.sh|see /srv/app/lib/x.sh",
            "lib|/srv/app/lib/run.sh|see /srv/app/other.sh",
        ],
        [
            "app|run.sh|see lib/x.sh|130d9e7ea9467b51",
            "lib|run.sh|see other.sh|66a671b4d49df536",
        ],
    ),
}


def _told(
    results: Path,
    roots: dict[str, str],
    said: list[str],
    leave_out: tuple[str, ...] = (),
) -> list[str]:
    """The report of a results folder with these recorded roots, as in `STORED`."""
    for name, root in roots.items():
        folder = results / "individual-repos" / name
        folder.mkdir(parents=True)
        (folder / "scan-timings.json").write_bytes(json.dumps({"root": root}).encode())
        output = [
            {"file": file, "line": 4, "code": 1, "message": message}
            for target, file, message in (line.split("|") for line in said)
            if target == name
        ]
        (folder / "shellcheck.json").write_bytes(json.dumps(output).encode())
    return sorted(
        "|".join((f["target"]["name"], f["location"]["path"], f["message"], f["id"]))
        for f in nr.gather_results(results, leave_out=leave_out)
    )


@pytest.mark.parametrize(("roots", "said", "expected"), STORED.values(), ids=STORED)
def test_a_file_inside_the_own_root_is_named_from_it(
    roots, said, expected, ran, tmp_path
):
    assert _told(tmp_path / "results", roots, said) == expected


def test_a_folder_that_the_report_leaves_out_costs_no_finding(ran, tmp_path):
    """Its root is still read: another target's text can name a file in there."""
    roots, said, expected = STORED["a-share-with-a-linux-root-inside"]
    left_out = ("individual-repos/lib",)
    assert _told(tmp_path / "results", roots, said, left_out) == expected

    said = ["app|run.sh|see /srv/git/app/lib/x.sh"]
    (told,) = _told(tmp_path / "a-text", roots, said, left_out)
    assert told.split("|")[2] == "see x.sh"


@pytest.mark.parametrize(
    ("own", "other", "named", "expected"),
    [
        ("/", "/srv/app", "/srv/app/x", "srv/app/x"),
        ("/srv/app", "/srv/app/lib", "'/srv/app'", "'.'"),
        ("/srv/app", "/srv/app/lib", "'/srv/app/lib'", "'lib'"),
        ("/srv/app", "/srv/app/lib", "/srv/app/lib copy/x", "lib copy/x"),
        ("C:/w/app", "c:/w/app/lib", r"C:\\w\\app\\lib\\x", r"lib\\x"),
        (r"\\srv\app", "/srv/app/lib", "/srv/app/lib/x", "x"),
        ("app", "/app/lib", "/app/lib/x", "x"),
    ],
    ids=[
        "disk",
        "the-own-root",
        "bare",
        "longer-below",
        "in-json",
        "not-this-share",
        "relative",
    ],
)
def test_a_text_inside_the_own_root_is_named_from_it(
    own, other, named, expected, ran, tmp_path
):
    """`not-this-share`: a text in another form than the own root is another place."""
    roots, said = {"own": own, "other": other}, [f"own|run.sh|see {named}"]
    (told,) = _told(tmp_path / "results", roots, said)
    assert told.split("|")[2] == f"see {expected}"


def test_the_own_root_is_known_at_any_depth():
    said = {"duplicates": [{"see": ["/srv/app/lib/x"], "raw": ["/srv/app/lib/x"]}]}
    pattern, own = scan_root_pattern(["/srv/app", "/srv/app/lib"]), "/srv/app"
    kept = strip_scan_roots(said, pattern, verbatim={"raw"}, own=own_root_pattern(own))
    assert kept == {"duplicates": [{"see": ["lib/x"], "raw": ["/srv/app/lib/x"]}]}


def test_no_finding_is_lost_whatever_form_the_roots_have(ran, tmp_path):
    """Each target is told in its own form, and each finding has the same words, so
    a wrong path costs a finding."""
    forms = "/srv/git/", "//srv/git/", "\\\\srv\\git\\", "C:\\srv\\git\\", "c:/srv/git/"
    names = ("app", "App/lib", "app/lib/sub")
    for number, starts in enumerate(product(forms, repeat=3)):
        roots = [s + n.replace("/", s[-1]) for s, n in zip(starts, names, strict=True)]
        paths = ("run.sh", "sub/run.sh", "lib/run.sh", "lib/sub/run.sh")
        said = [(root, path, "m") for root in roots for path in paths]
        assert _reported(tmp_path / str(number), said) == sorted(said), roots


def test_the_pattern_of_all_roots_is_built_once(ran, tmp_path, monkeypatch):
    """It holds every root of the folder. Built once for each target, its cost grew
    with the square of their number: 400 targets with another inside took 18 s."""
    built: list[int] = []

    def counted(roots):
        built.append(len(roots))
        return scan_root_pattern(roots)

    monkeypatch.setattr(nr, "scan_root_pattern", counted)
    outer = [f"/srv/app{number}" for number in range(200)]
    said = [(root, path, "m") for root in outer for path in ("run.sh", "lib/run.sh")]
    said += [(f"{root}/lib", "run.sh", "m") for root in outer]

    assert _reported(tmp_path / "results", said) == sorted(said)
    assert built == [400]


def test_a_tree_that_differs_in_case_costs_no_finding(ran, tmp_path, monkeypatch):
    app, other = tmp_path / "x" / "app", tmp_path / "x" / "App" / "lib" / "sub"
    app.mkdir(parents=True)
    if other.parents[1].exists():
        pytest.skip("this file system tells no `App` from `app`")
    for folder in (app, app / "lib" / "sub", other):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "run.sh").write_bytes(FILES["run.sh"])
    monkeypatch.chdir(app)

    _scan_scripts([Path("."), app / "lib", other], tmp_path / "results")

    four = "app|lib/sub/run.sh", "app|run.sh", "lib|sub/run.sh", "sub|run.sh"
    found = _found(tmp_path / "results")
    assert [f"{t}|{path}" for t, tool, path in found if tool != "yara-x"] == [*four]


def _reported(results: Path, said: list[tuple[str, ...]]) -> list[tuple[str, ...]]:
    """ShellCheck said (root, path below it, message): the same from the report."""
    roots = list(dict.fromkeys(finding[0] for finding in said))
    for number, root in enumerate(roots):
        folder = results / "individual-repos" / str(number)
        folder.mkdir(parents=True)
        (folder / "scan-timings.json").write_text(json.dumps({"root": root}))
        output = [
            {"file": f"{of}/{path}", "line": 4, "code": 1, "message": message}
            for of, path, message in said
            if of == root
        ]
        (folder / "shellcheck.json").write_text(json.dumps(output))
    return sorted(
        (roots[int(f["target"]["name"])], f["location"]["path"], f["message"])
        for f in nr.gather_results(results)
    )


@pytest.mark.parametrize(
    "said",
    [
        "/x/app|run.sh /x/app|lib/sub/run.sh /x/app/lib|sub/run.sh /x/App/lib/sub|run.sh",
        "/x/app|run.sh /x/app|lib/run.sh /x/app/lib|run.sh /x/App/lib|run.sh",
        # The pattern takes the dotted capital I for an `i`, and `str.lower` does not.
        "/x/izmir|run.sh /x/izmir|lib/run.sh /x/\u0130zmir/lib|run.sh",
    ],
    ids=["also-as-written", "one-folder-in-two-cases", "a-letter-lower-keeps-apart"],
)
def test_a_root_inside_but_for_case_costs_no_finding(said, ran, tmp_path):
    findings = [(*finding.split("|"), "m") for finding in said.split()]
    assert _reported(tmp_path / "results", findings) == sorted(findings)


def test_a_path_is_relative_to_its_own_root_whatever_the_others_are(ran, tmp_path):
    """No name here ends in a sign, after which a second whole root would be found."""
    pick, nested = random.Random(7), 0
    names = ("app", "App", "app copy", "app-old", "app.bak", "lib", "Lib", "sub")

    def parts(path: str) -> list[str]:
        return path.replace("\\", "/").split("/")

    for number in range(300):
        starts = pick.choice((["/x/"], ["C:\\src\\", "c:/src/"], ["//srv/share/"]))
        wanted, roots, said, expected = pick.randint(3, 6), [], [], []
        while len(roots) < wanted:
            root = pick.choice(starts)
            root += root[-1].join(pick.choices(names, k=pick.randint(1, 3)))
            if parts(root) not in map(parts, roots):
                roots.append(root)
        for root in roots:
            own = parts(root.lower())
            for path in ("run.sh", "/".join([*pick.choices(names, k=2), "run.sh"])):
                named = pick.choice(roots)
                inside = parts(named.lower())[: len(own)] == own
                nested += inside and named != root
                below = parts(named)[len(own) :] if inside else []
                said.append((root, path, f"see {named}/x.sh"))
                expected.append((root, path, "see " + "/".join([*below, "x.sh"])))
        found = _reported(tmp_path / str(number), said)
        assert [(*f, "/".join(parts(m))) for *f, m in found] == sorted(expected), roots
    assert nested > 100


def test_a_root_that_cannot_be_read_is_warned_of_once(app, tmp_path, caplog):
    """The report reads each root once, for the target's own and for all of them."""
    _scan_scripts([app], tmp_path / "results")
    (tmp_path / "results/individual-repos/app/scan-timings.json").write_bytes(b"{")

    nr.gather_results(tmp_path / "results")

    assert len([m for m in caplog.messages if "Could not read the scan root" in m]) == 1


def test_a_batch_launcher_is_handed_no_path_that_cmd_would_read(
    ran, tmp_path, monkeypatch
):
    """`--repo .` does not keep the folder's name off the command line, and cmd.exe
    reads its `&` (docs/KNOWN_LIMITATIONS.md). Without a `.cmd` the same folder runs."""
    root = tmp_path / "R&D"
    root.mkdir()
    (root / "run.sh").write_bytes(FILES["run.sh"])
    monkeypatch.chdir(root)

    (refused,) = _scan_scripts([Path(".")], tmp_path / "refused", "shellcheck.cmd")

    detail = refused["shellcheck"].detail or ""
    assert refused["shellcheck"].label == "failed:could not be run"
    assert "R&D" in detail and "through shellcheck.cmd" in detail, detail
    assert [d.name for d in ran] == ["yara-x"]

    (row,) = _scan_scripts([Path(".")], tmp_path / "started")

    assert row["shellcheck"].state is State.RAN
    assert [d.name for d in ran] == ["yara-x", "shellcheck", "yara-x"]
