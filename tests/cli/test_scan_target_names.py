#!/usr/bin/env python3
"""One target, one name, one folder (#1315, #1312).

A target's accounting rows live in three places: its ``scan-timings.json``, the
``tool_runs`` of ``.scan_metadata.json``, and history's ``scan_tool_runs``.
PR B's review found them naming one target differently (#1315). Every job but
the repository one handed ``run_tools`` a folder-safe label (``nginx_latest``)
while returning the target's identity (``nginx:latest``); a GitLab clone
recorded its clone folder (``app``) for ``group/app``; an IaC scanner that
raised was recorded under the file's path, where success records
``terraform:main.tf``; and ``--repo .`` was named ``unknown``. A history query
grouping by target split each of them in two.

Its sibling (#1312): URL and IaC targets took their results folder from
something two targets can share, the host and the file's stem, so two targets
wrote into one folder and the last writer's output stood for both.

These run the real scan jobs through ``jmo scan``. Only the tool runner is
fake: every invocation "succeeds" and writes the file it was told to, naming the
command it was given where it can, so an overwritten file names the wrong target.
Mocking a job instead would hide the defect: a mocked job returns whatever
name the test chose.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import types
from contextlib import closing, nullcontext
from dataclasses import replace
from itertools import pairwise
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from scripts.cli import jmo
from scripts.cli.scan_orchestrator import (
    ScanTargets,
    _path_source,
    identify_targets,
)
from scripts.cli.scan_session import SESSION_FILE
from scripts.core.diff_engine import DiffEngine
from scripts.core.scan_record import ResultsRecord
from scripts.core.scan_timings import TARGET_FOLDERS, ToolRun
from scripts.core.tool_descriptors import DESCRIPTORS
from scripts.core.tool_runner import ToolResult, clear_stop, request_stop
from scripts.dev.reconcile_scan_accounting import reconcile
from tests.conftest import IS_WINDOWS, needs_permissions, path_mode, unix_only
from tests.scan_records import (
    Scans,
    finding,
    ran,
    write_findings,
    write_metadata,
    write_target,
)

JOB_MODULES = (
    "repository_scanner",
    "image_scanner",
    "iac_scanner",
    "url_scanner",
    "k8s_scanner",
)


class _WritingRunner:
    """Stands in for `ToolRunner`: every invocation succeeds and writes what its
    tool leaves when it finds nothing, the `stub` of its descriptor. Where that is an
    object that is not empty, it also names the command it was given. A list or a text
    has no place for one, and `{}` with a key is not a form that the report reads."""

    def __init__(self, tools, progress_callback=None):
        self._definitions = tools

    def run_all_parallel(self) -> list[ToolResult]:
        results = []
        for d in self._definitions:
            if d.output_file is not None:
                stub = DESCRIPTORS[d.name].stub
                if stub and isinstance(stub, dict):
                    stub = {**stub, "command": d.command}
                held = stub if isinstance(stub, str) else json.dumps(stub)
                d.output_file.write_bytes(held.encode())
            results.append(
                ToolResult(
                    tool=d.name,
                    status="success",
                    returncode=0,
                    output_file=d.output_file,
                )
            )
        return results


_real_run = subprocess.run


def _clone_or_run(cmd, *args, **kwargs):
    """`git clone` makes a one-file repository where it was told to; anything
    else runs for real (history's git context calls `git` too)."""
    if list(cmd[:2]) == ["git", "clone"]:
        clone = Path(cmd[-1])
        clone.mkdir(parents=True)
        (clone / "README.md").write_bytes(b"# app\n")
        return subprocess.CompletedProcess(cmd, 0, b"", b"")
    return _real_run(cmd, *args, **kwargs)


@pytest.fixture
def env(tmp_path: Path, monkeypatch):
    """`jmo scan` in `tmp_path`, with a repository `myproj` holding a README
    and IaC files, and every tool resolving to the writing runner.

    The pre-flight and the update check are pinned for the reasons
    `test_scan_runtime_accounting.scan_env` gives; `Path.home()` is redirected
    because `cmd_scan` writes the Ko-fi counter there.
    """
    project = tmp_path / "myproj"
    project.mkdir()
    (project / "README.md").write_bytes(b"# myproj\n")
    for name in ("main.tf", "main.json", "main.yaml"):
        (project / name).write_bytes(b"{}\n")
    cfg = tmp_path / "jmo.yml"
    cfg.write_bytes(yaml.safe_dump({"outputs": ["json"]}).encode())

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(jmo, "_check_scan_tools", lambda args, tools: (tools, []))
    monkeypatch.setattr(
        "scripts.cli.tool_manager.ToolManager._find_binary", lambda *a, **k: None
    )
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(
        "scripts.cli.scan_jobs.tool_loop.find_tool",
        lambda name, *a, **k: "/usr/bin/" + name,
    )
    for module in JOB_MODULES:
        monkeypatch.setattr(
            f"scripts.cli.scan_jobs.{module}.ToolRunner", _WritingRunner
        )
    monkeypatch.setattr(
        "scripts.cli.scan_jobs.gitlab_scanner._git_clone", _clone_or_run
    )

    results = tmp_path / "results"
    db = tmp_path / "history.db"

    def run(*argv: str, command: str = "scan", into: Path = results) -> int:
        full = [
            "jmo",
            command,
            *argv,
            "--results-dir",
            str(into),
            "--config",
            str(cfg),
            "--history-db",
            str(db),
        ]
        with patch.object(sys, "argv", full):
            args = jmo.parse_args()
        return {"scan": jmo.cmd_scan, "ci": jmo.cmd_ci}[command](args)

    return types.SimpleNamespace(run=run, results=results, db=db, project=project)


def _timings(results: Path) -> dict[str, tuple[str, str]]:
    """Each target's folder, relative to the results root, and the
    (target_type, target) its scan-timings.json records."""
    found = {}
    for doc in results.glob("individual-*/*/scan-timings.json"):
        data = json.loads(doc.read_bytes())
        found[doc.parent.relative_to(results).as_posix()] = (
            data["target_type"],
            data["target"],
        )
    return found


def _tool_runs(results: Path) -> list[tuple[str, str, str]]:
    meta = json.loads((results / ".scan_metadata.json").read_bytes())
    return sorted((r["target_type"], r["target"], r["tool"]) for r in meta["tool_runs"])


def _history(db: Path) -> list[tuple[str, str, str]]:
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        return sorted(
            con.execute("SELECT target_type, target, tool FROM scan_tool_runs")
        )
    finally:
        con.close()


def _scan_row(db: Path) -> tuple[list[str], set[str], str | None]:
    """History's one `scans` row: its targets, the table's columns, its branch."""
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        targets, branch = con.execute("SELECT targets, branch FROM scans").fetchone()
        columns = {row[1] for row in con.execute("PRAGMA table_info(scans)")}
    finally:
        con.close()
    return json.loads(targets), columns, branch


class TestOneTargetOneName:
    """#1315: scan-timings.json, tool_runs and scan_tool_runs agree."""

    @pytest.mark.parametrize(
        ("argv", "folder", "expected"),
        [
            pytest.param(
                ["--image", "nginx:latest", "--tools", "trivy"],
                "individual-images/nginx_latest",
                ("image", "nginx:latest"),
                id="image",
            ),
            pytest.param(
                ["--url", "http://staging.example.com/app1", "--tools", "zap"],
                "individual-web/staging.example.com",
                ("url", "http://staging.example.com/app1"),
                id="url",
            ),
            pytest.param(
                ["--terraform-state", "myproj/main.tf", "--tools", "trivy"],
                "individual-iac/main",
                ("iac", "terraform:main.tf"),
                id="iac",
            ),
            pytest.param(
                ["--gitlab-repo", "group/app", "--gitlab-token", "t"]
                + ["--gitlab-url", "https://gitlab.example.com"]
                + ["--tools", "trufflehog"],
                "individual-gitlab/group_app",
                ("gitlab", "group/app"),
                id="gitlab",
            ),
            pytest.param(
                ["--k8s-context", "ctx", "--k8s-namespace", "ns", "--tools", "trivy"],
                "individual-k8s/ctx_ns",
                ("k8s", "ctx:ns"),
                id="k8s",
            ),
        ],
    )
    def test_every_record_names_the_target_alike(self, env, argv, folder, expected):
        assert env.run(*argv) == 0

        tool = argv[-1]
        assert _timings(env.results) == {folder: expected}
        assert _tool_runs(env.results) == [(*expected, tool)]
        assert _history(env.db) == [(*expected, tool)]
        # The acceptance instrument agrees, now that it compares per target.
        assert reconcile(env.results).ok

    def test_repo_dot_is_named_after_the_directory(self, env, monkeypatch):
        """`Path(".").name` is `""`, which sanitized to `unknown`: the folder,
        the rows and history all said so."""
        monkeypatch.chdir(env.project)

        assert env.run("--repo", ".", "--tools", "trufflehog") == 0

        expected = ("repo", "myproj")
        assert _timings(env.results) == {"individual-repos/myproj": expected}
        assert _tool_runs(env.results) == [(*expected, "trufflehog")]
        assert _history(env.db) == [(*expected, "trufflehog")]

    @unix_only
    def test_a_symlinked_repository_keeps_the_name_it_was_given(self, env, tmp_path):
        """Named through `abspath`, not `resolve`: `--repo link` to `myproj`
        is `link`, the name the user typed, not its target's."""
        (tmp_path / "link").symlink_to(env.project, target_is_directory=True)

        assert env.run("--repo", "link", "--tools", "trufflehog") == 0

        assert _timings(env.results) == {"individual-repos/link": ("repo", "link")}

    @pytest.mark.parametrize(
        ("key", "scanned"), [("include", True), ("exclude", False)]
    )
    def test_repo_dot_is_filtered_by_the_name_it_is_recorded_under(
        self, env, tmp_path, monkeypatch, key, scanned
    ):
        """`include`/`exclude` matched `Path(".").name`, which is "":
        `include: [myproj]` found nothing to scan, and `exclude: [myproj]`
        scanned the repository it names."""
        (tmp_path / "jmo.yml").write_bytes(
            yaml.safe_dump({"outputs": ["json"], key: ["myproj"]}).encode()
        )
        monkeypatch.chdir(env.project)

        rc = env.run("--repo", ".", "--tools", "trufflehog")

        if scanned:
            assert rc == 0
            assert _timings(env.results) == {
                "individual-repos/myproj": ("repo", "myproj")
            }
        else:
            assert _timings(env.results) == {}

    def test_an_iac_scanner_that_raises_keeps_the_name_success_records(
        self, env, monkeypatch
    ):
        """The except path recorded `str(iac_path)`; success records
        `terraform:main.tf`. The repository is there so a tool runs and the
        scan reaches history."""

        def explode(*args, **kwargs):
            raise RuntimeError("scanner exploded")

        monkeypatch.setattr("scripts.cli.scan_jobs.scan_iac_file", explode)

        env.run(
            "--repo",
            "myproj",
            "--terraform-state",
            "myproj/main.tf",
            "--tools",
            "trufflehog,trivy",
        )

        expected = [
            ("iac", "terraform:main.tf", "trivy"),
            ("iac", "terraform:main.tf", "trufflehog"),
            ("repo", "myproj", "trivy"),
            ("repo", "myproj", "trufflehog"),
        ]
        assert _tool_runs(env.results) == expected
        assert _history(env.db) == expected


DEFAULT = "--k8s-namespace default"
# The options, the command's --include-namespaces, the folder and the name.
CLUSTER_SCOPES = {
    "none": ("", [], "prod_default", "prod/*"),
    "empty": ("--k8s-namespace=", [], "prod_default", "prod/*"),
    "default": (DEFAULT, ["default"], "prod_default", "prod:default"),
    "another": ("--k8s-namespace shop", ["shop"], "prod_shop", "prod:shop"),
    "all": ("--k8s-all-namespaces", [], "prod_all", "prod:*"),
    "all-wins": (f"--k8s-all-namespaces {DEFAULT}", [], "prod_all", "prod:*"),
    "star": ("--k8s-namespace *", [], "prod_all", "prod:*"),
}


class TestAClusterScanCoversTheNamespaceTheUserNames:
    """`--k8s-namespace default` scanned every namespace: `default` was also what
    discovery wrote when the user named none, so the command left it out. The
    tests of the scanner alone hand it a target of their own making, and never
    saw what discovery writes."""

    @staticmethod
    def _scan(env, scope: str, into: Path, context: str = "prod") -> None:
        argv = ["--k8s-context", context, *scope.split(), "--tools", "trivy"]
        assert env.run(*argv, into=into) == 0

    @pytest.mark.parametrize("case", CLUSTER_SCOPES)
    def test_the_command_the_folder_and_the_name(self, env, case):
        scope, included, folder, name = CLUSTER_SCOPES[case]
        self._scan(env, scope, env.results)

        output = env.results / "individual-k8s" / folder / "trivy.json"
        command = json.loads(output.read_bytes())["command"]
        option = "--include-namespaces"
        # `--include-namespaces=NAME` would narrow the scan as well.
        spelled = [arg for arg in command if arg.split("=")[0] == option]
        assert spelled == [option] * len(included)
        assert [v for flag, v in pairwise(command) if flag == option] == included
        assert _timings(env.results) == {f"individual-k8s/{folder}": ("k8s", name)}
        assert _tool_runs(env.results) == [("k8s", name, "trivy")]
        assert _history(env.db) == [("k8s", name, "trivy")]

    def test_the_help_says_what_is_scanned_without_one(self, capsys):
        with pytest.raises(SystemExit):
            jmo.build_parser().parse_args(["scan", "--help"])
        said = " ".join(capsys.readouterr().out.split())
        assert "Kubernetes namespace to scan (without it: every namespace)" in said

    @pytest.mark.parametrize(
        ("first", "second", "expected"),
        [
            ("", DEFAULT, {"unchanged": "here", "unchecked": "elsewhere gone"}),
            (
                DEFAULT,
                "",
                {"unchanged": "here", "new": "elsewhere", "unchecked": "gone"},
            ),
            ("", "", {"unchanged": "elsewhere here", "resolved": "gone"}),
            (DEFAULT, DEFAULT, {"unchanged": "here", "resolved": "gone"}),
        ],
        ids=["none-then-default", "default-then-none", "none-twice", "default-twice"],
    )
    def test_a_diff_does_not_take_one_scope_for_the_other(
        self, env, tmp_path, first, second, expected
    ):
        """`here` and `gone` are findings of the namespace `default`, `elsewhere`
        is one of another. The scans share a results folder, which is the target
        a finding names, so only the recorded name tells the scopes apart."""
        target = {"type": "k8s", "name": "prod_default"}
        scans = [tmp_path / "first", tmp_path / "second"]
        for into, scope, ids in zip(
            scans, (first, second), ("here gone", "here"), strict=True
        ):
            self._scan(env, scope, into)
            found = ids.split() + ([] if scope else ["elsewhere"])
            write_findings(
                into, [{**finding(f, "trivy"), "target": target} for f in found]
            )

        diff = DiffEngine().compare_directories(*scans)

        got = {kind: getattr(diff, kind) for kind in ("new", "resolved", "unchanged")}
        got["unchecked"] = [u.finding for u in diff.unchecked]
        said = {k: " ".join(sorted(f["id"] for f in v)) for k, v in got.items() if v}
        assert (said, diff.modified) == (expected, [])
        for unchecked in diff.unchecked:
            ((tool, _state, reason),) = unchecked.not_checked
            assert (tool, reason) == ("trivy", "target not in the second scan")

    @unix_only  # Windows takes no colon in a folder's name, and this one has it.
    def test_a_context_is_not_another_ones_namespace(self, env, tmp_path):
        """`prod:shop` is a context, and `shop` is a namespace of the context `prod`.
        Under one name, a finding elsewhere in the first cluster read as resolved."""
        first, second = tmp_path / "first", tmp_path / "second"
        self._scan(env, "", first, context="prod:shop")
        self._scan(env, "--k8s-namespace shop", second)
        target = {"type": "k8s", "name": "prod:shop_default"}
        write_findings(first, [{**finding("elsewhere", "trivy"), "target": target}])
        write_findings(second, [])

        diff = DiffEngine().compare_directories(first, second)

        assert diff.resolved == []
        (unchecked,) = diff.unchecked
        assert [(n.tool, n.reason) for n in unchecked.not_checked] == [
            ("trivy", "target not in the second scan")
        ]

    def test_a_repository_called_like_the_context_is_another_target(
        self, env, tmp_path, monkeypatch, capsys
    ):
        """The warning about missing tools and the history's list of targets go by
        the name alone: of two targets with one name they had one."""
        (tmp_path / "prod").mkdir()
        (tmp_path / "prod" / "README.md").write_bytes(b"# prod\n")
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.tool_loop.find_tool",
            lambda name, *a, **k: None if name == "trivy" else "/usr/bin/" + name,
        )
        argv = ["--repo", "prod", "--k8s-context", "prod", "--allow-missing-tools"]
        assert env.run(*argv, "--tools", "trivy", "trufflehog") == 0

        err = capsys.readouterr().err
        assert "2 tool run(s) across 2 of 2 target(s) were STUBBED" in err
        names = {kind: name for kind, name, _tool in _tool_runs(env.results)}
        assert set(names) == {"repo", "k8s"}
        assert sorted(_scan_row(env.db)[0]) == sorted(names.values())

    def test_a_manifest_folder_given_as_a_dot_is_another_target(
        self, env, monkeypatch, capsys
    ):
        """`--k8s-manifest .` is named `k8s:`, its type and an empty file name. The
        cluster of a context `k8s` had that name too, and the two readers of the
        test above went by one target of the two."""
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.tool_loop.find_tool",
            lambda name, *a, **k: None if name == "trivy" else "/usr/bin/" + name,
        )
        argv = ["--repo", "myproj", "--k8s-manifest", ".", "--k8s-context", "k8s"]
        argv += ["--allow-missing-tools", "--tools", "trivy", "trufflehog"]
        assert env.run(*argv) == 0

        err = capsys.readouterr().err
        assert "3 tool run(s) across 3 of 3 target(s) were STUBBED" in err
        names = {kind: name for kind, name, _tool in _tool_runs(env.results)}
        assert set(names) == {"repo", "iac", "k8s"}
        assert names["iac"] == "k8s:"
        assert sorted(_scan_row(env.db)[0]) == sorted(names.values())


class TestTheDiffReadsWhatAScanWrites:
    """`jmo diff` finds a target of the second scan by the name recorded here."""

    URLS = ("https://example.org/admin", "https://example.org/shop")

    def _scan(self, env, name: str, urls) -> Path:
        flags = [part for url in urls for part in ("--url", url)]
        assert env.run(*flags, "--image", "nginx:1.27", "--tools", "zap", "trivy") == 0
        return env.results.rename(env.results.with_name(name))

    def test_its_tests_write_the_metadata_a_scan_writes(self, env, tmp_path):
        """`cmd_scan` builds the document inline, so nothing shares the shape."""
        done = self._scan(env, "first", self.URLS)
        scanned = json.loads((done / ".scan_metadata.json").read_bytes())
        rows: dict[tuple[str, str], list[ToolRun]] = {}
        for run in scanned["tool_runs"]:
            key = (run["target_type"], run["target"])
            rows.setdefault(key, []).append(ToolRun.from_dict(run))
        assert len(rows) == 3
        folders = {target: folder for folder, target in _timings(done).items()}
        write_metadata(tmp_path, rows, folders)
        ours = json.loads((tmp_path / ".scan_metadata.json").read_bytes())
        assert set(ours) == set(scanned)
        assert ours["tool_runs"] == scanned["tool_runs"]
        assert ours["target_count"] == scanned["target_count"]
        assert ours["target_folders"] == scanned["target_folders"]
        assert ours["tools"] == sorted(scanned["tools"])

    def test_a_url_that_changed_folders_is_found_again(self, env):
        first = self._scan(env, "first", self.URLS)
        second = self._scan(env, "second", self.URLS[::-1])
        alone = self._scan(env, "alone", self.URLS[1:])
        admin = {
            "tool": {"name": "zap"},
            "target": {"type": "url", "name": "example.org"},
        }
        assert _timings(first)["individual-web/example.org"][1] == self.URLS[0]
        assert _timings(second)["individual-web/example.org"][1] == self.URLS[1]
        assert ResultsRecord(first, second).not_checked(admin) == []
        (absent,) = ResultsRecord(first, alone).not_checked(admin)
        assert absent.reason == "target not in the second scan"


class _StoppingRunner(_WritingRunner):
    """Ctrl-C arrives while the tools run: each is killed and writes nothing."""

    def run_all_parallel(self) -> list[ToolResult]:
        request_stop()
        return [
            ToolResult(tool=d.name, status="error", failure="interrupted")
            for d in self._definitions
        ]


class _LateRunner(_WritingRunner):
    """Ctrl-C arrives, and every tool finishes all the same."""

    def run_all_parallel(self) -> list[ToolResult]:
        request_stop()
        return super().run_all_parallel()


class _FailedThenStoppedRunner(_StoppingRunner):
    """A scanner's first run fails for its own reason, and Ctrl-C kills its
    second."""

    def run_all_parallel(self) -> list[ToolResult]:
        first, second = super().run_all_parallel()
        return [replace(first, failure="crash", returncode=2), second]


class TestTheCheckpointSaysWhetherAScanFinished:
    """`jmo diff` and the history believe `.scan_metadata.json` only without it
    (#1979): the file of the scan before says `ran` of every scanner."""

    ARGV = ("--url", "https://example.org/a", "--tools", "zap")

    def _finding(self) -> dict:
        return {
            "id": "f1",
            "ruleId": "R1",
            "severity": "HIGH",
            "message": "m",
            "tool": {"name": "zap"},
            "location": {"path": "a", "startLine": 1},
            "target": {"type": "url", "name": "example.org"},
        }

    def _compared(self, env, first: Path):
        """The first scan found it, and the report there now does not."""
        write_findings(first, [self._finding()])
        write_findings(env.results, [])
        return DiffEngine().compare_directories(first, env.results)

    def test_a_scan_that_completes_removes_it(self, env, tmp_path):
        assert env.run(*self.ARGV) == 0
        first = Path(shutil.copytree(env.results, tmp_path / "first"))
        assert env.run(*self.ARGV) == 0
        assert (env.results / ".scan_metadata.json").is_file()
        assert not (env.results / SESSION_FILE).exists()
        diff = self._compared(env, first)
        assert (len(diff.resolved), len(diff.unchecked)) == (1, 0)

    def test_a_stopped_scan_leaves_it_beside_the_scan_befores_metadata(
        self, env, tmp_path, monkeypatch
    ):
        assert env.run(*self.ARGV) == 0
        first = Path(shutil.copytree(env.results, tmp_path / "first"))
        before = (env.results / ".scan_metadata.json").read_bytes()
        for module in JOB_MODULES:
            monkeypatch.setattr(
                f"scripts.cli.scan_jobs.{module}.ToolRunner", _StoppingRunner
            )
        try:
            assert env.run(*self.ARGV) == 130
        finally:
            clear_stop()
        assert (env.results / SESSION_FILE).is_file()
        assert (env.results / ".scan_metadata.json").read_bytes() == before
        diff = self._compared(env, first)
        assert (len(diff.resolved), len(diff.unchecked)) == (0, 1)
        assert diff.unchecked[0].not_checked == [
            ("zap", None, "the second scan did not finish")
        ]

    def test_a_scan_that_cannot_write_its_metadata_leaves_it(
        self, env, tmp_path, monkeypatch
    ):
        """It was removed first, and the scan before's metadata then stood as
        this scan's, with nothing to see it by."""
        assert env.run(*self.ARGV) == 0
        first = Path(shutil.copytree(env.results, tmp_path / "first"))
        before = (env.results / ".scan_metadata.json").read_bytes()
        write_text = Path.write_text

        def refuse(self, *args, **kwargs):
            if self.name == ".scan_metadata.json":
                raise PermissionError(13, "Permission denied", str(self))
            return write_text(self, *args, **kwargs)

        monkeypatch.setattr(Path, "write_text", refuse)
        with pytest.raises(PermissionError):
            env.run(*self.ARGV)
        assert (env.results / SESSION_FILE).is_file()
        assert (env.results / ".scan_metadata.json").read_bytes() == before
        diff = self._compared(env, first)
        assert (len(diff.resolved), len(diff.unchecked)) == (0, 1)


A, B, C = (f"http://h.test/{name}" for name in "abc")
TWO_URLS = ("--url", A, "--url", B, "--tools", "zap")
SPEC = "http://spec.test/api.json"
GITLAB_AND_K8S = "--gitlab-repo group/app --gitlab-token GL-TOKEN --k8s-context ctx"
# How a scan is stopped, how it is then resumed, its tools, and what is said.
REFUSED = {
    "order-that-decides-a-folder": (
        f"--url {A} --url {B}",
        f"--url {B} --url {A}",
        "zap",
        [
            f"url {A} (the same name, but another results folder: h.test in the "
            "stopped scan, h.test-2 now)",
            f"url {B} (the same name, but another results folder: h.test-2 in the "
            "stopped scan, h.test now)",
        ],
    ),
    "one-more": (
        f"--url {A} --url {B}",
        f"--url {A} --url {B} --url {C}",
        "zap",
        [f"url {C} (given now, not in the stopped scan)"],
    ),
    "one-fewer-as-it-was-refused": (
        f"--url {A} --url {B}",
        f"--url {A} --url ftp://h.test/b",
        "zap",
        [
            f"url {B} (in the stopped scan, not a target of this run)",
            "This run also refused 1 of the things it was given; each has its own "
            '"Not scanning" warning.',
        ],
    ),
    # The results lie below the folder named here. `--repos-dir` may leave such a
    # one out, and a repository the user named may not go without a word.
    "repository-that-holds-the-results": (
        f"--url {A} --url {B}",
        f"--url {A} --url {B} --repo .",
        "zap trufflehog",
        [" (given now, not in the stopped scan)"],
    ),
    "one-more-in-the-file-that-holds-the-results": (
        "--targets x.txt",
        "--targets x-and-here.txt",
        "trufflehog",
        [" (given now, not in the stopped scan)"],
    ),
    "repository-of-the-same-name": (
        "--targets x.txt",
        "--targets y.txt",
        "trufflehog",
        ["repo app (the same name, but another path)"],
    ),
    "iac-file-of-the-same-name": (
        f"--terraform-state x/main.tf --url {A}",
        f"--terraform-state y/main.tf --url {A}",
        "trivy zap",
        ["iac terraform:main.tf (the same name, but another path)"],
    ),
    "api-spec": (
        f"--url {A} --urls-file plain.txt --api-spec {SPEC}?key=1",
        f"--url {A} --urls-file plain.txt --api-spec {SPEC}?key=2",
        "zap",
        [f"url {A} (the same name, but another --api-spec)"],
    ),
    "api-spec-that-is-refused": (
        f"--url {A} --urls-file plain.txt --api-spec {SPEC}?key=1",
        f"--url {A} --urls-file plain.txt --api-spec {SPEC}?key=file:2",
        "zap",
        [
            f"url {A} (in the stopped scan, not a target of this run)",
            "This run also refused 2 of the things it was given; ",
        ],
    ),
    # The URL is given, and refused with its definition.
    "api-spec-that-is-missing": (
        f"--url {A} --urls-file plain.txt --api-spec x/main.tf",
        f"--url {A} --urls-file plain.txt --api-spec x/gone.json",
        "zap",
        [
            f"url {A} (in the stopped scan, not a target of this run)",
            "This run also refused 2 of the things it was given; ",
        ],
    ),
    "gitlab-url": (
        f"{GITLAB_AND_K8S} --gitlab-url https://one.gitlab.test",
        f"{GITLAB_AND_K8S} --gitlab-url https://two.gitlab.test",
        "trivy",
        ["gitlab group/app (the same name, but another --gitlab-url)"],
    ),
    # Every namespace is not `default`, though both scans write one folder.
    "no-namespace-then-default": (
        f"--url {A} --k8s-context ctx",
        f"--url {A} --k8s-context ctx --k8s-namespace default",
        "zap trivy",
        [
            "k8s ctx/* (in the stopped scan, not a target of this run)",
            "k8s ctx:default (given now, not in the stopped scan)",
        ],
    ),
    "default-then-no-namespace": (
        f"--url {A} --k8s-context ctx --k8s-namespace default",
        f"--url {A} --k8s-context ctx",
        "zap trivy",
        [
            "k8s ctx:default (in the stopped scan, not a target of this run)",
            "k8s ctx/* (given now, not in the stopped scan)",
        ],
    ),
}


TAKES_DOTS_OUT = pytest.mark.skipif(
    IS_WINDOWS, reason="Windows itself takes `link/..` out before it looks"
)
# A target in `x` by way of `y/in-x`, the one in `y` that its text says, the
# tools, and how the first is given.
BY_DOTS = pytest.mark.parametrize(
    ("in_x", "in_y", "tools", "path"),
    [
        ("--targets x-by-dots.txt", "--targets y.txt", "trufflehog", "y/in-x/../app"),
        (
            f"--terraform-state y/in-x/../main.tf --url {A}",
            f"--terraform-state y/main.tf --url {A}",
            "trivy zap",
            "y/in-x/../main.tf",
        ),
    ],
    ids=["repository", "iac-file"],
)


@pytest.fixture
def scan(env, tmp_path, monkeypatch, capsys):
    """Return `scan(*argv, stop_at=n)`: `jmo scan` on one thread, with Ctrl-C
    while the nth target is scanned, whose tools then end as `stopping` has it.
    It gives the exit code, the results folders scanned, and the lines logged at
    a level. The files the cases name are there, `x` and `y` holding a
    repository and an IaC file of one name each. No `git` of the scan or the
    test reads the machine's settings."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for repo in ("x/app", "y/app", "z/other"):
        (tmp_path / repo).mkdir(parents=True)
        (tmp_path / repo / "README.md").write_bytes(b"# r\n")
    for name, text in {
        "x/main.tf": "{}",
        "y/main.tf": "{}",
        "x.txt": "x/app\nz/other\n",
        "y.txt": "y/app\nz/other\n",
        "x-turned.txt": "z/other\nx/app\n",
        "x-and-here.txt": "x/app\nz/other\n.\n",
        "x-by-link.txt": "link/app\nz/other\n",
        "x-by-dots.txt": "y/in-x/../app\nz/other\n",
        "plain.txt": "http://plain.test/\n",
    }.items():
        (tmp_path / name).write_bytes(text.encode())

    def run(*argv: str, stop_at: int = 0, stopping=_StoppingRunner, **how):
        scanned: list[str] = []

        class Runner(stopping):
            def run_all_parallel(self) -> list[ToolResult]:
                (folder,) = {d.output_file.parent.name for d in self._definitions}
                scanned.append(folder)
                if stop_at and len(scanned) >= stop_at:
                    return super().run_all_parallel()
                return _WritingRunner.run_all_parallel(self)

        for module in JOB_MODULES:
            monkeypatch.setattr(f"scripts.cli.scan_jobs.{module}.ToolRunner", Runner)
        capsys.readouterr()
        try:
            rc = env.run(*argv, "--threads", "1", **how)
        finally:
            clear_stop()
        lines = capsys.readouterr().err.splitlines()
        logged = [json.loads(line) for line in lines if line.startswith("{")]
        return types.SimpleNamespace(
            rc=rc,
            scanned=scanned,
            said=lambda level: [r["msg"] for r in logged if r["level"] == level],
        )

    return run


def _link(link: Path, to: Path) -> None:
    """Make `link` lead to `to`, or skip the test."""
    try:
        link.symlink_to(to, target_is_directory=to.is_dir())
    except (OSError, NotImplementedError):
        pytest.skip("this system does not let the test make a symbolic link")


def _link_y_into_x(tmp_path: Path) -> None:
    """`y/in-x/..` is then `x`, and `y` only by its text."""
    (tmp_path / "x" / "deep").mkdir()
    _link(tmp_path / "y" / "in-x", tmp_path / "x" / "deep")


def _two_repositories(tmp_path: Path) -> None:
    """`one` and `two` in `all`, for `--repos-dir all`."""
    for repo in ("one", "two"):
        (tmp_path / "all" / repo).mkdir(parents=True)
        (tmp_path / "all" / repo / "README.md").write_bytes(b"# r\n")


def _failing_place(monkeypatch, name: str) -> None:
    """The system does not say where a path that ends in `name` leads."""
    real = os.path.realpath

    def ask(path, *, strict=False):
        if strict and Path(path).name == name:
            raise OSError(errno.EIO, "Input/output error", "a part of it")
        return real(path, strict=strict)

    monkeypatch.setattr(os.path, "realpath", ask)


def _failing(monkeypatch, call: str, where, error=None, times: int = 1) -> None:
    """The first `times` calls of `os.<call>` for a path `where` says yes to
    raise `error`, as a network drive or a bad disk does."""
    error = error or OSError(errno.EIO, "Input/output error")
    real, left = getattr(os, call), [error] * times

    def ask(path=".", *args, **kwargs):
        if left and isinstance(path, (str, Path)) and where(Path(path)):
            failure = left.pop()
            failure.filename = str(path)
            raise failure
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, call, ask)


def _under(monkeypatch, encoding: str, errors: str = "surrogateescape") -> None:
    """What a process under another file-system encoding says. It reads the names on
    the disk as this one does: a test that needs others gives them itself."""
    monkeypatch.setattr(sys, "getfilesystemencoding", lambda: encoding)
    monkeypatch.setattr(sys, "getfilesystemencodeerrors", lambda: errors)


OTHER_ENCODING = (
    "the file-system encoding (latin-1/surrogateescape in the stopped scan, "
    "utf-8/surrogateescape now)"
)


def _must_not_ask(*args):
    raise AssertionError("asked about tools before it refused")


def _no_place(path: Path) -> list[str]:
    return [
        f"Could not determine the place of {path} (Input/output error), so nothing "
        "was scanned. Try again, or start afresh with --no-resume."
    ]


def _no_look(path: Path, reason: str) -> list[str]:
    return [
        f"Could not look at the stopped scan's results in {path} ({reason}), so "
        "nothing was scanned. Try again, or start afresh with --no-resume."
    ]


def _files(folder: Path) -> dict[str, bytes]:
    return {str(p): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def _session(results: Path) -> dict:
    return json.loads((results / SESSION_FILE).read_bytes())


def _completed(results: Path) -> list[str]:
    return [k for k, t in _session(results)["targets"].items() if t["completed"]]


def _at_a_terminal(monkeypatch, answer) -> None:
    """Someone is there, and `answer` is what they type, or what `input` raises."""

    def typed(prompt: str = "") -> str:
        if isinstance(answer, str):
            return answer
        raise answer

    monkeypatch.setattr(jmo, "stream_is_tty", lambda stream: stream is not sys.stderr)
    monkeypatch.setattr("builtins.input", typed)


def _on_session_write(monkeypatch, hook) -> None:
    """Call `hook(n, path)` just before the nth write of a session file lands."""
    real, writes = os.replace, []

    def replace(src, dst, **kwargs):
        if Path(dst).name == SESSION_FILE:
            writes.append(dst)
            hook(len(writes), Path(dst))
        return real(src, dst, **kwargs)

    monkeypatch.setattr(os, "replace", replace)


class TestAScanResumesOnlyWithItsOwnTargets:
    """#2000: a resumed scan skipped a completed target by its id, and gave the
    folders out over the targets it had now. `--url b --url a` after a stopped
    `--url a --url b` wrote b's output over a's, recorded both as `ran` and
    exited 0; another repository of the same folder name was never scanned."""

    @pytest.mark.parametrize("case", REFUSED)
    @pytest.mark.parametrize("command", ["scan", "ci"])
    def test_other_targets_are_refused_and_nothing_changes(
        self, env, scan, monkeypatch, caplog, case, command
    ):
        first, now, tools, differences = REFUSED[case]
        argv = [*first.split(), "--tools", *tools.split()]
        assert scan(*argv, stop_at=2).rc == 130
        assert len(_completed(env.results)) == 1
        stopped = {t["target_id"] for t in _session(env.results)["targets"].values()}
        before = _files(env.results)
        monkeypatch.setattr(jmo, "_check_scan_tools", _must_not_ask)
        argv = [*now.split(), "--tools", *tools.split(), "--resume"]
        got = scan(*argv, command=command)

        assert (got.rc, got.scanned) == (2, [])
        (said,) = got.said("ERROR")
        assert "the targets are not those of the stopped scan" in said
        assert "--no-resume" in said
        for difference in differences:
            assert said.count(difference) == 1, said
        assert said.count(" (") == sum(" (" in d for d in differences), said
        assert "spec.test" not in said and "gitlab.test" not in said
        # What is refused is counted, and no reason is said. It is named only where
        # it is a target of the stopped scan too: once, as the difference.
        warned = [m for m in caplog.messages if m.startswith("Not scanning ")]
        count = f"This run also refused {len(warned)} of the things it was given"
        assert said.count("also refused") == said.count(count) == bool(warned)
        for value, _, reason in (m.partition(": ") for m in warned):
            refused = value.split()[-1]
            assert said.count(refused) == (refused in stopped), said
            assert reason not in said
        # The session file, the outputs, and no report of `jmo ci`'s.
        assert _files(env.results) == before
        assert not env.db.exists()

    @pytest.mark.parametrize(
        ("first", "now", "again"),
        [
            pytest.param(TWO_URLS, TWO_URLS, "h.test-2", id="the-same"),
            pytest.param(
                ("--targets", "x.txt", "--tools", "trufflehog"),
                ("--targets", "x-turned.txt", "--tools", "trufflehog"),
                "other",
                id="order-that-decides-nothing",
            ),
        ],
    )
    def test_its_own_targets_resume(self, env, scan, first, now, again):
        stopped = scan(*first, stop_at=2)
        done = next(env.results.glob(f"individual-*/{stopped.scanned[0]}"))
        before = _files(done)

        got = scan(*now, "--resume")

        assert (got.rc, got.scanned) == (0, [again])
        assert _files(done) == before
        rows = json.loads((env.results / ".scan_metadata.json").read_bytes())
        assert [r["state"] for r in rows["tool_runs"]] == ["ran", "ran"]
        assert len({r["target"] for r in rows["tool_runs"]}) == 2
        assert not (env.results / SESSION_FILE).exists()

    def test_a_clone_of_another_address_is_counted_and_not_named(
        self, env, scan, tmp_path
    ):
        """The reason named the address of the clone that is there, with the
        key in its query."""
        clone = tmp_path / "clones" / "acme" / "widget"
        clone.mkdir(parents=True)
        other = "https://gitlab.test/other/widget.git?key=EXAMPLE"
        for cmd in (["init", "-q"], ["remote", "add", "origin", other]):
            subprocess.run(
                ["git", "-C", str(clone), *cmd],
                check=True,
                capture_output=True,
                timeout=60,
            )
        rows = b"url\nhttps://gitlab.test/acme/widget.git\n"
        (tmp_path / "rows.tsv").write_bytes(rows)
        assert scan(*TWO_URLS, stop_at=2).rc == 130

        tsv = ("--tsv", "rows.tsv", "--dest", "clones")
        got = scan("--url", A, *tsv, "--tools", "zap", "--resume")

        assert (got.rc, got.scanned) == (2, [])
        (said,) = got.said("ERROR")
        assert said.endswith(
            f"url {B} (in the stopped scan, not a target of this run). This run also "
            "refused 2 of the things it was given; each has its own "
            '"Not scanning" warning.'
        )
        for held in ("gitlab.test", "EXAMPLE", "widget", "is a clone of"):
            assert held not in said

    @TAKES_DOTS_OUT
    @BY_DOTS
    def test_two_dots_after_a_link_lead_where_the_system_says(
        self, env, scan, tmp_path, in_x, in_y, tools, path
    ):
        """`y/in-x` leads to a folder in `x`, so `y/in-x/../app` is `x/app`, and
        only its text says `y/app`. That one was skipped, with exit 0."""
        _link_y_into_x(tmp_path)
        assert Path(path).samefile(Path("x", Path(path).name))
        tools = ("--tools", *tools.split())
        assert scan(*in_x.split(), *tools, stop_at=2).rc == 130
        before = _files(env.results)

        got = scan(*in_y.split(), *tools, "--resume")

        assert (got.rc, got.scanned) == (2, [])
        (said,) = got.said("ERROR")
        assert f"{Path(path).name} (the same name, but another path)" in said
        assert _files(env.results) == before

    @pytest.mark.parametrize("now", ["the-place", "the-link", "the-link-moved"])
    def test_a_link_and_the_place_it_leads_to_are_one_target(
        self, env, scan, tmp_path, now
    ):
        link = tmp_path / "link"
        _link(link, tmp_path / "x")
        by_link = ("--targets", "x-by-link.txt", "--terraform-state", "link/main.tf")
        by_place = ("--targets", "x.txt", "--terraform-state", "x/main.tf")
        first, again = by_link, by_place
        if now == "the-link":
            first, again = by_place, by_link
        elif now == "the-link-moved":
            again = by_link
        tools = ("--tools", "trufflehog", "trivy")
        stopped = scan(*first, *tools, stop_at=3)
        assert (stopped.rc, stopped.scanned) == (130, ["app", "other", "main"])
        if now == "the-link-moved":
            link.unlink()
            _link(link, tmp_path / "y")

        got = scan(*again, *tools, "--resume")

        if now == "the-link-moved":
            assert (got.rc, got.scanned) == (2, [])
            assert got.said("ERROR")[0].count("but another path") == 2
        else:
            assert (got.rc, got.scanned) == (0, ["main"])

    @pytest.mark.parametrize(
        ("now", "rc"),
        [("api.json", 0), ("api.json, moved", 0), ("absolute", 0), ("x/main.tf", 2)],
    )
    def test_a_definition_is_known_by_its_path_as_given(
        self, env, scan, tmp_path, now, rc
    ):
        """`zap` is given that path, so no link is followed."""
        link = tmp_path / "api.json"
        _link(link, tmp_path / "x" / "main.tf")
        argv = ("--url", A, "--urls-file", "plain.txt", "--tools", "zap", "--api-spec")
        assert scan(*argv, link.name, stop_at=2).rc == 130
        if now == "api.json, moved":
            link.unlink()
            _link(link, tmp_path / "y" / "main.tf")
        spec = {"absolute": str(link), "x/main.tf": now}.get(now, link.name)

        got = scan(*argv, spec, "--resume")

        assert (got.rc, got.scanned) == (rc, [] if rc else ["plain.test"])
        if rc:
            said = f"--no-resume. url {A} (the same name, but another --api-spec)"
            assert got.said("ERROR")[0].endswith(said)

    @TAKES_DOTS_OUT
    @pytest.mark.parametrize("call", ["lstat", "readlink"])
    @pytest.mark.parametrize("flags", [["--resume"], []], ids=["--resume", "without"])
    @BY_DOTS
    def test_a_target_whose_place_is_not_known_is_not_compared(
        self, env, scan, tmp_path, monkeypatch, call, flags, in_x, in_y, tools, path
    ):
        """One question about the link failed, and `x/app` passed for `y/app`: it
        was skipped, with exit 0."""
        _link_y_into_x(tmp_path)
        tools = ("--tools", *tools.split())
        assert scan(*in_y.split(), *tools, stop_at=2).rc == 130
        before = _files(env.results)
        monkeypatch.setattr(jmo, "_check_scan_tools", _must_not_ask)
        _failing(monkeypatch, call, lambda p: p.name == "in-x")

        got = scan(*in_x.split(), *tools, *flags)

        assert (got.rc, got.scanned) == (2, [])
        assert got.said("ERROR") == _no_place(Path(path))
        assert _files(env.results) == before

    @pytest.mark.parametrize("command", ["scan", "ci"])
    def test_another_encoding_is_refused_before_anything_is_looked_at(
        self, env, scan, monkeypatch, command
    ):
        argv = ("--repos-dir", "x", "--url", A, "--tools", "trufflehog", "zap")
        _under(monkeypatch, "latin-1")
        assert scan(*argv, stop_at=2).rc == 130
        assert _completed(env.results) == ["repo:app"]
        before = _files(env.results)
        _under(monkeypatch, "utf-8")
        scandir, realpath = os.scandir, os.path.realpath

        def look(path="."):
            assert not Path(path).is_relative_to(env.results), "looked at the results"
            return scandir(path)

        def resolve(path, *, strict=False):
            assert not strict, "asked where a target's path leads"
            return realpath(path)

        with monkeypatch.context() as patched:
            patched.setattr(jmo, "_check_scan_tools", _must_not_ask)
            patched.setattr(os, "scandir", look)
            patched.setattr(os.path, "realpath", resolve)
            got = scan(*argv, "--resume", command=command)

        assert (got.rc, got.scanned) == (2, [])
        assert got.said("ERROR") == [
            "--resume: a name can mean another file than in the stopped scan, so "
            "nothing was scanned. Run it under the stopped scan's file-system encoding, "
            f"or start again with --no-resume. {OTHER_ENCODING}"
        ]
        assert _files(env.results) == before
        _under(monkeypatch, "latin-1")
        got = scan(*argv, "--resume")
        assert (got.rc, got.scanned) == (0, ["h.test"])

    def test_an_encoding_with_another_error_handler_is_another(
        self, env, scan, monkeypatch
    ):
        """A name that is not valid in it is then other bytes, or none."""
        _under(monkeypatch, "utf-8")
        assert scan(*TWO_URLS, stop_at=2).rc == 130
        before = _files(env.results)
        _under(monkeypatch, "utf-8", "strict")

        got = scan(*TWO_URLS, "--resume")

        assert (got.rc, got.scanned) == (2, [])
        assert got.said("ERROR")[0].endswith(
            "--no-resume. the file-system encoding (utf-8/surrogateescape in the "
            "stopped scan, utf-8/strict now)"
        )
        assert _files(env.results) == before

    @pytest.mark.parametrize("somebody", [False, True])
    def test_another_encoding_starts_fresh_without_resume(
        self, env, scan, monkeypatch, somebody
    ):
        _under(monkeypatch, "latin-1")
        assert scan(*TWO_URLS, stop_at=2).rc == 130
        _under(monkeypatch, "utf-8")
        if somebody:
            _at_a_terminal(monkeypatch, AssertionError("asked whether to resume"))

        got = scan(*TWO_URLS)

        assert (got.rc, got.scanned) == (0, ["h.test", "h.test-2"])
        said = [m for m in got.said("WARN") if "encoding" in m]
        assert said == somebody * [
            "A name can mean another file than in the stopped scan, starting fresh "
            f"scan. {OTHER_ENCODING}"
        ]

    @pytest.mark.parametrize("way", ["none completed", "config changed"])
    def test_an_encoding_is_not_compared_where_nothing_is(
        self, env, scan, monkeypatch, way
    ):
        _under(monkeypatch, "latin-1")
        assert scan(*TWO_URLS, stop_at=2 if way == "config changed" else 1).rc == 130
        if way == "config changed":
            config = env.results.parent / "jmo.yml"
            config.write_bytes(config.read_bytes() + b"# changed\n")
        _under(monkeypatch, "utf-8")

        got = scan(*TWO_URLS, "--resume")

        assert (got.rc, got.scanned) == (0, ["h.test", "h.test-2"])

    def test_equal_names_that_are_other_folders_are_not_resumed(
        self, env, scan, tmp_path, monkeypatch
    ):
        """Three repositories, each found by one text under both encodings. The
        resume took B's folder for A's and wrote C's output over A's, exit 0."""
        c = "\xe9"
        b = (a := c.encode("utf-8").decode("latin-1")).encode("utf-8").decode("latin-1")
        for parent, name in zip("ABC", (a, b, c), strict=True):
            (tmp_path / parent / name).mkdir(parents=True)
            (tmp_path / parent / name / "README.md").write_bytes(b"# r\n")
        listed = f"A/{a}\nB/{b}\nC/{c}\n"
        (tmp_path / "abc.txt").write_bytes(listed.encode("utf-8"))
        argv = ("--targets", "abc.txt", "--tools", "trufflehog")
        _under(monkeypatch, "latin-1")
        stopped = scan(*argv, stop_at=2)
        assert (stopped.rc, stopped.scanned[:2]) == (130, [a, b])
        assert _completed(env.results) == [f"repo:{a}"]
        # The bytes that Latin-1 wrote for A and B, as UTF-8 reads them. Not every
        # file system takes C's one byte, so what C has by then goes.
        folders = env.results / "individual-repos"
        shutil.rmtree(folders / c, ignore_errors=True)
        for name in (a, b):
            (folders / name).rename(folders / name.encode("latin-1").decode("utf-8"))
        before = _files(env.results)
        assert str(folders / c / "trufflehog.json") in before, "A's output"
        _under(monkeypatch, "utf-8")

        got = scan(*argv, "--resume")

        assert (got.rc, got.scanned) == (2, [])
        assert got.said("ERROR")[0].endswith(f"--no-resume. {OTHER_ENCODING}")
        assert _files(env.results) == before

    @pytest.mark.parametrize("name", ["results", "one"])
    def test_what_is_left_out_is_not_decided_without_its_place(
        self, env, scan, tmp_path, monkeypatch, name
    ):
        _two_repositories(tmp_path)
        into = tmp_path / "all" / "results"
        argv = ("--repos-dir", "all", "--tools", "trufflehog")
        assert scan(*argv, stop_at=2, into=into).rc == 130
        _failing_place(monkeypatch, name)

        got = scan(*argv, "--resume", into=into)

        assert (got.rc, got.scanned) == (2, [])
        place = into if name == "results" else Path("all", "one")
        assert got.said("ERROR") == _no_place(place)

    @TAKES_DOTS_OUT
    @pytest.mark.parametrize("call", ["lstat", "readlink"])
    def test_a_place_not_known_at_the_start_is_no_other_one_later(
        self, env, scan, tmp_path, monkeypatch, call
    ):
        """The scan runs. What it stores equals nothing, and not `y/app`."""
        _link_y_into_x(tmp_path)
        _failing(monkeypatch, call, lambda p: p.name == "in-x")
        tools = ("--tools", "trufflehog")

        got = scan("--targets", "x-by-dots.txt", *tools, stop_at=2)

        assert (got.rc, got.scanned) == (130, ["app", "other"])
        assert _session(env.results)["targets"]["repo:app"]["source"] == ""
        assert _completed(env.results) == ["repo:app"]
        got = scan("--targets", "y.txt", *tools, "--resume")
        assert (got.rc, got.scanned) == (2, [])
        assert got.said("ERROR")[0].endswith(
            "--no-resume. repo app (the same name, but its place could not be "
            "determined in the stopped scan)"
        )

    def test_one_not_known_at_the_start_is_not_left_out_later(
        self, env, scan, tmp_path, monkeypatch
    ):
        """It holds the results directory. Left out, it would be called no target
        of this run."""
        _two_repositories(tmp_path)
        into = tmp_path / "all" / "one" / "results"
        argv = ("--repos-dir", "all", "--tools", "trufflehog")
        with monkeypatch.context() as patched:
            _failing_place(patched, "one")
            assert scan(*argv, stop_at=2, into=into).rc == 130

        got = scan(*argv, "--resume", into=into)

        assert (got.rc, got.scanned) == (2, [])
        assert got.said("ERROR")[0].endswith(
            "--no-resume. repo one (the same name, but its place could not be "
            "determined in the stopped scan)"
        )

    @pytest.mark.parametrize("command", ["scan", "ci"])
    @pytest.mark.parametrize(
        ("way", "reason"),
        [
            (errno.EACCES, "Permission denied"),
            (errno.EBADF, "Bad file descriptor"),
            (errno.ELOOP, "Too many levels of symbolic links"),
            (errno.ENOTDIR, "Not a directory"),
            ("winerror 53", "The network path was not found"),
            pytest.param("mode", "Permission denied", marks=needs_permissions),
            pytest.param("mode above", "Permission denied", marks=needs_permissions),
        ],
    )
    def test_results_that_cannot_be_looked_at_are_not_missing(
        self, env, scan, monkeypatch, way, reason, command
    ):
        """A scan of other targets took them for missing, ran as a fresh one and
        replaced the stopped scan (#2000)."""
        assert scan(*TWO_URLS, stop_at=2).rc == 130
        folder = env.results / "individual-web" / "h.test"
        before = _files(env.results)
        monkeypatch.setattr(jmo, "_check_scan_tools", _must_not_ask)

        shut = {"mode": folder, "mode above": folder.parent}.get(way)
        closed = path_mode(shut, 0o000) if shut else nullcontext()
        with monkeypatch.context() as patched, closed:
            # Whatever is asked about it or the folder above, as on a lost drive.
            for call in () if shut else ("scandir", "stat", "lstat"):
                error = OSError(way if isinstance(way, int) else errno.ENOENT, reason)
                if way == "winerror 53":
                    error.winerror = 53
                there = (folder, folder.parent)
                _failing(patched, call, lambda p: p in there, error, times=9)
            got = scan("--url", C, "--tools", "zap", "--resume", command=command)

        assert (got.rc, got.scanned) == (2, [])
        assert got.said("ERROR") == _no_look(folder, reason)
        assert _files(env.results) == before

    @pytest.mark.parametrize("flags", [["--resume"], []], ids=["--resume", "without"])
    @pytest.mark.parametrize(
        "way", ["listing", pytest.param("mode", marks=needs_permissions)]
    )
    @pytest.mark.parametrize("name", ["app", "other"])
    def test_a_folder_that_can_be_read_hides_none_that_cannot(
        self, env, scan, monkeypatch, way, flags, name
    ):
        """The one the disk listed second was not looked at. The resume went on, the
        report left out what it held, and a finding there read as resolved."""
        argv = ("--targets", "x.txt", "--url", A, "--tools", "trufflehog", "zap")
        assert scan(*argv, stop_at=3).rc == 130
        assert _completed(env.results) == ["repo:app", "repo:other"]
        folder = env.results / "individual-repos" / name
        before = _files(env.results)

        closed = path_mode(folder, 0o000) if way == "mode" else nullcontext()
        with monkeypatch.context() as patched, closed:
            if way == "listing":
                error = PermissionError(errno.EACCES, "Permission denied")
                _failing(patched, "scandir", lambda p: p == folder, error)
            got = scan(*argv, *flags)

        assert (got.rc, got.scanned) == (2, [])
        assert got.said("ERROR") == _no_look(folder, "Permission denied")
        assert _files(env.results) == before

    def test_a_link_that_leads_to_the_results_now_is_a_difference(
        self, env, scan, tmp_path
    ):
        """Left out, it would be called no target of this run, and a fresh scan
        would then scan it."""
        _two_repositories(tmp_path)
        link, into = tmp_path / "all" / "app", tmp_path / "z" / "results"
        _link(link, tmp_path / "x" / "app")
        argv = ("--repos-dir", "all", "--tools", "trufflehog")
        assert scan(*argv, stop_at=2, into=into).rc == 130
        link.unlink()
        _link(link, tmp_path / "z")

        got = scan(*argv, "--resume", into=into)

        assert (got.rc, got.scanned) == (2, [])
        assert got.said("ERROR")[0].endswith(
            "--no-resume. repo app (the same name, but another path)"
        )

    @pytest.mark.parametrize("asked", [False, True], ids=["--resume", "at-a-terminal"])
    @pytest.mark.parametrize("name", ["results", "digest"])
    def test_a_results_directory_inside_repos_dir_is_no_difference(
        self, env, scan, tmp_path, monkeypatch, asked, name
    ):
        """`--repos-dir X --results-dir X/results`: discovery lists the results
        directory once the stopped scan has made it. Its name can be the digest
        of a repository's place, and passed for that repository."""
        _two_repositories(tmp_path)
        if name == "digest":
            name = _path_source(Path("all", "one"))
        into = tmp_path / "all" / name
        argv = ("--repos-dir", "all", "--tools", "trufflehog")
        stopped = scan(*argv, stop_at=2, into=into)
        assert stopped.rc == 130 and into.is_dir()
        if asked:
            _at_a_terminal(monkeypatch, "y")

        got = scan(*argv, *([] if asked else ["--resume"]), into=into)

        assert (got.rc, got.scanned) == (0, [stopped.scanned[1]])
        assert [t for _type, t, _tool in _tool_runs(into)] == ["one", "two"]
        said = [line for line in got.said("INFO") if "results directory is" in line]
        assert len(said) == 1 and str(Path("all", name)) in said[0]

    def test_the_session_file_gains_no_address_and_no_token(self, env, scan):
        argv = f"{GITLAB_AND_K8S} --gitlab-url https://one.gitlab.test --url {A}"
        argv += f" --api-spec {SPEC}?key=SPEC-KEY --tools zap trivy"
        assert scan(*argv.split(), stop_at=2).rc == 130
        text = (env.results / SESSION_FILE).read_text(encoding="utf-8")
        assert "group/app" in text and A in text
        for secret in ("gitlab.test", "spec.test", "SPEC-KEY", "GL-TOKEN"):
            assert secret not in text

    def test_a_file_from_before_the_targets_were_compared_starts_fresh(
        self, env, scan, caplog
    ):
        scan(*TWO_URLS, stop_at=2)
        old = _session(env.results) | {"version": 1}
        (env.results / SESSION_FILE).write_bytes(json.dumps(old).encode())

        got = scan(*TWO_URLS, "--resume")

        assert (got.rc, got.scanned) == (0, ["h.test", "h.test-2"])
        assert "Session file version mismatch" in caplog.text

    @pytest.mark.parametrize("case", ["all", "none", "default"])
    def test_the_folders_it_compares_are_those_a_scan_writes(
        self, env, monkeypatch, case
    ):
        """Each type, and two targets of one name where a type can have them."""
        seen: list = []

        def spy(targets):
            seen.append(identify_targets(targets))
            return seen[-1]

        monkeypatch.setattr("scripts.cli.scan_orchestrator.identify_targets", spy)
        (env.results.parent / "twice.txt").write_bytes(b"a/app\nb/app\n")
        for repo in ("a/app", "b/app"):
            (env.results.parent / repo).mkdir(parents=True)
            (env.results.parent / repo / "README.md").write_bytes(b"# r\n")
        argv = ["--targets", "twice.txt", "--url", A, "--url", B]
        argv += ["--image", "registry/app:1", "--image", "registry_app:1"]
        argv += ["--cloudformation", "myproj/main.json"]
        argv += ["--k8s-manifest", "myproj/main.yaml", *GITLAB]
        argv += ["--k8s-context", "ctx", *CLUSTER_SCOPES[case][0].split()]
        assert env.run(*argv, "--tools", "trivy", "zap") == 0

        # The session's, and `scan_all`'s.
        assert len(seen) == 2 and seen[0] == seen[1]
        given = seen[0]
        assert {t.target_type for t in given} == set(TARGET_FOLDERS)
        assert len(given) == 10
        assert _timings(env.results) == {
            f"{TARGET_FOLDERS[t.target_type]}/{t.folder}": (t.target_type, t.target_id)
            for t in given
        }

    def test_a_path_that_is_not_utf_8_has_a_source(self, tmp_path):
        repos = [tmp_path / "\udcff", tmp_path / "\udcfe"]
        try:
            for repo in repos:
                repo.mkdir()
        except OSError:
            pytest.skip("this file system takes only names that are UTF-8")
        one, other = identify_targets(ScanTargets(repos=repos), comparing=True)
        assert one.source != other.source

    @pytest.mark.parametrize("given", ["repository", "--api-spec"])
    def test_a_path_is_its_bytes(self, monkeypatch, given):
        """Two paths can decode to one text under two encodings, and one path to
        two: the first passed for the same repository, or definition."""

        def source(raw: bytes, encoding: str) -> str:
            text = raw.decode(encoding, "surrogateescape")
            targets = ScanTargets(repos=[Path(text)])
            if given == "--api-spec":
                targets = ScanTargets(urls=[A], api_specs={A: text})
            with monkeypatch.context() as patched:
                patched.setattr(os.path, "realpath", lambda p, strict: str(p))
                patched.setattr(
                    os, "fsencode", lambda p: p.encode(encoding, "surrogateescape")
                )
                (one,) = identify_targets(targets, comparing=True)
            return one.source

        accented = b"/work/\xc3\xa9/app"
        assert source(accented, "utf-8") != source(b"/work/\xe9/app", "latin-1")
        assert source(accented, "utf-8") == source(accented, "ascii")

    def test_an_address_or_a_name_is_its_text(self, monkeypatch):
        targets = ScanTargets(
            images=["app:1"],
            urls=[A, B],
            api_specs={A: SPEC},
            gitlab_repos=[{"url": "https://one.gitlab.test", "full_path": "g/app"}],
            k8s_resources=[{"context": "ctx", "namespace": "ns"}],
        )
        with monkeypatch.context() as patched:
            patched.setattr(os, "fsencode", None)  # to be asked for would raise
            found = identify_targets(targets, comparing=True)
        assert len({t.source for t in found}) == len(found) == 5


class TestAScanHasItsSignFromStartToEnd:
    """#2000: a scan went on without the file that shows it was stopped, a new
    scan removed the old file before it wrote its own, and a finished one could
    leave the file without a word."""

    def test_one_that_cannot_write_it_scans_nothing(self, env, scan):
        (env.results / SESSION_FILE).mkdir(parents=True)

        got = scan(*TWO_URLS)

        assert (got.rc, got.scanned) == (2, [])
        (said,) = got.said("ERROR")
        assert str(env.results / SESSION_FILE) in said
        assert "a stopped scan could not be told from a finished one" in said
        assert not (env.results / ".scan_metadata.json").exists()

    @pytest.mark.parametrize("command", ["scan", "ci"])
    def test_one_that_cannot_make_its_results_directory_scans_nothing(
        self, env, scan, command
    ):
        """It ended in a traceback. A file in its place stops every user."""
        env.results.write_bytes(b"in the way")

        got = scan(*TWO_URLS, command=command)

        assert (got.rc, got.scanned) == (2, [])
        (said,) = got.said("ERROR")
        assert said.startswith("Could not make the results directory ")
        assert str(env.results) in said
        assert env.results.read_bytes() == b"in the way"

    @TAKES_DOTS_OUT
    def test_its_file_lies_where_the_system_takes_the_results_directory(
        self, scan, tmp_path
    ):
        """`mkstemp` took `in-x/..` out as text: the file was asked for in
        `y/out`, which is not there, and the scan ended with exit 2."""
        _link_y_into_x(tmp_path)
        into = tmp_path / "y" / "in-x" / ".." / "out"

        assert scan(*TWO_URLS, stop_at=2, into=into).rc == 130

        assert _completed(tmp_path / "x" / "out") == [f"url:{A}"]
        assert not (tmp_path / "y" / "out").exists()
        got = scan(*TWO_URLS, "--resume", into=into)
        assert (got.rc, got.scanned) == (0, ["h.test-2"])

    def test_the_earlier_file_stays_when_the_new_one_cannot_be_written(
        self, env, scan, monkeypatch
    ):
        scan(*TWO_URLS, stop_at=2)
        before = (env.results / SESSION_FILE).read_bytes()

        def refuse(n: int, path: Path) -> None:
            raise PermissionError(13, "Permission denied", str(path))

        _on_session_write(monkeypatch, refuse)

        got = scan(*TWO_URLS, "--no-resume")

        assert (got.rc, got.scanned) == (2, [])
        assert (env.results / SESSION_FILE).read_bytes() == before

    def test_a_checkpoint_that_fails_later_costs_only_the_progress(
        self, env, scan, monkeypatch
    ):
        there: list[list[str]] = []

        def refuse_later(n: int, path: Path) -> None:
            if n > 1:
                there.append(_completed(env.results))
                raise PermissionError(13, "Permission denied", str(path))

        _on_session_write(monkeypatch, refuse_later)

        got = scan(*TWO_URLS)

        assert (got.rc, got.scanned) == (0, ["h.test", "h.test-2"])
        assert there == [[], []], "the file from the start was there each time"

    @pytest.mark.parametrize(
        ("way", "flags"),
        [
            ("config changed", ["--resume"]),
            ("results missing", ["--resume"]),
            ("nobody there", []),
            ("n", []),
            (EOFError(), []),
            (KeyboardInterrupt(), []),
            ("--no-resume", ["--no-resume"]),
        ],
        ids=lambda v: repr(v) if isinstance(v, BaseException) else None,
    )
    def test_a_new_file_replaces_the_old_one(self, env, scan, monkeypatch, way, flags):
        scan(*TWO_URLS, stop_at=2)
        old = _session(env.results)["session_id"]
        monkeypatch.setattr(jmo, "stream_is_tty", lambda stream: False)
        if way == "config changed":
            config = env.results.parent / "jmo.yml"
            config.write_bytes(config.read_bytes() + b"# changed\n")
        elif way == "results missing":
            shutil.rmtree(env.results / "individual-web")
        elif way == "n" or isinstance(way, BaseException):
            _at_a_terminal(monkeypatch, way)
        replaced: list[str] = []
        _on_session_write(
            monkeypatch,
            lambda n, path: replaced.append(_session(env.results)["session_id"]),
        )

        got = scan(*TWO_URLS, *flags)

        assert (got.rc, got.scanned) == (0, ["h.test", "h.test-2"])
        assert replaced[0] == old
        assert old not in replaced[1:]

    def test_a_finished_scan_says_that_its_file_stays(
        self, env, scan, monkeypatch, caplog
    ):
        _keep_the_session_file(monkeypatch)

        assert scan(*TWO_URLS).rc == 0

        assert (env.results / SESSION_FILE).is_file()
        said = [r.getMessage() for r in caplog.records if "remove" in r.getMessage()]
        assert said == [
            f"Could not remove {env.results / SESSION_FILE} (Permission denied). The "
            "scan did finish, but `jmo diff` and `jmo report` treat it as unfinished "
            "until that file is gone: remove it yourself."
        ]


def _keep_the_session_file(monkeypatch) -> None:
    """The system does not let a finished scan remove it."""
    unlink = Path.unlink

    def refuse(self, *args, **kwargs):
        if self.name == SESSION_FILE:
            raise PermissionError(13, "Permission denied", str(self))
        return unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", refuse)


class TestAReportSaysWhetherItsScanFinished:
    """#1998, with scans that ran. What the report says, and where, is in
    `test_report_unfinished_scan.py`."""

    def _reported(self, env, capsys, *flags: str):
        """`jmo report` on the scan's directory, in a step of its own: its exit
        code, how often it says that the scan did not finish, and its files."""
        config = str(env.results.parent / "jmo.yml")
        capsys.readouterr()
        rc = Scans.jmo("report", str(env.results), "--config", config, *flags)
        return rc, capsys.readouterr().err.count("did not finish"), self._files(env)

    @staticmethod
    def _files(env):
        document = json.loads((env.results / "summaries/findings.json").read_bytes())
        return types.SimpleNamespace(
            meta=document["meta"],
            targets=[f["target"]["name"] for f in document["findings"]],
        )

    @pytest.mark.parametrize(
        ("command", "flags", "config"),
        [
            ("scan", [], {"fail_on": "HIGH"}),
            ("ci", ["--fail-on", "HIGH"], {}),
        ],
        ids=["scan", "ci"],
    )
    def test_a_scans_own_report_knows_that_it_ended(
        self, env, scan, monkeypatch, capsys, command, flags, config
    ):
        """The session file stays because it could not be removed. A gate that
        went by it would fail a scan that finished and found nothing."""
        _keep_the_session_file(monkeypatch)
        config = {"outputs": ["json", "md", "yaml"], **config}
        (env.results.parent / "jmo.yml").write_bytes(yaml.safe_dump(config).encode())

        def asked(results_dir):
            pytest.fail("a scan's own report asked whether its scan finished")

        with monkeypatch.context() as patched:
            patched.setattr("scripts.cli.report_orchestrator.scan_unfinished", asked)
            got = scan(*TWO_URLS, *flags, command=command)

        assert (got.rc, (env.results / SESSION_FILE).is_file()) == (0, True)
        said = got.said("WARN") + got.said("ERROR")
        assert not [line for line in said if "did not finish" in line]
        summaries = env.results / "summaries"
        assert "did not finish" not in (summaries / "SUMMARY.md").read_text("utf-8")
        in_yaml = yaml.safe_load((summaries / "findings.yaml").read_bytes())["meta"]
        for meta in (self._files(env).meta, in_yaml):
            assert (meta["scan_unfinished"], meta["tools"]) == (False, ["zap"])

        # A step of its own does not know, and goes by the file as `jmo diff` does.
        rc, said_so, later = self._reported(env, capsys, "--fail-on", "HIGH")
        assert (rc, said_so) == (1, 1)
        assert later.meta["scan_unfinished"] is True

    def test_a_stopped_scans_report_says_so(self, env, scan, capsys):
        assert scan(*TWO_URLS, stop_at=2).rc == 130
        assert not (env.results / "summaries").exists(), "it wrote no report itself"
        # What the target that was done holds, with a finding in it.
        alert = {"alert": "Header", "riskcode": "2", "instances": [{"uri": A}]}
        (env.results / "individual-web" / "h.test" / "zap.json").write_text(
            json.dumps({"site": [{"alerts": [alert]}]}), encoding="utf-8"
        )

        rc, said_so, files = self._reported(env, capsys)

        assert (rc, said_so) == (0, 1)
        assert files.meta["scan_unfinished"] is True
        assert (files.meta["tools"], files.targets) == (["zap"], ["h.test"])

        # The gate holds without the metadata of any scan.
        assert not (env.results / ".scan_metadata.json").exists()
        assert self._reported(env, capsys, "--fail-on", "HIGH")[0] == 1

    def test_a_stopped_ci_is_finished_by_ci(self, env, scan, capsys):
        """docs/KNOWN_LIMITATIONS.md says so. `jmo scan` has no `--fail-on`."""
        gated = (*TWO_URLS, "--fail-on", "HIGH")
        assert scan(*gated, command="ci", stop_at=2).rc == 130

        got = scan(*gated, "--resume", command="ci")

        assert (got.rc, got.scanned) == (0, ["h.test-2"])
        assert self._files(env).meta["scan_unfinished"] is False


class TestHistoryListsEveryTarget:
    """#1321: the fourth record. History's `scans` row typed every scan `repo`
    and listed only `individual-repos`' folders, since
    `setup_results_directories` always creates that folder: an image scan was
    `repo` with no targets. The row now lists the targets its own rows name,
    and `scans.target_type` is gone: a scan of two types has no one type, and
    `scan_tool_runs` types each target."""

    @pytest.mark.parametrize(
        ("argv", "expected"),
        [
            pytest.param(
                ["--image", "nginx:latest", "--tools", "trivy"],
                ["nginx:latest"],
                id="image",
            ),
            pytest.param(
                ["--url", "http://h.test/b", "--tools", "zap"],
                ["http://h.test/b"],
                id="url",
            ),
            pytest.param(
                ["--repo", "myproj", "--image", "nginx:latest", "--tools", "trivy"],
                ["myproj", "nginx:latest"],
                id="mixed",
            ),
        ],
    )
    def test_the_scan_row_names_every_target(self, env, argv, expected):
        assert env.run(*argv) == 0

        targets, columns, _ = _scan_row(env.db)
        assert sorted(targets) == expected
        assert sorted({target for _t, target, _tool in _history(env.db)}) == expected
        assert "target_type" not in columns

    def test_a_repository_among_other_types_still_records_its_branch(self, env):
        """The git context was read only when the scan was typed `repo`. It
        reads the repositories the scan visited, which only a repository
        target records."""
        git = ["git", "-C", str(env.project)]
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
        for cmd in (
            [*git, "init", "-q", "-b", "b3-branch"],
            [*git, "add", "-A"],
            [*git, *identity, "commit", "-q", "-m", "init"],
        ):
            subprocess.run(cmd, check=True, capture_output=True, timeout=60)

        assert (
            env.run("--repo", "myproj", "--image", "nginx:latest", "--tools", "trivy")
            == 0
        )

        assert _scan_row(env.db)[2] == "b3-branch"


class TestOneTargetOneFolder:
    """#1312: two targets never share a results folder."""

    @staticmethod
    def _own_output(results: Path, tool: str) -> dict[str, list[str]]:
        """Each target (by its timings document) and the command recorded in
        the tool output beside it."""
        return {
            target: json.loads((results / folder / f"{tool}.json").read_bytes())[
                "command"
            ]
            for folder, (_type, target) in _timings(results).items()
        }

    def test_two_urls_on_one_host_keep_their_own_results(self, env, tmp_path):
        app1 = "http://staging.example.com/app1"
        app2 = "http://staging.example.com/app2"
        urls = tmp_path / "urls.txt"
        urls.write_bytes(f"{app1}\n{app2}\n".encode())

        assert env.run("--urls-file", str(urls), "--tools", "zap") == 0

        written = self._own_output(env.results, "zap")
        assert sorted(written) == [app1, app2], "one folder held both targets"
        for url, command in written.items():
            # zap's target is in the plan the command names, not on its argv.
            plan = Path(command[command.index("-autorun") + 1])
            assert yaml.safe_load(plan.read_bytes())["env"]["contexts"][0]["urls"] == [
                url
            ], (url, command)
        assert sorted(_timings(env.results)) == [
            "individual-web/staging.example.com",
            "individual-web/staging.example.com-2",
        ]

    def test_two_images_that_sanitize_alike_keep_their_own_results(self, env, tmp_path):
        """`/` and `:` both become `_`, so two valid references share a
        folder name."""
        images = tmp_path / "images.txt"
        images.write_bytes(b"registry/app:1\nregistry_app:1\n")

        assert env.run("--images-file", str(images), "--tools", "trivy") == 0

        written = self._own_output(env.results, "trivy")
        assert sorted(written) == ["registry/app:1", "registry_app:1"]
        for image, command in written.items():
            assert image in command, (image, command)
        assert sorted(_timings(env.results)) == [
            "individual-images/registry_app_1",
            "individual-images/registry_app_1-2",
        ]

    def test_two_iac_files_with_one_stem_keep_their_own_results(self, env):
        assert (
            env.run(
                "--cloudformation",
                "myproj/main.json",
                "--k8s-manifest",
                "myproj/main.yaml",
                "--tools",
                "trivy",
            )
            == 0
        )

        written = self._own_output(env.results, "trivy")
        assert sorted(written) == ["cloudformation:main.json", "k8s:main.yaml"]
        for target, command in written.items():
            file_name = target.partition(":")[2]
            assert any(part.endswith(file_name) for part in command), (target, command)
        # Each flag takes one file, so a shared stem is two types: the type
        # tells the folders apart where a counter would not.
        assert sorted(_timings(env.results)) == [
            "individual-iac/cloudformation__main",
            "individual-iac/k8s__main",
        ]

    @pytest.mark.parametrize(
        ("flag", "file_flag", "value", "tool"),
        [
            ("--url", "--urls-file", "http://staging.example.com/app1", "zap"),
            ("--image", "--images-file", "nginx:latest", "trivy"),
        ],
    )
    def test_a_target_listed_twice_is_scanned_once(
        self, env, tmp_path, flag, file_flag, value, tool
    ):
        """Two targets with one name would put two rows per tool under that
        name. Scanning it twice finds nothing the first scan did not."""
        listing = tmp_path / "targets.txt"
        listing.write_bytes(f"{value}\n".encode())

        assert env.run(flag, value, file_flag, str(listing), "--tools", tool) == 0

        target_type = "url" if flag == "--url" else "image"
        assert _tool_runs(env.results) == [(target_type, value, tool)]
        assert len(_timings(env.results)) == 1


@pytest.mark.parametrize("command", ["scan", "ci"])
class TestEveryImageGivenIsScanned:
    """`--image` was a plain store, so only the last one reached the scan: the
    others were neither scanned nor, if invalid, named, and the scan exited 0
    (#1704). Decided 2026-11-29: it repeats, like `--url`."""

    def test_each_one_and_the_images_files_get_their_own_results(
        self, env, tmp_path, command
    ):
        listing = tmp_path / "images.txt"
        listing.write_bytes(b"redis:7.2\n")

        rc = env.run(
            "--image",
            "nginx:1.27",
            "--image",
            "alpine:3.19",
            "--images-file",
            str(listing),
            "--tools",
            "trivy",
            command=command,
        )

        assert rc == 0
        assert _timings(env.results) == {
            "individual-images/nginx_1.27": ("image", "nginx:1.27"),
            "individual-images/alpine_3.19": ("image", "alpine:3.19"),
            "individual-images/redis_7.2": ("image", "redis:7.2"),
        }

    def test_one_given_twice_is_scanned_once(self, env, command):
        argv = ("--image", "nginx:1.27", "--image", "nginx:1.27", "--tools", "trivy")

        assert env.run(*argv, command=command) == 0
        assert _tool_runs(env.results) == [("image", "nginx:1.27", "trivy")]

    @pytest.mark.parametrize(
        "images", [("bad image", "nginx:1.27"), ("nginx:1.27", "bad image")]
    )
    def test_a_rejected_one_is_named_and_the_other_is_scanned(
        self, env, caplog, command, images
    ):
        """In either order: the last one alone used to decide the scan."""
        argv = [arg for image in images for arg in ("--image", image)]

        with caplog.at_level(logging.WARNING):
            rc = env.run(*argv, "--tools", "trivy", command=command)

        assert rc == 0
        assert _tool_runs(env.results) == [("image", "nginx:1.27", "trivy")]
        assert "Not scanning --image bad image: " in caplog.text

    def test_all_rejected_exits_2_and_names_each(self, env, caplog, command):
        argv = ("--image", "bad image", "--image", "worse;image", "--tools", "trivy")

        with caplog.at_level(logging.WARNING):
            assert env.run(*argv, command=command) == 2

        assert "Not scanning --image bad image: " in caplog.text
        assert "Not scanning --image worse;image: " in caplog.text
        assert not (env.results / "individual-images").exists()


class TestTheSessionKnowsEveryTarget:
    """`cmd_scan` registers each target in the resume session under an id,
    and `scan_all` checkpoints it under an id it derives again. An id the two
    derive differently is never marked complete (`mark_target_complete`
    ignores an id it does not know), so `--resume` scans that target again,
    and nothing says so. IaC was registered by path and checkpointed by
    `terraform:main.tf` once #1315 named it one way."""

    def test_every_registered_target_is_checkpointed_under_its_name(
        self, env, monkeypatch
    ):
        from scripts.cli import scan_session

        real_save = scan_session.save_session
        last: dict[str, bool] = {}

        def recording_save(session, path):
            last.clear()
            last.update({tid: t.completed for tid, t in session.targets.items()})
            return real_save(session, path)

        monkeypatch.setattr(scan_session, "save_session", recording_save)

        env.run(
            "--repo",
            "myproj",
            "--image",
            "nginx:latest",
            "--terraform-state",
            "myproj/main.tf",
            "--url",
            "http://staging.example.com/app1",
            "--gitlab-repo",
            "group/app",
            "--gitlab-token",
            "t",
            "--gitlab-url",
            "https://gitlab.example.com",
            "--k8s-context",
            "ctx",
            "--k8s-namespace",
            "ns",
            "--tools",
            "trufflehog,trivy,zap",
        )

        assert last == {
            ("repo", "myproj"): True,
            ("image", "nginx:latest"): True,
            ("iac", "terraform:main.tf"): True,
            ("url", "http://staging.example.com/app1"): True,
            ("gitlab", "group/app"): True,
            ("k8s", "ctx:ns"): True,
        }
        assert {
            (kind, target) for kind, target, _tool in _tool_runs(env.results)
        } == set(last)


class TestAGitLabCloneIsNormalisedLikeARepository:
    """#1332: the report makes paths repository-relative against the roots
    the scan recorded, and only `--repo` targets were recorded. A GitLab
    target is cloned into a random temporary directory, so its findings kept
    the host's temp path, and their ids changed on every scan."""

    class _TrufflehogRunner(_WritingRunner):
        """Writes what trufflehog filesystem does: the absolute path under
        the root it was given."""

        def run_all_parallel(self) -> list[ToolResult]:
            results = []
            for d in self._definitions:
                record = {
                    "SourceMetadata": {
                        "Data": {"Filesystem": {"file": f"{d.command[2]}/secret.txt"}}
                    },
                    "DetectorName": "Generic",
                    "Verified": False,
                    "Raw": "not-a-secret-1332",
                }
                d.output_file.write_bytes((json.dumps(record) + "\n").encode())
                results.append(
                    ToolResult(
                        tool=d.name,
                        status="success",
                        returncode=0,
                        output_file=d.output_file,
                    )
                )
            return results

    def test_its_findings_are_relative_and_keep_their_id(self, env, monkeypatch):
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.repository_scanner.ToolRunner",
            self._TrufflehogRunner,
        )
        seen = []
        for _ in range(2):
            assert (
                env.run(
                    "--gitlab-repo",
                    "group/app",
                    "--gitlab-token",
                    "t",
                    "--gitlab-url",
                    "https://gitlab.example.com",
                    "--tools",
                    "trufflehog",
                )
                == 0
            )
            document = json.loads(
                (env.results / "summaries" / "findings.json").read_bytes()
            )
            (finding,) = document["findings"]
            seen.append((finding["location"]["path"], finding["id"]))

        assert seen[0][0] == "secret.txt", seen
        assert seen[0] == seen[1], seen


def _clone_holding(files: dict[str, bytes], clones: list[Path] | None = None):
    """`git clone` makes a repository holding `files` where it was told to,
    and records where; anything else runs for real."""

    def run(cmd, *args, **kwargs):
        if list(cmd[:2]) == ["git", "clone"]:
            clone = Path(cmd[-1])
            clone.mkdir(parents=True)
            for name, body in files.items():
                (clone / name).write_bytes(body)
            if clones is not None:
                clones.append(clone)
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        return _real_run(cmd, *args, **kwargs)

    return run


GITLAB = ["--gitlab-repo", "group/app", "--gitlab-token", "t"] + [
    "--gitlab-url",
    "https://gitlab.example.com",
]
GITLAB_LOGGER = "scripts.cli.scan_jobs.gitlab_scanner"


def _not_again(caplog) -> list[str]:
    """The lines a GitLab job logs for an image another target already scans."""
    return [
        r.getMessage()
        for r in caplog.records
        if r.name == GITLAB_LOGGER and "not scanned again" in r.getMessage()
    ]


class TestAGitLabTargetScansTheImagesItNames:
    """#1311: a GitLab target discovered the images its repository names and
    scanned none. Every call raised TypeError into an except, and what it
    would have written went to a temporary directory deleted with the clone.
    Each image it names is now an image target of its own."""

    def test_each_named_image_is_an_image_target_with_its_own_rows(
        self, env, monkeypatch
    ):
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"Dockerfile": b"FROM alpine:3.19\n"}),
        )

        assert env.run(*GITLAB, "--tools", "trivy,syft") == 0

        folder = "individual-images/group_app__alpine_3.19"
        assert _timings(env.results) == {
            "individual-gitlab/group_app": ("gitlab", "group/app"),
            folder: ("image", "alpine:3.19"),
        }
        expected = [
            (target_type, target, tool)
            for target_type, target in (
                ("gitlab", "group/app"),
                ("image", "alpine:3.19"),
            )
            for tool in ("syft", "trivy")
        ]
        assert _tool_runs(env.results) == expected
        assert _history(env.db) == expected
        assert reconcile(env.results).ok
        # Each tool was pointed at the image, not at the clone.
        for tool in ("syft", "trivy"):
            output = env.results / folder / f"{tool}.json"
            assert "alpine:3.19" in json.loads(output.read_bytes())["command"]

    def test_the_image_has_the_rows_an_image_target_has(self, env, monkeypatch):
        """One image target, one behaviour, whatever named it: every requested
        tool, with the one that reads no image skipped as `--image` skips it."""
        tools = "trivy,syft,hadolint"
        assert env.run("--image", "alpine:3.19", "--tools", tools) == 0
        meta = json.loads((env.results / ".scan_metadata.json").read_bytes())
        as_image = {r["tool"]: (r["state"], r["reason"]) for r in meta["tool_runs"]}

        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"Dockerfile": b"FROM alpine:3.19\n"}),
        )
        assert env.run(*GITLAB, "--tools", tools) == 0
        meta = json.loads((env.results / ".scan_metadata.json").read_bytes())
        named = {
            r["tool"]: (r["state"], r["reason"])
            for r in meta["tool_runs"]
            if r["target_type"] == "image"
        }

        assert named == as_image
        assert as_image["hadolint"][0] == "skipped"

    def test_an_image_no_registry_serves_is_a_failed_row_naming_it(
        self, env, monkeypatch
    ):
        """What trivy and syft say about a reference they cannot pull, on that
        image's own rows: the repository's rows and the scan go on."""
        missing = "registry.example.invalid/private/app:1.0"

        class _NoSuchImage(_WritingRunner):
            def run_all_parallel(self) -> list[ToolResult]:
                return [
                    ToolResult(
                        tool=d.name,
                        status="error",
                        returncode=1,
                        failure="crash",
                        output_file=d.output_file,
                        error_message=f"unable to find the specified image {missing}",
                    )
                    for d in self._definitions
                ]

        monkeypatch.setattr(
            "scripts.cli.scan_jobs.image_scanner.ToolRunner", _NoSuchImage
        )
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"Dockerfile": f"FROM {missing}\n".encode()}),
        )

        # 1, as for `--image` with that reference: a target produced nothing.
        assert env.run(*GITLAB, "--tools", "trivy,syft") == 1

        meta = json.loads((env.results / ".scan_metadata.json").read_bytes())
        rows = {
            (r["target_type"], r["target"], r["tool"]): r for r in meta["tool_runs"]
        }
        for tool in ("trivy", "syft"):
            assert rows[("gitlab", "group/app", tool)]["state"] == "ran"
            image_row = rows[("image", missing, tool)]
            assert (image_row["state"], image_row["reason"]) == (
                "failed",
                "unaccepted exit code",
            )
            assert missing in image_row["detail"]
        assert reconcile(env.results).ok

    def test_a_project_named_results_is_not_scanned_with_its_own_results(
        self, env, monkeypatch
    ):
        """#1364: `group/results` was cloned to `<tmp>/results`, the directory
        its scan then wrote to, so every tool's output landed in the tree the
        tools were reading."""
        clones: list[Path] = []
        written: list[Path] = []

        class _Recording(_WritingRunner):
            def run_all_parallel(self) -> list[ToolResult]:
                written.extend(d.output_file for d in self._definitions)
                return super().run_all_parallel()

        monkeypatch.setattr(
            "scripts.cli.scan_jobs.repository_scanner.ToolRunner", _Recording
        )
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"README.md": b"# results\n"}, clones),
        )

        rc = env.run(
            "--gitlab-repo",
            "group/results",
            "--gitlab-token",
            "t",
            "--gitlab-url",
            "https://gitlab.example.com",
            "--tools",
            "trufflehog,trivy",
        )

        assert rc == 0
        (clone,) = clones
        assert written, "no tool ran"
        inside = [p for p in written if clone in p.parents]
        assert not inside, f"outputs written inside the clone {clone}: {inside}"
        assert _timings(env.results) == {
            "individual-gitlab/group_results": ("gitlab", "group/results")
        }

    def test_every_target_is_counted_and_a_refused_reference_is_one(
        self, env, monkeypatch
    ):
        """`.scan_metadata.json` counted the targets asked for, before any
        image was found, while the report counts the folders it reads: the
        two disagreed for every GitLab scan that names an image. A reference
        no tool is given (`--file=<path>` is a syft flag) is a target too,
        failed, never on a command line. Discovery keeps only what Docker's
        grammar accepts, which the validator accepts too, so discovery is
        patched to name it."""
        refused = "--file=/tmp/owned.json"
        commands: list[list[str]] = []

        class _Recording(_WritingRunner):
            def run_all_parallel(self) -> list[ToolResult]:
                commands.extend(list(d.command) for d in self._definitions)
                return super().run_all_parallel()

        monkeypatch.setattr(
            "scripts.cli.scan_jobs.image_scanner.ToolRunner", _Recording
        )
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"README.md": b"# app\n"}),
        )
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._discover_container_images",
            lambda *args, **kwargs: {"alpine:3.19", refused},
        )

        # 1: the refused reference is a target that produced nothing.
        assert env.run(*GITLAB, "--tools", "trivy") == 1

        assert _tool_runs(env.results) == [
            ("gitlab", "group/app", "trivy"),
            ("image", refused, "trivy"),
            ("image", "alpine:3.19", "trivy"),
        ]
        assert not [c for c in commands if any(refused in part for part in c)]
        meta = json.loads((env.results / ".scan_metadata.json").read_bytes())
        report = json.loads((env.results / "summaries" / "findings.json").read_bytes())
        assert meta["target_count"] == 3
        assert report["meta"]["target_count"] == 3
        assert reconcile(env.results).ok

    def test_two_images_that_sanitize_alike_keep_their_own_results(
        self, env, monkeypatch
    ):
        """`/` and `:` both become `_`: one repository naming both would put
        both images in one folder, and the last writer stood for both (#1312)."""
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding(
                {
                    "Dockerfile": b"FROM registry/app:1\n",
                    "web.Dockerfile": b"FROM registry_app:1\n",
                }
            ),
        )

        assert env.run(*GITLAB, "--tools", "trivy") == 0

        images = {
            folder: target
            for folder, (target_type, target) in _timings(env.results).items()
            if target_type == "image"
        }
        assert images == {
            "individual-images/group_app__registry_app_1": "registry/app:1",
            "individual-images/group_app__registry_app_1-2": "registry_app:1",
        }
        for folder, image in images.items():
            output = env.results / folder / "trivy.json"
            assert image in json.loads(output.read_bytes())["command"]

    def test_an_image_the_scan_already_scans_is_scanned_once(
        self, env, monkeypatch, caplog
    ):
        """Two targets with one name put two rows per tool under it (#1312):
        the reconciler fails the scan and history keeps one of them. The
        `--image` target is the one, and the GitLab target says so."""
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"Dockerfile": b"FROM alpine:3.19\n"}),
        )

        with caplog.at_level(logging.INFO, logger=GITLAB_LOGGER):
            rc = env.run(*GITLAB, "--image", "alpine:3.19", "--tools", "trivy")

        assert rc == 0
        expected = [("gitlab", "group/app", "trivy"), ("image", "alpine:3.19", "trivy")]
        assert _tool_runs(env.results) == expected
        assert _history(env.db) == expected
        assert sorted(_timings(env.results)) == [
            "individual-gitlab/group_app",
            "individual-images/alpine_3.19",
        ]
        assert reconcile(env.results).ok
        assert _not_again(caplog) == [
            "group/app names alpine:3.19, which this scan already scans for "
            "--image: not scanned again"
        ]

    def test_two_gitlab_targets_naming_one_image_scan_it_once(
        self, env, monkeypatch, caplog
    ):
        """Whichever job claims it first scans it, into its own folder; the
        other names that target and scans nothing more."""
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"Dockerfile": b"FROM alpine:3.19\n"}),
        )
        # The CLI takes one `--gitlab-repo`; discovery is what hands the scan
        # two GitLab targets.
        monkeypatch.setattr(
            "scripts.cli.scan_orchestrator.ScanOrchestrator._discover_gitlab_repos",
            lambda self, args: [
                _gitlab_target("group/app"),
                _gitlab_target("group/web"),
            ],
        )

        with caplog.at_level(logging.INFO, logger=GITLAB_LOGGER):
            assert env.run(*GITLAB, "--tools", "trivy") == 0

        expected = [
            ("gitlab", "group/app", "trivy"),
            ("gitlab", "group/web", "trivy"),
            ("image", "alpine:3.19", "trivy"),
        ]
        assert _tool_runs(env.results) == expected
        assert _history(env.db) == expected
        assert reconcile(env.results).ok
        (folder,) = [
            f for f in _timings(env.results) if f.startswith("individual-images/")
        ]
        scanned_for = {
            "individual-images/group_app__alpine_3.19": "group/app",
            "individual-images/group_web__alpine_3.19": "group/web",
        }[folder]
        other = ({"group/app", "group/web"} - {scanned_for}).pop()
        assert _not_again(caplog) == [
            f"{other} names alpine:3.19, which this scan already scans for "
            f"{scanned_for}: not scanned again"
        ]

    def test_a_covering_target_that_fails_is_not_retried(
        self, env, monkeypatch, caplog
    ):
        """The one scan of a reference speaks for it, failed or not: the
        GitLab target does not try again what the `--image` target could not
        pull, and the reference has one failed target, not two."""
        missing = "registry.example.invalid/private/app:1.0"
        invocations: list[str] = []

        class _NoSuchImage(_WritingRunner):
            def run_all_parallel(self) -> list[ToolResult]:
                invocations.extend(d.name for d in self._definitions)
                return [
                    ToolResult(
                        tool=d.name,
                        status="error",
                        returncode=1,
                        failure="crash",
                        output_file=d.output_file,
                        error_message=f"unable to find the specified image {missing}",
                    )
                    for d in self._definitions
                ]

        monkeypatch.setattr(
            "scripts.cli.scan_jobs.image_scanner.ToolRunner", _NoSuchImage
        )
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"Dockerfile": f"FROM {missing}\n".encode()}),
        )

        with caplog.at_level(logging.INFO, logger=GITLAB_LOGGER):
            rc = env.run(*GITLAB, "--image", missing, "--tools", "trivy,syft")

        assert rc == 1
        assert sorted(invocations) == ["syft", "trivy"], "the image was scanned twice"
        meta = json.loads((env.results / ".scan_metadata.json").read_bytes())
        image_rows = [r for r in meta["tool_runs"] if r["target_type"] == "image"]
        assert sorted((r["target"], r["tool"], r["state"]) for r in image_rows) == [
            (missing, "syft", "failed"),
            (missing, "trivy", "failed"),
        ]
        assert reconcile(env.results).ok
        assert len(_not_again(caplog)) == 1


def _images(results: Path) -> list[str]:
    """The image targets a scan recorded."""
    return sorted(
        {
            target
            for target_type, target, _tool in _tool_runs(results)
            if target_type == "image"
        }
    )


class TestOnlyAnImageReferenceBecomesAnImageTarget:
    """Discovery matched `FROM` against every physical line of every
    `Dockerfile.<x>`, so a line naming no image became an image target, which
    failed and made a clean GitLab scan exit 1 (measured through
    `jmo scan --gitlab-repo`, the clone faked): `FROM \\` continued on the
    next line gave the image `\\`, a Jinja template gave `{{`, Python in a
    heredoc gave `flask`, and a compose service that builds its own image
    pulled that tag from a registry. trivy reads an image, so each scan here
    would create an image target for anything discovery returned."""

    @pytest.mark.parametrize(
        ("files", "images"),
        [
            pytest.param(
                {"Dockerfile": b"FROM \\\n    alpine:3.19\nRUN echo hi\n"},
                ["alpine:3.19"],
                id="continued-from",
            ),
            pytest.param(
                {
                    "Dockerfile": b'FROM alpine:3.19\nRUN python -c "\\\nfrom os import path"\n'
                },
                ["alpine:3.19"],
                id="continued-run",
            ),
            pytest.param(
                {
                    "Dockerfile": b"FROM python:3.12\nCOPY <<EOF /app/main.py\n"
                    b"from flask import Flask\nEOF\n"
                },
                ["python:3.12"],
                id="heredoc",
            ),
            pytest.param(
                {
                    "Dockerfile": b"FROM python:3.12\nONBUILD RUN <<EOF\n"
                    b"python -c 'import os'\nfrom os import path\nEOF\n"
                },
                ["python:3.12"],
                id="onbuild-heredoc",
            ),
            pytest.param(
                {
                    "Dockerfile": b"FROM python:3.12\nRUN cat << EOF > /app/main.py\n"
                    b"from os import path\nEOF\n"
                },
                ["python:3.12"],
                id="heredoc-with-a-space-after-the-operator",
            ),
            pytest.param(
                {"Dockerfile.j2": b"FROM {{ base_image }}\nRUN echo hi\n"},
                [],
                id="template",
            ),
            pytest.param(
                {
                    "Dockerfile": b"FROM scratch\n",
                    "docker-compose.yml": b"services:\n  web:\n    build: .\n"
                    b"    image: example-local/app:dev\n",
                },
                [],
                id="compose-build",
            ),
            pytest.param(
                {"Dockerfile": b"\xef\xbb\xbfFROM alpine:3.19\n"},
                ["alpine:3.19"],
                id="byte-order-mark",
            ),
        ],
    )
    def test_the_scan_exits_zero_with_the_images_the_repository_names(
        self, env, monkeypatch, files, images
    ):
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding(files),
        )

        assert env.run(*GITLAB, "--tools", "trivy") == 0

        assert _images(env.results) == images
        assert reconcile(env.results).ok

    def test_a_value_that_is_no_image_reference_is_named_and_not_a_target(
        self, env, monkeypatch, caplog
    ):
        """A token Docker could not pull either: the WARNING says where it is,
        and the scan exits 0, since no target was asked for or created."""
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding(
                {
                    "Dockerfile": b"ARG SUITE\nFROM debian:%%SUITE%%\n",
                    "docker-compose.yml": b'services:\n  web:\n    image: "{{ .Values.image }}"\n',
                }
            ),
        )

        with caplog.at_level(logging.WARNING, logger=GITLAB_LOGGER):
            assert env.run(*GITLAB, "--tools", "trivy") == 0

        assert _images(env.results) == []
        said = {
            r.getMessage()
            for r in caplog.records
            if r.name == GITLAB_LOGGER and r.levelno == logging.WARNING
        }
        assert said == {
            "group/app: Dockerfile:2 names 'debian:%%SUITE%%', which is not an "
            "image reference: not scanned",
            "group/app: docker-compose.yml:3 names '{{ .Values.image }}', which "
            "is not an image reference: not scanned",
        }

    def test_a_reference_the_validator_refuses_is_a_failed_target_and_no_error(
        self, env, monkeypatch, caplog
    ):
        """A reference JMo does not pass to a scanner (`--file=<path>` is a
        syft flag) is a failed image row, and only the job's WARNING says so.
        The validator's own ERROR beside it read as a failure of something
        else. Discovery keeps only what Docker's grammar accepts, which the
        validator accepts too, so discovery is patched to name it."""
        refused = "--file=/tmp/owned.json"
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"README.md": b"# app\n"}),
        )
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._discover_container_images",
            lambda *args, **kwargs: {refused},
        )

        with caplog.at_level(logging.INFO):
            assert env.run(*GITLAB, "--tools", "trivy") == 1

        assert _images(env.results) == [refused]
        assert not [
            r.getMessage()
            for r in caplog.records
            if r.levelno >= logging.ERROR and refused in r.getMessage()
        ]


class TestImagesAreFoundOnlyForAToolThatReadsOne:
    """A GitLab scan whose tools read no image (hadolint, or the secret
    scanners) still created an image target for each reference: every row
    `skipped:not for this target type`, so the target counted as having
    produced nothing and the scan exited 1 (measured: `--tools hadolint` on
    `FROM alpine:3.19`). The same command exited 0 before images were
    scanned. No image target is created, and one line says how many were
    found."""

    @pytest.mark.parametrize("tools", ["hadolint", "trufflehog,gitleaks"])
    def test_the_scan_exits_zero_with_the_repository_alone(
        self, env, monkeypatch, caplog, tools
    ):
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding(
                {
                    "Dockerfile": b"FROM alpine:3.19\n",
                    "web.Dockerfile": b"FROM nginx:1.27\n",
                }
            ),
        )

        with caplog.at_level(logging.INFO, logger=GITLAB_LOGGER):
            assert env.run(*GITLAB, "--tools", tools) == 0

        assert _timings(env.results) == {
            "individual-gitlab/group_app": ("gitlab", "group/app")
        }
        assert _images(env.results) == []
        said = [
            r.getMessage()
            for r in caplog.records
            if r.name == GITLAB_LOGGER and "image" in r.getMessage()
        ]
        assert len(said) == 1, said
        assert "group/app" in said[0] and "2 image" in said[0], said


def _gitlab_target(full_path: str) -> dict[str, str]:
    """What `_discover_gitlab_repos` builds for `--gitlab-repo`."""
    group, _, repo = full_path.partition("/")
    return {
        "full_path": full_path,
        "url": "https://gitlab.example.com",
        "token": "t",
        "repo": repo,
        "group": group,
        "name": full_path.replace("/", "_"),
    }


class TestTheScanRecordsAndResumesTheImagesItFound:
    """The orchestrator's side of #1311: an image a GitLab target names is
    found mid-scan, so no target list and no session registration knows it
    beforehand. It must still be one target in the results, checkpointed,
    and reported, not rescanned, by a resumed scan."""

    @pytest.mark.parametrize(
        ("gitlab", "image"),
        [
            ("group/app", "alpine:3.19"),
            # The session keys a target by its id, and a project whose
            # Dockerfile names its own path untagged gave the image the
            # GitLab target's id: one record, and a resumed scan reported the
            # repository's rows (trufflehog `ran`) as the image's.
            ("acme/api", "acme/api"),
        ],
        ids=["distinct", "image-named-like-its-project"],
    )
    def test_a_found_image_is_checkpointed_and_a_resume_reports_it(
        self, env, monkeypatch, gitlab, image
    ):
        from scripts.cli.scan_orchestrator import (
            ScanConfig,
            ScanOrchestrator,
            ScanTargets,
        )
        from scripts.cli.scan_session import (
            ScanSession,
            found_image_id,
            load_session,
        )

        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"Dockerfile": f"FROM {image}\n".encode()}),
        )
        # trufflehog reads a repository and no image: its two rows differ,
        # so one target's rows reported as the other's cannot pass.
        tools = ["trivy", "syft", "trufflehog"]
        orchestrator = ScanOrchestrator(
            ScanConfig(results_dir=env.results, tools=tools)
        )
        targets = ScanTargets(gitlab_repos=[_gitlab_target(gitlab)])
        path = env.results.parent / "session.json"
        session = ScanSession(session_id="s", config_hash="h", started_at=0.0, pid=1)
        session.register_target("gitlab", gitlab, tools)
        orchestrator.setup_results_directories(targets)

        first = orchestrator.scan_all(targets, {}, session=session, session_path=path)

        saved = load_session(path)
        assert saved is not None
        repository = saved.targets[("gitlab", gitlab)]
        assert (repository.target_type, repository.completed) == ("gitlab", True)
        record = saved.targets[("image", found_image_id(image))]
        assert (record.target_type, record.completed, record.found_in) == (
            "image",
            True,
            gitlab,
        )
        assert record.rows["trufflehog"]["state"] == "skipped"
        assert repository.rows["trufflehog"]["state"] == "ran"

        def must_not_run(*args, **kwargs):
            raise AssertionError("a completed GitLab target was scanned again")

        monkeypatch.setattr("scripts.cli.scan_jobs.scan_gitlab_repo", must_not_run)
        monkeypatch.setattr("scripts.cli.scan_jobs.scan_image", must_not_run)

        resumed = orchestrator.scan_all(targets, {}, session=saved, session_path=path)

        def labels(results):
            return sorted(
                (t, name, tool, row.label)
                for t, name, rows in results
                for tool, row in rows.items()
            )

        assert labels(resumed) == labels(first)
        assert {(t, name) for t, name, _rows in resumed} == {
            ("gitlab", gitlab),
            ("image", image),
        }


class TestAResumedScansRecordIsWhole:
    """#2000: a target stayed completed with a row that could not be read, or
    with images Ctrl-C had cut short, and no later scan looked at it again."""

    # A URL first, which completes and is not scanned again; the cluster last.
    ARGV = ("--url", A, *GITLAB, "--k8s-context", "ctx", "--tools", "zap", "trivy")
    IMAGES = ("group_app__registry_app_1", "group_app__registry_app_1-2")

    @pytest.fixture
    def names_two_images(self, monkeypatch):
        """The GitLab repository names two images whose folders collide."""
        files = {"Dockerfile": b"FROM registry/app:1\n"}
        files["web.Dockerfile"] = b"FROM registry_app:1\n"
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone", _clone_holding(files)
        )

    @pytest.mark.parametrize("bad", ["one", "all", "none left"])
    def test_a_target_with_an_unreadable_row_is_scanned_again(
        self, env, scan, caplog, bad
    ):
        argv = ("--url", "http://first.test/", *TWO_URLS[:4], "--tools", "zap", "trivy")
        assert scan(*argv, stop_at=3).rc == 130
        session = _session(env.results)
        rows = session["targets"][f"url:{A}"]["rows"]
        assert set(rows) == {"zap", "trivy"}
        for tool in {"one": ["zap"], "all": ["zap", "trivy"]}.get(bad, []):
            rows[tool]["state"] = "?"
        if bad == "none left":
            rows.clear()
        (env.results / SESSION_FILE).write_bytes(json.dumps(session).encode())

        got = scan(*argv, "--resume")

        assert (got.rc, got.scanned) == (0, ["h.test", "h.test-2"])
        assert _tool_runs(env.results) == sorted(
            ("url", url, tool)
            for url in ("http://first.test/", A, B)
            for tool in ("zap", "trivy")
        )
        said = [m for m in caplog.messages if "the target is scanned again" in m]
        assert len(said) == {"one": 1, "all": 2, "none left": 1}[bad]

    def test_an_image_found_in_a_gitlab_target_takes_it_along(
        self, env, scan, names_two_images
    ):
        """Nothing but that target's scan finds the image, and each image gets
        the folder of the first scan, not the other one's."""
        assert scan(*self.ARGV, stop_at=5).rc == 130
        first = _timings(env.results)
        session = _session(env.results)
        image = session["targets"]["image:image: registry_app:1"]
        image["rows"]["trivy"]["state"] = "?"
        (env.results / SESSION_FILE).write_bytes(json.dumps(session).encode())

        got = scan(*self.ARGV, "--resume")

        assert (got.rc, got.scanned) == (0, ["group_app", *self.IMAGES, "ctx_default"])
        assert _timings(env.results) == first
        for folder, image in zip(
            self.IMAGES, ("registry/app:1", "registry_app:1"), strict=True
        ):
            output = env.results / "individual-images" / folder / "trivy.json"
            assert image in json.loads(output.read_bytes())["command"]
        assert reconcile(env.results).ok

    @pytest.mark.parametrize(
        ("way", "looked_at"),
        [
            ("as it was", None),
            ("not there", None),
            ("empty", None),
            ("one not listed", "second"),
            ("none listed", "all"),
        ],
    )
    def test_a_completed_found_image_is_looked_at_before_a_resume(
        self, env, scan, names_two_images, monkeypatch, way, looked_at
    ):
        """The session has no folder for it: it goes by its GitLab target's. One
        whose scan raised may have none, so only an error says something."""
        assert scan(*self.ARGV, stop_at=5).rc == 130
        assert len(_completed(env.results)) == 4
        images = env.results / "individual-images"
        second = images / self.IMAGES[1]
        if way in ("not there", "empty"):
            shutil.rmtree(second)
        if way == "empty":
            second.mkdir()
        folder = {"second": second, "all": images}.get(looked_at)
        error = PermissionError(errno.EACCES, "Permission denied")
        _failing(monkeypatch, "scandir", lambda p: p == folder, error)

        got = scan(*self.ARGV, "--resume")

        if folder is None:
            assert (got.rc, got.scanned) == (0, ["ctx_default"])
        else:
            assert (got.rc, got.scanned) == (2, [])
            assert got.said("ERROR") == _no_look(folder, "Permission denied")

    @pytest.mark.parametrize(
        ("stopping", "row"),
        [
            (_LateRunner, ("ran", None)),
            (_FailedThenStoppedRunner, ("failed", "unaccepted exit code")),
        ],
    )
    def test_a_target_that_ends_after_the_stop_is_scanned_again(
        self, env, scan, tmp_path, stopping, row
    ):
        """Whatever its rows say, and neither says `interrupted`. The target
        that ended before the stop stays completed. gitleaks runs twice on a
        repository with a commit: its files and its history."""
        git = ["git", "-C", str(tmp_path / "z" / "other")]
        who = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
        # `-f`, as git has an ignore file of the user's without any setting.
        for cmd in (
            ["init", "-q"],
            ["add", "-f", "README.md"],
            [*who, "commit", "-qm", "r"],
        ):
            subprocess.run([*git, *cmd], check=True, capture_output=True, timeout=60)
        argv = ("--targets", "x.txt", "--tools", "gitleaks")

        assert scan(*argv, stop_at=2, stopping=stopping).rc == 130

        other = env.results / "individual-repos" / "other" / "scan-timings.json"
        (said,) = json.loads(other.read_bytes())["tools"]
        assert (said["state"], said["reason"]) == row
        assert _completed(env.results) == ["repo:app"]
        got = scan(*argv, "--resume")
        assert (got.rc, got.scanned) == (0, ["other"])

    def test_a_gitlab_target_whose_clone_was_stopped_is_scanned_again(
        self, env, scan, monkeypatch
    ):
        """Its rows say `target not scanned`, as for a clone that failed."""

        def killed(cmd, **kwargs):
            request_stop()
            return subprocess.CompletedProcess(cmd, -15, b"", b"")

        clone = "scripts.cli.scan_jobs.gitlab_scanner._git_clone"
        monkeypatch.setattr(clone, killed)
        argv = ("--url", A, *GITLAB, "--tools", "zap", "trivy")

        assert scan(*argv).rc == 130

        assert _completed(env.results) == [f"url:{A}"]
        monkeypatch.setattr(clone, _clone_or_run)
        got = scan(*argv, "--resume")
        assert (got.rc, got.scanned) == (0, ["group_app"])

    def test_a_stop_during_a_found_image_leaves_its_gitlab_target_to_scan(
        self, env, scan, names_two_images
    ):
        """The repository's rows are `ran` by then, and only they were asked."""
        assert scan(*self.ARGV, stop_at=4).rc == 130
        assert _completed(env.results) == [f"url:{A}"]
        assert not [k for k in _session(env.results)["targets"] if k.startswith("im")]

        got = scan(*self.ARGV, "--resume")

        assert (got.rc, got.scanned) == (0, ["group_app", *self.IMAGES, "ctx_default"])
        meta = json.loads((env.results / ".scan_metadata.json").read_bytes())
        assert not [r for r in meta["tool_runs"] if r["state"] == "failed"]
        assert reconcile(env.results).ok


class TestDiscoveryHandsEachJobWhatItCanScan:
    """Two flags whose targets discovery accepted and the job then could not
    scan: the scan failed after the fact instead of refusing up front."""

    def test_a_gitlab_repo_without_a_url_is_cloned_from_gitlab_com(
        self, env, monkeypatch
    ):
        """#1319: `--gitlab-url` has no parser default, so `args.gitlab_url`
        is None and a `getattr` default never applied. The job called
        `None.rstrip` before cloning anything."""
        clones: list[list[str]] = []

        def recording(cmd, *args, **kwargs):
            if list(cmd[:2]) == ["git", "clone"]:
                clones.append(list(cmd))
            return _clone_or_run(cmd, *args, **kwargs)

        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone", recording
        )

        rc = env.run(
            "--gitlab-repo", "group/app", "--gitlab-token", "t", "--tools", "trufflehog"
        )

        assert rc == 0
        assert [cmd[-2] for cmd in clones] == ["https://gitlab.com/group/app.git"]

    API = "http://api.test:8080"

    @staticmethod
    def _plan_jobs(results: Path) -> dict[str, dict]:
        (plan,) = results.glob("individual-web/*/.zap-plan.yaml")
        return {job["type"]: job for job in yaml.safe_load(plan.read_bytes())["jobs"]}

    def test_an_api_spec_without_a_url_is_a_usage_error(self, env, tmp_path, capsys):
        """Without a target zap attacked the servers the definition names, not
        the API meant (#1331): refused before anything runs, naming both."""
        (tmp_path / "openapi.yaml").write_bytes(b"openapi: 3.0.0\n")

        rc = env.run("--api-spec", "openapi.yaml", "--tools", "zap")

        assert rc == 2
        err = capsys.readouterr().err
        assert "--api-spec needs --url" in err
        assert not env.results.exists()

    def test_an_api_spec_with_several_urls_is_a_usage_error(
        self, env, tmp_path, capsys
    ):
        """`--url` is repeatable (#1423), and a spec attacks one API.
        Decided 2026-11-05: several --url with one --api-spec exits 2; plain
        URLs beside the API go in --urls-file."""
        (tmp_path / "openapi.yaml").write_bytes(b"openapi: 3.0.0\n")

        rc = env.run(
            "--url",
            self.API,
            "--url",
            "http://other.test/",
            "--api-spec",
            "openapi.yaml",
            "--tools",
            "zap",
        )

        assert rc == 2
        err = capsys.readouterr().err
        assert "--api-spec needs exactly one --url" in err
        assert "--urls-file" in err
        assert not env.results.exists()

    def test_a_local_api_spec_is_imported_and_aimed_at_the_url(self, env, tmp_path):
        """#1320: a local spec became `file://C:\\...`, which the URL job
        rejected after the scan started; then it was refused, since zap could
        not import one (#1331). It is imported now, and attacks `--url`."""
        (tmp_path / "openapi.yaml").write_bytes(b"openapi: 3.0.0\n")

        rc = env.run("--url", self.API, "--api-spec", "openapi.yaml", "--tools", "zap")

        assert rc == 0
        assert _tool_runs(env.results) == [("url", self.API, "zap")]
        assert self._plan_jobs(env.results)["openapi"]["parameters"] == {
            "apiFile": str(tmp_path / "openapi.yaml"),
            "targetUrl": self.API,
            "context": "target",
        }

    def test_a_remote_api_spec_is_fetched_by_zap_not_scanned_as_a_target(self, env):
        """It used to be scanned as the plain URL it is: zap crawled the
        document's address, not the API it describes (#1331)."""
        spec = "http://h.test/openapi.json"

        assert env.run("--url", self.API, "--api-spec", spec, "--tools", "zap") == 0

        assert _tool_runs(env.results) == [("url", self.API, "zap")]
        assert self._plan_jobs(env.results)["openapi"]["parameters"] == {
            "apiUrl": spec,
            "targetUrl": self.API,
            "context": "target",
        }

    def test_an_unreadable_api_spec_scans_nothing_and_says_why(self, env):
        rc = env.run("--url", self.API, "--api-spec", "missing.json", "--tools", "zap")

        assert rc == 2, "every target refused: not a clean scan of a linkless page"
        assert not (env.results / "individual-web").exists()


class TestTerraformStateBesideAnotherTarget:
    """No tool JMo runs reads Terraform state, so discovery refuses it. Beside
    another target, a warning names it and the other target is scanned: the
    refusal does not decide the scan's exit code."""

    def test_the_repository_is_scanned_and_the_state_file_named(
        self, env, tmp_path, caplog
    ):
        state = tmp_path / "terraform.tfstate"
        state.write_bytes(
            json.dumps({"version": 4, "serial": 3, "lineage": "l"}).encode()
        )

        with caplog.at_level(logging.WARNING):
            rc = env.run(
                "--repo",
                str(env.project),
                "--terraform-state",
                str(state),
                "--tools",
                "trufflehog",
            )

        assert rc == 0
        assert (
            f"Not scanning --terraform-state {state}: is Terraform state, "
            "which no tool JMo runs reads"
        ) in caplog.text
        assert _tool_runs(env.results) == [("repo", "myproj", "trufflehog")]
        assert not (env.results / "individual-iac").exists()


class TestAnExplicitTimeoutWinsOverAFloor:
    """`jmo scan --timeout N` could not take opengrep or zap below their 900 s
    floors, and its help did not say so (#1486). Decided 2026-11-05: a timeout
    given on the command line wins over a floor, as `per_tool.<tool>.timeout`
    already did; `jmo.yml`'s `timeout` does not, and a `per_tool` value still
    wins over the command line."""

    def _timeouts(self, env, monkeypatch, *argv: str, config: dict | None = None):
        seen: dict[str, int] = {}

        class Recording(_WritingRunner):
            def run_all_parallel(self):
                for d in self._definitions:
                    seen[d.name] = d.timeout
                return super().run_all_parallel()

        for module in JOB_MODULES:
            monkeypatch.setattr(f"scripts.cli.scan_jobs.{module}.ToolRunner", Recording)
        if config is not None:
            (env.results.parent / "jmo.yml").write_bytes(
                yaml.safe_dump({"outputs": ["json"], **config}).encode()
            )
        env.run("--repo", str(env.project), "--tools", "opengrep", "trivy", *argv)
        return seen

    def test_the_command_lines_timeout_lowers_the_floor(self, env, monkeypatch):
        seen = self._timeouts(env, monkeypatch, "--timeout", "60")
        assert seen == {"opengrep": 60, "trivy": 60}

    def test_the_configs_timeout_does_not(self, env, monkeypatch):
        seen = self._timeouts(env, monkeypatch, config={"timeout": 60})
        assert seen == {"opengrep": 900, "trivy": 60}

    def test_a_per_tool_timeout_still_wins(self, env, monkeypatch):
        config = {"per_tool": {"opengrep": {"timeout": 120}}}
        seen = self._timeouts(env, monkeypatch, "--timeout", "60", config=config)
        assert seen == {"opengrep": 120, "trivy": 60}


class TestTheScanHoldsItsToolsToOneBudget:
    """`jmo scan` holds every tool run to one memory budget and `threads` CPU
    slots for the whole scan (v2.0.0 Phase 7, B2). Decided 2026-11-05: the
    budget is `--memory-budget`, else `jmo.yml`'s `memory_budget_mb`, else half
    the memory free at scan start, never below 700 MB."""

    def _held(self, env, monkeypatch, *argv: str, config=None, free_mb=None):
        from scripts.core import tool_runner

        seen: set = set()
        costs: dict[str, int] = {}

        class Recording(_WritingRunner):
            def run_all_parallel(self):
                limits = tool_runner.current_scan_limits()
                seen.add((limits.budget_mb, limits.slots) if limits else None)
                costs.update({d.name: d.memory_mb for d in self._definitions})
                return super().run_all_parallel()

        for module in JOB_MODULES:
            monkeypatch.setattr(f"scripts.cli.scan_jobs.{module}.ToolRunner", Recording)
        if config is not None:
            (env.results.parent / "jmo.yml").write_bytes(
                yaml.safe_dump({"outputs": ["json"], **config}).encode()
            )
        if free_mb is not None:
            monkeypatch.setattr(
                "psutil.virtual_memory",
                lambda: types.SimpleNamespace(available=free_mb * 1024 * 1024),
            )
        env.run(
            "--repo", str(env.project), "--tools", "trivy", "syft",
            "--threads", "3", *argv,
        )  # fmt: skip
        assert tool_runner.current_scan_limits() is None, "the limits outlived the scan"
        return seen, costs

    def test_the_command_lines_budget(self, env, monkeypatch):
        seen, _ = self._held(env, monkeypatch, "--memory-budget", "900")
        assert seen == {(900, 3)}

    def test_the_configs_budget(self, env, monkeypatch):
        seen, _ = self._held(env, monkeypatch, config={"memory_budget_mb": 1200})
        assert seen == {(1200, 3)}

    def test_the_command_line_wins_over_the_config(self, env, monkeypatch):
        seen, _ = self._held(
            env,
            monkeypatch,
            "--memory-budget",
            "900",
            config={"memory_budget_mb": 1200},
        )
        assert seen == {(900, 3)}

    def test_half_the_free_memory_by_default(self, env, monkeypatch):
        seen, _ = self._held(env, monkeypatch, free_mb=4000)
        assert seen == {(2000, 3)}

    def test_never_below_700_mb(self, env, monkeypatch):
        seen, _ = self._held(env, monkeypatch, free_mb=1000)
        assert seen == {(700, 3)}

    def test_each_run_costs_its_descriptors_memory(self, env, monkeypatch):
        from scripts.core.tool_descriptors import DESCRIPTORS

        _, costs = self._held(env, monkeypatch, "--memory-budget", "900")
        assert costs == {t: DESCRIPTORS[t].memory_mb for t in ("trivy", "syft")}
        assert all(costs.values())

    def test_a_budget_below_one_is_a_usage_error(self, env, monkeypatch):
        with pytest.raises(SystemExit) as exit_:
            self._held(env, monkeypatch, "--memory-budget", "0")
        assert exit_.value.code == 2


class _HadolintRunner(_WritingRunner):
    """hadolint reports one thing in each repository's Dockerfile: of HIGH severity
    in the repository `other`, and of MEDIUM in any other."""

    @staticmethod
    def output(level: str) -> bytes:
        found = {"code": "DL3020", "level": level, "message": "m"}
        place = {"file": "Dockerfile", "line": 1, "column": 1}
        return json.dumps([found | place]).encode()

    def run_all_parallel(self) -> list[ToolResult]:
        results = super().run_all_parallel()
        for d in self._definitions:
            level = "error" if d.output_file.parent.name == "other" else "warning"
            d.output_file.write_bytes(self.output(level))
        return results


class TestAScansReportHoldsOnlyItsOwnFolders:
    """A scan writes the folders of its own targets, and those of an earlier scan
    into the same directory stay. The report of the scan held their findings, and
    its gate could fail on one that is gone. What a report says on a directory
    made by hand is in `test_report_reused_folder.py`."""

    ARGV = ("--repo", ".", "--tools", "hadolint")

    @pytest.fixture
    def hadolint(self, env, tmp_path, monkeypatch):
        """Two repositories with a Dockerfile, the shell in one of them, and every
        report that tells of a folder left out."""
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.repository_scanner.ToolRunner", _HadolintRunner
        )
        (tmp_path / "other").mkdir()
        for repo in (env.project, tmp_path / "other"):
            (repo / "Dockerfile").write_bytes(b"FROM scratch\nADD a b\n")
        config = {"outputs": ["json", "md", "yaml"]}
        (tmp_path / "jmo.yml").write_bytes(yaml.safe_dump(config).encode())
        monkeypatch.chdir(env.project)

    @staticmethod
    def _unknown_of_v1(results: Path) -> str:
        """The folder JMo v1.1.1 left for `--repo .`, with a HIGH finding."""
        folder = results / "individual-repos" / "unknown"
        folder.mkdir(parents=True)
        (folder / "hadolint.json").write_bytes(_HadolintRunner.output("error"))
        row = {"tool": "hadolint", "status": "success", "returncode": 1, "attempts": 1}
        row |= {"duration": 0.41, "error_message": None, "timed_out": False}
        document = {"schema_version": 2, "target": "unknown", "target_type": "repo"}
        document |= {"wall_seconds": 2.4, "outcome": "completed", "error": None}
        (folder / "scan-timings.json").write_bytes(
            json.dumps(document | {"tools": [row]}).encode()
        )
        return "unknown"

    @staticmethod
    def _other_of_this_version(env) -> str:
        """The folder a scan of another repository left."""
        assert env.run("--repo", "../other", "--tools", "hadolint") == 0
        return "other"

    @staticmethod
    def _report(results: Path) -> dict:
        return json.loads((results / "summaries" / "findings.json").read_bytes())

    @pytest.mark.parametrize("older", ["v1.1.1", "this version"])
    def test_and_names_the_one_an_earlier_scan_left(self, env, hadolint, caplog, older):
        if older == "v1.1.1":
            name = self._unknown_of_v1(env.results)
        else:
            name = self._other_of_this_version(env)
        left = env.results / "individual-repos" / name
        before = _files(left)
        caplog.clear()

        assert env.run(*self.ARGV) == 0

        report = self._report(env.results)
        summaries = env.results / "summaries"
        in_yaml = yaml.safe_load((summaries / "findings.yaml").read_bytes())
        assert [f["target"]["name"] for f in report["findings"]] == ["myproj"]
        for meta in (report["meta"], in_yaml["meta"]):
            assert meta["left_out_folders"] == [f"individual-repos/{name}"]
            assert meta["target_count"] == 1
        summary = (summaries / "SUMMARY.md").read_text(encoding="utf-8")
        assert "## Results folders left out" in summary
        assert f"- `individual-repos/{name}`" in summary.splitlines()
        assert [m for m in caplog.messages if "this folder" in m] == [
            f"{env.results}/individual-repos/{name} is not reported: this scan did "
            "not write this folder, so its outputs are an earlier scan's; jmo report "
            f"{env.results} reports every folder, and a folder you no longer need "
            "can be deleted"
        ]
        with closing(sqlite3.connect(env.db)) as con:
            stored = con.execute(
                "SELECT severity FROM findings WHERE scan_id = ?",
                (report["meta"]["scan_id"],),
            ).fetchall()
        assert stored == [("MEDIUM",)]
        assert _files(left) == before, "nothing there is deleted or changed"

        assert env.run(*self.ARGV, "--fail-on", "HIGH", command="ci") == 0

    def test_and_a_later_report_holds_those_of_every_scan(self, env, hadolint):
        """docs/USER_GUIDE.md: several scans into one directory, then one report
        with the gate for all of them."""
        self._other_of_this_version(env)
        assert env.run(*self.ARGV) == 0
        config = str(env.results.parent / "jmo.yml")
        gate = ("--config", config, "--fail-on", "HIGH")

        assert Scans.jmo("report", str(env.results), *gate) == 1

        found = self._report(env.results)["findings"]
        assert sorted(f["target"]["name"] for f in found) == ["myproj", "other"]

    def test_the_record_names_the_folders_of_every_kind(self, env, monkeypatch):
        """A folder and not a label: two targets can share the start of a name."""
        files = {
            "Dockerfile": b"FROM registry/app:1\n",
            "web.Dockerfile": b"FROM registry_app:1\n",
        }
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone", _clone_holding(files)
        )
        argv = ["--repo", "myproj", "--image", "nginx:1.27", "--url", A, "--url", B]
        argv += ["--terraform-state", "myproj/main.tf", *GITLAB]
        argv += ["--k8s-context", "ctx", "--k8s-namespace", "ns"]

        assert env.run(*argv, "--tools", "trivy", "zap") == 0

        recorded = self._recorded(env.results)
        assert recorded == sorted(_timings(env.results))
        assert {folder.partition("/")[0] for folder in recorded} == {
            *TARGET_FOLDERS.values()
        }
        assert {
            "individual-web/h.test-2",
            "individual-images/group_app__registry_app_1",
            "individual-images/group_app__registry_app_1-2",
        } < {*recorded}

    @staticmethod
    def _recorded(results: Path) -> list[str] | None:
        metadata = json.loads((results / ".scan_metadata.json").read_bytes())
        return metadata.get("target_folders")

    def test_the_record_of_a_resumed_scan_names_what_it_did_not_scan_again(
        self, env, scan
    ):
        assert scan(*TWO_URLS, stop_at=2).rc == 130
        assert scan(*TWO_URLS, "--resume").scanned == ["h.test-2"]

        assert self._recorded(env.results) == [
            "individual-web/h.test",
            "individual-web/h.test-2",
        ]

    def test_a_session_that_does_not_know_a_folder_leaves_nothing_out(
        self, env, scan, monkeypatch
    ):
        """An earlier build of 2.0.0 wrote no folder for an image it found. Its
        findings would be missing, with the scan's others there."""
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"Dockerfile": b"FROM alpine:3.19\n"}),
        )
        argv = (*GITLAB, "--k8s-context", "ctx", "--tools", "trivy")
        assert scan(*argv, stop_at=3).rc == 130
        session = _session(env.results)
        (image,) = [t for t in session["targets"].values() if t["found_in"]]
        assert image["folder"] == "group_app__alpine_3.19"
        output = env.results / "individual-images" / image["folder"] / "trivy.json"
        flaw = {"VulnerabilityID": "CVE-2024-1", "PkgName": "p", "Severity": "HIGH"}
        flaw["InstalledVersion"] = "1"
        output.write_bytes(
            json.dumps({"Results": [{"Vulnerabilities": [flaw]}]}).encode()
        )
        image["folder"] = ""
        (env.results / SESSION_FILE).write_bytes(json.dumps(session).encode())

        assert scan(*argv, "--resume").rc == 0

        assert self._recorded(env.results) is None
        report = self._report(env.results)
        assert [f["ruleId"] for f in report["findings"]] == ["CVE-2024-1"]
        assert "left_out_folders" not in report["meta"]

    @pytest.mark.parametrize(
        ("fault", "recorded"),
        [
            ("unique_names", None),
            (
                "image_reference_problem",
                [
                    "individual-gitlab/group_app",
                    "individual-images/group_app__alpine_3.19",
                ],
            ),
        ],
        ids=["before-it-has-a-folder", "after"],
    )
    def test_an_image_whose_scan_fails(self, env, monkeypatch, fault, recorded):
        """Before it has a folder, the scan cannot name its own, and the report
        reads every one. A folder that was given and never made is no harm."""
        write_target(env.results, [ran("hadolint")], name="old")
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.gitlab_scanner._git_clone",
            _clone_holding({"Dockerfile": b"FROM alpine:3.19\n"}),
        )

        def fail(*args):
            raise RuntimeError("no")

        monkeypatch.setattr(f"scripts.cli.scan_jobs.gitlab_scanner.{fault}", fail)

        assert env.run(*GITLAB, "--tools", "trivy") == 1

        assert self._recorded(env.results) == recorded
        left_out = self._report(env.results)["meta"].get("left_out_folders")
        assert left_out == (recorded and ["individual-repos/old"])
