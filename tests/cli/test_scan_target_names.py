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
fake: every invocation "succeeds" and writes the file it was told to, naming
the command it was given, so an overwritten file names the wrong target.
Mocking a job instead would hide the defect: a mocked job returns whatever
name the test chose.
"""

from __future__ import annotations

import json
import logging
import shutil
import sqlite3
import subprocess
import sys
import types
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from scripts.cli import jmo
from scripts.cli.scan_session import SESSION_FILE
from scripts.core.diff_engine import DiffEngine
from scripts.core.scan_record import ResultsRecord
from scripts.core.scan_timings import ToolRun
from scripts.core.tool_runner import ToolResult, clear_stop, request_stop
from scripts.dev.reconcile_scan_accounting import reconcile
from tests.conftest import unix_only
from tests.scan_records import write_findings, write_metadata

JOB_MODULES = (
    "repository_scanner",
    "image_scanner",
    "iac_scanner",
    "url_scanner",
    "k8s_scanner",
)


class _WritingRunner:
    """Stands in for `ToolRunner`: every invocation succeeds and writes its
    output file, naming the command it was given."""

    def __init__(self, tools, progress_callback=None):
        self._definitions = tools

    def run_all_parallel(self) -> list[ToolResult]:
        results = []
        for d in self._definitions:
            if d.output_file is not None:
                d.output_file.write_bytes(json.dumps({"command": d.command}).encode())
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

    def run(*argv: str, command: str = "scan") -> int:
        full = [
            "jmo",
            command,
            *argv,
            "--results-dir",
            str(results),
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
        write_metadata(tmp_path, rows)
        ours = json.loads((tmp_path / ".scan_metadata.json").read_bytes())
        assert set(ours) == set(scanned)
        assert ours["tool_runs"] == scanned["tool_runs"]
        assert ours["target_count"] == scanned["target_count"]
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
            real_save(session, path)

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
