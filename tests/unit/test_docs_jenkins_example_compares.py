"""The Jenkins example compares a pull request with its target branch.

Its stage `Security Diff` asked a plugin for the results of an earlier build, in a way
that could not find them, and went on without a comparison when it had none (#2041). It
now scans both sides itself.

These tests take the shell scripts of that stage out of `docs/examples/Jenkinsfile` and
run them in order, as Jenkins runs an `sh` step, against a small Git repository. A
stand-in answers `jmo scan`; `jmo diff` is the real command. What stands around the
scripts is Groovy, and nothing here runs it: the Docker agent, the published report and
the unstable mark are not shown.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from scripts.cli import jmo
from tests.conftest import git_commit_all, unix_only
from tests.scan_records import finding, ran, write_scan
from tests.unit.test_docs_example_jq_reads_diff_json import (
    _GROOVY,
    PARSER,
    commands_of,
    groovy_strings,
    text_of,
)

NAME = "examples/Jenkinsfile"
ROOT = Path(__file__).resolve().parents[2]
WHEN = "2026-12-23T12:00:00+00:00"
NO_GIT_CONFIG = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def git(folder: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(folder), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, **NO_GIT_CONFIG},
    ).stdout


def stand_in() -> int:
    """The `jmo` of the runs. Its scan finds each word in the files of `--repo`, and
    each commit there whose subject starts with `leaked-`, as the secret scanners read
    the history. So its findings say what the example gave it to scan."""
    args = PARSER.parse_args()
    if args.cmd != "scan":
        return jmo.main()
    options = {k: str(v) for k, v in vars(args).items()}
    call = {"cwd": os.getcwd(), "repo": options.pop("repo")}
    call |= {"results_dir": options.pop("results_dir"), "options": options}
    with open(os.environ["STAND_IN_CALLS"], "a", encoding="utf-8") as calls:
        calls.write(json.dumps(call) + "\n")

    repo = Path(os.path.abspath(args.repo))
    if not repo.is_dir():
        return 2  # as the product: every target was rejected
    files = [p for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts]
    words = {word for p in files for word in p.read_text(encoding="utf-8").split()}
    if "removed" in words and os.environ["STAND_IN_BREAKS"]:  # the target branch
        return int(os.environ["STAND_IN_BREAKS"])
    subjects = git(repo, "log", "--all", "--format=%s").splitlines()
    leaks = {subject for subject in subjects if subject.startswith("leaked-")}
    found = [finding(word, "trivy", "CRITICAL", repo.name) for word in sorted(words)]
    found += [finding(leak, "trivy", "HIGH", repo.name) for leak in sorted(leaks)]
    write_scan(Path(args.results_dir), found, {repo.name: [ran("trivy")]})
    return 0


def as_shell(script: str) -> str:
    """What Groovy hands to the shell: `\\$` is a `$`, and a `\\` at the end of a line
    joins the next one to it. Any other `$` puts a value of Groovy into the text, and
    the example leaves the names of branches and folders to the shell."""

    def character(match: re.Match[str]) -> str:
        if match[0] not in ("\\$", "\\\n"):
            around = script[match.start() : match.start() + 30]
            pytest.fail(f"this test does not know what Groovy makes of {around!r}")
        return match[0][1:].strip()

    return re.sub(r"\\.|\$", character, script, flags=re.DOTALL)


class Job:
    """A pull request's build: a remote with three branches, and the workspace that
    Jenkins makes for the build, with what an earlier build left in it."""

    def __init__(self, root: Path) -> None:
        remote = root / "remote"
        remote.mkdir()

        def commit(words: str, subject: str) -> None:
            (remote / "app.txt").write_text(words, encoding="utf-8")
            git_commit_all(remote, subject, WHEN)

        # No marked commit is the last of its branch: a clone of one commit lacks it.
        commit("kept removed", "leaked-before")
        git(remote, "checkout", "-q", "-b", "release")
        commit("kept removed", "the target branch")
        git(remote, "checkout", "-q", "-b", "change")
        commit("kept added", "leaked-by-the-change")
        commit("kept added", "the pull request")
        git(remote, "checkout", "-q", "main")  # what a clone without `--branch` gets
        commit("elsewhere", "leaked-elsewhere")
        commit("elsewhere", "the default branch")

        self.workspace = root / "work space" / "app_PR-1@2"
        self.workspace.mkdir(parents=True)
        git(self.workspace, "init", "-q")
        git(self.workspace, "remote", "add", "origin", remote.as_uri())
        fetched = "refs/remotes/origin/PR-1"
        git(self.workspace, "fetch", "-q", "origin", f"+refs/heads/change:{fetched}")
        git(self.workspace, "checkout", "-q", "--detach", fetched)

        temporary = Path(f"{self.workspace}@tmp")
        write_scan(temporary / "jmo-diff" / "baseline-results", [], {})
        write_scan(self.workspace / "results", [], {})
        (self.workspace / "results" / "left.txt").write_text(
            "leftover", encoding="utf-8"
        )
        (self.workspace / "security-diff.html").write_text("outdated", encoding="utf-8")

        programs = root / "bin"
        programs.mkdir()
        (programs / "jmo").write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{__file__}" "$@"\n', encoding="utf-8"
        )
        (programs / "jmo").chmod(0o755)
        self.calls = root / "calls"
        self.env = {
            **os.environ,
            **NO_GIT_CONFIG,
            "PATH": f"{programs}{os.pathsep}{os.environ['PATH']}",
            "PYTHONPATH": str(ROOT),
            "HOME": str(root),
            "WORKSPACE_TMP": str(temporary),
            "CHANGE_TARGET": "release",
            "STAND_IN_CALLS": str(self.calls),
            "STAND_IN_BREAKS": "",
        }

    def run(self, **env: str) -> list[subprocess.CompletedProcess[str]]:
        """The stage's scripts, up to the first that fails."""
        stages = re.split(r"\bstage\((?=')", text_of(NAME))
        (stage,) = (text for text in stages if text.startswith("'Security Diff')"))
        done: list[subprocess.CompletedProcess[str]] = []
        for script in groovy_strings(stage, scripts=True):
            if re.search(r"\bjq\b", script.text) and not shutil.which("jq"):
                continue
            done.append(
                subprocess.run(
                    ["sh", "-xe", "-c", as_shell(script.text)],
                    cwd=self.workspace,
                    env={**self.env, **env},
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
            )
            if done[-1].returncode:
                break
        return done

    def checkout(self) -> tuple[str, dict[Path, bytes]]:
        """What the stage must leave alone: `HEAD`, every ref, and `results/`."""
        files = [p for p in (self.workspace / "results").rglob("*") if p.is_file()]
        refs = git(self.workspace, "show-ref", "--head")
        return refs, {file: file.read_bytes() for file in files}


@pytest.fixture
def job(tmp_path: Path) -> Job:
    return Job(tmp_path)


def ids(comparison: dict[str, Any], category: str) -> list[str]:
    return sorted(f["id"] for f in comparison[f"{category}_findings"])


@unix_only
def test_new_and_resolved_are_what_the_pull_request_changed(job: Job) -> None:
    """The two sides are the target branch and the pull request, in that order, each
    with its own history, and nothing of an earlier build or of a third branch."""
    done = job.run()
    assert done[-1].returncode == 0, done[-1].stderr
    written = (job.workspace / "security-diff.json").read_text(encoding="utf-8")
    comparison = json.loads(written)
    assert ids(comparison, "new") == ["added", "leaked-by-the-change"]
    assert ids(comparison, "resolved") == ["removed"]
    assert ids(comparison, "unchecked") == []
    # The report that a person reads has the same two sides.
    html = (job.workspace / "security-diff.html").read_text(encoding="utf-8")
    shown = re.search(r"window\.DIFF_DATA = (.*);\n", html)
    assert shown and json.loads(shown[1])["new"] == comparison["new_findings"]
    if shutil.which("jq"):  # the two counts that the example judges
        assert [step.stdout.strip() for step in done[-2:]] == ["1", "1"]


@unix_only
def test_both_scans_are_alike_and_leave_the_checkout_alone(job: Job) -> None:
    before = job.checkout()
    done = job.run()
    assert done[-1].returncode == 0, done[-1].stderr
    lines = job.calls.read_text(encoding="utf-8").splitlines()
    first, second = (json.loads(line) for line in lines)
    assert first["options"] == second["options"]
    # One `jmo.yml` and one `jmo.suppress.yml`: a scan reads them where it is started.
    assert first["cwd"] == second["cwd"] == str(job.workspace)
    assert first["results_dir"] != second["results_dir"]
    assert job.checkout() == before


@unix_only
@pytest.mark.parametrize(
    ("target", "breaks", "cause"),
    [
        ("gone", "", "the target branch gone could not be fetched"),
        ("release", "1", "the scan of the target branch release failed"),
        ("release", "0", "the scan of the target branch release left no findings.json"),
    ],
)
def test_without_a_baseline_the_stage_fails_and_says_why(
    job: Job, target: str, breaks: str, cause: str
) -> None:
    """And the report of an earlier build is gone, so it is not published for this one."""
    done = job.run(CHANGE_TARGET=target, STAND_IN_BREAKS=breaks)
    assert len(done) == 1 and done[0].returncode, "a later step failed, or none did"
    lines = done[0].stdout.splitlines()
    said = [line for line in lines if line.startswith("No comparison:")]
    assert said == [f"No comparison: {cause}."]
    assert not list(job.workspace.glob("security-diff.*"))


def test_no_plugin_step_copies_a_baseline() -> None:
    code = _GROOVY.sub("", text_of(NAME))  # without its comments and strings
    assert "publishHTML(" in code, "the steps are not in what this test reads"
    assert "copyArtifacts" not in code


def test_jmo_accepts_every_command_of_the_example() -> None:
    seen = []
    for _, where, words in commands_of(NAME, text_of(NAME)):
        if words[0] != "jmo":
            continue
        try:
            args, unknown = PARSER.parse_known_args(words[1:])
        except SystemExit:
            pytest.fail(f"{where}: jmo rejects `{' '.join(words)}`")
        # Such as `${toolsArg}`, whose value is in the Groovy above the command.
        rejected = [word for word in unknown if not re.fullmatch(r"\$\{\w+\}", word)]
        assert not rejected, f"{where}: jmo does not know {rejected}"
        seen.append(args.cmd)
    assert seen == ["scan", "report", "scan", "scan", "diff", "diff"]


if __name__ == "__main__":
    sys.exit(stand_in())
