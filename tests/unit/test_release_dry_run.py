"""A release dry run publishes nothing, whatever ref it is started from (#1871).

`release.yml`'s `dry_run` pushes one image tag, `dryrun-<run_id>`, and deletes it
at the end. Started from a `v*` tag it also pushed `:X.Y.Z`, `:X.Y`, `:X` and
`:latest`, since no line that makes them looked at `dry_run`; and the clean-up
then deleted the package version that held all five tags.

Three things stop that, and each is tested without the others: the first step of
`pypi-publish` refuses a dry run started from a tag, the release's tag lines are
off in a dry run, and the clean-up leaves alone a version that holds another tag.
The push of a `v*` tag, where `inputs` is empty, must run and tag as it did.

A run started from a tag uses that tag's copy of the workflow, so a release that
is tagged without these cannot be repaired. Nothing here can run the workflow:
its conditions are evaluated for each kind of run, and its two scripts are run
in bash with a `gh` that only records what it is asked to delete.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.unit.test_require_acceptance import _truthy, evaluate

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/release.yml"
RUN_ID = "4242"
DRY_TAG = f"dryrun-{RUN_ID}"
RELEASE_TAGS = {"2.0.0", "2.0", "2", "latest"}


def _run(event: str, ref: str, dry_run: bool | None) -> dict:
    return {
        "github.event_name": event,
        "github.ref": ref,
        "github.run_id": RUN_ID,
        "inputs.dry_run": dry_run,
    }


PUSH = _run("push", "refs/tags/v2.0.0", None)  # a push has no inputs
MANUAL_TAG = _run("workflow_dispatch", "refs/tags/v2.0.0", False)
DRY_BRANCH = _run("workflow_dispatch", "refs/heads/dev", True)
DRY_V_TAG = _run("workflow_dispatch", "refs/tags/v2.0.0", True)
# Semver without the v, which `type=semver` reads too.
DRY_BARE_TAG = _run("workflow_dispatch", "refs/tags/2.0.0", True)
DRY_OTHER_TAG = _run("workflow_dispatch", "refs/tags/answer-keys-2026.07.22", True)


def _jobs() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _render(text: str, run: dict) -> str:
    """`text` with each `${{ }}` replaced by its value, as GitHub writes it."""

    def value(match: re.Match[str]) -> str:
        found = evaluate(match[1], run)
        if isinstance(found, bool):
            return str(found).lower()
        return "" if found is None else str(found)

    return re.sub(r"\$\{\{(.*?)\}\}", value, text)


# --- the image tags -------------------------------------------------------------


def _image_tags(run: dict) -> set[str]:
    """The tags docker/metadata-action makes of the `tags:` lines: a line is on
    unless it says `enable=false`, and `type=semver` reads a tag ref only."""
    steps = [
        step
        for step in _jobs()["docker-merge"]["steps"]
        if step.get("uses", "").startswith("docker/metadata-action@")
    ]
    assert len(steps) == 1, "docker-merge has no single docker/metadata-action step"
    made = set()
    for line in _render(steps[0]["with"]["tags"], run).splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        attrs = dict(field.strip().split("=", 1) for field in line.split(","))
        enable = attrs.get("enable", "true")
        assert enable in ("true", "false"), f"the action refuses enable={enable!r}"
        if enable == "false":
            continue
        if attrs["type"] == "raw":
            made.add(attrs["value"])
            continue
        assert attrs["type"] == "semver", f"this test does not know {line!r}"
        version = re.fullmatch(r"refs/tags/v?((\d+)\.(\d+)\.\d+)", run["github.ref"])
        if version:
            tag = attrs["pattern"].replace("{{version}}", version[1])
            tag = tag.replace("{{major}}", version[2])
            made.add(tag.replace("{{minor}}", version[3]))
    return made


@pytest.mark.parametrize(
    ("run", "tags"),
    [
        pytest.param(PUSH, RELEASE_TAGS, id="tag-push"),
        pytest.param(MANUAL_TAG, RELEASE_TAGS, id="manual-from-v-tag"),
        pytest.param(DRY_BRANCH, {DRY_TAG}, id="dry-from-branch"),
        pytest.param(DRY_V_TAG, {DRY_TAG}, id="dry-from-v-tag"),
        pytest.param(DRY_BARE_TAG, {DRY_TAG}, id="dry-from-bare-tag"),
    ],
)
def test_a_dry_run_makes_no_release_tag_and_a_release_makes_its_four(run, tags) -> None:
    assert _image_tags(run) == tags


# --- the stop -------------------------------------------------------------------


def _needs(job: dict) -> list[str]:
    needs = job.get("needs", [])
    return [needs] if isinstance(needs, str) else needs


def _stops(run: dict) -> bool:
    """Whether pypi-publish's first step fails the job in this run."""
    first = _jobs()["pypi-publish"]["steps"][0]
    return first.get("run", "").rstrip().endswith("exit 1") and _truthy(
        evaluate(first.get("if", "true"), run)
    )


def _jobs_that_start(
    run: dict, pre_release_check: str = "success", ends: dict[str, str] | None = None
) -> set[str]:
    """The jobs GitHub starts, when each succeeds but for a stopped pypi-publish,
    a pre-release-check with the result given and the jobs whose result `ends` names."""
    jobs = _jobs()
    ends = ends or {}
    assert set(ends) <= set(jobs), f"no such job: {set(ends) - set(jobs)}"
    outcome = {
        "pre-release-check": pre_release_check,
        "pypi-publish": "failure" if _stops(run) else "success",
        **ends,
    }
    results: dict[str, str] = {}

    def ancestors(name: str) -> set[str]:
        direct = set(_needs(jobs[name]))
        return direct.union(*(ancestors(n) for n in direct))

    def result(name: str) -> str:
        if name not in results:
            needs = {f"needs.{n}.result": result(n) for n in _needs(jobs[name])}
            condition = jobs[name].get("if", "true")
            starts = _truthy(evaluate(condition, {**run, **needs}))
            # Without a status function GitHub adds success(), which looks at
            # every job before this one, not only at those it names.
            if "always()" not in condition:
                starts = starts and all(result(n) == "success" for n in ancestors(name))
            results[name] = outcome.get(name, "success") if starts else "skipped"
        return results[name]

    return {name for name in jobs if result(name) != "skipped"}


@pytest.mark.parametrize("pre_release_check", ["success", "failure", "cancelled"])
def test_a_dry_run_from_a_tag_starts_no_job_after_the_stop(pre_release_check) -> None:
    # A job added later that builds without waiting for pypi-publish shows here.
    # pre-release-check reads only: test_require_acceptance.py pins its token.
    started = _jobs_that_start(DRY_V_TAG, pre_release_check)
    assert started == {"pre-release-check", "pypi-publish"}
    assert _jobs_that_start(DRY_OTHER_TAG) == {"pypi-publish"}


def test_the_stop_leaves_a_release_and_a_dry_run_from_a_branch_alone() -> None:
    assert _jobs_that_start(PUSH) == set(_jobs()) - {"prepare-release"}
    assert _jobs_that_start(PUSH, "failure") == {"pre-release-check"}
    assert _jobs_that_start(DRY_BRANCH) == {
        "pypi-publish",
        "docker-build-amd64",
        "docker-build-arm64",
        "docker-merge",
        "github-release",
        "released-package-smoke",
    }


def _bash(
    script: str, folder: Path, cwd: Path | None = None, **env: str
) -> subprocess.CompletedProcess[str]:
    """The step's script as GitHub runs it on Linux: `bash -e <file>`."""
    path = folder / "step.sh"
    path.write_text(script, encoding="utf-8")
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", str(path)],
        cwd=cwd,
        env={**os.environ, **env},
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


needs_bash_and_jq = pytest.mark.skipif(
    sys.platform == "win32" or not (shutil.which("bash") and shutil.which("jq")),
    reason="runs the step's script in bash, with jq",
)


@needs_bash_and_jq
def test_the_stop_fails_the_job_and_says_to_start_from_a_branch(tmp_path) -> None:
    job = _jobs()["pypi-publish"]
    stop = job["steps"][0]
    # Nothing beside the script may turn its failure into a pass.
    assert sorted(stop) == ["if", "name", "run"]
    assert "continue-on-error" not in job
    ran = _bash(stop["run"], tmp_path, GITHUB_REF_NAME="v2.0.0")
    assert ran.returncode == 1, ran
    (line,) = ran.stdout.splitlines()
    assert line.startswith("::error::")
    assert "must be started from a branch" in line and "v2.0.0" in line


# --- the clean-up ---------------------------------------------------------------

# Filters the list with jq, as gh's --jq does, and only records a DELETE.
FAKE_GH = """#!/bin/sh
if [ "$2 $3" = "-X DELETE" ]; then echo "$4" >> "$FAKE_GH_DELETED"; exit 0; fi
for filter; do :; done
exec jq -r "$filter" "$FAKE_GH_VERSIONS"
"""


@needs_bash_and_jq
@pytest.mark.parametrize(
    ("tags", "deleted"),
    [
        pytest.param([DRY_TAG], True, id="its-only-tag"),
        pytest.param(["2.0.0", "2.0", "2", "latest", DRY_TAG], False, id="tag-last"),
        pytest.param([DRY_TAG, "latest"], False, id="tag-first"),
    ],
)
def test_the_clean_up_deletes_only_a_version_with_no_other_tag(
    tags, deleted, tmp_path
) -> None:
    steps = _jobs()["docker-merge"]["steps"]
    (step,) = [s for s in steps if "-X DELETE" in s.get("run", "")]
    assert _truthy(evaluate(step["if"], DRY_BRANCH))
    assert not _truthy(evaluate(step["if"], PUSH))
    # Beside it: a release, an untagged image, a run whose id starts the same.
    held = {101: ["1.1.1", "latest"], 102: [], 103: [f"{DRY_TAG}7"], 104: tags}
    versions = [
        {"id": i, "metadata": {"container": {"tags": t}}} for i, t in held.items()
    ]
    (tmp_path / "versions.json").write_text(json.dumps(versions), encoding="utf-8")
    (tmp_path / "gh").write_text(FAKE_GH, encoding="utf-8")
    (tmp_path / "gh").chmod(0o755)
    log = tmp_path / "deleted"
    log.touch()

    ran = _bash(
        step["run"],
        tmp_path,
        PATH=f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        DRY_TAG=_render(step["env"]["DRY_TAG"], DRY_BRANCH),
        FAKE_GH_VERSIONS=str(tmp_path / "versions.json"),
        FAKE_GH_DELETED=str(log),
    )

    assert ran.returncode == 0, ran
    gone = [path.rsplit("/", 1)[1] for path in log.read_text("utf-8").splitlines()]
    assert gone == (["104"] if deleted else []), ran.stdout
    (line,) = ran.stdout.splitlines()
    if not deleted:
        assert line.startswith("::warning::") and "104" in line
        assert all(tag in line for tag in tags), line
