"""A release moves the image's tags only after both builds; a failed copy fails the run.

`release.yml` gave the version tags and `:latest` to an amd64-only image when the arm64
build failed. Each copy to Docker Hub and ECR Public ended in `|| true`, so a registry
could keep the old `:latest` under a green release. The copies ran before the image's
checks, and the GitHub release and the Docker Hub page went out without an image (#2045).

Nothing here can run the workflow. Its conditions are evaluated for a release in which one
of the image's jobs failed or one build was cancelled, for a dry run whose arm64 build
failed, and for the run that prepares a release. The copies' own condition is evaluated
for a release and a dry run in which nothing failed, and for a release whose merge failed.
The scripts that merge and copy run in bash with stand-ins for `docker` and `crane` that
record what they are asked; `crane` can also refuse one tag. The rest is read as data.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.unit.test_release_dry_run import (
    DRY_BRANCH,
    PUSH,
    RELEASE_TAGS,
    WORKFLOW,
    _jobs,
    _jobs_that_start,
    _needs,
    _render,
    needs_bash_and_jq,
)
from tests.unit.test_require_acceptance import _truthy, evaluate
from tests.unit.test_smoke_released_package import PREPARE, _run_step, on_unix

COPIES = "docker-replicate"
BUILDS = ["docker-build-amd64", "docker-build-arm64"]
GHCR = "ghcr.io/jimmy058910/jmo-security"
TARGETS = {
    "Docker Hub": "docker.io/jmogaming/jmo-security",
    "ECR Public": "public.ecr.aws/m2d8u2k1/jmo-security",
}
NAMES = sorted(RELEASE_TAGS)


# --- which jobs start -------------------------------------------------------------

UP_TO_THE_BUILDS = {"pre-release-check", "pypi-publish", *BUILDS}
WITHOUT_AN_IMAGE = {"released-package-smoke", "verify-badges"}


def _all_but(*names: str) -> set[str]:
    jobs = set(_jobs())
    assert set(names) <= jobs
    return jobs - {"prepare-release", *names}


@pytest.mark.parametrize("result", ["failure", "cancelled"])
@pytest.mark.parametrize("build", BUILDS)
def test_without_one_of_the_builds_nothing_tags_or_announces_an_image(
    build, result
) -> None:
    started = _jobs_that_start(PUSH, ends={build: result})
    assert started == UP_TO_THE_BUILDS | WITHOUT_AN_IMAGE


def test_after_a_failed_merge_nothing_scans_copies_or_announces_the_image() -> None:
    started = _jobs_that_start(PUSH, ends={"docker-merge": "failure"})
    assert started == UP_TO_THE_BUILDS | {"docker-merge"} | WITHOUT_AN_IMAGE


def test_an_image_whose_scan_failed_is_not_copied() -> None:
    # The pull commands in the GitHub release name the image on GHCR only, so it does
    # not wait.
    started = _jobs_that_start(PUSH, ends={"docker-scan": "failure"})
    assert started == _all_but(COPIES, "docker-hub-readme")


def test_after_a_failed_copy_the_docker_hub_page_is_left_alone() -> None:
    started = _jobs_that_start(PUSH, ends={COPIES: "failure"})
    assert started == _all_but("docker-hub-readme")


def test_the_run_that_prepares_a_release_does_nothing_else() -> None:
    assert _jobs_that_start(PREPARE) == {"prepare-release"}


def test_a_dry_run_without_the_arm64_build_makes_no_image_and_no_draft() -> None:
    started = _jobs_that_start(DRY_BRANCH, ends={"docker-build-arm64": "failure"})
    assert started == {"pypi-publish", *BUILDS, "released-package-smoke"}


@pytest.mark.parametrize(
    ("run", "merge", "starts"),
    [
        pytest.param(PUSH, "success", True, id="release"),
        pytest.param(PUSH, "failure", False, id="release-merge-failed"),
        pytest.param(DRY_BRANCH, "success", False, id="dry-run"),
    ],
)
def test_the_copies_own_condition_asks_for_the_merge_and_a_release(
    run, merge, starts
) -> None:
    # Whole sets cannot see these two parts: a dry run skips the scan too, and a scan
    # that succeeded implies a merge that did.
    needs = {f"needs.{n}.result": "success" for n in _needs(_jobs()[COPIES])}
    needs["needs.docker-merge.result"] = merge
    assert _truthy(evaluate(_jobs()[COPIES]["if"], {**run, **needs})) is starts


# --- the job that copies ------------------------------------------------------------


def _runs(step: dict, *texts: str) -> bool:
    return all(text in step.get("run", "") for text in texts)


def _uses(step: dict, action: str) -> bool:
    return step.get("uses", "").startswith(f"{action}@")


def _the_job_that(does) -> str:
    """The one job with a step for which `does` is true."""
    (name,) = [n for n, job in _jobs().items() if any(does(s) for s in job["steps"])]
    return name


def test_the_copies_have_only_the_rights_they_use() -> None:
    # id-token is for the login to AWS.
    rights = {"packages": "read", "id-token": "write"}
    assert _jobs()[COPIES]["permissions"] == rights


def test_the_merge_hands_on_the_names_of_the_tags_and_nothing_else() -> None:
    # A full tag holds the account's name. The runner drops an output that holds a
    # value it masks as a secret, and then nothing would be copied on the real tag.
    merge = _jobs()["docker-merge"]
    assert merge["outputs"] == {"tag-names": "${{ steps.meta.outputs.tag-names }}"}
    (meta,) = [step for step in merge["steps"] if step.get("id") == "meta"]
    assert _uses(meta, "docker/metadata-action")
    # The copies read one name a line, which is the action's own separator.
    assert "sep-tags" not in meta["with"]


def test_the_image_is_checked_and_scanned_before_it_is_copied() -> None:
    copying = {
        name
        for name, job in _jobs().items()
        if any(_runs(step, "crane copy") for step in job["steps"])
    }
    assert copying == {COPIES}
    attested = _the_job_that(lambda s: _runs(s, "imagetools inspect", "Provenance"))
    tested = _the_job_that(lambda s: _runs(s, "docker run", "scan --help"))
    scanned = _the_job_that(lambda s: _uses(s, "aquasecurity/trivy-action"))
    assert (attested, tested, scanned) == (
        "docker-merge",
        "docker-merge",
        "docker-scan",
    )
    assert _needs(_jobs()[COPIES]) == ["docker-merge", "docker-scan"]


def test_nothing_that_can_fail_first_comes_after_a_copy() -> None:
    # If a login or the download of crane fails, neither registry has changed.
    steps = _jobs()[COPIES]["steps"]
    copies = [i for i, step in enumerate(steps) if _runs(step, "crane copy")]
    assert copies == [len(steps) - 2, len(steps) - 1]
    before = steps[: copies[0]]
    logins = [s for s in before if _uses(s, "docker/login-action")]
    assert [s["with"]["registry"] for s in logins] == [
        "${{ env.REGISTRY_GHCR }}",
        "${{ env.REGISTRY_DOCKERHUB }}",
    ]
    for action in ("configure-aws-credentials", "amazon-ecr-login"):
        assert [s for s in before if _uses(s, f"aws-actions/{action}")], action
    assert [s for s in before if _runs(s, "go-containerregistry", "tar -xzf")]


def test_only_docker_hub_can_be_switched_off() -> None:
    # The job's own condition holds the dry run, so no step repeats it.
    conditions = [(s["name"], s["if"]) for s in _jobs()[COPIES]["steps"] if "if" in s]
    on = "vars.DOCKERHUB_ENABLED == 'true'"
    assert conditions == [("Log in to Docker Hub", on), ("Replicate to Docker Hub", on)]


def test_no_step_hides_a_failure() -> None:
    copies = _jobs()[COPIES]
    assert "continue-on-error" not in json.dumps(copies)
    assert "|| true" not in json.dumps(copies)
    merge = _jobs()["docker-merge"]
    assert "continue-on-error" not in merge
    (hides,) = [step for step in merge["steps"] if "continue-on-error" in step]
    assert _runs(hides, "-X DELETE", "$DRY_TAG"), "only the dry run's clean-up may"


@pytest.mark.parametrize("build", BUILDS)
def test_a_re_run_finds_the_digest_for_as_long_as_github_allows_one(build) -> None:
    (upload,) = [
        s for s in _jobs()[build]["steps"] if _uses(s, "actions/upload-artifact")
    ]
    assert upload["with"]["name"] == build.replace("docker-build", "digests")
    assert upload["with"]["retention-days"] == 30


# --- the scripts ----------------------------------------------------------------------


def _stand_in(folder: Path, name: str, then: str = "") -> tuple[str, Path]:
    """A program that writes its arguments to a file, a call a line. Gives the PATH
    that finds it first, and the file."""
    programs, log = folder / "programs", folder / f"{name}.log"
    programs.mkdir()
    log.touch()
    text = f'#!/bin/sh\necho "$*" >> "{log}"\n{then}\n'
    (programs / name).write_text(text, encoding="utf-8")
    (programs / name).chmod(0o755)
    return f"{programs}{os.pathsep}{os.environ['PATH']}", log


def _context(names: list[str]) -> dict:
    """What the scripts' `env:` can name, with the tag names docker-merge hands on."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    owner = {"github.repository_owner": "jimmy058910"}
    return {f"env.{k}": _render(v, owner) for k, v in workflow["env"].items()} | {
        "needs.docker-merge.outputs.tag-names": "\n".join(names)
    }


def _copy(
    registry: str, names: list[str], folder: Path, fails: str = "none of them"
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run the step that copies to `registry`. crane refuses the target tag `fails`."""
    copies = [s for s in _jobs()[COPIES]["steps"] if _runs(s, "crane copy")]
    step = dict(zip(TARGETS, copies, strict=True))[registry]
    refuse = f'case "$3" in *":{fails}") echo "denied: $3" >&2; exit 1;; esac'
    path, log = _stand_in(folder, "crane", refuse)
    ran = _run_step(step, _context(names), folder, PATH=path)
    return ran, log.read_text(encoding="utf-8").splitlines()


def _asked(registry: str, names: list[str]) -> list[str]:
    return [
        f"copy {GHCR}:{name} {TARGETS[registry]}:{name} --platform all"
        for name in names
    ]


@on_unix
@pytest.mark.parametrize("registry", TARGETS)
def test_every_tag_is_copied_under_its_own_name(registry, tmp_path) -> None:
    ran, asked = _copy(registry, NAMES, tmp_path)
    assert ran.returncode == 0, ran
    assert asked == _asked(registry, NAMES)


@on_unix
@pytest.mark.parametrize("at", [0, 1, 3], ids=["first", "middle", "last"])
@pytest.mark.parametrize("registry", TARGETS)
def test_the_first_copy_that_fails_ends_the_step(registry, at, tmp_path) -> None:
    ran, asked = _copy(registry, NAMES, tmp_path, fails=NAMES[at])
    assert ran.returncode != 0, ran
    assert "denied" in ran.stderr
    assert asked == _asked(registry, NAMES[: at + 1])


@on_unix
@pytest.mark.parametrize("registry", TARGETS)
def test_no_tag_names_is_a_failure_and_not_a_finished_copy(registry, tmp_path) -> None:
    ran, asked = _copy(registry, [], tmp_path)
    assert ran.returncode != 0, ran
    assert "no tag names" in ran.stderr
    assert asked == []


@needs_bash_and_jq
def test_the_manifest_holds_both_images_under_every_tag(tmp_path) -> None:
    steps = _jobs()["docker-merge"]["steps"]
    (step,) = [s for s in steps if _runs(s, "imagetools create")]
    # Each digest is an empty file named after it, where its own step downloads it.
    digests = {"digests-amd64": "a" * 64, "digests-arm64": "b" * 64}
    downloads = [s["with"] for s in steps if _uses(s, "actions/download-artifact")]
    assert [d["name"] for d in downloads] == [*digests]
    for download in downloads:
        inside = Path(download["path"]).relative_to(step["working-directory"])
        (tmp_path / inside).mkdir()
        (tmp_path / inside / digests[download["name"]]).touch()
    tags = [f"{GHCR}:{name}" for name in NAMES]
    path, log = _stand_in(tmp_path, "docker")

    ran = _run_step(
        step,
        _context(NAMES),
        tmp_path,
        PATH=path,
        DOCKER_METADATA_OUTPUT_JSON=json.dumps({"tags": tags}),
    )

    assert ran.returncode == 0, ran
    named = " ".join(f"-t {tag}" for tag in tags)
    images = " ".join(f"{GHCR}@sha256:{digest}" for digest in digests.values())
    asked = log.read_text(encoding="utf-8").splitlines()
    assert asked == [f"buildx imagetools create {named} {images}"]
