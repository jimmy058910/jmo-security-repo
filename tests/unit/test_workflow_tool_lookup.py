"""A failed version lookup stops the release preparation, and only that (#1999).

release.yml's "Update ALL tools to latest versions" had no token for `gh`, ended its
check with `|| true`, and read anything but "UPDATE AVAILABLE" as "All tools already
up-to-date". A run in which every GitHub lookup failed went on to open the release
pull request. maintenance.yml's weekly jobs run the same script; they go on after a
failed lookup, and say so.

Each step's own script is run, as GitHub runs it, with a stand-in for `python3`.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts.dev.update_versions import EXIT_LOOKUP_FAILED

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
RELEASE = ("release.yml", "prepare-release", "Update ALL tools to latest versions")
WEEKLY_CHECK = ("maintenance.yml", "auto-update-tools", "Check for tool updates")
WEEKLY_UPDATE = (
    "maintenance.yml",
    "auto-update-tools",
    "Update tools to latest versions (filtered by bump level)",
)
VERSION_CHECK = ("maintenance.yml", "check-versions", "Check for latest versions")

CURRENT = "[ok] All tools are up to date"
OUTDATED = "[warn] trivy: 0.74.0 -> 0.75.0 (UPDATE AVAILABLE)"
FAILED = "[warn] Could not look up the latest version of 2 tool(s): syft, opa"
a_lookup_failed = pytest.mark.parametrize(
    "said", [FAILED, f"{OUTDATED}\n{FAILED}"], ids=["alone", "beside-an-update"]
)

# It notes the mode it was called with, and answers as the test says.
PYTHON3 = """\
#!/bin/sh
echo "$2" >> "$CALLS"
case "$2" in
  --check-latest) printf '%s\\n' "$CHECK_SAYS"; exit "$CHECK_CODE" ;;
  --update-all) printf '%s\\n' "$UPDATE_SAYS"; exit "$UPDATE_CODE" ;;
  --sync) exit "$SYNC_CODE" ;;
esac
"""

needs_bash = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None,
    reason="the step runs as bash -e",
)


def _jobs(workflow: Path) -> dict:
    return yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]


def _step(where: tuple[str, str, str]) -> dict:
    workflow, job, name = where
    (step,) = [
        s for s in _jobs(WORKFLOWS / workflow)[job]["steps"] if s.get("name") == name
    ]
    return step


@pytest.fixture
def run(tmp_path):
    def _run(where, check=(0, CURRENT), update=(0, ""), sync=0):
        step = _step(where)
        assert "shell" not in step, "this runs the default shell, bash -e"
        (tmp_path / "step.sh").write_bytes(step["run"].encode())
        python3 = tmp_path / "bin" / "python3"
        python3.parent.mkdir()
        python3.write_bytes(PYTHON3.encode())
        python3.chmod(0o755)
        calls, output = tmp_path / "calls", tmp_path / "output"
        calls.touch()
        output.touch()
        done = subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", str(tmp_path / "step.sh")],
            cwd=tmp_path,
            env={
                **os.environ,
                "PATH": f"{python3.parent}{os.pathsep}{os.environ['PATH']}",
                "GITHUB_OUTPUT": str(output),
                "BUMP_LEVEL": "minor",
                "CALLS": str(calls),
                "CHECK_CODE": str(check[0]),
                "CHECK_SAYS": check[1],
                "UPDATE_CODE": str(update[0]),
                "UPDATE_SAYS": update[1],
                "SYNC_CODE": str(sync),
            },
            capture_output=True,
            encoding="utf-8",
            timeout=60,
        )
        return done, calls.read_text("utf-8").split(), output.read_text("utf-8")

    return _run


# --- the release preparation ---------------------------------------------------


def test_the_release_step_has_a_token_and_swallows_nothing() -> None:
    step = _step(RELEASE)
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert not re.search(r"\|\|\s*(true|:)", step["run"])


@needs_bash
def test_nothing_to_update_is_up_to_date(run) -> None:
    done, calls, output = run(RELEASE)
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.splitlines()[-1] == "All tools already up-to-date"
    assert calls == ["--check-latest"]
    assert output == "tools_updated=false\n"


@needs_bash
def test_an_update_is_made_and_synced(run) -> None:
    done, calls, output = run(RELEASE, check=(0, OUTDATED))
    assert done.returncode == 0, done.stdout + done.stderr
    assert calls == ["--check-latest", "--update-all", "--sync"]
    assert output == "tools_updated=true\n"
    assert "up-to-date" not in done.stdout


@needs_bash
@a_lookup_failed
def test_a_failed_lookup_stops_the_release(run, said) -> None:
    done, calls, output = run(RELEASE, check=(EXIT_LOOKUP_FAILED, said))
    assert done.returncode == EXIT_LOOKUP_FAILED
    named, error = done.stdout.splitlines()[-2:]
    assert named == FAILED
    assert error.startswith("::error::No release is prepared")
    assert "up-to-date" not in done.stdout
    assert calls == ["--check-latest"]
    assert output == ""


@needs_bash
def test_a_lookup_that_fails_during_the_update_stops_it_too(run) -> None:
    """`--update-all` looks every version up again, after a check that passed."""
    done, calls, output = run(
        RELEASE, check=(0, OUTDATED), update=(EXIT_LOOKUP_FAILED, FAILED)
    )
    assert done.returncode == EXIT_LOOKUP_FAILED
    assert done.stdout.splitlines()[-1] == FAILED
    assert calls == ["--check-latest", "--update-all"]
    assert output == ""


@needs_bash
def test_a_script_that_cannot_start_stops_the_release(run) -> None:
    """Exit 2: a package it needs is missing, so it looked nothing up."""
    done, calls, output = run(RELEASE, check=(2, ""))
    assert done.returncode == 2
    assert "up-to-date" not in done.stdout
    assert calls == ["--check-latest"]
    assert output == ""


@needs_bash
def test_a_failed_sync_stops_the_release(run) -> None:
    """The new versions are in versions.yaml, and the Dockerfile may lack them."""
    done, calls, output = run(RELEASE, check=(0, OUTDATED), sync=1)
    assert done.returncode == 1
    assert calls == ["--check-latest", "--update-all", "--sync"]
    assert output == ""


# --- the weekly jobs -----------------------------------------------------------


@needs_bash
@pytest.mark.parametrize(
    "where", [WEEKLY_CHECK, WEEKLY_UPDATE, VERSION_CHECK], ids=lambda w: w[2]
)
@a_lookup_failed
def test_a_weekly_step_goes_on_and_warns(run, where, said) -> None:
    answer = (EXIT_LOOKUP_FAILED, said)
    done, calls, output = run(where, check=answer, update=answer)
    assert done.returncode == 0, done.stdout + done.stderr
    lines = done.stdout.splitlines()
    assert lines[lines.index(FAILED) + 1].startswith("::warning::Some tools were not")
    assert "up-to-date" not in done.stdout
    if where is WEEKLY_UPDATE:
        assert calls == ["--update-all", "--sync"]
    else:
        assert ("=true" in output) == (OUTDATED in said)


@needs_bash
@pytest.mark.parametrize(
    "where",
    [RELEASE, WEEKLY_CHECK, WEEKLY_UPDATE, VERSION_CHECK],
    ids=lambda w: w[2],
)
def test_any_other_failure_of_the_script_fails_the_step(run, where) -> None:
    done, _, output = run(where, check=(1, OUTDATED), update=(1, ""))
    assert done.returncode == 1
    assert output == ""


@pytest.mark.parametrize(
    "where",
    [RELEASE, WEEKLY_CHECK, WEEKLY_UPDATE, VERSION_CHECK],
    ids=lambda w: w[2],
)
def test_a_failure_of_the_step_is_not_waved_through(where) -> None:
    """The step's script cannot show this: GitHub would go on after it."""
    assert "continue-on-error" not in _step(where)


# --- the token -----------------------------------------------------------------


def test_every_step_that_looks_versions_up_can_use_gh() -> None:
    """`gh` needs GH_TOKEN in the step's `env`, or a login earlier in the job."""
    lookup = re.compile(
        r"update_versions\.py --(check-latest|check-outdated|classify|update-all)\b"
    )
    found, without = [], []
    for workflow in sorted(WORKFLOWS.glob("*.y*ml")):
        for job, spec in _jobs(workflow).items():
            logged_in = False
            for step in spec.get("steps", []):
                script = step.get("run", "")
                logged_in = logged_in or "gh auth login --with-token" in script
                if lookup.search(script):
                    where = (workflow.name, job, step["name"])
                    found.append(where)
                    if not (logged_in or "GH_TOKEN" in step.get("env", {})):
                        without.append(where)
    assert {RELEASE, WEEKLY_CHECK, WEEKLY_UPDATE, VERSION_CHECK} <= set(found)
    assert not without
