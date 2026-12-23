"""A pull request runs the suite on Windows once, in groups, behind one check (#1902).

It used to run twice: in test-sharded's advisory `windows-2022` entry, and in
the job `Windows native console encoding`, which the ruleset of `main` requires.
Now the entry runs on a push only, and the required run is three jobs: the
collection floors, the groups, and a job that keeps the required name and
reports on the other two.

Each assertion here stands for a way that arrangement fails without a red check:
a required job that is skipped counts as passed, `continue-on-error` and
`PYTHONUTF8` make the run decorative, and a wrong `--group` or `--splits`
leaves tests that no group runs.

The structure is read from ci.yml. The steps whose exit code decides something
are run from it, as GitHub runs them.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

FLOORS = "windows-native-collect"
GROUPS = "windows-native-shard"
# The ruleset of `main` requires a check of exactly this name.
REQUIRED_NAME = "Windows native console encoding"

MARKERS = "not smoke and not requires_tools and not docker and not slow"
# The command of the one unsplit run this replaced.
UNSPLIT = [
    *("python", "-m", "pytest", "-q", "--disable-warnings", "--timeout=60"),
    *("-p", "no:xdist", "-p", "no:rerunfailures", "-m", MARKERS),
]

needs_bash = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None,
    reason="the step runs as bash -eo pipefail",
)


def _workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _jobs() -> dict[str, dict]:
    return _workflow()["jobs"]


def _required() -> dict:
    (job,) = [j for j in _jobs().values() if j.get("name") == REQUIRED_NAME]
    return job


def _bash(script: str, tmp_path: Path, env: dict[str, str]) -> tuple[int, str]:
    """Run a step's script as GitHub does under `shell: bash`."""
    file = tmp_path / "step.sh"
    file.write_bytes(script.encode())
    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(file)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return done.returncode, done.stdout + done.stderr


# ---------------------------------------------------------------------------
# The three jobs
# ---------------------------------------------------------------------------


def test_the_required_check_waits_for_both_jobs_and_is_never_skipped() -> None:
    job = _required()
    assert set(job["needs"]) == {FLOORS, GROUPS}
    # Without always() a failed group leaves this job skipped, and GitHub counts
    # a skipped required check as passed.
    assert job["if"] in ("always()", "${{ always() }}")


def test_nothing_makes_the_native_run_decorative() -> None:
    workflow = _workflow()
    jobs = workflow["jobs"]
    for name, job in [
        (FLOORS, jobs[FLOORS]),
        (GROUPS, jobs[GROUPS]),
        (REQUIRED_NAME, _required()),
        ("the workflow's env", workflow.get("env")),
    ]:
        for word in ("continue-on-error", "PYTHONUTF8"):
            assert word not in json.dumps(job), f"{word} in {name}"


def test_both_windows_jobs_run_on_windows_and_report_their_codec() -> None:
    for job in (_jobs()[FLOORS], _jobs()[GROUPS]):
        assert job["runs-on"] == "windows-2022"
        assert any("sys.flags.utf8_mode" in s.get("run", "") for s in job["steps"])


def test_the_groups_run_the_unsplit_command_divided_by_the_matrix() -> None:
    job = _jobs()[GROUPS]
    assert job["strategy"]["fail-fast"] is False
    shards = job["strategy"]["matrix"]["shard"]
    assert shards == list(range(1, len(shards) + 1))

    (script,) = [s["run"] for s in job["steps"] if "pytest" in s.get("run", "")]
    # `${{ matrix.shard }}` as one word, so shlex keeps an expression whole.
    script = re.sub(r"\$\{\{\s*(\S+)\s*\}\}", r"${{\1}}", script)
    words = shlex.split(script.replace("\\\n", " "))
    options = {}
    for flag in ("--splits", "--group", "--splitting-algorithm"):
        at = words.index(flag)
        options[flag] = words[at + 1]
        del words[at : at + 2]

    # Exact, so that neither a lost flag nor an added `|| true` passes.
    assert words == UNSPLIT
    assert options["--splitting-algorithm"] == "least_duration"
    assert options["--group"] == "${{matrix.shard}}"
    splits = options["--splits"]
    # strategy.job-total is GitHub's count of the matrix's jobs.
    total = len(shards) if splits == "${{strategy.job-total}}" else int(splits)
    assert total == len(shards), "a group with no job leaves its tests unrun"


def test_the_floors_are_counted_once_and_with_the_groups_filter() -> None:
    counting = [
        (job_id, step["name"])
        for job_id, job in _jobs().items()
        for step in job.get("steps", [])
        if "--collect-only" in step.get("run", "")
    ]
    assert counting == [
        (FLOORS, "Assert the suite still collects"),
        (FLOORS, "Assert the optional-dependency packages still collect"),
    ]
    scripts = [
        s["run"] for s in _jobs()[FLOORS]["steps"] if "pytest" in s.get("run", "")
    ]
    assert len(scripts) == 2, "the floors job runs no test"
    # A floor counted with another filter says nothing about what the groups run.
    assert all(f'-m "{MARKERS}"' in script for script in scripts)


def test_the_advisory_windows_shard_runs_on_a_push_only() -> None:
    include = _jobs()["test-sharded"]["strategy"]["matrix"]["include"]
    lists = re.fullmatch(
        r"\$\{\{ fromJSON\(github\.event_name == 'pull_request'"
        r" && '(\[.*?\])' \|\| '(\[.*?\])'\) \}\}",
        include.strip(),
    )
    assert lists, include
    pull_request, push = (
        [entry["os"] for entry in json.loads(text)] for text in lists.groups()
    )
    assert "windows-2022" not in pull_request
    assert "windows-2022" in push


# ---------------------------------------------------------------------------
# The required check's own script
# ---------------------------------------------------------------------------

BAD = ["failure", "cancelled", "skipped", "", None]  # None: the variable is not set


@needs_bash
@pytest.mark.parametrize(
    ("floors", "groups", "passes"),
    [("success", "success", True), (None, None, False)]
    + [(bad, "success", False) for bad in BAD]
    + [("success", bad, False) for bad in BAD],
)
def test_the_required_check_passes_on_two_successes_only(
    tmp_path: Path, floors: str | None, groups: str | None, passes: bool
) -> None:
    (step,) = _required()["steps"]
    assert step["shell"] == "bash"
    assert step["env"] == {
        "FLOORS_RESULT": "${{ needs.windows-native-collect.result }}",
        "GROUPS_RESULT": "${{ needs.windows-native-shard.result }}",
    }
    results = {"FLOORS_RESULT": floors, "GROUPS_RESULT": groups}
    env = {k: v for k, v in os.environ.items() if k not in results}
    env.update({k: v for k, v in results.items() if v is not None})

    code, output = _bash(step["run"], tmp_path, env)

    assert (code == 0) is passes, output
    assert ("::error::" in output) is not passes, output
    lines = output.splitlines()
    assert lines[0].endswith(f": {floors or '(empty)'}"), output
    assert lines[1].endswith(f": {groups or '(empty)'}"), output


# ---------------------------------------------------------------------------
# The global floor's own script (#1903)
# ---------------------------------------------------------------------------


def _global_floor() -> tuple[str, int]:
    (script,) = [
        s["run"]
        for s in _jobs()[FLOORS]["steps"]
        if s["name"] == "Assert the suite still collects"
    ]
    (floor,) = re.findall(r"^floor=(\d+)$", script, re.MULTILINE)
    return script, int(floor)


def _count(tmp_path: Path, script: str, collected: int | None) -> tuple[int, str]:
    """Run the step with a `python` that reports this count, or prints nothing."""
    stand_in = tmp_path / "bin" / "python"
    stand_in.parent.mkdir()
    line = ""
    if collected is not None:
        line = f"{collected}/{collected + 700} tests collected (700 deselected)"
    stand_in.write_bytes(f"#!/bin/sh\necho '{line}'\n".encode())
    stand_in.chmod(0o755)
    path = os.pathsep.join([str(stand_in.parent), os.environ["PATH"]])
    return _bash(script, tmp_path, {**os.environ, "PATH": path})


def test_the_global_floor_is_a_full_hundred() -> None:
    _, floor = _global_floor()
    assert floor > 0 and floor % 100 == 0, floor


@needs_bash
@pytest.mark.parametrize(
    ("percent_above", "extra", "code", "notices"),
    [(0, -1, 1, 0), (0, 0, 0, 0), (5, 0, 0, 0), (5, 1, 0, 1)],
)
def test_the_global_floor_fails_below_and_says_when_it_is_stale(
    tmp_path: Path, percent_above: int, extra: int, code: int, notices: int
) -> None:
    """The old floor came to stand 7,700 below the count with nobody told."""
    script, floor = _global_floor()
    # A whole number: the floor is a full hundred.
    collected = floor * (100 + percent_above) // 100 + extra
    exit_code, output = _count(tmp_path, script, collected)
    assert exit_code == code, output
    assert f"collected: {collected} (floor: {floor})" in output
    assert output.count("::notice::") == notices, output
    assert output.count("::error::") == (1 if code else 0), output


@needs_bash
def test_a_collection_that_reports_no_count_fails(tmp_path: Path) -> None:
    script, _ = _global_floor()
    exit_code, output = _count(tmp_path, script, None)
    assert exit_code != 0, output
