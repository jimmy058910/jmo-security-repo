"""The `phase-audit` job fails only a pull request that changes the plan or its script.

`phase_audit.py verify` asks GitHub for the issues, so one that anyone filed turned the
job red on every open pull request. A pull request that changes neither file now gets a
warning on a green job.

Nothing here can run the workflow: the condition of each step is evaluated for each kind
of run, and the warning step's own script is run in bash with a stand-in for `python`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts.dev.phase_audit import DEFAULT_PLAN
from tests.unit.test_require_acceptance import _truthy, evaluate

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
SCRIPT = "scripts/dev/phase_audit.py"
STRICT = [f"python {SCRIPT} derive", f"python {SCRIPT} verify"]

# It notes its arguments, writes an error to stderr, and exits as the test says.
PYTHON = """\
#!/bin/sh
echo "$*" >> "$CALLS"
echo "::error::from $2" >&2
case "$2" in
  derive) exit "$DERIVE_CODE" ;;
  verify) exit "$VERIFY_CODE" ;;
esac
"""

needs_bash = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None,
    reason="the step runs as bash -e",
)


def _job() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["phase-audit"]


def _runs(step: dict, event: str, answer: str | None) -> bool:
    """Whether GitHub runs this step, when every step before it succeeded."""
    condition = step.get("if", "true").strip()
    if condition.startswith("${{") and condition.endswith("}}"):
        condition = condition[3:-2]
    context = {
        "github.event_name": event,
        "steps.changes.outputs.phase_audit": answer,
    }
    return _truthy(evaluate(condition, context))


def test_the_filter_names_the_plan_and_the_script() -> None:
    """A move of DEFAULT_PLAN to another plan fails here until the workflow follows."""
    checkout, changes = _job()["steps"][:2]
    assert checkout["uses"].startswith("actions/checkout@")
    assert changes["uses"].startswith("dorny/paths-filter@")
    assert changes["id"] == "changes", "the conditions read steps.changes"
    assert list(changes["with"]) == ["filters"]
    assert yaml.safe_load(changes["with"]["filters"]) == {
        "phase_audit": [DEFAULT_PLAN.relative_to(ROOT).as_posix(), SCRIPT]
    }


@pytest.mark.parametrize(
    ("event", "answer", "strict"),
    [
        pytest.param("pull_request", "true", True, id="pr-changes-a-file"),
        pytest.param("pull_request", "false", False, id="pr-changes-neither"),
        pytest.param("pull_request", None, True, id="pr-with-no-answer"),
        pytest.param("workflow_dispatch", None, True, id="manual"),
    ],
)
def test_which_steps_run(event, answer, strict) -> None:
    steps = _job()["steps"]
    ran = [step for step in steps if _runs(step, event, answer)]
    commands = [step["run"] for step in ran if "run" in step]
    assert commands == (STRICT if strict else [steps[-1]["run"]])
    assert (steps[1] in ran) == (event == "pull_request")


def test_no_failure_is_swallowed() -> None:
    job = _job()
    assert "continue-on-error" not in job
    assert [s["name"] for s in job["steps"] if "continue-on-error" in s] == []


def test_each_step_that_asks_github_has_a_token() -> None:
    """Without one `verify` fails for that alone, and the warning says nothing."""
    asks = [step for step in _job()["steps"] if "verify" in step.get("run", "")]
    assert len(asks) == 2
    for step in asks:
        assert step["env"] == {"GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}"}


# --- the warning step's script --------------------------------------------------


def _as_the_runner_reads(output: str) -> tuple[list[str], list[str], list[str]]:
    """The markers, the lines read for commands, and the lines kept as text."""
    markers: list[str] = []
    read: list[str] = []
    text: list[str] = []
    stopped = False
    for line in output.splitlines():
        if stopped and line == f"::{markers[-1]}::":
            stopped = False
        elif stopped:
            text.append(line)
        elif line.startswith("::stop-commands::"):
            markers.append(line.removeprefix("::stop-commands::"))
            stopped = True
        else:
            read.append(line)
    assert not stopped, f"commands are still off at the end:\n{output}"
    return markers, read, text


@needs_bash
@pytest.mark.parametrize("verify", [0, 1], ids=["verify-passes", "verify-fails"])
@pytest.mark.parametrize("derive", [0, 2], ids=["derive-passes", "derive-fails"])
def test_the_warning_step_runs_both_and_only_warns(tmp_path, derive, verify) -> None:
    step = _job()["steps"][-1]
    assert "shell" not in step, "this runs the default shell, bash -e"
    (tmp_path / "step.sh").write_bytes(step["run"].encode())
    python = tmp_path / "bin" / "python"
    python.parent.mkdir()
    python.write_bytes(PYTHON.encode())
    python.chmod(0o755)
    calls = tmp_path / "calls"
    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", str(tmp_path / "step.sh")],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": f"{python.parent}{os.pathsep}{os.environ['PATH']}",
            "CALLS": str(calls),
            "DERIVE_CODE": str(derive),
            "VERIFY_CODE": str(verify),
        },
        capture_output=True,
        encoding="utf-8",
        timeout=60,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert calls.read_text("utf-8").splitlines() == [
        f"{SCRIPT} derive",
        f"{SCRIPT} verify",
    ]

    # The runner reads the two streams separately, so all of it must be in one.
    assert done.stderr == ""
    markers, read, text = _as_the_runner_reads(done.stdout)
    assert text == ["::error::from derive", "::error::from verify"]
    assert [line.split(". ")[0] for line in read] == [
        f"::warning title=phase-audit::phase_audit.py {command} exited {code}"
        for command, code in (("derive", derive), ("verify", verify))
        if code
    ]

    assert len(set(markers)) == 2, f"a marker is used twice: {markers}"
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert not [marker for marker in markers if marker in workflow]
