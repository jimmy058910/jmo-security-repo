"""What .github/workflows/acceptance.yml must keep. Its header says why.

The file is read as data. These tests run in a checkout, which has it.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
import yaml
from conftest import ACCEPTANCE
from jmo_gate import scorecard

PATH = ACCEPTANCE.parent / ".github" / "workflows" / "acceptance.yml"
# A pull request that is not into `main`.
LENIENT = "github.event_name == 'pull_request' && github.base_ref != 'main' &&"


@pytest.fixture(scope="module")
def workflow() -> dict[Any, Any]:
    return yaml.safe_load(PATH.read_text(encoding="utf-8"))


def steps(workflow: dict[Any, Any]) -> list[dict[str, Any]]:
    return [step for job in workflow["jobs"].values() for step in job["steps"]]


def test_it_runs_on_the_three_triggers_and_can_only_read(
    workflow: dict[Any, Any],
) -> None:
    # YAML 1.1 reads the key `on` as true.
    assert workflow[True] == {
        "pull_request": None,
        "push": {"branches": ["main", "dev"]},
        "workflow_dispatch": None,
    }
    assert workflow["permissions"] == {"contents": "read"}
    assert not any("permissions" in job for job in workflow["jobs"].values())
    assert "secrets." not in PATH.read_text(encoding="utf-8")


def test_no_job_can_be_skipped_or_pass_over_a_failure(
    workflow: dict[Any, Any],
) -> None:
    """A required check that is skipped counts as passed."""
    for job in workflow["jobs"].values():
        assert not {"if", "needs", "continue-on-error"} & set(job)
    guarded = [step for step in steps(workflow) if "if" in step]
    assert [step["if"] for step in guarded] == ["${{ !cancelled() }}"]
    assert guarded[0]["uses"].startswith("actions/upload-artifact@")
    assert not any("continue-on-error" in step for step in steps(workflow))


def test_the_rule_in_a_jobs_name_is_the_one_it_applies(
    workflow: dict[Any, Any],
) -> None:
    job = workflow["jobs"]["rows"]
    (decides,) = [step for step in job["steps"] if "ci_check.py" in step.get("run", "")]
    assert job["name"] == (
        f"acceptance-${{{{ {LENIENT} 'pr' || 'release' }}}}${{{{ matrix.suffix }}}}"
    )
    assert decides["env"]["MODE"] == f"${{{{ {LENIENT} 'pr' || 'release' }}}}"
    assert decides["env"]["BASE"] == (
        f"${{{{ {LENIENT} github.event.pull_request.base.sha || '' }}}}"
    )


def test_only_a_pull_requests_runs_are_cancelled(workflow: dict[Any, Any]) -> None:
    group = workflow["concurrency"]["group"]
    assert "github.event_name" in group and "|| github.sha" in group
    cancels = workflow["concurrency"]["cancel-in-progress"]
    assert cancels == "${{ github.event_name == 'pull_request' }}"


def test_each_action_is_pinned_to_a_commit_and_names_its_version() -> None:
    uses = re.findall(r"uses: *(\S.*)", PATH.read_text(encoding="utf-8"))
    assert len(uses) >= 5
    for use in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}  # v\d+\.\d+\.\d+", use), use


def test_the_checkout_keeps_no_token(workflow: dict[Any, Any]) -> None:
    found = [s for s in steps(workflow) if s.get("uses", "").startswith("actions/ch")]
    assert len(found) == 2
    assert all(step["with"]["persist-credentials"] is False for step in found)


def test_there_is_a_job_for_each_row_and_the_local_rows_need_no_runner(
    workflow: dict[Any, Any],
) -> None:
    """So a new row that needs a runner cannot be left out of CI."""
    entries = workflow["jobs"]["rows"]["strategy"]["matrix"]["include"]
    rows = scorecard.load_rows()
    for_runners = {row.id: row.where for row in rows if row.where != "local"}
    jobs = [
        (row_id, entry["kind"])
        for entry in entries
        for row_id in filter(None, entry["rows"].split(","))
    ]
    assert dict(jobs) == for_runners and len(jobs) == len(for_runners)
    (local,) = [entry for entry in entries if not entry["rows"]]
    assert local["kind"] == local["suffix"] == ""
    for entry in entries:
        assert entry["suffix"] == ("" if entry is local else f"-{entry['id']}")
        # A job's name is the first of its rows, so a new row changes no name.
        first = entry["rows"].partition(",")[0].lower()
        assert first == ("" if entry is local else entry["id"])
        # Windows is the one kind that needs a host of its own.
        assert (entry["kind"] == "windows") == entry["os"].startswith("windows")
