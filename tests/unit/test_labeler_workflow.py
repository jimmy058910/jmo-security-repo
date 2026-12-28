"""The workflow that labels pull requests by path is set up to start and to write.

It applied no label from 2026-12-03 on: it ran on `pull_request_target`, which
GitHub blocks in public repositories by default, so no job started (#1870).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
LABELER = ROOT / ".github" / "workflows" / "labeler.yml"


def _workflow() -> dict[Any, Any]:
    workflow = yaml.safe_load(LABELER.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict)
    return workflow


def test_it_runs_on_the_event_that_github_does_not_block() -> None:
    # YAML 1.1 reads the bare key `on` as the boolean true, and so does safe_load.
    assert _workflow()[True] == {
        "pull_request": {"types": ["opened", "synchronize", "reopened"]}
    }, (
        "GitHub blocks pull_request_target in public repositories by default: "
        "the run ends before its job starts, and no label is applied"
    )


def test_it_skips_a_pull_request_from_a_fork() -> None:
    # On the job, not on the step: a skipped job shows as skipped.
    assert _workflow()["jobs"]["label"].get("if") == (
        "github.event.pull_request.head.repo.full_name == github.repository"
    ), "a fork's token cannot write, so the job could apply no label there"


def test_its_token_can_write_labels_and_nothing_more() -> None:
    workflow = _workflow()
    assert workflow["permissions"] == {"contents": "read", "pull-requests": "write"}, (
        "the token must read the configuration and write the labels; "
        "`issues: write` would only let it create labels, which it must not"
    )
    assert "permissions" not in workflow["jobs"]["label"], (
        "permissions on the job would replace the workflow's"
    )
