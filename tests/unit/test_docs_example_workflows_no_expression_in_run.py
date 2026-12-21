"""No `run:` script in docs/examples/*.yml contains a value that an outsider writes.

GitHub puts the value of a `${{ ... }}` expression into a script before the shell
reads it, and users copy these workflows into their own repositories. A branch name
may hold `;` and `$(...)`, so `git checkout ${{ github.head_ref }}` ran whatever
command the name of a pull request's branch held (#1958). Passed through the step's
`env:` and used as `"$HEAD_REF"`, the name stays text.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

EXAMPLES = Path(__file__).resolve().parents[2] / "docs" / "examples"
FILES = sorted(EXAMPLES.glob("*.yml"))

# The inputs actionlint 1.7.12 reports in a script (docs/checks.md, "Script injection
# by potentially untrusted inputs", and the two discussion fields its code adds), and
# the name of the base branch.
UNTRUSTED = [
    path.split(".")
    for path in (
        "github.base_ref",
        "github.head_ref",
        "github.event.issue.title",
        "github.event.issue.body",
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.label",
        "github.event.pull_request.head.repo.default_branch",
        "github.event.comment.body",
        "github.event.review.body",
        "github.event.review_comment.body",
        "github.event.discussion.title",
        "github.event.discussion.body",
        "github.event.pages.*.page_name",
        "github.event.commits.*.message",
        "github.event.commits.*.author.email",
        "github.event.commits.*.author.name",
        "github.event.head_commit.message",
        "github.event.head_commit.author.email",
        "github.event.head_commit.author.name",
    )
]

# A quoted string may hold `}}`, as in `format('{{0}}', github.head_ref)`.
_EXPRESSION = re.compile(r"\$\{\{(?:'[^']*'|[^'])*?\}\}")
_REFERENCE = re.compile(r"(?<![\w.-])github(?:\.[\w*-]+)*")


def reads_untrusted(expression: str) -> bool:
    """Whether an expression reads an untrusted input, or an object that holds one.

    `github['head_ref']`, `commits[0].message`, `github.event.*.body` and
    `toJSON(github.event)` all reach one without spelling its path out."""
    text = re.sub(r"\[\s*'([^']*)'\s*\]", r".\1", expression.lower())
    text = re.sub(r"\[\s*(?:\d+|\*)\s*\]", ".*", text)
    text = re.sub(r"'[^']*'", "''", text)
    return any(
        all(a == b or "*" in (a, b) for a, b in zip(reference.split("."), path))
        for reference in _REFERENCE.findall(text)
        for path in UNTRUSTED
    )


def run_steps(text: str) -> list[tuple[str, str]]:
    """The name and script of each `run:` step of every workflow in a YAML file.

    A workflow has a top-level `jobs` mapping, which the GitLab and Compose examples
    do not. One file may hold several, separated by `---`."""
    steps: list[tuple[str, str]] = []
    for document in yaml.safe_load_all(text):
        jobs: Any = document.get("jobs") if isinstance(document, dict) else None
        if not isinstance(jobs, dict):
            continue
        for job_id, job in jobs.items():
            for number, step in enumerate(job.get("steps", []), start=1):
                if "run" in step:
                    name = step.get("name", f"step {number}")
                    steps.append((f"{job_id} / {name}", str(step["run"])))
    return steps


def faults(text: str) -> list[str]:
    """Each untrusted expression in a `run:` script, with the step that holds it."""
    return [
        f"{name}: {expression}"
        for name, script in run_steps(text)
        for expression in _EXPRESSION.findall(script)
        if reads_untrusted(expression)
    ]


def test_the_reader_finds_the_examples_run_steps() -> None:
    """A reader that finds nothing passes the check built on it."""
    found = {path.name: run_steps(path.read_text(encoding="utf-8")) for path in FILES}

    assert len(found["github-actions-diff.yml"]) >= 8
    # Seven workflows in one file: the first alone has a single `run:` step.
    assert len(found["github-actions-docker.yml"]) >= 13
    assert found["scheduled-scan-github-actions.yml"]
    assert found["scheduled-scan-multi-target.yml"]
    assert not found["gitlab-ci-diff.yml"], "a GitLab file is not a workflow"

    scripts = dict(found["github-actions-diff.yml"])
    for step in ("Scan baseline (main branch)", "Scan current (PR branch)"):
        assert "git checkout" in scripts[f"security-diff / {step}"]


def test_no_example_puts_an_untrusted_value_into_a_script() -> None:
    found = [
        f"{path.name}: {fault}"
        for path in FILES
        for fault in faults(path.read_text(encoding="utf-8"))
    ]
    assert not found, "pass these through the step's `env:`:\n" + "\n".join(found)


def test_the_checker_reports_the_script_and_accepts_the_env_form() -> None:
    in_script = """
on: pull_request
jobs:
  scan:
    steps:
      - name: Check out
        run: |
          echo "start"
          git checkout ${{ github.head_ref }}
"""
    through_env = """
on: pull_request
jobs:
  scan:
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.head_ref }}
      - name: Check out
        env:
          HEAD_REF: ${{ github.head_ref }}
        run: git checkout "$HEAD_REF"
"""
    assert faults(in_script) == ["scan / Check out: ${{ github.head_ref }}"]
    assert run_steps(through_env) == [("scan / Check out", 'git checkout "$HEAD_REF"')]
    assert faults(through_env) == []


@pytest.mark.parametrize(
    ("expression", "untrusted"),
    [
        *((f"${{{{ {'.'.join(path)} }}}}", True) for path in UNTRUSTED),
        ("${{github.head_ref||github.ref_name}}", True),
        ("${{ GitHub.Head_Ref }}", True),
        ("${{ github['head_ref'] }}", True),
        ("${{ github.event.commits[0].message }}", True),
        ("${{ toJSON(github.event.*.body) }}", True),
        ("${{ toJSON(github.event) }}", True),
        ("${{ format('{{0}}', github.head_ref) }}", True),
        ("${{ github.sha }}", False),
        ("${{ github.event_name }}", False),
        ("${{ github.event.pull_request.number }}", False),
        ("${{ github.event.pull_request.head.sha }}", False),
        ("${{ steps.github.outputs.head_ref }}", False),
        ("${{ secrets.GITHUB_TOKEN }}", False),
        ("${{ inputs.site == 'github.head_ref' }}", False),
    ],
)
def test_which_expressions_count_as_untrusted(expression: str, untrusted: bool) -> None:
    assert _EXPRESSION.findall(f"echo {expression} done") == [expression]
    assert reads_untrusted(expression) is untrusted
