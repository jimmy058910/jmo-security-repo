"""Every sample that uploads SARIF names the permissions that the upload needs.

Users copy these samples into their own repositories.
`github/codeql-action/upload-sarif` needs `security-events: write`, and in a private
repository `actions: read` too, and a `permissions:` block takes away every permission
that it does not name. Three workflows in the guides named no permission and eight left
out `actions: read`, while the workflow that the wizard writes names all three.
This is known from GitHub's rules: nothing here runs a workflow or shows an upload.

The tests read every YAML file under docs/, and every `yaml` block of the Markdown files
at the root and under docs/. CHANGELOG.md and the dated plans under docs/superpowers/
say what was true when they were written, and are left out.
"""

from __future__ import annotations

import re
import textwrap
from collections import Counter
from collections.abc import Iterator
from functools import cache
from pathlib import Path
from typing import Any, NamedTuple

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
UPLOAD = "github/codeql-action/upload-sarif"
NEEDED = {"contents": "read", "actions": "read", "security-events": "write"}

# How many samples each file holds. One that is added fails here until someone has
# looked at it. First the whole workflows with an upload step, 13 of them.
WORKFLOWS = {
    "docs/DOCKER_README.md": 1,
    "docs/FAQ.md": 1,
    "docs/RESULTS_GUIDE.md": 1,
    "docs/SCHEDULE_GUIDE.md": 1,
    "docs/USER_GUIDE.md": 3,
    "docs/examples/github-actions-diff.yml": 1,
    "docs/examples/github-actions-docker.yml": 1,
    "docs/examples/scheduled-scan-github-actions.yml": 1,
    "docs/examples/scheduled-scan-multi-target.yml": 1,
    "docs/examples/wizard-examples.md": 2,
}
# The samples that show only the steps, 4 of them.
FRAGMENTS = {
    "README.md": 1,
    "docs/RESULTS_GUIDE.md": 2,
    "docs/RESULTS_QUICK_REFERENCE.md": 1,
}
# The `permissions:` blocks with `security-events: write` that stand alone.
BLOCKS = {"docs/RESULTS_GUIDE.md": 1, "docs/examples/diff-workflows.md": 1}

# The one fragment, by the name of its step, whose permissions stand in the next block
# of the guide ("Required permissions") and not in a comment.
SAID_BELOW = ("docs/RESULTS_GUIDE.md", "Upload SARIF to GitHub")

_YAML_BLOCK = re.compile(r"(?ms)^( *)(`{3,})ya?ml\b[^\n]*\n(.*?)^\1\2")


class Sample(NamedTuple):
    rel: str
    line: int  # the first line of the YAML text that holds the document
    text: str
    document: Any


def samples_in(rel: str, text: str) -> Iterator[Sample]:
    """Each YAML document of a file, in the file's order.

    A text that does not parse is passed over only if it has nothing to do with an
    upload: a sample that nobody can read must not count as a right one."""
    texts = [(1, text)]
    if rel.endswith(".md"):
        texts = [
            (text.count("\n", 0, block.start(3)) + 1, textwrap.dedent(block[3]))
            for block in _YAML_BLOCK.finditer(text)
        ]
    for first, source in texts:
        try:
            documents = list(yaml.safe_load_all(source))
        except yaml.YAMLError as error:
            for number, line in enumerate(source.split("\n"), start=first):
                if "upload-sarif" in line or "security-events" in line:
                    pytest.fail(f"{rel}:{number}: this YAML does not parse: {error}")
            continue
        yield from (Sample(rel, first, source, document) for document in documents)


@cache
def guides() -> dict[str, str]:
    paths = [*REPO_ROOT.glob("*.md"), *(REPO_ROOT / "docs").rglob("*")]
    names = {path.relative_to(REPO_ROOT).as_posix(): path for path in paths}
    return {
        rel: path.read_text(encoding="utf-8")
        for rel, path in sorted(names.items())
        if path.suffix in {".md", ".yml", ".yaml"}
        and not rel.startswith(("CHANGELOG.md", "docs/superpowers/"))
    }


@cache
def samples() -> list[Sample]:
    return [s for rel, text in guides().items() for s in samples_in(rel, text)]


def mappings(node: Any) -> Iterator[dict[Any, Any]]:
    """Every mapping in a parsed document, at any depth."""
    if isinstance(node, dict):
        yield node
        node = list(node.values())
    if isinstance(node, list):
        for child in node:
            yield from mappings(child)


def upload_steps(node: Any) -> list[dict[Any, Any]]:
    return [m for m in mappings(node) if str(m.get("uses")).startswith(UPLOAD)]


def uploading(*, whole: bool) -> list[Sample]:
    """The samples with an upload step: the whole workflows, or the fragments."""
    return [
        sample
        for sample in samples()
        if upload_steps(sample.document)
        and (isinstance(sample.document, dict) and "jobs" in sample.document) is whole
    ]


def upload_blocks() -> list[tuple[Sample, dict[Any, Any], bool]]:
    """Each `permissions:` mapping with `security-events: write`, and if it is alone."""
    return [
        (sample, block, list(sample.document) == ["permissions"])
        for sample in samples()
        for mapping in mappings(sample.document)
        if isinstance(block := mapping.get("permissions"), dict)
        and block.get("security-events") == "write"
    ]


def lacking(permissions: Any) -> list[str]:
    """Which of the three a `permissions:` value does not name; all, if it is none."""
    named = permissions if isinstance(permissions, dict) else {}
    return [f"{k}: {v}" for k, v in NEEDED.items() if named.get(k) != v]


def job_faults(workflow: dict[Any, Any]) -> list[str]:
    """Each job with an upload step that is not given all three permissions.

    A job's own block replaces the workflow's; the two are not added together."""
    return [
        f"job {name} lacks {missing}"
        for name, job in workflow["jobs"].items()
        if upload_steps(job)
        and (missing := lacking(job.get("permissions", workflow.get("permissions"))))
    ]


def test_the_reader_finds_the_samples() -> None:
    """A reader that finds nothing passes every check built on it."""
    assert Counter(s.rel for s in uploading(whole=True)) == WORKFLOWS
    assert Counter(s.rel for s in uploading(whole=False)) == FRAGMENTS
    assert Counter(s.rel for s, _, alone in upload_blocks() if alone) == BLOCKS

    # A sample in a block that is not marked `yaml` is in the text and was not read.
    written = Counter({rel: t.count(f"uses: {UPLOAD}") for rel, t in guides().items()})
    read = Counter(s.rel for s in samples() for _ in upload_steps(s.document))
    assert +written == read


def test_each_workflow_gives_the_uploading_job_its_permissions() -> None:
    faults = [
        f"{sample.rel}:{sample.line}: {fault}"
        for sample in uploading(whole=True)
        for fault in job_faults(sample.document)
    ]
    assert not faults, "\n".join(faults)


def test_each_block_with_security_events_names_the_other_two() -> None:
    """Also where the block stands alone: a reader pastes it over the one they have."""
    faults = [
        f"{sample.rel}:{sample.line}: lacks {missing}"
        for sample, block, _ in upload_blocks()
        if (missing := lacking(block))
    ]
    assert not faults, "\n".join(faults)


def test_each_fragment_says_what_its_job_needs() -> None:
    """A fragment has no `permissions:` of its own, so a comment in it names them."""
    silent = [
        sample
        for sample in uploading(whole=False)
        if not any(
            line.lstrip().startswith("#")
            and all(f"{key}: {value}" in line for key, value in NEEDED.items())
            for line in sample.text.split("\n")
        )
    ]
    names = [(s.rel, upload_steps(s.document)[0].get("name")) for s in silent]
    assert names == [SAID_BELOW], [f"{s.rel}:{s.line}" for s in silent]

    below = samples()[samples().index(silent[0]) + 1]
    assert below.rel == SAID_BELOW[0]
    assert not lacking(below.document.get("permissions")), f"{below.rel}:{below.line}"


def test_a_text_that_does_not_parse_is_passed_over_only_without_an_upload() -> None:
    guide = "# Guide\n\n```yaml\na: b: c\n# {}\n```\n"
    assert list(samples_in("guide.md", guide.format("nothing"))) == []
    with pytest.raises(pytest.fail.Exception, match=r"^guide\.md:5: "):
        list(samples_in("guide.md", guide.format("security-events: write")))


def test_a_jobs_own_block_replaces_the_workflows() -> None:
    def right(of_the_workflow: Any, **of_the_job: Any) -> bool:
        job = {"steps": [{"uses": f"{UPLOAD}@v4"}], **of_the_job}
        return not job_faults({"permissions": of_the_workflow, "jobs": {"scan": job}})

    assert right(NEEDED)
    assert right({}, permissions=NEEDED)
    assert not right(NEEDED, permissions={"contents": "read"})
    assert not right({**NEEDED, "security-events": "read"})
