"""The release steps in the documents follow the rules that the workflows enforce.

The maintainer follows docs/RELEASE.md, and the release part of CONTRIBUTING.md, by hand
on the day of a release. Nobody runs them before that day, so a wrong step shows only
then. They used to merge a pull request into `main`, which only ever fast-forwards to
`dev`, and to push the tag before the four acceptance checks that `release.yml` asks for.

So these tests read the steps from the two documents, and hold each against its source:
the release workflow, `require_acceptance.py`, `verify_badges.sh` and the changelog. They
start no program.

A passage is what stands under a heading, down to the next heading of the same or a
higher level. A git command is read from a line that starts with `git`, or from an inline
code span that does, and it is taken apart at `&&`. One that is written in another way,
such as after another program on its line, is not seen.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

from scripts.dev.require_acceptance import REQUIRED

REPO_ROOT = Path(__file__).resolve().parents[2]
GUIDE = "docs/RELEASE.md"
CONTRIBUTING = "CONTRIBUTING.md"
RELEASE_WORKFLOW = ".github/workflows/release.yml"

PLAYBOOK = (GUIDE, "The release, end-to-end (both methods)")
GOTCHAS = (GUIDE, "Release gotchas (hard-won, v1.0.6 manual cycle)")
METHOD_1 = (GUIDE, "Method 1: Automated Release (Recommended)")
STEP_BY_STEP = (GUIDE, "Step-by-Step Release Process")
RELEASE_PROCESS = (CONTRIBUTING, "Release Process")
RELEASING = (CONTRIBUTING, "Releasing (PyPI)")
PASSAGES = (
    PLAYBOOK,
    GOTCHAS,
    METHOD_1,
    STEP_BY_STEP,
    RELEASE_PROCESS,
    RELEASING,
)

# What a release may push to origin, each by its name.
MAY_PUSH = {
    "main": re.compile(r"origin/dev:main"),
    "tag": re.compile(r"v(?:X\.Y\.Z|\d+\.\d+\.\d+)"),
    "branch": re.compile(r"release-prep/\S+"),
}

_FENCE = re.compile(r" *(`{3,}(?=[^`]*$)|~{3,})(.*)")
_HEADING = re.compile(r"(#{1,6}) +(.+?) *$")
# A code span, which may run over a line break but not over an empty line.
_SPAN = re.compile(r"(?<!`)(`+)(?!`)((?:(?!\n\s*\n).)+?)(?<!`)\1(?!`)", re.DOTALL)
_SENTENCE_END = re.compile(r"[.;](?=[\s*_`)\"']|$)")
_MERGE_INTO_MAIN = re.compile(r"\bmerg.*\b(?:in)?to [*`]*main\b", re.IGNORECASE)


# --- The reader ---------------------------------------------------------------


def _text(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def _lines(text: str) -> Iterator[tuple[int, str, bool]]:
    """Each line with its offset, and whether it belongs to a fenced block.

    A fence may be indented by any number of spaces, as in a list item.
    """
    offset, opener = 0, ""
    for line in text.splitlines(keepends=True):
        fence = _FENCE.match(line)
        yield offset, line, bool(opener or fence)
        if fence and not opener:
            opener = fence[1]
        elif fence and fence[1].startswith(opener) and not fence[2].strip():
            opener = ""
        offset += len(line)


def _passage(document: str, title: str) -> str:
    text = _text(document)
    begin, end, own_level = None, len(text), 0
    for offset, line, fenced in _lines(text):
        heading = None if fenced else _HEADING.match(line)
        if heading is None:
            continue
        level = len(heading[1])
        if begin is None and heading[2] == title:
            begin, own_level = offset + len(line), level
        elif begin is not None and level <= own_level:
            end = offset
            break
    assert begin is not None, f"{document} has no heading {title!r}"
    return text[begin:end]


def _steps(passage: str) -> list[str]:
    """The items of the passage's numbered list, each with all that belongs to it."""
    return re.split(r"^(?=\d+\. )", passage, flags=re.MULTILINE)[1:]


def _git_commands(passage: str) -> list[tuple[int, list[str]]]:
    """Each git command in reading order: the offset of its line or span, its words."""
    sources, prose = [], ""
    for offset, line, fenced in _lines(passage):
        sources.append((offset, line))
        prose += "\n" * len(line) if fenced else line  # the offsets stay
    sources += [(span.start(), span[2]) for span in _SPAN.finditer(prose)]
    return [
        (offset, words)
        for offset, source in sorted(sources)
        if source.split()[:1] == ["git"]
        for part in source.split("&&")
        if (words := part.partition(" #")[0].split())[:1] == ["git"]
    ]


def _pushes(passage: str) -> list[tuple[int, str, str]]:
    """Each `git push`: its offset, the command, and which of MAY_PUSH it pushes."""
    found = []
    for offset, words in _git_commands(passage):
        if words[1:2] != ["push"]:
            continue
        what = ""
        if len(words) == 4 and words[2] == "origin":
            fits = (k for k, name in MAY_PUSH.items() if name.fullmatch(words[3]))
            what = next(fits, "")
        found.append((offset, " ".join(words), what))
    return found


def _release_workflow() -> dict:
    return yaml.safe_load(_text(RELEASE_WORKFLOW))


# --- What is pushed, and in what order ----------------------------------------


@pytest.mark.parametrize(("document", "title"), PASSAGES)
def test_every_push_names_one_thing_a_release_may_push(document: str, title: str):
    """`--tags` pushes every local tag, and a forced push onto `dev` rewrites it."""
    pushes = _pushes(_passage(document, title))
    wrong = [command for _, command, what in pushes if not what]
    assert not wrong, (
        f"{document}, {title!r}: a release pushes origin/dev:main, one version tag or a "
        f"release-prep/ branch, each by its name, and to origin: {wrong}"
    )


@pytest.mark.parametrize(("document", "title"), PASSAGES)
def test_no_step_merges_into_main(document: str, title: str):
    """`main` only fast-forwards to `dev`: a merge makes a commit that `dev` lacks."""
    passage = _passage(document, title)
    merges = [
        " ".join(words)
        for _, words in _git_commands(passage)
        if words[1:2] == ["merge"]
    ]
    merges += [
        sentence.strip()
        for sentence in _SENTENCE_END.split(" ".join(passage.split()))
        if _MERGE_INTO_MAIN.search(sentence)
    ]
    assert not merges, f"{document}, {title!r} merges into main: {merges}"


def _names_check(text: str, check: str) -> bool:
    """Whether the text names the check, in full or by its suffix (`-j03`)."""
    stem = min(REQUIRED, key=len)
    suffix = check.removeprefix(stem)
    assert not suffix or check.startswith(f"{stem}-"), f"{check} is no {stem}-..."
    name = f"(?:{stem})?{suffix}" if suffix else stem
    return re.search(rf"(?<![\w-]){name}(?![\w-])", text) is not None


@pytest.mark.parametrize(
    ("document", "title"), (PLAYBOOK, STEP_BY_STEP, RELEASE_PROCESS)
)
def test_the_tag_waits_for_the_checks_of_the_fast_forwarded_main(
    document: str, title: str
):
    """`pre-release-check` refuses a tag on which one of the four is not green."""
    passage = _passage(document, title)
    pushes = [push for push in _pushes(passage) if push[2] in ("main", "tag")]
    assert [what for _, _, what in pushes] == ["main", "tag"], (
        f"{document}, {title!r}: one fast-forward of main, then one push of the tag"
    )
    if (document, title) == PLAYBOOK:
        (condition,) = (
            step
            for step in _steps(passage)
            if any(what == "tag" for _, _, what in _pushes(step))
        )
    else:
        condition = passage[pushes[0][0] : pushes[1][0]]
    unnamed = [check for check in REQUIRED if not _names_check(condition, check)]
    assert not unnamed, (
        f"{document}, {title!r}: the tag's step does not name {unnamed}, "
        "without which release.yml publishes nothing"
    )


# --- What the steps name ------------------------------------------------------


def test_the_release_workflow_is_named_as_it_is():
    """A maintainer looks for this name in the list of workflows on GitHub."""
    in_steps = re.findall(r"`([^`]+)` workflow\b", _passage(*STEP_BY_STEP))
    after_arrow = re.findall(r"GitHub Actions → \*\*([^*]+)\*\*", _text(GUIDE))
    assert in_steps, "the step-by-step names no workflow"
    assert after_arrow, f"{GUIDE} names no workflow after 'GitHub Actions →'"
    assert {*in_steps, *after_arrow} == {_release_workflow()["name"]}


def test_the_changelog_sample_has_the_form_of_the_changelog():
    """The release notes are read from the section with the version's heading."""

    def shape(heading: str) -> str:
        return re.sub(r"\d+", "N", heading.strip())

    newest = next(
        line
        for _, line, fenced in _lines(_text("CHANGELOG.md"))
        if not fenced and re.match(r"## .*\d", line)
    )
    samples = [
        shape(line)
        for line in _passage(*STEP_BY_STEP).splitlines()
        if line.lstrip().startswith("## ")
    ]
    assert samples == [shape(newest)]


def _image_tags(version: str) -> list[str]:
    """The tags that release.yml gives the image of a release, and not of a dry run."""
    (step,) = (
        step
        for job in _release_workflow()["jobs"].values()
        for step in job.get("steps", [])
        if "docker/metadata-action" in step.get("uses", "")
    )
    major, minor, _ = version.split(".")
    tags = []
    for line in map(str.strip, step["with"]["tags"].splitlines()):
        if not line or line.startswith("#"):
            continue
        rule = re.fullmatch(
            r"type=(?:semver,pattern|raw,value)=(.+?),enable=(.+)", line
        )
        assert rule, f"{RELEASE_WORKFLOW} has a tag rule of another form: {line}"
        if rule[2] == "${{ inputs.dry_run == true }}":
            continue
        tags.append(
            rule[1]
            .replace("{{version}}", version)
            .replace("{{major}}", major)
            .replace("{{minor}}", minor)
        )
    return tags


def test_the_release_day_check_lists_every_image_tag():
    """A tag that the list leaves out can be missing without anybody noticing."""
    first = _steps(_passage(GUIDE, "v2.0.0 release-day steps"))[0]
    listed = [span[2] for span in _SPAN.finditer(first) if span[2].startswith(":")]
    assert sorted(listed) == sorted(f":{tag}" for tag in _image_tags("2.0.0"))


def test_the_badge_gotcha_lists_the_prefixes_of_the_script():
    (in_script,) = re.findall(
        r"=~ \^\(([a-z|-]+)\)/", _text("scripts/dev/verify_badges.sh")
    )
    (in_guide,) = re.findall(
        r"`([a-z-]+(?:\|[a-z-]+)+)`", _steps(_passage(*GOTCHAS))[0]
    )
    assert in_guide.split("|") == in_script.split("|")


def test_method_1_moves_its_pull_request_to_dev_before_the_merge():
    """`prepare-release` opens its pull request into `main`, where none is merged."""
    (script,) = (
        step["run"]
        for step in _release_workflow()["jobs"]["prepare-release"]["steps"]
        if "gh pr create" in step.get("run", "")
    )
    (base,) = re.findall(r"--base\s+(\S+)", script)
    if base == "dev":
        return  # nothing to move
    quick_start = _passage(GUIDE, "Quick Start")
    before_merge = re.split("merge", quick_start, flags=re.IGNORECASE)[0]
    assert f"Change the PR's base from `{base}` to `dev`" in before_merge
