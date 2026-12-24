"""The notes of a GitHub release: whom they name, what they hold, how long they are.

They count contributors from the previous JMo version's tag. Not every tag here is
a version: BenchProctor's answer keys are assets of a release tagged
`answer-keys-benchproctor-2026.07.22` (#1722). Taken as the previous release, a tag
like that would drop from the notes everyone who committed between the last version
and it.

Their Docker commands named the git tag, `v1.1.1`, which no image has. They held the
whole changelog section, which for the next release is longer than GitHub has been
seen to accept, and nothing said so before the package and the image were public
(#2074). Now they name the image's tag and hold a summary that is kept short enough,
and the step that makes them before the publish fails when they cannot be made.

No test here pins how many entries or characters `[Unreleased]` has: every change
adds to it.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

import pytest

from scripts.dev import generate_release_notes as notes
from scripts.dev.check_doc_links import collect_anchors, unfenced_lines
from tests.unit.test_release_dry_run import DRY_BRANCH, PUSH, _image_tags, _jobs
from tests.unit.test_smoke_released_package import _run_step, on_unix

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = "scripts/dev/generate_release_notes.py"


def _git(repo: Path, *args: str, author: str = "t") -> None:
    subprocess.run(
        [
            "git",
            "-c",
            f"user.name={author}",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            *args,
        ],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty repository as the working directory. Nothing from the
    developer's git config, nor a GIT_DIR leaked from a parent process (a
    pre-commit hook sets one), reaches it or the code under test."""
    for name in [k for k in os.environ if k.startswith("GIT_")]:
        monkeypatch.delenv(name)
    empty = tmp_path / "empty.gitconfig"
    empty.touch()
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q")
    monkeypatch.chdir(path)
    return path


def test_a_tag_that_is_not_a_version_is_not_the_previous_release(repo: Path) -> None:
    _git(repo, "commit", "-q", "--allow-empty", "-m", "a", author="Before")
    _git(repo, "tag", "-a", "v1.0.0", "-m", "v1.0.0")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "b", author="Since Version")
    _git(repo, "tag", "answer-keys-benchproctor-2026.07.22")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "c", author="Since Keys")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "release", author="Since Keys")

    assert notes.get_contributors_since_last_release() == [
        "Since Keys",
        "Since Version",
    ]


# --- the notes ------------------------------------------------------------------


class Ran(NamedTuple):
    code: int
    notes: str  # what it prints from "# Release" on: the part release.yml keeps
    err: str


Run = Callable[..., Ran]


def _kept(out: str) -> str:
    found = re.search(r"^# Release.*", out, re.MULTILINE | re.DOTALL)
    return found[0] if found else ""


@pytest.fixture
def run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Run:
    """The script, run on a changelog of the test's own."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(notes, "get_contributors_since_last_release", list)

    Path("pyproject.toml").write_text('[project]\nversion = "1.1.1"\n', "utf-8")

    def run(changelog: str, asked: str = "v2.0.0") -> Ran:
        Path("CHANGELOG.md").write_text(changelog, encoding="utf-8")
        monkeypatch.setattr(sys, "argv", ["generate_release_notes.py", asked])
        code = notes.main()
        out, err = capsys.readouterr()
        return Ran(code, _kept(out), err)

    return run


FILLER = "Enough text for a section that is not too short to be one.\n"
V2 = f"## [2.0.0] - 2026-12-30\n\n{FILLER}\n"
V1 = f"## [1.1.1] - 2026-09-11\n\n{FILLER}\n### Fixed\n\n- **An old fix.**\n"


def _listed(made: str) -> list[tuple[str, list[str]]]:
    """Each `###` heading of the notes, with the lines of its list."""
    summary = made.split("\n## ", 1)[0]
    parts = [part.splitlines() for part in summary.split("\n### ")[1:]]
    return [(p[0], [line[2:] for line in p if line.startswith("- ")]) for p in parts]


def test_the_docker_commands_name_a_tag_that_the_release_makes(run: Run) -> None:
    made = run(V2).notes
    named = re.findall(r"ghcr\.io/jimmy058910/jmo-security:(\S+)", made)
    assert named == ["2.0.0", "2.0.0"]
    assert set(named) <= _image_tags(PUSH)
    assert "git checkout v2.0.0\n" in made


def _started(folder: Path, asked: str) -> str:
    """The notes that the script makes in `folder`, in a process of its own."""
    ran = subprocess.run(
        [sys.executable, str(ROOT / SCRIPT), asked],
        cwd=folder,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        encoding="utf-8",
        timeout=30,
    )
    assert ran.returncode == 0, ran.stderr
    return _kept(ran.stdout)


def _counted(version: str) -> list[tuple[str, int]]:
    """Each heading of a version's section in this repository's CHANGELOG.md, with
    its number of entries: counted here, and not by the generator."""
    text = "\n".join(unfenced_lines((ROOT / "CHANGELOG.md").read_text("utf-8")))
    for section in text.split("\n## "):
        name, _, body = section.partition("\n")
        if name.split(" ")[0] in (version, f"[{version}]"):
            # Entries before the first heading stand under "Changes".
            parts = [p.splitlines() for p in f"Changes\n{body}".split("\n### ")]
            found = [(p[0].strip(), sum(x.startswith("- ") for x in p)) for p in parts]
            return found if found[0][1] else found[1:]
    return []


def test_the_next_notes_of_this_repository_fit_in_a_release() -> None:
    made = _started(ROOT, "--next")
    assert "[Full Changelog]" in made
    assert len(made) < notes.RELEASE_BODY_LIMIT

    # They are the notes of [Unreleased]. Only while that has no entry, as it can be
    # in the pull request that bumps the version, are they those of the version.
    tag, counted = "Unreleased", _counted("Unreleased")
    if not any(number for _, number in counted):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
        tag, counted = f"v{project['version']}", _counted(project["version"])
    assert made.startswith(f"# Release {tag}\n")
    given = re.findall(r"^### (.+?)(?: \((\d+) entr(?:y|ies)\))?$", made, re.MULTILINE)
    assert [(heading, int(number or 0)) for heading, number in given] == counted


def test_the_summary_has_the_bold_phrase_of_each_entry(run: Run) -> None:
    changelog = f"""\
# Changelog

## [2.0.0] - 2026-12-30

Text before the first heading is left out.

- **An entry before the first heading.** More.

### Added

- **A phrase over
  two lines.** More.
- **The `**` in a code span
  closes nothing.** More.
- No phrase at its start, but a **bold word**.
  - **An indented sub-point.**
- **`jmo scan` and [a link](docs/USER_GUIDE.md)**
- **A phrase that a code block
  ```text
- **Not an entry.**
  ```
  cuts off.** More.

### Summary

Only text.

### Added

- **The same heading again.**

{V1}"""
    made = run(changelog).notes
    assert made.startswith("""\
# Release v2.0.0

Each change in full: [the changelog of this release](https://github.com/jimmy058910/jmo-security-repo/blob/v2.0.0/CHANGELOG.md#200---2026-12-30).

### Changes (1 entry)

- An entry before the first heading.

### Added (5 entries)

- A phrase over two lines.
- The `**` in a code span closes nothing.
- `jmo scan` and [a link](docs/USER_GUIDE.md)
- and 2 more in the changelog

### Summary

See the changelog.

### Added (1 entry)

- The same heading again.

## Upgrade Notes
""")


MORE = "and 1 more in the changelog"


@pytest.mark.parametrize(
    ("entry", "line"),
    [
        ("**The whole entry**", "The whole entry"),
        ("**One `` a ** ` b `` span.** More.", "One `` a ** ` b `` span."),
        ("**A lone ` opens no span.** More.", "A lone ` opens no span."),
        ("**It ends in *italics***", "It ends in *italics*"),
        # Markdown starts a numbered list inside a paragraph only at 1.
        ("**It exits\n  127. No list.** More.", "It exits 127. No list."),
        ("** A space after the stars.** More.", MORE),
        ("****", MORE),
        ("**Never closed.", MORE),
        ("**Closed in a `code span.**`", MORE),
        ("**Cut off by\n\n  an empty line.**", MORE),
        ("**Cut off by\n#### A heading.**", MORE),
        ("**Cut off by\n  * A sub-point.**", MORE),
        ("**Cut off by\n  1. A numbered one.**", MORE),
    ],
)
def test_what_is_a_bold_phrase(run: Run, entry: str, line: str) -> None:
    made = run(f"{V2}### Fixed\n\n- {entry}\n").notes
    assert _listed(made) == [("Fixed (1 entry)", [line])]


def test_a_long_entry_whose_phrase_is_never_closed_is_read_at_once(
    tmp_path: Path,
) -> None:
    # Each run of backticks has a length of its own, so none of them ends a span.
    runs = " ".join("`" * length for length in range(2, 400))
    entry = "**" + "`a span` " * 40 + runs + " word" * 4000
    assert len(entry) > 99_000
    text = f"{V2}### Fixed\n\n- {entry}\n"
    (tmp_path / "CHANGELOG.md").write_text(text, encoding="utf-8")
    # It takes milliseconds. A regular expression that tries each way to pair the
    # backticks takes more than twice as long for each span, and never ends. Only
    # the time limit of a process stops it: pytest's own cannot, while it matches.
    assert _listed(_started(tmp_path, "v2.0.0")) == [("Fixed (1 entry)", [MORE])]


def test_the_small_rules_of_the_summary(run: Run) -> None:
    changelog = f"""\
{V2}### Added

- **One.**

#### A deeper heading

- **Two.**

### Other lists

* **Not an entry.**
+ **Nor this.**

1. **Nor this.**

### Nothing

### After a code block

```markdown
## [1.9.9] - 2026-12-01
- **Not an entry.**
```

- **Three.**

{V1}"""
    made = run(changelog).notes
    assert _listed(made) == [
        ("Added (2 entries)", ["One.", "Two."]),
        ("Other lists", []),
        ("Nothing", []),
        ("After a code block (1 entry)", ["Three."]),
    ]
    assert made.count("See the changelog.") == 2
    # The version in the code block has no section, and it ends none.
    assert run(changelog, "v1.9.9").code == 1


# --- the length -----------------------------------------------------------------


def _phrases(heading: str, number: int) -> list[str]:
    """The bold phrases of a heading's first entries, in the changelog's order."""
    return [f"{heading} number {n}, with a short bold phrase." for n in range(number)]


def _entries(heading: str, number: int) -> str:
    text = "".join(
        f"- **{phrase}** And what it was.\n" for phrase in _phrases(heading, number)
    )
    return f"### {heading}\n\n{text}\n"


def _changelog(numbers: dict[str, int]) -> str:
    return V2 + "".join(_entries(*item) for item in numbers.items()) + V1


def test_a_section_far_over_the_limit_gives_complete_notes_under_it(run: Run) -> None:
    numbers = {"Added": 3, "Changed": 2000, "Fixed": 5000}
    changelog = _changelog(numbers)
    assert len(changelog) > 400_000
    made = run(changelog).notes

    assert 90_000 < len(made) <= notes.NOTES_BUDGET
    assert "docker pull ghcr.io/jimmy058910/jmo-security:2.0.0\n" in made
    assert made.count("/blob/v2.0.0/CHANGELOG.md#200---2026-12-30)") == 2
    shown = {}
    for (title, lines), (heading, number) in zip(
        _listed(made), numbers.items(), strict=True
    ):
        assert title == f"{heading} ({number} entries)"
        phrases = [line for line in lines if line.startswith(heading)]
        # The first entries, in the changelog's order and with no gap.
        assert phrases == _phrases(heading, len(phrases))
        shown[heading] = len(phrases)
        left = number - len(phrases)
        rest = [f"and {left} more in the changelog"] if left else []
        assert lines == phrases + rest
    # The same number for every heading that does not show all it has.
    assert shown["Added"] == 3
    assert 3 < shown["Changed"] == shown["Fixed"] < 2000


def test_without_room_for_any_line_the_rest_of_the_notes_stays(
    run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(notes, "NOTES_BUDGET", 10)
    ran = run(_changelog({"Added": 1, "Fixed": 20}))
    assert ran.code == 0
    assert _listed(ran.notes) == [
        ("Added (1 entry)", [MORE]),
        ("Fixed (20 entries)", ["and 20 more in the changelog"]),
    ]
    assert "docker run --rm" in ran.notes and "pip install" in ran.notes
    assert ran.notes.count("/blob/v2.0.0/CHANGELOG.md#200---2026-12-30)") == 2


def test_notes_over_the_limit_are_refused(
    run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert notes.NOTES_BUDGET < notes.RELEASE_BODY_LIMIT <= 125_000
    limit = notes.RELEASE_BODY_LIMIT
    names = [f"Contributor number {n}" for n in range(limit // 20)]
    monkeypatch.setattr(notes, "get_contributors_since_last_release", lambda: names)
    refused = run(V2)
    assert (refused.code, refused.notes) == (1, "")

    # The limit is on what is printed, to the last character.
    monkeypatch.setattr(notes, "RELEASE_BODY_LIMIT", 10 * limit)
    length = len(run(V2).notes)
    assert f"{length} characters" in refused.err and str(limit) in refused.err
    monkeypatch.setattr(notes, "RELEASE_BODY_LIMIT", length)
    assert run(V2).code == 0
    monkeypatch.setattr(notes, "RELEASE_BODY_LIMIT", length - 1)
    assert run(V2).code == 1


# --- the section ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("heading", "anchor"),
    [
        ("[2.0.0] - 2026-12-30", "200---2026-12-30"),
        ("2.0.0 (2025-11-04)", "200-2025-11-04"),
        ("2.0.0", "200"),
    ],
)
def test_both_links_go_to_the_section_at_the_tag(run: Run, heading, anchor) -> None:
    changelog = f"# Changelog\n\n## {heading}\n\n{FILLER}\n{V1}"
    links = re.findall(
        r"\[([^]]+)\]\(https://github\.com/jimmy058910/jmo-security-repo"
        r"/blob/([^/]+)/CHANGELOG\.md#([^)]+)\)",
        run(changelog).notes,
    )
    assert links == [
        ("the changelog of this release", "v2.0.0", anchor),
        ("Full Changelog", "v2.0.0", anchor),
    ]
    assert anchor in collect_anchors(changelog)


@pytest.mark.parametrize("name", ["[1.1.10]", "1.1.10"])
def test_a_version_is_not_answered_with_a_longer_one(run: Run, name: str) -> None:
    longer = V1.replace("[1.1.1]", name).replace("An old fix", "Another fix")
    assert "An old fix" in run(longer + V1, "v1.1.1").notes
    alone = run(longer, "v1.1.1")
    assert (alone.code, alone.notes) == (1, "")
    assert "Version 1.1.1 not found in CHANGELOG.md" in alone.err


@pytest.mark.parametrize(
    "body",
    ["- **A fix.**\n", f"- **A fix.**\n\n```text\n{FILLER}```\n"],
    ids=["short", "long-only-with-its-code"],
)
def test_a_section_with_too_little_in_it_is_refused(run: Run, body: str) -> None:
    ran = run(f"## [2.0.0] - 2026-12-30\n\n{body}\n{V1}")
    assert (ran.code, ran.notes) == (1, "")
    assert "Release notes for 2.0.0 are too short" in ran.err


# --- the next release -----------------------------------------------------------

NEXT = f"## [Unreleased]\n\n### Added\n\n- **A new command.** {FILLER}\n"


@pytest.mark.parametrize("asked", ["--next", "Unreleased"])
def test_the_notes_of_unreleased_entries_warn_of_breaking_changes(run, asked) -> None:
    made = run(NEXT + V1, asked).notes
    assert made.startswith("# Release Unreleased\n")
    assert _listed(made) == [("Added (1 entry)", ["A new command."])]
    assert "**Upgrading from previous version:**" in made
    assert "No breaking changes expected" not in made


def test_an_unreleased_entry_counts_for_next_without_a_bold_phrase(run: Run) -> None:
    entry = f"## [Unreleased]\n\n### Added\n\n- A new importer. {FILLER}\n"
    made = run(entry + V1, "--next").notes
    assert made.startswith("# Release Unreleased\n")
    assert _listed(made) == [("Added (1 entry)", [MORE])]


@pytest.mark.parametrize(
    "unreleased",
    ["", "## [Unreleased]\n\n", f"## [Unreleased]\n\n### Added\n\n{FILLER}\n"],
    ids=["missing", "empty", "no-entry"],
)
def test_without_an_unreleased_entry_next_is_the_version(run, unreleased) -> None:
    made = run(unreleased + V1, "--next").notes
    assert made.startswith("# Release v1.1.1\n")
    assert _listed(made) == [("Fixed (1 entry)", ["An old fix."])]


def test_next_does_not_pass_over_a_short_unreleased_entry(run: Run) -> None:
    ran = run(f"## [Unreleased]\n\n- **A fix.**\n\n{V1}", "--next")
    assert (ran.code, ran.notes) == (1, "")
    assert "Release notes for Unreleased are too short" in ran.err


def test_a_tag_without_a_section_is_an_error_beside_unreleased_entries(run) -> None:
    ran = run(NEXT + V1, "v2.0.0")
    assert (ran.code, ran.notes) == (1, "")
    assert "Version 2.0.0 not found in CHANGELOG.md" in ran.err


# --- the two steps of release.yml -------------------------------------------------

# It writes how many arguments it got, and then each on a line of its own.
FAKE_PYTHON = """#!/bin/sh
printf '%s\\n' "$#" "$@" >> "$ASKED"
echo "# Release"
exit "$ENDS_WITH"
"""


def _notes_step(job: str) -> dict:
    (step,) = [s for s in _jobs()[job]["steps"] if SCRIPT in s.get("run", "")]
    return step


def _run_notes_step(job: str, context: dict, folder: Path, ends_with: int = 0):
    """The step's exit code, and what its python3 wrote down, byte for byte: read as
    text, an argument that ends in a carriage return looks like one that does not."""
    (folder / "bin").mkdir()
    program = folder / "bin" / "python3"
    program.write_text(FAKE_PYTHON, encoding="utf-8")
    program.chmod(0o755)
    step = _notes_step(job)
    ran = _run_step(
        {**step, "run": step["run"].replace("/tmp/", f"{folder}/")},
        {**context, "steps.rel.outputs.version": "2.0.0"},
        folder,
        GITHUB_REF=context["github.ref"],
        PATH=f"{program.parent}{os.pathsep}{os.environ['PATH']}",
        ASKED=str(folder / "asked"),
        ENDS_WITH=str(ends_with),
    )
    return ran.returncode, (folder / "asked").read_bytes()


@on_unix
@pytest.mark.parametrize(
    ("job", "context", "asked"),
    [
        pytest.param("pre-release-check", PUSH, "v2.0.0", id="preview"),
        pytest.param("github-release", PUSH, "v2.0.0", id="release"),
        pytest.param("github-release", DRY_BRANCH, "--next", id="dry-run"),
    ],
)
def test_each_step_asks_for_its_notes_and_fails_with_the_script(
    job, context, asked, tmp_path: Path
) -> None:
    for ends_with in (0, 1):
        folder = tmp_path / str(ends_with)
        folder.mkdir()
        ran = _run_notes_step(job, context, folder, ends_with)
        assert ran == (ends_with, f"2\n{SCRIPT}\n{asked}\n".encode())


@pytest.mark.parametrize("job", ["pre-release-check", "github-release"])
def test_each_step_runs_whenever_its_job_gets_to_it(job) -> None:
    # Which jobs a push and a dry run start is tested in test_release_dry_run.py.
    assert "if" not in _notes_step(job)


@pytest.mark.parametrize("job", ["pre-release-check", "github-release"])
def test_nothing_beside_the_script_turns_its_failure_into_a_pass(job) -> None:
    assert "continue-on-error" not in _jobs()[job]
    assert "continue-on-error" not in _notes_step(job)
