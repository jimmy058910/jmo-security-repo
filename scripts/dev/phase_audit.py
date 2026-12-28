#!/usr/bin/env python3
"""
Answer "is this issue scheduled?" mechanically, from the fix-program plan.

Three sessions in a row filed issues that nothing scheduled. The bar that was
supposed to catch them - "every open issue carries a disposition before the
tag" - was true when chunk 22 closed and decayed silently, because nothing
re-checked it. Every check since has been a hand-maintained list, and the one
written at Phase 2 closeout silently omitted an issue. A mirror of a mirror.

This module removes the hand-maintained list. The plan is the single source of
truth; the phase labels on GitHub are a *projection* of it, and `verify`
asserts the projection still matches.

Four commands:

  derive     parse the plan, print the phase -> issue mapping, assert its
             internal checksums. No network.
  labels     create `phase:0`..`phase:N`, apply them to the plan's issues, and
             remove them from issues the plan schedules nowhere.
  unclaimed  open issues the plan does not mention at all. Exit 1 if any.
  verify     unclaimed + label drift, in both directions. Exit 1 if either.

Why the plan and not the labels are authoritative: a label can be added or
removed on github.com with no record of why, and there is no review on it. The
plan is a tracked file whose edits arrive through a PR. When the two disagree,
`verify` reports it rather than picking a winner.

WHY THE PARSE ASSERTS RATHER THAN TRUSTS
----------------------------------------
A regex over prose is a guess about formatting. So this does not rely on the
regex being right - it relies on four independently written numbers agreeing:

  1. each phase's own `**N issues:**` prefix, against the count parsed from
     that phase's roster;
  2. the per-phase `n` column of the Phase summary table, against the same;
  3. the table's `before tag` total, against the sum;
  4. no issue in two phases.

A roster that soft-wraps differently, a phase that loses its list, or an issue
silently dropped from a roster breaks at least one of these. A parse that
merely "found some numbers" cannot pass all four by accident.

THE ONE KIND OF ISSUE THAT NEEDS NO HOME
----------------------------------------
`update_versions.py --create-issues` files `Update <tool> to v<x>` weekly and
closes its own predecessor when it files the next. Such an issue already has a
close mechanism, so `unclaimed` and `verify` report it as exempt rather than
unclaimed. Before this, every checker run turned `phase-audit` red on every open
PR until someone placed the new numbers: 4 of 5 unclaimed on 2026-09-23, and
the weekly maintenance routine could auto-merge nothing from 2026-08-31 on.

The exemption lasts only while `versions.yaml` still lists the tool, since that
is the only condition under which the checker looks at it again. So a PR that
removes a tool un-exempts that tool's open issue, and `verify` fails until the
issue is closed or placed in the plan. CI shows that as a warning on a green
check, unless the PR also changes the plan or this file. Nightly-failure issues
are never exempt: nothing closes them.

The second kind is a work package: an issue with at least one sub-issue, filed
for one PR, whose sub-issues are the rostered issues that PR closes. It carries
`phase:N` so the ranking can sort it, but the plan rosters its children, not
it. So `unclaimed` and `verify` exempt it, and `labels --apply` leaves its
phase label alone, open or closed. The sub-issue link is the key, not the
label: a `phase:N` label on an issue with no sub-issues still drifts.
`fetch_packages` asks REST search with `advanced_search=true`; without that
flag GitHub ignores `has:sub-issue` and returns every issue (measured
2026-11-01: 778 of 778), so it also keeps only hits whose sub-issue count is
above zero.

Exit codes: 0 = agreement, 1 = a real disagreement, 2 = the plan could not be
parsed (which is itself a failure, never a skip).
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

# Run directly (`python scripts/dev/phase_audit.py`) and sys.path[0] is
# scripts/dev, not the repo root. Same bootstrap as check_doc_links.py.
if __package__ in (None, ""):  # pragma: no cover - only on direct execution
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_PLAN = (
    REPO_ROOT / "docs" / "superpowers" / "plans" / "2026-09-12-v2.0.0-program.md"
)

LABEL_PREFIX = "phase:"

# Seconds for one `git` or `gh` call. A hung `gh` held the CI phase-audit job
# until the job's own timeout (#1250); python-safety.rules.md asks for one.
SUBPROCESS_TIMEOUT = 120

# The most rows one `gh ... list` read may return. `gh` pages up to it, so a
# high limit costs nothing on a short list, and `_gh_list` refuses an answer
# that reaches it.
LIST_LIMIT = 10_000
LABEL_COLOR = "0e8a16"

# The sections of versions.yaml that `update_versions.check_latest_versions`
# walks. A tool listed in one of them is a tool the checker will look at again.
VERSIONS_YAML = REPO_ROOT / "versions.yaml"
CHECKED_SECTIONS = ("python_tools", "binary_tools", "special_tools")

# What the checker's own closer matches on (`_close_superseded_version_issues`):
# its author, `--label dependencies`, and a title in either priority, e.g.
# `Update ruff to v0.16.8` and `[CRITICAL] Update opengrep to v1.33.0`.
_VERSION_ISSUE_AUTHOR = "app/github-actions"
_VERSION_ISSUE_LABEL = "dependencies"
_VERSION_ISSUE_TITLE = re.compile(r"^(?:\[CRITICAL\] )?Update (\S+) to v\S+$")

# versions.yaml's top-level keys, and a tool key two spaces under one. The
# `-` exclusion skips list items such as `  - tool: kubescape`.
_TOP_LEVEL_KEY = re.compile(r"^([A-Za-z_][\w-]*):")
_TOOL_KEY = re.compile(r"^  ([^\s:#-][^\s:]*):\s*$")

# `## Phase 3 — One-liners and single-site fixes`
_PHASE_HEADING = re.compile(r"^## Phase (\d+)\b", re.MULTILINE)

# Any level-2 heading. Roster searches are bounded by these rather than by the
# next *phase* heading: the last phase in the plan is followed by `## After the
# tag`, so a phase that lost its roster would otherwise absorb the after-tag
# list and schedule 20 post-tag features as phase work. Found by the negative
# control for a missing roster, which passed for the wrong reason.
_ANY_HEADING = re.compile(r"^## ", re.MULTILINE)

# `**17 issues:**`, `**6 issues, in this order:**`, `**1 issue:**`
_ROSTER_MARKER = re.compile(r"^\*\*(\d+) issues?\b[^*]*\*\*")

# `**15 issues, deliberately not phase work.**` under `## After the tag`
_AFTER_TAG_HEADING = re.compile(r"^## After the tag\b", re.MULTILINE)

# `| 0 — instruments | 16 | every later measurement | **DONE** ... |`
# The separator is an em dash; a hyphen here means the table was hand-edited
# with the wrong character, which is worth failing on rather than tolerating.
_SUMMARY_ROW = re.compile(r"^\|\s*(\d+)\s*—[^|]*\|\s*(\d+)\s*\|", re.MULTILINE)

# `| **before tag** | **92** | | |`
_SUMMARY_TOTAL = re.compile(
    r"^\|\s*\*\*before tag\*\*\s*\|\s*\*\*(\d+)\*\*", re.MULTILINE
)

# `| after tag | 20 | not phase work | |`
_SUMMARY_AFTER_TAG = re.compile(r"^\|\s*after tag\s*\|\s*(\d+)\s*\|", re.MULTILINE)

_ISSUE_REF = re.compile(r"#(\d+)")


class PlanParseError(RuntimeError):
    """The plan did not parse, or its own numbers disagree.

    Never downgraded to a warning. A plan that cannot be parsed is a plan
    nothing is checking, which is the failure this module exists to prevent.
    """


@dataclass(frozen=True)
class PlanIndex:
    """Everything the plan says about scheduling, with its checksums verified."""

    phases: dict[int, list[int]]
    after_tag: list[int]
    summary_total: int
    summary_after_tag: int
    path: Path

    @property
    def scheduled(self) -> set[int]:
        return {n for issues in self.phases.values() for n in issues}

    @property
    def all_known(self) -> set[int]:
        return self.scheduled | set(self.after_tag)

    def phase_of(self, issue: int) -> int | None:
        for phase, issues in self.phases.items():
            if issue in issues:
                return phase
        return None

    def label_for(self, issue: int) -> str | None:
        phase = self.phase_of(issue)
        return None if phase is None else f"{LABEL_PREFIX}{phase}"


def _roster_after(lines: list[str], marker_index: int) -> tuple[int, list[int]]:
    """Read one roster: the marker line plus continuations, to the blank line.

    Rosters are written three ways in this plan and all three must work:
    the marker alone with the list on the next line (Phase 0), the marker and
    list on one line (Phase 1), and a list that soft-wraps across two lines
    (Phase 6). Taking "marker through next blank line" covers all three, and
    the declared count is what catches it when a fourth shape appears.
    """
    marker = _ROSTER_MARKER.match(lines[marker_index])
    if marker is None:  # pragma: no cover - callers locate the line by this regex
        raise PlanParseError(
            f"line {marker_index + 1} is not a roster marker: {lines[marker_index]!r}"
        )
    declared = int(marker.group(1))
    chunk: list[str] = []
    for line in lines[marker_index:]:
        if not line.strip():
            break
        chunk.append(line)
    issues = [int(m) for m in _ISSUE_REF.findall(" ".join(chunk))]
    return declared, issues


def _section_ends(text: str, total_lines: int) -> dict[int, int]:
    """Map each `## ` heading's line index to the line index of the next one."""
    starts = [text[: m.start()].count("\n") for m in _ANY_HEADING.finditer(text)]
    return {
        start: (starts[i + 1] if i + 1 < len(starts) else total_lines)
        for i, start in enumerate(starts)
    }


def _find_roster(lines: list[str], start: int, stop: int) -> int:
    for i in range(start, stop):
        if _ROSTER_MARKER.match(lines[i]):
            return i
    raise PlanParseError(
        f"no `**N issues:**` roster found in the section starting at line "
        f"{start + 1} (`{lines[start].strip()}`)"
    )


def parse_plan(text: str, path: Path = DEFAULT_PLAN) -> PlanIndex:
    """Parse the plan and verify its four internal checksums.

    Raises PlanParseError on any disagreement. The caller is expected to let
    that propagate: a silent fallback here would reintroduce exactly the
    hand-maintained list this replaces.
    """
    lines = text.splitlines()
    section_ends = _section_ends(text, len(lines))

    heading_at: list[tuple[int, int]] = []  # (line index, phase number)
    for m in _PHASE_HEADING.finditer(text):
        heading_at.append((text[: m.start()].count("\n"), int(m.group(1))))
    if not heading_at:
        raise PlanParseError(f"{path}: no `## Phase N` headings found")

    phases: dict[int, list[int]] = {}
    declared: dict[int, int] = {}
    for line_no, phase in heading_at:
        idx = _find_roster(lines, line_no, section_ends[line_no])
        n, issues = _roster_after(lines, idx)
        if phase in phases:
            raise PlanParseError(f"{path}: `## Phase {phase}` appears twice")
        phases[phase], declared[phase] = issues, n

    problems: list[str] = []

    # Checksum 1 - each phase's own declared count.
    for phase, issues in sorted(phases.items()):
        if len(issues) != declared[phase]:
            problems.append(
                f"Phase {phase}: roster says `**{declared[phase]} issues**` but "
                f"{len(issues)} were parsed: {_fmt(issues)}"
            )

    # Checksum 4 - no issue scheduled twice. Checked before the totals so a
    # duplicate is reported as itself rather than as an arithmetic error.
    seen: dict[int, int] = {}
    for phase, issues in sorted(phases.items()):
        for n in issues:
            if n in seen:
                problems.append(f"#{n} is in both Phase {seen[n]} and Phase {phase}")
            seen[n] = phase

    # Checksum 2 - the Phase summary table's per-phase `n` column.
    table = {int(a): int(b) for a, b in _SUMMARY_ROW.findall(text)}
    for phase, issues in sorted(phases.items()):
        if phase not in table:
            problems.append(f"Phase {phase} has no row in the Phase summary table")
        elif table[phase] != len(issues):
            problems.append(
                f"Phase {phase}: summary table says {table[phase]}, roster has "
                f"{len(issues)}"
            )
    for phase in sorted(set(table) - set(phases)):
        problems.append(
            f"the summary table has a row for Phase {phase} with no `## Phase "
            f"{phase}` section"
        )

    # Checksum 3 - the `before tag` total.
    total_m = _SUMMARY_TOTAL.search(text)
    if total_m is None:
        raise PlanParseError(f"{path}: no `| **before tag** | **N** |` row found")
    summary_total = int(total_m.group(1))
    derived_total = sum(len(v) for v in phases.values())
    if derived_total != summary_total:
        problems.append(
            f"`before tag` says {summary_total}, the phase rosters sum to "
            f"{derived_total}"
        )

    after_tag, summary_after_tag = _parse_after_tag(
        text, lines, section_ends, path, problems
    )

    if problems:
        raise PlanParseError(
            f"{path}: the plan disagrees with itself\n  - " + "\n  - ".join(problems)
        )

    return PlanIndex(
        phases=phases,
        after_tag=after_tag,
        summary_total=summary_total,
        summary_after_tag=summary_after_tag,
        path=path,
    )


def _parse_after_tag(
    text: str,
    lines: list[str],
    section_ends: dict[int, int],
    path: Path,
    problems: list[str],
) -> tuple[list[int], int]:
    heading = _AFTER_TAG_HEADING.search(text)
    if heading is None:
        raise PlanParseError(f"{path}: no `## After the tag` section found")
    start = text[: heading.start()].count("\n")
    idx = _find_roster(lines, start, section_ends[start])
    declared, issues = _roster_after(lines, idx)
    if len(issues) != declared:
        problems.append(
            f"After the tag: roster says `**{declared} issues**` but "
            f"{len(issues)} were parsed: {_fmt(issues)}"
        )
    row = _SUMMARY_AFTER_TAG.search(text)
    if row is None:
        problems.append("no `| after tag | N |` row in the Phase summary table")
        return issues, declared
    if int(row.group(1)) != len(issues):
        problems.append(
            f"After the tag: summary table says {row.group(1)}, roster has "
            f"{len(issues)}"
        )
    return issues, int(row.group(1))


def _fmt(issues: list[int]) -> str:
    return " ".join(f"#{n}" for n in issues)


def load_plan(path: Path = DEFAULT_PLAN) -> PlanIndex:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:  # pragma: no cover - filesystem failure
        raise PlanParseError(f"{path}: {exc}") from exc
    return parse_plan(text, path)


# ---------------------------------------------------------------------------
# GitHub half. Isolated so the parser above stays testable without a network.
# ---------------------------------------------------------------------------


@dataclass
class Issue:
    number: int
    state: str
    labels: set[str] = field(default_factory=set)
    author: str = ""
    title: str = ""


def _gh(*args: str) -> str:
    """Run `gh` and return stdout.

    `encoding="utf-8", errors="replace"` is not decoration: issue titles in
    this repo carry bytes that are not representable in the Windows console's
    cp1252, and `text=True` raises UnicodeDecodeError on them.
    """
    proc = subprocess.run(
        ["gh", *args],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=SUBPROCESS_TIMEOUT,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"gh {' '.join(args)} failed (rc={proc.returncode}):\n{proc.stderr.strip()}"
        )
    return proc.stdout


def _gh_list(*args: str) -> list[dict[str, Any]]:
    """Every row of one `gh ... list` read, or an error: never a partial list.

    `gh` cuts a list at `--limit`, newest first for issues and pull requests,
    and exits 0 without a word. At a limit of 1,000 the repository's 1,015
    issues lost the 15 oldest, and `verify` reported #34 as "scheduled but does
    not exist" on every pull request (2026-12-21). An answer as long as the
    limit may be cut short, so it raises.

    For unfiltered lists only. With `--search` or `--label`, `gh` asks GitHub's
    search, which stops at 1,000 rows under any limit, and this check would
    not see it.
    """
    rows: list[dict[str, Any]] = json.loads(_gh(*args, "--limit", str(LIST_LIMIT)))
    if len(rows) >= LIST_LIMIT:
        raise RuntimeError(
            f"gh {' '.join(args)} returned {len(rows)} rows, as many as its "
            "--limit, so the list may be cut short. Raise LIST_LIMIT in "
            "scripts/dev/phase_audit.py."
        )
    return rows


def fetch_issues(state: str = "all") -> dict[int, Issue]:
    rows = _gh_list(
        "issue",
        "list",
        "--state",
        state,
        "--json",
        "number,state,labels,author,title",
    )
    out: dict[int, Issue] = {}
    for row in rows:
        out[row["number"]] = Issue(
            number=row["number"],
            state=row["state"].upper(),
            labels={lbl["name"] for lbl in row["labels"]},
            # `author` is null for an issue whose account was deleted.
            author=(row.get("author") or {}).get("login", ""),
            title=row.get("title") or "",
        )
    return out


def fetch_packages() -> set[int]:
    """Every issue, open or closed, with at least one sub-issue: a work package.

    REST search rather than `gh issue list --json subIssuesSummary`, because
    that field needs gh 2.94+ and this script runs on whatever gh the CI
    runner has.
    """
    repo = _gh(
        "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"
    ).strip()
    raw = _gh(
        "api",
        "-X",
        "GET",
        "search/issues",
        "--paginate",
        "-f",
        f"q=repo:{repo} is:issue has:sub-issue",
        "-f",
        "advanced_search=true",
        "--jq",
        r'.items[] | "\(.number) \(.sub_issues_summary.total // 0)"',
    )
    packages: set[int] = set()
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) == 2 and int(parts[1]) > 0:
            packages.add(int(parts[0]))
    return packages


@dataclass
class MergedPR:
    """A merged PR and the two disagreeing views of what it closed.

    `named` is what the body claims; `linked` is what GitHub actually recorded
    in `closingIssuesReferences`. A gap between them is a keyword that will
    never fire - most often because the PR's base was not the default branch,
    which is the only condition under which GitHub records nothing at all.
    """

    number: int
    base: str
    merged_at: str
    named: set[int] = field(default_factory=set)
    linked: set[int] = field(default_factory=set)


def fetch_merged_prs() -> list[MergedPR]:
    rows = _gh_list(
        "pr",
        "list",
        "--state",
        "merged",
        "--json",
        "number,baseRefName,body,mergedAt,closingIssuesReferences",
    )
    return [
        MergedPR(
            number=row["number"],
            base=row["baseRefName"],
            merged_at=(row.get("mergedAt") or "")[:10],
            named=closing_keywords(row.get("body") or ""),
            linked={ref["number"] for ref in row["closingIssuesReferences"]},
        )
        for row in rows
    ]


def inert_closers(
    prs: list[MergedPR], issues: dict[int, Issue], covered: set[int] | None = None
) -> list[tuple[MergedPR, list[int]]]:
    """Merged PRs whose body named an OPEN issue GitHub never linked.

    This is the half of the fixed-but-open population that the phase rosters
    cannot see. `cmd_closers` derives "fixed" from "the issue's phase landed",
    so anything fixed before the phase program existed - the whole 22-chunk
    campaign - is outside it. Measured: `a45e5b4` (PR #793, base `dev`) closed
    #787 through #791 in its body on 2026-08-09 and all five sat open for
    seventeen days while the gate printed `MISSING: 0`.

    The discriminator is `named - linked`, NOT "the base was not `main`". It
    measures the state GitHub recorded instead of inferring it from a branch
    name, so it also catches a PR that linked three of the five issues it
    named. Restricting to numbers present in `issues` is what makes it precise:
    six merged PRs in this repo say `Closes #N` about another PULL REQUEST,
    GitHub correctly records no closing reference, and `gh issue list` does not
    return PRs - so the map lookup drops all six without a special case.

    `covered` is the set a commit-message keyword in the sync's range already
    closes. Those issues close at the sync whatever a PR body said, so they are
    not inert. Without it, one issue was reported as covered and as inert in
    the same run, and the gate went red on work done right (#1078).
    """
    covered = covered or set()
    found: list[tuple[MergedPR, list[int]]] = []
    for pr in prs:
        gap = sorted(
            n
            for n in pr.named - pr.linked - covered
            if n in issues and issues[n].state == "OPEN"
        )
        if gap:
            found.append((pr, gap))
    return sorted(found, key=lambda row: row[0].number)


def _phase_labels(issue: Issue) -> set[str]:
    return {name for name in issue.labels if name.startswith(LABEL_PREFIX)}


def tracked_tools(versions_yaml: str) -> set[str]:
    """The tool names listed under `CHECKED_SECTIONS` of versions.yaml.

    A line scan, not `yaml.safe_load`: this module is stdlib-only so its CI
    job needs no `uv sync`. A test holds the scan equal to a real yaml parse
    of the real file, which is what catches a reformat it would misread.
    """
    tools: set[str] = set()
    section = ""
    for line in versions_yaml.splitlines():
        top = _TOP_LEVEL_KEY.match(line)
        if top:
            section = top.group(1)
            continue
        key = _TOOL_KEY.match(line)
        if key and section in CHECKED_SECTIONS:
            tools.add(key.group(1))
    return tools


def self_closing(issue: Issue, tracked: set[str]) -> bool:
    """True for a version-checker issue the checker will close by itself.

    Every condition is one the closer relies on. Without any one of them the
    issue has no close mechanism and must be placed like any other.
    """
    if issue.author != _VERSION_ISSUE_AUTHOR:
        return False
    if _VERSION_ISSUE_LABEL not in issue.labels:
        return False
    title = _VERSION_ISSUE_TITLE.match(issue.title)
    return title is not None and title.group(1) in tracked


def _unclaimed(
    plan: PlanIndex, issues: dict[int, Issue], packages: set[int]
) -> tuple[list[int], list[int], list[int]]:
    """Open issues the plan does not mention: (unclaimed, version-exempt, packages)."""
    tracked = tracked_tools(VERSIONS_YAML.read_text(encoding="utf-8"))
    absent = sorted(
        n for n, i in issues.items() if i.state == "OPEN" and n not in plan.all_known
    )
    package_exempt = [n for n in absent if n in packages]
    absent = [n for n in absent if n not in packages]
    exempt = [n for n in absent if self_closing(issues[n], tracked)]
    return [n for n in absent if n not in exempt], exempt, package_exempt


def _report_exempt(exempt: list[int]) -> None:
    if exempt:
        print(
            f"exempt: {len(exempt)} version-checker issue(s) the checker closes "
            f"itself: {_fmt(exempt)}"
        )


def _report_packages(packages: list[int]) -> None:
    if packages:
        print(
            f"exempt: {len(packages)} work package(s) (issues with sub-issues): "
            f"{_fmt(packages)}"
        )


def _git(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=SUBPROCESS_TIMEOUT,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed (rc={proc.returncode}):\n{proc.stderr.strip()}"
        )
    return proc.stdout


# `Phase 2 — Delete before refactor (4 issues) (#997)`, as squashed onto `dev`.
# Git is the authority on what landed; the plan's `**DONE**` column is prose
# a session writes about itself.
#
# The optional conventional-commit prefix is load-bearing, not tolerance for
# sloppiness. Phase 6 squashed as `fix: Phase 6 - subsystems ...` and Phase 7 as
# `fix(dashboard): Phase 7 - ...`, so a bare `^Phase` anchor reported
# `[0, 1, 2, 3, 4, 5, 8]` and dropped both phases from the fixed-but-open
# population. It gave the right answer only because every Phase 6 and 7 issue
# happened to be closed by then; one of them without a closing keyword would
# have synced to `main` still open, behind `MISSING: 0`.
#
# The prefix is ANCHORED, never skipped over. Dropping the `^` makes three real
# subjects report a phase that never landed - measured across all 1165 subjects
# in this repository, these are the only three, and all three are on `dev`:
#
#   feat(dedup): complete cross-tool deduplication (Phase 0-9)       -> phase 0
#   feat(dedup): implement cross-tool deduplication (Phase 0-7)      -> phase 0
#   feat(wizard): implement Feature #4 Phase 1 - Enhanced workflows  -> phase 1
#
# Phases 0 and 1 have both landed, so the resulting SET is unchanged and the
# defect is invisible in the aggregate. That is why the guard asserts each
# subject alone.
#
# v2.0.0's squashes name their program and their PR, `feat!: v2.0.0 Phase 4 PR
# API, ...` and `feat!: v2.0.0 Phase 2, the cut: ...`, so a version word may sit
# before `Phase N`, and `,` or ` PR` may follow it. The v1.1.0 form alone
# matched 0 of the 14 Phase 2-4 squashes, so no v2 phase could land (#1250).
# The separator stays required: `Phase 5 rule bundle` and `(Phase 1, part 1)`
# are prose, and the anchor keeps the parenthesised one out.
_PHASE_SUBJECT = re.compile(
    r"^(?:[a-z]+(?:\([^()]*\))?!?:[ \t]*)?(?:v\d+(?:\.\d+)*[ \t]+)?"
    r"Phase (\d+)(?:\s*[—-]|,|[ \t]+PR\b)",
    re.MULTILINE,
)

# `Closes #960`, `fixes #12`, `Resolved: #3`. Case-insensitive: a
# `grep 'closes #'` misses every capitalised one, which is how #538 was missed.
#
# The separator is `[ \t]*:?[ \t]*` and NOT `\s` or `[^\w#]`, because those
# match across a sentence break that GitHub does not close on. A permissive
# version of this regex read `"...and those are what this fixes.\n\n#976 item 1"`
# in `1d8a916` as closing #976, and reported an issue as covered when nothing
# would close it - a false negative in the check, which is the direction that
# ships the bug.
_CLOSING_KEYWORD = re.compile(
    r"\b(?:close[sd]?|fixe[sd]?|fix|resolve[sd]?)\b[ \t]*:?[ \t]*#(\d+)", re.IGNORECASE
)


def phases_in_subjects(text: str) -> set[int]:
    """Phase numbers named by a squash subject in `text`, one subject per line.

    Split out from `landed_phases` so the recognition rule is testable without
    a repository: the same separation `closing_keywords` already has from
    `keywords_in_range`, and for the same reason. The 22 tests this module had
    before covered the plan parser and the label projection, and not one of
    them could see that two landed phases were going unrecognised.
    """
    return {int(m) for m in _PHASE_SUBJECT.findall(text)}


def landed_phases(rev_range: str) -> collections.Counter[int]:
    """Phase number -> how many of its squash commits are in `rev_range`.

    The range is the keyword scan's own, `origin/main..origin/dev` by default:
    what the next sync carries. It used to be everything reachable from `dev`,
    which holds the v1.1.0 program's fourteen `Phase N -` squashes below `main`
    for good, so every v2 phase 0-13 read as landed and every open rostered
    issue as fixed: 78 false MISSING on 2026-10-23 (#1250).

    An empty result is not an error. Right after a sync the range is empty, and
    between syncs it can hold no phase work at all. This used to raise on an
    empty result, to catch a naming change that left the regex matching
    nothing; that guard is now the real-subject tests in test_phase_audit.py,
    v1.1.0's and v2's, each asserted alone.
    """
    return collections.Counter(
        int(m) for m in _PHASE_SUBJECT.findall(_git("log", rev_range, "--format=%s"))
    )


def closing_keywords(text: str) -> set[int]:
    """Issue numbers this text would close if it reached the default branch."""
    return {int(m) for m in _CLOSING_KEYWORD.findall(text)}


def keywords_in_range(rev_range: str) -> set[int]:
    return closing_keywords(_git("log", rev_range, "--format=%B"))


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_derive(plan: PlanIndex, as_json: bool) -> int:
    if as_json:
        print(
            json.dumps(
                {
                    "phases": {str(k): v for k, v in sorted(plan.phases.items())},
                    "after_tag": plan.after_tag,
                    "before_tag_total": plan.summary_total,
                    "after_tag_total": plan.summary_after_tag,
                },
                indent=2,
            )
        )
        return 0
    for phase, issues in sorted(plan.phases.items()):
        print(f"phase:{phase:<2} n={len(issues):<3} {_fmt(issues)}")
    print(f"after-tag  n={len(plan.after_tag):<3} {_fmt(plan.after_tag)}")
    print(
        f"\nbefore tag {plan.summary_total} + after tag {plan.summary_after_tag} "
        f"= {plan.summary_total + plan.summary_after_tag} issues known to the plan"
    )
    print("all four plan checksums agree")
    return 0


def cmd_labels(plan: PlanIndex, apply: bool) -> int:
    issues = fetch_issues()
    wanted = {LABEL_PREFIX + str(p) for p in plan.phases}
    existing = {row["name"] for row in _gh_list("label", "list", "--json", "name")}
    to_create = sorted(wanted - existing, key=lambda s: int(s.split(":")[1]))
    for name in to_create:
        number_part = name.split(":")[1]
        print(f"{'create' if apply else 'would create'} label {name}")
        if apply:
            _gh(
                "label",
                "create",
                name,
                "--color",
                LABEL_COLOR,
                "--description",
                f"phase {number_part} of the program plan phase_audit.py reads",
            )

    # Iterate the phases rather than `plan.scheduled` so `want` is a plain str.
    # `label_for()` returns `str | None` for issues the plan does not schedule,
    # and mypy is right to insist the difference is handled somewhere.
    adds = removes = 0
    for phase, numbers in sorted(plan.phases.items()):
        want = f"{LABEL_PREFIX}{phase}"
        for number in sorted(numbers):
            issue = issues.get(number)
            if issue is None:
                print(f"  SKIP #{number}: the plan schedules it but it does not exist")
                continue
            have = _phase_labels(issue)
            stale = sorted(have - {want})
            if want not in have:
                adds += 1
                print(f"  {'+' if apply else '~'} #{number} {want}")
                if apply:
                    _gh("issue", "edit", str(number), "--add-label", want)
            for name in stale:
                removes += 1
                print(f"  {'-' if apply else '~'} #{number} drop {name}")
                if apply:
                    _gh("issue", "edit", str(number), "--remove-label", name)

    # The other direction. `verify` flags a `phase:N` label on any issue the
    # plan schedules nowhere and ends by saying to re-run this command, so
    # this command has to remove those too, or a plan switch leaves every
    # label of the previous program in place with nothing that can clear it.
    # Measured 2026-09-12 while seating the v2.0.0 plan: 137 such labels, all
    # on closed v1.1.0 issues, and the loop above proposed 0 removals.
    # A work package's phase label is its own, not the plan's to remove.
    packages = fetch_packages()
    for number, issue in sorted(issues.items()):
        if number in plan.scheduled or number in packages:
            continue
        for name in sorted(_phase_labels(issue)):
            removes += 1
            print(
                f"  {'-' if apply else '~'} #{number} drop {name} (scheduled nowhere)"
            )
            if apply:
                _gh("issue", "edit", str(number), "--remove-label", name)
    verb = "applied" if apply else "would apply"
    print(
        f"\n{verb}: {adds} label(s) added, {removes} removed, {len(to_create)} created"
    )
    if not apply:
        print("dry run - pass --apply to write")
    return 0


def _shown(path: Path) -> str:
    """`path` relative to the repo when it is inside it, else as given.

    `/done` reads origin/dev's plan from a copy under ~/.cache; `relative_to`
    raised for it and `unclaimed` exited 1, a real finding's code (#1250).
    """
    try:
        return path.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def cmd_unclaimed(plan: PlanIndex) -> int:
    issues = fetch_issues(state="open")
    survivors, exempt, packages = _unclaimed(plan, issues, fetch_packages())
    _report_exempt(exempt)
    _report_packages(packages)
    if not survivors:
        print(f"unclaimed: 0 of {len(issues)} open issues are absent from the plan")
        return 0
    print(
        f"::error::{len(survivors)} open issue(s) are in no phase and not in the "
        "'After the tag' list, so the tag would miss them:"
    )
    for number in survivors:
        print(f"  #{number}")
    print(
        "\nGive each one a home in "
        f"{_shown(plan.path)} - a phase roster or the "
        "'After the tag' list - then re-run. A label alone is not a home; the "
        "plan is the source and the labels are derived from it."
    )
    return 1


def cmd_verify(plan: PlanIndex) -> int:
    issues = fetch_issues()
    rc = 0

    open_numbers = {n for n, i in issues.items() if i.state == "OPEN"}
    packages = fetch_packages()
    survivors, exempt, open_packages = _unclaimed(plan, issues, packages)
    _report_exempt(exempt)
    _report_packages(open_packages)
    if survivors:
        rc = 1
        print(f"::error::unclaimed open issues ({len(survivors)}):")
        for number in survivors:
            print(f"  #{number}")
    else:
        print(f"unclaimed: 0 of {len(open_numbers)} open issues")

    # Drift, both directions. A label the plan does not justify is as much a
    # defect as a missing one - it is what makes `gh issue list --label
    # phase:N` disagree with the plan nobody re-read.
    missing: list[str] = []
    extra: list[str] = []
    for number in sorted(plan.scheduled):
        issue = issues.get(number)
        if issue is None:
            missing.append(f"#{number} is scheduled but does not exist")
            continue
        want = plan.label_for(number)
        have = _phase_labels(issue)
        if want not in have:
            missing.append(
                f"#{number} should carry {want}, has {sorted(have) or 'none'}"
            )
        for name in sorted(have - {want}):
            extra.append(f"#{number} carries {name} but the plan puts it in {want}")
    for number, issue in sorted(issues.items()):
        if number in plan.scheduled or number in packages:
            continue
        for name in sorted(_phase_labels(issue)):
            extra.append(f"#{number} carries {name} but the plan schedules it nowhere")

    if missing or extra:
        rc = 1
        print(f"::error::phase-label drift ({len(missing) + len(extra)}):")
        for line in missing + extra:
            print(f"  {line}")
        print("\nRe-run `python scripts/dev/phase_audit.py labels --apply`.")
    else:
        print(f"labels: {len(plan.scheduled)} scheduled issues all carry their phase")

    return rc


def cmd_closers(plan: PlanIndex, rev_range: str, check: bool) -> int:
    """Issues the next sync carries as fixed, whose closing keyword must reach `main`.

    "Fixed" is derived, not asserted: an issue counts if a squash of its phase
    is in `rev_range` and the issue is still OPEN. A v2 phase lands across
    several PRs, so its first squash in range lists every open issue of the
    phase; the output groups them by phase, with the squash count, so a
    half-landed phase reads as one.
    """
    landed = landed_phases(rev_range)
    issues = fetch_issues()
    have = keywords_in_range(rev_range)
    commits = int(_git("rev-list", "--count", rev_range).strip() or 0)

    by_phase: dict[int, list[int]] = {}
    for phase in sorted(landed):
        by_phase[phase] = [
            number
            for number in plan.phases.get(phase, [])
            if number in issues and issues[number].state == "OPEN"
        ]
    expected = [n for numbers in by_phase.values() for n in numbers]
    missing = [n for n in expected if n not in have]
    covered = [n for n in expected if n in have]

    print(f"range               : {rev_range}  ({commits} commits)")
    if landed:
        print(f"landed phases       : {sorted(landed)}")
    else:
        print(f"landed phases       : none (no phase squash in {rev_range})")
    print(f"keywords in range   : {len(have)} distinct issues named")
    print(f"fixed-but-open      : {len(expected)}")
    for phase, numbers in by_phase.items():
        squashes = landed[phase]
        print(
            f"  phase {phase} ({squashes} squash{'es' if squashes != 1 else ''}): "
            f"{_fmt(numbers) or 'none open'}"
        )
    print(f"  covered by a keyword: {len(covered)}  {_fmt(covered)}")
    print(f"  MISSING             : {len(missing)}  {_fmt(missing)}")

    # The second population, which the phase rosters structurally cannot reach.
    # Run unconditionally rather than behind a flag: the whole finding is that
    # the bookkeeping looked done and was not, and a sweep nobody remembers to
    # ask for is the same failure with an extra step. An issue a commit keyword
    # in range covers closes at the sync, so it is not inert (#1078).
    inert = inert_closers(fetch_merged_prs(), issues, have)
    print(f"inert keywords      : {len(inert)} merged PR(s) named an open issue")
    for pr, gap in inert:
        print(f"  PR #{pr.number} (base {pr.base}, {pr.merged_at}) -> {_fmt(gap)}")

    if not missing and not inert:
        print(
            "\nevery issue fixed on dev carries a closing keyword in range, and "
            "no merged PR named an open issue GitHub did not link"
        )
        return 0

    if missing:
        print(
            f"\n{len(missing)} issue(s) belong to a phase with a squash in "
            f"{rev_range} and no closing keyword there, so the sync will not "
            "close them. If one is not fixed yet (a phase still has PRs to "
            "come), it is not missing anything. For the rest, put these "
            "in an individual COMMIT message, one `Closes #N` each. A PR body "
            "targeting `dev` is inert - GitHub records no closing reference for "
            "a PR whose base is not the default branch."
        )
    if inert:
        print(
            f"\n{len(inert)} merged PR(s) name an OPEN issue with a closing "
            "keyword GitHub never recorded, so those issues are fixed and "
            "nothing will close them. Carry the keywords on a bookkeeping "
            "commit, the way #1000's eleven were."
        )
    if not check:
        return 0
    print(
        f"\n::error::{len(missing)} unclosed fixed issue(s) and {len(inert)} "
        f"PR(s) with an inert keyword. Neither will close at the sync."
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--plan", type=Path, default=DEFAULT_PLAN)
    sub = parser.add_subparsers(dest="command", required=True)
    p_derive = sub.add_parser("derive", help="parse the plan; no network")
    p_derive.add_argument("--json", action="store_true", dest="as_json")
    p_labels = sub.add_parser("labels", help="create and apply phase:N labels")
    p_labels.add_argument("--apply", action="store_true")
    sub.add_parser("unclaimed", help="open issues the plan does not mention")
    sub.add_parser("verify", help="unclaimed + label drift; the CI gate")
    p_closers = sub.add_parser(
        "closers", help="issues fixed on dev whose closing keyword must reach main"
    )
    # One range for both questions, what landed and which keywords close it:
    # a separate `--ref` for landing read the v1.1.0 squashes below `main` (#1250).
    p_closers.add_argument(
        "--range", dest="rev_range", default="origin/main..origin/dev"
    )
    p_closers.add_argument("--check", action="store_true", help="exit 1 if any missing")
    args = parser.parse_args(argv)

    try:
        plan = load_plan(args.plan)
    except PlanParseError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2

    if args.command == "derive":
        return cmd_derive(plan, args.as_json)
    if args.command == "labels":
        return cmd_labels(plan, args.apply)
    if args.command == "unclaimed":
        return cmd_unclaimed(plan)
    if args.command == "closers":
        return cmd_closers(plan, args.rev_range, args.check)
    return cmd_verify(plan)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
