#!/usr/bin/env python3
"""Refuse a release unless all four acceptance checks passed on the tagged commit.

    python3 scripts/dev/require_acceptance.py <check-runs.json> <commit>
        [--name <check>]... [--release-run <run id>]

The four are in REQUIRED, below. One run of the Acceptance workflow makes them
all. release.yml's `pre-release-check` gives no --name, so it requires all four;
--name, given once or more, is for a run by hand and replaces them.

release.yml runs this right after the checkout, on what
`gh api ".../commits/<commit>/check-runs?filter=all&per_page=100" --paginate
--slurp` wrote: a JSON array of pages, each with a `check_runs` list, which holds
every check run of the commit. This script reads that file and nothing else, and
uses the standard library only, so the runner's own python3 runs it before
anything is installed.

A run counts for a check if its name is exactly that check's and GitHub Actions
made it. The names begin alike, and none stands in for another. `acceptance-pr`
and its -j03, -j13 and -j14 never count: a commit that reaches `dev` by
fast-forward has the pull request's green checks as well as the push's
(acceptance.yml says why the names differ). Of the runs that count, the newest
check suite decides, and in it the newest run: ordered by check suite id, then
run id, never by a time. A re-run copies its run's `started_at` (two
`acceptance-pr` runs of 093a7858 share one), and GitHub's required checks read
the latest check suite too.

That run passes only when it is `completed` with conclusion `success`. GitHub's
required checks also accept `skipped` and `neutral`; a release does not. It never
waits: `pre-release-check` has ten minutes, and the Docker check's job alone may
take three hours.

Every check is decided, whatever an earlier one gave, and each prints its reason.
The last line is `Passed: ` or `Refused: ` and names, one space between them:
every name when all passed, and otherwise each one that did not.

Exit 0: all passed. 1: at least one was refused, and each could be decided.
2: a check cannot be decided, because its newest run is in the file twice with a
different status or conclusion, or a run of it has no id. The other checks are
still decided, and `Refused: ` names that one too. Also 2, with one message and
no last line of names, because nothing was judged: the file is not the API's
answer, or the commit is not a full sha. The workflow fails the job on 1 and on 2.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# What the Acceptance workflow's release rule makes: the local rows, those that
# install every tool, those that build the Docker image, and the Windows one.
REQUIRED = (
    "acceptance-release",
    "acceptance-release-j03",
    "acceptance-release-j13",
    "acceptance-release-j14",
)
APP = "github-actions"
FULL_SHA = re.compile(r"[0-9a-f]{40}")
# Conclusions that say nothing about the rows: the run did not finish judging.
UNFINISHED = ("cancelled", "timed_out", "stale")


class Unreadable(Exception):
    """The file is not what `gh api --paginate --slurp` writes, or contradicts itself."""


def read_runs(path: Path) -> list[dict]:
    """Every check run on every page of the file."""
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise Unreadable(f"cannot read {path}: {exc}") from exc
    if not text.strip():
        raise Unreadable(f"{path} is empty")
    try:
        pages = json.loads(text)
    except (ValueError, RecursionError) as exc:
        # `--paginate` without `--slurp` glues the pages together as `}{`. A
        # JSONDecodeError is a ValueError, and so is an integer of more than 4300
        # digits; very deep nesting raises RecursionError.
        raise Unreadable(f"{path} is not one JSON document: {exc}") from exc
    if not isinstance(pages, list) or not pages:
        raise Unreadable(f"{path} is not a list of pages, as --slurp writes")
    runs = []
    for number, page in enumerate(pages, 1):
        listed = page.get("check_runs") if isinstance(page, dict) else None
        if not isinstance(listed, list) or not all(isinstance(r, dict) for r in listed):
            raise Unreadable(f"page {number} of {path} has no list of check runs")
        runs.extend(listed)
    return runs


def _order(run: dict) -> tuple[int, int]:
    """(check suite id, run id): newer is greater."""
    suite = run.get("check_suite")
    ids = (suite.get("id") if isinstance(suite, dict) else None, run.get("id"))
    if not all(isinstance(i, int) and not isinstance(i, bool) for i in ids):
        raise Unreadable(f"a run of {run.get('name')} has no check suite id or no id")
    return ids  # type: ignore[return-value]


def decide(runs: list[dict], commit: str, name: str, rerun: str) -> tuple[int, str]:
    """The exit code, and the lines that say why."""
    this_run = f"gh run rerun {rerun} --failed"
    counted = [
        r
        for r in runs
        if r.get("name") == name
        and isinstance(r.get("app"), dict)
        and r["app"].get("slug") == APP
    ]
    if not counted:
        return 1, (
            f"No {name} check run from GitHub Actions on {commit}.\n"
            f"Refused. {name} comes from a push to dev or main, a pull request into "
            "main, or a manual run of the Acceptance workflow. To keep this tag, once "
            "acceptance.yml is on main, start that run from it, gh workflow run "
            "acceptance.yml --ref <the tag>, wait "
            f"until its {name} has finished green, then re-run the failed jobs of this "
            f"release run: {this_run}. Or tag a commit whose {name} is already green."
        )
    newest = max(counted, key=_order)
    for run in counted:
        if run.get("head_sha") != commit:
            return 1, (
                f"A {name} run in the file is for commit {run.get('head_sha')}, "
                f"not {commit}.\nRefused: the check runs were fetched for another commit."
            )
    status, conclusion = newest.get("status"), newest.get("conclusion")
    # Pages fetched while a run changes can hold it twice. Equal copies are one
    # run; copies that disagree leave nothing to decide on.
    suite, run_id = _order(newest)
    for run in counted:
        same = _order(run) == (suite, run_id)
        if same and (run.get("status"), run.get("conclusion")) != (status, conclusion):
            raise Unreadable(
                f"the newest {name} run, check suite {suite} and run {run_id}, is in "
                "the file twice with a different status or conclusion: the fetch "
                "caught it while it was changing.\nRe-run the failed jobs of this "
                f"release run: {this_run}"
            )
    url = newest.get("html_url") or newest.get("details_url") or "(no URL)"
    said = "null" if conclusion is None else conclusion
    found = f"{name} on {commit}: status {status}, conclusion {said}, {url}"
    if status == "completed" and conclusion == "success":
        return 0, f"{found}\nPassed."
    if status != "completed":
        advice = (
            "it has not finished. Wait for it to finish, then re-run the failed "
            f"jobs of this release run: {this_run}"
        )
    elif conclusion == "failure":
        advice = f"it is red. Fix the rows it fails, then tag a commit whose {name} is green."
    else:
        why = "it did not finish" if conclusion in UNFINISHED else "only success passes"
        advice = (
            f"it ended {said}, and {why}. Re-run that Acceptance run, the newest one, "
            f"at {url} (an older one stays in its older check suite), then re-run "
            f"the failed jobs of this release run: {this_run}"
        )
    return 1, f"{found}\nRefused: {advice}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("runs", type=Path, help="what gh api --paginate --slurp wrote")
    ap.add_argument("commit", help="the tagged commit's full sha")
    ap.add_argument(
        "--name", action="append", help="a required check, in place of the four"
    )
    ap.add_argument(
        "--release-run", default="<this run's id>", help="the release run's id"
    )
    args = ap.parse_args(argv)
    if not FULL_SHA.fullmatch(args.commit):
        print(f"{args.commit!r} is not a full commit sha")
        return 2
    try:
        runs = read_runs(args.runs)
    except Unreadable as exc:
        print(f"Cannot decide: {exc}")
        return 2
    codes: dict[str, int] = {}
    for name in args.name or REQUIRED:
        try:
            codes[name], lines = decide(runs, args.commit, name, args.release_run)
        except Unreadable as exc:
            codes[name], lines = 2, f"Cannot decide: {exc}"
        print(lines)
    failed = [name for name, code in codes.items() if code != 0]
    if failed and len(codes) > 1:
        # Each reason above speaks of its own check only.
        print(
            "One run of the Acceptance workflow makes all of these checks, so start "
            "it once at most, and re-run the failed jobs of this release run only "
            "when every one of them is green."
        )
    print(f"Refused: {' '.join(failed)}" if failed else f"Passed: {' '.join(codes)}")
    return max(codes.values())


if __name__ == "__main__":
    sys.exit(main())
