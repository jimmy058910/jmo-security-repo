"""Run the gate for a CI job, and decide whether the job fails.

    python acceptance/ci_check.py pr --base COMMIT --out FOLDER [options]
    python acceptance/ci_check.py release --out FOLDER [options]

It judges the commit that is checked out, HEAD, with HEAD's own journeys. They
are exported first, so they run outside the checkout.

  pr       The gate judges two commits with those journeys: first the one where
           HEAD left the base branch, and then HEAD. The job fails if a row
           that passes on the first does not pass on HEAD. A row that is red on
           both is only reported. The factory's controller uses the same rule.
           The first commit is the merge base and not the base branch's tip. On
           the tip, a row that somebody fixed after HEAD's branch was made
           would count against HEAD.
  release  The gate judges HEAD. The job fails if any row that ran is `fail` or
           `blocked`.

Either way, the job fails if a gate could not run (exit 2), or if its exit code
and its scorecard do not agree. Nothing is run twice to get another answer.

`--rows` and `--runner` go to the gate. An empty value means it was not given, so
a workflow can always pass both.

FOLDER must be new or empty, and outside every checkout. `FOLDER/artifact` is
what to upload: each commit's scorecard, its Markdown, its evidence and what the
gate printed, and summary.md. summary.md is also added to the file that
GITHUB_STEP_SUMMARY names, if there is one.

Exit 0: the job passes. 1: it fails. 2: the check itself could not run.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jmo_gate.process import sh_command
from render_scorecard import cell, render

RED = ("fail", "blocked")


class CannotRun(Exception):
    """The check could not be made, so it has no result."""


@dataclass(frozen=True)
class Judged:
    """What one run of the gate said about one commit."""

    commit: str
    card: dict[str, Any] | None  # None when its result cannot be trusted
    fault: str = ""  # why not


def git(*args: str) -> bytes:
    try:
        done = subprocess.run(["git", *args], capture_output=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CannotRun(f"git {' '.join(args)} did not finish: {exc}") from exc
    if done.returncode != 0:
        said = done.stderr.decode("utf-8", "replace").strip()
        raise CannotRun(f"git {' '.join(args)} failed: {said}")
    return done.stdout


def commit_id(name: str) -> str:
    return git("rev-parse", "--verify", f"{name}^{{commit}}").decode().strip()


def export_journeys(commit: str, target: Path) -> Path:
    """The commit's `acceptance/`, as the contract exports it, with its own line
    endings. Git for Windows usually sets core.autocrlf, and `git archive` obeys
    it. Measured: `sh` then refuses the gate, and its SARIF schema has another
    hash."""
    as_committed = ("-c", "core.autocrlf=false", "-c", "core.eol=lf")
    archive = git(*as_committed, "archive", "--format=tar", commit, "acceptance")
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(target, filter="data")
    return target / "acceptance"


def read(code: int, scorecard: Path, commit: str) -> Judged:
    """What the gate said, or why that cannot be trusted."""
    if code not in (0, 1):
        return Judged(commit, None, f"the gate could not run (exit {code})")
    try:
        card = json.loads(scorecard.read_text(encoding="utf-8"))
        judged = card["candidate"]["commit"]
        statuses = [str(row["status"]) for row in card["rows"]]
        ids = [str(row["id"]) for row in card["rows"]]
    except (OSError, ValueError, LookupError, TypeError) as exc:
        kind = type(exc).__name__
        return Judged(commit, None, f"its scorecard cannot be read ({kind})")
    if judged != commit:
        return Judged(commit, None, f"its scorecard is for {judged}")
    if len(set(ids)) != len(ids) or all(s == "not_run" for s in statuses):
        return Judged(commit, None, "its scorecard has no result, or a row twice")
    if any(s in RED for s in statuses) != (code == 1):
        return Judged(
            commit, None, f"it exited {code}, and its scorecard says otherwise"
        )
    return Judged(commit, card)


def statuses(judged: Judged) -> dict[str, str]:
    assert judged.card is not None
    return {row["id"]: row["status"] for row in judged.card["rows"]}


def regressions(base: Judged, head: Judged) -> list[str]:
    """The rows that pass on the base and do not pass on HEAD. A row that is
    missing on HEAD, or was not run, did not pass."""
    now = statuses(head)
    return [
        row_id
        for row_id, status in statuses(base).items()
        if status == "pass" and now.get(row_id) != "pass"
    ]


def decide(
    mode: str, head: Judged, base: Judged | None = None
) -> tuple[bool, list[str]]:
    """Whether the job passes, and the reasons, as Markdown lines."""
    judged = [("HEAD", head)] + ([("the base", base)] if base else [])
    faults = [f"On {name}, {one.fault}." for name, one in judged if one.card is None]
    if faults:
        return False, faults
    if mode == "release":
        red = [row_id for row_id, status in statuses(head).items() if status in RED]
        if red:
            return False, [f"Red: {', '.join(red)}. Each row must pass."]
        return True, ["Each row that ran passes."]
    assert base is not None
    worse = regressions(base, head)
    before = statuses(base)
    red = [row_id for row_id, status in statuses(head).items() if status in RED]
    still = [row_id for row_id in red if row_id not in worse]
    lines = []
    if worse:
        told = ", ".join(
            f"{row_id} ({before[row_id]} before, "
            f"{statuses(head).get(row_id, 'missing')} now)"
            for row_id in worse
        )
        lines.append(f"**Worse than the base:** {told}.")
    else:
        lines.append("No row that passes on the base fails here.")
    if still:
        lines.append(
            f"Red here, and not passing on the base either: {', '.join(still)}. "
            "They do not fail this job."
        )
    return not worse, lines


def table(head: Judged, base: Judged | None) -> list[str]:
    """One line for each row that ran on either commit."""
    if base is None or base.card is None or head.card is None:
        return []
    before = {row["id"]: row for row in base.card["rows"]}
    lines = ["| Row | Base | HEAD | Same failure |", "|---|---|---|---|"]
    for row in head.card["rows"]:
        was = before.get(row["id"], {"status": "missing", "signature": ""})
        if {was["status"], row["status"]} == {"not_run"}:
            continue
        both = was["status"] in RED and row["status"] in RED
        same = ("yes" if was["signature"] == row["signature"] else "**no**") * both
        lines.append(
            f"| {cell(row['id'])} | {cell(was['status'])} | {cell(row['status'])} "
            f"| {same} |"
        )
    return lines


def summary(mode: str, passed: bool, why: list[str], *judged: Judged | None) -> str:
    head, base = judged
    assert head is not None
    title = "passes" if passed else "fails"
    lines = [f"# Acceptance, {mode}: {title}", "", *(f"- {line}" for line in why), ""]
    if base is not None:
        lines += [f"HEAD is `{head.commit}`, and the base is `{base.commit}`.", ""]
        lines += [*table(head, base), ""]
    for name, one in (("HEAD", head), ("The base", base)):
        if one is not None and one.card is not None:
            lines += [f"## {name}", "", render(one.card).partition("\n\n")[2]]
    return "\n".join(lines) + "\n"


def run_gate(
    journeys: Path, commit: str, name: str, out: Path, options: list[str]
) -> Judged:
    """Run the gate on one commit, and put what it wrote in the artifact."""
    print(f"== the gate, on {name}: {commit}", flush=True)
    here = out / name
    kept = out / "artifact" / name
    kept.mkdir(parents=True)
    repo = git("rev-parse", "--show-toplevel").decode().strip()
    with (kept / "gate.log").open("wb") as log:
        done = subprocess.run(
            [*sh_command(journeys / "gate"), "--repo", repo, "--commit", commit]
            + ["--out", str(here), *options],
            cwd=journeys,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    print((kept / "gate.log").read_text(encoding="utf-8", errors="replace"))
    judged = read(done.returncode, here / "scorecard.json", commit)
    if judged.card is not None:
        shutil.copyfile(here / "scorecard.json", kept / "scorecard.json")
        (kept / "scorecard.md").write_bytes(render(judged.card).encode("utf-8"))
        shutil.copytree(here / "evidence", kept / "evidence")
    return judged


def main(argv: list[str]) -> int:
    # On Windows, Python would print to a pipe in a code page that cannot hold
    # all of the gate's output, and crash.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        prog="ci_check", description="Run the gate for a CI job.", allow_abbrev=False
    )
    parser.add_argument("mode", choices=("pr", "release"))
    parser.add_argument("--base", default="", help="for pr: the base branch's commit")
    parser.add_argument("--out", required=True, help="a new folder for the results")
    parser.add_argument("--rows", default="", help="passed on to the gate")
    parser.add_argument("--runner", default="", help="passed on to the gate")
    args = parser.parse_args(argv)
    if (args.mode == "pr") != bool(args.base):
        parser.error("pr needs --base, and release does not take it")
    out = Path(args.out).resolve()
    options = []
    for name in ("rows", "runner"):
        if getattr(args, name):
            options += [f"--{name}", getattr(args, name)]

    try:
        if out.exists() and any(out.iterdir()):
            raise CannotRun(f"{out} is not empty")
        (out / "artifact").mkdir(parents=True)
        head_id = commit_id("HEAD")
        base_id = ""
        if args.mode == "pr":
            base_id = git("merge-base", commit_id(args.base), head_id).decode().strip()
        journeys = export_journeys(head_id, out / "journeys")
        # The base goes first. What it downloads is there for HEAD too, so a
        # failed download is less likely to look like a regression.
        base = (
            run_gate(journeys, base_id, "base", out, options)
            if args.mode == "pr"
            else None
        )
        head = run_gate(journeys, head_id, "head", out, options)
    except (CannotRun, OSError) as exc:
        print(f"ci_check: could not run: {exc}", file=sys.stderr)
        return 2
    passed, why = decide(args.mode, head, base)
    text = summary(args.mode, passed, why, head, base)
    (out / "artifact" / "summary.md").write_bytes(text.encode("utf-8"))
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "ab") as file:
            file.write(text.encode("utf-8"))
    print("\n".join([f"== {args.mode}: {'passes' if passed else 'fails'}", *why]))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
