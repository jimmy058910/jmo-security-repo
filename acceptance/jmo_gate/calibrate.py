"""Check that the gate can see a broken JMo.

    ./gate-calibrate --repo CLONE --commit COMMIT --out FOLDER [--runner linux]

calibration/ holds deliberately broken versions: each is a small change to
JMo's source, the row that must go red, and the problem that row must report.
Each one becomes a real commit in a scratch repository, and the real `gate`
judges it there.

A red row alone proves nothing, since it may have been red already or be red
for another reason, such as a change that stops JMo from starting. So the same
rows are judged on the unbroken commit first. A broken version counts as caught
only when its row is `fail` with its own problem, and the unbroken row was run
and did not have that problem. A version that takes away something a row needs
says `status = "blocked"`, and its row must then be `blocked` instead.

A row that is red on the unbroken commit, because of an open issue, can only be
checked through a problem it does not have yet, such as one of its controls. Or
a version can be a partial fix of that issue, one that must not turn the row
green. It lists in `leaves` every problem it must leave, and the unbroken commit
must have those and others. It is caught only when the row is left with exactly
those. When the issue is fixed, it is not caught: rewrite it as a wrong version
of the real fix, without `leaves`, or remove it (see README.md).

A row that needs a runner is judged only with `--runner KIND`, as in the gate.
Without it, its versions are listed as not judged and never as caught. Their
changes are still checked against the source.

Exit 0: every broken version that was judged was caught. 1: at least one was not.
2: it could not be decided, for one because a change no longer matches the
source.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

from . import ACCEPTANCE, GateFault, scorecard
from .gate import PASSED, RED, make_work, prepare_out
from .image import DOCKER
from .process import CALLER, inherited, run, sh_command
from .repository import UnsafeTree, export, resolve

KEYS = {"row", "problem", "breaks", "change"}
OPTIONAL = {"status", "leaves"}


@dataclass(frozen=True)
class Broken:
    name: str
    row: str
    problem: str
    breaks: str
    change: list[dict[str, str]]
    status: str = "fail"
    leaves: tuple[str, ...] = ()


def load() -> list[Broken]:
    found = []
    for path in sorted((ACCEPTANCE / "calibration").glob("*.toml")):
        try:
            entry = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise GateFault(f"{path.name} cannot be read: {exc}") from exc
        if set(entry) - OPTIONAL != KEYS:
            raise GateFault(
                f"{path.name} must have {sorted(KEYS)}, and may have {sorted(OPTIONAL)}"
            )
        if entry.get("status", "fail") not in scorecard.RED:
            raise GateFault(f"{path.name}: status must be one of {scorecard.RED}")
        leaves = entry.setdefault("leaves", [])
        if leaves and entry["problem"] not in leaves:
            raise GateFault(f"{path.name}: `leaves` must hold its problem")
        found.append(Broken(path.stem, **{**entry, "leaves": tuple(leaves)}))
    missing = {row.id for row in scorecard.load_rows()} - {b.row for b in found}
    if missing:
        raise GateFault(f"no broken version for {', '.join(sorted(missing))}")
    return found


def commit_broken(broken: Broken, source: Path, target: Path) -> None:
    """Commit the changed tree in a repository of its own. A change whose text
    is not there exactly once is refused, so it cannot silently do nothing."""
    shutil.copytree(source, target, symlinks=True)
    for change in broken.change:
        path = target / change["file"]
        # Bytes in and out: no line ending changes.
        body = path.read_bytes().decode("utf-8") if path.is_file() else ""
        if body.count(change["find"]) != 1:
            raise GateFault(
                f"{broken.name}: {change['file']} holds its text "
                f"{body.count(change['find'])} times, not once. Update "
                f"calibration/{broken.name}.toml to the current source"
            )
        path.write_bytes(
            body.replace(change["find"], change["replace"]).encode("utf-8")
        )
    env = inherited(CALLER) | {
        "HOME": str(target.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    who = ["-c", "user.name=gate-calibrate", "-c", "user.email=gate@example.invalid"]
    for args in (
        ["init", "--quiet"],
        ["add", "--all", "--force"],
        [*who, "commit", "--quiet", "--no-verify", "--message", broken.name],
    ):
        done = run(
            ["git", *args], cwd=target, env=env, timeout=120, scratch=target.parent
        )
        if done.exit_code != 0:
            raise GateFault(f"{broken.name}: git {args[0]} failed: {done.stderr}")


def judge(
    repo: Path, commit: str, out: Path, rows: set[str], runners: list[str]
) -> dict[str, dict]:
    """Run the real gate. Returns each row, with its problems' keys."""
    done = run(
        [*sh_command(ACCEPTANCE / "gate"), "--repo", str(repo), "--commit", commit]
        + ["--out", str(out), "--rows", ",".join(sorted(rows))]
        + (["--runner", ",".join(runners)] if runners else []),
        cwd=out.parent,
        env=inherited((*CALLER, *DOCKER, "JMO_ANSWER_KEYS_DIR", "TMPDIR")),
        timeout=7200,
        scratch=out.parent,
    )
    if done.exit_code not in (0, 1):
        raise GateFault(
            f"the gate exited {done.exit_code} on {out.name}:\n{done.stderr}"
        )
    card = json.loads((out / "scorecard.json").read_text(encoding="utf-8"))
    found = {}
    for row in card["rows"]:
        if row["id"] in rows:
            problems = out / row["evidence"] / "problems.json"
            listed = json.loads(problems.read_text(encoding="utf-8"))
            found[row["id"]] = {**row, "problems": [p["key"] for p in listed]}
    return found


def decide(broken: Broken, before: dict, after: dict) -> tuple[bool, str]:
    if broken.leaves and not set(broken.leaves) < set(before["problems"]):
        return False, "the unbroken commit lacks some of `leaves`, or has no others"
    if not broken.leaves and broken.problem in before["problems"]:
        return False, f"the unbroken commit already has `{broken.problem}`"
    if after["status"] != broken.status:
        return False, f"{broken.row} is {after['status']}, not {broken.status}"
    if broken.problem not in after["problems"]:
        got = ", ".join(after["problems"])
        return False, f"{broken.row} is {broken.status} for another reason: {got}"
    if broken.leaves and set(after["problems"]) != set(broken.leaves):
        got = ", ".join(sorted(set(after["problems"]) ^ set(broken.leaves)))
        return False, f"{broken.row} differs from `leaves` in: {got}"
    return True, after["reason"]


def report(
    results: list[dict], sha: str, out: Path, skipped: list[tuple[Broken, str]]
) -> None:
    body = {
        "schema": 1,
        "commit": sha,
        "broken_versions": results,
        "not_judged": [
            {"name": broken.name, "row": broken.row, "needs": kind}
            for broken, kind in skipped
        ],
    }
    scorecard.write(body, out / "calibration.json")
    lines = [
        f"# Calibration on `{sha}`",
        "",
        "| Broken version | What it breaks | Row | Unbroken | Broken | Caught | Why |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in results:
        cells = [r["name"], r["breaks"], r["row"], r["unbroken"], r["broken"]]
        cells += ["yes" if r["caught"] else "**no**", r["why"]]
        lines.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    if skipped:
        lines += ["", "Not judged here, so not caught:", ""]
        lines += [
            f"- {broken.name} ({broken.row}) needs `--runner {kind}`"
            for broken, kind in skipped
        ]
    (out / "calibration.md").write_bytes(("\n".join(lines) + "\n").encode("utf-8"))


def calibrate(
    repo: Path, commit: str, out: Path, work: Path, runners: list[str]
) -> bool:
    every = load()
    rows = scorecard.load_rows()
    here = set(scorecard.ids_here(rows, runners))
    kinds = {row.id: row.where for row in rows}
    versions = [broken for broken in every if broken.row in here]
    skipped = [(b, kinds[b.row]) for b in every if b.row not in here]
    unbroken = resolve(repo, commit, work)
    sha = unbroken.sha
    source = work / "source"
    try:
        export(unbroken, source, work)
    except UnsafeTree as exc:
        raise GateFault(f"{sha} cannot be written out safely: {exc}") from exc
    # All of them before any run, so a stale change stops this at once.
    for broken in every:
        commit_broken(broken, source, work / broken.name)

    base = judge(repo, sha, out / "unbroken", {b.row for b in versions}, runners)
    for row in base.values():
        if row["status"] == "blocked":
            raise GateFault(
                f"{row['id']} is blocked on the unbroken commit: {row['reason']}"
            )
    results = []
    for broken in versions:
        before = base[broken.row]
        after = judge(
            work / broken.name, "HEAD", out / broken.name, {broken.row}, runners
        )
        after = after[broken.row]
        caught, why = decide(broken, before, after)
        results.append(
            {
                "name": broken.name,
                "breaks": broken.breaks,
                "row": broken.row,
                "problem": broken.problem,
                "unbroken": before["status"],
                "broken": after["status"],
                "caught": caught,
                "why": why,
                "signature": after["signature"],
            }
        )
        word = "caught" if caught else "NOT CAUGHT"
        print(f"{word:10}  {broken.row}  {broken.name}: {why}", flush=True)
    for broken, kind in skipped:
        print(f"not judged  {broken.row}  {broken.name}: needs --runner {kind}")
    report(results, sha, out, skipped)
    return all(r["caught"] for r in results)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="gate-calibrate",
        description="Check that the gate sees each deliberately broken JMo.",
        allow_abbrev=False,
    )
    parser.add_argument("--repo", required=True, help="a git clone of JMo")
    parser.add_argument("--commit", required=True, help="a commit to break")
    parser.add_argument("--out", required=True, help="where the results go")
    parser.add_argument("--runner", help="what kind of runner this host is")
    args = parser.parse_args(argv)
    out = Path(args.out).resolve()
    work = None
    try:
        runners = scorecard.runner_kinds(args.runner)
        prepare_out(out)
        (out / "evidence").rmdir()  # each run of the gate has its own
        (out / "calibration.json").unlink(missing_ok=True)
        (out / "calibration.md").unlink(missing_ok=True)
        work = make_work(out)
        repo = Path(args.repo).resolve()
        caught = calibrate(repo, args.commit, out, work, runners)
        return PASSED if caught else RED
    except GateFault as fault:
        print(f"gate-calibrate: could not decide: {fault}", file=sys.stderr)
        return 2
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)
