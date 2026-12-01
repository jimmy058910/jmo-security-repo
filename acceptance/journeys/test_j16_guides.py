"""J16.a: every `jmo` command in the user guides is accepted.

Accepted means that the installed `jmo` can parse the command's arguments. It is
not run: jmo_gate/parse_only.py stops it as soon as they are parsed. So a command
that is accepted may still fail when it runs, for one because a file in its
example does not exist. jmo_gate/guides.py says what the guides are, and what
counts as a command in them.

Each rejected command is grouped by the open issue that covers it, and each group
is a problem of its own. `COVERS` is the only place that says so. A group's
detail, and with it the signature, is its commands and their files, and no line
numbers. So an edit that only moves a command does not change the signature.

Two more things are wrong in the guides, and are in issues that this row has. The
signed triage does not grade them, so they are only listed in the evidence:

  abbreviated.txt  options that are not written in full, such as `--results`.
                   `jmo` accepts them today (#1050)
  root-mounts.txt  `docker run` commands that mount /root/.jmo, where the image
                   keeps nothing (#1638)
"""

from __future__ import annotations

import json
import os
import shlex
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate import ACCEPTANCE
from jmo_gate.guides import Found, guides, read_text
from jmo_gate.process import run as run_command
from jmo_gate.product import Run
from jmo_gate.record import Blocked, RowRecord

# Which issue covers a rejected command. The first that matches is the one. The
# last has no issue yet. When it is filed, put its number here and in rows.toml.
NOT_FILED = "no-issue"
COVERS: tuple[tuple[str, Callable[[Found], bool]], ...] = (
    ("1790", lambda c: c.file == "docs/examples/custom-policy-examples.md"),
    ("1638", lambda c: c.file == "docs/examples/ci-cd-trends.md"),
    (
        "1638",
        lambda c: (
            c.file == "docs/examples/wizard-examples.md"
            and any("trends" in word for word in c.argv)
        ),
    ),
    (
        "1795",
        lambda c: c.file == "docs/HISTORY_GUIDE.md" and c.argv[:1] == ("history",),
    ),
    (
        "1050",
        lambda c: (
            c.argv[:1] in (("scan",), ("ci",))
            and bool({"--attest", "--sign", "--iac", "--k8s"} & set(c.argv))
        ),
    ),
    (NOT_FILED, lambda c: True),
)
# Asked first, with what each must get. The first two are harmless if `jmo` should
# run them. The third is only asked when both were parsed, and there `scan` has an
# empty folder: a `jmo scan` that takes any option would accept each guide's.
CANARIES = {
    ("--no-such-option",): "rejected",
    ("adapters", "list"): "accepted",
    ("scan", "--repo", ".", "--no-such-option"): "rejected",
}
# dev had 770 commands when this was written. Far fewer means that they were not
# found, and not that the guides are right.
ENOUGH = 400


def all_judged(verdicts: list[str], asked: int) -> bool:
    """Whether every command was judged, and the canaries as expected."""
    expected = list(CANARIES.values())
    return (
        len(verdicts) == asked
        and "unparsed" not in verdicts  # the last one can be
        and verdicts[: len(expected)] == expected
    )


def issue_of(command: Found) -> str:
    return next(issue for issue, covers in COVERS if covers(command))


@pytest.mark.row("J16.a")
def test_every_documented_command_is_accepted(
    run: Run, row: RowRecord, folder: Path
) -> None:
    run.need_jmo()
    if not hasattr(os, "fork"):
        raise Blocked("wrong-host", "this row needs os.fork", detail="os.fork")
    source = run.source_copy(folder / "source")
    found: list[Found] = []
    mentions: list[str] = []
    for name in guides(source):
        commands, others = read_text(name, (source / name).read_text("utf-8"))
        found += commands
        mentions += others
    row.keep("mentions.txt", "".join(f"{line}\n" for line in mentions))
    if len(found) < ENOUGH:
        row.stop(
            "few-commands",
            f"only {len(found)} `jmo` commands were found in the guides, and "
            f"there should be at least {ENOUGH}",
            detail={"at_least": ENOUGH},
        )

    asked = [*CANARIES, *(command.argv for command in found)]

    def ask(*mode: str) -> list[list[str]]:
        place = folder / "-".join(("parse", *mode))
        for name in ("home", "cwd", "path"):
            (place / name).mkdir(parents=True)
        (place / "commands.json").write_text(json.dumps(asked), encoding="utf-8")
        python = run.product_program()
        done = row.ran(
            run_command(
                [str(python), "-I", "-B", str(ACCEPTANCE / "jmo_gate/parse_only.py")]
                + [str(place / "commands.json"), str(place / "results.json"), *mode],
                cwd=place / "cwd",
                # No PATH, so nothing it might run by mistake can start a program.
                env=run.env(place / "home") | {"PATH": str(place / "path")},
                timeout=300,
                scratch=run.tmp,
            )
        )
        try:
            results = json.loads((place / "results.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            results = []
        verdicts = [result[0] for result in results]
        if not all_judged(verdicts, len(asked)):
            at = len(results)
            stopped = shlex.join(["jmo", *asked[at - 1]]) if at > 0 else "the start"
            raise Blocked(
                "cannot-ask",
                "what `jmo` accepts cannot be judged without running it: its "
                f"arguments were not parsed as expected, at {stopped}",
                detail={
                    "canaries": verdicts[: len(CANARIES)],
                    "all": at == len(asked),
                },
                commands=[done],
            )
        return results[len(CANARIES) :]

    normal, exact = ask(), ask("exact")
    groups: dict[str, list[tuple[Found, str]]] = {}
    abbreviated = []
    for command, (verdict, said), (whole, _) in zip(found, normal, exact, strict=True):
        shown = f"{command.file}:{command.line}: {shlex.join(['jmo', *command.argv])}"
        if verdict != "accepted":
            last = (said.strip().splitlines() or ["it said nothing"])[-1]
            groups.setdefault(issue_of(command), []).append(
                (command, f"{shown}\n    {last}")
            )
        elif whole != "accepted":
            abbreviated.append(shown)
    row.keep("abbreviated.txt", "".join(f"{line}\n" for line in abbreviated))
    row.keep(
        "root-mounts.txt",
        "".join(
            f"{c.file}:{c.line}\n"
            for c in found
            if any("/root/.jmo" in mount for mount in c.mounts)
        ),
    )
    total = sum(map(len, groups.values()))
    row.keep("counts.json", json.dumps({k: len(v) for k, v in groups.items()}) + "\n")
    order = list(dict.fromkeys(issue for issue, _ in COVERS))
    for issue in sorted(groups, key=order.index):
        rejected = groups[issue]
        name = "no open issue" if issue == NOT_FILED else f"#{issue}"
        row.keep(f"rejected-{issue}.txt", "".join(f"{text}\n" for _, text in rejected))
        listed = "; ".join(
            f"{c.file}:{c.line} `{shlex.join(['jmo', *c.argv])}`" for c, _ in rejected
        )
        row.problem(
            f"rejected-{issue}",
            f"{len(rejected)} of the {total} rejected commands (of {len(found)}) "
            f"have {name}: {listed}",
            detail=sorted([c.file, *c.argv] for c, _ in rejected),
        )
