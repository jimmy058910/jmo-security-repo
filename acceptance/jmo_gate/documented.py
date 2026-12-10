"""What the installed `jmo` makes of the commands in the user guides. The J16 rows
for #1050, #1638, #1790, #1795, #1920, #1921, #1922 and #1810 share it.

Each documented command is asked of the installed `jmo` with
jmo_gate/parse_only.py, which runs none of them. Each option that an accepted
command uses must be in that command's `--help`: an option that is hidden, or a
catch-all argument that takes it, would let a command parse with no change to
what JMo does. The commands are asked once more with options in full, which
finds the ones that work only because argparse takes the start of an option's
name.

guides.toml pins the guides as dev had them: for each guide, its commands, its
syntax summaries, and how many of its commands were wrong in some way. A guide
that leaves the set, fewer commands than a fix can explain, or more summaries,
takes commands out of reach. That is a problem of the rows whose issue had
commands in that guide.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import ACCEPTANCE
from .guides import Found, decode, guides, read_all
from .process import Command, run
from .record import Blocked, RowRecord

# Which issue covers a command. The first that matches is the one.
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
    ("1920", lambda c: c.file == "docs/HISTORY_GUIDE.md"),
    (
        "1921",
        lambda c: c.file == "docs/TRENDS_GUIDE.md" or c.argv[:1] == ("trends",),
    ),
    ("1922", lambda c: c.argv[:1] in (("verify",), ("attest",))),
    ("1810", lambda c: True),
)
ISSUES = tuple(dict.fromkeys(issue for issue, _ in COVERS))
# Asked first, with what each must get. The first two are harmless if `jmo` should
# run them. The third is only asked when both were parsed, and there `scan` has an
# empty folder: a `jmo scan` that takes any option would accept each guide's.
CANARIES = {
    ("--no-such-option",): "rejected",
    ("adapters", "list"): "accepted",
    ("scan", "--repo", ".", "--no-such-option"): "rejected",
}
# dev had 769 commands when this was written. Far fewer means that they were not
# found, and not that the guides are right.
ENOUGH = 400
_OPTION = re.compile(r"--?[A-Za-z][\w-]*")


@dataclass
class Red:
    """What is wrong with one documented command."""

    command: Found
    key: str  # rejected, abbreviated, root-mount, hidden-option
    said: str


# Each of these belongs to one issue, wherever it is.
KIND_ISSUE = {"abbreviated": "1050", "root-mount": "1638"}


def issue_of(command: Found) -> str:
    return next(issue for issue, covers in COVERS if covers(command))


def owner(red: Red) -> str:
    """The issue that a wrong command belongs to."""
    return KIND_ISSUE.get(red.key) or issue_of(red.command)


def shown(command: Found) -> str:
    return f"{command.file}:{command.line}: {shlex.join(['jmo', *command.argv])}"


def subcommand(argv: tuple[str, ...]) -> tuple[str, ...]:
    """The words before the first option, whose `--help` says what it takes."""
    words: list[str] = []
    for word in argv:
        if word.startswith("-"):
            break
        words.append(word)
    return tuple(words)


def options(argv: tuple[str, ...]) -> list[str]:
    return [
        word.split("=")[0] for word in argv if _OPTION.fullmatch(word.split("=")[0])
    ]


def in_help(option: str, text: str) -> bool:
    return re.search(rf"(?<![\w-]){re.escape(option)}(?![\w-])", text) is not None


def all_judged(verdicts: list[str], asked: int) -> bool:
    """Whether every command was judged, and the canaries as expected."""
    expected = list(CANARIES.values())
    return (
        len(verdicts) == asked
        and "unparsed" not in verdicts  # the last one can be
        and verdicts[: len(expected)] == expected
    )


@dataclass
class Judged:
    found: list[Found] = field(default_factory=list)
    red: list[Red] = field(default_factory=list)
    accepted: list[Found] = field(default_factory=list)
    mentions: list[str] = field(default_factory=list)
    not_utf8: list[str] = field(default_factory=list)
    # guide: [commands, summaries]
    counts: dict[str, list[int]] = field(default_factory=dict)
    commands: list[Command] = field(default_factory=list)


def judge(run_: Any, folder: Path) -> Judged:
    """Judge every documented command once a run, whichever row asks first. A
    reason that nothing can be judged is kept and raised to each row."""
    cache = run_.__dict__.setdefault("documented", {})
    if "result" not in cache:
        try:
            cache["result"] = _judge(run_, folder)
        except Blocked as blocked:
            cache["result"] = blocked
    result = cache["result"]
    if isinstance(result, Blocked):
        raise result
    return result


def _judge(run_: Any, folder: Path) -> Judged:
    run_.need_jmo()
    source = run_.source_copy(folder / "guides-source")
    judged = Judged()
    for name in guides(source):
        text, valid = decode((source / name).read_bytes())
        if not valid:
            judged.not_utf8.append(name)
        commands, mentions, summaries = read_all(name, text)
        judged.found += commands
        judged.mentions += mentions
        judged.counts[name] = [len(commands), summaries]

    asked = [*CANARIES, *(command.argv for command in judged.found)]

    def ask(argvs: list[tuple[str, ...]], *mode: str) -> list[list[str]]:
        place = folder / "-".join(("parse", str(len(judged.commands)), *mode))
        for name in ("home", "cwd", "path"):
            (place / name).mkdir(parents=True)
        (place / "commands.json").write_text(json.dumps(argvs), encoding="utf-8")
        done = run(
            [str(run_.product_program()), "-I", "-B"]
            + [str(ACCEPTANCE / "jmo_gate" / "parse_only.py")]
            + [str(place / "commands.json"), str(place / "results.json"), *mode],
            cwd=place / "cwd",
            # No PATH, so nothing it might run by mistake can start a program.
            env=run_.env(place / "home") | {"PATH": str(place / "path")},
            timeout=300,
            scratch=run_.tmp,
        )
        judged.commands.append(done)
        try:
            results = json.loads((place / "results.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            results = []
        verdicts = [result[0] for result in results]
        if not all_judged(verdicts, len(argvs)):
            at = len(results)
            canaries = verdicts[: len(CANARIES)]
            if canaries != list(CANARIES.values())[: len(canaries)]:
                where = f"a harmless command was {dict(zip(CANARIES, canaries))}"
            else:
                last = shlex.join(["jmo", *argvs[at - 1]]) if at > 0 else "the start"
                where = f"it stopped at {last}"
            raise Blocked(
                "cannot-ask",
                "what `jmo` accepts cannot be judged without running it: its "
                f"arguments were not parsed as expected ({where})",
                detail={
                    "canaries": verdicts[: len(CANARIES)],
                    "all": at == len(argvs),
                },
                commands=[done],
            )
        return results[len(CANARIES) :]

    normal, exact = ask(asked), ask(asked, "exact")
    paths = sorted(
        {
            subcommand(command.argv)
            for command, (verdict, _) in zip(judged.found, normal, strict=True)
            if verdict == "accepted"
        }
    )
    helps = dict(
        zip(
            paths,
            (said for _, said in ask([*CANARIES, *((*p, "--help") for p in paths)])),
            strict=True,
        )
    )
    for command, (verdict, said), (whole, _) in zip(
        judged.found, normal, exact, strict=True
    ):
        if any("/root/.jmo" in mount for mount in command.mounts):
            judged.red.append(Red(command, "root-mount", "mounts /root/.jmo"))
        if verdict != "accepted":
            last = (said.strip().splitlines() or ["it said nothing"])[-1]
            judged.red.append(Red(command, "rejected", last))
            continue
        judged.accepted.append(command)
        if whole != "accepted":
            judged.red.append(Red(command, "abbreviated", "an option is not in full"))
            continue
        hidden = [
            option
            for option in options(command.argv)
            if not in_help(option, helps[subcommand(command.argv)])
        ]
        if hidden:
            judged.red.append(
                Red(command, "hidden-option", f"not in its --help: {', '.join(hidden)}")
            )
    return judged


def report(row: RowRecord, issue: str, judged: Judged, pins: dict[str, Any]) -> None:
    """Put one issue's problems on its row."""
    for command in judged.commands:
        row.save(command)
    mine = [red for red in judged.red if owner(red) == issue]
    keys = {"rejected": "rejected", "abbreviated": "abbreviated"}
    keys |= {"root-mount": "root-mount", "hidden-option": "hidden-option"}
    for kind in keys:
        these = [red for red in mine if red.key == kind]
        if not these:
            continue
        row.keep(
            f"{kind}.txt",
            "".join(f"{shown(red.command)}\n    {red.said}\n" for red in these),
        )
        listed = "; ".join(
            f"{red.command.file}:{red.command.line} "
            f"`{shlex.join(['jmo', *red.command.argv])}`"
            for red in these
        )
        row.problem(
            kind,
            f"{len(these)} documented commands of #{issue} are {kind}: {listed}",
            detail=sorted([red.command.file, *red.command.argv] for red in these),
        )
    reach(row, issue, judged, pins)


def reach(row: RowRecord, issue: str, judged: Judged, pins: dict[str, Any]) -> None:
    """Whether this issue's guides are still in reach. The pins are dev's."""
    gone, fewer, summaries = [], [], []
    for name, pin in pins.items():
        if issue not in pin["issues"]:
            continue
        if name not in judged.counts:
            gone.append(name)
            continue
        commands, summarised = judged.counts[name]
        if commands < pin["commands"] - pin["red"]:
            fewer.append(name)
        if summarised > pin["summaries"]:
            summaries.append(name)
    unreadable = [
        name
        for name in judged.not_utf8
        if name in pins and issue in pins[name]["issues"]
    ]
    for key, names, what in (
        ("guide-gone", gone, "are no longer among the user guides"),
        ("commands-gone", fewer, "lost more commands than were wrong in them"),
        ("summaries-added", summaries, "have more syntax summaries than they had"),
        ("not-utf8", unreadable, "are not valid UTF-8"),
    ):
        if names:
            row.problem(
                key, f"guides of #{issue} {what}: {', '.join(names)}", detail=names
            )


def pin_of(judged: Judged) -> dict[str, dict[str, Any]]:
    """What guides.toml holds for these guides."""
    red: dict[str, set[tuple[str, int]]] = {}
    issues: dict[str, set[str]] = {}
    for one in judged.red:
        red.setdefault(one.command.file, set()).add(
            (one.command.file, one.command.line, *one.command.argv)
        )  # type: ignore[arg-type]
    for command in judged.found:
        issues.setdefault(command.file, set()).add(issue_of(command))
    for one in judged.red:
        issues.setdefault(one.command.file, set()).add(owner(one))
    return {
        name: {
            "commands": commands,
            "summaries": summaries,
            "red": len(red.get(name, ())),
            "issues": sorted(issues.get(name, ())),
        }
        for name, (commands, summaries) in judged.counts.items()
    }
