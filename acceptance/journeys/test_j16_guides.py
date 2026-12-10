"""The J16 rows for the commands in the user guides: one row for each issue.

  J16.1050  `--attest`, `--sign`, `--iac` and `--k8s`, which `jmo scan` does not
            have, and every option written as the start of its name (`--results`)
  J16.1638  every command of `docs/examples/ci-cd-trends.md`, each command of
            `wizard-examples.md` with a word that contains "trends", and every
            `docker run` that mounts /root/.jmo, where the image keeps nothing
  J16.1790  the custom-policy examples
  J16.1795  the history guide's `jmo history` commands
  J16.1920  the history guide's other commands, such as its `jmo scan` commands
  J16.1921  the trends guide's commands, and every other `jmo trends` command
  J16.1922  the `jmo verify` and `jmo attest` commands
  J16.1810  every other documented command

jmo_gate/documented.py says how a command is judged, and jmo_gate/guides.py what
counts as one. A fix changes the guide, or gives the documented behaviour. An
option that is added only so that a command is accepted is no fix: it must be in
the command's `--help`, and where the guide says what it does and that can be
seen cheaply, it must do that. Each row also checks that its guides are still in
reach, against guides.toml.

A group's detail, and with it the signature, is its commands and their files,
and no line numbers. So an edit that only moves a command does not change it.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.documented import ENOUGH, Judged, issue_of, judge, pin_of, report
from jmo_gate.history import query
from jmo_gate.policies import OWN, Bench
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

APP = b"export const answer = 42;\n"
# One finding for jmo-native, so that a history that keeps findings has some.
FLAGGED = (
    b'import OpenAI from "openai";\n'
    b"export const client = new OpenAI({ dangerouslyAllowBrowser: true });\n"
)


def accepted(judged: Judged, issue: str, *words: str) -> bool:
    """Whether a documented command of this issue with all these words is now
    accepted: then what the guide says it does is checked."""
    return any(
        issue_of(command) == issue and all(word in command.argv for word in words)
        for command in judged.accepted
    )


def judged_for(run: Run, row: RowRecord, folder: Path, issue: str) -> Judged:
    judged = judge(run, folder)
    row.keep("mentions.txt", "".join(f"{line}\n" for line in judged.mentions))
    if len(judged.found) < ENOUGH:
        row.problem(
            "few-commands",
            f"only {len(judged.found)} `jmo` commands were found in the guides, and "
            f"there should be at least {ENOUGH}",
            detail={"at_least": ENOUGH},
        )
    report(row, issue, judged, run.inputs.guides)
    # What guides.toml would hold for this commit.
    row.keep("guides-now.json", json.dumps(pin_of(judged), indent=2, sort_keys=True))
    return judged


def scans(folder: Path, jmo: Callable[..., Command], count: int) -> Path:
    """A history database that holds `count` scans, each with a finding."""
    project = folder / "project"
    project.mkdir(exist_ok=True)
    (project / "app.ts").write_bytes(FLAGGED)
    database = folder / "history.db"
    for number in range(count):
        jmo(
            *("scan", "--repo", "project", "--tools", "jmo-native"),
            *("--results-dir", f"results-{number}", "--history-db", database.name),
        )
    return database


@pytest.mark.row("J16.1050")
def test_1050_documented_scan_options_are_real_and_whole(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    judged = judged_for(run, row, folder, "1050")
    project = folder / "project"
    project.mkdir()
    (project / "app.ts").write_bytes(APP)
    base = ("scan", "--repo", "project", "--tools", "jmo-native", "--no-store-history")
    if accepted(judged, "1050", "--attest"):
        done = jmo(*base, "--results-dir", "attested", "--attest")
        if not list((folder / "attested").rglob("*.att.json")):
            row.problem(
                "attest-does-nothing",
                "`jmo scan --attest` is accepted, and writes no attestation",
                command=done,
            )


@pytest.mark.row("J16.1638")
def test_1638_trend_commands_are_accepted_and_mount_nothing_useless(
    run: Run, row: RowRecord, folder: Path
) -> None:
    judged_for(run, row, folder, "1638")


@pytest.mark.row("J16.1790")
def test_1790_custom_policy_examples_are_accepted(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    judged = judged_for(run, row, folder, "1790")
    if accepted(judged, "1790", "report", "--fail-on-policy-violation"):
        # The guide says that this blocks a build when its policy fails.
        bench = Bench(row, folder, jmo, run.home_with(folder / "home", "opa"))
        bench.own_policy("allow := false")
        done = bench.report("enforced", "--policy", OWN, "--fail-on-policy-violation")
        row.expect_exit(done, 1, "fail-on-policy-violation-effect")


@pytest.mark.row("J16.1795")
def test_1795_history_commands_are_accepted(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    judged = judged_for(run, row, folder, "1795")
    keep = accepted(judged, "1795", "prune", "--keep-scans")
    export = accepted(judged, "1795", "export", "--include-findings")
    if not (keep or export):
        return
    database = scans(folder, jmo, 3)
    if keep:
        # "Keep only the N most recent scans": with three, keeping one leaves one.
        # --force, because nothing here can answer the prompt.
        done = jmo(
            *("history", "prune", "--keep-scans", "1", "--force"),
            *("--history-db", database.name),
        )
        with row.reading("history.db"):
            ((left,),) = query(database, "SELECT COUNT(*) FROM scans")
        if left != 1:
            row.problem(
                "keep-scans-effect",
                f"`jmo history prune --keep-scans 1` left {left} of 3 scans",
                detail=left,
                command=done,
            )
    if export:
        # As the guide writes it: to a file, which must then hold the findings.
        done = jmo(
            *("history", "export", "export.json", "--include-findings"),
            *("--history-db", database.name),
        )
        out = folder / "export.json"
        if out.is_file():
            row.keep("export.json", out)
        try:
            has = findings_in(json.loads(out.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            has = False
        if done.exit_code != 0 or not has:
            row.problem(
                "include-findings-effect",
                "`jmo history export export.json --include-findings` is accepted, "
                "and the file that it writes holds no findings",
                command=done,
            )


def findings_in(node: object) -> bool:
    """Whether a JSON document holds a non-empty list called `findings`."""
    if isinstance(node, dict):
        if isinstance(node.get("findings"), list) and node["findings"]:
            return True
        return any(findings_in(value) for value in node.values())
    if isinstance(node, list):
        return any(findings_in(value) for value in node)
    return False


@pytest.mark.row("J16.1920")
def test_1920_the_history_guides_other_commands_are_accepted(
    run: Run, row: RowRecord, folder: Path
) -> None:
    judged_for(run, row, folder, "1920")


@pytest.mark.row("J16.1921")
def test_1921_trend_commands_are_accepted(
    run: Run, row: RowRecord, folder: Path
) -> None:
    judged_for(run, row, folder, "1921")


@pytest.mark.row("J16.1922")
def test_1922_verify_and_attest_commands_are_accepted(
    run: Run, row: RowRecord, folder: Path
) -> None:
    judged_for(run, row, folder, "1922")


@pytest.mark.row("J16.1810")
def test_1810_every_other_documented_command_is_accepted(
    run: Run, row: RowRecord, folder: Path
) -> None:
    judged_for(run, row, folder, "1810")
