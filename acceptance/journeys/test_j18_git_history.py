"""J18: a secret in a deleted commit is found.

The v2.0.0 design spec, Success criteria: "A secret that exists only in a deleted
commit is reported with its commit hash." README.md and docs/TOOLS.md say that
TruffleHog and Gitleaks read the git history and name the commit that added each
secret. docs/KNOWN_LIMITATIONS.md says the same of one that was later removed.

The fixture has four commits. The second adds a file with a made-up token, the
third removes the file, and the first and the last do neither. So a tool that
names the first commit, or the latest, is wrong. Each scanner that JMo installed
is first run by itself on the fixture, and its own output says which commit
added the secret. If one of them does not name the commit the fixture was made
with, the row is `blocked`.

JMo then scans it with each scanner, and with both. With both, it could merge
their two findings and lose the commit. The finding must hold the whole commit id.
Its `raw` is left out, because it is the scanner's record.

TruffleHog can verify a secret by using it. The token is made up, and TruffleHog
is told not to verify here. JMo does not verify unless it is asked to
(docs/USER_GUIDE.md). The token is kept out of the evidence, where CI publishes
it: both scanners print what they find.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.process import CALLER, Command, inherited
from jmo_gate.process import run as run_command
from jmo_gate.product import EXE, Run
from jmo_gate.record import Blocked, RowRecord

SECRET_FILE = "deploy.env"
WHO = ("Gate", "gate@example.invalid")


def token() -> str:
    """Shaped like a GitHub token, and made here so that no file holds one."""
    return "ghp" + "_" + hashlib.sha256(b"made up for J18").hexdigest()[:36]


def make_history(project: Path, scratch: Path) -> str:
    """Make the fixture. Returns the id of the commit that added the secret. Its
    dates and its author are fixed, so the id is the same on every run."""
    project.mkdir()
    env = inherited(CALLER) | {
        "HOME": str(scratch),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    for who in ("AUTHOR", "COMMITTER"):
        env |= {f"GIT_{who}_NAME": WHO[0], f"GIT_{who}_EMAIL": WHO[1]}

    def git(*args: str, **more: str) -> str:
        done = run_command(
            ["git", *args], cwd=project, env=env | more, timeout=60, scratch=scratch
        )
        if done.exit_code != 0:
            raise RuntimeError(f"git {args[0]} failed: {done.stderr}")
        return done.stdout.strip()

    def commit(day: int, message: str) -> str:
        when = f"2026-01-{day:02d}T12:00:00+0000"
        git("add", "--all")
        git(
            *("-c", "core.autocrlf=false", "commit", "--quiet", "--message", message),
            GIT_AUTHOR_DATE=when,
            GIT_COMMITTER_DATE=when,
        )
        return git("rev-parse", "HEAD")

    git("-c", "init.defaultBranch=main", "init", "--quiet")
    git("config", "core.autocrlf", "false")
    (project / "README.md").write_bytes(b"# A project\n")
    commit(1, "first")
    secret = project / SECRET_FILE
    secret.write_bytes(f"GITHUB_TOKEN={token()}\n".encode())
    added = commit(2, "add the deploy settings")
    secret.unlink()
    commit(3, "remove the deploy settings")
    (project / "app.py").write_bytes(b"print('hello')\n")
    commit(4, "last")
    return added


def in_gitleaks(report: str) -> set[tuple[str, str]]:
    """(file, commit) of each secret, as `gitleaks git` writes them."""
    return {(str(one["File"]), str(one["Commit"])) for one in json.loads(report)}


def in_trufflehog(lines: str) -> set[tuple[str, str]]:
    """The same for `trufflehog git`, which also logs lines of another kind."""
    found = set()
    for line in lines.splitlines():
        record = json.loads(line)
        if "DetectorName" in record:
            git = record["SourceMetadata"]["Data"]["Git"]
            found.add((str(git["file"]), str(git["commit"])))
    return found


@pytest.mark.row("J18")
def test_a_secret_in_a_deleted_commit_is_found(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    tools = run.history_tools
    for tool in ("gitleaks", "trufflehog"):
        run.need_from(tools, tool)
    home = tools.home
    project = folder / "project"
    added = make_history(project, run.tmp)
    expected = {(SECRET_FILE, added)}

    def alone(tool: str, *args: str) -> Command:
        done = run_command(
            [str(home / ".jmo" / "bin" / f"{tool}{EXE}"), *args],
            cwd=project,
            env=run.env(home),
            timeout=120,
            scratch=run.tmp,
        )
        hidden = {
            part: getattr(done, part).replace(token(), "<made-up token>")
            for part in ("stdout", "stderr")
        }
        row.save(dataclasses.replace(done, **hidden))
        return done

    # Outside the project, because JMo would scan it too.
    report = folder / "gitleaks.json"
    gitleaks = alone(
        *("gitleaks", "git", ".", "--report-format", "json", "--no-banner"),
        *("--report-path", str(report), "--exit-code", "0"),
    )
    trufflehog = alone(
        *("trufflehog", "git", project.as_uri(), "--json"),
        *("--no-verification", "--no-update"),
    )
    found: dict[str, set[tuple[str, str]]] = {"gitleaks": set(), "trufflehog": set()}
    try:
        found["gitleaks"] = in_gitleaks(report.read_text(encoding="utf-8"))
        found["trufflehog"] = in_trufflehog(trufflehog.stdout)
    except (OSError, ValueError, LookupError, TypeError):
        pass
    row.keep(
        "expected.json",
        json.dumps({name: sorted(one) for name, one in found.items()}, indent=2),
    )
    for name, command in (("gitleaks", gitleaks), ("trufflehog", trufflehog)):
        if found[name] != expected:
            raise Blocked(
                "no-reference",
                f"{name} itself did not name the commit that added the secret",
                detail=name,
                commands=[dataclasses.replace(command, stdout="", stderr="")],
            )

    for name, chosen in (
        ("gitleaks", "gitleaks"),
        ("trufflehog", "trufflehog"),
        ("both", "gitleaks,trufflehog"),
    ):
        done = jmo(
            *("scan", "--repo", "project", "--tools", chosen),
            *("--results-dir", f"results-{name}", "--no-store-history"),
            home=home,
        )
        if not row.expect_exit(done, 0, f"{name}-exit"):
            continue
        summary = folder / f"results-{name}" / "summaries" / "findings.json"
        with row.reading(f"results-{name}/summaries/findings.json"):
            findings = json.loads(summary.read_text(encoding="utf-8"))["findings"]
            here = [
                json.dumps({key: part for key, part in one.items() if key != "raw"})
                for one in findings
                if str(one["location"]["path"]) == SECRET_FILE
            ]
        if not here:
            row.problem(
                f"{name}-lost",
                f"{name}: `jmo scan` exited 0, and did not report the secret that "
                "a later commit removed",
                command=done,
            )
        elif not any(added in text for text in here):
            row.problem(
                f"{name}-no-commit",
                f"{name}: `jmo scan` reported the secret, and not the commit that "
                "added it",
                command=done,
            )
