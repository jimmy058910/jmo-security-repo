"""J12.1776: a scheduled scan and the Docker wizard use the same policy settings.

Issue #1776 found two ways to start a scan that lose them:

  cron    `jmo schedule install` writes a line for cron, which runs it from the
          user's home folder and not from the project. There is no jmo.yml there,
          so nothing is enforced. Here, the line that was written is run from the
          home folder, as cron runs it. A stand-in keeps it, so the user's own
          crontab is not touched. It must give the same exit code as the same
          scan does by hand from the project. How the line does that is up to JMo
  docker  the wizard's `docker run` has no JMO_POLICY_* variable, so one that the
          user set does not reach the scan. It must pass each one, by name or
          with its value. The command that the wizard runs is checked, and so are
          the script and the Makefile that it can write. A stand-in keeps what
          was run, so no container is started. The GitHub workflow has no
          `docker run`, so it is not judged

docs/POLICY_AS_CODE.md documents the four variables. The policy always fails and
is enforced.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.guides import Unreadable, simple_commands
from jmo_gate.policies import ENFORCED, OWN, Bench, stand_in
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

SETTINGS = {
    "JMO_POLICY_ENABLED": "true",
    "JMO_POLICY_AUTO_EVALUATE": "true",
    "JMO_POLICY_DEFAULT_POLICIES": OWN,
    "JMO_POLICY_FAIL_ON_VIOLATION": "true",
}


def passed(words: list[str]) -> set[str]:
    """The variables that a `docker run` passes on."""
    given = []
    for word, after in zip(words, [*words[1:], ""], strict=True):
        if word in ("-e", "--env"):
            given.append(after)
        elif word.startswith("--env="):
            given.append(word.removeprefix("--env="))
        elif word.startswith("-e") and len(word) > 2:
            given.append(word[2:].removeprefix("="))
    return {one.partition("=")[0] for one in given}


def docker_runs(text: str) -> list[list[str]]:
    """The `docker run` commands in a script or a Makefile."""
    found = []
    for line in text.replace("\\\n", " ").splitlines():
        try:
            found += [
                words
                for words in simple_commands(line.strip().lstrip("@"))
                if words[:2] == ["docker", "run"]
            ]
        except Unreadable:
            continue
    return found


@pytest.mark.row("J12.1776")
def test_every_way_to_scan_uses_the_same_policy_settings(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command], bench: Bench
) -> None:
    run.need_platform("linux", "Linux, for cron and its stand-ins")
    bench.own_policy("allow := false")
    bin_dir = folder / "bin"
    crontab = folder / "crontab.txt"
    stand_in(
        bin_dir / "crontab",
        f'case "$1" in\n'
        f'  -l) [ -f "{crontab}" ] || {{ echo "no crontab" >&2; exit 1; }}\n'
        f'      cat "{crontab}" ;;\n'
        f'  -)  cat > "{crontab}" ;;\n'
        f'  *)  cat "$1" > "{crontab}" ;;\n'
        "esac",
    )
    calls = folder / "docker-calls"
    calls.mkdir()
    stand_in(
        bin_dir / "docker",
        f'call=$(mktemp "{calls}/XXXXXXXX")\nprintf \'%s\\0\' "$@" > "$call"',
    )
    (bin_dir / "jmo").symlink_to(run.bin / "jmo")

    def ask(place: Path, *args: str, **options: object) -> Command:
        return jmo(*args, home=bench.home, cwd=place, bin_dir=bin_dir, **options)

    # cron
    config = f"{ENFORCED}  default_policies: [{OWN}]\n"
    place = bench.step("cron", config)
    repos = place / "repos"
    (repos / "app").mkdir(parents=True)
    (repos / "app" / "app.ts").write_bytes(b"export const answer = 42;\n")
    by_hand = ask(
        place,
        *("scan", "--repos-dir", str(repos)),
        *("--results-dir", "by-hand", "--no-store-history"),
    )
    row.expect_exit(by_hand, 1, "cron-by-hand-control")
    created = ask(
        place,
        *("schedule", "create", "--name", "nightly", "--cron", "0 2 * * *"),
        *("--repos-dir", str(repos), "--backend", "local-cron"),
    )
    installed = ask(place, "schedule", "install", "nightly")
    if row.expect_exit(created, 0, "cron-create-exit") and row.expect_exit(
        installed, 0, "cron-install-exit"
    ):
        row.keep("crontab.txt", crontab)
        with row.reading("the crontab that `jmo schedule install` wrote"):
            lines = crontab.read_text(encoding="utf-8").splitlines()
            (entry,) = [line for line in lines if line.strip() and line[0] != "#"]
            # Cron takes a % as a new line, unless it is written as \%.
            line = entry.split(None, 5)[5].replace("\\%", "%")
        scheduled = row.run(
            ["sh", "-c", line], cwd=bench.home, env=run.env(bench.home, bin_dir)
        )
        row.expect_exit(scheduled, 1, "cron-exit")

    # docker
    place = bench.step("docker")
    target = ("--yes", "--docker", "--target-type", "repo", "--target", "project")
    found: dict[str, list[list[str]]] = {}
    ran = ask(place, "wizard", *target, setting=SETTINGS)
    row.expect_exit(ran, 0, "docker-run-exit")
    # A file name is in the order of `mktemp`, and not of the calls.
    every = [path.read_bytes().decode().split("\0")[:-1] for path in calls.iterdir()]
    found["run"] = [["docker", *argv] for argv in every if argv[:1] == ["run"]]
    for key, option, name in (
        ("script", "--emit-script", "scan.sh"),
        ("make", "--emit-make-target", "Makefile.scan"),
    ):
        done = ask(place, "wizard", *target, option, name, setting=SETTINGS)
        row.keep(name, place / name)
        if row.expect_exit(done, 0, f"docker-{key}-exit"):
            with row.reading(name):
                text = (place / name).read_text(encoding="utf-8")
            found[key] = docker_runs(text)
    for key, commands in found.items():
        if not commands:
            row.problem(f"docker-{key}-none", f"{key}: the wizard has no `docker run`")
        missing = sorted(
            {name for one in commands for name in SETTINGS.keys() - passed(one)}
        )
        if missing:
            row.problem(
                f"docker-{key}-missing",
                f"{key}: the wizard's `docker run` does not pass {', '.join(missing)}",
                detail=missing,
            )
