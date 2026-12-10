"""J12.1776: a scheduled scan and the Docker wizard use the same policy settings.

Issue #1776 found two ways to start a scan that lose them:

  cron    `jmo schedule install` writes a line for cron, which runs it from the
          user's home folder and not from the project. There is no jmo.yml there,
          so nothing is enforced. A stand-in keeps the line, so the user's own
          crontab is not touched. Run from the home folder with the user's PATH,
          it must give the same exit code as the same scan by hand from the
          project. How the line does that is up to JMo.
          It must also start where cron starts it: from the home folder, with
          PATH=/usr/bin:/bin and SHELL=/bin/sh, and any variable that the crontab
          sets. Those two folders are the gate's view of them, as for every row,
          without the tools that JMo installs, `crontab` and `docker`. README.md's install puts `jmo` in ~/.local/bin, and so does this
          row. It must exit there as it does with the user's PATH. Measured on
          2026-12-01: the line calls plain `jmo`, and cron's shell says `jmo: not
          found`, exit 127
  docker  the wizard's `docker run` has no JMO_POLICY_* variable, so one that the
          user set does not reach the scan. It must pass each of them by name
          (`-e NAME`), without its value, as #1776 asks. The command that the
          wizard runs is checked, with the variables set. So are the script and
          the Makefile that it writes, with none of them set: those run later,
          on whatever machine, so passing what happens to be set when they are
          written is no fix. A stand-in keeps what was run, so no container is
          started. The GitHub workflow has no `docker run`, so it is not judged

docs/POLICY_AS_CODE.md documents the four variables. The policy always fails and
is enforced.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.guides import Unreadable, simple_commands
from jmo_gate.policies import ENFORCED, OWN, Bench, stand_in
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

# What cron gives a user's job, unless the crontab sets more (man 5 crontab).
CRON_PATH = "/usr/bin:/bin"
ASSIGNMENT = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
SETTINGS = {
    "JMO_POLICY_ENABLED": "true",
    "JMO_POLICY_AUTO_EVALUATE": "true",
    "JMO_POLICY_DEFAULT_POLICIES": OWN,
    "JMO_POLICY_FAIL_ON_VIOLATION": "true",
}


def passed(words: list[str]) -> dict[str, bool]:
    """The variables that a `docker run` passes on, and whether each one comes
    with its value."""
    given = []
    for word, after in zip(words, [*words[1:], ""], strict=True):
        if word in ("-e", "--env"):
            given.append(after)
        elif word.startswith("--env="):
            given.append(word.removeprefix("--env="))
        elif word.startswith("-e") and len(word) > 2:
            given.append(word[2:].removeprefix("="))
    return {one.partition("=")[0]: "=" in one for one in given}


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
    config = f"{ENFORCED}  default_policies: [{OWN}]\ntools: [jmo-native]\n"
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

        # Where README.md's install puts it, and what cron gives the line.
        installed_here = bench.home / ".local" / "bin" / "jmo"
        installed_here.parent.mkdir(parents=True, exist_ok=True)
        installed_here.symlink_to(run.bin / "jmo")
        # Cron's PATH, as the gate's view of those folders: without the tools
        # that JMo installs, `crontab` and `docker`, as every row has it.
        env = {
            "HOME": str(bench.home),
            "LOGNAME": "gate",
            "SHELL": "/bin/sh",
            "PATH": run.host_path,
        }
        for text in lines:  # cron takes a value as it is written
            found = ASSIGNMENT.match(text)
            if found and not text.lstrip().startswith("#"):
                env[found.group(1)] = found.group(2).strip("\"'")
        as_cron = row.run(["/bin/sh", "-c", line], cwd=bench.home, env=env)
        # Cron's environment must not change the answer that the user's gives.
        if as_cron.exit_code != scheduled.exit_code:
            said = (as_cron.stderr.strip().splitlines() or ["nothing"])[-1][:120]
            row.problem(
                "cron-not-started",
                f"where cron runs it, with PATH={CRON_PATH}, the scheduled scan "
                f"exits {as_cron.exit_code}, and with the user's PATH "
                f"{scheduled.exit_code}: {said}",
                detail={"cron": as_cron.exit_code, "user": scheduled.exit_code},
                command=as_cron,
            )

    # docker
    place = bench.step("docker")
    target = ("--yes", "--docker", "--target-type", "repo", "--target", "project")
    found: dict[str, list[list[str]]] = {}
    # Run with the variables set, so the command that runs may use them.
    ran = ask(place, "wizard", *target, setting=SETTINGS)
    row.expect_exit(ran, 0, "docker-run-exit")
    # A file name is in the order of `mktemp`, and not of the calls.
    every = [path.read_bytes().decode().split("\0")[:-1] for path in calls.iterdir()]
    found["run"] = [["docker", *argv] for argv in every if argv[:1] == ["run"]]
    for key, option, name in (
        ("script", "--emit-script", "scan.sh"),
        ("make", "--emit-make-target", "Makefile.scan"),
    ):
        # Written with none of them set: the file runs later, elsewhere.
        done = ask(place, "wizard", *target, option, name)
        row.keep(name, place / name)
        if row.expect_exit(done, 0, f"docker-{key}-exit"):
            with row.reading(name):
                text = (place / name).read_text(encoding="utf-8")
            found[key] = docker_runs(text)
    for key, commands in found.items():
        if not commands:
            row.problem(f"docker-{key}-none", f"{key}: the wizard has no `docker run`")
        names = {}
        for one in commands:
            names |= passed(one)
        missing = sorted(SETTINGS.keys() - names.keys())
        if missing:
            row.problem(
                f"docker-{key}-missing",
                f"{key}: the wizard's `docker run` does not pass {', '.join(missing)}",
                detail=missing,
            )
        valued = sorted(name for name in SETTINGS if names.get(name))
        if valued:
            row.problem(
                f"docker-{key}-values",
                f"{key}: the wizard's `docker run` writes the value of "
                f"{', '.join(valued)}, where #1776 asks for the name alone",
                detail=valued,
            )
