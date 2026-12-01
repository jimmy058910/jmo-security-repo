"""What the policy journeys (J11 and the J12 rows) share.

Each step gets a folder of its own, with its own jmo.yml and its own copy of the
results. A report rewrites the secret scanners' raw files, so two reports on one
copy would not read the same input. These folders are gone after the run, so
what a step was given is kept in the row's evidence.

The planted finding is a record as TruffleHog writes it, with the fields of a
real 3.99.7 capture. It holds no credential. No scanner is run, because
TruffleHog verifies a secret by using it.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from .process import Command
from .record import RowRecord
from .scorecard import Row

ZERO_SECRETS = "zero-secrets"
# A policy of the user's own, which docs/POLICY_AS_CODE.md says goes in
# ~/.jmo/policies. Its name is in no other text JMo prints.
OWN = "gatecheck"
ENFORCED = "policy:\n  fail_on_violation: true\n"


def trufflehog_record(verified: bool) -> str:
    return json.dumps(
        {
            "SourceMetadata": {"Data": {"Filesystem": {"file": "app.py", "line": 1}}},
            "SourceID": 1,
            "SourceType": 15,
            "SourceName": "trufflehog - filesystem",
            "DetectorType": 2,
            "DetectorName": "AWS",
            "DecoderName": "PLAIN",
            "Verified": verified,
            "VerificationFromCache": False,
            "Raw": "not-a-real-secret",
            "RawV2": "",
            "Redacted": "",
            "ExtraData": None,
            "StructuredData": None,
        }
    )


# A plain line that is a warning or an error, such as argparse's. It must start
# the line: a traceback's frames are indented, and name their exception first.
_PLAIN = re.compile(r"^(?:[\w./ -]+: )?(?:error|warning):|^(?:ERROR|WARN|WARNING)\b")


class Line(NamedTuple):
    text: str
    complains: bool  # whether it is a warning or an error


def said(command: Command) -> list[Line]:
    """What a command printed, one message each. JMo logs JSON lines by default,
    which escape some characters, so those lines are read and not searched."""
    lines = []
    for line in (command.stdout + "\n" + command.stderr).splitlines():
        try:
            entry = json.loads(line)
            level, text = str(entry["level"]).upper(), str(entry["msg"])
            complains = level in ("WARN", "WARNING", "ERROR", "CRITICAL")
            lines.append(Line(text, complains))
        except (ValueError, LookupError, TypeError):
            lines.append(Line(line, _PLAIN.match(line) is not None))
    return lines


def complaints(command: Command, control: Command | None = None) -> list[str]:
    """Its warnings and errors, without any that `control` gave too. Those are
    routine: an enforced policy that fails says `fail_on_violation=True` in an
    error, so a key of that name must be named by some other line."""
    routine = {line.text for line in said(control)} if control else set()
    return [
        line.text
        for line in said(command)
        if line.complains and line.text not in routine
    ]


def names(text: str, word: str) -> bool:
    """Whether `text` has `word`, and not just a longer word that holds it."""
    found = rf"(?<![\w-]){re.escape(word)}(?![\w-])"
    return re.search(found, text, re.IGNORECASE) is not None


def expect_named(
    row: RowRecord,
    command: Command,
    word: str,
    key: str,
    control: Command | None = None,
) -> None:
    """A warning or an error must name `word`, and one that `control` did not
    give: see `complaints`."""
    if not any(names(text, word) for text in complaints(command, control)):
        row.problem(
            key,
            f"{key}: no warning or error of `{shlex.join(command.argv)}` names {word}",
            detail=word,
            command=command,
        )


def stand_in(path: Path, script: str) -> Path:
    """A program that takes another's place. `script` is for /bin/sh."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(f"#!/bin/sh\n{script}\n".encode())
    path.chmod(0o755)
    return path


def decided_exit(rows: Iterable[Row], row: RowRecord, warned: int) -> int:
    """The exit code for a mistake whose outcome is not decided yet, by the row's
    `on_mistake` in rows.toml. `warned` is the code if JMo only warns."""
    (choice,) = [one.on_mistake for one in rows if one.id == row.row_id]
    return {"refuse": 2, "fail": 1, "warn": warned}[choice]


@dataclass(frozen=True)
class Bench:
    """Runs `jmo` for the policy journeys."""

    row: RowRecord
    folder: Path
    jmo: Callable[..., Command]
    home: Path  # with OPA installed, and nothing else

    def own_policy(self, rule: str, name: str = "policy") -> None:
        """Make the user's own policy this rule. `name` is its evidence's."""
        text = (
            f"package jmo.policy.{OWN}\n\n"
            f'metadata := {{"name": "{OWN}", "version": "1.0.0"}}\n\n{rule}\n'
        )
        path = self.home / ".jmo" / "policies" / f"{OWN}.rego"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
        self.row.keep(f"{name}.rego", text)

    def step(self, name: str, config: str | None = None) -> Path:
        """A new folder for one command. With no `config` it has no jmo.yml."""
        place = self.folder / name
        (place / "project").mkdir(parents=True)
        # The built-in checks read this file and find nothing in it.
        (place / "project" / "app.ts").write_bytes(b"export const answer = 42;\n")
        if config is not None:
            (place / "jmo.yml").write_bytes(config.encode())
            self.row.keep(f"{name}-jmo.yml", config)
        return place

    def report(
        self,
        name: str,
        *args: str,
        config: str | None = None,
        verified: bool = True,
        place: Path | None = None,
        **options: object,
    ) -> Command:
        """`jmo report` on one secret, verified or not."""
        place = place or self.step(name, config)
        raw = place / "results" / "individual-repos" / "app" / "trufflehog.json"
        raw.parent.mkdir(parents=True)
        raw.write_bytes(f"{trufflehog_record(verified)}\n".encode())
        self.row.keep(f"{name}-trufflehog.json", raw)
        return self.run("report", "results", *args, place=place, **options)

    def scan(
        self,
        command: str,
        name: str,
        *args: str,
        config: str | None = None,
        **options: object,
    ) -> Command:
        """`jmo scan` or `jmo ci`, on a project in which nothing is found."""
        return self.run(
            *(command, "--repo", "project", "--tools", "jmo-native", *args),
            *("--results-dir", "results", "--no-store-history"),
            place=self.step(name, config),
            **options,
        )

    def run(
        self,
        *args: str,
        place: Path,
        home: Path | None = None,
        setting: Mapping[str, str] | None = None,
        bin_dir: Path | None = None,
    ) -> Command:
        return self.jmo(
            *args,
            home=home or self.home,
            cwd=place,
            setting=setting,
            bin_dir=bin_dir,
        )
