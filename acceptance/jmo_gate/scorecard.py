"""The fixed list of rows, and the scorecard made from it.

Every scorecard starts from the whole list, so a row nothing decided is
`not_run` with a reason, and is never left out.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import ACCEPTANCE, GateFault

STATUSES = ("pass", "fail", "blocked", "not_run")
RED = ("fail", "blocked")
ROW_KEYS = (
    "id",
    "promise",
    "status",
    "command",
    "exit_code",
    "expected_source",
    "reason",
    "signature",
    "evidence",
    "issues",
)
# The kinds of host that `--runner` can name. A row's `where` is one of these, or
# "local" when any host can decide it.
RUNNERS = ("linux", "docker", "windows")
LEFT_OUT = "left out by --rows"


@dataclass(frozen=True)
class Row:
    id: str
    promise: str
    where: str
    expected_source: str
    issues: tuple[int, ...]
    build_arg: str = ""  # J13.1341's one setting: see rows.toml


@dataclass(frozen=True)
class Outcome:
    status: str
    command: tuple[str, ...]
    exit_code: int | None
    reason: str
    signature: str


def load_rows(path: Path = ACCEPTANCE / "rows.toml") -> list[Row]:
    try:
        entries = tomllib.loads(path.read_text(encoding="utf-8"))["row"]
        rows = [Row(**{**entry, "issues": tuple(entry["issues"])}) for entry in entries]
    except (OSError, ValueError, LookupError, TypeError) as exc:
        raise GateFault(f"{path.name} cannot be read: {exc}") from exc
    ids = [row.id for row in rows]
    unknown = {row.where for row in rows} - {"local", *RUNNERS}
    unknown |= {
        row.build_arg
        for row in rows
        if row.build_arg and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", row.build_arg)
    }
    if not ids or len(set(ids)) != len(ids) or unknown:
        raise GateFault(
            f"{path.name}: the ids must be unique, each `where` known, and each "
            "`build_arg` a name: "
            f"{ids}, {sorted(unknown)}"
        )
    return rows


def ids_here(rows: Iterable[Row], runners: Iterable[str] = ()) -> list[str]:
    """The rows a host can decide: the local ones, and those of its kinds."""
    kinds = {"local", *runners}
    return [row.id for row in rows if row.where in kinds]


def runner_kinds(asked: str | None) -> list[str]:
    """What `--runner` says this host is. No `--runner` means a local host."""
    if asked is None:
        return []
    kinds = [kind.strip() for kind in asked.split(",")]
    unknown = [kind for kind in kinds if kind not in RUNNERS]
    if unknown:
        raise GateFault(
            f"--runner: no such kind: {', '.join(map(repr, unknown))}. "
            f"The kinds are {', '.join(RUNNERS)}"
        )
    return kinds


def select(rows: list[Row], asked: str | None, runners: Iterable[str]) -> list[str]:
    """The ids of the rows this run decides, in the list's order."""
    here = ids_here(rows, runners)
    if asked is None:
        return here
    names = [name.strip() for name in asked.split(",")]
    unknown = [name for name in names if name not in {row.id for row in rows}]
    if unknown:
        raise GateFault(f"--rows: no such row: {', '.join(map(repr, unknown))}")
    chosen = [row_id for row_id in here if row_id in names]
    if not chosen:
        # Nothing would run, and a run of nothing must not read as a pass.
        kinds = {row.where for row in rows if row.id in names}
        raise GateFault(
            f"--rows {asked}: this host runs none of these rows. They need "
            f"--runner {','.join(sorted(kinds))}"
        )
    return chosen


def compose(
    rows: list[Row],
    outcomes: Mapping[str, Outcome],
    about: Mapping[str, Any],
    runners: Iterable[str] = (),
) -> dict[str, Any]:
    here = ids_here(rows, runners)
    cards = []
    for row in rows:
        why = (
            LEFT_OUT
            if row.id in here
            else f"needs a GitHub runner of the kind {row.where}: see --runner"
        )
        done = outcomes.get(row.id) or Outcome("not_run", (), None, why, "")
        cards.append(
            {
                "id": row.id,
                "promise": row.promise,
                "status": done.status,
                "command": list(done.command),
                "exit_code": done.exit_code,
                "expected_source": row.expected_source,
                "reason": done.reason,
                "signature": done.signature,
                "evidence": f"evidence/{row.id}/",
                "issues": list(row.issues),
            }
        )
    return {"schema": 1, **about, "rows": cards}


def write(card: Mapping[str, Any], path: Path) -> None:
    """Whole or not at all: a reader never sees half a scorecard."""
    partial = path.with_name(f"{path.name}.partial")
    partial.write_bytes((json.dumps(card, indent=2) + "\n").encode("utf-8"))
    os.replace(partial, path)


def verdict(
    card: Mapping[str, Any], rows: list[Row], selected: Iterable[str], commit: str
) -> bool:
    """Whether every executed row passed. Raises when the scorecard does not
    describe this run: the gate reads it back as its caller will."""
    cards = card["rows"]
    chosen = set(selected)
    if [c["id"] for c in cards] != [row.id for row in rows]:
        raise GateFault("the scorecard does not list the rows of rows.toml")
    if card["candidate"]["commit"] != commit:
        raise GateFault("the scorecard is for another commit")
    for c in cards:
        if tuple(c) != ROW_KEYS or c["status"] not in STATUSES:
            raise GateFault(f"row {c['id']} is not in the scorecard's shape")
        if (c["status"] != "not_run") != (c["id"] in chosen):
            raise GateFault(f"row {c['id']} is {c['status']}, against the selection")
        if (c["reason"] == "") != (c["status"] == "pass"):
            raise GateFault(f"row {c['id']}: only a row that passed has no reason")
        if (c["signature"] != "") != (c["status"] in RED):
            raise GateFault(f"row {c['id']}: only a red row has a signature")
    return not any(c["status"] in RED for c in cards)
