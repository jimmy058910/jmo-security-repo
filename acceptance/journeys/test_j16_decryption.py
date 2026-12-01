"""J16.c: the history commands decrypt findings, or the guide does not say so.

docs/HISTORY_GUIDE.md says "Findings are automatically decrypted when queried"
and "JSON export also decrypts findings". Issue #1800 says the guide and the
commands must agree. So where the guide makes a claim, its commands must return
the text that was stored. Where it does not, they are not judged. The guide is
read as it was committed. It is found by the words of each claim, so a claim in
other words is not seen.

The same scan is stored twice, once encrypted and once not. The first must not be
readable in the database, or nothing would need to be decrypted. Reading it back
with the key must give exactly what the second one holds. So neither an empty
answer nor storing it in plain text is a fix.

It needs the `cryptography` package, which README.md's install leaves out. So
this row installs the wheel again, with it. J09.encrypt is about the install
without it.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from jmo_gate.history import query
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

GUIDE = "docs/HISTORY_GUIDE.md"
KEY = {"JMO_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"k" * 32).decode()}
WRONG_KEY = {"JMO_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"w" * 32).decode()}
QUERY = "SELECT raw_finding FROM findings"
# claim: (its words in the guide, the commands it is about)
CLAIMS: dict[str, tuple[str, dict[str, tuple[str, ...]]]] = {
    "export": (
        "JSON export also decrypts findings",
        {"export": ("export", "--format", "json")},
    ),
    "queried": (
        "automatically decrypted when queried",
        {
            "show": ("show", "SCAN", "--findings", "--json"),
            "query": ("query", QUERY, "--format", "json"),
        },
    ),
}


def raw_findings(node: Any) -> Iterator[str]:
    """Each `raw_finding` in a command's JSON, as text."""
    if isinstance(node, dict):
        if "raw_finding" in node:
            raw = node["raw_finding"]
            yield raw if isinstance(raw, str) else json.dumps(raw)
        for value in node.values():
            yield from raw_findings(value)
    elif isinstance(node, list):
        for value in node:
            yield from raw_findings(value)


@pytest.mark.row("J16.c")
def test_the_guide_and_the_commands_agree_on_decryption(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    run.need_jmo()
    guide = " ".join(run.build.committed.get(GUIDE, "").split())
    home = run.home_with(folder / "home", "opengrep")
    bin_dir = run.install_with("cryptography")
    project = folder / "project"
    project.mkdir()
    (project / "app.py").write_bytes(b"eval(input())\nexec(input())\n")

    def scan(name: str, *options: str) -> tuple[str, list[str]]:
        done = jmo(
            *("scan", "--repo", "project", "--tools", "opengrep"),
            *("--results-dir", name, "--history-db", f"{name}.db", *options),
            home=home,
            setting=KEY,
            bin_dir=bin_dir,
        )
        if not row.expect_exit(done, 0, f"{name}-control"):
            row.raise_problems()
        database = folder / f"{name}.db"
        with row.reading(database.name):
            ((scan_id,),) = query(database, "SELECT id FROM scans")
            return str(scan_id), sorted(str(raw) for (raw,) in query(database, QUERY))

    _, plain = scan("plain")
    scan_id, hidden = scan("encrypted", "--encrypt-findings")
    if not plain or len(hidden) != len(plain):
        row.stop("nothing-stored", f"{len(plain)} and {len(hidden)} findings stored")
    if set(plain) & set(hidden):
        row.problem(
            "not-encrypted",
            "`jmo scan --encrypt-findings` stored a finding in plain text",
        )

    for claim, (words, commands) in CLAIMS.items():
        if words not in guide:
            continue
        for name, argv in commands.items():
            args = [scan_id if word == "SCAN" else word for word in argv]

            def read(setting: dict[str, str], args: list[str] = args) -> Command:
                return jmo(
                    *("history", *args, "--history-db", "encrypted.db"),
                    home=home,
                    setting=setting,
                    bin_dir=bin_dir,
                )

            done = read(KEY)
            if not row.expect_exit(done, 0, f"{name}-exit"):
                continue
            with row.reading(f"`jmo history {argv[0]}`"):
                got = sorted(raw_findings(json.loads(done.stdout)))
            if got != plain:
                row.problem(
                    f"{name}-not-decrypted",
                    f'{GUIDE} says "{words}", and with the key `jmo history '
                    f"{argv[0]}` did not return the {len(plain)} findings that "
                    "were stored",
                    detail={"claim": claim, "encrypted": got == hidden},
                    command=done,
                )
                continue
            # Only a command that decrypts can do this wrong.
            row.expect_no_crash(read(WRONG_KEY), f"{name}-wrong-key")
