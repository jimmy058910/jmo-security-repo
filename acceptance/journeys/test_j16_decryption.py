"""J16.c: the history commands decrypt findings, or the guide does not say so.

docs/HISTORY_GUIDE.md says "Findings are automatically decrypted when queried"
and "JSON export also decrypts findings". Issue #1800 says the guide and the
commands must agree. A real fix does one of two things. The commands return,
with the key, the text that was stored. Or the guides take both claims out and
say instead that these commands return the findings encrypted, as they were
stored.

So the commands are always run. One that does not decrypt is a problem while
any user guide still has a claim's words, and also while no guide says that its
findings stay encrypted. A claim that is only reworded or moved does not say
that, so it does not end the problem. The guides are read as they were committed.

The same scan is stored twice, once encrypted and once not. The first must not be
readable in the database, or nothing would need to be decrypted. Reading it back
with the key must give exactly what the second one holds. So neither an empty
answer nor storing it in plain text is a fix.

It needs the `cryptography` package, which README.md's install leaves out. So
this row installs the wheel again, with it. J16.d is about the install
without it.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from jmo_gate.guides import decode, guides
from jmo_gate.history import query
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

GUIDE = "docs/HISTORY_GUIDE.md"
KEY = {"JMO_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"k" * 32).decode()}
WRONG_KEY = {"JMO_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"w" * 32).decode()}
QUERY = "SELECT raw_finding FROM findings"
# A sentence that says the history commands give findings still encrypted.
STAYS = re.compile(
    r"(?:not|never|n't|without)\s+(?:be(?:ing)?\s+)?decrypt"
    r"|(?:stay|stays|remain|remains|still|returned)\s+encrypted"
    r"|encrypted\s+as\s+(?:they\s+(?:are|were)\s+)?stored",
    re.IGNORECASE,
)
ABOUT = re.compile(r"\b(?:history|export|show|query|queried)\b", re.IGNORECASE)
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
    source = run.source_copy(folder / "source")
    texts = [
        " ".join(decode((source / name).read_bytes())[0].split())
        for name in guides(source)
    ]
    sentences = [one for text in texts for one in re.split(r"(?<=[.!?])\s+", text)]
    says_encrypted = any(STAYS.search(one) and ABOUT.search(one) for one in sentences)
    home = run.home_with(folder / "home", "opengrep")
    bin_dir = run.install_with_cryptography()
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
        claimed = any(words in text for text in texts)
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
                if claimed or not says_encrypted:
                    told = (
                        f'a guide still says "{words}"'
                        if claimed
                        else "no guide says that its findings stay encrypted"
                    )
                    row.problem(
                        f"{name}-not-decrypted",
                        f"with the key, `jmo history {argv[0]}` did not return the "
                        f"{len(plain)} findings that were stored, and {told}",
                        detail={"claim": claim, "encrypted": got == hidden},
                        command=done,
                    )
                continue
            # Only a command that decrypts can do this wrong.
            row.expect_no_crash(read(WRONG_KEY), f"{name}-wrong-key")
