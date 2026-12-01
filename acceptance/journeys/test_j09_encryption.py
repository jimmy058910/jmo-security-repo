"""J09.encrypt: --encrypt-findings does not pass without storing the scan.

docs/CLI_REFERENCE.md says that the flag encrypts the findings in the database,
and that it needs JMO_ENCRYPTION_KEY. It also needs the `cryptography` package,
which README.md's install leaves out. Without either, JMo does not store the scan
and says so in an error, but still exits 0. So the one thing that the user asked
for did not happen, and the scan looks like a success. J09 is about the same thing
with a missing tool.

It is not decided yet what JMo does then, or whether this row is the right one.
`on_mistake` in rows.toml is the one thing to change when that is decided: it
gives the exit code. With `warn`, an error or a warning must also name what is
missing. With any other choice, JMo may say it in any way. Exit 0 is always
accepted when the scan was stored, encrypted. A scan must never be stored in
plain text.

A scan with no findings has nothing to encrypt, and is stored. So the project has
one. The same scan without the flag is the control.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.history import query
from jmo_gate.policies import complaints, decided_exit, names
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

KEY = {"JMO_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"k" * 32).decode()}
RAW = "SELECT raw_finding FROM findings"


@pytest.mark.row("J09.encrypt")
def test_encrypting_does_not_pass_without_storing(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    home = run.home_with(folder / "home", "opengrep")
    project = folder / "project"
    project.mkdir()
    (project / "app.py").write_bytes(b"eval(input())\n")

    def scan(name: str, *options: str, **extra: object) -> tuple[Command, list[str]]:
        database = folder / f"{name}.db"
        done = jmo(
            *("scan", "--repo", "project", "--tools", "opengrep"),
            *("--results-dir", name, "--history-db", database.name, *options),
            home=home,
            **extra,
        )
        raw = []
        if database.is_file():
            with row.reading(database.name):
                raw = [str(value) for (value,) in query(database, RAW)]
        return done, raw

    control, plain = scan("control")
    if not row.expect_exit(control, 0, "control"):
        return
    if not plain:
        row.stop("nothing-stored", "the control scan stored no finding")

    expected = decided_exit(run.inputs.rows, row, warned=0)
    with_package = run.install_with("cryptography")
    for name, extra, missing in (
        ("no-package", {"setting": KEY}, "cryptography"),
        ("no-key", {"bin_dir": with_package}, "JMO_ENCRYPTION_KEY"),
    ):
        done, stored = scan(name, "--encrypt-findings", **extra)
        if set(stored) & set(plain):
            row.problem(
                f"{name}-plain",
                f"{name}: the scan was stored in plain text",
                command=done,
            )
            continue
        if stored and done.exit_code == 0:
            continue  # it was encrypted after all
        row.expect_exit(done, expected, f"{name}-exit")
        if expected == 0 and not any(
            names(text, missing) for text in complaints(done, control)
        ):
            row.problem(
                f"{name}-unnamed",
                f"{name}: the scan was not stored, and no warning or error names "
                f"{missing}",
                command=done,
            )
