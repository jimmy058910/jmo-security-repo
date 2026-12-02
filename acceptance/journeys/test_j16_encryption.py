"""J16.d: --encrypt-findings exits 2 before the scan when it cannot encrypt.

docs/CLI_REFERENCE.md says that the flag encrypts the findings in the database,
and that it needs JMO_ENCRYPTION_KEY. It also needs the `cryptography` package,
which README.md's install leaves out. Without either, JMo used to scan, store
nothing, say so in an error, and exit 0. It was decided on 2026-12-01 that the
scan exits 2 before it starts, and that this holds for `jmo ci` too. So nothing
may be written: no results, and no history. An exit code that is changed after the scan is no fix. The error must
name what is missing.

If JMo starts to install `cryptography` itself, that package cannot be missing.
Then the scan must work. With the package and a key, it must always work, so
refusing the flag is no fix. A scan must never be stored in plain text.

A scan with no findings has nothing to encrypt, and is stored. So the project has
one. The same scan without the flag shows what plain text is. A history database
with no findings table holds no scan, so one that JMo makes before it refuses is
not counted as history.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.history import query
from jmo_gate.policies import expect_named
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

KEY = {"JMO_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"k" * 32).decode()}
RAW = "SELECT raw_finding FROM findings"
TABLE = "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'findings'"


@pytest.mark.row("J16.d")
def test_a_scan_that_cannot_encrypt_does_not_start(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    home = run.home_with(folder / "home", "opengrep")
    project = folder / "project"
    project.mkdir()
    (project / "app.py").write_bytes(b"eval(input())\n")

    def scan(
        name: str, *options: str, command: str = "scan", **extra: object
    ) -> tuple[Command, list[str]]:
        database = folder / f"{name}.db"
        done = jmo(
            *(command, "--repo", "project", "--tools", "opengrep"),
            *("--results-dir", name, "--history-db", database.name, *options),
            home=home,
            **extra,
        )
        raw = []
        if database.is_file():
            with row.reading(database.name):
                # A database that was made before the scan was refused, and has
                # no findings table yet, holds no scan.
                if query(database, TABLE):
                    raw = [str(value) for (value,) in query(database, RAW)]
        return done, raw

    control, plain = scan("control")
    if not row.expect_exit(control, 0, "control"):
        return
    if not plain:
        row.stop("nothing-stored", "the control scan stored no finding")
    with_package = run.install_with_cryptography()
    installed = run.product_python("import cryptography").exit_code == 0

    cases: dict[str, tuple[dict[str, object], str]] = {
        "both-control": ({"setting": KEY, "bin_dir": with_package}, ""),
        "no-package": ({"setting": KEY}, "" if installed else "cryptography"),
        "no-key": ({"bin_dir": with_package}, "JMO_ENCRYPTION_KEY"),
    }
    for (command, case), (extra, missing) in (
        ((command, case), value)
        for command in ("scan", "ci")
        for case, value in cases.items()
    ):
        name = case if command == "scan" else f"ci-{case}"
        done, stored = scan(name, "--encrypt-findings", command=command, **extra)
        if set(stored) & set(plain):
            row.problem(
                f"{name}-plain",
                f"{name}: the scan was stored in plain text",
                command=done,
            )
        if not missing:
            if row.expect_exit(done, 0, name) and not stored:
                row.problem(
                    f"{name}-not-stored",
                    f"{name}: nothing was missing, and the scan was not stored",
                    command=done,
                )
            continue
        row.expect_exit(done, 2, f"{name}-exit")
        expect_named(row, done, missing, f"{name}-unnamed", control)
        if any((folder / name).rglob("*")) or stored:
            row.problem(
                f"{name}-started",
                f"{name}: `jmo {command}` exited {done.exit_code}, but it had started: "
                "it wrote results",
                command=done,
            )
