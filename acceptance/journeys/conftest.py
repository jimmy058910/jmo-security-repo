"""What the journeys share. Everything is made by jmo_gate/product.py."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jmo_gate import ACCEPTANCE
from jmo_gate.hooks import RECORD, RUN
from jmo_gate.keys import vibeproof_project
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import Finding, RowRecord


@pytest.fixture
def run(request: pytest.FixtureRequest) -> Run:
    return request.config.stash[RUN]


@pytest.fixture
def row(request: pytest.FixtureRequest) -> RowRecord:
    return request.node.stash[RECORD]


@pytest.fixture
def folder(run: Run, row: RowRecord) -> Path:
    """The row's own working folder."""
    return run.folder(row.row_id)


@pytest.fixture
def jmo(run: Run, row: RowRecord, folder: Path) -> Callable[..., Command]:
    """Run the installed `jmo` in the row's folder, with a fresh home."""
    run.need_jmo()

    def call(*args: str, home: Path | None = None) -> Command:
        return row.run(["jmo", *args], cwd=folder, env=run.env(home or folder / "home"))

    return call


@pytest.fixture(scope="session")
def exceptions() -> list[dict[str, Any]]:
    text = (ACCEPTANCE / "exceptions.toml").read_text(encoding="utf-8")
    return tomllib.loads(text)["exception"]


@pytest.fixture
def project(run: Run, folder: Path) -> Callable[[str], Path]:
    """Copy one of Vibeproof's projects into the row's folder."""

    def copy(name: str) -> Path:
        return vibeproof_project(run.key("vibeproof"), name, folder / name)

    return copy


@pytest.fixture
def need_ran(row: RowRecord, folder: Path) -> Callable[[str, str], None]:
    """Stop the row unless the scan's tool ran. Without this check, a scan that
    ran nothing would read as a clean one."""

    def check(results: str, tool: str) -> None:
        metadata = folder / results / ".scan_metadata.json"
        row.keep(f"{results}-scan-metadata.json", metadata)
        with row.reading(f"{results}/.scan_metadata.json"):
            runs = json.loads(metadata.read_text(encoding="utf-8"))["tool_runs"]
            states = sorted(str(r["state"]) for r in runs if r["tool"] == tool)
        if states != ["ran"]:
            row.stop("tool-did-not-run", f"{tool} did not run: {states}", detail=states)

    return check


@pytest.fixture
def findings(
    row: RowRecord, folder: Path, need_ran: Callable[[str, str], None]
) -> Callable[[str, str], set[Finding]]:
    """What JMo reported for a scan whose tool ran."""

    def read(results: str, tool: str) -> set[Finding]:
        need_ran(results, tool)
        summary = folder / results / "summaries" / "findings.json"
        row.keep(f"{results}-findings.json", summary)
        with row.reading(f"{results}/summaries/findings.json"):
            reported = json.loads(summary.read_text(encoding="utf-8"))["findings"]
            return {
                Finding(
                    str(f["ruleId"]),
                    str(f["location"]["path"]),
                    int(f["location"]["startLine"]),
                )
                for f in reported
            }

    return read
