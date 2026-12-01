"""What the journeys share. Everything is made by jmo_gate/product.py."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest
from jmo_gate.hooks import RECORD, RUN
from jmo_gate.keys import vibeproof_project
from jmo_gate.policies import Bench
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
    """Run the installed `jmo` in the row's folder, with a fresh home.

    `run.env` drops every variable that changes what JMo does. One that a
    journey is about goes in `setting`. It is put in front of the command with
    `env`, so the scorecard shows it."""
    run.need_jmo()

    def call(
        *args: str,
        home: Path | None = None,
        cwd: Path | None = None,
        setting: Mapping[str, str] | None = None,
        bin_dir: Path | None = None,
    ) -> Command:
        given = [f"{name}={value}" for name, value in (setting or {}).items()]
        return row.run(
            [*(["env", *given] if given else []), "jmo", *args],
            cwd=cwd or folder,
            env=run.env(home or folder / "home", bin_dir),
        )

    return call


@pytest.fixture
def bench(run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]) -> Bench:
    """For a row that needs OPA. Without OPA the row is `blocked`."""
    return Bench(row, folder, jmo, run.home_with(folder / "home", "opa"))


@pytest.fixture
def exceptions(run: Run) -> list[dict[str, Any]]:
    """exceptions.toml, as it was before the candidate ran."""
    return run.inputs.exceptions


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
def report(
    row: RowRecord, folder: Path, need_ran: Callable[[str, str], None]
) -> Callable[[str, str], list[dict[str, Any]]]:
    """The findings JMo reported, as it wrote them, for a scan whose tool ran."""

    def read(results: str, tool: str) -> list[dict[str, Any]]:
        need_ran(results, tool)
        summary = folder / results / "summaries" / "findings.json"
        row.keep(f"{results}-findings.json", summary)
        with row.reading(f"{results}/summaries/findings.json"):
            return list(json.loads(summary.read_text(encoding="utf-8"))["findings"])

    return read


@pytest.fixture
def findings(
    row: RowRecord, report: Callable[[str, str], list[dict[str, Any]]]
) -> Callable[[str, str], set[Finding]]:
    """The same findings, as an answer key names them."""

    def read(results: str, tool: str) -> set[Finding]:
        reported = report(results, tool)
        with row.reading(f"{results}/summaries/findings.json"):
            return {
                Finding(
                    str(f["ruleId"]),
                    str(f["location"]["path"]),
                    int(f["location"]["startLine"]),
                )
                for f in reported
            }

    return read
