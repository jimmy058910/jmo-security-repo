"""The pytest hooks that turn the journeys' results into scorecard.json.

They write it only when every selected row has a result. A skip, an expected
failure, or an exception that is neither `RowFailed` nor `Blocked` is a fault
in the gate. Then there is no scorecard, and the gate exits 2.
"""

from __future__ import annotations

import importlib.util
import json
import platform
import sys
from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from . import ACCEPTANCE, inputs, scorecard
from .product import Context, Run
from .record import Blocked, RowFailed, RowRecord, signature

RUN = pytest.StashKey[Run]()
RECORD = pytest.StashKey[RowRecord]()


class Hooks:
    def __init__(self, run: Run) -> None:
        self.run = run
        self.rows = run.inputs.rows
        self.outcomes: dict[str, scorecard.Outcome] = {}
        self.faults: list[str] = []

    def pytest_configure(self, config: pytest.Config) -> None:
        if importlib.util.find_spec("scripts") is not None:
            raise pytest.UsageError(
                "a `scripts` package can be imported here, so a journey could "
                "test a checkout and not the installed wheel"
            )
        config.stash[RUN] = self.run

    def pytest_collection_modifyitems(self, items: list[pytest.Item]) -> None:
        journeys: dict[str, pytest.Item] = {}
        for item in items:
            marker = item.get_closest_marker("row")
            row_id = marker.args[0] if marker and marker.args else None
            if row_id is None or row_id in journeys:
                raise pytest.UsageError(
                    f"{item.nodeid}: a journey decides exactly one row, and a "
                    f"row has one journey (here: {row_id})"
                )
            journeys[row_id] = item
        expected = [row.id for row in self.rows]  # on every host
        if sorted(journeys) != sorted(expected):
            raise pytest.UsageError(
                f"rows.toml wants journeys for {sorted(expected)}, "
                f"and journeys/ has {sorted(journeys)}"
            )
        items[:] = [journeys[row_id] for row_id in self.run.context.selected]

    @pytest.hookimpl(tryfirst=True)
    def pytest_runtest_setup(self, item: pytest.Item) -> None:
        # Before any fixture, because a fixture may raise `Blocked`.
        marker = item.get_closest_marker("row")
        assert marker is not None
        item.stash[RECORD] = self.run.record(marker.args[0])

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_call(self, item: pytest.Item) -> Generator[None, Any, Any]:
        result = yield
        item.stash[RECORD].raise_problems()
        return result

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_makereport(
        self, item: pytest.Item, call: pytest.CallInfo[None]
    ) -> Generator[None, pytest.TestReport, pytest.TestReport]:
        report = yield
        error = call.excinfo.value if call.excinfo else None
        record = item.stash.get(RECORD, None)
        if record is None or (
            error is not None and not isinstance(error, RowFailed | Blocked)
        ):
            kind = type(error).__name__
            self.faults.append(f"{item.nodeid} ({call.when}): {kind}: {error}")
        elif isinstance(error, Blocked):
            for command in error.commands:
                record.save(command)
            # A difference already found is a result: what is missing as well
            # must not hide it.
            status = "fail" if record.problems else "blocked"
            record.problems.append(error.problem)
            self._decide(record, status)
        elif isinstance(error, RowFailed):
            self._decide(record, "fail")
        elif call.when == "call":
            self._decide(record, "pass")
        return report

    def _decide(self, record: RowRecord, status: str) -> None:
        if record.row_id in self.outcomes:
            self.faults.append(f"{record.row_id} was decided twice")
            return
        problems = record.problems
        # A red row shows the command its first problem is about.
        command = problems[0].command if problems else record.command
        # One line, whatever the product printed.
        reason = " ".join("; ".join(p.text for p in problems).split())
        listed = [{"key": p.key, "text": p.text, "detail": p.detail} for p in problems]
        record.keep("problems.json", json.dumps(listed, indent=2) + "\n")
        self.outcomes[record.row_id] = scorecard.Outcome(
            status,
            command.argv if command else (),
            command.exit_code if command else None,
            reason,
            signature(record.row_id, status, problems),
        )

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        context = self.run.context
        undecided = [r for r in context.selected if r not in self.outcomes]
        if undecided:
            self.faults.append(f"no result for {', '.join(undecided)}")
        red = any(o.status in scorecard.RED for o in self.outcomes.values())
        if int(exitstatus) != int(red):
            self.faults.append(
                f"pytest exited {int(exitstatus)}, and the rows say {int(red)}"
            )
        if self.faults:
            for fault in self.faults:
                print(f"gate fault: {fault}", file=sys.stderr)
            return
        environment = self.run.environment(platform.python_version())
        card = scorecard.compose(
            self.rows,
            self.outcomes,
            {
                "candidate": {
                    "commit": context.commit,
                    "wheel_sha256": self.run.build.wheel_sha256,
                },
                "journeys": {"commit": context.journeys_commit},
                "environment": {
                    "python": environment["python"],
                    "platform": sys.platform,
                    "tools": environment["tools"],
                },
                "started": context.started,
                "finished": datetime.now(UTC).isoformat(timespec="seconds"),
            },
            context.runners,
        )
        out = Path(context.out)
        for row in card["rows"]:  # one evidence folder a row, run or not
            folder = out / row["evidence"]
            folder.mkdir(parents=True, exist_ok=True)
            if row["status"] == "not_run":
                (folder / "not_run.txt").write_bytes(f"{row['reason']}\n".encode())
        scorecard.write(card, out / "scorecard.json")


def run_journeys(context_file: str) -> int:
    """Run the journeys in this process. The caller reads the scorecard."""
    given = inputs.load()  # first, before anything of the candidate runs
    context = Context(**json.loads(Path(context_file).read_text(encoding="utf-8")))
    return int(
        pytest.main(
            [
                "-c",
                str(ACCEPTANCE / "pytest.ini"),
                f"--rootdir={ACCEPTANCE}",
                f"--confcutdir={ACCEPTANCE}",
                f"--basetemp={Path(context.work) / 'pytest'}",
                "--import-mode=importlib",
                "-q",
                "--tb=short",
                str(ACCEPTANCE / "journeys"),
            ],
            plugins=[Hooks(Run(context, given))],
        )
    )
