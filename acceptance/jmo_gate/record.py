"""What a journey records about its row, and how that becomes a signature.

A journey reports each difference it finds as a problem, with a short fixed key
and structured detail, and carries on, so one run names every difference. The
row fails when it has any problem. It is blocked when something it needs is
missing, which a journey or a fixture says by raising `Blocked`. Any other
exception is a fault in the gate, never a result.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import shlex
import shutil
import subprocess
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple, NoReturn

from .process import Command, run

_VOLATILE = (
    (re.compile(r"\x1b\[[0-9;]*[A-Za-z]"), ""),
    (
        re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?"),
        "<time>",
    ),
    # An absolute path keeps only its last name: the folders hold the run's own.
    # Windows first, or its drive would be left in front.
    (re.compile(r"(?<!\w)[A-Za-z]:[\\/]+(?:[^\s\\/'\"`:]+[\\/]+)*"), "<dir>/"),
    (re.compile(r"(?<![\w.<>])/(?:[^\s/'\"`:]+/)+"), "<dir>/"),
    (re.compile(r"\.?\btmp[-_]?[A-Za-z0-9_]{6,}"), "<tmp>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<address>"),
    (re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{8,}\b"), "<hex>"),
    (re.compile(r"\bline \d+\b"), "line <n>"),
    # Python names the two types in the order it compared them, which changes from
    # run to run when it sorts a set.
    (re.compile(r"between instances of '[\w.]+' and '[\w.]+'"), "between <types>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(?:ms|s|[KMG]i?B)\b"), "<amount>"),
)
# Lines that never say what went wrong. uv's progress depends on what its cache
# holds, setuptools lists every file it handles, and uv wraps a build's own
# error in lines that are the same for every failed build.
_NOISE = re.compile(
    r"^(?:Resolved|Prepared|Installed|Downloading|Downloaded|Building|Built|Using|"
    r"Creating|Audited|Updating|Updated|Successfully|copying|creating|writing|"
    r"adding|running|reading|removing|hard linking)\b|^[+~-] \S+==|^[\^~]+$|"
    r"^hint: |^error: Failed to build |^cause: The build backend returned an error|"
    r"^cause: Call to `"
)
_EXCEPTION = re.compile(
    r"^[A-Za-z_][\w.]*(?:Error|Exception|Exit|Interrupt|Expired)\b.*"
)


def normalise(text: str) -> str:
    """`text` without what changes from run to run."""
    for pattern, stand_in in _VOLATILE:
        text = pattern.sub(stand_in, text)
    return text


def error_line(text: str) -> str:
    """The one line that says what went wrong: the last that is not noise. A
    build prints warnings before its error, and those come and go with the
    version of setuptools, so no other line may reach a signature."""
    lines = [normalise(line).strip() for line in text.splitlines()]
    lines = [line for line in lines if line]
    said = [line for line in lines if not _NOISE.match(line)] or lines
    return said[-1] if said else ""


def crash(command: Command) -> str:
    """The exception a Python command died of, or an empty string."""
    for text in (command.stderr, command.stdout):
        if "Traceback (most recent call last)" in text:
            raised = [line for line in text.splitlines() if _EXCEPTION.match(line)]
            return normalise(raised[-1]) if raised else "an unnamed exception"
    return ""


class Blocked(Exception):
    """Something the row needs is missing, so it could not be tried."""

    def __init__(
        self, key: str, reason: str, *, detail: Any = None, commands: Sequence = ()
    ) -> None:
        super().__init__(reason)
        self.problem = Problem(key, reason, detail, commands[-1] if commands else None)
        self.commands = tuple(commands)


class Finding(NamedTuple):
    """One finding JMo reported, as an answer key names it."""

    rule: str
    file: str
    line: int


class RowFailed(Exception):
    """The row has at least one problem."""


@dataclass(frozen=True)
class Problem:
    key: str  # short and fixed, such as "missing-site"
    text: str  # for people
    detail: Any = None  # JSON, and the same on every run: the signature's input
    command: Command | None = None


def signature(row_id: str, status: str, problems: Sequence[Problem]) -> str:
    """The same for the same failure, different for a different one. It is made
    of keys and details, never of the text people read."""
    if not problems:
        return ""
    details = sorted(json.dumps([p.key, p.detail], sort_keys=True) for p in problems)
    digest = hashlib.sha256("\n".join(details).encode()).hexdigest()[:12]
    return f"{row_id}:{status}:{'+'.join(sorted({p.key for p in problems}))}:{digest}"


class RowRecord:
    """One row's commands, problems and evidence folder."""

    def __init__(self, row_id: str, evidence: Path, scratch: Path) -> None:
        self.row_id = row_id
        self.evidence = evidence
        self.scratch = scratch
        self.command: Command | None = None  # the last one the row ran
        self.problems: list[Problem] = []
        self._saved = 0
        evidence.mkdir(parents=True, exist_ok=True)

    # --- evidence -------------------------------------------------------------

    def save(self, command: Command) -> Command:
        """Keep a command's output without making it this row's command."""
        self._saved += 1
        stem = f"{self._saved:02d}-{Path(command.argv[0]).name}"
        about = {
            "argv": list(command.argv),
            "cwd": command.cwd,
            "exit_code": command.exit_code,
            "timed_out": command.timed_out,
        }
        self.keep(f"{stem}.json", json.dumps(about, indent=2) + "\n")
        self.keep(f"{stem}.stdout.txt", command.stdout)
        self.keep(f"{stem}.stderr.txt", command.stderr)
        return command

    def keep(self, name: str, content: str | Path) -> None:
        """Put a text, or a copy of a file if it exists, in the evidence."""
        target = self.evidence / name
        if isinstance(content, str):
            target.write_bytes(content.encode("utf-8", "replace"))
        elif content.is_file():
            shutil.copyfile(content, target)

    # --- commands -------------------------------------------------------------

    def ran(self, command: Command) -> Command:
        """Record a command as this row's own."""
        self.command = self.save(command)
        return command

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout: float = 300,
    ) -> Command:
        return self.ran(
            run(argv, cwd=cwd, env=env, timeout=timeout, scratch=self.scratch)
        )

    def run_script(
        self,
        script_runner: Any,
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout: float = 60,
    ) -> Command:
        """The same through pytest-console-scripts. Only for a command that
        starts no scanner: its time limit stops the one process it started."""
        try:
            result = script_runner.run(
                list(argv),
                cwd=cwd,
                env=dict(env),
                timeout=timeout,
                encoding="utf-8",
                errors="replace",
                print_result=False,
            )
        except subprocess.TimeoutExpired:
            return self.ran(Command(tuple(argv), str(cwd), None, "", "", True))
        except OSError as exc:
            note = f"could not start: {type(exc).__name__}\n"
            return self.ran(Command(tuple(argv), str(cwd), None, "", note))
        return self.ran(
            Command(
                tuple(argv), str(cwd), result.returncode, result.stdout, result.stderr
            )
        )

    # --- problems -------------------------------------------------------------

    def problem(
        self, key: str, text: str, *, detail: Any = None, command: Command | None = None
    ) -> None:
        self.problems.append(Problem(key, text, detail, command or self.command))

    def stop(self, key: str, text: str, *, detail: Any = None) -> NoReturn:
        """A problem after which nothing else in the row can be judged."""
        self.problem(key, text, detail=detail)
        raise RowFailed(text)

    def expect_exit(self, command: Command, expected: int, key: str) -> bool:
        """Whether the command exited as expected, and did not crash to do it:
        Python exits 1 on a crash, and so may a check that worked."""
        got = command.exit_code
        died = crash(command)
        # The key says which case this is: several can run the same command.
        shown = f"{key}: `{shlex.join(command.argv)}`"
        if got == expected and died:
            self.problem(
                "traceback",
                f"{shown} exited {got}, as expected, but it crashed ({died})",
                detail={"step": key, "exit": got, "crash": died},
                command=command,
            )
            return False
        if got == expected:
            return True
        outcome = (
            "hit its time limit"
            if command.timed_out
            else "could not be started"
            if got is None
            else f"exited {got}"
        )
        self.problem(
            key,
            f"{shown} {outcome}, expected exit {expected}"
            + (f" ({died})" if died else ""),
            detail={
                "expected": expected,
                "got": got,
                "timed_out": command.timed_out,
                "crash": died,
            },
            command=command,
        )
        return False

    def expect_no_crash(self, command: Command, key: str) -> bool:
        """Whether it ended by itself and without a traceback, for a command
        whose exit code nothing decides."""
        died = crash(command)
        if command.exit_code is not None and not died:
            return True
        how = died or "it did not end by itself"
        self.problem(
            key,
            f"{key}: `{shlex.join(command.argv)}` crashed ({how})",
            detail={"crash": died, "timed_out": command.timed_out},
            command=command,
        )
        return False

    @contextlib.contextmanager
    def reading(self, what: str) -> Iterator[None]:
        """JMo wrote what is read here, so an unreadable or oddly shaped file
        is JMo's problem and not a fault in the gate."""
        try:
            yield
        except (
            OSError,
            ValueError,
            LookupError,
            TypeError,
            AttributeError,
        ) as exc:
            kind = type(exc).__name__
            self.stop(
                "unreadable-output",
                f"{what} is missing or not in its documented shape ({kind})",
                detail={"what": what, "error": kind},
            )

    def raise_problems(self) -> None:
        if self.problems:
            raise RowFailed("; ".join(p.text for p in self.problems))
