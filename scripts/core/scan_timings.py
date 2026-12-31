"""One accounting row per requested tool, per target (#722, #1227).

Every tool a scan was asked for lands in exactly one of three states on every
target: **ran**, **skipped:<reason>** or **failed:<reason>**, with how long it
took. Before v2.0.0 Phase 3 the scan jobs reduced `ToolRunner`'s results to a
dict of booleans, and a tool that never reached `ToolRunner` -- not installed,
no Dockerfile to lint, a DAST tool handed a directory -- had no row at all:
hadolint and shellcheck on a repository without their files appeared in no
stream, no artifact and no log line (#1227).

The rows are written to `scan-timings.json` beside the target's tool outputs,
and `cmd_scan` carries every target's rows into `.scan_metadata.json`, from
which `store_scan` fills the `scan_tool_runs` table.

Related:
- `scripts/cli/report_orchestrator.py` writes the sibling `timings.json`, which
  covers the **report** phase (how long adapters took to parse tool output).
  This file covers the **scan** phase. Neither substitutes for the other.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any, NamedTuple

logger = logging.getLogger(__name__)

SCAN_TIMINGS_FILENAME = "scan-timings.json"

#: The scan's checkpoint (`scripts/cli/scan_session.py`), inside the results
#: directory it describes, beside `.scan_metadata.json`. It was `<results dir's
#: parent>/.jmo/scan-session.json`: with the default `--results-dir results` that
#: is the working directory, and since only the file is removed when a scan ends,
#: every scan left an empty `.jmo/` there, whatever `--history-db` said. Two
#: results directories with one parent also shared one checkpoint.
SESSION_FILE = ".scan_session.json"

# The six kinds of target a scan can have, as `scan_orchestrator` names them,
# and the results folder each one's output lands in.
TARGET_FOLDERS: dict[str, str] = {
    "repo": "individual-repos",
    "image": "individual-images",
    "iac": "individual-iac",
    "url": "individual-web",
    "gitlab": "individual-gitlab",
    "k8s": "individual-k8s",
}

# Bumped when the document's shape changes, so a consumer can refuse a shape it
# does not understand instead of misreading it. Version 3 (v2.0.0 Phase 3): a
# row for every requested tool, including the ones that never ran, keyed
# `tool/state/reason/seconds/...` rather than ToolRunner's result fields.
# Version 4: a row's `kept_findings` (#1369), null unless a run of a failed row
# worked. Version 5: a row's `own_config` (#1430), null unless the tool read a
# configuration file of the target's own. Version 6: a row's `left_out` (#1985),
# null unless the tool said that it left something of the target unchecked.
SCAN_TIMINGS_SCHEMA_VERSION = 6

# `outcome` values: did the target get as far as running tools at all.
OUTCOME_COMPLETED = "completed"
OUTCOME_FAILED_BEFORE_TOOLS = "failed-before-tools"


class State(StrEnum):
    """What happened to one tool on one target."""

    RAN = "ran"
    SKIPPED = "skipped"
    FAILED = "failed"


class Reason(StrEnum):
    """Why a tool did not run, or why its run does not count.

    A closed set, so a reason cannot be recorded and then never printed: the
    trap that removed a third `NOT_ATTEMPTED_*` reason in Phase 2, which was
    written by one module and queried by none.
    """

    # skipped, or failed without --allow-missing-tools
    NOT_INSTALLED = "not installed"
    # skipped: the target is not one this tool reads
    NEEDS_URL = "needs --url"
    NOT_FOR_TARGET = "not for this target type"
    # skipped: the target has nothing of the kind this tool reads
    NO_DOCKERFILES = "no Dockerfiles"
    NO_SHELL_SCRIPTS = "no shell scripts"
    NO_IAC = "no IaC files"
    NO_WORKFLOWS = "no GitHub Actions workflows"
    # zizmor was handed files and read none of them (an `action.yml` of
    # another framework, a YAML file that does not parse).
    NO_READABLE_WORKFLOWS = "no workflow zizmor could read"
    # opengrep's: none of the target's files is in a language the committed
    # rule bundle covers, or one that generic.yaml's rules read by name.
    NO_RULE_LANGUAGES = "no files in a language the rule bundle reads"
    # opengrep's, after the run: `--baseline-commit` limits it to the files
    # changed since a commit, and none of them is one it scans (a commit that
    # only deletes files, or touches only paths its default ignore list skips).
    NO_CHANGED_FILES = "no changed file opengrep reads since the baseline commit"
    NO_LOCKFILE = "no lockfile"
    # jmo-native's: everything its checks read, since the label is all a
    # skipped row prints.
    NO_WEB_APP_FILES = "no JS/TS, .env, Firebase rules or Supabase migrations"
    # failed
    NO_FILES_TO_SCAN = "no files to scan"
    # A lockfile's ecosystem has no database in JMo's cache, so osv-scanner
    # cannot read it: `jmo tools update` fetches it (scans never download).
    NO_OFFLINE_DB = "offline database missing"
    EXAMINED_ZERO = "examined 0 files"
    TIMED_OUT = "timed out"
    EXIT_CODE = "unaccepted exit code"
    NO_OUTPUT = "no output"
    NOT_FOUND_AT_RUN = "not found at run time"
    COULD_NOT_RUN = "could not be run"
    BEFORE_TOOLS = "target not scanned"
    SCANNER_ERROR = "scanner error"
    # Ctrl-C stopped it, or kept it from starting (v2.0.0 Phase 7, B4).
    INTERRUPTED = "interrupted"


SKIP_REASONS: frozenset[Reason] = frozenset(
    {
        Reason.NOT_INSTALLED,
        Reason.NEEDS_URL,
        Reason.NOT_FOR_TARGET,
        Reason.NO_DOCKERFILES,
        Reason.NO_SHELL_SCRIPTS,
        Reason.NO_IAC,
        Reason.NO_WORKFLOWS,
        Reason.NO_READABLE_WORKFLOWS,
        Reason.NO_RULE_LANGUAGES,
        Reason.NO_CHANGED_FILES,
        Reason.NO_LOCKFILE,
        Reason.NO_WEB_APP_FILES,
    }
)
# The target is not one this tool reads: the row says so, and says nothing
# about this target.
OFF_TARGET_REASONS: frozenset[Reason] = frozenset(
    {Reason.NEEDS_URL, Reason.NOT_FOR_TARGET}
)
FAIL_REASONS: frozenset[Reason] = frozenset(
    {
        Reason.NOT_INSTALLED,
        Reason.NO_FILES_TO_SCAN,
        Reason.NO_OFFLINE_DB,
        Reason.EXAMINED_ZERO,
        Reason.TIMED_OUT,
        Reason.EXIT_CODE,
        Reason.NO_OUTPUT,
        Reason.NOT_FOUND_AT_RUN,
        Reason.COULD_NOT_RUN,
        Reason.BEFORE_TOOLS,
        Reason.SCANNER_ERROR,
        Reason.INTERRUPTED,
    }
)


class OwnConfig(NamedTuple):
    """A file of the scanned target's own that a tool read as its
    configuration, and what it says (#1430): the target then decides part of
    its own audit. `file` is relative to the target, never a host path, since
    the row reaches the artifacts people share."""

    file: str
    detail: str


class LeftOut(NamedTuple):
    """One thing in a file that a tool read and did not check, and why (#1985):
    a dependency installed from git, for which osv-scanner had no database.
    `file` is relative to the target, never a host path, as `OwnConfig.file` is."""

    item: str
    file: str
    reason: str


@dataclass(frozen=True)
class ToolRun:
    """One tool on one target. The accounting record (#722).

    `detail` is the human-readable why (a tool's own error line, a return
    code) and stays in the results directory (`scan-timings.json`, and the
    `tool_runs` of `.scan_metadata.json` and `.scan_session.json`), never in a
    report; `scan_tool_runs` keeps the closed `reason`. A failed run's detail
    ends with the tail of its stderr (`scan_utils.stderr_tail`), the text its
    log line already printed: that is where a tool says why it failed (#1717).
    Nothing it printed on stdout is kept: on a secret scanner, stdout *is* the
    secrets. Their stderr held none, measured 2026-11-27 with a planted token:
    gitleaks 8.30.1 (as JMo runs it, with `-v`, with `--log-level=trace`) and
    trufflehog 3.100.1 (with `--debug`, with `--trace`) printed it on stdout
    only. Measure again before trusting this for a new version or flag.

    `kept_findings` is what a failed row's runs that worked still found, and
    so reached the report: osv-scanner's readable lockfiles beside one it
    could not read, a secret scanner's tree beside its failed git-history run
    (#1369). None when no run of the row worked; 0 when one did and found
    nothing. A run that worked makes the target partial rather than empty,
    whatever it found: decided by the count, a clean lockfile beside a
    truncated one failed the scan where a vulnerable one passed it. Only a
    failed row carries it. It is the adapter's count, before the report
    de-duplicates, so the report can hold fewer.

    `own_config` names the target's own configuration files the tool read
    (`zizmor.yml`, `osv-scanner.toml`, `.checkov.yaml`, `.gitleaks.toml`) and
    what each suppresses, which JMo reads itself from the file: a report with
    fewer findings then says the target asked for it (#1430). None when the
    tool read none.

    `left_out` names what the tool said it did not check in the files it read
    (#1985), whatever the row's state: a `ran` row then does not pass for one
    that checked everything. None when it said nothing of the kind.
    """

    tool: str
    state: State
    reason: Reason | None = None
    seconds: float = 0.0
    exit_code: int | None = None
    attempts: int = 0
    invocations: int = 0
    detail: str | None = None
    kept_findings: int | None = None
    own_config: tuple[OwnConfig, ...] | None = None
    left_out: tuple[LeftOut, ...] | None = None

    def __post_init__(self) -> None:
        if self.state is State.RAN:
            if self.reason is not None:
                raise ValueError(f"{self.tool}: a tool that ran has no reason")
        elif self.state is State.SKIPPED:
            if self.reason not in SKIP_REASONS:
                raise ValueError(f"{self.tool}: {self.reason!r} is not a skip reason")
        elif self.reason not in FAIL_REASONS:
            raise ValueError(f"{self.tool}: {self.reason!r} is not a failure reason")
        if self.kept_findings is not None and self.state is not State.FAILED:
            raise ValueError(f"{self.tool}: only a failed row keeps findings")

    @property
    def label(self) -> str:
        """`ran`, `skipped:<reason>` or `failed:<reason>`."""
        return (
            self.state.value if self.reason is None else f"{self.state}:{self.reason}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "state": self.state.value,
            "reason": None if self.reason is None else self.reason.value,
            "seconds": round(self.seconds, 3),
            "exit_code": self.exit_code,
            "attempts": self.attempts,
            "invocations": self.invocations,
            "detail": self.detail,
            "kept_findings": self.kept_findings,
            "own_config": None
            if self.own_config is None
            else [c._asdict() for c in self.own_config],
            "left_out": None
            if self.left_out is None
            else [entry._asdict() for entry in self.left_out],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ToolRun:
        """Read a row back; raises ValueError/KeyError on anything else."""
        tool = data["tool"]
        if not isinstance(tool, str) or not tool:
            raise ValueError("a tool row that names no tool")
        reason = data.get("reason")
        kept = data.get("kept_findings")
        own = data.get("own_config")
        left_out = data.get("left_out")
        return cls(
            tool=tool,
            state=State(data["state"]),
            reason=None if reason is None else Reason(reason),
            seconds=float(data.get("seconds") or 0.0),
            exit_code=data.get("exit_code"),
            attempts=int(data.get("attempts") or 0),
            invocations=int(data.get("invocations") or 0),
            detail=data.get("detail"),
            kept_findings=None if kept is None else int(kept),
            own_config=None
            if own is None
            else tuple(OwnConfig(str(c["file"]), str(c["detail"])) for c in own),
            left_out=None
            if left_out is None
            else tuple(
                LeftOut(str(e["item"]), str(e["file"]), str(e["reason"]))
                for e in left_out
            ),
        )


# A target's rows, keyed by tool: one key per tool is "exactly one row" by
# construction, which a list would have to be checked for.
TargetRows = dict[str, ToolRun]


def build_scan_timings(
    rows: Mapping[str, ToolRun],
    *,
    target: str,
    target_type: str,
    wall_seconds: float,
    outcome: str = OUTCOME_COMPLETED,
    error: str | None = None,
    root: str | None = None,
) -> dict[str, Any]:
    """The scan-timings document for one target.

    `wall_seconds` is recorded rather than derived because tools run
    concurrently: the per-tool seconds sum to more than the elapsed time.

    `root` is the absolute directory a tree's tools scanned (None for an
    image, a URL, an IaC file, a cluster). The report makes paths relative to
    it: a GitLab clone's root is a random temporary directory recorded nowhere
    else, so its findings kept that path and changed id on every scan (#1332).
    """
    return {
        "schema_version": SCAN_TIMINGS_SCHEMA_VERSION,
        "target": target,
        "target_type": target_type,
        "root": root,
        "wall_seconds": round(wall_seconds, 3),
        "outcome": outcome,
        "error": error,
        "tools": [row.to_dict() for row in rows.values()],
    }


def write_scan_timings(
    out_dir: Path,
    rows: Mapping[str, ToolRun],
    *,
    target: str,
    target_type: str,
    wall_seconds: float,
    outcome: str = OUTCOME_COMPLETED,
    error: str | None = None,
    root: str | None = None,
) -> Path | None:
    """Write `scan-timings.json` into a target's output directory.

    Returns the path written, or None if it could not be written. Never raises
    on a write failure: this runs after every tool has finished, and an
    unwritable diagnostic must not discard a completed scan. `out_dir` is not
    created here: an absent destination must mean "nothing written".
    """
    path = out_dir / SCAN_TIMINGS_FILENAME
    document = build_scan_timings(
        rows,
        target=target,
        target_type=target_type,
        wall_seconds=wall_seconds,
        outcome=outcome,
        error=error,
        root=root,
    )
    try:
        path.write_bytes(json.dumps(document, indent=2).encode("utf-8"))
    except OSError as e:
        logger.warning(
            "Could not write %s to %s: %s", SCAN_TIMINGS_FILENAME, out_dir, e
        )
        return None
    return path


@dataclass(frozen=True)
class ScanTimings:
    """What one target's `scan-timings.json` says (`read_scan_timings`).

    `rows` is None when the document names no row to go by: JMo v1.x wrote it,
    or it has no list of rows. `unreadable` holds the tools whose row does not
    parse, with None for a row that does not even name its tool. A scan writes
    one row per tool; a file with two keeps both here. `version` is the
    document's `schema_version` when that is a whole number: `jmo diff` goes by
    a document of 3 or more only, while a report has its own rule for v1.x.
    """

    target: str | None
    target_type: str | None
    rows: tuple[ToolRun, ...] | None
    unreadable: frozenset[str | None] = frozenset()
    version: int | None = None


def no_such_file(error: Exception) -> bool:
    """Whether an error of `os.lstat` or `os.stat` says that a file is not there.

    Never ask this of an error of opening or reading a file. On Windows, Python
    reports eight errors as `FileNotFoundError`, and only two of them say so: 2
    (no such file) and 3 (no such folder on the way to it). The others are about
    a drive, a network path or a name (53: the network path was not found) and
    say nothing about the file. A question to the filesystem keeps the number in
    `winerror`; opening a file loses it, and all eight then look alike.

    The numbers that count are listed, not those that do not: one that nobody
    thought of falls on the safe side. Outside Windows there is no `winerror`.
    """
    winerror = getattr(error, "winerror", None)
    return isinstance(error, FileNotFoundError) and winerror in (None, 2, 3)


def is_there(path: Path) -> bool:
    """Whether anything has this name: a file, a folder, a link, also one that
    leads nowhere or back to itself. Raises whatever the question raises when
    that does not say (`no_such_file`).

    `stat_probe` is no use where a wrong "not there" would let a finding
    resolve: for it, a link that leads nowhere and the errors EBADF, ELOOP and
    ENOTDIR are "not there" too.
    """
    try:
        os.lstat(path)
    except FileNotFoundError as exc:
        if no_such_file(exc):
            return False
        raise
    return True


def scan_unfinished(results_dir: Path) -> bool:
    """Whether the last scan into a results directory did not finish.

    A scan saves its checkpoint there before its first target and removes it
    when it has ended and written `.scan_metadata.json`. Until then the metadata
    there, if any, is an earlier scan's, and says `ran` of scanners that this
    scan never got to.

    Only "no such file" means that the checkpoint is not there. Whatever has its
    name is the sign, and when the question fails in any other way, whatever it
    raises, the scan counts as unfinished.
    """
    try:
        return is_there(results_dir / SESSION_FILE)
    except Exception:
        return True


def read_tool_rows(
    entries: Iterable[Any], unread: Callable[[Exception], None]
) -> tuple[tuple[ToolRun, ...], frozenset[str | None]]:
    """The rows of a record that can be read, and the tools of those that cannot
    (None for one that does not name its tool).

    Each row is read on its own, and whatever reading one raises is that row's
    alone and handed to `unread`: `1e900` is a number to JSON and an
    `OverflowError` to `int()`, and it must not cost the rows beside it.
    """
    rows: list[ToolRun] = []
    unreadable: set[str | None] = set()
    for entry in entries:
        try:
            rows.append(ToolRun.from_dict(entry))
        except Exception as e:
            unread(e)
            tool = entry.get("tool") if isinstance(entry, dict) else None
            unreadable.add(tool if isinstance(tool, str) and tool else None)
    return tuple(rows), frozenset(unreadable)


def read_scan_timings(target: Path, warn: Callable[..., None]) -> ScanTimings | None:
    """The record `jmo scan` left in one target's results folder.

    None when there is none to read: the folder has no `scan-timings.json`
    (output `jmo scan` did not write), or it has one that cannot be read, which
    is said, since reading everything on its account is a guess. A row that
    does not parse is left out and said: its tool then has no row. A document
    JMo v1.x wrote (`schema_version` below 3, rows without a `state`) has
    `rows` None, and that is said once, when it lists any tool.

    `warn` is given the report's words, which say what a report does then.
    `jmo diff` (`scan_record`) passes one of its own.
    """
    timings = target / SCAN_TIMINGS_FILENAME
    try:
        document = json.loads(timings.read_bytes())
    except FileNotFoundError:
        return None
    # `UnicodeDecodeError` is a `ValueError`, not a `JSONDecodeError`.
    except (OSError, ValueError) as e:
        warn(
            "%s/%s cannot be read, so every tool output that JMo can read is "
            "reported: %s",
            target.name,
            timings.name,
            e,
        )
        return None
    if not isinstance(document, dict):
        document = {}
    label, kind = document.get("target"), document.get("target_type")
    stated = document.get("schema_version")
    # A bool is an int to Python (`True < 3`), and no JMo wrote one.
    is_number = isinstance(stated, int) and not isinstance(stated, bool)
    found = ScanTimings(
        target=label if isinstance(label, str) else None,
        target_type=kind if isinstance(kind, str) else None,
        rows=None,
        version=stated if is_number else None,
    )
    entries = document.get("tools")
    if not isinstance(entries, list):
        warn(
            "%s/%s has no list of tool rows, so every tool output that JMo can read "
            "is reported",
            target.name,
            timings.name,
        )
        return found
    # v1.1.x wrote `schema_version` 2 (dev builds before v1.1.0 wrote 1; v1.0.x
    # wrote no such file), with rows that name a `status` and no `state`. None
    # of them parses, which would withhold every output as "a tool this scan
    # did not run". Its scan had no accounting of this kind, so it is read
    # whole, as for a folder with no document. No release left the version
    # out; a document without one is read the same way. With no row at all
    # (`failed-before-tools`) there is nothing to read by: that stays withheld.
    is_v1 = found.version is not None and found.version < 3
    if entries and (stated is None or is_v1):
        warn(
            "%s/%s was written by JMo v1.x (%s); its rows name no state, so "
            "every tool output that JMo can read is reported",
            target.name,
            timings.name,
            "no schema_version" if stated is None else f"schema_version {stated}",
        )
        return found
    rows, unreadable = read_tool_rows(
        entries,
        lambda e: warn(
            "%s/%s: a tool row cannot be read and is ignored: %s",
            target.name,
            timings.name,
            e,
        ),
    )
    return replace(found, rows=rows, unreadable=unreadable)


def read_scan_root(timings: Path) -> str | None:
    """The directory a tree's tools scanned, from its `scan-timings.json`.

    None when the scan recorded none: no file (a results directory from
    elsewhere, a golden), or `root: null` (an image, a URL, an IaC file, a
    cluster have no tree). A file that is there and cannot be read is also
    None, but it is named in a warning: it is not a scan that recorded no
    root, and without a root the report keeps the host's directory in every
    path and a relative path cannot be opened for its code context.

    The report (`scan_roots`) and the adapters whose paths are relative to the
    target read the root through this one function.
    """
    try:
        document = json.loads(timings.read_bytes())
    except FileNotFoundError:
        return None
    # `UnicodeDecodeError` is a `ValueError`, not a `JSONDecodeError`.
    except (OSError, ValueError) as e:
        logger.warning("Could not read the scan root from %s: %s", timings, e)
        return None
    if not isinstance(document, dict):
        logger.warning(
            "Could not read the scan root from %s: it is not a JSON object", timings
        )
        return None
    root = document.get("root")
    if root is None:
        return None
    if isinstance(root, str) and root:
        return root
    logger.warning(
        "Could not read the scan root from %s: root is %r, not a directory",
        timings,
        root,
    )
    return None
