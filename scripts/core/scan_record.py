"""Whether the second of two scans checked what the first one found (#1979).

A finding of the first scan that has no match in the second is *resolved* only
when **every** scanner that reported it checked its target again. Otherwise it
is *not checked*: the scanner failed, was skipped, was not asked for, or its
target was not scanned, and a finding nobody looked for is not a fixed one.

A comparison asks a `ScanRecord`, built from the second scan's own account of
its scanners. There are two, for the two places a scan leaves one:

- `ResultsRecord` reads two results directories: `.scan_metadata.json` and the
  `scan-timings.json` in each target's folder.
- `HistoryRecord` reads the history database's `scan_tool_runs` rows. The
  database stores neither a finding's target nor every scanner that reported
  it, so it judges by the strictest reading those rows allow.

A reason is one of the closed set a row carries (`scan_timings.Reason`) or one
of the constants below. A row's `detail` is never one: it can hold a path or a
tool's own error text, and stays in the results directory.
"""

from __future__ import annotations

import json
import logging
import stat
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, NamedTuple, Protocol

from scripts.core.scan_timings import (
    TARGET_FOLDERS,
    Reason,
    ScanTimings,
    State,
    ToolRun,
    is_there,
    no_such_file,
    read_scan_timings,
    read_tool_rows,
    scan_unfinished,
)
from scripts.core.stat_probe import probe_is_dir

logger = logging.getLogger(__name__)

# Why a scanner did not check a finding's target, where no row says it.
SECOND_UNFINISHED = "the second scan did not finish"
FIRST_UNFINISHED = "the first scan did not finish"
NO_RECORD = "the second scan has no record of which scanners ran"
NO_FIRST_RECORD = "the first scan has no record of the targets it checked"
NO_FIRST_TARGET = "the first scan has no record of this target"
NO_TARGET = "the finding names no target"
NO_SCANNER = "the finding names no scanner"
TARGET_ABSENT = "target not in the second scan"
NOT_REQUESTED = "not requested"
ROW_UNREADABLE = "its row in the second scan's record could not be read"
HISTORY_UNREAD = "git history not read"

# Cross-tool clustering rewrites a consensus finding's `id` to
# `cluster-<representative fingerprint>` (`dedup_enhanced.py`). Diff keys on
# identity, so without stripping this prefix a finding that merely gained a
# second tool's corroboration between two scans is reported as one resolved
# plus one new finding -- i.e. as fixed (#847).
CLUSTER_ID_PREFIX = "cluster-"

# Whether a `skipped` row means the scanner checked its target: True when the
# reason says the target holds nothing the scanner reads, so what it found there
# before is gone. Written out for every skip reason, and a test fails on one
# with no entry: a new reason must not count as "checked" undecided.
SKIP_MEANS_CHECKED: dict[Reason, bool] = {
    # The scanner is handed the files of its kind by name, and there are none.
    Reason.NO_DOCKERFILES: True,
    Reason.NO_SHELL_SCRIPTS: True,
    Reason.NO_WORKFLOWS: True,
    Reason.NO_LOCKFILE: True,
    # jmo-native's skip is decided by the functions its own walk reads with.
    Reason.NO_WEB_APP_FILES: True,
    # checkov is handed the directory, and the skip can apply while a file it
    # reported on is still there, unread. A `--framework` of the user's own is
    # added to JMo's, and can make it read files the skip never looks for. A
    # YAML, JSON or `.template` file that JMo could not open or read does not
    # count as CloudFormation, and checkov may read it under other rights. And
    # a row that a development build stored before #2002 has this text from a
    # narrower test.
    Reason.NO_IAC: False,
    # opengrep's bundle has rules that read any file, and this skip means they
    # did not run either.
    Reason.NO_RULE_LANGUAGES: False,
    # The scanner did not look, or looked at part of the target.
    Reason.NOT_INSTALLED: False,
    Reason.NEEDS_URL: False,
    Reason.NOT_FOR_TARGET: False,
    Reason.NO_READABLE_WORKFLOWS: False,
    Reason.NO_CHANGED_FILES: False,
}

# A `failed` row with one of these ran nothing, so none of the first scan's
# findings came from there.
_RAN_NOTHING = frozenset(
    {Reason.NOT_INSTALLED, Reason.NO_FILES_TO_SCAN, Reason.BEFORE_TOOLS}
)


class NotChecked(NamedTuple):
    """One scanner that did not check a finding's target. `state` is its row's,
    or None when it has no row there."""

    tool: str
    state: str | None
    reason: str


class ScanRecord(Protocol):
    """The second scan's account of its scanners, as a comparison asks it."""

    def not_checked(self, finding: Mapping[str, Any]) -> list[NotChecked]:
        """The scanners that reported `finding` and did not check its target in
        the second scan; empty when all of them did."""


def reasons_text(not_checked: Iterable[NotChecked]) -> str:
    """`hadolint: not installed; trivy: timed out`, as every output says it.

    Each part stands once: a scanner can give one reason twice, in rows of two
    states for two targets."""
    return "; ".join(dict.fromkeys(f"{n.tool}: {n.reason}" for n in not_checked))


def _tool_name(tool: Any) -> str:
    name = tool.get("name") if isinstance(tool, Mapping) else tool
    return name if isinstance(name, str) else ""


def _reported_by(finding: Mapping[str, Any]) -> list[str]:
    """Every scanner that reported a finding: `detected_by` for a merged one,
    otherwise its `tool`. One that names no scanner is `unknown`, which has a
    row in no scan."""
    several = finding.get("detected_by")
    if isinstance(several, list) and several:
        return list(dict.fromkeys(_tool_name(t) or "unknown" for t in several))
    name = _tool_name(finding.get("tool"))
    return [name] if name else []


def _judge(tool: str, row: ToolRun) -> NotChecked | None:
    """None when the row says the scanner checked its target."""
    if row.state is State.RAN or row.reason is None:
        return None
    if row.state is State.SKIPPED and SKIP_MEANS_CHECKED.get(row.reason, False):
        return None
    return NotChecked(tool, row.state.value, row.reason.value)


def _judge_part(part: ScanTimings, tool: str, from_history: bool) -> NotChecked | None:
    """What one part of a target's record says of a scanner: None when every row
    it has for the scanner says that it checked. A finding from git history is
    checked only by a row that ran and shows the history run: that the target
    holds no file for the scanner today says nothing of its past."""
    every = part.rows or ()
    rows = [row for row in every if row.tool == tool]
    for row in rows:
        if said := _judge(tool, row):
            return said
        if from_history and not (row.state is State.RAN and _read_history(tool, row)):
            return NotChecked(tool, row.state.value, HISTORY_UNREAD)
    if tool in part.unreadable or (not rows and None in part.unreadable):
        return NotChecked(tool, None, ROW_UNREADABLE)
    if rows:
        return None
    if not every and not part.unreadable:
        return NotChecked(tool, None, Reason.BEFORE_TOOLS.value)
    return NotChecked(tool, None, NOT_REQUESTED)


class ResultsRecord:
    """The record in the second of two results directories.

    A target is known by its type and its **label**, the name the scan gave it
    (`nginx:1.27`, a whole URL). A finding names the folder its results are in
    instead, and the next scan can give that folder to another target: two URLs
    on one host are `example.org` and `example.org-2`, in the order they were
    given. So the first directory says which label the folder had, except for a
    repository, whose folder is its label.

    A scan that did not finish has no record to go by, in either directory
    (`scan_unfinished`): `.scan_metadata.json` is written when a scan ends, so
    the one there is an earlier scan's, and a folder can hold one target's
    output beside another's timing file.

    A scan that finished says what it did in two places, that file and the
    `scan-timings.json` in each target's folder. In a directory that is used
    again, a timing file that could not be rewritten, or one in a folder this
    scan did not use, is an earlier scan's. A scanner checked when **no** row of
    either says otherwise.

    Each file is read once and each scanner judged once per target, whatever
    the number of findings.
    """

    def __init__(self, first_dir: Path, second_dir: Path) -> None:
        self._first_dir = first_dir
        self._second_dir = second_dir
        # The second scan's own list of its targets, by type and label. None
        # without a `.scan_metadata.json`: the target folders are the list then.
        self._listed: dict[tuple[str, str], ScanTimings] | None = None
        # {None} when a row in that list does not say whose it is: any target's
        # missing row may be that one.
        self._stray: frozenset[str | None] = frozenset()
        # By type, the timing files of each label.
        self._files: dict[str, dict[str | None, list[ScanTimings]]] = {}
        # By a finding's target: its record, or why there is none to go by.
        self._parts: dict[tuple[str, str], list[ScanTimings] | str] = {}
        self._judged: dict[tuple[str, str, str, bool], NotChecked | None] = {}
        # Why there is no record to go by at all, for whatever finding.
        self._no_record: str | None = None
        for results_dir, reason in (
            (second_dir, SECOND_UNFINISHED),
            (first_dir, FIRST_UNFINISHED),
        ):
            if scan_unfinished(results_dir):
                logger.warning(
                    "%s: the scan in this directory did not finish, so no finding "
                    "is counted as resolved; finish it with `jmo scan --resume`, "
                    "or scan again",
                    results_dir,
                )
                self._no_record = reason
                return
        try:
            if not self._read_metadata() and not any(
                probe_is_dir(second_dir / folder) for folder in TARGET_FOLDERS.values()
            ):
                self._no_record = NO_RECORD
        except Exception as exc:
            logger.warning(
                "%s: its record of which scanners ran cannot be read, so a "
                "finding with no match there is listed as not checked: %s",
                second_dir,
                exc,
            )
            self._no_record = NO_RECORD

    def _read_metadata(self) -> bool:
        """Read `.scan_metadata.json`; False when there is none. Raises when it
        cannot be told whether there is one, and on one that is there and cannot
        be read or has no list of rows (JMo v1.x wrote it, or it is damaged): it
        cannot say which of the target folders are this scan's."""
        path = self._second_dir / ".scan_metadata.json"
        if not is_there(path):
            return False
        # From here on a `FileNotFoundError` too means that it cannot be read.
        document = json.loads(path.read_bytes())
        runs = document.get("tool_runs") if isinstance(document, dict) else None
        if not isinstance(runs, list):
            raise ValueError(".scan_metadata.json has no list of tool rows")
        targets: dict[tuple[str, str], list[Any]] = {}
        for run in runs:
            kind = run.get("target_type") if isinstance(run, dict) else None
            label = run.get("target") if isinstance(run, dict) else None
            if isinstance(kind, str) and isinstance(label, str) and kind and label:
                targets.setdefault((kind, label), []).append(run)
            else:
                self._stray = frozenset({None})
        if self._stray:
            self._warn(self._second_dir, "a tool row that names no target")
        self._listed = {}
        for (kind, label), own in targets.items():
            rows, unreadable = read_tool_rows(
                own, lambda exc: self._warn(self._second_dir, str(exc))
            )
            self._listed[kind, label] = ScanTimings(
                label, kind, rows, unreadable | self._stray
            )
        return True

    @staticmethod
    def _warn(where: Path, problem: str) -> None:
        logger.warning(
            "%s: what this scan recorded of its scanners cannot all be read, "
            "so a finding with no match may be listed as not checked",
            where,
        )
        logger.debug("%s: %s", where, problem)

    def not_checked(self, finding: Mapping[str, Any]) -> list[NotChecked]:
        tools = _reported_by(finding)
        if not tools:
            return [NotChecked("unknown", None, NO_SCANNER)]
        target = self._target_of(finding)
        if isinstance(target, str):
            return [NotChecked(tool, None, target) for tool in tools]
        from_history = _is_from_history(finding)
        judged = (self._judge_tool(*target, tool, from_history) for tool in tools)
        return [n for n in judged if n is not None]

    def _target_of(self, finding: Mapping[str, Any]) -> tuple[str, str] | str:
        """The type and the folder a finding names, or why they are no use."""
        if self._no_record is not None:
            return self._no_record
        target = finding.get("target")
        kind = target.get("type") if isinstance(target, Mapping) else None
        name = target.get("name") if isinstance(target, Mapping) else None
        if not isinstance(kind, str) or kind not in TARGET_FOLDERS:
            return NO_TARGET
        if not isinstance(name, str) or not _is_one_component(name):
            return NO_TARGET
        return kind, name

    def _judge_tool(
        self, kind: str, name: str, tool: str, from_history: bool
    ) -> NotChecked | None:
        asked = (kind, name, tool, from_history)
        if asked not in self._judged:
            if (kind, name) not in self._parts:
                self._parts[kind, name] = self._parts_of(kind, name)
            parts = self._parts[kind, name]
            if isinstance(parts, str):
                self._judged[asked] = NotChecked(tool, None, parts)
            else:
                said = [_judge_part(part, tool, from_history) for part in parts]
                # A row that says why, before a part that has none to say it.
                self._judged[asked] = min(
                    (n for n in said if n is not None),
                    key=lambda n: n.state is None,
                    default=None,
                )
        return self._judged[asked]

    def _parts_of(self, kind: str, name: str) -> list[ScanTimings] | str:
        """Every part of the second scan's record of a target of the first."""
        label: str | None = name
        if kind != "repo":
            first = self._timings(self._first_dir / TARGET_FOLDERS[kind] / name, kind)
            label = None if first is None else first.target
        if label is None:
            return NO_FIRST_TARGET
        files = self._timing_files(kind)
        parts = files.get(label, [])
        if self._listed is None:
            # A folder whose own record cannot be had may be this target's, also
            # when another one carries the label: two IaC files can share one. A
            # repository's label is its folder's name, so no other folder is its.
            if None in files and (kind != "repo" or not parts):
                return NO_RECORD
            return parts or TARGET_ABSENT
        listed = self._listed.get((kind, label))
        if listed is None:
            return ROW_UNREADABLE if self._stray else TARGET_ABSENT
        return [listed, *parts]

    def _timing_files(self, kind: str) -> dict[str | None, list[ScanTimings]]:
        """The second directory's timing files of one type, by the label each
        gives. None is there for a folder that has no record to go by."""
        if kind in self._files:
            return self._files[kind]
        found: dict[str | None, list[ScanTimings]] = {}
        root = self._second_dir / TARGET_FOLDERS[kind]
        try:
            folders = sorted(root.iterdir()) if probe_is_dir(root) else []
        except Exception as exc:
            self._warn(root, str(exc))
            folders, found[None] = [], []
        for folder in folders:
            try:
                # Not `probe_is_dir`: it answers "no folder" for errors that do
                # not say so, and this name was in the list a moment ago.
                if not stat.S_ISDIR(folder.stat().st_mode):
                    continue
            except Exception as exc:
                if no_such_file(exc):
                    continue
                self._warn(folder, str(exc))
                found[None] = []
                continue
            timings = self._timings(folder, kind)
            if timings is None:
                found[None] = []
            else:
                found.setdefault(timings.target, []).append(timings)
        self._files[kind] = found
        return found

    def _timings(self, folder: Path, kind: str) -> ScanTimings | None:
        """A target folder's `scan-timings.json`, or None when it does not give
        the target's label and rows: none is there, it cannot be read, or JMo
        v1.x wrote it, whose rows say no state and whose label for an IaC file is
        another one."""
        # What the reader warns of, in a report's words: said here in ours.
        problems: list[str] = []
        try:
            timings = read_scan_timings(
                folder, lambda message, *args: problems.append(message % args)
            )
        except Exception as exc:
            timings = None
            problems.append(str(exc))
        if timings is not None and (timings.version is None or timings.version < 3):
            timings = None
            problems.append("its schema_version is not one of JMo v2")
        if problems:
            self._warn(folder, "; ".join(problems))
        if timings is None or timings.rows is None or not timings.target:
            return None
        return timings if timings.target_type == kind else None


def _is_one_component(name: str) -> bool:
    """Whether a target's name, which comes from a file, is safe to join to a
    folder: one directory name, on this platform and in either separator."""
    return (
        name not in ("", ".", "..")
        and not set(name) & {"/", "\\", "\0"}
        and Path(name).name == name
    )


def _is_from_history(finding: Mapping[str, Any]) -> bool:
    context = finding.get("secretContext")
    return isinstance(context, Mapping) and bool(context.get("commit"))


def _read_history(tool: str, row: ToolRun) -> bool:
    """Whether a `ran` row covers git history too. A secret scanner makes one
    run for the tree and a second for history, and only the count says so: a
    shallow clone, a target with no `.git` and `history: false` all leave the
    row `ran` with one. A scanner that never reads history has no such run to
    miss (a merged finding can hold one beside a secret scanner)."""
    # Imported here: it loads the rule bundle and the tools' databases, and
    # only a finding from git history needs it.
    from scripts.core.tool_descriptors import DESCRIPTORS

    descriptor = DESCRIPTORS.get(tool)
    if descriptor is not None and not descriptor.reads_history:
        return True
    return row.invocations >= 2


class HistoryRecord:
    """The record in the history database: both scans' `get_scan_tool_runs`.

    A stored finding does not name its target. So a scanner checked it when the
    scanner checked **every** target it had in the first scan. A merged finding
    (its id begins `cluster-`) does not name its other scanners either: every
    scanner of the first scan must then have checked all of its own.
    """

    def __init__(
        self, first: Iterable[Mapping[str, Any]], second: Iterable[Mapping[str, Any]]
    ) -> None:
        # The targets each scanner may have found something in.
        self._first: dict[str, list[tuple[str, str]]] = {}
        for run in first:
            if run["state"] == State.RAN or (
                run["state"] == State.FAILED and run["reason"] not in _RAN_NOTHING
            ):
                target = (run["target_type"], run["target"])
                self._first.setdefault(run["tool"], []).append(target)
        self._second: dict[tuple[str, str], dict[str, Mapping[str, Any]]] = {}
        for run in second:
            target = (run["target_type"], run["target"])
            self._second.setdefault(target, {})[run["tool"]] = run
        # Each scanner is judged once, whatever the number of findings.
        self._judged: dict[str, list[NotChecked]] = {}

    def not_checked(self, finding: Mapping[str, Any]) -> list[NotChecked]:
        lead = _tool_name(finding.get("tool"))
        if not lead:
            return [NotChecked("unknown", None, NO_SCANNER)]
        tools = [lead]
        if str(finding.get("id")).startswith(CLUSTER_ID_PREFIX):
            tools += [tool for tool in self._first if tool != lead]
        return [n for tool in tools for n in self._judge_tool(tool)]

    def _judge_tool(self, tool: str) -> list[NotChecked]:
        if tool not in self._judged:
            targets = self._first.get(tool)
            if not self._second:
                said = [NotChecked(tool, None, NO_RECORD)]
            elif not targets:
                said = [NotChecked(tool, None, NO_FIRST_RECORD)]
            else:
                judged = (self._judge_target(tool, target) for target in targets)
                # One entry per reason: two targets often share one.
                said = list(dict.fromkeys(n for n in judged if n is not None))
            self._judged[tool] = said
        return self._judged[tool]

    def _judge_target(self, tool: str, target: tuple[str, str]) -> NotChecked | None:
        rows = self._second.get(target)
        if rows is None:
            return NotChecked(tool, None, TARGET_ABSENT)
        run = rows.get(tool)
        if run is None:
            return NotChecked(tool, None, NOT_REQUESTED)
        try:
            row = ToolRun.from_dict(run)
        except Exception:
            return NotChecked(tool, None, ROW_UNREADABLE)
        return _judge(tool, row)
