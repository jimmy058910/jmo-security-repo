#!/usr/bin/env python3
"""
Normalize and report: load tool outputs from a results directory, convert to CommonFinding,
dedupe by fingerprint, and emit JSON + Markdown summaries.

Expected structure (flexible, supports 6 target types):
results_dir/
  individual-repos/
    <repo>/trufflehog.json
    <repo>/opengrep.json
    <repo>/trivy.json
    <repo>/... (28 active tools total)

Usage:
  python3 scripts/core/normalize_and_report.py <results_dir> [--out <out_dir>]
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
import unicodedata
from collections.abc import Callable, Collection, Mapping
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from operator import itemgetter
from pathlib import Path
from typing import Any

from scripts.core.adapters.common import (
    collect_not_read,
    normalize_finding_path,
    note_not_read,
    own_root_pattern,
    scan_root_pattern,
    strip_scan_roots,
)
from scripts.core.common_finding import (
    Severity,
    fingerprint,
    malicious_package_id,
    named_advisories,
    package_of,
    target_id,
)
from scripts.core.compliance_mapper import enrich_findings_with_compliance
from scripts.core.config import dedup_threshold_from_env
from scripts.core.cwe_extraction import backfill_risk_cwe
from scripts.core.exceptions import AdapterParseException
from scripts.core.home_folder import home_folder_refusal

# Plugin system (v0.9.0)
from scripts.core.plugin_loader import get_plugin_loader, get_plugin_registry

# Priority calculation (v0.9.0 Feature #5: EPSS/KEV)
from scripts.core.priority_calculator import PriorityCalculator
from scripts.core.reporters.basic_reporter import write_json, write_markdown
from scripts.core.scan_timings import (
    SCAN_TIMINGS_FILENAME,
    TARGET_FOLDERS,
    State,
    TargetRows,
    read_scan_root,
    read_scan_timings,
)
from scripts.core.search_path import settle_search_paths
from scripts.core.secret_output_redaction import (
    has_unfinished_pass,
    redact_secret_outputs,
)
from scripts.core.stat_probe import probe_exists, probe_is_dir
from scripts.core.tool_diagnostics import (
    ToolDiagnostic,
    extract_tool_diagnostics,
)

# Configure logging
logger = logging.getLogger(__name__)

# When profiling is enabled (env JMO_PROFILE=1), this will be populated with per-job timings
PROFILE_TIMINGS: dict[str, Any] = {
    "jobs": [],  # list of {"tool": str, "path": str, "seconds": float, "count": int}
    "meta": {},  # miscellaneous metadata like max_workers
}

#: Keys whose values are a tool's own output, kept as it wrote them: a finding's
#: `raw` may name the scanning machine's directories (J5, #1007). The dashboard
#: redacts it on its way out; `findings.json` and `findings.yaml` keep it.
_VERBATIM_KEYS = frozenset({"raw"})


#: What a finding that names a known malicious package says first (#1984).
_MALWARE_ADVICE = (
    "This package is known malware. Remove it from the project and from every "
    "machine where it was installed. An upgrade alone is not enough. Replace every "
    "secret those machines held (passwords, tokens, API keys, SSH keys), because "
    "the malware may have read them. If you still need the package, use only a "
    "version that no advisory names as malware."
)


def deduplicate_findings_memory_efficient(
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Deduplicate findings by fingerprint with minimal memory overhead.

    This function uses a set-based approach instead of storing findings twice
    (once in dict, once in list). Memory savings: ~50% for large scans.

    Algorithm:
        1. Uses set to track seen fingerprints (tiny strings, ~32 bytes each)
        2. Builds result list incrementally (no dict → list copy)
        3. Preserves insertion order (first occurrence wins)

    Performance:
        - Time: O(n) where n = number of findings
        - Space: O(k) for fingerprints where k = unique findings
        - Memory savings vs dict approach: ~50% for large finding sets

    Args:
        findings: List of finding dictionaries, each with an 'id' field (fingerprint)

    Returns:
        List of deduplicated findings (first occurrence of each fingerprint)

    Example:
        >>> findings = [
        ...     {"id": "fp1", "message": "Issue A"},
        ...     {"id": "fp2", "message": "Issue B"},
        ...     {"id": "fp1", "message": "Issue A (dup)"},  # Duplicate
        ... ]
        >>> deduplicate_findings_memory_efficient(findings)
        [{"id": "fp1", "message": "Issue A"}, {"id": "fp2", "message": "Issue B"}]
    """
    seen_fingerprints: set[str] = set()
    result: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []

    for finding in findings:
        fingerprint = finding.get("id")
        if not fingerprint:
            # NOT deduplicated - discarded. Before #848 this fell out of the
            # `if fingerprint and ...` test with no log record at any level and
            # no count in the report to compare against, so a finding a tool
            # produced and JMo deleted looked exactly like a finding that never
            # existed. The drop itself is kept: a finding with no id cannot be
            # deduplicated, suppressed, diffed or referenced, and
            # `calculate_priorities_bulk` reads `finding["id"]` unguarded. What
            # changes is that it is now counted and named.
            dropped.append(finding)
            continue
        if fingerprint not in seen_fingerprints:
            seen_fingerprints.add(fingerprint)
            result.append(finding)

    _report_dropped_findings(dropped)
    return result


def _report_dropped_findings(dropped: list[dict[str, Any]]) -> None:
    """Name the tools whose findings were discarded for having no id (#848).

    WARNING because `configure_scan_logging` sets the `scripts` logger to
    WARNING for a normal run - the level below it is invisible in exactly the
    situation this exists to report. Silent on a healthy scan, which every
    corpus measured so far is: #843 found 0 of 264 real findings with an empty
    id, so this must not become the always-fires shape #784 removed.

    The schema does say `minLength: 1` on `id`, but nothing between the
    adapters and this function validates against it - `schema_validator` is
    reached only by `jmo validate` and the YAML reporter. The contract is
    documented, not enforced, so this path is reachable by any adapter that
    ships a falsy id.
    """
    if not dropped:
        return
    by_tool: dict[str, int] = {}
    for finding in dropped:
        tool = (finding.get("tool") or {}).get("name") or "unknown"
        by_tool[tool] = by_tool.get(tool, 0) + 1
    logger.warning(
        "Discarded %d finding(s) with no id - they are MISSING from this "
        "report and were not deduplicated, they were deleted (by tool: %s)",
        len(dropped),
        ", ".join(f"{tool}={n}" for tool, n in sorted(by_tool.items())),
    )


def deduplicate_findings_streaming(
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Stream-deduplicate findings for very large datasets.

    This is a generator-based variant that yields deduplicated findings
    one at a time. Useful when processing 10k+ findings to minimize
    peak memory usage.

    Note: Returns a list for API compatibility, but internally uses
    generator for memory efficiency during processing.

    Args:
        findings: List of finding dictionaries

    Returns:
        List of deduplicated findings

    See Also:
        deduplicate_findings_memory_efficient: Faster for moderate-sized datasets
    """
    seen: set[str] = set()
    dropped: list[dict[str, Any]] = []

    def _gen():
        for finding in findings:
            fp = finding.get("id")
            if not fp:
                # Identical shape to `deduplicate_findings_memory_efficient`,
                # and identically silent before #848. Two copies of a data-loss
                # path is how one gets fixed and the other does not.
                dropped.append(finding)
                continue
            if fp not in seen:
                seen.add(fp)
                yield finding

    out = list(_gen())
    _report_dropped_findings(dropped)
    return out


class ScanRoots(tuple[str, ...]):
    """What `scan_roots` returns: the roots, each once, and in `of_target` the one
    that each target folder (`individual-repos/app`) recorded. Both are from one
    reading: a second one would repeat the warning for a file it cannot read."""

    of_target: Mapping[str, str]


def scan_roots(results_dir: Path) -> ScanRoots:
    """Absolute directories this scan visited, for #861 path normalization.

    Read from ``repo_paths`` in ``.scan_metadata.json``, the same key
    ``history_db._scanned_repo_paths`` uses, and from the ``root`` each
    tree's ``scan-timings.json`` records. ``repo_paths`` holds ``--repo``
    targets only, so a GitLab clone, scanned in a random temporary directory,
    reached no root and its findings kept that path (#1332).

    Empty when neither is readable -- a results directory produced by
    something other than `jmo scan` still normalizes separators and leading
    separators, it just cannot strip a host prefix it was never told about.
    """
    roots: list[str] = []
    try:
        meta = json.loads(
            (results_dir / ".scan_metadata.json").read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError):
        meta = None
    raw = meta.get("repo_paths") if isinstance(meta, dict) else None
    if isinstance(raw, list):
        roots.extend(entry for entry in raw if isinstance(entry, str) and entry)
    of_target: dict[str, str] = {}
    for timings in sorted(results_dir.glob(f"individual-*/*/{SCAN_TIMINGS_FILENAME}")):
        root = read_scan_root(timings)
        if root:
            roots.append(root)
            of_target[f"{timings.parent.parent.name}/{timings.parent.name}"] = root
    found = ScanRoots(dict.fromkeys(roots))
    found.of_target = of_target
    return found


def _normalize_paths_and_ids(
    findings: list[dict[str, Any]],
    roots: tuple[str, ...],
    target_of: Mapping[int, str] | None = None,
) -> tuple[int, int]:
    """Normalize ``location.path`` in place, drop the scan root from every other
    string, and re-key the ids derived from either (#861, #1007).

    Returns ``(paths_changed, ids_rekeyed)``.

    The root is dropped from **every string in a finding except** ``raw``, which
    is the tool's own output and stays as the tool wrote it (J5; the dashboard
    redacts it on its way out). A field list would be the next field's leak:
    osv-scanner's ``remediation`` told the reader where to put an ignore rule,
    ``C:\\Users\\...\\osv-scanner.toml``, and that reached ``findings.sarif``
    1,896 times, as ``properties.remediation`` and as every rule's ``help``.

    **A finding whose path lies under its own target's root, written in that root's
    form, is reported with the path relative to that root, whatever other roots the
    results folder holds.** One target can lie inside another, in one scan or from
    an earlier one. The longest root that matches is taken off, so
    ``<app>/lib/run.sh`` of the target ``app`` lost the root of the target
    ``<app>/lib`` and became ``run.sh``, the name of ``<app>/run.sh`` too: two
    findings, one id, and one was dropped. All roots are still looked for in one
    pass, for each finding. Only what takes the place of a match differs: where the
    matched text itself starts with the finding's own root, what is below that root
    stays (`own_root_pattern`). No root is compared with another one.

    It does not hold where

    - the target's root was not recorded or cannot be read (a folder that v1.x
      wrote, a damaged ``scan-timings.json``);
    - the path has another form than the root: ``/srv/git/app/run.sh`` is not known
      to lie in ``\\\\srv\\git\\app``;
    - another whole root stands later in the path, after a sign, as in
      ``old-/srv/app/run.sh``: that one is taken out too;
    - the file lies outside the own root. It can be named from another target's root,
      or lose its first slash. A root is also found without regard to case, and can be
      found at the start of a longer name: ``/x/app`` in ``/x/app copy/lib/run.sh``;
    - the scanner wrote a path from the target's folder with a slash in front, and it
      begins with a root all the same: Checkov's ``/app/lib/main.tf``, for the file
      ``app/lib/main.tf`` of ``/app``, is read as a whole path.

    There two files can still get one path, and two findings one id.

    JMo records whole paths. A relative root, written by hand, is still taken off the
    start of what is left of a path.

    ``target_of`` maps each finding (by ``id()``) to its target folder, as in
    :func:`pair_history_with_tree`, and `ScanRoots` has the folder's root.

    **The id is only recomputed when the existing one can be shown to have come
    from the old path.** That check is not defensive padding -- it is load
    bearing. Two adapters deliberately fingerprint on something that is *not*
    ``location.path``:

    ==============  =====================================================
    ``zap``         ``f"{uri}:{method}:{param}:{idx}"`` -- one alert on one
                    URI yields several findings that differ only by param
    ``nuclei``      the matched URL
    ==============  =====================================================

    Re-keying those from ``location.path`` would give every instance the same
    id, and `deduplicate_findings_memory_efficient` would then delete all but
    the first -- turning a path cleanup into silent finding loss, which is the
    exact failure class this campaign keeps finding. Deriving the answer from
    the data rather than from a hard-coded allowlist also means a new adapter
    with a custom key is safe on the day it lands, with nothing to remember.

    The same holds for the other inputs of that formula, ``message`` and
    ``ruleId``: an id is recognised from what the adapter hashed, and re-keyed
    from what the finding says now, so it does not depend on which directory
    was scanned. (No golden adapter's message names the root today; a tool's
    would have made the id differ between two checkouts of one repository.)
    """
    paths_changed = 0
    ids_rekeyed = 0
    of_target = roots.of_target if isinstance(roots, ScanRoots) else {}
    pattern = scan_root_pattern(roots)
    own_roots = {folder: own_root_pattern(root) for folder, root in of_target.items()}

    for finding in findings:
        own = own_roots.get((target_of or {}).get(id(finding), ""))
        location = finding.get("location")
        original = location.get("path") if isinstance(location, dict) else None
        rule_id = finding.get("ruleId", "") or ""
        message = finding.get("message", "") or ""

        normalized = original
        if isinstance(location, dict) and isinstance(original, str) and original:
            # The root comes out of the path first. `normalize_finding_path`
            # strips a leading `/`, and the pattern needs it to find a POSIX
            # root, so a path equal to the root would come out as `home/u/app`;
            # it also leaves alone a path equal to a Windows root, and a URL
            # naming the root.
            candidate = (
                strip_scan_roots(original, pattern, own=own) if pattern else original
            )
            normalized = normalize_finding_path(candidate, roots)
            location["path"] = normalized
        if pattern:
            # The same objects, so `target_of`, which keys on `id(finding)`,
            # still finds this finding.
            finding.update(
                strip_scan_roots(finding, pattern, verbatim=_VERBATIM_KEYS, own=own)
            )
            location = finding.get("location")
        if normalized != original:
            paths_changed += 1

        if not isinstance(location, dict) or not isinstance(original, str):
            continue
        if not original:
            continue
        new_rule_id = finding.get("ruleId", "") or ""
        new_message = finding.get("message", "") or ""
        if (normalized, new_rule_id, new_message) == (original, rule_id, message):
            continue

        current = finding.get("id")
        if not isinstance(current, str) or not current:
            continue
        tool = (finding.get("tool") or {}).get("name", "")
        start_line = location.get("startLine")

        # Two shapes of the one formula: five components, or six when the
        # adapter keyed on its column (shellcheck, the SARIF bindings; #1242).
        # Try five first and recompute under whichever shape matched, so a
        # finding that carries a column but was keyed without one keeps its
        # shape rather than being silently promoted.
        column = location.get("startColumn")
        columns = (None, column) if column is not None else (None,)
        # A secret scanner's record from git history is keyed on its commit
        # too (G1), and is re-keyed with it.
        context = finding.get("secretContext")
        commit = context.get("commit") if isinstance(context, dict) else None
        commits = (None, commit) if commit else (None,)
        # And a dependency scanner's on its package (#1346): osv-scanner's
        # path arrives absolute, and without this shape its ids kept the
        # scanning machine's directory.
        package = package_of(finding.get("dependency"))
        packages = (None, package) if package else (None,)
        shapes = [(col, c, p) for p in packages for c in commits for col in columns]
        for col, c, p in shapes:
            if current == fingerprint(
                tool,
                rule_id,
                original,
                start_line,
                message,
                start_column=col,
                commit=c,
                package=p,
            ):
                finding["id"] = fingerprint(
                    tool,
                    new_rule_id,
                    normalized,
                    start_line,
                    new_message,
                    start_column=col,
                    commit=c,
                    package=p,
                )
                ids_rekeyed += 1
                break

    return paths_changed, ids_rekeyed


def _scope_ids_to_targets(findings: list[dict[str, Any]]) -> None:
    """Replace each finding's id with `target_id` of it and its target (#1309).

    Every finding, whatever its adapter hashed: the id is derived from the
    adapter's own, so zap's and nuclei's URL-keyed ids are scoped the same as
    a path-keyed one. A finding with no id keeps none, and deduplication says
    so (#848).
    """
    for finding in findings:
        current = finding.get("id")
        target = finding.get("target")
        if isinstance(current, str) and current and isinstance(target, dict):
            finding["id"] = target_id(current, target["type"], target["name"])


def collect_tool_diagnostics(
    results_dir: Path, *, leave_out: Collection[str] = ()
) -> list[ToolDiagnostic]:
    """What the tools said they could not analyse: files (#837), and what a tool
    left out of a file that it read (#1985).

    Walks the same tree as :func:`gather_results` but answers a different
    question, so it is a separate pass rather than a second return value: the
    adapters' contract stays `list[Finding]`, and only a tool with a known error
    channel pays an extra parse.

    A file comes from the tool's own output. What was left out of one comes from
    the tool's row in the target's `scan-timings.json` (`ToolRun.left_out`), since
    osv-scanner says it only on stderr. A failed row is read too: its other runs
    worked. The path is then `<file>: <item>`.

    ``leave_out`` is that of :func:`gather_results`.

    A file a tool could not read is not "clean" - it was never looked at - and
    before this nothing in the report distinguished the two. Measured: bandit
    named 2 unparseable files, and they appeared 0 times across findings.json,
    SUMMARY.md, dashboard.html, findings.sarif and findings.csv, with 0 log
    records at any level.
    """
    roots = scan_roots(results_dir)
    loader = get_plugin_loader()
    out: list[ToolDiagnostic] = []

    for target_dir in _target_dirs(results_dir):
        if not probe_exists(target_dir):
            continue
        for target in sorted(p for p in target_dir.iterdir() if probe_is_dir(p)):
            if f"{target_dir.name}/{target.name}" in leave_out:
                continue
            # Debug: `gather_results` says what it leaves out, once.
            for tool_output in _outputs_of_this_scan(target, logger.debug):
                adapter_name = loader._tool_to_adapter_name(tool_of_output(tool_output))
                out.extend(extract_tool_diagnostics(adapter_name, tool_output, roots))
            timings = read_scan_timings(target, logger.debug)
            for row in (timings.rows if timings else None) or ():
                for entry in row.left_out or ():
                    # A folder whose name is not UTF-8 has a lone surrogate in it,
                    # which would end the report at SUMMARY.md.
                    path = f"{entry.file}: {entry.item}".encode(
                        "utf-8", "backslashreplace"
                    )
                    out.append(ToolDiagnostic(row.tool, entry.reason, path.decode()))
    return out


def tool_of_output(path: Path) -> str:
    """The tool a scan output belongs to: its name before the first dot.

    A tool with more than one invocation writes more than one file, and each
    is read by the tool's adapter: `trufflehog.json` from the working tree,
    `trufflehog.git.json` from git history (v2.0.0 Phase 3, G1).
    """
    return path.name.split(".", 1)[0]


def count_findings(path: Path) -> int:
    """How many findings the report reads from one tool output: through the
    adapter `gather_results` gives it, so the scan phase and the report agree
    on what a failed row still contributed (#1369). 0 when no adapter reads
    it, or it does not parse, or the lookup itself fails (Python 3.12 raises
    from the adapter discovery's `Path.exists()` on an unreadable directory):
    it runs inside a target's scan, which it must not end. The report phase
    says why."""
    try:
        name = get_plugin_loader()._tool_to_adapter_name(tool_of_output(path))
        plugin_class = get_plugin_registry().get(name)
        if plugin_class is None:
            return 0
        return len(plugin_class().parse(path))
    except Exception as e:  # Acceptable: as in `_safe_load_plugin`
        logger.debug("count_findings: %s could not be counted: %s", path, e)
        return 0


def _commit_date(finding: dict[str, Any]) -> tuple[datetime, str]:
    """A history record's sort key: its commit's time, then the commit.

    Compared as times, not strings: `2026-01-03T01:00:00+05:00` (20:00 UTC on
    the 2nd) is earlier than `2026-01-02T22:00:00+00:00`. A date with no
    offset is read as UTC, and one that does not parse sorts last.
    """
    context = finding.get("secretContext") or {}
    try:
        when = datetime.fromisoformat(str(context.get("date")))
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
    except ValueError:
        when = datetime.max.replace(tzinfo=UTC)
    return when, str(context.get("commit") or "")


def pair_history_with_tree(
    findings: list[dict[str, Any]], target_of: Mapping[int, str] | None = None
) -> list[dict[str, Any]]:
    """Fold each secret's git-history records into its working-tree finding.

    A secret still in the tree is in history too, and trufflehog and gitleaks
    each report it once per mode. Records are paired **by the secret**, within
    one target, tool, rule and path (decided 2026-09-26). Pairing by location
    cannot work: once a line is inserted above a committed key, the tree says
    line 2 and history line 1 (measured).

    `target_of` maps each finding (by `id()`) to the results folder it was
    read from. Without the target in the key, two repositories in one scan
    paired with each other: one's tree finding took the other's commit, and
    the other's record was dropped (#1323).

    - A tree finding keeps its id and location, and takes the `secretContext`
      of the earliest commit that added its secret. Its history records go.
    - History records with no tree finding are a secret that is gone from the
      tree. One stays per (tool, rule, path, secret): the earliest.
    - A key rotated in place is two secrets, so it stays two findings.

    Every finding leaves without its `secretDigest`: this is the one place it
    is read, and nothing writes it.
    """
    groups: dict[tuple[str, str, str, str, str], list[dict[str, Any]]] = {}
    for finding in findings:
        digest = finding.pop("secretDigest", None)
        if not digest:
            continue
        tool = finding.get("tool") or {}
        key = (
            (target_of or {}).get(id(finding), ""),
            str(tool.get("name") if isinstance(tool, dict) else tool),
            str(finding.get("ruleId") or ""),
            str((finding.get("location") or {}).get("path") or ""),
            str(digest),
        )
        groups.setdefault(key, []).append(finding)

    dropped: set[int] = set()
    for members in groups.values():
        history = sorted(
            (f for f in members if (f.get("secretContext") or {}).get("commit")),
            key=_commit_date,
        )
        if not history:
            continue
        tree = [f for f in members if not (f.get("secretContext") or {}).get("commit")]
        for finding in tree:
            finding["secretContext"] = dict(history[0]["secretContext"])
        # By identity: two history records can be equal dicts.
        kept = set() if tree else {id(history[0])}
        dropped.update(id(f) for f in history if id(f) not in kept)
    return [f for f in findings if id(f) not in dropped]


def as_utf8(name: str) -> str:
    """A name from the disk as text that every report can hold. One that is not
    UTF-8 has a lone surrogate in it, which would end the report when written."""
    return name.encode("utf-8", "backslashreplace").decode()


def as_one_line(name: str) -> str:
    """`as_utf8` of a name from the disk, for a line of the log: each control
    character and each line or paragraph separator is written as its Python
    escape. A line break in a folder's name began a line of its own under
    `--human-logs`, which read as an entry of the log."""
    return "".join(
        char.encode("unicode_escape").decode()
        if unicodedata.category(char) in ("Cc", "Zl", "Zp")
        else char
        for char in as_utf8(name)
    )


_TARGET_TYPES = {folder: kind for kind, folder in TARGET_FOLDERS.items()}


def _target_dirs(results_dir: Path) -> list[Path]:
    """The six target-type directories a scan can write.

    Defined once because `gather_results` and `collect_tool_diagnostics` must
    walk the same set - a seventh target type added to one and not the other
    would go unreported in exactly the silent way #837 is about.
    """
    return [results_dir / folder for folder in TARGET_FOLDERS.values()]


def _names_a_target_folder(entry: Any) -> bool:
    """Whether an entry of `target_folders` is `<target folder>/<name>`, such as
    `individual-repos/app`, where the name is one part of a path on this system.
    Anything else could lead out of the results directory, which a file in it may
    not. A backslash is part of a name (`corp\\prod_default`), except on Windows."""
    if not isinstance(entry, str):
        return False
    target_folder, _, name = entry.partition("/")
    return (
        target_folder in TARGET_FOLDERS.values()
        and name not in ("", ".", "..")
        # One of the two separators is `/` on every system.
        and not {"\0", os.sep, os.altsep} & {*name}
    )


def _recorded_target_folders(results_dir: Path) -> set[str]:
    """The folders that the last scan recorded as its own (`target_folders` of
    `.scan_metadata.json`), or none when there is no such record to go by. A list
    with one entry that names no target folder is no record."""
    try:
        meta = json.loads(
            (results_dir / ".scan_metadata.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return set()
    folders = meta.get("target_folders") if isinstance(meta, dict) else None
    if not isinstance(folders, list) or not all(map(_names_a_target_folder, folders)):
        return set()
    return set(folders)


def folders_of_earlier_scans(results_dir: Path) -> list[str]:
    """The target folders on the disk that the last scan here did not write, as
    `individual-repos/app`, sorted.

    A scan writes only the folders of its own targets, and a results directory
    that is used again keeps the others. Without a record of the scan's own there
    is no telling them apart, and nothing is returned: JMo v1.x wrote none, nor
    does a scan that does not know the folder of every target.

    Raises OSError as `gather_results` does, when a folder on the disk cannot be
    checked.
    """
    own = _recorded_target_folders(results_dir)
    if not own:
        return []
    others = {
        f"{target_dir.name}/{target.name}": target
        for target_dir in _target_dirs(results_dir)
        if probe_is_dir(target_dir)
        for target in target_dir.iterdir()
        if probe_is_dir(target) and f"{target_dir.name}/{target.name}" not in own
    }
    if not others:
        return []
    # One folder can have two spellings: on Windows and macOS, `--repo ./App`
    # writes into an `app` that is there. By its name alone, the scan's own
    # findings would be left out.
    written = []
    for name in own:
        # A folder that the system will not look up is not one of those above.
        # The scan records one that could not be made too: a name can be too
        # long (OSError), or not one that a path can hold (ValueError).
        try:
            written.append((results_dir / name).stat())
        except (OSError, ValueError):
            continue
    earlier = []
    for name, target in others.items():
        found = target.stat()
        if not any(os.path.samestat(found, its_own) for its_own in written):
            earlier.append(name)
    return sorted(earlier)


def _outputs_of_this_scan(target: Path, warn: Callable[..., None]) -> list[Path]:
    """The tool outputs in one target's folder that this scan produced (#1371,
    #1432). Shared by `gather_results` and `collect_tool_diagnostics`, which
    must read the same files.

    A folder holds an earlier scan's outputs too (a results directory reused),
    and a failed tool may leave output behind. The scan's own account of what
    it ran is `scan-timings.json`, so a tool's output is read when its row is
    `ran`, or when a run of it worked (`kept_findings` is a count, 0 included,
    #1369), and not when the tool has no row or its row is anything else. A
    folder without rows is read whole, and so is one JMo v1.x wrote.

    `warn` is told of an output left out that the reader would take for this
    scan's: a tool the scan did not run, and a row that failed. A `skipped`
    row's file is a stub the scan itself wrote, which would warn on every
    report (#784).
    """
    timings = read_scan_timings(target, warn)
    rows: TargetRows | None = None
    if timings is not None and timings.rows is not None:
        rows = {row.tool: row for row in timings.rows}
    outputs: list[Path] = []
    for path in target.glob("*.json"):
        # A tool's output begins with the tool's name. A hidden file, such as the
        # `._hadolint.json` that macOS can leave beside a copied one, is no output.
        if path.name.startswith("."):
            continue
        # JMo's own scan-phase instrumentation, written by write_scan_timings
        # into the same directory as the tool outputs. It is not a tool result,
        # so no adapter exists for it and the registry lookup in the reader
        # warned about it on *every* report run (#784). A warning that always
        # fires teaches the reader to skip the whole class -- and "no adapter
        # plugin found" is precisely the message that matters when a real
        # adapter goes missing.
        #
        # Compared against the constant rather than the literal string so
        # renaming the artifact cannot quietly resurrect the warning.
        if path.name == SCAN_TIMINGS_FILENAME:
            continue
        if rows is not None:
            tool = tool_of_output(path)
            row = rows.get(tool)
            if row is None:
                warn(
                    "%s/%s is not reported: this scan did not run %s (it has no "
                    "row in %s), so the file is an earlier scan's",
                    target.name,
                    path.name,
                    tool,
                    SCAN_TIMINGS_FILENAME,
                )
                continue
            if row.state is not State.RAN and row.kept_findings is None:
                if row.state is State.FAILED:
                    warn(
                        "%s/%s is not reported: %s's row is %s and no run of it "
                        "worked, so what it wrote is partial",
                        target.name,
                        path.name,
                        tool,
                        row.label,
                    )
                continue
        outputs.append(path)
    return outputs


def _unread_entry(path: Path, reason: str) -> dict[str, str]:
    """One output in the `unread` list of `gather_results`."""
    target = path.parent
    return {
        "target": as_utf8(target.name),
        "target_type": _TARGET_TYPES[target.parent.name],
        "tool": as_utf8(tool_of_output(path)),
        "file": as_utf8(path.name),
        "reason": reason,
    }


def gather_results(
    results_dir: Path,
    *,
    similarity_threshold: float | None = None,
    leave_out: Collection[str] = (),
    unread: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Every finding in the outputs this scan's tools wrote.

    ``similarity_threshold`` is how alike the findings of two tools must be to
    match by similarity. `jmo report` hands in its configuration's, which has
    JMO_DEDUP_THRESHOLD over jmo.yml over 0.65, and the variable is then not
    read here. Without one, it is the variable or 0.65, and never jmo.yml.

    ``leave_out`` names target folders to pass over, as
    :func:`folders_of_earlier_scans` does, with one warning for each. Their
    outputs are not read, and the secrets are taken out of them all the same.

    ``unread``, if given, is filled with the outputs that the report lacks, one
    entry for each file, sorted by type, target and file. ``reason`` is ``no
    adapter`` for one that no adapter reads, and ``could not be read`` for one that
    its adapter could not load, or not whole: what was read of it is in the findings.
    A file that is left out is not among them. ``target`` is the results folder's
    name, as in a finding.

    Raises OSError when a results folder, or a target's folder in it, cannot be
    checked. Python 3.14's `is_dir()` and `exists()` return False there, which
    left every target out: `jmo report --fail-on HIGH` wrote 0 findings and
    exited 0 (#1747).
    """
    findings: list[dict[str, Any]] = []

    # Get lazy-loading registry and loader for tool name normalization
    registry = get_plugin_registry()
    loader = get_plugin_loader()

    # Each load job, and the results folder and the file it reads: the pairing keeps
    # two targets' records apart (#1323), and every finding names its target (#1309).
    jobs: dict[
        Future[tuple[list[dict[str, Any]], list[str]]], tuple[str, str, Path]
    ] = {}
    target_of: dict[int, str] = {}
    max_workers = 8
    try:
        # Allow override via env, else default to min(8, cpu_count or 4)
        env_thr = os.getenv("JMO_THREADS")
        if env_thr:
            max_workers = max(1, int(env_thr))
        else:
            cpu = os.cpu_count() or 4
            max_workers = min(8, max(2, cpu))
    except ValueError as e:
        # Invalid JMO_THREADS value (e.g., non-numeric string)
        logger.debug(f"Invalid JMO_THREADS value, using default workers: {e}")
        max_workers = 8
    except (OSError, RuntimeError) as e:
        # Environment or CPU inspection failed (cpu_count() can raise RuntimeError)
        logger.debug(f"Failed to determine CPU count, using default workers: {e}")
        max_workers = 8

    profiling = os.getenv("JMO_PROFILE") == "1"
    if profiling:
        try:
            PROFILE_TIMINGS["meta"]["max_workers"] = max_workers
        except (KeyError, TypeError) as e:
            # Profiling metadata update is best-effort; PROFILE_TIMINGS may be modified
            logger.debug(f"Failed to update profiling metadata: {e}")

    # Scan all target type directories: repos, images, IaC, web, gitlab, k8s
    target_dirs = _target_dirs(results_dir)

    # A redaction stopped part-way left its folder's key (#1593): finish it
    # before the adapters read, or this report would read one file's stand-in
    # beside the other's secret, and the two findings would not pair.
    redact_secret_outputs(
        path
        for target_dir in target_dirs
        if probe_is_dir(target_dir)
        for target in sorted(p for p in target_dir.iterdir() if probe_is_dir(p))
        if has_unfinished_pass(target)
        for path in sorted(target.glob("*.json"))
    )

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        for target_dir in target_dirs:
            if not probe_exists(target_dir):
                continue

            for target in sorted(p for p in target_dir.iterdir() if probe_is_dir(p)):
                target_folder = f"{target_dir.name}/{target.name}"
                if target_folder in leave_out:
                    logger.warning(
                        "%s/%s is not reported: this scan did not write this folder, "
                        "so its outputs are an earlier scan's; jmo report %s reports "
                        "every folder, and a folder you no longer need can be deleted",
                        results_dir,
                        as_one_line(target_folder),
                        results_dir,
                    )
                    continue
                # Discover the tool outputs this scan produced, through the
                # plugin registry
                for tool_output in _outputs_of_this_scan(target, logger.warning):
                    # e.g. "trivy", "osv-scanner"; "trufflehog" for
                    # trufflehog.git.json as well
                    tool_name = tool_of_output(tool_output)

                    # Hyphenated tool names map to underscored adapters
                    adapter_name = loader._tool_to_adapter_name(tool_name)

                    # Get plugin for this tool
                    plugin_class = registry.get(adapter_name)
                    if plugin_class is None:
                        # A directory has such a name too, and nothing is missing
                        # then. `os.path.isdir` never raises: what the system does
                        # not tell of counts as a file, and no gate passes on it.
                        is_file = not os.path.isdir(tool_output)
                        logger.warning(
                            "No adapter plugin found for: %s (%s)%s",
                            as_one_line(tool_name),
                            as_one_line(str(tool_output)),
                            ", so what it holds is MISSING from this report"
                            if is_file
                            else "",
                        )
                        if unread is not None and is_file:
                            unread.append(_unread_entry(tool_output, "no adapter"))
                        continue

                    # Submit job to load findings using plugin
                    future = ex.submit(
                        _load_output, plugin_class, tool_output, profiling
                    )
                    jobs[future] = (target_dir.name, target.name, tool_output)
        for fut in as_completed(jobs):
            folder, name, path = jobs[fut]
            try:
                loaded, not_read = fut.result()
                for finding in loaded:
                    target_of[id(finding)] = f"{folder}/{name}"
                    # From where `jmo scan` put the output, never from the
                    # adapter or from `scan-timings.json`, which is optional.
                    finding["target"] = {"type": _TARGET_TYPES[folder], "name": name}
                findings.extend(loaded)
            except (
                Exception
            ) as e:  # Acceptable: a broken future must not abort aggregation
                # `_safe_load_plugin` already catches AdapterParseException,
                # FileNotFoundError, OSError and bare Exception, returning `[]`
                # for each -- so this loop used to carry per-type handlers that
                # could never run. Worse, the dead `AdapterParseException` one
                # held the *better* message (it unpacked `.tool`/`.path`/
                # `.reason` where the live one printed only `e`), so the good
                # diagnostic was the unreachable one. Same shape as #808 and the
                # dead `_iter_*` helpers: two copies, and the fix lived in the
                # one nothing calls.
                #
                # They are removed rather than kept "just in case": an except
                # clause that cannot fire is a claim about behaviour that is not
                # true. This generic one stays as a genuine backstop, because a
                # future can fail for reasons unrelated to its callable.
                logger.error(
                    "Unexpected error loading findings from %s: %s",
                    as_one_line(str(path)),
                    e,
                    exc_info=True,
                )
                not_read = [f"the load job failed: {e}"]
            # Once for each file, however many notes it has. A directory is no output.
            if not_read and unread is not None and not os.path.isdir(path):
                unread.append(_unread_entry(path, "could not be read"))
        if unread is not None:
            unread.sort(key=itemgetter("target_type", "target", "file"))

    # Every output has been read: take the secrets out of the secret scanners'
    # raw outputs, an earlier scan's withheld ones included (#1329). Each secret
    # gets a stand-in of its own, so a later report pairs as this one did.
    redact_secret_outputs(
        path
        for target_dir in target_dirs
        if probe_is_dir(target_dir)
        for target in sorted(p for p in target_dir.iterdir() if probe_is_dir(p))
        for path in sorted(target.glob("*.json"))
    )

    # Normalize `location.path` to one repo-relative POSIX spelling **before**
    # dedup (#861). Order matters: dedup keys on `id`, and `id` is derived from
    # the path, so two spellings of one location are two ids and survive dedup
    # as separate findings. Measured on a real scan, `python/vulnerable_app.py`
    # arrived under both `C:\...\repos\fixturecopy\python\vulnerable_app.py`
    # (bandit) and `python\vulnerable_app.py` (horusec).
    paths_changed, ids_rekeyed = _normalize_paths_and_ids(
        findings, scan_roots(results_dir), target_of
    )
    if paths_changed:
        logger.info(
            "Normalized %d finding path(s) to repo-relative POSIX form "
            "(%d finding id(s) re-keyed)",
            paths_changed,
            ids_rekeyed,
        )

    # Scope every id to its target (#1309), once the paths are normalised: the
    # re-keying above recognises an id by recomputing it from the adapter's own
    # inputs, so it has to see the adapter's id. Before dedup, which keys on
    # `id`, so the same finding in two targets is two findings.
    _scope_ids_to_targets(findings)

    # After the paths are normalised, since a tree record's absolute path and
    # a history record's relative one must compare equal; before dedup, which
    # would otherwise keep whichever of a secret's records a thread finished
    # first.
    paired = len(findings)
    findings = pair_history_with_tree(findings, target_of)
    if paired != len(findings):
        logger.info(
            "Folded %d git-history record(s) into the findings for the same secret",
            paired - len(findings),
        )

    # Dedupe by id (fingerprint) - memory-efficient approach
    # Uses set for fingerprints (tiny strings) instead of dict storing full findings
    # This avoids double memory storage (dict + list copy)
    deduped = deduplicate_findings_memory_efficient(findings)

    # After the ids are final, since an id hashes the message; before the priority
    # and the merging of several tools' findings, which read the severity. Not
    # best-effort like the stages below: a failure must not leave malware at MEDIUM.
    _rate_malicious_packages(deduped)

    # The three enrichment stages below are best-effort by design: a failure must
    # not block the report. But each catches every exception around a call that
    # enriches the WHOLE list, so a single failure costs every finding its
    # enrichment -- and at DEBUG that is invisible, because `configure_scan_logging`
    # sets the `scripts` logger to WARNING for a normal run.
    #
    # Measured on a real 244-finding scan: a corrupt `~/.jmo/cache/epss_scores.db`
    # -- an ordinary on-disk file, not a network outage -- took priority
    # enrichment from 244/244 to 0/244 while emitting one DEBUG record and
    # nothing at WARNING or above. The report is written, is the expected length,
    # and silently has no EPSS/KEV data at all. Same shape as #823/#836: the
    # failure is not the problem, the silence is.
    #
    # These report at WARNING and name what was lost. They cannot become the
    # always-fires warning #784 was about, because they fire only on an actual
    # exception -- a healthy run raises none.

    # Enrich Trivy findings with Syft SBOM context when available
    try:
        _enrich_trivy_with_syft(deduped)
    except (
        Exception
    ) as e:  # Acceptable: enrichment is best-effort — must not block report generation
        logger.warning(
            "Trivy/Syft SBOM enrichment failed, so no finding in this report "
            "carries SBOM package context (%d findings affected): %s: %s",
            len(deduped),
            type(e).__name__,
            e,
        )

    # Lift each tool's own CWE into `risk.cwe` BEFORE compliance enrichment
    # (#845). Order is the whole point: `enrich_finding_with_compliance` reads
    # CWEs from `risk.cwe` and nowhere else, so a CWE that arrives after this
    # call reaches no framework. Measured before the fix -- bandit reported a
    # CWE on 17 of 17 findings and 0 reached the mapper, and `cweTop25_2024`
    # was populated on 0 findings in the whole corpus.
    filled = backfill_risk_cwe(deduped)
    if filled:
        logger.info("Lifted a tool-reported CWE into risk.cwe on %d finding(s)", filled)

    # Enrich all findings with compliance framework mappings (v1.2.0)
    try:
        deduped = enrich_findings_with_compliance(deduped)
    except (
        Exception
    ) as e:  # Acceptable: enrichment is best-effort — must not block report generation
        # `deduped` is deliberately left bound to the un-enriched list: the
        # assignment never happens, so the findings themselves survive intact.
        detail = (
            f"mapping data not found: {e.filename}"
            if isinstance(e, FileNotFoundError)
            else f"{type(e).__name__}: {e}"
        )
        logger.warning(
            "Compliance enrichment failed, so no finding in this report carries "
            "OWASP/CWE/CIS/NIST/PCI/MITRE mappings and the compliance reports "
            "will be empty (%d findings affected): %s",
            len(deduped),
            detail,
        )

    # Enrich findings with priority scores (v0.9.0 Feature #5: EPSS/KEV)
    try:
        _enrich_with_priority(deduped)
    except (
        Exception
    ) as e:  # Acceptable: enrichment is best-effort — EPSS/KEV API failures non-fatal
        logger.warning(
            "Priority enrichment failed, so no finding in this report carries an "
            "EPSS score, KEV status or priority ranking (%d findings affected). "
            "Check ~/.jmo/cache for an unreadable epss_scores.db or kev_catalog.json: %s: %s",
            len(deduped),
            type(e).__name__,
            e,
        )

    # Cross-tool deduplication clustering (v1.0.0 Feature #4 - Phase 2)
    if similarity_threshold is None:
        similarity_threshold = dedup_threshold_from_env()
    try:
        deduped = _cluster_cross_tool_duplicates(
            deduped, similarity_threshold=similarity_threshold
        )
    except Exception as e:  # Acceptable: dedup clustering is best-effort — continue with unfiltered results
        logger.warning(
            f"Cross-tool clustering failed, continuing with Phase 1 deduplication: {e}"
        )

    return deduped


def _rate_malicious_packages(findings: list[dict[str, Any]]) -> None:
    """Make each finding that names a known malicious package CRITICAL, and say
    in its message and its remediation what that means (#1984).

    Whatever the scanner made of it: osv-scanner writes such a result as a
    `warning` with no score, which is MEDIUM, and `--fail-on HIGH` passed. Its
    message calls the package vulnerable and its help text advises an upgrade.
    `cvss` and `raw` keep what the scanner gave.

    Args:
        findings: Findings whose ids are final (modified in-place)
    """
    for finding in findings:
        malware_id = malicious_package_id(finding)
        if malware_id is None:
            continue
        finding["severity"] = Severity.CRITICAL.value

        package = package_of(finding.get("dependency"))
        # Every id stays in the message: the priority step reads CVE ids there.
        others = [f"'{i}'" for i in named_advisories(finding) if i != malware_id]
        message = (
            (f"Package '{package}'" if package else "A package")
            + f" is known malware: '{malware_id}'"
            + (f" (also known as {', '.join(others)})" if others else "")
            + ". Remove the package, and replace every secret held on any machine "
            "where it was installed."
        )
        said = finding.get("message")
        if not package and isinstance(said, str) and said:
            message += f" The scanner says: {said}"
        finding["message"] = message

        remediation = finding.get("remediation")
        finding["remediation"] = _MALWARE_ADVICE
        if isinstance(remediation, str) and remediation.strip():
            finding["remediation"] += f"\n\nWhat the scanner says:\n\n{remediation}"


def _load_output(
    plugin_class, path: Path, profiling: bool
) -> tuple[list[dict[str, Any]], list[str]]:
    """The findings in one tool output, and a note for each thing that could not be
    read in it, none when all of it was."""
    with collect_not_read() as not_read:
        return _safe_load_plugin(plugin_class, path, profiling), not_read


def _safe_load_plugin(
    plugin_class, path: Path, profiling: bool = False
) -> list[dict[str, Any]]:
    """Load findings using plugin architecture (v0.9.0+).

    A file that cannot be loaded gives none. That is logged, and noted for
    `_load_output`.

    Args:
        plugin_class: AdapterPlugin class (not instance)
        path: Path to tool output file
        profiling: Whether to record timing data

    Returns:
        List of finding dictionaries
    """
    try:
        adapter = plugin_class()  # Instantiate plugin
        tool_name = adapter.metadata.name

        if profiling:
            t0 = time.perf_counter()
            findings = adapter.parse(path)
            dt = time.perf_counter() - t0
            try:
                PROFILE_TIMINGS["jobs"].append(
                    {
                        "tool": tool_name,
                        "path": str(path),
                        "seconds": round(dt, 6),
                        "count": len(findings) if isinstance(findings, list) else 0,
                    }
                )
            except (KeyError, TypeError, AttributeError) as e:
                logger.debug(f"Failed to record profiling timing: {e}")
            # Convert Finding objects to dicts
            return [f.to_dict() for f in findings]
        else:
            findings = adapter.parse(path)
            # Convert Finding objects to dicts
            return [f.to_dict() for f in findings]

    except FileNotFoundError as e:
        logger.warning("Tool output not found: %s", as_one_line(str(path)))
        note_not_read(f"the file does not exist: {e}")
        return []
    except AdapterParseException as e:
        # WARNING, not DEBUG. `configure_scan_logging` sets the `scripts` logger
        # to WARNING by default, so at DEBUG this was invisible in every normal
        # run -- and what it hides is a tool that ran, exited acceptably and
        # wrote a file JMo cannot read. Its findings are absent from the report
        # while the scan reports success, which is the #769 / `zero-secrets`
        # class all over again.
        #
        # Measured on #822: a `per_tool` flag making trivy emit a table instead
        # of JSON took a target from 2 findings to 0, with rc=0 and not one line
        # on any stream. Flag collision is only one cause -- a tool changing its
        # output schema between versions does the same thing -- so this is the
        # guard for the whole class rather than for that one bug.
        #
        # Message carries tool, path and reason: `AdapterParseException` already
        # separates them, and "which tool lost its findings" is the first thing
        # a reader needs.
        logger.warning(
            "%s produced output that could not be parsed, so its findings are "
            "MISSING from this report: %s (%s)",
            e.tool,
            e.path,
            e.reason,
        )
        note_not_read(f"the adapter could not parse it: {e.reason}")
        return []
    except (OSError, PermissionError) as e:
        logger.warning("Failed to read tool output %s: %s", as_one_line(str(path)), e)
        note_not_read(f"the file could not be opened: {e}")
        return []
    except (
        Exception
    ) as e:  # Acceptable: file scanning safety — skip unreadable tool outputs
        logger.error(f"Unexpected error loading {path}: {e}", exc_info=True)
        note_not_read(f"the adapter raised {type(e).__name__}: {e}")
        return []


def _build_syft_indexes(
    findings: list[dict[str, Any]],
) -> tuple[dict[str, list[dict[str, str]]], dict[str, list[dict[str, str]]]]:
    """Build indexes of Syft packages by file path and lowercase package name.

    Args:
        findings: All findings from all tools (of one target: the indexes have
            no target in them, and `_enrich_trivy_with_syft` builds one set per
            target)

    Returns:
        Tuple of (by_path, by_name) indexes where:
        - by_path: Dict mapping file paths to list of package dicts
        - by_name: Dict mapping lowercase package names to list of package dicts
    """
    by_path: dict[str, list[dict[str, str]]] = {}
    by_name: dict[str, list[dict[str, str]]] = {}

    for f in findings:
        if not isinstance(f, dict):
            continue
        tool_info = f.get("tool") or {}
        tool = tool_info.get("name") if isinstance(tool_info, dict) else None
        tags = f.get("tags") or []

        if tool == "syft" and ("package" in tags or "sbom" in tags):
            raw = f.get("raw") or {}
            if not isinstance(raw, dict):
                raw = {}
            name = str(raw.get("name") or f.get("title") or "").strip()
            version = str(raw.get("version") or "").strip()
            loc = f.get("location") or {}
            path = str(loc.get("path") if isinstance(loc, dict) else "" or "")

            if path:
                by_path.setdefault(path, []).append(
                    {"name": name, "version": version, "path": path}
                )
            if name:
                by_name.setdefault(name.lower(), []).append(
                    {"name": name, "version": version, "path": path}
                )

    return by_path, by_name


def _find_sbom_match(
    trivy_finding: dict[str, Any],
    by_path: dict[str, list[dict[str, str]]],
    by_name: dict[str, list[dict[str, str]]],
) -> dict[str, str] | None:
    """Find matching SBOM package for a Trivy finding.

    The indexes are one target's (see `_enrich_trivy_with_syft`). The rule:

    - A finding that names its package (`raw.PkgName`) matches the package of
      that name at its path (`location.path`, or `raw.PkgPath`), else the first
      package of that name anywhere in the target. A path alone does not say
      which package a finding is of: a lockfile lists every package of a project
      at one path (#1408). Names compare without case, and trivy's Maven
      `group:artifact` also matches syft's bare artifactId (syft keeps the group
      in the package URL only). The by-name lookup is NOT widened that way: a
      bare artifactId alone names no group.
    - Among several candidates of that name, the one whose version equals the
      finding's `raw.InstalledVersion` wins (compared as text); with no such
      version, or none named, the first. The candidates are those at the path
      (npm lists a nested copy of a package beside the top-level one in one
      lockfile) or, failing a path match, those anywhere in the target (the
      package in two lockfiles). The version never overrides the path: a
      package of that name at the finding's path is taken even when the
      finding's version is listed elsewhere.
    - A finding with no package name matches by path only when exactly one
      package is at that path. With several, any pick is a guess.

    Args:
        trivy_finding: Trivy finding dict
        by_path: Index of packages by file path
        by_name: Index of packages by lowercase name

    Returns:
        Best matching package dict, or None if no match found
    """
    loc = trivy_finding.get("location") or {}
    loc_path = str(loc.get("path") if isinstance(loc, dict) else "" or "")
    raw = trivy_finding.get("raw") or {}
    if not isinstance(raw, dict):
        raw = {}
    pkg_name = str(raw.get("PkgName") or "").strip().lower()
    pkg_path = str(raw.get("PkgPath") or "").strip()
    installed = str(raw.get("InstalledVersion") or "").strip()

    def of_installed_version(candidates: list[dict[str, str]]) -> dict[str, str]:
        """The candidate at the version trivy found, else the first."""
        return next(
            (p for p in candidates if installed and p["version"] == installed),
            candidates[0],
        )

    # `dict.fromkeys`: a finding whose location is its PkgPath asks once.
    at_path = [
        p for path in dict.fromkeys((loc_path, pkg_path)) for p in by_path.get(path, [])
    ]
    if not pkg_name:
        return at_path[0] if len(at_path) == 1 else None

    names = {pkg_name, pkg_name.rsplit(":", 1)[-1]}
    at_path = [p for p in at_path if p["name"].lower() in names]
    if at_path:
        return of_installed_version(at_path)

    named = by_name.get(pkg_name, [])
    return of_installed_version(named) if named else None


def _attach_sbom_context(finding: dict[str, Any], match: dict[str, str]) -> None:
    """Attach SBOM context and package tag to a finding.

    Args:
        finding: Finding dict to enrich (modified in-place)
        match: Matched package dict with name, version, path
    """
    # Attach context
    ctx = finding.setdefault("context", {})
    ctx["sbom"] = {k: v for k, v in match.items() if v}

    # Add package tag
    tags = finding.setdefault("tags", [])
    tag_val = (
        "pkg:"
        + match["name"]
        + ("@" + match["version"] if match.get("version") else "")
    )
    if tag_val not in tags:
        tags.append(tag_val)


def _enrich_trivy_with_syft(findings: list[dict[str, Any]]) -> None:
    """Best-effort enrichment: attach SBOM package context from Syft to Trivy findings.

    Strategy:
    - Group the findings by target: a package belongs to the image or repository
      syft catalogued, and a Trivy finding takes a package from its own target's
      SBOM only. Two images hold an openssl at one path in the apk database, and
      nothing but the target says whose is whose (#1408). Findings that carry no
      `target` are one group of their own.
    - Within a target, build indexes of Syft packages by file path and by
      lowercase package name.
    - For each Trivy finding, try to match by location.path and/or raw.PkgName/PkgPath.
    - When matched, attach context.sbom = {name, version, path} and add a tag 'pkg:name@version'.
    """
    by_target: dict[tuple[Any, Any] | None, list[dict[str, Any]]] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        target = f.get("target")
        key = (
            (target.get("type"), target.get("name"))
            if isinstance(target, dict)
            else None
        )
        by_target.setdefault(key, []).append(f)

    for group in by_target.values():
        by_path, by_name = _build_syft_indexes(group)

        # Enrich Trivy findings
        for f in group:
            tool_info = f.get("tool") or {}
            tool = tool_info.get("name") if isinstance(tool_info, dict) else None
            if tool != "trivy":
                continue

            match = _find_sbom_match(f, by_path, by_name)
            if match:
                _attach_sbom_context(f, match)


def _enrich_with_priority(findings: list[dict[str, Any]]) -> None:
    """Enrich findings with priority scores using EPSS and CISA KEV data.

    Adds a 'priority' field to each finding containing:
    - priority: float (0-100 score)
    - epss: float (0.0-1.0 exploit probability) if available
    - epss_percentile: float (0.0-1.0) if available
    - is_kev: bool (whether CVE is in CISA KEV catalog)
    - kev_due_date: str (remediation deadline for federal agencies) if applicable
    - components: dict (breakdown of score components for transparency)

    Args:
        findings: List of findings to enrich (modified in-place)
    """
    if not findings:
        return

    # Initialize priority calculator
    calculator = PriorityCalculator()

    # Calculate priorities in bulk for better performance
    priority_scores = calculator.calculate_priorities_bulk(findings)

    # Attach priority data to findings
    for finding in findings:
        finding_id = finding.get("id")
        if finding_id and finding_id in priority_scores:
            priority_score = priority_scores[finding_id]

            # Convert PriorityScore dataclass to dict for JSON serialization
            finding["priority"] = {
                "priority": priority_score.priority,
                "epss": priority_score.epss,
                "epss_percentile": priority_score.epss_percentile,
                "is_kev": priority_score.is_kev,
                "kev_due_date": priority_score.kev_due_date,
                "components": priority_score.components,
            }


def _cluster_cross_tool_duplicates(
    findings: list[dict[str, Any]],
    similarity_threshold: float = 0.65,
) -> list[dict[str, Any]]:
    """Apply cross-tool deduplication clustering (Phase 2).

    Groups similar findings from different tools into consensus findings with
    detected_by arrays. Uses multi-dimensional similarity matching on:
    - Location (path + line numbers): 50% weight
    - Message content (fuzzy text matching): 25% weight
    - Metadata (CWE, CVE, rule IDs): 25% weight

    Args:
        findings: List of deduplicated findings from Phase 1 (fingerprint-based)
        similarity_threshold: Minimum similarity score (0.5-1.0) for clustering.
            Under `jmo report` it is JMO_DEDUP_THRESHOLD, else jmo.yml's
            deduplication.similarity_threshold, else 0.65 (`gather_results`)

    Returns:
        List of consensus findings with cross-tool duplicates clustered
    """
    # Skip clustering if too few findings
    if len(findings) < 2:
        logger.debug("Skipping cross-tool clustering (< 2 findings)")
        return findings

    from scripts.core.dedup_enhanced import FindingClusterer

    logger.info(f"Clustering {len(findings)} findings for cross-tool duplicates...")

    # Progress callback for user feedback
    def progress(current: int, total: int, message: str):
        if current % 50 == 0 or current == total:
            logger.info(message)

    # Create clusterer with configurable threshold and location-first weights
    # Updated weights: location=0.50, message=0.25, metadata=0.25
    # Lower threshold (0.65 vs 0.75) enables better cross-tool clustering
    # Rule equivalence mapping in metadata_similarity prevents false positives
    # Example: Trivy "DS-0001" + Hadolint "DL3006" on same line → clustered
    logger.debug(f"Using similarity threshold: {similarity_threshold}")
    clusterer = FindingClusterer(similarity_threshold=similarity_threshold)

    # Run clustering algorithm
    clusters = clusterer.cluster(findings, progress_callback=progress)

    # Convert clusters to consensus findings
    consensus_findings = []
    for cluster in clusters:
        if len(cluster.findings) > 1:
            # Multiple findings in cluster -> create consensus
            consensus_findings.append(cluster.to_consensus_finding())
        else:
            # Single finding -> keep as-is
            consensus_findings.append(cluster.representative)

    # Log reduction statistics
    reduction_count = len(findings) - len(consensus_findings)
    reduction_pct = (reduction_count / len(findings) * 100) if len(findings) > 0 else 0
    logger.info(
        f"Cross-tool clustering complete: {len(findings)} → {len(consensus_findings)} findings "
        f"({reduction_count} duplicates removed, {reduction_pct:.1f}% reduction)"
    )

    return consensus_findings


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "results_dir", help="Directory with tool outputs (individual-repos/*)"
    )
    ap.add_argument(
        "--out",
        default=None,
        help="Output directory (default: <results_dir>/summaries)",
    )
    args = ap.parse_args()

    refusal = home_folder_refusal()
    if refusal:
        print(refusal, file=sys.stderr)
        return 2
    settle_search_paths()

    results_dir = Path(args.results_dir).resolve()
    out_dir = Path(args.out) if args.out else results_dir / "summaries"
    out_dir.mkdir(parents=True, exist_ok=True)

    findings = gather_results(results_dir)
    write_json(findings, out_dir / "findings.json")
    write_markdown(findings, out_dir / "SUMMARY.md")

    print(f"Wrote {len(findings)} findings to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
