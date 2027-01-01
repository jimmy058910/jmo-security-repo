#!/usr/bin/env python3
"""
Common utilities for JMo Security adapters.

This module provides standardized JSON loading functions that replace
duplicated boilerplate across all adapter modules. Using these utilities
ensures consistent error handling and logging behavior.

v1.0.0: Initial implementation
- safe_load_json_file: Load regular JSON files
- safe_load_ndjson_file: Load newline-delimited JSON files
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Collection, Iterable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, cast

logger = logging.getLogger(__name__)

# A `location.path` that is not a filesystem path at all. Measured in #861:
# `location.path` is polymorphic across the adapters, and a URL must survive
# normalization untouched --
#
#   zap    -> a full URL (`uri.split("?")[0]`, zap_adapter.py:110)
#   others -> a filesystem path, in four different spellings
#
# Only the last shape is what #861 is about. Rewriting a URL's separators
# would corrupt data that was already correct, so the normalizer refuses
# anything carrying a URL scheme.
_URL_SCHEME_SEPARATOR = "://"

# Where the loaders below note what they could not read. An adapter hands back only
# findings, so the report opens a list around each one that it runs. A `ContextVar`,
# because the report runs them in several threads.
_not_read: ContextVar[list[str] | None] = ContextVar("_not_read", default=None)


@contextmanager
def collect_not_read() -> Iterator[list[str]]:
    """Open a new list for :func:`note_not_read`, and yield it."""
    notes: list[str] = []
    token = _not_read.set(notes)
    try:
        yield notes
    finally:
        _not_read.reset(token)


def note_not_read(reason: str) -> None:
    """Note that a tool output, or a part of it, could not be read. The text is for
    a debugger. Without an open list this does nothing."""
    notes = _not_read.get()
    if notes is not None:
        notes.append(reason)


def wrong_form(path: str | Path, expected: str) -> None:
    """Log and note that a tool output is JSON, but not of the form that its adapter
    reads, which ``expected`` names. An adapter calls this at most once for a file,
    however many entries are wrong, and not when the loader gave it nothing or a bare
    value: the loader has then logged and noted that."""
    logger.warning(
        "%s is JSON, but not of the form JMo reads (expected %s) - any findings it "
        "should have carried are MISSING from this report",
        Path(path),
        expected,
    )
    note_not_read(f"not of the form JMo reads: expected {expected}")


def is_list_of_objects(value: Any, key: str | None = None) -> bool:
    """Whether a parsed value is a list that holds only objects, each of them with a
    value that is not empty under ``key``, if one is given. An empty list is one."""
    return isinstance(value, list) and all(
        isinstance(entry, dict) and (key is None or bool(entry.get(key)))
        for entry in value
    )


def pinned_version(tool: str) -> str | None:
    """The version versions.yaml pins for `tool`, or None.

    For a tool whose output does not say its own version (trufflehog), and as
    the SARIF bindings' first choice (gitleaks 8.30.1 reports `semanticVersion:
    v8.0.0`). Shared, since a finding that says `unknown` names nothing to
    re-run or upgrade (#1333).
    """
    # Local: the registry loads versions.yaml, which no adapter needs to import.
    from scripts.core.tool_registry import ToolRegistry

    try:
        info = ToolRegistry().get_tool(tool)
    except Exception:  # Acceptable: version detection fallback, registry may not load
        return None
    return info.version if info and info.version else None


def safe_load_json_file(
    path: str | Path,
    default: Any = None,
    log_errors: bool = True,
) -> dict[str, Any] | list[Any] | None:
    """Safely load and parse a JSON file with consistent error handling.

    This function replaces the duplicated 7-line JSON loading pattern
    found across all adapters. It handles:
    - Missing files
    - Empty files
    - Invalid JSON
    - Encoding issues (uses utf-8 with errors='ignore')

    Each of these but the last is noted for the report (:func:`note_not_read`), on
    which no gate then passes, and so is a value that is no object or array.

    Args:
        path: Path to the JSON file to load.
        default: Value to return if loading fails. Defaults to None.
        log_errors: If True, report load failures. Defaults to True. Pass
            False from **speculative** callers -- ones probing a format they
            expect might not match -- so a successful probe of the other
            format does not emit a warning on every healthy run. Nothing is
            noted for the report then either.

    Returns:
        Parsed JSON data (dict or list), or the default value if loading fails.

    Examples:
        >>> data = safe_load_json_file("results/tool.json", default={})
        >>> results = data.get("results", [])

        >>> data = safe_load_json_file("missing.json", default=None)
        >>> if data is None:
        ...     return []
    """
    p = Path(path)

    result_type = dict[str, Any] | list[Any] | None

    if not p.exists():
        if log_errors:
            logger.warning("JSON file does not exist: %s", p)
            note_not_read("the file does not exist")
        return cast(result_type, default)

    try:
        raw = p.read_text(encoding="utf-8-sig", errors="ignore").strip()
    except OSError as e:
        if log_errors:
            logger.warning("Failed to read JSON file %s: %s", p, e)
            note_not_read(f"the file could not be opened: {e}")
        return cast(result_type, default)

    if not raw:
        if log_errors:
            # Each tool read through here is asked for one JSON document, which it
            # writes also when it finds nothing.
            logger.warning(
                "JSON file is empty: %s - any findings it should have carried are "
                "MISSING from this report",
                p,
            )
            note_not_read("the file is empty")
        return cast(result_type, default)

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as e:
        if log_errors:
            # WARNING, matching the "missing" and "empty" branches above. This
            # function was inconsistent with itself: a file that is absent or
            # empty warned, while a file that is *present and unreadable*
            # whispered at DEBUG -- and `configure_scan_logging` sets the
            # `scripts` logger to WARNING, so that branch was invisible in every
            # normal run.
            #
            # Malformed is the most alarming of the three: the tool ran, exited
            # acceptably and wrote something JMo cannot read, so its findings are
            # absent from the report while the scan reports success. Measured on
            # #822: a `per_tool` flag making trivy emit a table instead of JSON
            # took a target from 2 findings to 0, rc=0, nothing on any stream.
            #
            # This is the layer that matters, because **no adapter raises
            # `AdapterParseException`** (none did when this was written) -- they
            # all route through here and turn "unparseable" into "empty". One
            # shared helper, so one fix covers every adapter that uses it.
            #
            # Speculative callers -- ones that probe a format and expect to fail
            # -- must pass `log_errors=False`.
            logger.warning(
                "Could not parse %s as JSON (%s at position %d) - any findings "
                "it contained are MISSING from this report",
                p,
                e.msg,
                e.pos,
            )
            note_not_read(f"not JSON: {e}")
        return cast(result_type, default)

    # Parsed, but not into a structure any tool legitimately emits. `null`, a
    # bare string and a bare number all decode cleanly, so the branch above
    # cannot see them -- yet every adapter then fails its `isinstance(data,
    # dict)` guard and returns `[]`, which is indistinguishable from "the tool
    # found nothing". Measured in the chunk-5 sweep: `null`, `"a string"` and
    # `[]`-shaped junk produced 0 findings and **0 log records at any level**
    # across every adapter.
    #
    # `{}` and `[]` are deliberately NOT flagged here: for some tools they say
    # "no findings", which is the single most common healthy outcome. The adapter
    # knows which form its tool writes, so it decides, and reports any other
    # through `wrong_form`.
    #
    # The value is still returned rather than replaced with `default`: every
    # adapter already rejects it. The note is what keeps a gate from passing.
    if not isinstance(parsed, (dict, list)):
        if log_errors:
            logger.warning(
                "%s parsed as JSON but contained %s, not an object or array - "
                "no tool emits this, so any findings it should have carried "
                "are MISSING from this report",
                p,
                type(parsed).__name__,
            )
            note_not_read(f"the file holds only a {type(parsed).__name__}")

    return cast(result_type, parsed)


def safe_load_ndjson_file(
    path: str | Path,
    log_errors: bool = True,
) -> Iterator[dict[str, Any]]:
    """Safely load and parse a newline-delimited JSON (NDJSON) file.

    This function handles multiple JSON formats:
    1. Standard NDJSON (one JSON object per line)
    2. Regular JSON array (tries full parse first)
    3. Mixed content (skips malformed lines)

    The function yields dictionaries one at a time, making it memory-efficient
    for large files.

    Failure reporting matches `safe_load_json_file`: a missing, unreadable or
    empty file is a WARNING, and so is losing lines to malformed JSON. This
    function used to log **every** one of those at DEBUG while its sibling
    warned -- and `configure_scan_logging` sets the `scripts` logger to
    WARNING, so for the NDJSON adapters (`nuclei` and `trufflehog` among them)
    every failure mode was invisible in a normal run. That is the same
    inconsistency #830 fixed inside `safe_load_json_file`, which reached only
    the adapters using it.

    The line-loss case is the worst of them, because it is **partial**:
    measured on a 10-line trufflehog stream with 4 truncated lines, the adapter
    returned 6 verified-secret findings, dropped 4, and emitted nothing at
    WARNING or above. A total failure at least yields an empty report; this one
    yields a populated report that is quietly short.

    Each of these but the empty file is noted for the report (:func:`note_not_read`),
    on which no gate then passes. An empty file is how trufflehog and nuclei say that
    they found nothing: they write one object for each finding. A line that holds a
    value which is no object or array counts as lost too, and so does a whole file.

    Args:
        path: Path to the NDJSON file to load.
        log_errors: If True, report load failures. Defaults to True. Pass
            False from **speculative** callers probing one of several possible
            formats. Only lost lines are then reported and noted.

    Yields:
        Dictionary objects from each line/item in the file.

    Examples:
        >>> for finding in safe_load_ndjson_file("results/tool.ndjson"):
        ...     process(finding)

        >>> findings = list(safe_load_ndjson_file("results/tool.json"))
    """
    p = Path(path)

    if not p.exists():
        if log_errors:
            logger.warning("NDJSON file does not exist: %s", p)
            note_not_read("the file does not exist")
        return

    try:
        raw = p.read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        if log_errors:
            logger.warning("Failed to read NDJSON file %s: %s", p, e)
            note_not_read(f"the file could not be opened: {e}")
        return

    if not raw.strip():
        if log_errors:
            logger.warning("NDJSON file is empty: %s", p)
        return

    skipped = 0
    yielded = 0

    # Try full JSON parse first (handles regular JSON arrays).
    #
    # This one stays DEBUG on purpose. A genuine multi-line NDJSON file is
    # never valid JSON, so this probe fails on every healthy trufflehog run --
    # promoting it would produce the always-fires warning #784 was about.
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        if log_errors:
            logger.debug(
                "Falling back to NDJSON line-by-line parsing for %s: %s at position %d",
                p,
                e.msg,
                e.pos,
            )
    except RecursionError:
        # Nested past the interpreter's limit, which json.loads raises as a
        # RecursionError, not a decode error. Read line by line, where the
        # line that is too deep is skipped and counted (#1594).
        pass
    else:
        # Outside the try, so a fallback never yields an item twice.
        for item in _flatten_to_dicts(data):
            yielded += 1
            yield item
        if _holds_a_bare_value(data):
            _report_lost_lines(p, 1, yielded)
        return

    # Fall back to line-by-line NDJSON parsing.
    #
    # Skipped lines are counted and reported **once**, after the loop, rather
    # than one warning per line: a corrupt 10k-line stream would otherwise emit
    # 10k records, which hides the signal exactly as thoroughly as silence did.
    # The per-line detail stays at DEBUG for anyone who needs the line numbers.
    for line_num, line in enumerate(raw.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except RecursionError:
            # Too deeply nested to parse: this line is lost, not the file (#1594).
            skipped += 1
            if log_errors:
                logger.debug(
                    "Skipping line %d in %s: nested too deeply to parse", line_num, p
                )
            continue
        except json.JSONDecodeError as e:
            skipped += 1
            if log_errors:
                logger.debug(
                    "Skipping malformed JSON at line %d in %s: %s at position %d",
                    line_num,
                    p,
                    e.msg,
                    e.pos,
                )
            continue
        for item in _flatten_to_dicts(obj):
            yielded += 1
            yield item
        if _holds_a_bare_value(obj):
            skipped += 1
            if log_errors:
                logger.debug(
                    "Line %d in %s holds a value that is no object or array",
                    line_num,
                    p,
                )

    # Reached only when the caller exhausts the generator. All four NDJSON
    # adapters iterate it to completion, so the summary always fires for them;
    # a future caller that breaks early would not see it.
    #
    # Deliberately NOT gated on `log_errors`. That flag exists for callers
    # probing whether a file is NDJSON at all, and this branch cannot fire on a
    # healthy file of either accepted shape: a valid JSON array of objects returns
    # from the full-parse above without ever entering the loop, and a valid NDJSON
    # stream reaches the loop but loses no lines. Losing lines means real data
    # was destroyed, which is never something a probe should swallow --
    # measured on prowler, whose `log_errors=False` otherwise re-hid exactly
    # the partial loss this function was changed to expose.
    if skipped:
        _report_lost_lines(p, skipped, yielded)


def _report_lost_lines(path: Path, lost: int, yielded: int) -> None:
    """Say how many lines of an NDJSON file were lost, and note it for the report."""
    logger.warning(
        "Could not parse %d line(s) of %s - any findings they contained "
        "are MISSING from this report (%d parsed successfully)",
        lost,
        path,
        yielded,
    )
    note_not_read(f"{lost} line(s) could not be parsed")


def _holds_a_bare_value(obj: Any) -> bool:
    """Whether a parsed value is neither an object nor an array, or is an array that
    holds such a value at any depth. What `_flatten_to_dicts` passes over in silence."""
    pending = [obj]
    while pending:
        value = pending.pop()
        if isinstance(value, list):
            pending.extend(value)
        elif not isinstance(value, dict):
            return True
    return False


def _flatten_to_dicts(obj: Any) -> Iterator[dict[str, Any]]:
    """Recursively flatten nested structures to yield only dictionaries.

    This helper handles various JSON structures:
    - Single dict: yields the dict
    - List of dicts: yields each dict
    - Nested lists: recursively flattens

    Args:
        obj: Any JSON-parsed object (dict, list, or primitive).

    Yields:
        Dictionary objects found in the structure.
    """
    if obj is None:
        return
    if isinstance(obj, dict):
        yield obj
    elif isinstance(obj, list):
        for item in obj:
            yield from _flatten_to_dicts(item)


def normalize_finding_path(path: str, roots: Sequence[str] = ()) -> str:
    r"""Reduce a tool-reported ``location.path`` to one repo-relative POSIX spelling.

    Tools disagree about how to name the file they found something in. Measured
    on one `deep` scan of one directory (#861), ``python/vulnerable_app.py``
    reached ``findings.json`` under **two** spellings at once -- bandit's
    ``C:\Users\...\repos\fixturecopy\python\vulnerable_app.py`` (17 findings)
    and horusec's ``python\vulnerable_app.py`` (2). 17 of 82 findings carried
    the scanning machine's home directory, which then shipped into
    ``findings.sarif`` (17 occurrences) and ``dashboard.html`` (34) -- the two
    artifacts people upload and share.

    Because ``path`` is an input to
    :func:`~scripts.core.common_finding.fingerprint`, two spellings are also two
    finding ids, so nothing downstream can tell they are one location.

    Args:
        path: The value an adapter put in ``location.path``.
        roots: Absolute directories the scan actually visited, from
            ``.scan_metadata.json``'s ``repo_paths``. A path under one of them
            is rewritten relative to it; that is what removes the host prefix.

    Returns:
        The normalized path. Anything this function cannot confidently treat as
        a filesystem path is returned **unchanged**.

    Examples:
        >>> normalize_finding_path("python\\vulnerable_app.py")
        'python/vulnerable_app.py'
        >>> normalize_finding_path("/iac/aws-s3-public.tf")
        'iac/aws-s3-public.tf'
        >>> normalize_finding_path("https://example.com/a/b")
        'https://example.com/a/b'
    """
    if not path:
        return path

    # URLs (zap) are not filesystem paths. Returning them untouched is the whole
    # reason this is one shared function rather than a `.replace()` at every
    # call site: the guard has to exist exactly once.
    if _URL_SCHEME_SEPARATOR in path:
        return path

    unified = path.replace("\\", "/")

    # Rewrite relative to the deepest matching scan root. Deepest, not first:
    # `--repos-dir` can produce nested roots, and a shallower one would leave a
    # stray prefix on every finding under the deeper one.
    best = ""
    for root in roots:
        if not root:
            continue
        root_unified = root.replace("\\", "/").rstrip("/")
        if not root_unified:
            continue
        # Windows paths are case-insensitive and tools do not agree on the case
        # of the drive letter, so compare case-folded but slice the original.
        if unified.casefold().startswith(root_unified.casefold() + "/") and len(
            root_unified
        ) > len(best):
            best = root_unified
    if best:
        return unified[len(best) + 1 :]

    # A drive letter or UNC prefix that matched no root is genuinely outside
    # every scanned tree. Stripping it would be a lie, and rewriting the drive
    # letter is the exact mistake #538 made: an over-eager normalization turned
    # the pattern `C:/*` into `*` and suppressed an entire scan.
    if (len(unified) > 1 and unified[1] == ":") or unified.startswith("//"):
        return unified

    # A stray leading separator. Measured at 64 of 242 findings in #861, where
    # it came from an adapter stripping a prefix and leaving the separator
    # behind. `suppress.py::_normalize_path` already strips it on both sides of
    # its comparison, so this brings the stored path into line with the form the
    # suppression engine has been compensating for.
    return unified.lstrip("/")


# One separator as a regex: `/`, `\`, or `\\` -- the last is how a backslash
# path reads inside JSON text, where a tool has embedded a document in a string.
_ROOT_SEPARATOR = r"(?:/|\\\\|\\)"


def scan_root_pattern(roots: Sequence[str]) -> re.Pattern[str] | None:
    r"""A pattern for the scan ``roots`` as they appear inside text (#1007).

    :func:`normalize_finding_path` cleans ``location.path``, but a tool also
    names the directory it scanned in prose: osv-scanner's remediation says
    ``lockfile:C:/Users/.../NodeGoat/package-lock.json`` and tells the reader
    to put an ignore rule in ``C:\Users\...\NodeGoat\osv-scanner.toml``. That
    prose reached ``findings.sarif`` 1,896 times and ``dashboard.html`` 1,249.

    Each match is the root in either separator, in any case (as above, tools
    disagree about both), with the separator after it when there is one, so
    replacing a match with ``""`` leaves the path relative to the root. A root
    with nothing after it is the root itself, which :func:`strip_scan_roots`
    writes as ``.``.

    A match must begin at a word boundary and end at a name boundary. Without
    that, the root ``/app`` would also find ``/application`` and the ``/app``
    in ``github.com/app/x``, and the report would rewrite text that is not a
    path under the scan.

    Returns ``None`` when no root is a usable one: a relative root (``.``)
    names no place, and ``/`` names every place.
    """
    spellings: list[str] = []
    for root in roots:
        unified = root.replace("\\", "/").rstrip("/")
        if not (unified.startswith("/") or (len(unified) > 1 and unified[1] == ":")):
            continue
        if unified not in spellings:
            spellings.append(unified)
    if not spellings:
        return None
    # Longest first, so a root nested in another is the one that matches.
    spellings.sort(key=len, reverse=True)
    alternatives = "|".join(
        _ROOT_SEPARATOR.join(re.escape(part) for part in spelling.split("/"))
        for spelling in spellings
    )
    return re.compile(
        rf"(?<!\w)(?:{alternatives})"
        rf"(?:(?P<separator>{_ROOT_SEPARATOR})|(?![\w-]|\.\w))",
        re.IGNORECASE,
    )


def own_root_pattern(root: str) -> re.Pattern[str]:
    r"""Finds ``root`` and a separator at the start of what :func:`scan_root_pattern`
    matched, for :func:`strip_scan_roots`.

    It is asked of the matched text and of no other root, so nothing has to foresee
    in which case or form a root inside this one is written. A root that starts with
    a separator is also found behind more of them: ``//srv/app/lib`` lies in
    ``/srv/app``, and all that starts with one lies in ``/``. The reverse does not
    hold: ``/srv/app`` is not known to be the share ``\\srv\app``.
    """
    unified = root.replace("\\", "/").rstrip("/")
    names = _ROOT_SEPARATOR.join(re.escape(name) for name in unified.split("/"))
    # A relative root names no place, as in `scan_root_pattern`: nothing before it.
    more = r"[/\\]*" if root[:1] in ("/", "\\") else ""
    return re.compile(f"{more}{names}{_ROOT_SEPARATOR}", re.IGNORECASE)


def _drop_root(match: re.Match[str], own: re.Pattern[str] | None) -> str:
    """What takes the place of a scan root: what the match holds below the own root,
    where a longer root was found inside it, and nothing (or ``.``) elsewhere."""
    found = own.match(match[0]) if own else None
    below = match[0][found.end() :] if found else ""
    return below or ("" if match["separator"] else ".")


def strip_scan_roots(
    value: Any,
    pattern: re.Pattern[str],
    *,
    verbatim: Collection[str] = (),
    own: re.Pattern[str] | None = None,
) -> Any:
    """``value`` with the scan root removed from every string in it (#1007).

    Walks dicts and lists and returns a **copy**: the caller's findings are not
    changed, so a reporter can redact what it embeds and leave what the other
    reporters write alone. A value under a key in ``verbatim`` is kept as it is
    (the same object), at any depth: ``raw`` is each tool's own output.

    Args:
        value: A string, or a dict or list holding strings.
        pattern: From :func:`scan_root_pattern`.
        verbatim: Keys whose values are not touched.
        own: From :func:`own_root_pattern`, for the target that ``value`` is about.
            A text inside its root is named from it, not from a root further in.
    """
    if isinstance(value, str):
        return pattern.sub(lambda match: _drop_root(match, own), value)
    if isinstance(value, dict):
        return {
            key: item
            if key in verbatim
            else strip_scan_roots(item, pattern, verbatim=verbatim, own=own)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            strip_scan_roots(item, pattern, verbatim=verbatim, own=own)
            for item in value
        ]
    return value


def dependency_record(
    name: Any,
    version: Any,
    advisory_id: Any,
    aliases: Iterable[Any] = (),
    purl: Any = None,
) -> dict[str, Any] | None:
    """A dependency finding's `dependency` object, or ``None`` (#1346).

    One builder for every dependency scanner, so the object has one shape.
    ``name`` and ``version`` are the installed package as the tool spells it;
    without both there is no package to key on. ``ecosystem`` is the PURL
    type (``npm``, ``pypi``, ``golang``) when the tool gives a PURL, and is
    left out otherwise: osv-scanner's SARIF carries none. ``aliases`` are the
    other ids the tool knows the advisory by, each once, never
    ``advisory_id`` itself (that is the finding's ``ruleId``).
    """
    if not (isinstance(name, str) and name and isinstance(version, str) and version):
        return None
    record: dict[str, Any] = {"name": name, "version": version}
    if isinstance(purl, str) and purl.startswith("pkg:") and "/" in purl:
        record["ecosystem"] = purl[len("pkg:") : purl.index("/")].lower()
    record["aliases"] = list(
        dict.fromkeys(
            alias
            for alias in aliases
            if isinstance(alias, str) and alias and alias != advisory_id
        )
    )
    return record
