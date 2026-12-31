#!/usr/bin/env python3
from __future__ import annotations

import logging
import math
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeGuard
from typing import Any as AnyType

from scripts.core.common_finding import SEVERITY_ORDER
from scripts.core.tool_descriptors import REMOVED_TOOLS, REPLACED_BY
from scripts.core.tool_registry import TOOL_MATRIX

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    import yaml as YamlModule
else:
    try:
        import yaml as YamlModule  # type: ignore[assignment]  # PyYAML vs ruamel.yaml type mismatch
    except ImportError:
        YamlModule = None  # type: ignore[assignment]  # Fallback when yaml not installed

yaml: AnyType | None = YamlModule


def _is_similarity_threshold(value: object) -> TypeGuard[float]:
    """Whether ``value`` is a similarity threshold: a number from 0.5 to 1.0,
    both ends included. A bool is an int to Python and no threshold here. The
    one judge of it, for ``jmo.yml``, ``JMO_DEDUP_THRESHOLD`` and
    ``DeduplicationConfig`` (#2003)."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 0.5 <= value <= 1.0
    )


@dataclass
class DeduplicationConfig:
    """Deduplication configuration for cross-tool finding clustering.

    Controls the similarity threshold used by FindingClusterer to identify
    and merge duplicate findings from different security tools.
    """

    similarity_threshold: float = 0.65  # Default threshold (0.5-1.0)

    def __post_init__(self) -> None:
        """Validate deduplication configuration."""
        value = self.similarity_threshold
        if _is_similarity_threshold(value):
            return
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("similarity_threshold must be a number")
        raise ValueError("similarity_threshold must be between 0.5 and 1.0")


@dataclass
class PolicyConfig:
    """Policy-as-Code configuration (Feature #5, v1.0.0)."""

    enabled: bool = True
    auto_evaluate: bool = True  # Auto-evaluate policies after scans
    default_policies: list[str] = field(default_factory=list)
    fail_on_violation: bool = False
    opa: dict[str, Any] = field(
        default_factory=lambda: {
            "binary": "opa",
            "version": ">=0.70.0",
            "timeout": 30,
        }
    )
    # One message for each setting JMo could not understand, which keeps its
    # earlier value, and for each key written more than once, up to a limit. The
    # commands that evaluate policies exit 2 while there is one
    # (`settings_refused`).
    invalid: list[str] = field(default_factory=list)
    # One message for the keys of `policy:` that JMo does not read, one for
    # each of its settings written under `opa:`, which is not read there, and
    # one each for `opa.binary` and `opa.version`, which JMo does not take from
    # a file (#1791). Those commands exit 2 for these as well (#1772).
    unread: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Validate policy configuration."""
        if not isinstance(self.default_policies, list):
            raise ValueError("default_policies must be a list")

        if self.opa.get("timeout", 30) <= 0:
            raise ValueError("opa.timeout must be positive")

        # Merge partial OPA config with defaults
        default_opa = {
            "binary": "opa",
            "version": ">=0.70.0",
            "timeout": 30,
        }
        for key, default_value in default_opa.items():
            if key not in self.opa:
                self.opa[key] = default_value


@dataclass
class RetryConfig:
    """Typed retry configuration with per-failure-type retry budgets.

    Different failure types get different retry strategies:
    - timeout: max_attempts + timeout_retries (transient, worth retrying)
    - crash: max_attempts (may be transient)
    - missing_tool: 1 (never retry, tool won't appear)
    - system_error: max_attempts (permissions, OS errors)
    """

    max_attempts: int = 2  # Total base attempts (1 = no retry)
    timeout_retries: int = 1  # Extra retries specifically for timeouts
    backoff_base: float = 1.0  # Base backoff in seconds
    backoff_max: float = 5.0  # Max backoff cap
    retry_on_timeout: bool = True
    retry_on_crash: bool = True
    retry_on_parse_error: bool = False  # Reserved for future

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError(f"max_attempts must be >= 1, got {self.max_attempts}")
        if self.timeout_retries < 0:
            raise ValueError(
                f"timeout_retries must be >= 0, got {self.timeout_retries}"
            )
        if self.backoff_base < 0:
            raise ValueError(f"backoff_base must be >= 0, got {self.backoff_base}")
        if self.backoff_max < 0:
            raise ValueError(f"backoff_max must be >= 0, got {self.backoff_max}")

    def attempts_for_failure(self, failure_type: str) -> int:
        """Return total attempts allowed for a failure type."""
        if failure_type == "timeout":
            if not self.retry_on_timeout:
                return 1
            return self.max_attempts + self.timeout_retries
        if failure_type == "missing_tool":
            return 1  # Never retry
        if failure_type == "crash":
            if not self.retry_on_crash:
                return 1
            return self.max_attempts
        # system_error, unknown
        return self.max_attempts

    def backoff_delay(self, attempt: int) -> float:
        """Exponential backoff capped at backoff_max.

        attempt is 1-based (attempt 1 = first try, attempt 2 = first retry).
        """
        if attempt <= 1:
            return 0.0
        delay = self.backoff_base * math.pow(2, attempt - 2)
        return min(delay, self.backoff_max)

    @classmethod
    def from_flat_retries(cls, retries: int) -> RetryConfig:
        """Backward compat: convert flat int retries to RetryConfig.

        retries=0 -> max_attempts=1, timeout_retries=0 (no retries)
        retries=1 -> max_attempts=2, timeout_retries=0
        retries=2 -> max_attempts=3, timeout_retries=0
        """
        return cls(max_attempts=retries + 1, timeout_retries=0)


@dataclass
class Config:
    # The whole matrix unless jmo.yml `tools:` narrows it. There are no profiles
    # (v2.0.0): TOOL_MATRIX is the one default, so it is read from the registry
    # rather than restated here.
    tools: list[str] = field(default_factory=lambda: list(TOOL_MATRIX))
    # True when jmo.yml named `tools:`, so the list is a request rather than the
    # default (#1279: only a named tool is worth an "applies to nothing" line).
    tools_from_file: bool = False
    # `compliance` and `suppressions` are here so gating them under #867 does
    # not change what a config that never mentions `outputs:` produces. They
    # were written unconditionally before, outside any gate; being in the
    # default keeps that true while making `outputs: []` mean what it says.
    # `sarif` is here because README.md and docs/USER_GUIDE.md promise
    # findings.sarif by default, also when there is no jmo.yml.
    outputs: list[str] = field(
        default_factory=lambda: [
            "json",
            "md",
            "yaml",
            "html",
            "sarif",
            "compliance",
            "suppressions",
        ]
    )
    fail_on: str = ""
    threads: int | str | None = None  # int for explicit count, 'auto' for detection
    # The most memory, in MB, a scan's tool runs hold at once (v2.0.0 Phase 7);
    # None: half the memory free at scan start, never below 700.
    memory_budget_mb: int | None = None
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    timeout: int | None = None
    log_level: str = "INFO"
    # Advanced
    per_tool: dict[str, dict[str, Any]] = field(default_factory=dict)
    retries: int | RetryConfig = 0
    # Profiling thread recommendations (used when --profile flag set)
    profiling_min_threads: int = 2
    profiling_max_threads: int = 8
    profiling_default_threads: int = 4
    # Deduplication configuration (configurable threshold)
    deduplication: DeduplicationConfig = field(default_factory=DeduplicationConfig)
    # Policy-as-Code configuration (Feature #5, v1.0.0)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    # A message for a top-level setting JMo refuses: `fail_on` written more than
    # once (#1803), or set to something that is not a severity. The commands that
    # read it exit 2 while there is one (`settings_refused`), as they do for
    # `policy.invalid`.
    invalid: list[str] = field(default_factory=list)

    @property
    def retry_config(self) -> RetryConfig:
        """Get retries as a RetryConfig, converting flat int if needed."""
        if isinstance(self.retries, RetryConfig):
            return self.retries
        return RetryConfig.from_flat_retries(self.retries)


#: Top-level ``jmo.yml`` keys ``load_config`` actually reads.
#:
#: This is deliberately a hand-written set of *YAML* keys rather than the
#: ``Config`` dataclass's field names: the two are not the same. ``profiling``
#: is a nested block whose children flatten onto the dataclass as
#: ``profiling_min_threads`` and friends, so a set derived from the dataclass
#: would reject the real key and accept three that may not be written.
#:
#: It cannot silently drift out of step with the loader:
#: ``tests/unit/test_config_unknown_keys.py`` AST-walks ``load_config`` for
#: every ``data.get("...")`` / ``"..." in data`` and asserts the two agree in
#: both directions. Add a key here in the same commit that reads it.
RECOGNISED_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "deduplication",
        "exclude",
        "fail_on",
        "include",
        "log_level",
        "memory_budget_mb",
        "outputs",
        "per_tool",
        "policy",
        "profiling",
        "retries",
        "threads",
        "timeout",
        "tools",
    }
)


# Warnings already given, by kind and config file. A scan loads ``jmo.yml`` many
# times (measured: 10 in one ``jmo scan``), and a warning about the file is for
# the user, who needs it once, not for each load.
_WARNED: set[tuple[str, str]] = set()


def _first_warning(kind: str, path: Path) -> bool:
    """True the first time ``kind`` is raised for ``path`` in this process."""
    key = (kind, str(path))
    if key in _WARNED:
        return False
    _WARNED.add(key)
    return True


def _warn_unrecognised_config_keys(path: Path, data: dict) -> None:
    """Warn about top-level ``jmo.yml`` keys that configure nothing.

    Config used to discard anything it did not recognise in total silence: no
    warning, no error, the setting simply did nothing. That is how
    ``exclude_paths`` survived in ``docs/RESULTS_GUIDE.md`` as documented
    guidance for suppressing false positives -- the real key is ``exclude``, and
    a user following the docs got no findings suppressed and no indication why
    (#859). The same silence swallows any typo.

    Top-level keys only. ``profiling``'s children are checked by the loader
    itself, and users legitimately keep YAML anchors and comments, which never
    reach this mapping.
    """
    # YAML reads keys such as `on:`, `2026:` or `null:` as a bool, a number or
    # None, and those cannot be ordered against text, so order them by their
    # text form: a file with one of them warns like any other.
    unknown = sorted(set(data) - RECOGNISED_CONFIG_KEYS, key=str)
    if not unknown or not _first_warning("unrecognised-keys", path):
        return
    named = ", ".join(repr(k) for k in unknown)
    logger.warning(
        f"{path} has unrecognised top-level key(s) {named}; they configure "
        f"nothing and are ignored. Recognised keys: "
        f"{', '.join(sorted(RECOGNISED_CONFIG_KEYS))}"
    )


def _warn_v1_semgrep_entry(path: Path, per_tool: dict) -> None:
    """Name a v1 ``per_tool.semgrep`` entry, which v2.0.0 reads nowhere.

    opengrep replaced semgrep, and its settings live under
    ``per_tool.opengrep``. The old entry is left as written and read by
    nothing, so a user's own packs (``configs``) and flags would stop applying
    to the scan without a word. One warning per file, naming each key the
    entry carries and where it goes. It only warns: whatever shape the entry
    has (a mapping of any keys, a bare ``true``, ``configs: 5``), it never
    raises, since it runs inside ``load_config``.
    """
    entry = per_tool.get("semgrep")
    if entry is None or not _first_warning("v1-semgrep", path):
        return
    keys = [str(k) for k in entry] if isinstance(entry, dict) else []
    configs = entry.get("configs") if isinstance(entry, dict) else None
    if isinstance(configs, str):  # one pack written bare, not its letters
        configs = [configs]
    packs = (
        f" ({', '.join(str(c) for c in configs)})"
        if isinstance(configs, (list, tuple)) and configs
        else ""
    )
    current = per_tool.get("opengrep")
    if isinstance(current, dict) and current:
        # Both are set: opengrep's applies, so say what the old entry adds.
        absent = [k for k in keys if k not in current]
        if absent:
            names = ", ".join(f"per_tool.opengrep.{k}" for k in absent)
            note = " (configs replace the bundled rules)" if "configs" in absent else ""
            them = "it" if len(absent) == 1 else "them"
            advice = f"Add {names}{note} if you still want {them}"
        else:
            advice = "Delete per_tool.semgrep"
        logger.warning(
            f"{path} has per_tool.semgrep{packs} and per_tool.opengrep: only "
            f"per_tool.opengrep applies, and per_tool.semgrep is ignored "
            f"(opengrep replaced semgrep in v2.0.0). {advice}"
        )
        return
    moves = (
        ", ".join(f"per_tool.opengrep.{k}" for k in keys)
        if keys
        else "per_tool.opengrep"
    )
    note = " (configs replace the bundled rules)" if "configs" in keys else ""
    logger.warning(
        f"{path} has per_tool.semgrep{packs}, which is ignored: opengrep "
        f"replaced semgrep in v2.0.0. Move its settings to {moves}{note}"
    )


def _warn_removed_tool_entries(path: Path, per_tool: dict) -> None:
    """Name ``per_tool`` entries for tools v2.0.0 removed, which configure
    nothing since no scan runs them. One warning per file. One with a successor
    is told where its settings go; semgrep is left to
    ``_warn_v1_semgrep_entry``, which says so key by key."""
    removed = [k for k in per_tool if k in REMOVED_TOOLS and k != "semgrep"]
    if not removed or not _first_warning("removed-tools", path):
        return
    names = ", ".join(f"per_tool.{k}" for k in removed)
    moves = "".join(
        f". Move per_tool.{k} to per_tool.{REPLACED_BY[k]}"
        for k in removed
        if k in REPLACED_BY
    )
    logger.warning(
        f"{path} has {names}, which is ignored: removed in v2.0.0 "
        f"(see docs/TOOLS.md){moves}"
    )


#: How a policy switch may be written, in ``jmo.yml`` and in its ``JMO_POLICY_*``
#: variable alike. Upper or lower case, and spaces around it, do not matter.
_SWITCHES: dict[str, bool] = {
    **dict.fromkeys(("true", "1", "yes", "on"), True),
    **dict.fromkeys(("false", "0", "no", "off"), False),
}


#: The most of a value that a message quotes.
_SHOWN_CHARS = 80


def _shown(value: object) -> str:
    """``value`` as a message may show it, at a bounded length.

    A list or mapping is named by its type and never printed: it may hold
    anything, and YAML aliases make a few hundred bytes of it print as 25 MB
    (measured). An int of more than 4,300 digits cannot be turned into text at
    all, so a long one is not quoted either.
    """
    if isinstance(value, dict):
        return "a mapping"
    if isinstance(value, list):
        return "a list"
    if isinstance(value, int) and value.bit_length() > 64:
        return "a very large number"
    if not isinstance(value, (str, int, float)):
        return f"a {type(value).__name__} value"
    text = repr(value[: _SHOWN_CHARS + 1] if isinstance(value, str) else value)
    return text if len(text) <= _SHOWN_CHARS else f"{text[:_SHOWN_CHARS]}..."


def _policy_switch(value: object, current: bool, name: str, invalid: list[str]) -> bool:
    """``value`` as on or off. A blank one is not set, so ``current`` stands.

    Anything else is added to ``invalid``, never read as off: every one of
    these switches can turn a policy gate off (#1757). It never raises, since
    it runs inside ``load_config``, as does ``_policy_names``.
    """
    if value is None or (isinstance(value, str) and not value.strip()):
        return current
    if isinstance(value, str):
        found = _SWITCHES.get(value.strip().lower())
    elif isinstance(value, int) and value in (0, 1):  # a bool is an int too
        found = bool(value)
    else:
        found = None
    if found is None:
        invalid.append(
            f"{name} is {_shown(value)}, which is neither on nor off. Use true, 1, "
            "yes or on, or false, 0, no or off"
        )
        return current
    return found


def _policy_names(
    value: object, current: list[str], name: str, invalid: list[str]
) -> list[str]:
    """``value`` as policy names: a list of them, or one string with commas
    between them. Blank is not set, and an empty list asks for none."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return current
    names: list[str] = []
    if isinstance(value, str):
        names = [n.strip() for n in value.split(",") if n.strip()]
        understood = bool(names)
    elif isinstance(value, list):
        names = [n.strip() for n in value if isinstance(n, str) and n.strip()]
        understood = len(names) == len(value)
    else:
        understood = False
    if not understood:
        invalid.append(
            f"{name} is {_shown(value)}, which does not name policies. Use a list "
            "of names, or one string with commas between them"
        )
        return current
    return names


#: The keys of ``policy:`` that JMo reads.
_POLICY_KEYS = (
    "enabled",
    "auto_evaluate",
    "default_policies",
    "fail_on_violation",
    "opa",
)

#: The keys under ``opa:`` that JMo refuses, and what it does instead (#1791).
_REFUSED_OPA_KEYS = {
    "binary": "JMo runs the OPA on PATH or in ~/.jmo/bin. A jmo.yml can come "
    "with the repository being scanned, so it does not choose the program JMo runs",
    "version": "JMo warns by itself when the OPA it finds is older than 0.70.0",
}


def _unread_policy_keys(section: dict[Any, Any], path: Path) -> list[str]:
    """A message for the keys of ``section`` that JMo does not read, and one for
    each key of ``policy:`` written under ``opa:``. A misspelled
    ``fail_on_violation`` left the gate off, and nothing said so (#1772).

    It changes no setting, so a ``fail_on_violation`` under ``opa:`` is named,
    not used. A ``binary`` or a ``version`` under ``opa:`` gets a message too
    (#1791). Neither message holds the value, which can be the text of the
    repository being scanned. Other keys under ``opa:`` are not checked. It
    never raises.
    """
    found = [_shown(key) for key in section if key not in _POLICY_KEYS]
    unread = []
    if found:
        unread.append(
            f"policy: in {path} has key(s) JMo does not read: {', '.join(found)}. "
            "Such a key does nothing, so a misspelled setting can leave the policy "
            f"gate off. The keys of policy: are {', '.join(_POLICY_KEYS)}"
        )
    under_opa = section.get("opa")
    if isinstance(under_opa, dict):
        unread.extend(
            f"{_shown(key)} is under policy.opa in {path}, where JMo does not read "
            "it. Write it under policy:, beside opa:"
            for key in _POLICY_KEYS
            if key in under_opa
        )
        unread.extend(
            f"'{key}' is under policy.opa in {path}, and JMo does not read it. "
            f"{instead}. Remove the line"
            for key, instead in _REFUSED_OPA_KEYS.items()
            if key in under_opa
        )
    return unread


def _usable_opa_timeout(value: object) -> bool:
    """Whether ``value`` is a number of seconds from 1 to 3600, which
    ``policy.opa.timeout`` and ``JMO_POLICY_OPA_TIMEOUT`` may set. A bool is not
    one. ``subprocess.run`` raises OverflowError for infinity and for
    2147483647, so with no upper end every evaluation could fail (#1791)."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 1 <= value <= 3600
    )


def _policy_from_yaml(section: object, path: Path) -> PolicyConfig:
    """The ``policy:`` section of ``path``, each setting read on its own.

    One bad value used to reset the whole section, so ``opa.timeout: "30"``
    also dropped ``fail_on_violation: true`` (#1757).
    """
    policy = PolicyConfig()
    if section is None:  # `policy:` with nothing under it
        return policy
    if not isinstance(section, dict):
        policy.invalid.append(
            f"policy in {path} is {_shown(section)}, which is not a set of "
            "`setting: value` lines"
        )
        return policy
    policy.unread = _unread_policy_keys(section, path)

    def where(key: str) -> str:
        return f"policy.{key} in {path}"

    invalid = policy.invalid
    policy.enabled = _policy_switch(
        section.get("enabled"), policy.enabled, where("enabled"), invalid
    )
    policy.auto_evaluate = _policy_switch(
        section.get("auto_evaluate"),
        policy.auto_evaluate,
        where("auto_evaluate"),
        invalid,
    )
    policy.fail_on_violation = _policy_switch(
        section.get("fail_on_violation"),
        policy.fail_on_violation,
        where("fail_on_violation"),
        invalid,
    )
    policy.default_policies = _policy_names(
        section.get("default_policies"),
        policy.default_policies,
        where("default_policies"),
        invalid,
    )

    opa = section.get("opa")
    if isinstance(opa, dict):
        default_timeout = policy.opa["timeout"]
        policy.opa.update(opa)
        if not _usable_opa_timeout(policy.opa["timeout"]):
            # Ignored, as a bad JMO_POLICY_OPA_TIMEOUT is. It gates nothing.
            policy.opa["timeout"] = default_timeout
    return policy


def _deduplication_from_yaml(section: object, path: Path) -> DeduplicationConfig:
    """The ``deduplication:`` section of ``path``.

    What it cannot use gets a warning, never a refusal, and counts as not set.
    ``JMO_DEDUP_THRESHOLD`` is applied after this, so no message here may say
    which threshold the run uses.
    """
    config = DeduplicationConfig()
    if section is None:  # `deduplication:` with nothing under it
        return config
    instead = (
        f"{config.similarity_threshold} stands in its place unless "
        "JMO_DEDUP_THRESHOLD sets another"
    )
    if not isinstance(section, dict):
        if _first_warning("deduplication-section", path):
            logger.warning(
                f"deduplication in {path} is {_shown(section)}, which is not a set "
                "of `setting: value` lines. The one setting there is "
                "similarity_threshold, a number from 0.5 to 1.0. The section is "
                f"ignored, and the default threshold {instead}"
            )
        return config

    unread = sorted(set(section) - {"similarity_threshold"}, key=str)
    if unread and _first_warning("deduplication-keys", path):
        # Two guides offered this switch until #2003, and no version had it.
        no_switch = (
            ". Clustering cannot be turned off"
            if "cross_tool_clustering" in unread
            else ""
        )
        logger.warning(
            f"{path} has unrecognised key(s) {', '.join(repr(k) for k in unread)} "
            "under deduplication; they are no settings and are ignored. The one "
            f"setting there is similarity_threshold{no_switch}"
        )

    threshold = section.get("similarity_threshold")
    if _is_similarity_threshold(threshold):
        config.similarity_threshold = float(threshold)
    elif threshold is not None and _first_warning("deduplication-threshold", path):
        logger.warning(
            f"deduplication.similarity_threshold in {path} is {_shown(threshold)}, "
            "but a threshold is a number from 0.5 to 1.0. The value is ignored, and "
            f"the default {instead}"
        )
    return config


def dedup_threshold_from_env(
    otherwise: float = DeduplicationConfig.similarity_threshold,
) -> float:
    """``JMO_DEDUP_THRESHOLD``, or ``otherwise`` when it is blank or no threshold.

    The configuration and ``gather_results`` both read it here. `jmo scan` does
    twice, and a bad value is named once in a process: ``_first_warning`` is
    given the variable's name for a path. The line names no threshold in its
    place, since a caller may load the configuration for something else: the
    wizard does for its policy menu, also when a container made the report.
    """
    name = "JMO_DEDUP_THRESHOLD"
    text = os.getenv(name, "")
    if not text.strip():
        return otherwise
    try:
        threshold: object = float(text)
    except ValueError:
        threshold = text
    if _is_similarity_threshold(threshold):
        return threshold
    if _first_warning("deduplication-threshold", Path(name)):
        logger.warning(
            f"{name} is {_shown(text)}, but a threshold is a number from 0.5 to 1.0. "
            "The value is ignored"
        )
    return otherwise


#: The most repeated keys that get a message each. The rest are counted: a
#: command loads this file again for every message it logs.
_NAMED_REPEATS = 10

# Someone will follow these, so none may tell them to drop a setting. Settings
# merge, but sections replace each other whole, so "keep one" is wrong for them.
# None says which copy wins: PyYAML 6.0.4 and 6.0.5 do not always use the last.
_ONE_KEY = "Only one is used, which can turn the policy gate off. Keep the one you want"
_ONE_VALUE = (
    "All of them apply, but only one value is used where they set the same key, "
    "which can turn the policy gate off. Use one '<<' with a list, such as "
    "[*a, *b], and set each key they share yourself, next to that '<<'"
)
_ONE_SECTION = (
    "At most one of those sections is used, and they are not combined, which can "
    "turn the policy gate off. Write one policy: section at the top level of the "
    "file, with every setting you need"
)


def _repeated_policy_keys(loader: Any, path: Path) -> list[str]:
    """One message for each key written more than once in the policy settings.

    PyYAML uses one of two equal keys, usually the last, and says nothing, so a
    later line could turn a policy gate off (#1771). ``loader`` has not read the file yet.
    This reads its nodes, where every copy is still there, and has ``loader``
    build each key, since ``policy`` and ``!!value policy`` are one key.

    A key that replaces one ``<<`` merges in is not a repeat. Each node is read
    once: an alias can contain itself, and aliases of aliases make a few hundred
    bytes of nodes reachable in billions of ways.
    """
    found: list[tuple[int, str]] = []

    def check(lines: list[int], name: str, where: str, advice: str) -> None:
        if len(lines) > 1:
            message = (
                f"{name} {where} is written {len(lines)} times, first on line "
                f"{lines[0]} and last on line {lines[-1]}. {advice}"
            )
            found.append((lines[0], message))

    def read(mapping: Any) -> tuple[dict[Any, list[Any]], list[Any]]:
        """The ``(line, value)`` pairs of each key, and those of ``<<``."""
        keys: dict[Any, list[Any]] = {}
        merges = []
        for key, value in mapping.value:
            entry = (key.start_mark.line + 1, value)
            if key.tag == "tag:yaml.org,2002:merge":
                merges.append(entry)
                continue
            try:
                # What PyYAML does to a `!!value` key before it builds it.
                is_text = key.tag == "tag:yaml.org,2002:value"
                build = loader.construct_scalar if is_text else loader.construct_object
                keys.setdefault(build(key), []).append(entry)
            except Exception:  # Acceptable: such a key sets nothing JMo reads
                # The file loaded, so PyYAML did not use this as a mapping's
                # key: `!!pairs` allows any node as one, for example, and a
                # mapping read as text skips its other keys. It repeats nothing.
                continue
        return keys, merges

    # Which `policy:` sections can be used. The file's own hides any that `<<`
    # brings in. In a mapping merged into the file, PyYAML 6.0.4 and 6.0.5 can
    # use one that `<<` brings in instead of its own, so look at both there. A
    # list of mappings to merge is a node too, so a list used often is stored
    # once.
    root = loader.get_single_node()
    sections: list[Any] = []
    has_policy: list[int] = []
    merged: dict[int, list[tuple[int, Any]]] = {}
    merged_into: dict[int, list[int]] = {}
    todo: list[Any] = [root]
    while todo:
        node = todo.pop()
        if node.id == "scalar" or id(node) in merged:
            continue
        merged[id(node)] = []
        sources = node.value
        if node.id == "mapping":
            keys, merges = read(node)
            own = keys.get("policy", [])
            if own:
                check([line for line, _ in own], "'policy'", f"in {path}", _ONE_SECTION)
                sections.extend(value for _, value in own)
                has_policy.append(id(node))
                if node is root:
                    continue
            merged[id(node)] = merges
            sources = [value for _, value in merges]
        for source in sources:
            merged_into.setdefault(id(source), []).append(id(node))
        todo.extend(sources)

    # A repeated `<<` matters there if more than one brings a section in.
    brings: set[int] = set()
    while has_policy:
        node_id = has_policy.pop()
        if node_id not in brings:
            brings.add(node_id)
            has_policy.extend(merged_into.get(node_id, []))
    for merges in merged.values():
        lines = [line for line, source in merges if id(source) in brings]
        check(lines, "'<<' with a policy: section", f"in {path}", _ONE_SECTION)

    seen: set[int] = set()
    inside = f"inside policy: in {path}"
    todo = sections
    while todo:
        node = todo.pop()
        if node.id == "scalar" or id(node) in seen:
            continue
        seen.add(id(node))
        if node.id == "sequence":
            todo.extend(node.value)
            continue
        keys, merges = read(node)
        for name, pairs in keys.items():
            check([line for line, _ in pairs], _shown(name), inside, _ONE_KEY)
        check([line for line, _ in merges], "'<<'", inside, _ONE_VALUE)
        todo.extend(value for _, value in node.value)

    messages = [message for _, message in sorted(found)]
    more = len(messages) - _NAMED_REPEATS
    if more > 0:
        messages[_NAMED_REPEATS:] = [
            f"Other repeated keys in the policy settings of {path}: {more}"
        ]
    return messages


if yaml is not None:

    class _ConfigLoader(YamlModule.SafeLoader):
        """Loads ``jmo.yml`` as ``yaml.safe_load`` does, but applies ``<<`` by
        YAML's rule with every PyYAML, and counts how often one mapping that
        sets its top-level keys writes ``fail_on``: the top-level mapping, or
        one that ``<<`` merges into it.

        PyYAML keeps one of two equal keys and says nothing, so a second
        ``fail_on`` could loosen the severity gate (#1803). Each key is counted
        as this load built it, the one the settings it returns were built with,
        so ``!!value fail_on`` is one too.
        """

        _top: Any = None
        # Each mapping's own keys, while the top-level mapping is flattened.
        _own_keys: dict[Any, list[Any]] | None = None
        # This document's mappings for which a `flatten_mapping` call has returned.
        # A second call finds nothing to do, but walks all the pairs to see that.
        # One for each mention took 7.8 s for an 11 KB file.
        _flattened: set[Any]
        #: The ``fail_on`` keys in the first mapping that has more than one,
        #: and whether that mapping is merged in.
        repeated_fail_on: tuple[int, bool] | None = None

        def construct_document(self, node: Any) -> Any:
            self._top = node
            self._flattened = set()
            return super().construct_document(node)

        # Adapted from PyYAML 6.0.3 (MIT). Its notice is in THIRD_PARTY_LICENSES.md,
        # under "PyYAML 6.0.3".
        def flatten_mapping(self, node: Any) -> None:
            """Puts the pairs that ``<<`` brings in before the mapping's own.

            The mapping is built from its pairs in order, and the last of two
            equal keys is kept. So, as YAML's merge rule says, a mapping's own
            key beats a merged one, and in a ``<<`` list the earlier mapping
            beats a later one. Several ``<<`` in one mapping are applied in
            turn, a later one over an earlier one. This is PyYAML 6.0.3's code,
            but goes into each merged mapping once, holds it once while the ``<<``
            keys are read, and keeps one copy of each pair.

            PyYAML 6.0.4 uses the later mapping of a list, except where two of
            its mappings share one key node (``&k threads`` and ``*k``). 6.0.5
            uses the later one only where they share one. In a mapping that is
            itself merged in, both can use a key that ``<<`` brought into that
            mapping over the mapping's own, where the two are one key node. Of
            several ``<<`` in one mapping, 6.0.5 applies only the last. Each of
            these could turn the policy gate off (#1799), so PyYAML's merge is
            not called. PyYAML still parses the file and builds the values.
            """
            merge_tag = "tag:yaml.org,2002:merge"
            # On a mapping's first visit, before its `<<` is taken out below.
            if self._own_keys is not None and node not in self._own_keys:
                self._own_keys[node] = [k for k, _ in node.value if k.tag != merge_tag]
            # The pairs of each merged mapping, by the id of their list. A copy for
            # each mention took 901 MB for an 81 KB file. The list itself is held,
            # so it stays alive and no other list can get its id.
            merged: dict[int, list[Any]] = {}
            index = 0
            while index < len(node.value):
                key_node, value_node = node.value[index]
                if key_node.tag == merge_tag:
                    # Taken out first, so a mapping that merges itself ends.
                    del node.value[index]
                    if isinstance(value_node, YamlModule.MappingNode):
                        if value_node not in self._flattened:
                            self.flatten_mapping(value_node)
                        found = [value_node.value]
                    elif isinstance(value_node, YamlModule.SequenceNode):
                        found = []
                        for subnode in value_node.value:
                            if not isinstance(subnode, YamlModule.MappingNode):
                                raise YamlModule.constructor.ConstructorError(
                                    "while constructing a mapping",
                                    node.start_mark,
                                    "expected a mapping for merging, but found "
                                    f"{subnode.id}",
                                    subnode.start_mark,
                                )
                            if subnode not in self._flattened:
                                self.flatten_mapping(subnode)
                            found.append(subnode.value)
                        found.reverse()  # The earlier mapping's pairs last
                    else:
                        raise YamlModule.constructor.ConstructorError(
                            "while constructing a mapping",
                            node.start_mark,
                            "expected a mapping or list of mappings for merging, "
                            f"but found {value_node.id}",
                            value_node.start_mark,
                        )
                    for value in found:
                        merged.pop(id(value), None)  # One named again moves last
                        merged[id(value)] = value
                elif key_node.tag == "tag:yaml.org,2002:value":
                    key_node.tag = "tag:yaml.org,2002:str"
                    index += 1
                else:
                    index += 1
            merge = [pair for value in merged.values() for pair in value]
            if merge:
                # One pair, merged more than once, is kept at its last place. Two
                # mappings that both merged a third hold its pairs in two lists,
                # and each level that merges two such would double the copies
                # otherwise, as in 6.0.3. Pairs that share a key node and not a
                # value all stay, so every value is still built, and checked.
                seen: set[tuple[int, int]] = set()
                pairs = []
                for pair in reversed(merge + node.value):
                    copy = (id(pair[0]), id(pair[1]))
                    if copy not in seen:
                        seen.add(copy)
                        pairs.append(pair)
                pairs.reverse()
                node.value = pairs
            # Not before: a mapping that merges itself can still have a `<<` to read.
            self._flattened.add(node)

        def construct_mapping(self, node: Any, deep: bool = False) -> Any:
            if node is not self._top:
                return super().construct_mapping(node, deep=deep)
            self._own_keys = {}
            self.flatten_mapping(node)  # PyYAML's own call then changes nothing
            own_keys, self._own_keys = self._own_keys, None
            mapping = super().construct_mapping(node, deep=deep)
            built = self.constructed_objects  # The key each key node gave above
            for owner, keys in own_keys.items():  # The top-level mapping first
                count = sum(built.get(key) == "fail_on" for key in keys)
                if count > 1:
                    self.repeated_fail_on = (count, owner is not node)
                    break
            return mapping


def load_config(path: str | None) -> Config:
    """Load and parse JMo Security configuration from YAML file.

    Reads jmo.yml configuration file and returns parsed Config dataclass with
    tool selection, output formats, and per-tool overrides.

    Args:
        path (str | None): Path to jmo.yml configuration file, or None for defaults

    Returns:
        Config: Parsed configuration dataclass with keys:
            - tools (list): Enabled security tools
            - outputs (list): Output format selection
            - per_tool (dict): Per-tool overrides
            - email (dict): Email notification settings
            - schedule (dict): Scheduled scan settings

    Raises:
        None: Returns default Config() if path is None, file missing, or YAML error

    Example:
        >>> config = load_config(None)  # Returns defaults
        >>> config.tools == list(TOOL_MATRIX)
        True

    Note:
        If jmo.yml not found or YAML library missing, returns default Config with empty values.
        All configuration fields are optional and have sensible defaults.

    """
    if not path:
        return Config()
    p = Path(path)
    # Python 3.12 and 3.13 propagate PermissionError (and other OSErrors besides
    # FileNotFoundError / NotADirectoryError) from Path.exists(); 3.14 returns
    # False. Treat any OSError on the probe as "config not accessible, use
    # defaults" — this is consistent with the docstring's "Raises: None"
    # contract. Without it, this breaks when a jmo scan is invoked from a
    # directory the process can't traverse (e.g., Docker bind mount with UID
    # mismatch between host and container). See release.rules.md.
    try:
        if not p.exists():
            return Config()
    except OSError:
        return Config()
    if yaml is None:
        return Config()
    text = p.read_text(encoding="utf-8")
    loader = _ConfigLoader(text)
    try:
        data = loader.get_single_data() or {}
    finally:
        loader.dispose()
    if not isinstance(data, dict):
        # A jmo.yml holding a list or a scalar is not a config. Every reader
        # below assumes a mapping, so this used to die on `data.get(...)` with
        # an AttributeError from inside a function whose docstring says it
        # raises nothing. Say what happened and fall back to defaults.
        logger.warning(
            f"{p} does not contain a top-level mapping "
            f"(found {type(data).__name__}); ignoring it and using defaults"
        )
        # The defaults could leave a gate off that the file meant to turn on,
        # so the commands that read `invalid` refuse it (#1774).
        refused = Config()
        refused.invalid.append(
            f"Cannot use the config file {p}: its top level is not a mapping "
            f"of settings (found {type(data).__name__})"
        )
        return refused
    _warn_unrecognised_config_keys(p, data)
    cfg = Config()
    if isinstance(data.get("tools"), list):
        # Validated, and split on commas, where a scan reads it
        # (`parse_tool_names`), so a bad entry fails the scan with its name
        # rather than every command that happens to load this file.
        cfg.tools = [str(x) for x in data["tools"]]
        cfg.tools_from_file = True
    if isinstance(data.get("outputs"), list):
        cfg.outputs = [str(x) for x in data["outputs"]]
    if isinstance(data.get("fail_on"), str):
        cfg.fail_on = data["fail_on"].upper()
    if data.get("fail_on") not in (None, "") and cfg.fail_on not in SEVERITY_ORDER:
        cfg.invalid.append(
            f"fail_on in {p} is {_shown(data['fail_on'])}, which is not a severity. "
            f"Use one of {', '.join(SEVERITY_ORDER)}, or leave it empty for no "
            "threshold"
        )
    if loader.repeated_fail_on:
        count, merged = loader.repeated_fail_on
        where = "in a mapping that '<<' merges into" if merged else "at"
        cfg.invalid.append(
            f"fail_on is written {count} times {where} the top level of {p}, so "
            "JMo cannot tell which severity threshold you meant"
        )
    # threads: optional positive int, 'auto' string, or None
    # <=0 or missing -> None (auto-detect)
    tval = data.get("threads")
    if isinstance(tval, str) and tval.lower() == "auto":
        cfg.threads = "auto"
    elif isinstance(tval, int) and tval > 0:
        cfg.threads = tval
    # memory_budget_mb: a positive int; anything else leaves the default.
    budget = data.get("memory_budget_mb")
    if isinstance(budget, int) and not isinstance(budget, bool) and budget > 0:
        cfg.memory_budget_mb = budget
    # include/exclude
    if isinstance(data.get("include"), list):
        cfg.include = [str(x) for x in data["include"]]
    if isinstance(data.get("exclude"), list):
        cfg.exclude = [str(x) for x in data["exclude"]]
    # timeout
    tv = data.get("timeout")
    if isinstance(tv, int) and tv > 0:
        cfg.timeout = tv
    # log_level
    if isinstance(data.get("log_level"), str):
        lvl = str(data["log_level"]).upper()
        if lvl in ("DEBUG", "INFO", "WARN", "ERROR"):
            cfg.log_level = lvl
    # per_tool overrides
    if isinstance(data.get("per_tool"), dict):
        cfg.per_tool = data["per_tool"]
        _warn_v1_semgrep_entry(p, cfg.per_tool)
        _warn_removed_tool_entries(p, cfg.per_tool)
    # retries (int for backward compat, or dict for typed config)
    rv = data.get("retries")
    if isinstance(rv, int) and rv >= 0:
        cfg.retries = rv
    elif isinstance(rv, dict):
        cfg.retries = RetryConfig(
            max_attempts=rv.get("max_attempts", 2),
            timeout_retries=rv.get("timeout_retries", 1),
            backoff_base=float(rv.get("backoff_base", 1.0)),
            backoff_max=float(rv.get("backoff_max", 5.0)),
            retry_on_timeout=rv.get("retry_on_timeout", True),
            retry_on_crash=rv.get("retry_on_crash", True),
            retry_on_parse_error=rv.get("retry_on_parse_error", False),
        )
    # profiling thread recommendations
    if "profiling" in data and isinstance(data["profiling"], dict):
        prof = data["profiling"]
        if isinstance(prof.get("min_threads"), int) and prof["min_threads"] > 0:
            cfg.profiling_min_threads = prof["min_threads"]
        if isinstance(prof.get("max_threads"), int) and prof["max_threads"] > 0:
            cfg.profiling_max_threads = prof["max_threads"]
        if isinstance(prof.get("default_threads"), int) and prof["default_threads"] > 0:
            cfg.profiling_default_threads = prof["default_threads"]

    # Deduplication configuration
    cfg.deduplication = _deduplication_from_yaml(data.get("deduplication"), p)

    # Policy configuration (Feature #5, v1.0.0)
    cfg.policy = _policy_from_yaml(data.get("policy"), p)
    if "policy" in data:
        cfg.policy.invalid.extend(_repeated_policy_keys(yaml.SafeLoader(text), p))

    return cfg


def config_file_problem(path: str | None, named: bool) -> str | None:
    """Why the config file at ``path`` cannot be used, or None (#1774).

    ``named``: ``--config`` gave the path. A file named there must be one JMo
    can open, and ``jmo.yml`` by default may be absent, which means the
    defaults. Either way, a file that is there and cannot be opened, or a link
    that leads nowhere, is a problem: the defaults in its place could leave a
    gate off that the file turns on. A folder JMo cannot search hides an
    unnamed ``jmo.yml``, which then means the defaults, as before.

    It never reads the file, and opens only a regular file. What the file
    holds is judged where it is loaded.
    """
    if path in (None, ""):
        return "--config names no file: give a config file's path" if named else None
    try:
        mode = os.stat(path).st_mode
    except OSError as exc:
        if os.path.lexists(path):
            # Its target is not shown: the repository holding the link chose it.
            return (
                f"Cannot use the config file {path}: it is a link, and the file "
                "it leads to cannot be reached"
            )
        if not named:
            return None
        reason = exc.strerror
    else:
        if not stat.S_ISREG(mode):
            return None  # A pipe, a device or a folder, as before
        try:
            # Not blocking: should a pipe take the file's place after the
            # stat, this open does not wait for a writer.
            os.close(os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)))
            return None
        except OSError as exc:
            reason = exc.strerror
    return f"Cannot use the config file {path}: {reason}"


def load_config_with_env_overrides(path: str | None) -> Config:
    """Load configuration with environment variable overrides.

    Environment variables take highest precedence:
    1. CLI arguments (handled by caller)
    2. Environment variables (this function)
    3. jmo.yml config file
    4. Built-in defaults
    """
    config = load_config(path)

    # Override policy settings from environment. A variable that is set and
    # blank is not set: the value from jmo.yml stands.
    policy = config.policy
    policy.enabled = _policy_switch(
        os.getenv("JMO_POLICY_ENABLED"),
        policy.enabled,
        "JMO_POLICY_ENABLED",
        policy.invalid,
    )
    policy.auto_evaluate = _policy_switch(
        os.getenv("JMO_POLICY_AUTO_EVALUATE"),
        policy.auto_evaluate,
        "JMO_POLICY_AUTO_EVALUATE",
        policy.invalid,
    )
    policy.fail_on_violation = _policy_switch(
        os.getenv("JMO_POLICY_FAIL_ON_VIOLATION"),
        policy.fail_on_violation,
        "JMO_POLICY_FAIL_ON_VIOLATION",
        policy.invalid,
    )
    policy.default_policies = _policy_names(
        os.getenv("JMO_POLICY_DEFAULT_POLICIES"),
        policy.default_policies,
        "JMO_POLICY_DEFAULT_POLICIES",
        policy.invalid,
    )

    if os.getenv("JMO_POLICY_OPA_BINARY"):
        config.policy.opa["binary"] = os.getenv("JMO_POLICY_OPA_BINARY", "opa")

    if os.getenv("JMO_POLICY_OPA_TIMEOUT"):
        try:
            timeout = int(os.getenv("JMO_POLICY_OPA_TIMEOUT", "30"))
            if _usable_opa_timeout(timeout):
                config.policy.opa["timeout"] = timeout
        except ValueError:
            pass  # Keep existing timeout if invalid

    # Override deduplication settings from environment
    dedup = config.deduplication
    dedup.similarity_threshold = dedup_threshold_from_env(dedup.similarity_threshold)

    return config
