"""Every scanner in the matrix, declared once (v2.0.0 Phase 3).

A `ToolDescriptor` says, for one tool: which target types it reads and the
command line for each, what content it needs before it is worth running, how
it spells "skip this directory", its timeout floor, how to probe its version,
the empty-result shape of its output, and whether its output says how many
files it examined. The six scan jobs iterate this table
(`scripts/cli/scan_jobs/tool_loop.py`); `tool_registry`, `scan_utils` and
`tool_manager` derive their tables from it.

Before this module a tool was spread over eleven tables in four modules and
eighteen hand-written `if "<tool>" in tools:` blocks, and nothing checked that
they agreed. They did not: nuclei was "valid" for GitLab targets while the
GitLab job had no code path for it, and hadolint and shellcheck, with no
Dockerfile or script to read, returned nothing at all instead of a row (#1227).

This module is `core`: it imports nothing from `scripts.cli`. Exclusion
arguments are rendered by the scan loop from each descriptor's declared style
and handed in through `ScanContext`, so a builder only splices them.
"""

from __future__ import annotations

import http.client
import json
import logging
import re
import ssl
import subprocess
import sys
import tomllib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from enum import StrEnum
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

import yaml

from scripts.core import osv_database, rule_bundle
from scripts.core.scan_timings import LeftOut, Reason
from scripts.core.stat_probe import probe_exists

logger = logging.getLogger(__name__)

# Directories holding code the scanned repository does not own: an installed
# virtualenv, a fetched `node_modules`, a vendored third-party tree. Scanning
# them buries the repository's own findings in dependency noise and costs most
# of the scan's budget. Measured at 3ffc73a8: 36,705 files on disk to analyse
# 985 tracked ones, and trivy, semgrep and checkov each hitting the 300 s cap
# and contributing nothing (#1080).
#
# Deliberately absent: `dist`, `build`, `target`, and any tool's output
# directory. Those hold the repository's own build output, and a user who
# points JMo at a release tree means it. (opengrep skips `build/`, `dist/`,
# `test/` and `tests/` inside the target anyway, by a built-in list: measured
# on 1.32.0, a tree holding each beside `src/` and `docs/` scanned only those
# two. Its `--x-ignore-semgrepignore-files` turns the list off. The list is
# matched against the path opengrep is handed, so its row runs from inside the
# target, which it names `.`: an ancestor of the target is then in no path.
# Inside a git repository 2.1.0 matches `--exclude` and rule `paths:` from the
# repository's root instead, so there a target under one of these names reads
# nothing (docs/KNOWN_LIMITATIONS.md).)
VENDORED_DIRS: tuple[str, ...] = (
    ".git",
    "node_modules",
    "vendor",
    ".venv",
    "venv",
)

# jmo.yml configures flags per *tool*, but trivy's flag surface is per
# *subcommand*. Measured against trivy 0.70.0: `trivy config` is the only one
# that rejects --no-progress, and it rejects it fatally at argument parsing.
# Only value-less flags belong here: dropping one must never orphan a value.
TRIVY_UNSUPPORTED_FLAGS: dict[str, frozenset[str]] = {
    "config": frozenset({"--no-progress"}),
}


def filter_trivy_flags(subcommand: str, flags: Iterable[str]) -> list[str]:
    """Drop configured trivy flags that `subcommand` does not accept."""
    flags = list(flags)
    unsupported = TRIVY_UNSUPPORTED_FLAGS.get(subcommand)
    if not unsupported:
        return flags
    kept = [f for f in flags if f not in unsupported]
    dropped = [f for f in flags if f in unsupported]
    if dropped:
        logger.warning(
            "trivy %s does not accept %s; dropping so the scan can run.",
            subcommand,
            ", ".join(dropped),
        )
    return kept


# A fallback invocation's output file. The scan loop removes every file of this
# shape a tool left in its directory before the tool runs again: their number
# follows the inputs, and the report reads whatever is there.
PART_OUTPUT = "{tool}.part{n}.json"


def is_batch_launcher(executable: str | Path) -> bool:
    """Whether Windows runs `executable` through cmd.exe.

    `CreateProcess` cannot execute a `.bat`/`.cmd` file itself: it hands the
    whole command line to `cmd.exe /c`, which re-reads `& | ^ < > %` in every
    argument whatever its quoting (#1403). checkov resolves to `checkov.cmd`
    and zap to `zap.bat` there; every other tool to an `.exe`.
    """
    return Path(executable).suffix.lower() in (".bat", ".cmd")


# The long-path (`\\?\`) and device (`\\.\`) prefixes of a drive letter, either
# separator: `\\?\C:\x` is the local `C:\x`, not a share.
_DRIVE_PREFIX = re.compile(r"^[\\/]{2}[?.][\\/](?=[A-Za-z]:)")


def is_unc(path: str | Path) -> bool:
    """Whether `path` is a UNC path (`\\\\server\\share\\...`), which cmd.exe
    refuses as its working directory: it starts in `C:\\Windows` instead.
    Read as a Windows path on every platform; elsewhere no path is one. The
    long-path and device spellings of a drive (`\\\\?\\C:\\x`, `\\\\.\\C:\\x`) start
    `\\\\` too and are local, not UNC (#1428); `\\\\?\\UNC\\...` is a share."""
    text = str(path)
    return not _DRIVE_PREFIX.match(text) and PureWindowsPath(text).drive.startswith(
        "\\\\"
    )


def plain_drive(path: Path) -> Path:
    """`path` without a long-path or device prefix on its drive letter:
    `\\\\?\\C:\\x` is `C:\\x`. For a batch launcher's working directory, since
    whether cmd.exe starts in a `\\\\?\\` directory is not measured, and it
    refuses every other one that starts `\\\\` (#1428). Anything else as given."""
    text = str(path)
    return Path(_DRIVE_PREFIX.sub("", text)) if _DRIVE_PREFIX.match(text) else path


class ExclusionStyle(StrEnum):
    """How a tool is told to skip a directory. Measured per tool, never guessed.

    The style cannot be inferred from the flag's name. trivy and checkov both
    take a repeatable `--flag VALUE`, and the value that works is opposite:
    trivy's is a glob anchored at the scan root (`**/vendor` for any depth);
    checkov's is a Python regex matched with `re.search` against the whole
    (absolute) path, so a bare name is a substring match everywhere -
    `vendor` also drops `vendor-accounts.tf`, and a repository living under a
    `vendor/` directory scans nothing at all (#1313). checkov's value is
    rendered `[\\/]NAME$`, the name escaped, by `checkov_skip_path_pattern`
    (`scripts/cli/scan_utils.py`) - see that function for why it is not the
    `(^|[\\/])NAME([\\/]|$)` shape trufflehog uses. `**` does not
    compile as a regex at all and is dropped without a word either way. syft
    rejects a bare name outright (rc 1: "must start with one of:
    './', '*/', or '**/'"), and `./results` covers only the root copy
    (measured 2026-09-25).
    """

    INLINE = "inline"  # one `--flag=NAME` per directory
    SEPARATE = "separate"  # one `--flag **/NAME` pair per directory
    # One `--flag PATTERN` pair per directory: checkov only. The pattern is
    # `[\\/]NAME$`, the name escaped (`checkov_skip_path_pattern`) - not a
    # bare name (#1313, a substring match) and not `(^|[\\/])NAME([\\/]|$)`
    # (crashes checkov on Windows and on every platform, see that function).
    REGEX = "regex"
    PATTERN_FILE = "pattern_file"  # a generated file of regexes, one flag
    # A generated config file, one flag: gitleaks has no exclude flag at all,
    # only a config's `[[allowlists]] paths`.
    CONFIG_FILE = "config_file"
    WALK = "walk"  # JMo walks the tree and hands the tool its files
    NOT_FILESYSTEM = "not_filesystem"  # reads a URL, never a directory


class FlagGrammar(StrEnum):
    """The parser that reads a tool's command line (#1335).

    It decides which spellings of a reserved flag reach the tool, so a user's
    `per_tool.<tool>.flags` is checked against what that tool will read. One
    list for every tool could not be: trivy
    reads `-qftable` as `-q -f table`, which matches no listed token (42
    findings to 0, rc 0, measured). Measured per parser, on the tools named
    beside each.
    """

    PFLAG = "pflag"  # cobra's: trivy, syft, gitleaks
    KINGPIN = "kingpin"  # trufflehog
    CMDLINER = "cmdliner"  # opengrep
    GETOPT = "getopt"  # Haskell's GetOpt: shellcheck
    OPTPARSE_APPLICATIVE = "optparse-applicative"  # hadolint
    ARGPARSE = "argparse"  # checkov (configargparse), JMo's own runners
    CLAP = "clap"  # zizmor
    # Go's flag package and what reads alike: nuclei (goflags), osv-scanner
    # (urfave/cli, measured to read `-format` and reject `-ftable` the same way).
    GO_FLAG = "go-flag"
    ZAP = "zap"  # zap's own: single-dash names, each a whole token

    @property
    def clusters(self) -> bool:
        """Short flags chain and take a value attached: trufflehog reads
        `-jx ex.txt` as `-j -x ex.txt`, zizmor `-qcfile` as `-q -c file`."""
        return self not in (FlagGrammar.GO_FLAG, FlagGrammar.ZAP)

    @property
    def abbreviates(self) -> bool:
        """A long option's unique prefix is that option: checkov reads
        `--output-f=x` as `--output-file-path`, shellcheck `--fo=tty` as
        `--format=tty`. opengrep, hadolint and zizmor reject `--outp` and
        `--form` themselves."""
        return self in (FlagGrammar.GETOPT, FlagGrammar.ARGPARSE)

    @property
    def either_dash(self) -> bool:
        """`-name` and `--name` are one flag (osv-scanner's `-format table`),
        and nothing chains: `-ftable` is "flag provided but not defined"."""
        return self is FlagGrammar.GO_FLAG

    @property
    def negates(self) -> bool:
        """`--no-X` sets X, so it repeats a flag JMo passes (`--no-json`:
        "flag 'json' cannot be repeated")."""
        return self is FlagGrammar.KINGPIN

    @property
    def refuses_repeats(self) -> bool:
        """A flag given twice is an error, so every flag JMo passes is the
        row's: trufflehog "flag 'exclude-paths' cannot be repeated", zizmor
        "the argument '--offline' cannot be used multiple times" (rc 2),
        opengrep "option '--json' cannot be repeated". A list option (opengrep's
        `--config`, `--exclude`) is the exception. The others take a repeat:
        zap ran `-cmd -cmd`, hadolint printed a second `-f json` report."""
        return self in (FlagGrammar.KINGPIN, FlagGrammar.CLAP, FlagGrammar.CMDLINER)


class Reserved(StrEnum):
    """Why a flag is JMo's and not the user's: what its refusal says (#1335)."""

    OUTPUT = (
        "it decides where the tool writes or what it writes, which the report "
        "phase reads"
    )
    # JMo passes it, and the parser refuses it twice or the user's replaces it.
    PASSED = "JMo already passes it, and a second one fails the run or replaces JMo's"
    # True of every such flag: checkov's --soft-fail and hadolint's --no-fail
    # exit 0 (measured), so "fails a run that worked" was not.
    EXIT_CODE = (
        "it changes the exit code JMo reads to tell a run that worked from one "
        "that did not. JMo's own --fail-on (jmo ci, jmo report) sets the "
        "failure threshold"
    )
    TARGET = "it would point the scan at another target"
    VERIFY = (
        "JMo already passes it, and trufflehog refuses it twice. Set "
        "per_tool.trufflehog.verify: true to verify secrets"
    )
    DOWNLOAD = "it downloads during the scan. `jmo tools update` fetches the databases"


def _reserve(**why: Iterable[str]) -> dict[str, Reserved]:
    """A row's `reserved_flags`, grouped by the `Reserved` member named:
    `_reserve(OUTPUT=("-f", "--format"), EXIT_CODE=("--exit-code",))`."""
    return {flag: Reserved[name] for name, flags in why.items() for flag in flags}


@dataclass(frozen=True)
class ScanContext:
    """What one tool's builder and trigger see for one target."""

    tool: str
    target_type: str
    target: Any  # Path (repo, iac), str (image, url), Mapping (k8s)
    out_dir: Path
    binary: str = ""
    # `per_tool.<tool>.flags` reach the tree's run and `history_flags` git
    # history's: each mode rejects flags the other needs (#1327, measured:
    # trufflehog filesystem exits 1 on `--since-commit`, gitleaks git 126 on
    # `--follow-symlinks`).
    flags: tuple[str, ...] = ()
    history_flags: tuple[str, ...] = ()
    tool_config: Mapping[str, Any] = field(default_factory=dict)
    exclusion_args: tuple[str, ...] = ()
    # The same exclusions for a git-history invocation, where they differ:
    # trufflehog's git mode reports repository-relative paths, so its patterns
    # cannot be anchored below the scan root (G1).
    history_exclusion_args: tuple[str, ...] = ()
    # Whether this target's git history is read (`read_history`, once per
    # target by the scan loop).
    history: bool = False
    files: tuple[str, ...] = ()
    iter_files: Callable[[], Iterator[Path]] | None = None
    # The plan the scan loop wrote for a row that reads one
    # (`ToolDescriptor.automation_plan`): zap's target, jobs and report.
    plan: Path | None = None

    @property
    def output(self) -> Path:
        return self.out_dir / f"{self.tool}.json"

    @property
    def history_output(self) -> Path:
        """A git-history invocation's file. The report maps an output to its
        tool by the name before the first dot, so it reaches the same adapter."""
        return self.out_dir / f"{self.tool}.git.json"

    def part_output(self, n: int) -> Path:
        """The file of a fallback's `n`th invocation (`Fallback`). It reaches
        the tool's adapter as `history_output` does."""
        return self.out_dir / PART_OUTPUT.format(tool=self.tool, n=n)

    def any_file(self, predicate: Callable[[Path], bool]) -> bool:
        """Stop at the first file of the pruned walk that satisfies `predicate`."""
        if self.iter_files is None:
            return False
        return any(predicate(p) for p in self.iter_files())


def read_history(root: Path) -> tuple[bool, str]:
    """Whether a target's git history can be read, and if not, why.

    ``(False, "")`` when there is no `.git` at all: nothing to say. Otherwise
    one git probe decides, since both ways it goes wrong are silent:

    - **A shallow clone.** Its oldest commit holds the whole tree, so both
      tools name that commit, and its author, as having added every secret in
      it (measured: a `--depth 1` clone blamed whoever wrote HEAD). GitLab
      targets and `actions/checkout` both clone with depth 1.
    - **A git that cannot read it** ("dubious ownership" in a container, a
      worktree whose gitdir is not mounted). gitleaks' git mode then exits 0
      with "0 commits scanned", and its row read `ran` (measured).

    `.git` is a file in a worktree or a submodule. A root that cannot be
    searched is not one with no `.git`, so it is named too; Python 3.14's
    `exists()` returns False for both (#1747), hence `probe_exists`.
    """
    try:
        if not probe_exists(Path(root) / ".git"):
            return False, ""
    except OSError as exc:
        return False, f"its .git could not be checked: {exc}"
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-shallow-repository"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"git could not run: {exc}"
    answer = result.stdout.strip()
    if result.returncode != 0:
        lines = [line for line in result.stderr.splitlines() if line.strip()]
        return False, "git cannot read it: " + (
            lines[-1] if lines else f"exit {result.returncode}"
        )
    if answer == "true":
        return False, (
            "a shallow clone, whose oldest commit would be named as adding "
            "every secret in it; fetch its full history to read it"
        )
    if answer != "false":
        return False, f"git could not tell whether it is a shallow clone: {answer!r}"
    return True, ""


@dataclass(frozen=True)
class Invocation:
    """One command line. A tool may have more than one (PR C: git history)."""

    command: tuple[str, ...]
    output_file: Path
    capture_stdout: bool
    ok_return_codes: tuple[int, ...]
    # Whether a run with another exit code finished too, from that code and its
    # stderr, for a tool whose one code means several things (osv-scanner's 127).
    # Not set: no other code is accepted.
    accepts: Callable[[int, str], bool] | None = None
    # zap.bat resolves its jar against the working directory: run from anywhere
    # else, it fails with "Unable to access jarfile zap-2.17.0.jar" (measured).
    # checkov runs from its target, so the target's path is not an argument.
    cwd: Path | None = None
    # Which of a tool's invocations this is, for a failed row to name.
    label: str = ""
    # Merged over the environment the runner builds for the child.
    env: Mapping[str, str] | None = None
    # The child's temporary directory, made for the run and removed after it
    # (`ToolDefinition.temp_dir`).
    temp_dir: Path | None = None
    # What to run instead when this invocation fails in one known way.
    fallback: Fallback | None = None
    # The files it was handed, `/`-separated and relative to `cwd`, for a row
    # to name the ones the tool could not read (`ToolDescriptor.unread_inputs`)
    # and what it did not check in the others (`ToolDescriptor.left_out`).
    inputs: tuple[str, ...] = ()
    # What the row is when this run examined 0 files, if the command line is
    # what limits it to a set that can be empty (opengrep's `--baseline-commit`).
    # Not set: 0 files is a failure, `EXAMINED_ZERO`.
    skip_if_empty: SkipIfEmpty | None = None
    # What this run reserves of the scan's memory budget, where its command
    # line sets it (zap's heap, `zap_heap`). Not set: the descriptor's class.
    memory_mb: int | None = None


@dataclass(frozen=True)
class SkipIfEmpty:
    """The row a run that examined 0 files gets, when its command line asks for
    a set of files that may be empty: `skipped:<reason>`, `detail` saying which
    ask it was. Without it, a tool that read nothing is `failed:examined 0 files`
    (G2, #1231): the target was there and went unscanned."""

    reason: Reason
    detail: str


@dataclass(frozen=True)
class Fallback:
    """Run `invocations` instead of an invocation that exited with one of
    `returncodes` and wrote `stderr_marker` to stderr.

    For a tool that reads many inputs in one run and loses all of them to one
    it cannot read (osv-scanner: a truncated lockfile, rc 127, no output). One
    run per input then costs only the bad one's findings, and the row names
    each invocation that failed by its `label`. Each writes its own output
    (`ScanContext.part_output`).
    """

    returncodes: tuple[int, ...]
    stderr_marker: str
    invocations: tuple[Invocation, ...]


@dataclass(frozen=True)
class Shortfall:
    """What a tool's pre-run check (`ToolDescriptor.precheck`) found it cannot
    read. The row fails with `reason`, `detail` naming what was left out,
    whatever the run does; the tool runs on `files` only, and with none left
    it does not run at all."""

    reason: Reason
    detail: str
    files: tuple[str, ...]


@dataclass(frozen=True)
class VersionProbe:
    """How `jmo tools check` reads the installed version."""

    pattern: re.Pattern[str]
    # None: `<binary> --version`. A mapping is keyed by platform, with "default".
    command: list[str] | dict[str, list[str]] | None = None
    # None: tool_manager's default budget.
    timeout: int | None = None


@dataclass(frozen=True)
class NothingRead:
    """How a tool says it was handed inputs and read none of them: a run that
    exited with `returncode` and wrote `stderr_marker` to stderr is `skipped`
    with `reason`, not `failed` (zizmor: rc 3, "no inputs collected")."""

    returncode: int
    stderr_marker: str
    reason: Reason


# `(stderr, the files it was handed)` -> each file the tool did not read, with
# why. A tool that drops an invalid input and audits the others exits 0 and
# says so only on stderr.
UnreadInputs = Callable[[str, Sequence[str]], dict[str, str]]

# `(stderr, the folder it ran in, the files it was handed)` -> what the tool says
# it did not check in those files. Asked after the run, of each run that worked.
LeftOutOf = Callable[[str, Path, Sequence[str]], tuple[LeftOut, ...]]

Builder = Callable[[ScanContext], list[Invocation]]
Trigger = Callable[[ScanContext], Reason | None]
Precheck = Callable[[ScanContext], Shortfall | None]


@dataclass(frozen=True)
class ToolDescriptor:
    name: str
    # target type -> the command lines for it. The keys are the tool's target
    # types; a GitLab target runs the repository builders on its clone.
    invocations: Mapping[str, Builder]
    version_probe: VersionProbe
    exclusion_style: ExclusionStyle
    # The parser that reads its command line: which other spellings of a
    # reserved flag reach it (`reserved_spelling`).
    flag_grammar: FlagGrammar
    exclusion_flag: str | None = None
    # The flag that keeps the tool out of an in-tree results directory, from
    # the scan root and that directory (both resolved), for a tool handed its
    # exact path (opengrep). None: a tool with an `exclusion_flag` is given the
    # directory's name, as its other exclusions, which also skips every
    # directory of that name.
    results_exclusion: Callable[[Path, Path], str] | None = None
    # Flags a user's `per_tool` flags may not set, each with why (`Reserved`):
    # this tool's own spellings of what decides where and how it writes, of
    # its exit code, and of what JMo passes when its parser refuses a repeat
    # (#1325, #1335). Per tool, since one tool's reserved flag is another's
    # option (opengrep's `-f` is `--config`, and gitleaks' `-r` is nuclei's
    # `-resolvers`).
    reserved_flags: Mapping[str, Reserved] = field(default_factory=dict)
    # Its short flags that take no value. A clustering parser chains them, so
    # a reserved short flag can follow one: `-qftable` is trivy's `-q -f table`.
    short_switches: frozenset[str] = frozenset()
    # VENDORED_DIRS entries this tool is told to skip (the results directory
    # is excluded for every filesystem tool regardless).
    excluded_vendored: tuple[str, ...] = VENDORED_DIRS
    # Content the tool needs: walk-fed file patterns, or a predicate.
    file_patterns: tuple[str, ...] = ()
    # For a walk-fed tool that decides by the exact file name: the walk's glob
    # ignores case on Windows, so what it found is checked again by name.
    accepts_name: Callable[[str], bool] | None = None
    no_files_reason: Reason | None = None
    trigger: Trigger | None = None
    # Run once the content is known to be there: what the tool cannot read
    # of it, or what it cannot be run without or on (zap's jar, checkov on a
    # UNC path; both Windows), fails the row before it runs (a trigger can
    # only skip).
    precheck: Precheck | None = None
    # What starts in place of the batch launcher (`.bat`/`.cmd`) the tool
    # resolved to, from that launcher; None when nothing can. zap's `zap.bat`
    # is replaced by its java line (`zap_java`), so cmd.exe never reads zap's
    # arguments and `tool_flags` need not drop them (#1427).
    replaces_launcher: Callable[[Path], str | None] | None = None
    # The tool was handed files and read none of them: a skip, not a failure.
    nothing_read: NothingRead | None = None
    # Which of the files it was handed it did not read, from its stderr.
    unread_inputs: UnreadInputs | None = None
    # Which of the files it will be handed it reads only in part, decided
    # before it runs: file -> what it leaves out. Each is a WARNING, and the
    # row says it (zap: a site its scope leaves out; osv-scanner's npm note,
    # #1472, went when 2.7.1 checked those packages again).
    partly_read: Callable[[ScanContext], dict[str, str]] | None = None
    # What it left unchecked in the files it read, from its stderr and those
    # files. Each is a WARNING and an entry of the row and of the report
    # (osv-scanner: a dependency installed from git, #1985).
    left_out: LeftOutOf | None = None
    # Files in the scanned repository's root that the tool reads as its own
    # configuration. The repository then decides part of its own audit, so the
    # scan says so (#1363, as for gitleaks' `.gitleaks.toml`).
    own_config: tuple[str, ...] = ()
    # Where `own_config` is looked for, when the tool does not read it from the
    # scan root alone: osv-scanner reads it beside each lockfile it is handed,
    # checkov from the directory it runs in.
    own_config_dirs: Callable[[ScanContext], Sequence[Path]] | None = None
    # What a found file holds, for the announcement (default: that its settings
    # apply).
    own_config_detail: Callable[[Path], str] | None = None
    off_target_reason: Reason = Reason.NOT_FOR_TARGET
    timeout_floor: int = 0
    # A run's memory, in MB: its measured peak rounded up to the next 50
    # (`scripts/dev/peakmem.py`, the Phase 7 plan's Task B1 record). The scan's
    # memory gate admits a run while the running total plus this fits its
    # budget. Per run: a tool with two invocations (trufflehog's tree and
    # history) holds it twice when both run at once.
    memory_mb: int = 0
    # One run of it at a time in a scan, whatever its targets: zap allows one
    # process per home directory, and every zap run uses JMo's (#1422); trivy
    # runs share one cache directory (#1717).
    exclusive: bool = False
    binary: str | None = None  # executable name, where it differs from `name`
    # Ships inside JMo and runs on its interpreter: nothing to install, pin or
    # update, and its version is JMo's own.
    builtin: bool = False
    # Reads a repository's git history too, when `read_history` allows (G1).
    reads_history: bool = False
    # Takes its target, its jobs and where it reports from a plan file the
    # scan loop writes for each target (`ScanContext.plan`): zap (#1331).
    automation_plan: bool = False
    execution_commands: tuple[str, ...] = ()  # what must exist to execute it
    stub: Any = field(default_factory=dict)  # empty-result shape of its output
    # Files examined, read from the output file; None when it cannot tell.
    scanned_count: Callable[[Path], int | None] | None = None

    @property
    def target_types(self) -> frozenset[str]:
        types = set(self.invocations)
        if "repo" in types:
            types.add("gitlab")
        return frozenset(types)

    def reserved_spelling(self, token: str) -> tuple[str, bool] | None:
        """The reserved flag this tool's parser reads `token` as, and whether
        the token carries its value too (`-ftable`, `--format=table`); None
        for a token that sets none of them.

        A chained short flag is found by walking the letters after the dash:
        a no-value flag goes on to the next letter, and the first letter that
        takes a value ends the walk, taking the rest of the token, or the next
        token when nothing follows it (`-sqf` is trivy's severity `qf`). The
        token is refused when a letter on the way is reserved.
        """
        if not token.startswith("-"):
            return None
        grammar, reserved = self.flag_grammar, self.reserved_flags
        name, equals, _ = token.partition("=")
        inline = bool(equals)
        if name in reserved:
            # A no-value short flag leaves the next token alone.
            return name, inline or name in self.short_switches
        if grammar.either_dash:
            bare = name.lstrip("-")
            found = sorted(r for r in reserved if r.lstrip("-") == bare)
            return (found[0], inline) if found else None
        if name.startswith("--"):
            if grammar.negates and name.startswith("--no-"):
                negated = "--" + name.removeprefix("--no-")
                if negated in reserved:
                    return negated, inline
            if grammar.abbreviates and len(name) > 2:
                longer = sorted(r for r in reserved if r.startswith(name))
                if longer:
                    return longer[0], inline
            return None
        if grammar.clusters:
            # `-format` is `-f ormat` to a chaining parser, and its value
            # would be left a bare word: taken as `--format`, it goes too.
            if len(name) > 2 and "-" + name in reserved:
                return "-" + name, inline
            switch: str | None = None  # a reserved no-value flag passed over
            for at, letter in enumerate(token[1:], start=2):
                short = "-" + letter
                if short in self.short_switches:
                    if switch is None and short in reserved:
                        switch = short
                    continue
                if short in reserved:
                    return short, at < len(token)
                return (switch, at < len(token)) if switch else None
            return (switch, True) if switch else None
        return None


# --- content triggers ---------------------------------------------------------


_TERRAFORM_SUFFIXES = (".tf", ".tf.json", ".hcl")
_CFN_SUFFIXES = frozenset({".yaml", ".yml", ".json", ".template"})
# In each Unicode form: checkov detects the encoding of a file that is not
# UTF-8, and Windows PowerShell 5.1 writes UTF-16 with `>`.
_CFN_MARKERS = tuple(
    marker.encode(form)
    for marker in ("AWSTemplateFormatVersion", "AWS::")
    for form in ("utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be")
)
_CFN_PIECE_BYTES = 1024 * 1024


def _is_terraform(path: Path) -> bool:
    """A name that checkov's Terraform frameworks read. The name alone decides
    and nothing is opened, so a link or a special file counts too. So does
    every `.hcl` file, a lock file, Terragrunt's and Packer's included: checkov
    may find nothing there, which costs time, but an exception could leave a
    file unread without a word."""
    return path.name.endswith(_TERRAFORM_SUFFIXES)


def _is_cloudformation(path: Path, piece_bytes: int = _CFN_PIECE_BYTES) -> bool:
    """A YAML, JSON or `.template` file with a CloudFormation marker anywhere
    in it, since CloudFormation has no file name of its own. The bytes are
    searched as they are, for each marker in each Unicode form.

    The file is searched until a marker is found or it ends, with no limit on
    its size: a template past a limit would be missed without a word. It is
    read in pieces, so memory stays flat, and the end of each is kept in front
    of the next, so a marker across the border is found. Only a regular file,
    or a link to one, is opened: opening or reading a FIFO can block without
    end. A file that cannot be asked about or opened, or that fails to be read
    before a marker is found, does not count (`scan_record.SKIP_MEANS_CHECKED`
    allows for that).
    """
    if path.suffix not in _CFN_SUFFIXES:
        return False
    overlap = max(map(len, _CFN_MARKERS)) - 1
    kept = b""
    try:
        if not path.is_file():
            return False
        with path.open("rb") as fh:
            while piece := fh.read(piece_bytes):
                window = kept + piece
                if any(marker in window for marker in _CFN_MARKERS):
                    return True
                kept = window[-overlap:]
    except OSError:
        return False
    return False


def _iac_trigger(ctx: ScanContext) -> Reason | None:
    """Terraform or CloudFormation: what checkov's narrowed `--framework
    terraform terraform_json cloudformation` (the repository invocation) reads.

    Names are asked of the whole tree first, so a repository with one `.tf`
    file never has its JSON read. Not `.github/workflows`, which is zizmor's
    since Phase 4 (Task Z2). **Not Helm either**: `Chart.yaml` used to count,
    but no helm binary exists on the host or in the image and checkov disables
    the framework silently, so a chart-only repository reading checkov `ran`
    reported nothing.
    """
    if ctx.any_file(_is_terraform) or ctx.any_file(_is_cloudformation):
        return None
    return Reason.NO_IAC


def _native_trigger(ctx: ScanContext) -> Reason | None:
    """jmo-native reads JS/TS source, `.env` files, Firebase rules files and
    the root's `supabase/migrations/*.sql`, and nothing under the directories
    it prunes. Decided with the runner's own constants and functions, so the
    two cannot disagree about what it reads, letter case included."""
    # Imported here: the runner imports VENDORED_DIRS from this module.
    from scripts.core import native_checks

    root = Path(ctx.target)
    try:
        if native_checks.migration_files(root):
            return None
    except OSError:
        # The runner cannot read them either: run it, so the row fails and
        # says so rather than reading as a skip.
        return None

    def reads(path: Path) -> bool:
        parts = path.relative_to(root).parts
        if set(parts[:-1]) & native_checks.PRUNE_DIRS:
            return False
        return (
            path.suffix in native_checks.CODE_SUFFIXES
            or native_checks.is_env_file(path.name)
            or path.name in native_checks.RULES_FILE_NAMES
        )

    return None if ctx.any_file(reads) else Reason.NO_WEB_APP_FILES


def _opengrep_files(ctx: ScanContext) -> Iterable[Path | str]:
    """Every file of the scan's pruned walk (vendored trees and JMo's own
    results directory left out), or `ctx.files` for a context built without one,
    each relative to the target. Not `ctx.files` in a scan, which the loop caps
    at 300 sorted paths for the tools it hands files to: a language whose only
    file sorts after 300 of another's would lose its rules without a word.
    Relative, since generic.yaml's patterns read directory names: a repository
    cloned into `~/nginx/` is not an nginx repository."""
    root = Path(ctx.target)
    files = ctx.iter_files() if ctx.iter_files is not None else ctx.files
    for f in files:
        try:
            yield Path(f).relative_to(root)
        except ValueError:
            yield Path(f)


def _opengrep_trigger(ctx: ScanContext) -> Reason | None:
    """Skip a repository with no file the rule bundle has a rule for.

    A file is read when its name is one of a language the bundle covers, or
    when generic.yaml's rules read it (`rule_bundle.has_rules_for`: an nginx
    config, Bicep, Handlebars, Visualforce, `build.gradle`). `select_configs`
    always names `generic.yaml`, so that file is no evidence of its own.
    `generic.yaml` also holds two catch-all rules (a reverse shell, a
    bidirectional character) that read any file. A tree that no language and no
    generic pattern covers is skipped before opengrep starts, so those two are
    not run on it: a repository of only a README or a Makefile gets no scan
    from them (decided, R50).

    A `trigger` and not `file_patterns`: the scan loop's glob for `file_patterns`
    walks the whole tree once per pattern, vendored trees included (61 of
    them: 1.78 s on a tree holding 30,000 `node_modules` files, against 0.00 s
    for the pruned walk), and warns that every file past 300 was "NOT
    scanned", which is false for a tool handed the directory (measured on
    juice-shop: "911 matching files in juice-shop, scanning the first 300 -
    611 file(s) NOT scanned"). The user's own `configs` replace the bundle,
    and with it the languages: they may read what the bundle does not.
    """
    # A malformed value is let through, for the precheck to name: skipped here
    # it would read as a repository with no language (`configs: 0`).
    if ctx.tool_config.get("configs") or _configs_problem(ctx.tool_config):
        return None
    return (
        None
        if rule_bundle.has_rules_for(_opengrep_files(ctx))
        else Reason.NO_RULE_LANGUAGES
    )


# --- examined-files readers (G2, #1231) -----------------------------------------


def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_bytes().decode("utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def _opengrep_scanned(path: Path) -> int | None:
    """`paths.scanned`: 0 when its walk found nothing to read, which it reports
    as a run that worked (rc 0, no results). Measured on 1.32.0 for a target
    whose path was handed with a `tests/` component (its built-in ignore list;
    the row now hands it `.`), and on semgrep for a git-based walk that
    resolved to an enclosing repository with no tracked files (#1231, 0 vs 4).
    The same `[]` is what `--baseline-commit` writes when no changed file is one
    it scans: the output cannot tell the two apart, so the invocation says
    which it was (`Invocation.skip_if_empty`).
    The row's own run names its files relative to the target."""
    data = _load(path)
    if not isinstance(data, dict):
        return None
    scanned = (data.get("paths") or {}).get("scanned")
    return len(scanned) if isinstance(scanned, list) else None


# --- command lines ------------------------------------------------------------


def scan_root(target: Any) -> str:
    """The absolute root trufflehog is given, and its exclude patterns anchor on.

    One function for both, so they cannot disagree. Absolute because Go's
    `filepath.Join` cleans `./sub` to `sub`: a pattern anchored on `.`, which
    is what `--repo .` passes, would never match anything.
    """
    return str(Path(target).resolve())


def _asks_for_verified_results(flags: Sequence[str]) -> bool:
    """`--only-verified`, or `--results` naming `verified`. Unverified secrets
    are all there is under `--no-verification`, so either filter would report
    nothing, rc 0, row `ran` (measured, 3.97.1)."""
    for i, flag in enumerate(flags):
        if flag == "--only-verified":
            return True
        value = None
        if flag.startswith("--results="):
            value = flag.split("=", 1)[1]
        elif flag == "--results" and i + 1 < len(flags):
            value = flags[i + 1]
        if value is not None and "verified" in value.split(","):
            return True
    return False


def _verification(ctx: ScanContext, flags: Sequence[str]) -> tuple[str, ...]:
    """One trufflehog run's verification switch.

    Verification sends each candidate secret to its issuer, and git mode
    multiplies the candidates: off unless `per_tool.trufflehog.verify` is
    true (decided 2026-09-26), or that run's own flags ask for verified
    results (#1327: each run has its own).
    """
    verify = ctx.tool_config.get("verify") is True or _asks_for_verified_results(flags)
    return () if verify else ("--no-verification",)


def _run_temp_dir(label: str, out_dir: Path) -> Path:
    # tool_runner -> paths; imported here, as `tool_utils` is elsewhere.
    from scripts.core.tool_runner import run_temp_dir

    return run_temp_dir(label, out_dir)


def _trufflehog_repo(ctx: ScanContext) -> list[Invocation]:
    root = scan_root(ctx.target)
    invocations = [
        Invocation(
            command=(
                ctx.binary,
                "filesystem",
                root,
                "--json",
                "--no-update",
                *_verification(ctx, ctx.flags),
                *ctx.exclusion_args,
                *ctx.flags,
            ),
            output_file=ctx.output,
            capture_stdout=True,
            ok_return_codes=(0, 1),
            label="filesystem",
        )
    ]
    if ctx.history:
        # G1: history names the commit, so #1134's objection to a hit inside
        # `.git/objects` (no commit) does not apply. `file://C:/x` on Windows:
        # `file:///C:/x` doubles the drive (measured, 3.97.1). Escaped, since
        # a URL reads `#` as the end of its path and `%41` as `A`: unescaped,
        # the history run failed on every scan of such a directory (measured).
        invocations.append(
            Invocation(
                command=(
                    ctx.binary,
                    "git",
                    "file://" + quote(Path(root).as_posix(), safe="/:"),
                    "--json",
                    "--no-update",
                    *_verification(ctx, ctx.history_flags),
                    *ctx.history_exclusion_args,
                    *ctx.history_flags,
                ),
                output_file=ctx.history_output,
                capture_stdout=True,
                ok_return_codes=(0, 1),
                label="git",
                # It clones the repository into its temporary directory: 329 MB
                # for app B (Phase 7, B1), RAM on a tmpfs `/tmp`, where no
                # process's memory shows it to the scan's gate. On disk, in
                # JMo's own `~/.jmo/tmp`: not the results, which CI uploads
                # whole, since a clone a killed jmo leaves holds the history.
                temp_dir=_run_temp_dir("trufflehog-git", ctx.out_dir),
            )
        )
    return invocations


def _gitleaks_repo(ctx: ScanContext) -> list[Invocation]:
    # Target `.`, run from the repository: given an absolute target, gitleaks
    # writes that path into every message, and a finding's id hashes the
    # message, so the same secret had a different id in every checkout
    # (measured, 8.30.1). This is also how the Phase 1 golden was made. Every
    # other path is absolute, since the working directory moves. History (G1)
    # reads the same config: its paths are repository-relative too.
    modes = [("dir", ctx.output, ctx.flags)]
    if ctx.history:
        modes.append(("git", ctx.history_output, ctx.history_flags))
    return [
        Invocation(
            command=(
                ctx.binary,
                mode,
                ".",
                "--report-format",
                "sarif",
                "--report-path",
                str(output.resolve()),
                "--no-banner",
                # A leak is not an error; anything nonzero is.
                "--exit-code",
                "0",
                *ctx.exclusion_args,
                *flags,
            ),
            output_file=output,
            capture_stdout=False,
            ok_return_codes=(0,),
            cwd=Path(scan_root(ctx.target)),
            label=mode,
        )
        for mode, output, flags in modes
    ]


def _configs_problem(tool_config: Mapping[str, Any]) -> str | None:
    """What is wrong with `per_tool.opengrep.configs`, or None. It is unset
    (absent or null), a string, or a list or tuple of strings; anything else was
    iterated by the command builder, and `configs: 5` raised out of it and
    failed every tool on the target with "'int' object is not iterable"."""
    own = tool_config.get("configs")
    if own is None or isinstance(own, str):
        return None
    if isinstance(own, (list, tuple)):
        wrong = [c for c in own if not isinstance(c, str)]
        if not wrong:
            return None
        got = f"a {type(own).__name__} holding {type(wrong[0]).__name__}"
    else:
        got = type(own).__name__
    return (
        "per_tool.opengrep.configs must be a rule file name or a list of them, "
        f"not {got}"
    )


def _opengrep_precheck(ctx: ScanContext) -> Shortfall | None:
    """Fail the row, and only it, for a `configs` it cannot read."""
    problem = _configs_problem(ctx.tool_config)
    return Shortfall(Reason.COULD_NOT_RUN, problem, ()) if problem else None


def _opengrep_configs(ctx: ScanContext) -> list[str]:
    """The rule files this run loads: `per_tool.opengrep.configs` when the user
    set it (their own packs, offline; a bare string is one file, not its
    letters), else the bundle's files for the languages present."""
    own = ctx.tool_config.get("configs")
    if own:
        return [
            _absolute_if_a_file(c) for c in ([own] if isinstance(own, str) else own)
        ]
    return [str(p) for p in rule_bundle.select_configs(_opengrep_files(ctx))]


def _absolute_if_a_file(config: Any) -> str:
    """A config that names a file or directory here, made absolute: it is
    relative to where JMo runs, and opengrep starts in the target. Anything
    else (a registry pack, a URL, a typo) is the user's to spell."""
    text = str(config)
    try:
        return str(Path(text).resolve()) if Path(text).exists() else text
    except OSError:
        return text


def _baseline_commit(flags: Sequence[str]) -> str | None:
    """The commit named by `--baseline-commit` in these flags, spelled
    `--baseline-commit X` or `--baseline-commit=X`; None when it is not there.
    The last spelling wins, as it would for a parser that took the last value
    (opengrep reports a repeat itself)."""
    found: str | None = None
    for i, flag in enumerate(flags):
        if flag == "--baseline-commit" and i + 1 < len(flags):
            found = flags[i + 1]
        elif flag.startswith("--baseline-commit="):
            found = flag.split("=", 1)[1]
    return found


def _opengrep_skip_if_empty(flags: Sequence[str]) -> SkipIfEmpty | None:
    """`--baseline-commit` scans only the files changed since the commit, so a
    commit that only deletes files, or changes only paths opengrep's default
    ignore list skips (`tests/`, `*_test.go`, `*.min.js`, `build/`), leaves it
    nothing to read: `paths.scanned` is `[]`, rc 0 (measured, 1.32.0). That is
    what the flag asks for, and not a scan that did not work. The commit is in
    the detail, since the label is a closed set."""
    commit = _baseline_commit(flags)
    if commit is None:
        return None
    return SkipIfEmpty(
        Reason.NO_CHANGED_FILES,
        f"--baseline-commit {commit}: no file changed since it is one opengrep "
        "scans (deleted files, and paths its default ignore list skips, are not)",
    )


# opengrep reads `--exclude` as a gitignore-style glob, so the results
# directory's bare name hid other folders or failed to hide itself (#1730).
# Measured on 2.1.0: `out[1]` excluded `out1` and not itself, `ou?1` and `ou*`
# excluded `out1`, a lone `[` was rc 2 ("missing ']'"), `!out1` excluded
# nothing (a leading `!` is a negation), `a\b` excluded `ab`, and any name
# excluded a directory of that name at any depth. So it is handed the
# directory's exact path, anchored by a leading `/`, with a backslash before
# each of those characters (`#`, `{` and `}` were read literally). opengrep
# anchors that path at the nearest directory, the target or one above it,
# holding a `.git` (a directory or a file, whether or not git can read it:
# measured with an empty `.git`, a `.git` file naming no repository, git off
# PATH and a git that exits 128), and at the target where none does.
_OPENGREP_GLOB_SYNTAX = re.compile(r"([\\\[\]?*!])")


def _opengrep_results_exclusion(root: Path, results_tree: Path) -> str:
    anchor = next(
        (
            d
            for d in (root, *root.parents)
            if (d / ".git").exists(follow_symlinks=False)
        ),
        root,
    )
    parts = results_tree.relative_to(anchor).parts
    return "--exclude=/" + "/".join(
        _OPENGREP_GLOB_SYNTAX.sub(r"\\\1", part) for part in parts
    )


# Inside a git work tree opengrep reads the files `git ls-files` lists, so a
# repository's `.gitignore` keeps out what it ignores and nothing else: since
# 2.1.0 a tracked file a `.gitignore` pattern matches is read (opengrep#922),
# and where git cannot list the files (git not installed, a repository another
# user owns, a `.git` git cannot read) opengrep walks the folder itself, with a
# warning, gitignored files included (opengrep#931). 2.0.0 failed that run (rc 2,
# no results), and the row ran `git ls-files` first to pass `--no-git-ignore`
# then. JMo passes no git flag: `--no-git-ignore` passed always read 3,859 files
# of this repository's checkout instead of 494 (nested worktrees, caches), in
# 120 s instead of 26 (2026-11-17). Measured on 2.1.0, 2026-11-27: a repository
# with an empty `.git`, with git off PATH, and with a git that exits 128 each
# read its file and reported its finding, as the flag did on 2.0.0.

# opengrep's debug log, in the scan's scratch beside the outputs: dot-prefixed,
# as `.zap-plan.yaml` is, so the report reads no `<tool>.json` out of it.
OPENGREP_LOG = ".opengrep/semgrep.log"


def _opengrep_repo(ctx: ScanContext) -> list[Invocation]:
    config_args = [arg for cfg in _opengrep_configs(ctx) for arg in ("--config", cfg)]
    # Run from inside the target and name it `.` (R35). opengrep matches its
    # default ignore list (`tests/`, `test/`, `build/`, `dist/`, ...) against the
    # path it is handed, so a target with such an ancestor scanned 0 files
    # (measured on 1.32.0), as did one under `vendor/`, `node_modules/` or
    # `venv/` through JMo's own `--exclude`: a repository cloned under
    # `~/build/` read `failed:examined 0 files`. Handed `.`, nothing above the
    # target is in any path it matches, outside a git repository; inside one,
    # 2.1.0 matches `--exclude` and rule `paths:` against the path from the
    # repository's root (docs/KNOWN_LIMITATIONS.md). Its output names files
    # relative to the target, whatever directory JMo was started in (a relative
    # target used to put its own spelling in every path, and so in every
    # finding id). Every
    # other path JMo builds is absolute, since the directory moves; a relative
    # path the user writes in `per_tool.opengrep.flags` is theirs, and is now
    # relative to the target (a relative `configs` entry is made absolute).
    root = Path(scan_root(ctx.target))
    return [
        Invocation(
            command=(
                ctx.binary,
                "scan",
                *config_args,
                # The id is exactly the YAML's whatever the working directory;
                # without it opengrep prefixes the path it was run from (B7).
                "--no-rewrite-rule-ids",
                "--json",
                "--output",
                str(ctx.output.resolve()),
                # Fixed: at 4 its tree peaked at 662 MB on app B, at 2 at 507 MB,
                # the same findings, about 1 s slower (Phase 7, measured).
                *("-j", "2"),
                # Per file and rule. opengrep's own 5 s fired while it parsed
                # juice-shop's 836 KB minified three.js under load, reported
                # the cut as a syntax error (Memprof_limits.Limit_reached) and
                # dropped the file: 223 findings read 204 (#1591). At 30 s it
                # read 223 with no error, in the same wall time. JMo's, like
                # `-j`: opengrep refuses the flag twice (rc 2, measured).
                *("--timeout", "30"),
                # JMo's exclusions before the user's flags, so an explicit
                # per_tool entry still wins; repeatable forms accumulate.
                *ctx.exclusion_args,
                *ctx.flags,
                ".",
            ),
            output_file=ctx.output,
            capture_stdout=False,
            cwd=root,
            # Its log defaults to `~/.opengrep/semgrep.log`, outside the scan
            # and outliving it. On 1.32.0 it held the source text of every
            # match (2026-10-29: a scan of a key left the key in the home); on
            # 2.0.0 it holds the run's summary and no match text (85 bytes
            # against 16 KB for the same scan, 2026-11-17), and it is still
            # kept in the scan's scratch, not the home. `SEMGREP_LOG_FILE` is
            # the one variable that moves it; `OPENGREP_LOG_FILE` and the two
            # `*_USER_DATA_FOLDER` do nothing (1.32.0). opengrep creates the
            # missing directories, and opens a relative path from the working
            # directory, which is the target: so it is absolute, as `--output`
            # is. 2.0.0 unpacks nothing; 1.32.0's 244 MB extraction cache sat
            # in `~/.cache/opengrep`, outside the scan.
            env={"SEMGREP_LOG_FILE": str((ctx.out_dir / OPENGREP_LOG).resolve())},
            skip_if_empty=_opengrep_skip_if_empty(ctx.flags),
            # Measured on 1.32.0 (2026-10-29), again on 2.0.0 (2026-11-17,
            # whose invalid-config error reads "unable to find a config"
            # where 1.32.0 said "invalid configuration"): a run whose files carry errors
            # (a syntax error, a Timeout, a Stack overflow) is rc 0, with every
            # other file's results in the output and the errors in `errors`. An
            # invalid config is rc 7 with an output holding no results and the
            # cause in `errors`, and a usage error (a second `-j`) rc 2 and no
            # output. rc 1 is `--error` and rc 3 `--strict`, both reserved. So
            # only 0 is a run that worked; semgrep's (0, 1, 2) would have read a
            # bad config as `examined 0 files`.
            ok_return_codes=(0,),
        )
    ]


def _syft_repo(ctx: ScanContext) -> list[Invocation]:
    return [
        Invocation(
            command=(
                ctx.binary,
                f"dir:{ctx.target}",
                "-o",
                "json",
                *ctx.exclusion_args,
                *ctx.flags,
            ),
            output_file=ctx.output,
            capture_stdout=True,
            ok_return_codes=(0,),
        )
    ]


# TODO(issue-#1408): measure whether package ids from two images collide; they
# carry no image name.
def _syft_image(ctx: ScanContext) -> list[Invocation]:
    return [
        Invocation(
            command=(ctx.binary, str(ctx.target), "-o", "json", *ctx.flags),
            output_file=ctx.output,
            capture_stdout=True,
            ok_return_codes=(0,),
        )
    ]


def _trivy_cwd(ctx: ScanContext) -> Path:
    """Where trivy runs: it reads `trivy.yaml` and `.trivyignore` from there
    (measured, 0.74.0), so never from jmo's own directory (#1574). A
    repository from its root, whose files are its own and announced
    (`own_config`); anything else from JMo's output folder, which holds none."""
    if ctx.target_type == "repo":
        return Path(scan_root(ctx.target))
    return Path(ctx.out_dir).absolute()


def _trivy(subcommand: str, *pre: str, excl: bool = False) -> Builder:
    def build(ctx: ScanContext) -> list[Invocation]:
        # `.` from a repository's root; any other operand absolute, as the
        # output is, since trivy no longer runs where jmo does.
        operand = (
            "."
            if ctx.target_type == "repo"
            else str(Path(ctx.target).absolute())
            if subcommand == "config"
            else str(ctx.target)
        )
        return [
            Invocation(
                command=(
                    ctx.binary,
                    subcommand,
                    "-q",
                    "-f",
                    "json",
                    *pre,
                    *(ctx.exclusion_args if excl else ()),
                    *filter_trivy_flags(subcommand, ctx.flags),
                    operand,
                    "-o",
                    str(Path(ctx.output).absolute()),
                ),
                output_file=ctx.output,
                capture_stdout=False,
                ok_return_codes=(0, 1),
                cwd=_trivy_cwd(ctx),
            )
        ]

    return build


def _trivy_k8s(ctx: ScanContext) -> list[Invocation]:
    info = ctx.target
    context = str(info.get("context", ""))
    namespace = str(info.get("namespace", ""))
    # Two producers build this dict and they disagree: live discovery writes
    # namespace="*" for every namespace and sets no all_namespaces key.
    all_namespaces = (
        str(info.get("all_namespaces", "False")) == "True" or namespace == "*"
    )
    command = [ctx.binary, "k8s", "-q", "-f", "json", *ctx.flags]
    # trivy scans every namespace unless told otherwise; "default" is the
    # sentinel discovery writes when the user named none.
    if not all_namespaces and namespace not in ("", "*", "default"):
        command += ["--include-namespaces", namespace]
    command += ["-o", str(Path(ctx.output).absolute())]
    # The context is POSITIONAL (`trivy kubernetes [flags] [CONTEXT]`).
    if context and context != "current":
        command.append(context)
    return [
        Invocation(
            command=tuple(command),
            output_file=ctx.output,
            capture_stdout=False,
            ok_return_codes=(0, 1),
            cwd=_trivy_cwd(ctx),
        )
    ]


# checkov's default (no `--framework`) evaluates every framework it ships,
# including `secrets` (195.8 s alone on one measured repository) and
# `github_actions` -- ground zizmor now owns. Narrowed to exactly what
# `_iac_trigger` looks for.
# This narrowing is for the REPOSITORY invocation (`-d`) only. The
# single-file `iac` invocation (`-f`, for --terraform-state/--cloudformation/
# --k8s-manifest) keeps every framework -- the user named the file, and
# narrowing would drop checkov's kubernetes checks on --k8s-manifest.
_CHECKOV_IAC_FRAMEWORKS: tuple[str, ...] = (
    "terraform",
    "terraform_json",
    "cloudformation",
)


def _checkov(flag: str, excl: bool, framework: bool = False) -> Builder:
    """Run from the target (`-d .`), or from the file's directory (`-f <name>`),
    so no path reaches the command line: on Windows checkov is `checkov.cmd`,
    whose arguments cmd.exe re-reads. A repository named `tf&echo.X` ran
    `echo.X` there and read none of its 10 findings, rc 0, the row `ran`
    (#1403). `-d .` from the target gave the same ids, paths and `--skip-path`
    exclusions as the absolute path (measured, 3.3.16). A file's path in a
    finding is now its name, where it was relative to wherever jmo ran from.
    A file whose own name holds one of those characters still reaches the
    command line; the scan loop refuses that run (`batch_argv_refusal`).

    A UNC target (`\\\\server\\share\\...`) is never a working directory here:
    `_checkov_unc` fails that row first, and built anyway it is the argument,
    as before #1403, so checkov fails loudly instead of scanning `C:\\Windows`.
    """

    def build(ctx: ScanContext) -> list[Invocation]:
        batch = is_batch_launcher(ctx.binary)
        target = plain_drive(Path(ctx.target)) if batch else Path(ctx.target)
        cwd: Path | None
        if batch and is_unc(target):
            cwd, operand = None, str(target)
        elif flag == "-d":
            cwd, operand = target, "."
        else:
            cwd, operand = target.parent, target.name
        return [
            Invocation(
                command=(
                    ctx.binary,
                    flag,
                    operand,
                    "-o",
                    "json",
                    *(("--framework", *_CHECKOV_IAC_FRAMEWORKS) if framework else ()),
                    *(ctx.exclusion_args if excl else ()),
                    *ctx.flags,
                ),
                output_file=ctx.output,
                capture_stdout=True,
                ok_return_codes=(0, 1),
                cwd=cwd,
            )
        ]

    return build


# TODO(issue-#1424): UNC targets fail; measure checkov via its own python.exe
def _checkov_unc(ctx: ScanContext) -> Shortfall | None:
    """checkov.cmd cannot scan a UNC target, from anywhere: the row fails
    with why, before it runs (measured through `jmo scan`, a
    `\\\\wsl.localhost\\...` directory holding 10 findings).

    - From the target, cmd.exe will not start there ("UNC paths are not
      supported. Defaulting to Windows directory."): checkov scanned
      `C:\\Windows`, row `ran`, exit 0, 0 findings; an IaC file was not found
      there, rc 2.
    - From anywhere else, checkov fails on it: its `os.path.relpath` raises
      across drives ("path is on mount '\\\\wsl.localhost\\...', start on
      mount 'C:'"), rc 2. That was the scan before #1403.
    """
    if not (is_batch_launcher(ctx.binary) and is_unc(ctx.target)):
        return None
    return Shortfall(
        Reason.COULD_NOT_RUN,
        f"{ctx.target} is a UNC path, which {Path(ctx.binary).name} cannot scan: "
        "cmd.exe will not start in it, and checkov started on another drive "
        "fails on it. Map the share to a drive letter, or scan a local copy",
        (),
    )


def _file_fed(*format_args: str, from_root: bool = False) -> Builder:
    """hadolint and shellcheck take many paths per invocation; the scan loop
    walks the tree (pruning the excluded directories) and hands them over.

    `from_root`: run from the target's root, the files absolute. hadolint
    reads `.hadolint.yaml` / `.hadolint.yml` from where it runs (measured,
    2.15.1), which was jmo's own directory (#1574)."""

    def build(ctx: ScanContext) -> list[Invocation]:
        files = (
            tuple(str(Path(f).absolute()) for f in ctx.files)
            if from_root
            else ctx.files
        )
        return [
            Invocation(
                command=(ctx.binary, *format_args, *ctx.flags, *files),
                output_file=ctx.output,
                capture_stdout=True,
                ok_return_codes=(0, 1),  # 2+ are fatal parse/usage errors
                cwd=Path(scan_root(ctx.target)) if from_root else None,
            )
        ]

    return build


def _shellcheck_own_config_dirs(ctx: ScanContext) -> list[Path]:
    """shellcheck reads `.shellcheckrc` or `shellcheckrc` from each script's
    directory and its parents (measured, 0.11.0): each directory from a walked
    script up to the root, once. One above the root, or the user's own
    `~/.shellcheckrc`, also applies; it is not the repository's, so not named."""
    root, scripts = _relative_to_target(ctx)
    dirs: dict[Path, None] = {}
    for script in scripts:
        here = (root / script).parent
        while True:
            dirs[here] = None
            if here == root or root not in here.parents:
                break
            here = here.parent
    return list(dirs)


def _relative_to_target(ctx: ScanContext) -> tuple[Path, list[str]]:
    """The resolved root to run a walk-fed tool from, and its walked files
    relative to that root, `/`-separated.

    Relative to the target as given, not resolve()d: the walk globs from it,
    and a file reached through a link that leaves the repository resolves
    outside the root. That raised ValueError, and every tool on the target
    failed (measured on a junction). The path as found reaches the same file
    from the resolved root.
    """
    root = Path(scan_root(ctx.target)).resolve()
    target = Path(ctx.target).absolute()
    return root, [Path(f).absolute().relative_to(target).as_posix() for f in ctx.files]


_ZIZMOR_WARNING = re.compile(
    r"^\s*WARN collect_inputs: [\w:]+: (?P<message>.+?)\s*$", re.MULTILINE
)
# A warning that names its file (a YAML file of the wrong kind); one for a file
# that does not parse does not. The path may hold a space (`my dir/action.yml`):
# it runs to the first `: `, after an optional ` as <kind>`.
_ZIZMOR_NAMED = re.compile(
    r"failed to (?:parse|validate) file://(?P<file>.+?)(?: as \w+)?: (?P<why>.+)"
)
# One line per input it audited, the path as the platform spells it.
_ZIZMOR_DONE = re.compile(
    r"^\s*INFO audit: .*? completed (?P<file>.+?)\s*$", re.MULTILINE
)


def _zizmor_unread(stderr: str, inputs: Sequence[str]) -> dict[str, str]:
    """The inputs zizmor 1.30.1 dropped and why: each `WARN collect_inputs`
    line, matched to a file by its own text or, for a file that does not parse
    (the warning carries no name), by the absence of a `completed` line."""
    warnings = _ZIZMOR_WARNING.findall(stderr)
    if not warnings:
        return {}
    unread: dict[str, str] = {}
    unnamed: list[str] = []
    for message in warnings:
        named = _ZIZMOR_NAMED.search(message)
        if named:
            unread[named.group("file")] = named.group("why")
        else:
            unnamed.append(message)
    audited = {m.replace("\\", "/") for m in _ZIZMOR_DONE.findall(stderr)}
    why = unnamed[0] if len(unnamed) == 1 else "it did not parse"
    for name in inputs:
        if name not in audited and name not in unread:
            unread[name] = why
    return unread


def _zizmor_repo(ctx: ScanContext) -> list[Invocation]:
    # Walk-fed and repository-relative, run from the root: zizmor has no
    # exclude flag and reads vendored workflows (a planted node_modules
    # workflow was audited, measured 1.30.1), and an absolute input puts an
    # absolute URI, so a checkout-dependent id, in every finding.
    root, inputs = _relative_to_target(ctx)
    return [
        Invocation(
            command=(
                ctx.binary,
                "--format",
                "sarif",
                # --offline, not --no-online-audits: zizmor reads GH_TOKEN,
                # and a scan makes no network call.
                "--offline",
                # zizmor colours its log under CI (`CI=true`), and JMo parses
                # that log.
                "--color=never",
                "--no-exit-codes",
                *ctx.flags,
                *inputs,
            ),
            output_file=ctx.output,
            capture_stdout=True,
            ok_return_codes=(0,),
            cwd=root,
            inputs=tuple(inputs),
        )
    ]


# osv-scanner exits 127 for every error, and one kind of it is a run that finished
# (`_osv_accepts`). This line is its own for a lockfile it could not extract
# (2.6.0), the one failure a run per lockfile recovers from. A database it cannot
# load exits 127 too (measured: a lone pom.xml with no Maven database), and split,
# every run would fail the same way.
_OSV_UNREADABLE_LOCKFILE = "extraction failed on specified lockfile"

# What osv-scanner 2.7.1 prints, twice, for a dependency installed from git: it is
# looked up in OSV's `GIT` database, which JMo does not download (#1985). It names
# no package and no lockfile. The rest is still checked: beside a vulnerable package
# the run exits 1 with the finding, and with none it exits 127 with an empty report
# (both recorded in tests/fixtures/osv_scanner_git).
_OSV_NO_GIT_DATABASE = (
    "could not load db for GIT ecosystem: unable to fetch OSV database: "
    "no offline version of the OSV database is available"
)
_OSV_GIT_LINES = frozenset(
    {
        _OSV_NO_GIT_DATABASE,
        "Error during extraction: (extracting as vulnmatch/osvlocal) "
        + _OSV_NO_GIT_DATABASE,
    }
)
# The other lines of those runs. They hold paths, so they are known by their form
# before any word in them counts: a folder can be named `errors`.
_OSV_PROGRESS_LINE = re.compile(
    r"(?:Starting filesystem walk for root:|End status:|Loaded ).*"
    r"|Scanned .+ file and found [0-9]+ packages?"
)
_OSV_TROUBLE = (
    *("error", "failed", "failure", "could not", "cannot", "unable", "invalid"),
    *("panic", "fatal", "no offline version"),
)


def _osv_lines(stderr: str) -> list[str]:
    return [line.strip() for line in stderr.split("\n")]


def _osv_harmless(line: str) -> bool:
    if _OSV_PROGRESS_LINE.fullmatch(line):
        return True
    return not any(word in line.lower() for word in _OSV_TROUBLE)


def _osv_wrote_a_report(output: Path) -> bool:
    """Whether a run left a whole SARIF report, one with no finding included."""
    try:
        document = json.loads(output.read_bytes())
    # A `UnicodeDecodeError` and a `JSONDecodeError` are each a `ValueError`.
    except (OSError, ValueError, RecursionError):
        return False
    runs = document.get("runs") if isinstance(document, dict) else None
    return (
        isinstance(runs, list)
        and bool(runs)
        and all(
            isinstance(run, dict) and isinstance(run.get("results"), list)
            for run in runs
        )
    )


def _osv_accepts(output: Path) -> Callable[[int, str], bool]:
    """Whether a run that writes to `output` finished though it exited 127: the
    missing `GIT` database is all that went wrong, and its report is there.
    Any other line of trouble, or one in doubt, keeps the failure."""

    def accepts(returncode: int, stderr: str) -> bool:
        lines = _osv_lines(stderr)
        return (
            returncode == 127
            and not _OSV_GIT_LINES.isdisjoint(lines)
            and all(line in _OSV_GIT_LINES or _osv_harmless(line) for line in lines)
            and _osv_wrote_a_report(output)
        )

    return accepts


def _osv_left_out(
    stderr: str, folder: Path, lockfiles: Sequence[str]
) -> tuple[LeftOut, ...]:
    """The dependencies installed from git that a run did not check (#1985).

    osv-scanner says that there is one and not which, and a lockfile alone does not
    show that it was passed over. So the run's stderr decides whether anything is
    said, and the lockfiles give the names. With no name in any of them, it is said
    of each lockfile whose names JMo cannot read, or of every one when there is no
    such lockfile.
    """
    if _OSV_GIT_LINES.isdisjoint(_osv_lines(stderr)):
        return ()
    read = {f: osv_database.git_dependencies(folder / f) for f in lockfiles}
    named = tuple(
        LeftOut(
            item,
            lockfile,
            "it was installed from git, and JMo has no vulnerability database for "
            "git dependencies" + (f" (source: {source})" if source else ""),
        )
        for lockfile, dependencies in read.items()
        for item, source in dependencies or ()
    )
    if named:
        return named
    unread = [f for f, dependencies in read.items() if dependencies is None]
    return tuple(
        LeftOut(
            "a git dependency",
            lockfile,
            "osv-scanner reported a dependency installed from git, for which JMo "
            "has no vulnerability database; it does not say which, and this "
            "lockfile may hold it",
        )
        for lockfile in unread or lockfiles
    )


def _osv_scanner_repo(ctx: ScanContext) -> list[Invocation]:
    # Walk-fed, `-L` per lockfile: given a directory on Windows osv-scanner
    # walks nothing (rc 128, "No package sources found", 2.5.1 and 2.6.0).
    root, lockfiles = _relative_to_target(ctx)
    env = {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(osv_database.cache_dir())}

    def scan(
        files: Sequence[str],
        output: Path,
        label: str = "",
        fallback: Fallback | None = None,
    ) -> Invocation:
        return Invocation(
            command=(
                ctx.binary,
                "scan",
                "source",
                "--format",
                "sarif",
                # Absolute: it runs from the repository.
                "--output-file",
                str(output.absolute()),
                # Scans never download (decision 6), and never resolve:
                # `pom.xml` and `requirements.txt` were resolved over the
                # network (deps.dev) without `--no-resolve` (measured, 2.6.0).
                "--offline-vulnerabilities",
                "--no-resolve",
                # A lockfile with no packages is rc 128 and no output without
                # it; with it, rc 0 and an empty report. A lockfile it cannot
                # read is still 127 (measured).
                "--allow-no-lockfiles",
                # Go's call analysis is on by default and runs only where a Go
                # toolchain is installed, hiding the vulnerabilities it finds
                # uncalled: a result that depended on the scanning machine.
                # `all` also wins over a later `--call-analysis=` (measured).
                "--no-call-analysis=all",
                *ctx.flags,
                # `-L` is `[parse-as:]path`: `-L a:b/package-lock.json` read
                # `b/package-lock.json` as a lockfile of type `a` (rc 127, no
                # output, measured on Linux); a leading `:` keeps the whole
                # path, on Windows too.
                *(arg for f in files for arg in ("-L", f":{f}")),
            ),
            output_file=output,
            capture_stdout=False,
            ok_return_codes=(0, 1),  # 1 = findings
            accepts=_osv_accepts(output),
            cwd=root,
            label=label,
            env=env,
            fallback=fallback,
            inputs=tuple(files),
        )

    if len(lockfiles) == 1:
        return [scan(lockfiles, ctx.output, label=lockfiles[0])]
    # One run for all: a per-lockfile run loads the database each time (npm
    # ~11 s). But one unreadable lockfile loses every other's findings (a
    # truncated package-lock.json cost NodeGoat's 304: rc 127, no output), so
    # that failure falls back to one run each.
    each = tuple(
        scan([f], ctx.part_output(n), label=f) for n, f in enumerate(lockfiles, 1)
    )
    fallback = Fallback((127,), _OSV_UNREADABLE_LOCKFILE, each)
    return [scan(lockfiles, ctx.output, fallback=fallback)]


def _osv_own_config_dirs(ctx: ScanContext) -> list[Path]:
    """osv-scanner reads an `osv-scanner.toml` from the directory of each
    lockfile it is handed and nowhere else: not a parent, not a child, and no
    flag stops it (measured, 2.6.0). Each directory once, in the order the
    lockfiles were handed over."""
    root, lockfiles = _relative_to_target(ctx)
    return list(dict.fromkeys((root / f).parent for f in lockfiles))


def _osv_active(until: object) -> bool:
    """Whether an entry still applies: osv-scanner keeps it until its
    `ignoreUntil` / `effectiveUntil` passes (measured, 2.7.0: a past date kept
    the finding, a future one dropped it). A date is midnight UTC; a value that
    is not a date is counted, as before (#1433)."""
    if isinstance(until, datetime):
        moment = until if until.tzinfo else until.replace(tzinfo=UTC)
    elif isinstance(until, date):
        moment = datetime(until.year, until.month, until.day, tzinfo=UTC)
    else:
        return True
    return moment > datetime.now(UTC)


def _osv_override_scope(override: dict[str, Any]) -> str:
    """What a `[[PackageOverrides]]` entry without a `name` ignores: every
    package its other fields select (measured, 2.7.0: `ecosystem = "npm"` and
    no selector at all both dropped an npm advisory)."""
    ecosystem = override.get("ecosystem")
    scope = (
        f"every {ecosystem} package"
        if isinstance(ecosystem, str) and ecosystem
        else "every package"
    )
    if "version" in override or "group" in override:
        scope += " matching its version or group"
    return scope


def _osv_own_config_detail(path: Path) -> str:
    """What an `osv-scanner.toml` suppresses: its `[[IgnoredVulns]]` entries,
    and the `[[PackageOverrides]]` entries that ignore a package
    (`ignore = true`) or its vulnerabilities (`vulnerability.ignore = true`).
    Measured with osv-scanner 2.6.0: those two dropped an advisory, while an
    override with `ignore = false` or only a license kept it, and was
    announced as suppressing. A file that ignores nothing is still named, as
    read, without the word. A file that does not parse is said to be
    unreadable here, not a crash.

    An entry counts only while its date has not passed, and an override with
    no `name` is said to ignore the scope it selects, not "1 package" (#1433)."""
    try:
        document = tomllib.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return (
            f"could not be parsed ({type(exc).__name__}): what it suppresses is unknown"
        )

    def tables(key: str) -> list[dict[str, Any]]:
        value = document.get(key)
        return (
            [e for e in value if isinstance(e, dict)] if isinstance(value, list) else []
        )

    def ignores(override: dict[str, Any]) -> bool:
        vulnerability = override.get("vulnerability")
        return override.get("ignore") is True or (
            isinstance(vulnerability, dict) and vulnerability.get("ignore") is True
        )

    n_ignored = sum(_osv_active(v.get("ignoreUntil")) for v in tables("IgnoredVulns"))
    overrides = [
        o
        for o in tables("PackageOverrides")
        if ignores(o) and _osv_active(o.get("effectiveUntil"))
    ]
    n_packages = sum("name" in o for o in overrides)
    scopes = Counter(_osv_override_scope(o) for o in overrides if "name" not in o)
    if not n_ignored and not overrides:
        return "it ignores no vulnerability and no package"
    pieces = [
        f"{n_ignored} ignored {'vulnerability' if n_ignored == 1 else 'vulnerabilities'}",
        f"{n_packages} ignored {'package' if n_packages == 1 else 'packages'}",
        *(
            f"an override that ignores {scope}"
            if n == 1
            else f"{n} overrides that ignore {scope}"
            for scope, n in scopes.items()
        ),
    ]
    return f"{', '.join(pieces[:-1])} and {pieces[-1]} suppress findings"


def _gitleaks_own_config_detail(path: Path) -> str:
    """JMo's own config extends a repository's `.gitleaks.toml` rather than
    replacing it, so its rules and allowlists apply, as when gitleaks runs
    alone (#1327)."""
    return "its rules and allowlists apply"


def _checkov_own_config_dirs(ctx: ScanContext) -> list[Path]:
    """checkov runs from its target (`-d .`), or from a single file's
    directory (`-f <name>`), and reads `.checkov.yaml` / `.checkov.yml` from the
    directory it runs in (measured, 3.3.16: not a subdirectory, not a parent
    of the file)."""
    target = Path(ctx.target)
    return [target] if ctx.target_type == "repo" else [target.parent]


def _osv_reads(name: str) -> bool:
    """A file name osv-scanner reads through `-L`, spelled exactly."""
    return osv_database.ecosystem_of(name) is not None


# What a Dockerfile is, the one definition hadolint's row and the images a
# GitLab target names both read (#1311): the patterns find the candidates,
# `is_dockerfile` decides. Podman's `Containerfile` is one, and a variant joins
# either name with `.`, `-` or `_` (#1410). `rule_bundle`'s Dockerfile row
# starts with the same names, bare.
DOCKERFILE_PATTERNS = (
    *("**/Dockerfile", "**/Dockerfile.*", "**/*.Dockerfile"),
    *("**/Dockerfile-*", "**/Dockerfile_*", "**/*-Dockerfile", "**/*_Dockerfile"),
    *("**/Containerfile", "**/Containerfile.*", "**/*.Containerfile"),
    *("**/Containerfile-*", "**/Containerfile_*"),
    *("**/*-Containerfile", "**/*_Containerfile"),
)
_DOCKERFILE_NAMES = ("Dockerfile", "Containerfile")
_VARIANT_SEPARATORS = (".", "-", "_")
# `Dockerfile.<suffix>` names that are not a Dockerfile: a document about one,
# Docker's own ignore file for one, a template that renders one, and code.
_NOT_DOCKERFILE_SUFFIXES = frozenset(
    {
        *("md", "txt", "rst", "adoc", "html"),
        "dockerignore",
        *("j2", "jinja", "jinja2", "tmpl", "tpl", "template", "in"),
        *("py", "sh", "bash", "ps1"),
    }
)


def is_dockerfile(name: str) -> bool:
    """`Dockerfile` or `Containerfile`, alone or with a variant joined by `.`,
    `-` or `_` on either side (`Dockerfile.dev`, `Dockerfile-dev`,
    `prod_Dockerfile`), case included: the walk's glob ignores case on
    Windows, where it matched a `dockerfile.py`. A name whose last `.<suffix>`
    says it is not one is refused: hadolint linted a document's prose as a
    Dockerfile (`Dockerfile.md`) and reported a DL1000 at error level on
    `Dockerfile.dockerignore` and a `Dockerfile.j2` template, and discovery
    read `From the root...` and `FROM {{ base }}` as images to pull
    (measured); a `Dockerfile.sh` is a build script. A `-` or `_` variant is a
    name with no suffix of its own (`Dockerfile-dev`): `Dockerfile_test.go`
    and `Dockerfile-lint.yml` are code and config about one."""
    for base in _DOCKERFILE_NAMES:
        if name == base or name.endswith(
            tuple(sep + base for sep in _VARIANT_SEPARATORS)
        ):
            return True
        if name.startswith(base + "."):
            return name.rsplit(".", 1)[-1].lower() not in _NOT_DOCKERFILE_SUFFIXES
        if name.startswith((base + "-", base + "_")):
            return "." not in name[len(base) + 1 :]
    return False


def _osv_databases(ctx: ScanContext) -> Shortfall | None:
    """Each lockfile's ecosystem must have an offline database, or osv-scanner
    does not read it. Decided here because osv-scanner's answer cannot be
    trusted: a Cargo.lock with no crates.io database beside NodeGoat's
    package-lock.json exited **1** with 40 of its 304 results (measured three
    times), and alone it is rc 127, which would read `unaccepted exit code`."""
    _, lockfiles = _relative_to_target(ctx)
    present = osv_database.present_ecosystems()
    kept: list[str] = []
    missing: dict[str, list[str]] = {}
    for path, lockfile in zip(ctx.files, lockfiles, strict=True):
        ecosystem = osv_database.ecosystem_of(lockfile) or lockfile
        if ecosystem in present:
            kept.append(path)
        else:
            missing.setdefault(ecosystem, []).append(lockfile)
    if not missing:
        return None
    named = "; ".join(f"{eco} ({', '.join(files)})" for eco, files in missing.items())
    return Shortfall(
        Reason.NO_OFFLINE_DB,
        f"no offline database for {named}: run `jmo tools update`",
        tuple(kept),
    )


# own_interpreter_env says once per process what it leaves off the children's
# PYTHONPATH: the root, PYTHONPATH and the working folder are the same at
# every call.
_left_off_said = False


def own_interpreter_env() -> dict[str, str]:
    """The environment for a child of this interpreter that runs JMo's code.

    Python puts the working folder first on the import path for `-m` and `-c`,
    and these children run in the scan's working folder: the project, for a
    scan by hand from it, a Docker-mode scan of it, and a scheduled scan since
    #1776. A project's own `scripts` package, or a `yara_x.py`, was imported
    in place of JMo's, and ran. PYTHONSAFEPATH leaves the working folder out.
    Where the folder that holds JMo's `scripts` is no site-packages folder (an
    editable install, or a checkout run as `python -m scripts.cli.jmo`, where
    the working folder may be all that made `scripts` importable), it goes
    first on PYTHONPATH. A site-packages folder never does: on PYTHONPATH it
    would come before the standard library.

    PYTHONSAFEPATH leaves PYTHONPATH alone. So each entry of the PYTHONPATH
    JMo inherits is handed on as Python made it when JMo started, after JMo's
    root where it goes first: an absolute entry as it is, and a relative one
    made absolute against the working folder, so a scan by hand started with
    `PYTHONPATH=../scanner-libs` keeps that folder. Three kinds are left off:
    - an empty entry, which is the working folder itself, the folder
      PYTHONSAFEPATH is there to leave out;
    - an entry whose absolute form is the working folder (`.`, `./`,
      `src/..`): the same folder by another name;
    - an entry whose absolute form holds the path separator, as `../libs`
      from `/srv/T10:30/proj` is `/srv/T10:30/libs`: PYTHONPATH cannot quote
      the separator, so the child's Python would split it into `/srv/T10`
      and the relative `30/libs`, which it looks for in the working folder.
      An inherited absolute entry cannot hold it, for the same reason.
    JMo's root is left off for that last reason too when it holds the
    separator. Then the children import `scripts` from a JMo installed on
    this interpreter, if it has one, and otherwise do not start. The root
    and the last two kinds are named in a warning, once per process. With
    nothing left, PYTHONPATH is set empty, which Python reads as unset, so
    the inherited value does not reach the child as it is.
    """
    import os
    import site

    global _left_off_said
    said: list[str] = []
    left_off: list[str] = []
    kept: list[str] = []
    for entry in os.environ.get("PYTHONPATH", "").split(os.pathsep):
        if not entry:
            continue
        if os.path.isabs(entry):
            kept.append(entry)
            continue
        # os.path.abspath, which the cron line does not use for the launcher
        # (it takes `..` away as text, and so can name another file): here it
        # is what Python itself does to each PYTHONPATH entry when it starts
        # (site.py's makepath), so the child gets the folder this JMo
        # already imports from. The children have no working folder of their
        # own: theirs is this process's.
        absolute = os.path.abspath(entry)
        if os.path.normcase(absolute) == os.path.normcase(os.getcwd()):
            left_off.append(f"{entry!r}, which is the working folder")
        elif os.pathsep in absolute:
            left_off.append(f"{entry!r}, which is {absolute} and holds {os.pathsep!r}")
        else:
            kept.append(absolute)
    # The folder the running JMo imported `scripts` from, as it imported it.
    root = Path(__file__).absolute().parents[2]
    sites = (*site.getsitepackages(), site.getusersitepackages())
    if root.resolve() in {Path(p).resolve() for p in sites}:
        pythonpath = os.pathsep.join(kept)
    elif os.pathsep in str(root):
        said.append(
            f"JMo's folder {root} holds {os.pathsep!r}, so it cannot be named "
            f"on PYTHONPATH for JMo's own Python checks (jmo-native, yara-x): "
            f"they run from a JMo installed on this interpreter if it has one, "
            f"and otherwise do not start."
        )
        pythonpath = os.pathsep.join(kept)
    else:
        pythonpath = os.pathsep.join([str(root), *kept])
    if left_off:
        said.append(
            "JMo's own Python checks (jmo-native, yara-x) are not handed these "
            f"PYTHONPATH entries: {'; '.join(left_off)}."
        )
    if said and not _left_off_said:
        _left_off_said = True
        logger.warning("%s", " ".join(said))
    return {"PYTHONSAFEPATH": "1", "PYTHONPATH": pythonpath}


def _yara_x_repo(ctx: ScanContext) -> list[Invocation]:
    # yara-x's engine is a library of JMo's, not a CLI: the binary is this
    # interpreter and scripts/core/yara_runner.py supplies the command line
    # and the walk.
    # Imported here: paths -> install_config -> tool_registry -> this module.
    from scripts.core.paths import get_yara_rules_dir

    rules = ctx.tool_config.get("rules_path", str(get_yara_rules_dir()))
    return [
        Invocation(
            command=(
                ctx.binary,
                "-m",
                "scripts.core.yara_runner",
                "--rules",
                str(rules),
                "--target",
                str(ctx.target),
                "--output",
                str(ctx.output),
                *ctx.exclusion_args,
                *ctx.flags,
            ),
            output_file=ctx.output,
            # The runner writes --output itself; 2 means "did not scan".
            capture_stdout=False,
            ok_return_codes=(0, 1),
            env=own_interpreter_env(),
        )
    ]


def _native_repo(ctx: ScanContext) -> list[Invocation]:
    # JMo's own check pack (scripts/core/native_checks.py), run as yara_runner
    # is: the binary is this interpreter.
    return [
        Invocation(
            command=(
                ctx.binary,
                "-m",
                "scripts.core.native_checks",
                "--target",
                str(ctx.target),
                "--output",
                str(ctx.output),
                *ctx.exclusion_args,
                *ctx.flags,
            ),
            output_file=ctx.output,
            # The runner writes --output itself; 2 means "did not scan".
            capture_stdout=False,
            ok_return_codes=(0, 1),
            env=own_interpreter_env(),
        )
    ]


# zap's automation plan, beside the target's outputs. Dot-prefixed scratch, as
# `.gitleaks.toml`: the report reads every `<tool>.json` there and nothing else.
ZAP_PLAN = ".zap-plan.yaml"


# TODO(issue-#1422): the heap is fixed
def zap_home() -> Path:
    """The ZAP home every zap run uses: JMo's own, reused across runs. ZAP
    allows one process per home, so zap is `exclusive`: one run at a time.

    ZAP stores `-config` values and plan settings in its home's `config.xml`
    and applies them to every later run: an upstream proxy stored there sent a
    later scan to a dead port, 0 requests reached the target (measured, ZAP
    2.17.0). With its own home a scan neither reads nor changes the user's
    `~/ZAP`. A fresh home costs ~25 s and 276 MB once; a reused one nothing.
    """
    return Path.home() / ".jmo" / "zap-home"


def zap_minutes(timeout: int, *, spider: bool) -> tuple[int, int]:
    """The spider's and the active scan's minutes, from the tool's timeout.

    The plan must end, and write its report, before JMo's timeout kills zap: a
    killed zap writes nothing. So the timeout is the plan's whole budget. Of
    its whole minutes the spider takes a third, two are held back (the
    one-minute passive wait; startup, 14-25 s measured; the 5-8 s each capped
    job runs past its cap; the report), and the active scan takes the rest.
    Every job gets at least a minute. Without a spider (an OpenAPI import),
    the active scan takes the spider's share too. At the 900 s floor: 5 and 8,
    or 0 and 13.
    """
    total = max(1, timeout // 60)
    if not spider:
        return 0, max(1, total - 2)
    crawl = max(1, total // 3)
    return crawl, max(1, total - crawl - 2)


# Characters a regex reads specially, other than `.`, which every host holds
# and which compiles. `?` and `#` cannot reach a path: they end it.
_REGEX_CHARACTERS = frozenset("\\[](){}|^$*+")


def _java_quote(text: str) -> str:
    """`text` as a literal in a Java regex (`Pattern.quote`): `\\Q...\\E`,
    with any `\\E` inside it split out of the quote."""
    return "\\Q" + text.replace("\\E", "\\E\\\\E\\Q") + "\\E"


# Escapes that decode to another path: `%2F` is a `/` and `%25XX` a `%XX`.
_ZAP_PATH_ESCAPES = re.compile(r"(%2[Ff]|%25)")
# Those, and the ones ZAP cuts a page's name at once decoded (`?`, `#`).
_ZAP_NAME_BREAKING = re.compile(r"%2[Ff5]|%3[Ff]|%23")


def _zap_node_name(scheme: str, netloc: str, path: str, *, scope: bool = False) -> str:
    """`scheme://netloc/path` as ZAP names its site-tree node: without the
    scheme's default port, the path percent-decoded.

    With `scope`, the spelling the scan's scope takes: `%2F` and `%25` stay
    encoded, since decoded each is another path, and the scope took in a
    directory the target is not (#1434). ZAP's own name for such a page is
    then outside it; `_zap_partly_read` says so on the row."""
    host, colon, port = netloc.rpartition(":")
    default = {"http": 80, "https": 443}.get(scheme.lower())
    if colon and port.isdigit() and int(port) == default:
        netloc = host
    if scope:
        pieces = _ZAP_PATH_ESCAPES.split(path)
        decoded = "".join(p if i % 2 else unquote(p) for i, p in enumerate(pieces))
    else:
        decoded = unquote(path)
    return f"{scheme}://{netloc}{decoded}"


# One host, two names: a site served on one and redirecting to the other was
# attacked by nothing, scoped to the name typed (#1431, measured on ZAP 2.17.0).
_LOOPBACK_NAMES = ("127.0.0.1", "localhost")


def _zap_scope(target: str) -> tuple[list[str], str]:
    """The spellings the scan's scope begins with, and the regex of what may
    follow them: the target as typed and as ZAP names its node, each also with
    the other name of the loopback host when it is one of them (`_zap_context`).
    """
    parts = urlsplit(target)
    netlocs = [parts.netloc]
    host = (parts.hostname or "").lower()
    if host in _LOOPBACK_NAMES and "@" not in parts.netloc:
        other = next(name for name in _LOOPBACK_NAMES if name != host)
        netlocs.append(f"{other}:{parts.port}" if parts.port else other)
    spellings: dict[str, None] = {}
    for netloc in netlocs:
        spellings[f"{parts.scheme}://{netloc}{parts.path}"] = None
        spellings[_zap_node_name(parts.scheme, netloc, parts.path, scope=True)] = None
    return list(spellings), (".*" if parts.path else "(?:[/?#].*)?")


def _in_zap_scope(target: str, url: str) -> bool:
    """Whether `url` is inside the scope `_zap_context` builds for `target`,
    for both of ZAP's readers: as the spider requests it, and as the active
    scan names its node. Matched as ZAP matches: with the query cut off, and
    case ignored (a redirect from `/Shop` to `/shop/` is attacked)."""
    spellings, tail = _zap_scope(target)
    lowered = [s.lower() for s in spellings]
    parts = urlsplit(url)
    names = (
        f"{parts.scheme}://{parts.netloc}{parts.path}",
        _zap_node_name(parts.scheme, parts.netloc, parts.path),
    )

    def inside(name: str) -> bool:
        name = name.lower()
        return any(
            name.startswith(s) and (tail == ".*" or name == s or name[len(s)] in "/?#")
            for s in lowered
        )

    return all(inside(name) for name in names)


def url_redirect(url: str, timeout: float = 10.0) -> str | None:
    """Where `url` sends a client that asks for it, when it answers with a
    redirect: its `Location`, made absolute. Asked once, with no redirect
    followed. None for any other answer, and when it cannot be asked (a name
    that does not resolve, a refused connection, a timeout): the tool that
    scans it says what it could not reach.

    A certificate is not verified. JMo passes ZAP no certificate setting, so a
    staging host whose certificate no public CA signed is scanned, and a probe
    that refused it hid the redirect (review of #1431). The probe sends no
    credential and reads one header."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    connection: http.client.HTTPConnection | None = None
    try:
        # Handed no port, `http.client` reads the last `:1` of `::1` as one.
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if parts.scheme == "https":
            unverified = ssl.create_default_context()
            unverified.check_hostname = False
            unverified.verify_mode = ssl.CERT_NONE
            connection = http.client.HTTPSConnection(
                parts.hostname, port, timeout=timeout, context=unverified
            )
        else:
            connection = http.client.HTTPConnection(
                parts.hostname, port, timeout=timeout
            )
        # `http.client` sends no User-Agent, and a CDN or a WAF may answer a
        # request without one with a 403 instead of the site's redirect.
        connection.request(
            "GET",
            urlunsplit(("", "", parts.path or "/", parts.query, "")),
            headers={"User-Agent": "Mozilla/5.0 (compatible; jmo-security)"},
        )
        response = connection.getresponse()
        location = response.getheader("Location")
        if 300 <= response.status < 400 and location:
            return urljoin(url, location)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        logger.debug("could not ask %s whether it redirects: %s", url, exc)
    finally:
        if connection is not None:
            connection.close()
    return None


def _zap_partly_read(ctx: ScanContext) -> dict[str, str]:
    """A spider run whose target redirects outside the scan's scope (#1431).
    zap followed the 301 out of its scope and attacked nothing, rc 0, and the
    row read a plain `ran` (measured on ZAP 2.17.0). A redirect the scope
    holds (the target's own path, the other loopback name) is attacked and
    needs no word. An `--api-spec` run crawls nothing, so it is not asked.

    Any run of a target whose path holds `%2F`, `%25`, `%3F` or `%23`: ZAP's
    active scan names a page by its decoded path, which for these is another
    path or one cut short, outside the scope (`_zap_node_name`), so it may
    attack nothing there (#1434, not measured against ZAP)."""
    if ctx.plan is None:
        return {}
    target = str(ctx.target)
    notes: list[str] = []
    held = sorted(
        {m.upper() for m in _ZAP_NAME_BREAKING.findall(urlsplit(target).path)}
    )
    if held:
        notes.append(
            f"its path holds {', '.join(held)}, which ZAP's active scan decodes "
            "in the names it gives pages, so what is under it may not have been "
            "attacked"
        )
    moved = _zap_redirect(ctx.plan, target)
    if moved is not None:
        notes.append(
            f"it redirects to {moved}, outside the scan's scope, and what is "
            "there was not attacked"
        )
    return {target: "; ".join(notes)} if notes else {}


def _zap_redirect(plan: Path, target: str) -> str | None:
    """Where a spider run's `target` redirects outside the scope, without its
    query, or None (`_zap_partly_read`)."""
    try:
        jobs = yaml.safe_load(plan.read_bytes())["jobs"]
    except (OSError, yaml.YAMLError, KeyError, TypeError):
        return None
    if not jobs or jobs[0].get("type") != "spider":
        return None
    moved = url_redirect(target)
    if moved is None or _in_zap_scope(target, moved):
        return None
    # Without its query: a sign-on redirect carries its request and state
    # there, and the row reaches the artifacts people paste into issues.
    return urlunsplit(urlsplit(moved)._replace(query="", fragment=""))


def _zap_context(target: str) -> dict[str, Any]:
    """The context the spider and the active scan are confined to: `target`,
    however ZAP spells it, and nothing wider.

    ZAP 2.17 turns each `urls` entry into the regex `<entry>.*`, nothing
    escaped (automation-beta-0.58.0's ContextWrapper), and matches a context's
    regexes against a URL with its query cut off. So with the target itself as
    the entry, `/search?q=hello` and `/search?q=a+b` fell outside their own
    context (1 request, nothing attacked, rc 0), `/search?q=(x` did not
    compile (rc 1, "Invalid URL"), and `http://example.com` also took in
    `http://example.com.evil.test/` (measured on the first three).

    The spider matches the context against the URL it requests; the active
    scan against the name ZAP gives each site-tree node, with the scheme's
    default port dropped and the path percent-decoded (`Context.isInContext`
    on a `SiteNode`, read from zap-2.17.0.jar). Scoped by the typed spelling
    alone, `http://h:80/app/`, `http://h/my%20app/` and an `--api-spec` scan
    of `http://h:80` attacked nothing, rc 0; by the node's spelling alone the
    spider's seed fell outside and nothing was crawled. So the scope is both.

    - `includePaths`: the target without its query and fragment, as typed or
      as ZAP names it, quoted, then anything (a target with no path: anything
      after a `/`, `?` or `#`). A target on `127.0.0.1` or `localhost` also
      takes the other name, with the same port and path (#1431).
    - `excludePaths`: every URL that does not match that, so the loose regex
      ZAP makes of the entry below adds nothing.
    - `urls` (ZAP requires one, and requests it): the target without its query,
      with each regex character in its path percent-encoded, so it compiles.

    The spider's `url` and the `openapi` job's `targetUrl` stay as typed.
    Measured through plans on the spider fixture: every form of `/search?q=`
    above, `http://h`, `http://h/app/`, `http://h:80/app/` and `/my%20app/`
    found the reflected XSS, and `/app/` did not reach `/`.
    """
    parts = urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    spellings, tail = _zap_scope(target)
    scope = "(?:" + "|".join(_java_quote(s) for s in spellings) + ")" + tail
    path = "".join(
        f"%{ord(c):02X}" if c in _REGEX_CHARACTERS else c for c in parts.path
    )
    return {
        "name": "target",
        "urls": [origin + path],
        "includePaths": [scope],
        "excludePaths": [f"(?!{scope}$).*"],
    }


def zap_plan(target: str, report: Path, timeout: int, api_spec: str = "") -> str:
    """The automation plan for one zap run, as YAML.

    One plan for every run: the target and the report path never reach
    zap's command line, and a bare root (`http://h/`) is spidered like any
    other URL. `-quickurl` stopped at that page and missed an XSS one link
    away (#1348); through a plan none of `http://h`, `http://h/`,
    `http://h/app`, `http://h/app/` did (measured, ZAP 2.17.0).

    - A URL scan spiders `target`. With `api_spec` an `openapi` job imports
      that definition instead (`apiUrl` for an http(s) URL, `apiFile` for a
      file) and sends its operations to `target` (#1331). `target` is kept
      as typed: ZAP gives its path meaning (empty keeps the definition's
      base path, any path, `/` included, replaces it), and without it zap
      attacked the server the definition names, 1,278 requests to it.
    - The spider reads its own `maxDuration` (default: unlimited); a
      `-config spider.maxDuration` on the command line is stored and not
      read (341 s of crawling, killed, no report). activeScan reads
      `maxScanDurationInMins`; `maxDuration` there is "Unrecognised
      parameter", a warning. Both come from `timeout` (`zap_minutes`).
    - `traditional-json`, the shape the zap adapter reads, with every risk
      and confidence.

    `yaml.safe_dump`, not a template: a URL holding `#` or `: ` stays one
    value, and the output is ASCII, whatever charset the JVM reads it in.
    """
    spec = bool(api_spec)
    crawl, attack = zap_minutes(timeout, spider=not spec)
    if spec:
        source = "apiUrl" if api_spec.startswith(("http://", "https://")) else "apiFile"
        first = {
            "type": "openapi",
            "parameters": {source: api_spec, "targetUrl": target, "context": "target"},
        }
    else:
        first = {
            "type": "spider",
            "parameters": {"context": "target", "url": target, "maxDuration": crawl},
        }
    document = {
        "env": {
            "contexts": [_zap_context(target)],
            # An error (a definition it cannot read) ends the plan, rc 1, with
            # no report; a warning does not stop it (rc 2, report written).
            "parameters": {
                "failOnError": True,
                "failOnWarning": False,
                "progressToStdout": True,
            },
        },
        "jobs": [
            first,
            {"type": "passiveScan-wait", "parameters": {"maxDuration": 1}},
            {
                "type": "activeScan",
                "parameters": {"context": "target", "maxScanDurationInMins": attack},
            },
            {
                "type": "report",
                "parameters": {
                    "template": "traditional-json",
                    "reportDir": str(report.parent),
                    "reportFile": report.name,
                },
                "risks": ["info", "low", "medium", "high"],
                "confidences": ["falsepositive", "low", "medium", "high", "confirmed"],
            },
        ],
    }
    return yaml.safe_dump(document, sort_keys=False)


# zap's Java heap, `per_tool.zap.heap` (#1422, Decided 2026-11-05). Left to
# itself `zap.sh` takes a quarter of RAM (`-Xmx7008m` on a 28 GB machine,
# measured) and zap.bat 512m, unless a `.ZAP_JVM.properties` says otherwise;
# an `-Xmx` argument overrides both. 512m ran out after about 13,000 requests
# on a wide site (#1422), so a wide site raises it.
ZAP_HEAP_DEFAULT = "512m"
# What a zap run holds besides its heap: java was 554 MB on a small site with
# a 512m heap it had not filled. The gate reserves heap + this.
ZAP_JVM_OVERHEAD_MB = 90
_HEAP = re.compile(r"(\d+)([kmg])", re.IGNORECASE)
_HEAP_MB = {"k": 1 / 1024, "m": 1, "g": 1024}


def zap_heap(tool_config: Mapping[str, Any]) -> tuple[str, int]:
    """zap's `-Xmx` argument and what its run reserves of the memory budget,
    from `per_tool.zap.heap` (`512m`, `2g`, ...).

    A value java would not read as a size with a unit is refused with a
    warning and the default used: a bare `1024` is 1024 bytes to java, and
    zap would not start."""
    heap = str(tool_config.get("heap", ZAP_HEAP_DEFAULT))
    match = _HEAP.fullmatch(heap)
    if match is None:
        logging.getLogger(__name__).warning(
            "per_tool.zap.heap %r is not a size java reads (512m, 2g); using %s",
            heap,
            ZAP_HEAP_DEFAULT,
        )
        return zap_heap({})
    mb = int(match.group(1)) * _HEAP_MB[match.group(2).lower()]
    return f"-Xmx{heap}", max(1, round(mb)) + ZAP_JVM_OVERHEAD_MB


def zap_java(
    launcher: Path, heap: str = f"-Xmx{ZAP_HEAP_DEFAULT}"
) -> tuple[tuple[str, ...], str]:
    """What runs zap in place of `zap.bat`, beside it: `java -Xmx512m -jar
    <its directory>/zap-<version>.jar`, with the heap `zap_heap` gives; or,
    with no command, why not.

    zap.bat is that same java line followed by its own arguments, so running
    it puts JMo's arguments through cmd.exe (`is_batch_launcher`): a plan
    under a `--results-dir` holding `&` ran the rest of the path as a
    command, rc 0, no report, 0 requests (#1403, measured). java.exe takes
    them as given: a URL holding `&` reached the target whole (measured, ZAP
    2.17.0). The jar is the one zap.bat names, so exactly one must be there.
    java is resolved as `jmo tools check` resolves it for zap.
    """
    # tool_utils -> tool_registry -> this module.
    from scripts.core.tool_utils import find_tool

    jars = sorted(launcher.parent.glob("zap-*.jar"))
    if len(jars) != 1:
        found = ", ".join(jar.name for jar in jars) or "none"
        return (), (
            f"{launcher.name} is replaced by java -jar zap-<version>.jar from "
            f"{launcher.parent}, which must hold exactly one zap-*.jar "
            f"(found: {found})"
        )
    java = find_tool("java")
    if not java:
        return (), "java, which zap runs on, could not be found"
    return (java, heap, "-jar", str(jars[0])), ""


def _zap_java_executable(launcher: Path) -> str | None:
    """The java that runs in place of `zap.bat` (`zap_java`), or None."""
    launch, _problem = zap_java(launcher)
    return launch[0] if launch else None


def _zap_launch(ctx: ScanContext) -> Shortfall | None:
    """A `zap.bat` that cannot be replaced by java fails the row: run, it
    would put JMo's arguments through cmd.exe (`zap_java`)."""
    if not is_batch_launcher(ctx.binary):
        return None
    _, problem = zap_java(Path(ctx.binary))
    return Shortfall(Reason.COULD_NOT_RUN, problem, ()) if problem else None


def _zap_url(ctx: ScanContext) -> list[Invocation]:
    if ctx.plan is None:
        raise ValueError("zap runs the plan the scan loop writes, and none was given")
    binary = Path(ctx.binary)
    heap, memory_mb = zap_heap(ctx.tool_config)
    # zap.sh takes `-Xmx` anywhere in its arguments and passes it to java.
    launch: tuple[str, ...] = (ctx.binary, heap)
    if is_batch_launcher(binary):
        launch, problem = zap_java(binary, heap)
        if problem:
            # `_zap_launch` fails the row before the scan loop builds it.
            raise ValueError(problem)
    return [
        Invocation(
            command=(
                *launch,
                "-cmd",
                # No call home: 7 connections to zaproxy.org a run without it.
                "-silent",
                "-dir",
                str(zap_home()),
                "-autorun",
                str(ctx.plan),
                *ctx.flags,
            ),
            output_file=ctx.output,
            capture_stdout=False,
            # 2: a job warned, and the report was written. 1 is an error: a
            # definition it cannot read writes no report.
            ok_return_codes=(0, 2),
            cwd=binary.parent if binary.parent != Path() else None,
            memory_mb=memory_mb,
        )
    ]


# TODO(issue-#1351): nuclei cannot import an OpenAPI spec without attacking the spec's servers
def _nuclei_url(ctx: ScanContext) -> list[Invocation]:
    return [
        Invocation(
            command=(
                ctx.binary,
                "-u",
                str(ctx.target),
                # `-json` left in nuclei 3: "flag provided but not defined:
                # -json", exit 2, on every URL scan (measured 3.11.0).
                "-jsonl",
                "-o",
                str(ctx.output),
                "-silent",
                "-no-color",
                *ctx.flags,
            ),
            output_file=ctx.output,
            capture_stdout=False,
            ok_return_codes=(0, 1),
        )
    ]


_VERSION = re.compile(r"Version:\s*v?(\d+\.\d+\.\d+)")

# Order is TOOL_MATRIX's order: docs, the wizard and `jmo tools check` list it so.
DESCRIPTORS: dict[str, ToolDescriptor] = {
    d.name: d
    for d in (
        ToolDescriptor(
            name="trufflehog",
            memory_mb=600,  # history run 553-565 MB, tree run 488 MB, each alone
            invocations={"repo": _trufflehog_repo},
            version_probe=VersionProbe(re.compile(r"trufflehog\s+v?(\d+\.\d+\.\d+)")),
            exclusion_style=ExclusionStyle.PATTERN_FILE,
            exclusion_flag="--exclude-paths",
            flag_grammar=FlagGrammar.KINGPIN,
            # kingpin refuses a flag given twice, and JMo passes `--json`,
            # `--no-update`, `--no-verification` and `--exclude-paths`: a
            # user's `--no-verification` was rc 1, "flag 'no-verification'
            # cannot be repeated", no output (measured, 3.97.1), and
            # `--exclude-paths` or `-x` the same. `--fail` exits 183 on a find.
            reserved_flags=_reserve(
                OUTPUT=("-j", "--json", "--json-legacy", "--sarif", "--github-actions"),
                PASSED=("--no-update", "--exclude-paths", "-x"),
                VERIFY=("--no-verification",),
                EXIT_CODE=("--fail", "--fail-on-scan-errors"),
            ),
            short_switches=frozenset({"-h", "-j"}),
            stub=[],
            reads_history=True,
        ),
        ToolDescriptor(
            name="gitleaks",
            memory_mb=350,  # 328 MB with both its runs at once
            invocations={"repo": _gitleaks_repo},
            # `gitleaks version` prints the bare version (measured, 8.30.1).
            version_probe=VersionProbe(
                re.compile(r"^v?(\d+\.\d+\.\d+)$", re.MULTILINE),
                command=["gitleaks", "version"],
            ),
            exclusion_style=ExclusionStyle.CONFIG_FILE,
            exclusion_flag="--config",
            flag_grammar=FlagGrammar.PFLAG,
            # Its report flags (#1325, measured: `--report-format json` lost
            # every finding with the row `ran`; `--exit-code 1` failed a run
            # whose findings then reached the report). `--redact` makes every
            # snippet `REDACTED`, and the pairing digests the snippet (#1323).
            # `--config` would replace the one carrying JMo's exclusions; a
            # repository's own `.gitleaks.toml` is extended instead (#1327).
            # Chained, `-vrREPORT.sarif` (`-v -r`) wrote the unredacted report
            # into the repository, which gitleaks runs from (#1335, measured).
            reserved_flags=_reserve(
                OUTPUT=(
                    "-f",
                    "--report-format",
                    "-r",
                    "--report-path",
                    "--report-template",
                    "--redact",
                ),
                PASSED=("-c", "--config"),
                EXIT_CODE=("--exit-code",),
            ),
            short_switches=frozenset({"-h", "-v"}),
            stub={"version": "2.1.0", "runs": []},
            reads_history=True,
            # Read from the scan root alone (`_repository_gitleaks_config`).
            own_config=(".gitleaks.toml",),
            own_config_detail=_gitleaks_own_config_detail,
        ),
        ToolDescriptor(
            name="opengrep",
            memory_mb=550,  # 507 MB at -j 2
            invocations={"repo": _opengrep_repo},
            # `opengrep --version` prints the bare version (measured, 1.32.0
            # and 2.0.0).
            version_probe=VersionProbe(re.compile(r"^(\d+\.\d+\.\d+)$", re.MULTILINE)),
            exclusion_style=ExclusionStyle.INLINE,
            exclusion_flag="--exclude",
            results_exclusion=_opengrep_results_exclusion,
            flag_grammar=FlagGrammar.CMDLINER,
            # A second output or format is rc 2 with no output file ("option
            # '--json' cannot be repeated", "options '--output' and '-o'
            # cannot be present at the same time", and "Mutually exclusive
            # options" for `--sarif`), and `--text` writes text into the file
            # JMo reads as JSON, rc 0 (measured, 1.32.0). The same for `-j`
            # ("option '-j' cannot be repeated"; `--jobs` and `-j` together,
            # and `--rewrite-rule-ids` against JMo's `--no-` form, are rc 2
            # too), which JMo sets to 2. It reads no abbreviation
            # (`--outp` is "unknown option"), and chains `-qj2` as `-q -j 2`.
            # Its `-f` is `--config`, which adds rules, as a repeated
            # `--exclude` adds exclusions. `--error` is rc 1 for any finding
            # and `--strict` rc 3 for any error.
            reserved_flags=_reserve(
                OUTPUT=(
                    "-o",
                    "--output",
                    "--json",
                    "--text",
                    "--sarif",
                    "--emacs",
                    "--vim",
                    "--junit-xml",
                    "--gitlab-sast",
                    "--gitlab-secrets",
                ),
                PASSED=(
                    "-j",
                    "--jobs",
                    "--timeout",
                    "--rewrite-rule-ids",
                    "--no-rewrite-rule-ids",
                ),
                EXIT_CODE=("--error", "--strict"),
            ),
            short_switches=frozenset({"-a", "-d", "-q", "-v"}),
            # Skips a tree with no file the bundle has a rule for: a language it
            # covers, or a name generic.yaml's rules read (an nginx config).
            trigger=_opengrep_trigger,
            precheck=_opengrep_precheck,
            # Its cost is its rule count, not the tree: 409.8 s and 583 s for
            # identical work on one machine (#1204, semgrep). A floor caps
            # wasted time.
            timeout_floor=900,
            stub={"results": []},
            scanned_count=_opengrep_scanned,
        ),
        ToolDescriptor(
            name="syft",
            memory_mb=250,  # 199 MB
            invocations={"repo": _syft_repo, "image": _syft_image},
            version_probe=VersionProbe(_VERSION, command=["syft", "version"]),
            exclusion_style=ExclusionStyle.SEPARATE,
            exclusion_flag="--exclude",
            flag_grammar=FlagGrammar.PFLAG,
            # `-o` adds an output rather than replacing JMo's, so even `-ojson`
            # leaves two documents on stdout; `--file` moves it and leaves
            # stdout empty (measured, 1.51.1).
            reserved_flags=_reserve(OUTPUT=("-o", "--output", "--file")),
            short_switches=frozenset({"-h", "-q", "-v"}),
            # An SBOM inventories exactly those trees (#1205).
            excluded_vendored=(),
            stub={"artifacts": []},
        ),
        ToolDescriptor(
            name="trivy",
            memory_mb=250,  # 201 MB
            # Every run shares one cache directory, and two at once lose rows
            # (#1717, measured 0.74.0). An image or k8s run holds a lock on the
            # cache's `fanal/`, and another that waits ~5 s for it exits 1 with
            # no output, "cache may be in use by another process": 5 of 6 image
            # rows at `--threads 6` on a cold cache. Any run downloads the
            # checks bundle into the cache when it has none, and another reads
            # it half-written: 1 to 3 of 4 parallel `fs` runs, in each of 3
            # tries. The cost is the overlap given up: six warm images 10-17 s
            # against 7 s, four small repositories 7 s against 5 s; six cold
            # images took as long as before (35-46 s) and lost none.
            exclusive=True,
            own_config=("trivy.yaml", ".trivyignore"),
            invocations={
                # No `secret`: gitleaks and trufflehog already read a repository's
                # secrets, and trivy's own pass is redundant there. `--include-dev-deps`
                # reads devDependencies too -- trivy skips them by default, so a
                # JS app whose vulnerable packages are all dev-only reads 0
                # vulnerabilities otherwise (measured). `--offline-scan` stops it
                # calling out for a Maven lookup it cannot complete (measured: two
                # 429s and no output); the vulnerability database is already local.
                # No `license`: the adapter ignores license results (408 raw
                # entries, 0 findings measured on a real repository).
                "repo": _trivy(
                    "fs",
                    "--scanners",
                    "vuln,misconfig",
                    "--include-dev-deps",
                    "--offline-scan",
                    excl=True,
                ),
                # The image scan keeps its secret pass: nothing else reads an
                # image's layers, so a secret baked into one is only found here.
                "image": _trivy("image", "--scanners", "vuln,secret,misconfig"),
                "iac": _trivy("config"),
                "k8s": _trivy_k8s,
            },
            version_probe=VersionProbe(_VERSION),
            exclusion_style=ExclusionStyle.SEPARATE,
            exclusion_flag="--skip-dirs",
            flag_grammar=FlagGrammar.PFLAG,
            # `-ftable` took 42 findings to 0, rc 0, the row `ran` (#822,
            # measured 0.74.0). `--exit-code` sets the code for any finding.
            reserved_flags=_reserve(
                OUTPUT=("-f", "--format", "-o", "--output"),
                EXIT_CODE=("--exit-code",),
            ),
            short_switches=frozenset({"-d", "-h", "-q", "-v"}),
            stub={"Results": []},
        ),
        ToolDescriptor(
            name="checkov",
            memory_mb=300,  # 235 MB PSS on terragoat; its processes share pages
            invocations={
                "repo": _checkov("-d", excl=True, framework=True),
                "iac": _checkov("-f", excl=False),
            },
            own_config=(".checkov.yaml", ".checkov.yml"),
            own_config_dirs=_checkov_own_config_dirs,
            version_probe=VersionProbe(
                re.compile(r"(?:checkov\s+)?(\d+\.\d+\.\d+)", re.IGNORECASE),
                # It imports its whole rule set before printing: 9.1 s cold
                # on Windows, straddling the 10 s default.
                timeout=30,
            ),
            exclusion_style=ExclusionStyle.REGEX,
            exclusion_flag="--skip-path",
            flag_grammar=FlagGrammar.ARGPARSE,
            # `-ocli` put the table where JMo reads JSON: 33 findings to 0
            # (measured, 3.3.16). Its `-f` is `--file`. `--no-fail-on-crash`
            # would turn a crash (rc 2) into rc 0.
            reserved_flags=_reserve(
                OUTPUT=("-o", "--output"),
                EXIT_CODE=(
                    "-s",
                    "--soft-fail",
                    "--soft-fail-on",
                    "--hard-fail-on",
                    "--no-fail-on-crash",
                ),
            ),
            short_switches=frozenset({"-h", "-l", "-s", "-v"}),
            trigger=_iac_trigger,
            precheck=_checkov_unc,
            stub={"results": {"failed_checks": []}},
        ),
        ToolDescriptor(
            name="hadolint",
            memory_mb=100,  # under one sample
            invocations={"repo": _file_fed("-f", "json", from_root=True)},
            own_config=(".hadolint.yaml", ".hadolint.yml"),
            version_probe=VersionProbe(
                re.compile(r"Haskell Dockerfile Linter\s+v?(\d+\.\d+\.\d+)")
            ),
            exclusion_style=ExclusionStyle.WALK,
            flag_grammar=FlagGrammar.OPTPARSE_APPLICATIVE,
            # A second `-f json` prints the report twice, which no JSON parser
            # reads (measured, 2.15.1).
            reserved_flags=_reserve(
                OUTPUT=("-f", "--format"),
                EXIT_CODE=("--no-fail", "-t", "--failure-threshold"),
            ),
            short_switches=frozenset({"-h", "-v", "-V"}),
            file_patterns=DOCKERFILE_PATTERNS,
            accepts_name=is_dockerfile,
            no_files_reason=Reason.NO_DOCKERFILES,
            stub=[],
        ),
        ToolDescriptor(
            name="shellcheck",
            memory_mb=100,  # 39 MB
            invocations={"repo": _file_fed("--format=json")},
            own_config=(".shellcheckrc", "shellcheckrc"),
            own_config_dirs=_shellcheck_own_config_dirs,
            version_probe=VersionProbe(
                re.compile(r"(?:version:?\s*)?(\d+\.\d+\.\d+)", re.IGNORECASE)
            ),
            exclusion_style=ExclusionStyle.WALK,
            flag_grammar=FlagGrammar.GETOPT,
            # JMo's `--format=json` comes first and wins today: `-ftty` changed
            # nothing (measured, 0.11.0). Refused anyway, since which one wins
            # is its parser's to decide. Its `-o` is `--enable`.
            reserved_flags=_reserve(OUTPUT=("-f", "--format")),
            short_switches=frozenset({"-a", "-V", "-x"}),
            file_patterns=("**/*.sh", "**/*.bash", "**/*.ksh"),
            no_files_reason=Reason.NO_SHELL_SCRIPTS,
        ),
        ToolDescriptor(
            name="zizmor",
            memory_mb=100,  # 20 MB
            invocations={"repo": _zizmor_repo},
            # `zizmor --version` prints `zizmor 1.30.1` (measured).
            version_probe=VersionProbe(re.compile(r"zizmor\s+v?(\d+\.\d+\.\d+)")),
            exclusion_style=ExclusionStyle.WALK,
            flag_grammar=FlagGrammar.CLAP,
            # clap refuses a flag given twice, and JMo passes `--format`,
            # `--offline` (its `-o`), `--color` and `--no-exit-codes`: any of
            # them again is rc 2, "cannot be used multiple times" (measured,
            # 1.30.1; `--color` is the same clap rule).
            # `--strict-collection` fails the run on an input it cannot read.
            reserved_flags=_reserve(
                OUTPUT=("--format",),
                PASSED=("-o", "--offline", "--color", "--no-exit-codes"),
                EXIT_CODE=("--strict-collection",),
            ),
            short_switches=frozenset({"-h", "-o", "-p", "-q", "-v", "-V"}),
            # The workflows GitHub runs (the root's, flat), every composite
            # action, Dependabot's config, which has audits of its own
            # (6 `dependabot-cooldown` findings at 3098c766 without it), and
            # every pre-commit config, whose hook repositories zizmor audits
            # (`archived-uses`, `typosquat-uses`, `insecure-url-scheme`: 7
            # findings on its own 3 test inputs, #1592). `.yaml` only: that is
            # the one name pre-commit reads, and from 1.32.0 zizmor treats a
            # `.pre-commit-config.yml` it is handed as a workflow, fails to
            # validate it and audits nothing in it (measured).
            file_patterns=(
                ".github/workflows/*.yml",
                ".github/workflows/*.yaml",
                "**/action.yml",
                "**/action.yaml",
                ".github/dependabot.yml",
                ".github/dependabot.yaml",
                "**/.pre-commit-config.yaml",
            ),
            no_files_reason=Reason.NO_WORKFLOWS,
            # rc 3 with "no inputs collected": every file handed over was
            # invalid (measured, 1.30.1). Not a failure of zizmor.
            nothing_read=NothingRead(
                3, "no inputs collected", Reason.NO_READABLE_WORKFLOWS
            ),
            unread_inputs=_zizmor_unread,
            # Read from the root (measured, 1.30.1: a `zizmor.yml` in a
            # subdirectory is not).
            own_config=(
                "zizmor.yml",
                "zizmor.yaml",
                ".github/zizmor.yml",
                ".github/zizmor.yaml",
            ),
            stub={"version": "2.1.0", "runs": []},
        ),
        ToolDescriptor(
            name="jmo-native",
            memory_mb=100,  # 33 MB
            invocations={"repo": _native_repo},
            # `--version` prints `jmo-native <JMo's version>`.
            version_probe=VersionProbe(
                re.compile(r"jmo-native\s+v?(\d+\.\d+\.\d+)"),
                command=[
                    sys.executable,
                    "-m",
                    "scripts.core.native_checks",
                    "--version",
                ],
            ),
            # The runner prunes VENDORED_DIRS itself and takes the results
            # directory as --exclude-dir.
            exclusion_style=ExclusionStyle.INLINE,
            exclusion_flag="--exclude-dir",
            flag_grammar=FlagGrammar.ARGPARSE,
            # argparse is last-one-wins: a second --target re-points the scan
            # and a second --output moves the report.
            reserved_flags=_reserve(OUTPUT=("--output",), TARGET=("--target",)),
            short_switches=frozenset({"-h"}),
            trigger=_native_trigger,
            builtin=True,
            stub={"version": "2.1.0", "runs": []},
        ),
        ToolDescriptor(
            name="yara-x",
            memory_mb=200,  # 153 MB
            invocations={"repo": _yara_x_repo},
            version_probe=VersionProbe(
                re.compile(r"v?(\d+\.\d+\.\d+)"),
                # yara-x, a dependency of JMo: import it, then read its version
                # from the installed distribution (the module carries none).
                command=[
                    sys.executable,
                    "-c",
                    "import yara_x, importlib.metadata as m; print(m.version('yara-x'))",
                ],
            ),
            # JMo's own runner: it takes `.git` and the results directory as
            # --exclude-dir.
            exclusion_style=ExclusionStyle.INLINE,
            exclusion_flag="--exclude-dir",
            flag_grammar=FlagGrammar.ARGPARSE,
            # As jmo-native's.
            reserved_flags=_reserve(OUTPUT=("--output",), TARGET=("--target",)),
            short_switches=frozenset({"-h"}),
            # The one tool that reads vendored trees (decision 4):
            # signature-base's npm supply-chain rules can match nowhere but
            # `node_modules`. A git object store is never source.
            excluded_vendored=(".git",),
        ),
        ToolDescriptor(
            name="osv-scanner",
            memory_mb=650,  # about 600 MB a run: npm's whole offline database
            invocations={"repo": _osv_scanner_repo},
            # `osv-scanner --version` prints `osv-scanner version: 2.6.0`, then
            # `osv-scalibr version: 0.5.2` (measured).
            version_probe=VersionProbe(
                re.compile(r"osv-scanner version:\s*v?(\d+\.\d+\.\d+)")
            ),
            exclusion_style=ExclusionStyle.WALK,
            # Exactly the names 2.6.0 accepts through `-L`: one it rejects
            # (`go.sum`, `package.json`, `pyproject.toml`, ...) aborts the
            # whole run, rc 127, no output (measured one by one).
            file_patterns=tuple(
                f"**/{name}" for name in osv_database.LOCKFILE_ECOSYSTEMS
            ),
            # It decides by the exact name: `Requirements.txt` is rejected,
            # and one rejected name loses every lockfile's findings.
            accepts_name=_osv_reads,
            no_files_reason=Reason.NO_LOCKFILE,
            precheck=_osv_databases,
            # Read beside each lockfile it is handed, and nowhere else; it has
            # no flag that stops it (measured, 2.6.0), so it is announced.
            own_config=("osv-scanner.toml",),
            own_config_dirs=_osv_own_config_dirs,
            own_config_detail=_osv_own_config_detail,
            left_out=_osv_left_out,
            flag_grammar=FlagGrammar.GO_FLAG,
            # Where and how it writes: `-format table` took 40 findings to 0
            # (measured, 2.6.0). `--output` is `--output-file`'s deprecated
            # name; `--serve` serves the report as HTML instead. The download
            # flag would fetch mid-scan (measured: 207 -> 252 MB).
            reserved_flags=_reserve(
                OUTPUT=("-f", "--format", "--output-file", "--output", "--serve"),
                DOWNLOAD=("--download-offline-databases",),
            ),
            stub={"version": "2.1.0", "runs": []},
        ),
        ToolDescriptor(
            name="zap",
            # java 554 MB: the 512 MB heap and the JVM. A run reserves its own
            # heap + 90 instead (`zap_heap`), so `per_tool.zap.heap` moves it.
            memory_mb=600,
            # A second run on JMo's ZAP home exits 1 with no report (#1422).
            exclusive=True,
            invocations={"url": _zap_url},
            version_probe=VersionProbe(
                # Not the JVM's version, a four-part version's first three
                # parts, or the jar name zap.bat echoes when it cannot find
                # the jar (#1283).
                re.compile(
                    r"(?<!version )(?<!\d)(?<!\.)(?:(?:OWASP\s+)?(?:ZAP|Zed Attack Proxy)\s+)?"
                    r"v?(\d+\.\d+\.\d+)(?!\d|\.jar|\.\d)",
                    re.IGNORECASE,
                ),
                # zap.sh's JVM sizes its heap from RAM unless told: the probe
                # peaked at 387-407 MB, and 313-365 MB with the run's 512m, in
                # the same 8.5 s (measured 2026-11-14, ZAP 2.17.0). zap.bat
                # already starts java with -Xmx512m.
                command={
                    "windows": ["zap.bat", "-version"],
                    "default": ["zap.sh", f"-Xmx{ZAP_HEAP_DEFAULT}", "-version"],
                },
                timeout=30,  # a JVM starts first
            ),
            exclusion_style=ExclusionStyle.NOT_FILESYSTEM,
            flag_grammar=FlagGrammar.ZAP,
            # Each would make zap run something besides JMo's plan: another
            # plan, or a quick scan of another URL written elsewhere.
            reserved_flags=_reserve(
                OUTPUT=("-quickout", "-autorun"), TARGET=("-quickurl",)
            ),
            excluded_vendored=(),
            off_target_reason=Reason.NEEDS_URL,
            precheck=_zap_launch,
            replaces_launcher=_zap_java_executable,
            partly_read=_zap_partly_read,
            automation_plan=True,
            # The plan's whole budget (`zap_minutes`).
            timeout_floor=900,
            binary="zap.sh",
            execution_commands=("zap.sh", "java"),
            stub={"site": []},
        ),
        ToolDescriptor(
            name="nuclei",
            memory_mb=1450,  # 1,404 MB: its whole template set
            invocations={"url": _nuclei_url},
            version_probe=VersionProbe(_VERSION, command=["nuclei", "-version"]),
            exclusion_style=ExclusionStyle.NOT_FILESYSTEM,
            flag_grammar=FlagGrammar.GO_FLAG,
            # `-jsonl=false` wrote text where JMo reads JSONL: 1 finding to 0
            # (measured, 3.11.1). Its other `-o...` and `-j...` flags are
            # names of their own (`-omit-raw`, `-je`), never `-o` chained.
            reserved_flags=_reserve(OUTPUT=("-o", "-output", "-j", "-jsonl")),
            excluded_vendored=(),
            off_target_reason=Reason.NEEDS_URL,
            execution_commands=("nuclei",),
            stub="",  # NDJSON: an empty file
        ),
    )
}


# The seventeen tools v2.0.0 removed (docs/TOOLS.md), falco's companion,
# semgrep, which opengrep replaced, grype, whose findings osv-scanner and trivy
# report (Phase 6), and yara, which yara-x replaced (Phase 6).
REMOVED_TOOLS: frozenset[str] = frozenset(
    {
        "kubescape",
        "semgrep",
        "grype",
        "yara",
        "semgrep-secrets",
        "bandit",
        "trivy-rbac",
        "checkov-cicd",
        "noseyparker",
        "prowler",
        "akto",
        "scancode",
        "cdxgen",
        "dependency-check",
        "horusec",
        "falco",
        "falcoctl",
        "afl++",
        "mobsf",
        "lynis",
        "gosec",
    }
)

#: A removed tool that has a successor says so: `--tools semgrep` is told to
#: type `opengrep`, not left to read the removed-tools page for it.
REPLACED_BY: dict[str, str] = {"semgrep": "opengrep", "yara": "yara-x"}

_NAME_SEPARATORS = re.compile(r"[,\s]+")


def removed_tools_message(names: Iterable[str]) -> str:
    """What to tell a user who named tools v2.0.0 removed, the same wherever
    they name one (`--tools`, `jmo tools check`, `jmo tools install`): that it
    is gone, and what replaced it where something did."""
    removed = list(names)
    see = "docs/TOOLS.md" + "".join(
        f"; {REPLACED_BY[n]} replaced {n}" for n in removed if n in REPLACED_BY
    )
    return f"{', '.join(removed)}: removed in v2.0.0 (see {see})"


class UnknownToolError(ValueError):
    """A tool name that is not in the matrix. A usage error: exit 2 (#1279)."""


def parse_tool_names(values: Iterable[str]) -> list[str]:
    """Split `--tools a,b c` and `tools: [a, "b,c"]` into names, in order.

    `--tools trivy,syft` used to be one tool named `trivy,syft`, which ran
    nowhere, and e2e tests written that way passed while scanning nothing
    (#1279). Each name must be in the matrix; a removed one says so.
    """
    names: list[str] = []
    for value in values:
        for name in _NAME_SEPARATORS.split(str(value)):
            if name and name not in names:
                names.append(name)
    bad = [n for n in names if n not in DESCRIPTORS]
    if bad:
        removed = [n for n in bad if n in REMOVED_TOOLS]
        unknown = [n for n in bad if n not in REMOVED_TOOLS]
        parts = []
        if removed:
            parts.append(removed_tools_message(removed))
        if unknown:
            parts.append(f"unknown tool {', '.join(repr(n) for n in unknown)}")
        raise UnknownToolError(
            "; ".join(parts) + f". The tools are: {', '.join(DESCRIPTORS)}"
        )
    return names
