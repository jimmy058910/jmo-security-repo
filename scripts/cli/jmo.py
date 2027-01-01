#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

from scripts.cli.build_commands import add_build_args, cmd_build
from scripts.cli.ci_orchestrator import SCAN_RAISED, SCAN_WROTE_RESULTS
from scripts.cli.ci_orchestrator import cmd_ci as _cmd_ci_impl
from scripts.cli.cpu_utils import auto_detect_threads as _auto_detect_threads_shared
from scripts.cli.diff_commands import cmd_diff
from scripts.cli.history_commands import cmd_history, parse_time_delta
from scripts.cli.policy_commands import cmd_policy
from scripts.cli.report_orchestrator import cmd_report as _cmd_report_impl
from scripts.cli.report_orchestrator import config_file_refused, settings_refused

# PHASE 1 REFACTORING: Import refactored modules
from scripts.cli.scan_orchestrator import (
    TARGET_FAILED,
    TARGET_NOT_ATTEMPTED,
    TARGET_OK,
    TARGET_PARTIAL,
    ScanConfig,
    ScanOrchestrator,
    classify_target_outcome,
    summarize_target,
)
from scripts.cli.schedule_commands import cmd_schedule
from scripts.cli.terminal import stream_is_tty, stream_supports_color
from scripts.cli.trend_commands import cmd_trends
from scripts.core import wizard_outcome
from scripts.core.common_finding import SEVERITY_ORDER
from scripts.core.config import load_config, load_config_with_env_overrides
from scripts.core.exceptions import (
    ConfigurationException,
)
from scripts.core.history_db import CRYPTOGRAPHY_INSTALL_HINT
from scripts.core.home_folder import home_folder_refusal
from scripts.core.jmo_version import __version__
from scripts.core.scan_timings import (
    OFF_TARGET_REASONS,
    TARGET_FOLDERS,
    Reason,
    State,
    ToolRun,
)
from scripts.core.search_path import settle_search_paths
from scripts.core.unicode_utils import (
    harden_console_streams,
    safe_write,
)
from scripts.core.unicode_utils import (
    safe_print as _safe_print,
)

# Configure logging
logger = logging.getLogger(__name__)


def _merge_dict(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    out = dict(a) if a else {}
    if b:
        out.update(b)
    return out


def _copy_per_tool(per_tool: dict[str, Any]) -> dict[str, Any]:
    """Copy ``per_tool`` one level deep, so a caller mutating one tool's entry
    cannot reach back into the loaded config."""
    return {
        tool: dict(opts) if isinstance(opts, dict) else opts
        for tool, opts in (per_tool or {}).items()
    }


def _effective_scan_settings(args) -> dict[str, Any]:
    """Compute effective scan settings from the CLI and the config.

    Returns dict with keys: tools, explicit_tools, threads, timeout, include,
    exclude, retries, per_tool, skip_tools

    Two layers, CLI over `jmo.yml`. There are no profiles (v2.0.0): the tool
    list is `--tools`, else `jmo.yml` `tools:`, else `Config.tools`, which
    defaults to `tool_registry.TOOL_MATRIX`.

    Raises:
        UnknownToolError: a name in any of the three is not in the matrix
            (#1279). The CLI flags are also checked at parse time; `jmo.yml`
            is checked here, where a scan reads it.
    """
    from scripts.core.tool_descriptors import parse_tool_names

    cfg = load_config(getattr(args, "config", None))

    cli_tools = getattr(args, "tools", None)
    tools = parse_tool_names(cli_tools or cfg.tools)
    explicit_tools = bool(cli_tools) or cfg.tools_from_file
    threads = getattr(args, "threads", None) or cfg.threads
    memory_budget_mb = getattr(args, "memory_budget", None) or cfg.memory_budget_mb
    timeout = getattr(args, "timeout", None) or cfg.timeout or 600
    include = cfg.include
    exclude = cfg.exclude
    retries = cfg.retries  # May be int or RetryConfig
    per_tool = _copy_per_tool(cfg.per_tool)

    # Handle --skip-tools flag to exclude specific tools
    skip_tools = parse_tool_names(getattr(args, "skip_tools", None) or [])
    if skip_tools and tools:
        dropped = [t for t in tools if t in skip_tools]
        tools = [t for t in tools if t not in skip_tools]
        if dropped:
            # Say which tools were dropped. Filtering silently is how tools
            # came to appear in no stream and no artifact at all - a tool
            # requested and then absent everywhere reads as "it ran and found
            # nothing" to anyone reading the results.
            # Verified with the accounting reconciler: skipping a tool without
            # this line produces `NEVER MENTIONED` and a FAIL verdict.
            #
            # It goes through `_log`, not the stdlib logger, because the two
            # have different default floors: `_log` defaults to INFO while
            # `configure_scan_logging()` defaults the `scripts` logger to WARN -
            # deliberately, since that is the right default for library
            # diagnostics. An `.info()` here was therefore invisible in a normal
            # run and appeared only under `--log-level INFO|DEBUG`, which is the
            # exact silence this line exists to prevent (#871). Measured:
            # default 0 records, INFO 1, WARN 0, DEBUG 1.
            #
            # An earlier fix here corrected the logger's *parentage* - under
            # `python -m scripts.cli.jmo` this module's __name__ is "__main__",
            # so the module logger at the top of the file is not a child of
            # `scripts` and never receives the handler. That was real, and the
            # level floor was left untouched, so the record still did not reach
            # a normal run.
            #
            # The stdlib record stays as a DEBUG breadcrumb under the corrected
            # name. `_log` writes JSON to stderr directly and never touches
            # `logging`, so emitting at the user-facing level on both prints
            # every line twice - the trap chunk 10 measured.
            message = (
                f"Skipping {len(dropped)} tool(s) at user request "
                f"(--skip-tools): {', '.join(sorted(dropped))}"
            )
            _log(args, "INFO", message)
            logging.getLogger("scripts.cli.jmo").debug(message)

    return {
        "tools": tools,
        "explicit_tools": explicit_tools,
        "threads": threads,
        "memory_budget_mb": memory_budget_mb,
        "timeout": timeout,
        "include": include,
        "exclude": exclude,
        "retries": (
            retries if not isinstance(retries, int) else max(0, int(retries or 0))
        ),
        "per_tool": per_tool,
        "skip_tools": skip_tools,
    }


def _add_target_args(parser: argparse.ArgumentParser, target_group: Any = None) -> None:
    """Add common target scanning arguments (repos, images, IaC, URLs, GitLab, K8s)."""
    # Repository targets (mutually exclusive if in a group)
    tsv_help = (
        "TSV with a 'url' or 'full_name' column: clone each repository into "
        "--dest, then scan the clones"
    )
    if target_group:
        g = target_group
        g.add_argument("--repo", help="Path to a single repository to scan")
        g.add_argument(
            "--repos-dir", help="Directory whose immediate subfolders are repos to scan"
        )
        g.add_argument("--targets", help="File listing repo paths (one per line)")
        g.add_argument("--tsv", help=tsv_help)
    else:
        parser.add_argument("--repo", help="Path to a single repository to scan")
        parser.add_argument(
            "--repos-dir", help="Directory whose immediate subfolders are repos to scan"
        )
        parser.add_argument("--targets", help="File listing repo paths (one per line)")
        parser.add_argument("--tsv", help=tsv_help)
    parser.add_argument(
        "--dest",
        help=(
            "Where --tsv clones to (required with it), as <dest>/<owner>/<repo>; "
            "an existing clone of the same URL is fast-forwarded"
        ),
    )

    # Container image scanning
    parser.add_argument(
        "--image",
        action="append",
        help="Container image to scan (format: registry/image:tag; repeat for several)",
    )
    parser.add_argument("--images-file", help="File with one image per line")

    # IaC file scanning
    parser.add_argument(
        "--terraform-state",
        help="Terraform file to scan, such as main.tf (Terraform state is refused: "
        "no tool JMo runs reads it)",
    )
    parser.add_argument("--cloudformation", help="CloudFormation template to scan")
    parser.add_argument("--k8s-manifest", help="Kubernetes manifest file to scan")

    # Live web app/API scanning
    parser.add_argument(
        "--url",
        action="append",
        help="Web application URL to scan (repeat for several)",
    )
    parser.add_argument("--urls-file", help="File with URLs (one per line)")
    parser.add_argument(
        "--api-spec",
        help="OpenAPI definition (a file or an http(s) URL) for zap to import; "
        "needs exactly one --url, the API it attacks with the definition's "
        "operations",
    )

    # GitLab integration
    parser.add_argument(
        "--gitlab-url", help="GitLab instance URL (e.g., https://gitlab.com)"
    )
    parser.add_argument(
        "--gitlab-token", help="GitLab access token (or use GITLAB_TOKEN env var)"
    )
    parser.add_argument("--gitlab-repo", help="Single GitLab repo (format: group/repo)")

    # Kubernetes cluster scanning
    parser.add_argument("--k8s-context", help="Kubernetes context to scan")
    parser.add_argument(
        "--k8s-namespace",
        help="Kubernetes namespace to scan (without it: every namespace)",
    )
    parser.add_argument(
        "--k8s-all-namespaces", action="store_true", help="Scan all namespaces"
    )


class _ToolNamesAction(argparse.Action):
    """`--tools`/`--skip-tools`: split on commas and spaces, reject unknowns.

    `--tools trivy,syft` was one tool named `trivy,syft` that ran nowhere, and
    e2e tests written that way passed while scanning nothing (#1279). An
    unknown name is a usage error, exit 2, naming it; a removed one says so.
    """

    def __call__(self, parser, namespace, values, option_string=None):
        from scripts.core.tool_descriptors import UnknownToolError, parse_tool_names

        try:
            names = parse_tool_names(values or [])
        except UnknownToolError as exc:
            parser.error(f"{option_string}: {exc}")
        setattr(namespace, self.dest, names)


class _ConfigAction(argparse.Action):
    """`--config`: the path, and `config_named`, so a command can tell a file
    named here, which must be usable, from the default `jmo.yml`, which may be
    absent (#1774). Both are `jmo.yml` by default, so the value cannot tell.
    """

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        namespace.config_named = True


def _expand_home(value: str) -> str:
    """A path option's value with a leading `~` expanded (#1302).

    A shell expands an unquoted `~`, but a quoted one (a cron line, a generated
    script, a config value) reaches JMo as typed, and named a directory called
    `~` in the working directory. Expanded here, every command reading the
    option gets the same path.
    """
    return os.path.expanduser(value)


def _add_scan_config_args(parser: argparse.ArgumentParser) -> None:
    """Add common scan configuration arguments."""
    parser.add_argument(
        "--results-dir",
        default="results",
        type=_expand_home,
        help="Base results directory (default: results)",
    )
    parser.add_argument(
        "--config",
        type=_expand_home,
        default="jmo.yml",
        action=_ConfigAction,
        help="Config file (default: jmo.yml)",
    )
    parser.add_argument(
        "--tools",
        nargs="*",
        action=_ToolNamesAction,
        help="Override tools list from config (spaces or commas: trivy,syft)",
    )
    parser.add_argument(
        "--skip-tools",
        nargs="*",
        default=[],
        action=_ToolNamesAction,
        help="Tools to skip (e.g., --skip-tools zap nuclei)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Per-tool timeout in seconds (default: jmo.yml's, else 600). Given "
        "here, it also wins over a tool's minimum (opengrep and zap: 900 s); "
        "jmo.yml's does not, and per_tool.<tool>.timeout wins over both",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=None,
        help="Concurrent targets to scan, and the most tool runs at once across "
        "the scan (default: auto)",
    )
    parser.add_argument(
        "--memory-budget",
        type=_positive_int,
        default=None,
        metavar="MB",
        help="Most memory, in MB, the scan's tool runs hold at once (default: "
        "jmo.yml's memory_budget_mb, else half the memory free at scan start, "
        "never below 700). A run larger than it runs alone",
    )
    parser.add_argument(
        "--allow-missing-tools",
        action="store_true",
        help="If a tool is missing, create empty JSON instead of failing. "
        "Installs nothing and asks nothing",
    )
    parser.add_argument(
        "--no-install",
        action="store_true",
        help="Install nothing and ask nothing before the scan: a missing tool is "
        "recorded as failed, not installed. Without it, the scan installs the "
        "missing tools when nobody can answer, and asks at a terminal",
    )
    parser.add_argument(
        "--no-store-history",
        action="store_false",
        dest="store_history",
        default=True,
        help="Disable automatic history storage (default: enabled)",
    )
    parser.add_argument(
        "--fail-on-store-error",
        action="store_true",
        default=False,
        help=(
            "Exit non-zero if the scan could not be recorded in the history "
            "database (default: report the failure but still exit on findings "
            "alone)"
        ),
    )
    parser.add_argument(
        "--history-db",
        default=None,
        type=_expand_home,
        help="Path to history database (default: .jmo/history.db)",
    )
    parser.add_argument(
        "--no-store-raw-findings",
        action="store_true",
        help="Don't store raw finding data in history database (security: prevents secret persistence)",
    )
    parser.add_argument(
        "--encrypt-findings",
        action="store_true",
        help="Encrypt raw finding data in history database (requires JMO_ENCRYPTION_KEY env var)",
    )
    parser.add_argument(
        "--collect-metadata",
        action="store_true",
        help="Collect hostname/username metadata (default: disabled for privacy)",
    )
    # Session checkpointing flags
    resume_group = parser.add_mutually_exclusive_group()
    resume_group.add_argument(
        "--resume",
        action="store_true",
        default=False,
        help="Resume previous scan session without prompting",
    )
    resume_group.add_argument(
        "--no-resume",
        action="store_true",
        default=False,
        help="Start fresh scan, discard existing session",
    )


_VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARN", "ERROR")


def _log_level(value: str) -> str:
    """argparse type validating and normalizing a CLI --log-level value."""
    normalized = value.strip().upper()
    if normalized == "WARNING":
        normalized = "WARN"
    if normalized not in _VALID_LOG_LEVELS:
        raise argparse.ArgumentTypeError(
            f"expected one of {', '.join(_VALID_LOG_LEVELS)}, got {value!r}"
        )
    return normalized


def _severity_threshold(value: str) -> str:
    """argparse type refusing a --fail-on value that is not a severity.

    An empty one is no threshold, because a pipeline passes an empty variable.
    """
    if value and value.upper() not in SEVERITY_ORDER:
        raise argparse.ArgumentTypeError(
            f"{value!r} is not a severity. Use one of {', '.join(SEVERITY_ORDER)}, "
            "or leave it empty for no threshold"
        )
    return value


def _add_logging_args(parser: argparse.ArgumentParser) -> None:
    """Add common logging arguments."""
    parser.add_argument(
        "--log-level",
        type=_log_level,
        default=None,
        help="Log level: DEBUG|INFO|WARN|ERROR (default: from config)",
    )
    parser.add_argument(
        "--human-logs",
        action="store_true",
        help="Emit human-friendly colored logs instead of JSON",
    )


def _add_scan_args(subparsers: argparse._SubParsersAction) -> Any:
    """Add 'scan' subcommand arguments."""
    sp = subparsers.add_parser(
        "scan", help="Run configured tools on repos and write JSON outputs"
    )
    g = sp.add_mutually_exclusive_group(required=False)
    _add_target_args(sp, target_group=g)
    _add_scan_config_args(sp)
    _add_logging_args(sp)
    return sp


def _add_report_args(subparsers: argparse._SubParsersAction) -> Any:
    """Add 'report' subcommand arguments."""
    rp = subparsers.add_parser("report", help="Aggregate findings and emit reports")
    # Allow both positional and optional for results dir (backward compatible)
    rp.add_argument(
        "results_dir_pos",
        nargs="?",
        default=None,
        type=_expand_home,
        help="Directory with individual-repos/* tool outputs",
    )
    rp.add_argument(
        "--results-dir",
        dest="results_dir_opt",
        default=None,
        type=_expand_home,
        help="Directory with individual-repos/* tool outputs (optional form)",
    )
    rp.add_argument(
        "--out",
        default=None,
        type=_expand_home,
        help="Output directory (default: <results_dir>/summaries)",
    )
    rp.add_argument(
        "--config",
        type=_expand_home,
        default="jmo.yml",
        action=_ConfigAction,
        help="Config file (default: jmo.yml)",
    )
    rp.add_argument(
        "--fail-on",
        type=_severity_threshold,
        default=None,
        help="Severity threshold to exit non-zero: CRITICAL, HIGH, MEDIUM, LOW or "
        "INFO. If the scan counts as unfinished, the report lacks a tool output "
        "that JMo has no adapter for or could not read, or a target counts as "
        "failed, a threshold also turns exit code 0 into 1",
    )
    rp.add_argument(
        "--profile",
        action="store_true",
        help="Write timings.json: per-adapter PARSE timing for the report phase (tool run times live in scan-timings.json, written by scan). ",
    )
    rp.add_argument(
        "--threads",
        type=int,
        default=None,
        help="Override worker threads for aggregation (default: auto)",
    )
    rp.add_argument(
        "--policy",
        action="append",
        dest="policies",
        help="Policy to evaluate (can be specified multiple times, e.g., --policy owasp-top-10 --policy zero-secrets)",
    )
    rp.add_argument(
        "--fail-on-policy-violation",
        action="store_true",
        help="Exit 2 if there is no policy to evaluate or any requested policy could "
        "not be evaluated; otherwise exit 1 if an evaluated policy fails (its allow "
        "is false), if the scan counts as unfinished, if the report lacks a tool "
        "output that JMo has no adapter for or could not read, or if a target counts "
        "as failed",
    )
    # argparse takes the start of an option's name, and each start of --fail-on
    # (--f to --fail-o) is also the start of --fail-on-policy-violation. Named
    # here, they stay --fail-on, as they were before that flag existed.
    rp.add_argument(
        *("--fail-on"[:n] for n in range(3, len("--fail-on"))),
        dest="fail_on",
        type=_severity_threshold,
        help=argparse.SUPPRESS,
    )
    _add_logging_args(rp)
    # Accept --allow-missing-tools for symmetry with scan (no-op during report)
    rp.add_argument(
        "--allow-missing-tools",
        action="store_true",
        help="Accepted for compatibility; reporting tolerates missing tool outputs by default",
    )
    return rp


def _add_ci_args(subparsers: argparse._SubParsersAction) -> Any:
    """Add 'ci' subcommand arguments."""
    cp = subparsers.add_parser(
        "ci", help="Run scan then report with thresholds; convenient for CI"
    )
    cg = cp.add_mutually_exclusive_group(required=False)
    _add_target_args(cp, target_group=cg)
    _add_scan_config_args(cp)
    cp.add_argument(
        "--fail-on",
        type=_severity_threshold,
        default=None,
        help="Severity threshold to exit non-zero (for report): CRITICAL, HIGH, "
        "MEDIUM, LOW or INFO. If the report lacks a tool output that JMo could not "
        "read, a threshold also turns exit code 0 into 1",
    )
    cp.add_argument(
        "--profile",
        action="store_true",
        help="Write timings.json: per-adapter PARSE timing for the report phase (tool run times live in scan-timings.json, written by scan). ",
    )
    cp.add_argument(
        "--policy",
        action="append",
        dest="policies",
        help="Policy to evaluate in CI mode (can be specified multiple times, e.g., --policy owasp-top-10 --policy zero-secrets)",
    )
    cp.add_argument(
        "--fail-on-policy-violation",
        action="store_true",
        help="Fail CI (exit code 1) if any policy violations found. If the report "
        "lacks a tool output that JMo could not read, this also turns exit code 0 "
        "into 1",
    )
    cp.add_argument(
        "--strict-versions",
        action="store_true",
        help="Fail CI if tool versions don't match versions.yaml (v1.0.0: reproducible builds)",
    )
    _add_logging_args(cp)
    return cp


def _add_wizard_args(subparsers: argparse._SubParsersAction) -> Any:
    """Add 'wizard' subcommand for interactive guided scanning."""
    wizard_parser = subparsers.add_parser(
        "wizard", help="Interactive wizard for guided security scanning"
    )
    wizard_parser.add_argument(
        "--yes",
        action="store_true",
        help="Non-interactive mode: use defaults for all prompts",
    )
    wizard_parser.add_argument(
        "--mode",
        choices=["scan", "diff"],
        default="scan",
        help="Wizard mode: scan (default) or diff comparison",
    )

    # Diff mode arguments (use with --mode diff --yes)
    diff_group = wizard_parser.add_argument_group(
        "diff options",
        "Options for diff mode (use with --mode diff --yes for non-interactive)",
    )
    diff_group.add_argument(
        "--baseline",
        type=_expand_home,
        metavar="DIR",
        help="Baseline results directory for diff comparison",
    )
    diff_group.add_argument(
        "--current",
        type=_expand_home,
        metavar="DIR",
        help="Current results directory for diff comparison",
    )

    # Preset flags for automation (enables non-interactive wizard runs)
    preset_group = wizard_parser.add_argument_group(
        "preset options",
        "Preset wizard choices for automation (use with --yes for fully non-interactive)",
    )
    preset_group.add_argument(
        "--target-type",
        choices=["repo", "image", "iac", "url"],
        help="Target type to scan",
    )
    preset_group.add_argument(
        "--target",
        type=_expand_home,
        metavar="PATH_OR_IMAGE",
        help="Target value (repo path, image name, IaC path, or URL)",
    )

    # Execution mode
    exec_group = wizard_parser.add_mutually_exclusive_group()
    exec_group.add_argument(
        "--native",
        action="store_true",
        help="Use native execution mode (tools installed locally)",
    )
    exec_group.add_argument(
        "--docker",
        action="store_true",
        help="Use Docker execution mode (tools bundled in container)",
    )

    # Tool installation flags
    install_group = wizard_parser.add_argument_group(
        "tool installation",
        "Control automatic tool installation during wizard",
    )
    install_group.add_argument(
        "--auto-fix",
        action="store_true",
        help="Automatically install missing tools without prompting",
    )
    install_group.add_argument(
        "--install-deps",
        action="store_true",
        help="Automatically install missing dependencies (Java)",
    )

    # Advanced configuration
    advanced_group = wizard_parser.add_argument_group(
        "advanced options",
        "Override advanced scan settings",
    )
    advanced_group.add_argument(
        "--threads",
        type=int,
        metavar="N",
        help="Number of parallel threads for scanning",
    )
    advanced_group.add_argument(
        "--timeout",
        type=int,
        metavar="SECONDS",
        help="Per-tool timeout in seconds",
    )
    advanced_group.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Severity threshold for CI failures",
    )
    advanced_group.add_argument(
        "--results-dir",
        metavar="DIR",
        type=_expand_home,
        help="Output directory for scan results (default: results)",
    )

    # Artifact generation
    wizard_parser.add_argument(
        "--emit-script",
        metavar="FILE",
        nargs="?",
        const="jmo-scan.sh",
        type=_expand_home,
        help="Generate shell script (default: jmo-scan.sh)",
    )
    wizard_parser.add_argument(
        "--emit-make-target",
        metavar="FILE",
        nargs="?",
        const="Makefile.jmo",
        type=_expand_home,
        help="Generate Makefile target (default: Makefile.jmo)",
    )
    wizard_parser.add_argument(
        "--emit-gha",
        metavar="FILE",
        nargs="?",
        const=".github/workflows/jmo-security.yml",
        type=_expand_home,
        help="Generate GitHub Actions workflow (default: .github/workflows/jmo-security.yml)",
    )

    # Trend analysis (post-scan)
    wizard_parser.add_argument(
        "--analyze-trends",
        action="store_true",
        help="Automatically analyze trends after scan (non-interactive)",
    )
    wizard_parser.add_argument(
        "--export-trends-html",
        action="store_true",
        help="Export trend report as HTML after scan",
    )
    wizard_parser.add_argument(
        "--export-trends-json",
        action="store_true",
        help="Export trend report as JSON after scan",
    )

    # Policy evaluation
    wizard_parser.add_argument(
        "--policy",
        action="append",
        dest="policies",
        help="Policy to evaluate after scan (can be specified multiple times, e.g., --policy owasp-top-10 --policy zero-secrets)",
    )
    wizard_parser.add_argument(
        "--skip-policies",
        action="store_true",
        help="Ignore the --policy names, and do not offer policy evaluation after "
        "the scan. The scan still evaluates the policies that jmo.yml or a "
        "JMO_POLICY_* variable turns on. In Docker mode it gets no JMO_POLICY_* "
        "variable, and evaluates those of the jmo.yml inside the container",
    )
    wizard_parser.add_argument(
        "--history-db",
        dest="db",
        type=_expand_home,
        default=None,
        help="Path to the history database (default: .jmo/history.db)",
    )
    return wizard_parser


def _add_setup_args(subparsers: argparse._SubParsersAction) -> Any:
    """Add 'setup' subcommand for tool verification and installation."""
    setup_parser = subparsers.add_parser(
        "setup", help="Verify and optionally auto-install security tools"
    )
    setup_parser.add_argument(
        "--auto-install",
        action="store_true",
        help="Attempt to auto-install missing tools",
    )
    setup_parser.add_argument(
        "--print-commands",
        action="store_true",
        help="Print installation commands without executing",
    )
    setup_parser.add_argument(
        "--force-reinstall",
        action="store_true",
        help="Reinstall the installed tools too, and install the missing ones. "
        "Needs --auto-install (or --print-commands, which only prints the commands)",
    )
    # `--human-logs` used to be declared here on its own, which left `jmo setup`
    # as the only command carrying one half of the pair: it could change the
    # log FORMAT but not the log LEVEL. The two are one control (#879).
    _add_logging_args(setup_parser)
    setup_parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with error if any tools are missing",
    )
    return setup_parser


def _add_validate_args(
    subparsers: argparse._SubParsersAction,
) -> Any:
    """Add 'validate' subcommand for pre-release validation."""
    validate_parser = subparsers.add_parser(
        "validate",
        help="Run pre-release validation checks",
        description="""
Run comprehensive validation checks across 4 categories:
  cli        CLI flag and subcommand completeness
  scans      Adapter parsing, deduplication, normalization
  platform   Cross-platform behavior and security
  release    Version consistency, docs, tool versions

Two tiers:
  quick      Fixture-based checks, no external tools needed (default)
  full       Real tools, real scans, Docker builds

Examples:
  jmo validate                     # Quick validation (243 checks)
  jmo validate --tier full         # Full validation (271 checks)
  jmo validate --category cli      # CLI checks only
  jmo validate -v                  # Verbose per-check details
  jmo validate --json              # Machine-readable output

Exit codes: 0 = GO, 1 = NO-GO (a check failed), 2 = usage error.
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    validate_parser.add_argument(
        "--tier",
        choices=["quick", "full"],
        default="quick",
        help="Validation tier (default: quick)",
    )
    validate_parser.add_argument(
        "--category",
        metavar="CAT",
        help="Run specific categories (comma-separated: cli,scans,platform,release)",
    )
    validate_parser.add_argument(
        "--verbose", "-v", action="store_true", help="Show per-check details"
    )
    validate_parser.add_argument(
        "--fail-fast", action="store_true", help="Stop on first category failure"
    )
    validate_parser.add_argument(
        "--json", action="store_true", help="Machine-readable JSON output"
    )
    return validate_parser


def _add_tools_args(subparsers: argparse._SubParsersAction) -> Any:
    """Add 'tools' subcommand for tool management."""
    tools_parser = subparsers.add_parser(
        "tools",
        help="Check, install, and update security tools",
        description="""
Manage security tools for JMo scans.

Commands:
  check      Verify tool installation status
  install    Install missing tools
  update     Update outdated tools
  list       List available tools
  outdated   Show outdated tools

Examples:
  jmo tools check                     # Check every scanner and the policy engine
  jmo tools check trivy opengrep      # Check specific tools
  jmo tools install                   # Install missing (interactive)
  jmo tools install --yes             # Install without prompts
  jmo tools update --critical-only    # Update critical tools
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    tools_subparsers = tools_parser.add_subparsers(dest="tools_command")

    # CHECK
    check_parser = tools_subparsers.add_parser(
        "check", help="Check tool installation status"
    )
    check_parser.add_argument("tools", nargs="*", help="Specific tools to check")
    check_parser.add_argument("--json", action="store_true", help="Output as JSON")

    # INSTALL
    install_parser = tools_subparsers.add_parser(
        "install", help="Install missing tools"
    )
    install_parser.add_argument("tools", nargs="*", help="Specific tools to install")
    install_parser.add_argument(
        "--yes", "-y", action="store_true", help="Non-interactive mode"
    )
    install_parser.add_argument(
        "--dry-run", action="store_true", help="Show what would be installed"
    )
    install_parser.add_argument(
        "--print-script", action="store_true", help="Print install script"
    )
    install_parser.add_argument(
        "--sequential",
        "-S",
        action="store_true",
        help="Install tools sequentially (slower, for debugging)",
    )
    install_parser.add_argument(
        "--jobs",
        "-j",
        type=int,
        default=4,
        metavar="N",
        help="Number of parallel installation jobs (default: 4, max: 8)",
    )
    install_parser.add_argument(
        "--force",
        action="store_true",
        help="Reinstall a named tool even if already present (repairs an incomplete "
        "install). With no tool named, take the tools that a bare 'jmo tools install' "
        "covers, one at a time: reinstall each installed one as if it were named, "
        "and install each missing one",
    )

    # UPDATE
    update_parser = tools_subparsers.add_parser("update", help="Update outdated tools")
    update_parser.add_argument("tools", nargs="*", help="Specific tools to update")
    update_parser.add_argument(
        "--critical-only", action="store_true", help="Only update critical tools"
    )
    update_parser.add_argument(
        "--yes", "-y", action="store_true", help="Non-interactive mode"
    )

    # LIST
    list_parser = tools_subparsers.add_parser("list", help="List available tools")
    list_parser.add_argument("--json", action="store_true", help="Output as JSON")

    # OUTDATED
    outdated_parser = tools_subparsers.add_parser(
        "outdated", help="Show outdated tools"
    )
    outdated_parser.add_argument(
        "--critical-only", action="store_true", help="Only show critical tools"
    )
    outdated_parser.add_argument("--json", action="store_true", help="Output as JSON")

    # UNINSTALL
    uninstall_parser = tools_subparsers.add_parser(
        "uninstall",
        help="Remove JMo's data and keep the tools (--all: all of ~/.jmo)",
        description="""
Remove JMo Security's data from ~/.jmo, or with --all the whole folder.

Options:
  (default)    Remove config.yml, schedules.json, cache/ and tmp/ from ~/.jmo,
               keep the security tools there (bin/, tools/, yara-rules/,
               osv-db/, zap-home/), and leave every other entry, such as
               your policies/ and adapters/, in place and name it
  --all        Remove the whole ~/.jmo folder, including JMo-managed tools,
               isolated virtual environments under ~/.jmo/tools/, and your
               policies/ and adapters/. Pip-installed tool packages in your
               Python environment are left in place for manual removal
               (pip uninstall <package>).

Both modes remove the jmo-security package where pip shows it.

A scan writes its history to .jmo/history.db in the folder it ran in.
A history.db in ~/.jmo is left in place by default and removed by --all.

Examples:
  jmo tools uninstall              # Remove JMo's data, keep the tools
  jmo tools uninstall --all        # Remove the whole ~/.jmo folder
  jmo tools uninstall --dry-run    # Preview what would be removed
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    uninstall_parser.add_argument(
        "--all",
        "-a",
        action="store_true",
        help=(
            "Remove the whole ~/.jmo folder (including JMo-managed tools and "
            "isolated venvs; pip-installed tools in your Python environment "
            "require manual removal)"
        ),
    )
    uninstall_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be removed without removing",
    )
    uninstall_parser.add_argument(
        "--yes", "-y", action="store_true", help="Skip confirmation prompt"
    )

    # Debug command - troubleshoot version detection
    debug_parser = tools_subparsers.add_parser(
        "debug",
        help="Debug version detection for specific tools",
        description="""
Debug version detection issues for security tools.

Shows detailed information about:
  - Binary location and path
  - Version command executed
  - Raw stdout/stderr output
  - Regex pattern used
  - Pattern match results

Examples:
  jmo tools debug shellcheck        # Debug one tool
  jmo tools debug zap nuclei        # Debug multiple tools
  jmo tools debug --all             # Debug all tools
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    debug_parser.add_argument(
        "tools", nargs="*", help="Tools to debug version detection"
    )
    debug_parser.add_argument(
        "--all", "-a", action="store_true", help="Debug every scanner in the matrix"
    )

    # CLEAN - Phase 5: Clean isolated virtual environments
    clean_parser = tools_subparsers.add_parser(
        "clean",
        help="Clean isolated venvs (pip conflict tools)",
        description="""
Clean isolated virtual environments used for tools with pip conflicts.

Python tools such as checkov pin dependencies that must not reach
JMo's own environment, so they are installed in isolated venvs at
~/.jmo/tools/venvs/.

Use this command to:
  - Reclaim disk space
  - Fix corrupted isolated venv installations
  - Reset before reinstalling conflicting tools

Examples:
  jmo tools clean           # Show what would be removed (dry run)
  jmo tools clean --force   # Actually remove the isolated venvs

After cleaning, reinstall tools with:
  jmo tools install checkov
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    clean_parser.add_argument(
        "--force",
        "-f",
        action="store_true",
        help="Actually remove (default is dry run)",
    )

    return tools_parser


def _add_adapters_args(
    subparsers: argparse._SubParsersAction,
) -> Any:
    """Add 'adapters' subcommand arguments for plugin management."""
    adapters_parser = subparsers.add_parser("adapters", help="Manage adapter plugins")
    # `required=True` matches `policy`/`schedule`: bare `jmo adapters` prints
    # usage and exits 2. Without it argparse left `adapters_command` as None,
    # `cmd_adapters` fell through its if/elif to `return 0`, and the command
    # reported success while doing nothing -- the only subcommand in the CLI
    # that did (measured: history 1, tools 1, policy 2, schedule 2).
    adapters_subparsers = adapters_parser.add_subparsers(
        dest="adapters_command", required=True
    )

    # List command
    adapters_subparsers.add_parser("list", help="List all loaded adapter plugins")

    # Validate command
    validate_parser = adapters_subparsers.add_parser(
        "validate",
        help="Validate an adapter plugin file (imports it, so module-level code runs)",
    )
    validate_parser.add_argument(
        "file", type=_expand_home, help="Path to adapter plugin file"
    )

    return adapters_parser


def _add_schedule_args(
    subparsers: argparse._SubParsersAction,
) -> Any:
    """Add 'schedule' subcommand arguments for scheduled scan management."""
    schedule_parser = subparsers.add_parser(
        "schedule",
        help="Manage scheduled security scans",
        description="Manage scheduled scans using CI/CD or local cron",
    )
    schedule_subparsers = schedule_parser.add_subparsers(
        dest="schedule_action", required=True
    )

    # CREATE
    create_parser = schedule_subparsers.add_parser("create", help="Create new schedule")
    create_parser.add_argument("--name", required=True, help="Schedule name")
    create_parser.add_argument(
        "--cron", required=True, help="Cron expression (e.g., '0 2 * * *')"
    )
    create_parser.add_argument("--repos-dir", help="Repository directory to scan")
    create_parser.add_argument(
        "--image",
        action="append",
        help="Container image to scan (can specify multiple)",
    )
    create_parser.add_argument(
        "--url", action="append", help="Web URL to scan (can specify multiple)"
    )
    create_parser.add_argument(
        "--backend",
        default="github-actions",
        choices=["github-actions", "gitlab-ci", "local-cron"],
        help="Backend type",
    )
    create_parser.add_argument(
        "--timezone", default="UTC", help="Timezone for schedule (default: UTC)"
    )
    create_parser.add_argument("--description", help="Human-readable description")
    create_parser.add_argument(
        "--label", action="append", help="Label in KEY=VALUE format"
    )
    create_parser.add_argument(
        "--slack-webhook", help="Slack webhook URL for notifications"
    )

    # LIST
    list_parser = schedule_subparsers.add_parser("list", help="List schedules")
    list_parser.add_argument(
        "--format",
        choices=["table", "json", "yaml"],
        default="table",
        help="Output format",
    )
    list_parser.add_argument(
        "--label", action="append", help="Filter by label (KEY=VALUE)"
    )

    # GET
    get_parser = schedule_subparsers.add_parser("get", help="Get schedule details")
    get_parser.add_argument("name", help="Schedule name")
    get_parser.add_argument(
        "--format", choices=["json", "yaml"], default="yaml", help="Output format"
    )

    # UPDATE
    update_parser = schedule_subparsers.add_parser("update", help="Update schedule")
    update_parser.add_argument("name", help="Schedule name")
    update_parser.add_argument("--cron", help="New cron expression")
    # Mutually exclusive: the handler resolved `--suspend --resume` with an
    # if/elif, so suspend won and resume was discarded without a word. argparse
    # can say so properly, and does it before anything is written.
    suspend_group = update_parser.add_mutually_exclusive_group()
    suspend_group.add_argument(
        "--suspend", action="store_true", help="Suspend schedule"
    )
    suspend_group.add_argument("--resume", action="store_true", help="Resume schedule")

    # EXPORT
    export_parser = schedule_subparsers.add_parser(
        "export", help="Export workflow file"
    )
    export_parser.add_argument("name", help="Schedule name")
    export_parser.add_argument(
        "--backend",
        choices=["github-actions", "gitlab-ci"],
        help="Override backend type",
    )
    export_parser.add_argument(
        "--output", "-o", type=_expand_home, help="Output file (default: stdout)"
    )

    # INSTALL
    install_parser = schedule_subparsers.add_parser(
        "install", help="Install to local cron (Linux/macOS only)"
    )
    install_parser.add_argument("name", help="Schedule name")

    # UNINSTALL
    uninstall_parser = schedule_subparsers.add_parser(
        "uninstall", help="Remove from local cron"
    )
    uninstall_parser.add_argument("name", help="Schedule name")

    # DELETE
    delete_parser = schedule_subparsers.add_parser("delete", help="Delete schedule")
    delete_parser.add_argument("name", help="Schedule name")
    delete_parser.add_argument(
        "--force", action="store_true", help="Skip confirmation prompt"
    )

    # VALIDATE
    validate_parser = schedule_subparsers.add_parser(
        "validate", help="Validate schedule configuration"
    )
    validate_parser.add_argument("name", help="Schedule name")

    return schedule_parser


def _add_mcp_args(subparsers: argparse._SubParsersAction) -> Any:
    """Add 'mcp-server' subcommand arguments for AI remediation server."""
    mcp_parser = subparsers.add_parser(
        "mcp-server",
        help="Start MCP server for AI-powered remediation (GitHub Copilot, Claude Code, etc.)",
        description="""
Start JMo Security MCP Server for AI-powered remediation orchestration.

The MCP server provides a standardized interface for AI tools to query security
findings and suggest fixes. Supports GitHub Copilot, Claude Code, OpenAI Codex,
and any MCP-compatible client.

Usage:
    # Development mode (stdio transport for Claude Desktop)
    uv run mcp dev scripts/jmo_mcp/jmo_server.py

    # Production mode (via jmo CLI)
    jmo mcp-server --results-dir ./results --repo-root .

Environment Variables:
    MCP_RESULTS_DIR: Path to results directory (used when --results-dir is not given)
    MCP_REPO_ROOT: Path to repository root (used when --repo-root is not given)
    JMO_MCP_API_KEYS: Comma-separated API keys (see --api-key; NOT enforced)

SECURITY: this server does not authenticate callers. Rate limiting is enforced;
access control is not, because stdio transport supplies no caller identity to
check a key against. Every client that can reach the process is trusted.

See: docs/MCP_SETUP.md for GitHub Copilot and Claude Code integration guides.
        """,
    )
    # No `default=` on these two: `cmd_mcp_server` has to tell an option that was not
    # given from one given with the default's own value, which wins over the variable.
    mcp_parser.add_argument(
        "--results-dir",
        type=_expand_home,
        help="Path to results directory (default: MCP_RESULTS_DIR if set, else ./results)",
    )
    mcp_parser.add_argument(
        "--repo-root",
        type=_expand_home,
        help="Path to repository root (default: MCP_REPO_ROOT if set, else current directory)",
    )
    mcp_parser.add_argument(
        "--api-key",
        help=(
            "API key to register (sets JMO_MCP_API_KEYS). NOT ENFORCED -- the "
            "server has no caller identity to check it against and will warn "
            "at startup. Does not enable authentication."
        ),
    )
    _add_logging_args(mcp_parser)
    return mcp_parser


def _add_history_args(
    subparsers: argparse._SubParsersAction,
) -> Any:
    """Add 'history' subcommand arguments for historical scan management."""
    history_parser = subparsers.add_parser(
        "history",
        help="Manage historical scan database (store, query, analyze trends)",
        description="""
Manage historical scan database for trend analysis and security posture tracking.

The history database stores all scans in SQLite for:
- Historical comparison (track security improvements over time)
- Machine-readable diffs (identify new/resolved findings between scans)
- Trend analysis (multi-scan intelligence and regression detection)
- Compliance tracking (demonstrate security improvements for audits)

Database Location: .jmo/history.db (default)

Usage Examples:
    # Manually store a completed scan
    jmo history store --results-dir ./results

    # List recent scans
    jmo history list --limit 10

    # Show detailed scan information
    jmo history show abc123

    # Query scans by branch
    jmo history list --branch main

    # Show database statistics
    jmo history stats

    # Delete scans older than 90 days
    jmo history prune --older-than 90d

    # Export all scans as JSON
    jmo history export --format json > history.json

See: docs/HISTORY_GUIDE.md for complete documentation.
        """,
    )
    history_subparsers = history_parser.add_subparsers(dest="history_command")

    # Common arguments
    def add_db_arg(parser):
        """Add --history-db to a parser: the SQLite history database's location.

        One spelling with `jmo scan` and `jmo ci` (#1082); it keeps the dest
        `db`, which the history and trends commands read.

        Adds a command-line argument that allows users to specify a custom path
        for the SQLite history database. Used by history and trends commands.

        Args:
            parser (argparse.ArgumentParser): Parser to modify in-place

        Returns:
            None (modifies parser in-place by adding argument)

        Example:
            >>> parser = argparse.ArgumentParser()
            >>> add_db_arg(parser)
            >>> args = parser.parse_args(['--history-db', '/custom/path.db'])
            >>> print(args.db)
            /custom/path.db

        Note:
            Default database location is .jmo/history.db relative to current directory.
            Database file is created automatically if it doesn't exist.

        """
        parser.add_argument(
            "--history-db",
            dest="db",
            default=None,
            type=_expand_home,
            help="Path to the history database (default: .jmo/history.db)",
        )

    # STORE
    store_parser = history_subparsers.add_parser(
        "store", help="Manually store a completed scan"
    )
    _add_logging_args(store_parser)
    store_parser.add_argument(
        "--results-dir",
        required=True,
        type=_expand_home,
        help="Path to results directory (must contain summaries/findings.json)",
    )
    store_parser.add_argument(
        "--commit", help="Git commit hash (optional, auto-detected if not provided)"
    )
    store_parser.add_argument(
        "--branch", help="Git branch name (optional, auto-detected if not provided)"
    )
    store_parser.add_argument(
        "--tag", help="Git tag (optional, auto-detected if not provided)"
    )
    add_db_arg(store_parser)

    # LIST
    list_parser = history_subparsers.add_parser("list", help="List all scans")
    _add_logging_args(list_parser)
    list_parser.add_argument("--branch", help="Filter by branch name")
    list_parser.add_argument(
        "--since",
        type=_time_delta,
        help="Filter by time delta (e.g., 7d, 30d, 90d)",
    )
    list_parser.add_argument(
        "--limit", type=int, default=50, help="Maximum number of results (default: 50)"
    )
    list_parser.add_argument("--json", action="store_true", help="Output as JSON")
    add_db_arg(list_parser)

    # SHOW
    show_parser = history_subparsers.add_parser(
        "show", help="Show detailed scan information"
    )
    _add_logging_args(show_parser)
    show_parser.add_argument(
        "scan_id",
        help="Scan UUID (full or partial, e.g., 'abc123'; partial must match one scan)",
    )
    show_parser.add_argument(
        "--findings", action="store_true", help="Include all findings in output"
    )
    show_parser.add_argument("--json", action="store_true", help="Output as JSON")
    add_db_arg(show_parser)

    # QUERY
    query_parser = history_subparsers.add_parser(
        "query", help="Execute custom SQL query"
    )
    _add_logging_args(query_parser)
    query_parser.add_argument("query", help="SQL query to execute")
    query_parser.add_argument(
        "--format",
        choices=["table", "json", "csv"],
        default="table",
        help="Output format (default: table)",
    )
    add_db_arg(query_parser)

    # PRUNE
    prune_parser = history_subparsers.add_parser("prune", help="Delete old scans")
    _add_logging_args(prune_parser)
    prune_parser.add_argument(
        "--older-than",
        required=True,
        type=_time_delta,
        help="Delete scans older than time delta (e.g., 30d, 90d, 180d)",
    )
    prune_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be deleted without actually deleting",
    )
    prune_parser.add_argument(
        "--force", action="store_true", help="Skip confirmation prompt"
    )
    add_db_arg(prune_parser)

    # EXPORT
    export_parser = history_subparsers.add_parser(
        "export", help="Export scans to JSON/CSV"
    )
    _add_logging_args(export_parser)
    export_parser.add_argument(
        "--scan-id", help="Export specific scan by UUID (optional)"
    )
    export_parser.add_argument(
        "--since",
        type=_time_delta,
        help="Export scans from time delta (e.g., 30d)",
    )
    export_parser.add_argument(
        "--format",
        choices=["json", "csv"],
        default="json",
        help="Output format (default: json)",
    )
    add_db_arg(export_parser)

    # STATS
    stats_parser = history_subparsers.add_parser(
        "stats", help="Show database statistics"
    )
    _add_logging_args(stats_parser)
    stats_parser.add_argument("--json", action="store_true", help="Output as JSON")
    add_db_arg(stats_parser)

    # diff subcommand
    diff_parser = history_subparsers.add_parser(
        "diff", help="Compare two scans and show differences"
    )
    _add_logging_args(diff_parser)
    diff_parser.add_argument("scan_id_1", help="First scan ID (baseline)")
    diff_parser.add_argument("scan_id_2", help="Second scan ID (comparison)")
    diff_parser.add_argument("--json", action="store_true", help="Output as JSON")
    add_db_arg(diff_parser)

    # trends subcommand
    trends_parser = history_subparsers.add_parser(
        "trends", help="Show security trends over time for a branch"
    )
    _add_logging_args(trends_parser)
    trends_parser.add_argument(
        "--branch",
        default=None,
        help="Branch name (default: every branch)",
    )
    trends_parser.add_argument(
        "--days",
        type=_positive_int,
        default=30,
        help="Number of days to analyze (default: 30)",
    )
    trends_parser.add_argument("--json", action="store_true", help="Output as JSON")
    add_db_arg(trends_parser)

    # OPTIMIZE (Phase 4.1)
    optimize_parser = history_subparsers.add_parser(
        "optimize", help="Optimize database performance (VACUUM, ANALYZE)"
    )
    _add_logging_args(optimize_parser)
    optimize_parser.add_argument(
        "--json", action="store_true", help="Output results as JSON"
    )
    add_db_arg(optimize_parser)

    # MIGRATE (Phase 4.3)
    migrate_parser = history_subparsers.add_parser(
        "migrate", help="Apply pending database schema migrations"
    )
    _add_logging_args(migrate_parser)
    migrate_parser.add_argument(
        "--target-version",
        default=None,
        help="Target schema version (default: apply all pending migrations)",
    )
    migrate_parser.add_argument(
        "--json", action="store_true", help="Output results as JSON"
    )
    add_db_arg(migrate_parser)

    # VERIFY (Phase 4.4)
    verify_parser = history_subparsers.add_parser(
        "verify", help="Verify database integrity (PRAGMA checks)"
    )
    _add_logging_args(verify_parser)
    verify_parser.add_argument(
        "--json", action="store_true", help="Output results as JSON"
    )
    add_db_arg(verify_parser)

    # REPAIR (Phase 4.4)
    repair_parser = history_subparsers.add_parser(
        "repair", help="Repair corrupted database (dump/reimport)"
    )
    _add_logging_args(repair_parser)
    repair_parser.add_argument(
        "--force",
        action="store_true",
        help="Skip confirmation prompt and proceed with repair",
    )
    repair_parser.add_argument(
        "--json", action="store_true", help="Output results as JSON"
    )
    add_db_arg(repair_parser)

    return history_parser


def _time_delta(value: str) -> str:
    """argparse type validating a positive time delta string (e.g., 7d, 24h)."""
    try:
        parse_time_delta(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None
    return value


def _positive_int(value: str) -> int:
    """argparse type for a count that must be at least 1.

    Raises:
        argparse.ArgumentTypeError: If the value is not an integer >= 1.
    """
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"expected an integer >= 1, got {value!r}"
        ) from None
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"expected an integer >= 1, got {parsed}")
    return parsed


def _non_negative_int(value: str) -> int:
    """argparse type for a count that may be 0 but not negative.

    Raises:
        argparse.ArgumentTypeError: If the value is not an integer >= 0.
    """
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"expected an integer >= 0, got {value!r}"
        ) from None
    if parsed < 0:
        raise argparse.ArgumentTypeError(f"expected an integer >= 0, got {parsed}")
    return parsed


def _add_trends_args(subparsers: argparse._SubParsersAction) -> Any:
    """Add 'trends' subcommand arguments for security trend analysis."""
    trends_parser = subparsers.add_parser(
        "trends",
        help="Analyze security trends over time (Phase 1-3 complete)",
        description="""
Analyze security trends over time using SQLite historical data.

Features:
- Statistical trend validation (Mann-Kendall test)
- Regression detection (CRITICAL/HIGH increases)
- Security posture scoring (0-100 scale)
- Automated insights generation
- Side-by-side scan comparisons

Usage Examples:
    # Analyze last 10 scans
    jmo trends analyze --last 10

    # Analyze last 30 days with statistical validation
    jmo trends analyze --days 30 --validate-statistics

    # Show regression detections
    jmo trends regressions --severity CRITICAL

    # Security score history
    jmo trends score --last 30

    # Compare two scans
    jmo trends compare abc123 def456

    # Show insights
    jmo trends insights
        """,
    )
    trends_subparsers = trends_parser.add_subparsers(dest="trends_command")

    # Common arguments
    def add_common_trend_args(parser, *, branch: bool = True):
        """Add common trend analysis arguments to argparse parser.

        Adds arguments shared by multiple trend subcommands (analyze, show, insights)
        including database path and branch selection.

        Args:
            parser (argparse.ArgumentParser): Parser to modify in-place
            branch (bool): Whether this subcommand can act on a branch filter.
                False for `show` and `compare`, which are addressed by scan
                ID -- they accepted --branch and discarded it, so a user who
                passed one believed a filter was in effect that never was.

        Returns:
            None (modifies parser in-place by adding arguments)

        Example:
            >>> parser = argparse.ArgumentParser()
            >>> add_common_trend_args(parser)
            >>> args = parser.parse_args(['--history-db', 'custom.db', '--branch', 'dev'])
            >>> print(args.db, args.branch)
            custom.db dev

        Note:
            --history-db goes on every trend subcommand that reads the database.
            --branch goes on the four that filter by it (analyze, regressions,
            score, insights); show and compare take scan IDs.

        """
        parser.add_argument(
            "--history-db",
            dest="db",
            default=None,
            type=_expand_home,
            help="Path to the history database (default: .jmo/history.db)",
        )
        if branch:
            parser.add_argument(
                "--branch",
                default=None,
                help=(
                    "Git branch to analyze (default: every branch). A branch "
                    "filter cannot match a scan whose branch is unknown, and "
                    "those are stored NULL."
                ),
            )

    # ANALYZE
    analyze_parser = trends_subparsers.add_parser(
        "analyze", help="Analyze security trends with flexible filters"
    )
    _add_logging_args(analyze_parser)
    analyze_parser.add_argument(
        "--days",
        type=_positive_int,
        help="Number of days to analyze (e.g., 30)",
    )
    analyze_parser.add_argument(
        "--last",
        type=_positive_int,
        help="Last N scans to analyze (e.g., 10)",
    )
    analyze_parser.add_argument(
        "--scan-ids",
        nargs="+",
        help="Specific scan IDs to analyze",
    )
    analyze_parser.add_argument(
        "--validate-statistics",
        action="store_true",
        help="Run Mann-Kendall statistical validation",
    )
    analyze_parser.add_argument(
        "--format",
        choices=["terminal", "json"],
        default="terminal",
        help="Output format (default: terminal)",
    )
    analyze_parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show detailed output (top rules, etc.)",
    )
    analyze_parser.add_argument(
        "--export-json",
        type=_expand_home,
        help="Export analysis to JSON file",
    )
    analyze_parser.add_argument(
        "--export-html",
        type=_expand_home,
        help="Export analysis to HTML file",
    )
    # These four were read by cmd_trends_analyze from the day trend analysis
    # landed and declared by nobody, so every getattr() found None and
    # scripts/core/trend_exporters.py was unreachable from the CLI. The
    # exporters themselves are a documented, semver-stable public API.
    analyze_parser.add_argument(
        "--export-csv",
        type=_expand_home,
        help="Export analysis to CSV file (Excel, Google Sheets)",
    )
    analyze_parser.add_argument(
        "--export-prometheus",
        type=_expand_home,
        help="Export analysis as Prometheus metrics (.prom)",
    )
    analyze_parser.add_argument(
        "--export-grafana",
        type=_expand_home,
        help="Export a Grafana dashboard definition (JSON)",
    )
    analyze_parser.add_argument(
        "--export-dashboard",
        type=_expand_home,
        help="Export trend data for the JMo dashboard (JSON)",
    )
    add_common_trend_args(analyze_parser)

    # SHOW
    show_parser = trends_subparsers.add_parser(
        "show", help="Show trend context for a specific scan"
    )
    _add_logging_args(show_parser)
    show_parser.add_argument(
        "scan_id",
        help="Scan ID to show context for",
    )
    show_parser.add_argument(
        "--context",
        type=_non_negative_int,
        default=5,
        help="Number of scans before/after to show (default: 5)",
    )
    add_common_trend_args(show_parser, branch=False)

    # REGRESSIONS
    regressions_parser = trends_subparsers.add_parser(
        "regressions", help="List all detected regressions"
    )
    _add_logging_args(regressions_parser)
    regressions_parser.add_argument(
        "--last",
        type=_positive_int,
        help="Last N scans to analyze",
    )
    regressions_parser.add_argument(
        "--severity",
        choices=["CRITICAL", "HIGH"],
        help="Filter by severity",
    )
    regressions_parser.add_argument(
        "--fail-on-any",
        action="store_true",
        help="Exit with error code 1 if any regressions found (for CI)",
    )
    add_common_trend_args(regressions_parser)

    # SCORE
    score_parser = trends_subparsers.add_parser(
        "score", help="Show security posture score history"
    )
    _add_logging_args(score_parser)
    score_parser.add_argument(
        "--last",
        type=_positive_int,
        help="Last N scans to analyze",
    )
    score_parser.add_argument(
        "--days",
        type=_positive_int,
        help="Number of days to analyze",
    )
    add_common_trend_args(score_parser)

    # COMPARE
    compare_parser = trends_subparsers.add_parser(
        "compare", help="Compare two specific scans side-by-side"
    )
    _add_logging_args(compare_parser)
    compare_parser.add_argument(
        "scan_id_1",
        help="First scan ID",
    )
    compare_parser.add_argument(
        "scan_id_2",
        help="Second scan ID",
    )
    compare_parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show sample findings from diff",
    )
    add_common_trend_args(compare_parser, branch=False)

    # INSIGHTS
    insights_parser = trends_subparsers.add_parser(
        "insights", help="List all automated insights"
    )
    _add_logging_args(insights_parser)
    insights_parser.add_argument(
        "--last",
        type=_positive_int,
        help="Last N scans to analyze",
    )
    add_common_trend_args(insights_parser)

    # EXPLAIN
    explain_parser = trends_subparsers.add_parser(
        "explain", help="Explain how trend metrics are calculated"
    )
    _add_logging_args(explain_parser)
    explain_parser.add_argument(
        "metric",
        nargs="?",
        choices=["score", "mann-kendall", "regressions", "trend", "all"],
        default="all",
        help="Metric to explain (default: all)",
    )

    return trends_parser


def _add_policy_args(subparsers: argparse._SubParsersAction) -> Any:
    """Add 'policy' subcommand arguments for Policy-as-Code management."""
    policy_parser = subparsers.add_parser(
        "policy",
        help="Manage Policy-as-Code (OPA) for security governance",
        description="""
Manage OPA-based policies for custom security governance and compliance enforcement.

Commands:
- list      List all available policies (builtin + user)
- validate  Validate policy syntax with OPA
- test      Test policy against sample findings
- show      Display policy metadata and content
- install   Install builtin policy to user directory for customization

Policy Locations:
- Built-in: policies/builtin/
- User:     ~/.jmo/policies/

Usage Examples:
    # List all policies
    jmo policy list

    # Validate policy syntax
    jmo policy validate zero-secrets

    # Test policy with findings
    jmo policy test zero-secrets --findings-file results/summaries/findings.json

    # Show policy details
    jmo policy show owasp-top-10

    # Install policy for customization
    jmo policy install pci-dss

See: docs/POLICY_AS_CODE.md for complete documentation.
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    policy_subparsers = policy_parser.add_subparsers(
        dest="policy_command", required=True
    )

    # LIST
    policy_list_parser = policy_subparsers.add_parser(
        "list", help="List all available policies"
    )
    _add_logging_args(policy_list_parser)

    # VALIDATE
    validate_parser = policy_subparsers.add_parser(
        "validate", help="Validate policy syntax"
    )
    _add_logging_args(validate_parser)
    validate_parser.add_argument("policy", help="Policy name (without .rego extension)")

    # TEST
    test_parser = policy_subparsers.add_parser(
        "test", help="Test policy with findings file"
    )
    _add_logging_args(test_parser)
    test_parser.add_argument("policy", help="Policy name (without .rego extension)")
    test_parser.add_argument(
        "--findings-file",
        type=_expand_home,
        required=True,
        help="Path to JSON file with findings (e.g., results/summaries/findings.json)",
    )

    # SHOW
    show_parser = policy_subparsers.add_parser(
        "show", help="Display policy metadata and content"
    )
    _add_logging_args(show_parser)
    show_parser.add_argument("policy", help="Policy name (without .rego extension)")

    # INSTALL
    install_parser = policy_subparsers.add_parser(
        "install", help="Install builtin policy to user directory"
    )
    _add_logging_args(install_parser)
    install_parser.add_argument(
        "policy", help="Policy name to install (without .rego extension)"
    )
    install_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing policy if already installed",
    )

    return policy_parser


def _add_attest_args(subparsers: argparse._SubParsersAction) -> None:
    """Add 'attest' subcommand arguments for generating attestations."""
    attest_parser = subparsers.add_parser(
        "attest",
        help="Generate SLSA attestation for scan results",
        description="""
Generate cryptographic attestation for findings using SLSA provenance v1.0.

The attestation proves:
- What was scanned (subject with multi-hash digests)
- How it was scanned (tools, parameters)
- When it was scanned (timestamps)
- Where it was scanned (builder ID, CI context)

Example:
  jmo attest results/summaries/findings.json
  jmo attest findings.json --sign --rekor
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    attest_parser.add_argument(
        "subject", type=_expand_home, help="File to attest (e.g., findings.json)"
    )
    attest_parser.add_argument(
        "--output",
        "-o",
        type=_expand_home,
        help="Output path for attestation (default: <subject>.att.json)",
    )
    attest_parser.add_argument(
        "--sign",
        action="store_true",
        help="Sign attestation with Sigstore keyless signing. "
        "In CI (GitHub Actions, GitLab CI), uses automatic OIDC. "
        "Locally, opens a browser for OAuth authentication.",
    )
    attest_parser.add_argument(
        "--rekor", action="store_true", help="Upload to Rekor transparency log"
    )
    attest_parser.add_argument(
        "--scan-args", help="JSON file with original scan arguments"
    )
    attest_parser.add_argument(
        "--tools", nargs="+", help="Tools used in scan (e.g., trivy opengrep)"
    )
    _add_logging_args(attest_parser)


def _add_verify_args(subparsers: argparse._SubParsersAction) -> None:
    """Add 'verify' subcommand arguments for verifying attestations."""
    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify SLSA attestation for scan results",
        description="""
Verify cryptographic attestation and detect tampering.

Verification checks:
- Subject digest matches attestation (always)
- Attestation format is valid (always)
- Tamper indicators: timestamps, builder, suspicious patterns (always)
- Signature -- ONLY when --cert-identity and --cert-oidc-issuer are given.
  Without an expected signer a bundle proves only that somebody signed it,
  so it is reported as NOT CHECKED rather than quietly counted as a pass.
- Rekor transparency log -- only with --rekor-check, which needs a bundle

Exit codes:
  0 - Verification succeeded
  1 - Verification ran and failed, or tampering was detected
  2 - Usage error: a path does not exist or a required flag is missing,
      so nothing was verified

Example:
  jmo verify findings.json
  jmo verify findings.json --rekor-check \\
      --cert-identity you@example.com \\
      --cert-oidc-issuer https://oauth2.sigstore.dev/auth
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    verify_parser.add_argument(
        "subject", type=_expand_home, help="File to verify (e.g., findings.json)"
    )
    verify_parser.add_argument(
        "--attestation",
        "-a",
        type=_expand_home,
        help="Attestation file (default: <subject>.att.json)",
    )
    verify_parser.add_argument(
        "--signature",
        "-s",
        help="Sigstore bundle to verify the attestation against "
        "(default: <attestation>.sigstore.json)",
    )
    verify_parser.add_argument(
        "--cert-identity",
        help="Expected signer identity in the certificate SAN "
        "(required to check a signature)",
    )
    verify_parser.add_argument(
        "--cert-oidc-issuer",
        help="Expected OIDC issuer URL in the certificate "
        "(required to check a signature)",
    )
    verify_parser.add_argument(
        "--rekor-check",
        action="store_true",
        help="Confirm the signature bundle's Rekor transparency log entry "
        "exists (requires a signature check; makes a network request)",
    )
    _add_logging_args(verify_parser)


def _add_diff_args(subparsers: argparse._SubParsersAction) -> Any:
    """Add 'diff' subcommand arguments for comparing scans."""
    diff_parser = subparsers.add_parser(
        "diff",
        help="Compare two security scans",
        description="""
Compare security scans to show new, resolved, and modified findings.

Supports three modes:
1. Auto mode: Auto-detect scans based on Git context (NEW in v1.0.0)
   jmo diff --auto

2. Directory mode: Compare scan result directories (default)
   jmo diff baseline-results/ current-results/

3. SQLite mode: Compare historical scan IDs
   jmo diff --scan abc123 --scan def456
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Auto-detection mode (NEW)
    diff_parser.add_argument(
        "--auto",
        action="store_true",
        help="Auto-detect baseline/current scans and suggest format based on Git context",
    )

    # Mode selection - positional directories OR --scan flags
    diff_parser.add_argument(
        "directories",
        type=_expand_home,
        nargs="*",
        help="Two directories to compare (baseline current)",
    )
    diff_parser.add_argument(
        "--scan",
        action="append",
        dest="scan_ids",
        help="SQLite scan ID (use twice: --scan abc123 --scan def456)",
    )

    # Output options
    # No argparse default. `cmd_diff` resolves an unset value to "md", which
    # leaves `--auto` able to tell "the user did not choose" from "the user
    # chose md" -- the distinction its advertised format suggestion needs. A
    # default of "md" here made `args.format` permanently truthy, so
    # `suggest_output_format()` was unreachable.
    diff_parser.add_argument(
        "--format",
        choices=["json", "md", "html", "sarif"],
        default=None,
        help="Output format (default: md, or suggested by --auto)",
    )
    diff_parser.add_argument(
        "--output",
        type=_expand_home,
        help="Output file path (default: stdout for md/json)",
    )

    # Modification detection (Decision 4)
    diff_parser.add_argument(
        "--no-modifications",
        action="store_true",
        help="Disable modification detection (faster)",
    )

    # Filtering
    diff_parser.add_argument(
        "--severity",
        help="Filter by severity (comma-separated): CRITICAL,HIGH",
    )
    diff_parser.add_argument(
        "--tool",
        help="Filter by tool (comma-separated): opengrep,trivy",
    )
    diff_parser.add_argument(
        "--only",
        choices=["new", "resolved", "modified"],
        help="Show only specific category",
    )

    # SQLite options
    diff_parser.add_argument(
        "--history-db",
        dest="db",
        type=_expand_home,
        help="Path to the history database (default: .jmo/history.db)",
    )

    # `jmo diff` emits records and could not be turned up or down: the diff
    # engine warns when findings carry no usable id or a findings.json holds
    # non-object entries, and `--format html` warns on every run. `main()`
    # already calls `configure_scan_logging(args)` for every command, so
    # accepting the flag is the whole fix -- it reads `log_level` off whatever
    # namespace it is handed (#879).
    _add_logging_args(diff_parser)

    return diff_parser


def build_parser() -> argparse.ArgumentParser:
    """Build the full jmo argument parser without parsing anything.

    Split out of ``parse_args`` so the parser is available as an *oracle*.
    ``cli_validator.MAIN_SUBCOMMANDS`` used to be a hand-maintained list and had
    drifted to 13 of 20 subcommands (#783); a restated list cannot notice a
    subcommand nobody added it to. Anything that needs to know the CLI surface
    now walks this parser instead of keeping its own copy.
    """
    ap = argparse.ArgumentParser(
        prog="jmo",
        description="JMo Security Audit Suite - Unified security scanning",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
BEGINNER-FRIENDLY COMMANDS:
  wizard              Interactive wizard for guided security scanning
  setup               Verify and install security tools

ADVANCED COMMANDS:
  scan                Run configured tools on repositories (low-level)
  report              Aggregate findings and emit reports
  ci                  Scan + report with failure thresholds (for CI/CD)
  adapters            Manage adapter plugins
  policy              Policy-as-Code management (install, validate, test, list, show)
  mcp-server          Start MCP server for AI-powered remediation
  build               Build Docker images (replaces make docker-build)

QUICK START:
  jmo wizard                         # Interactive guided scanning
  jmo ci --repo ./myapp              # Scan + report one repository
  jmo ci --repos-dir ~/repos         # Scan all repositories in directory
  jmo scan --help                    # Show advanced options

Documentation: https://docs.jmotools.com
        """,
    )
    ap.add_argument(
        "--version",
        action="version",
        version=f"JMo Security v{__version__}",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    # Beginner-friendly commands
    _add_wizard_args(sub)
    _add_setup_args(sub)

    # Advanced commands
    _add_scan_args(sub)
    _add_report_args(sub)
    _add_ci_args(sub)
    _add_diff_args(sub)
    _add_attest_args(sub)  # SLSA attestation
    _add_verify_args(sub)  # Attestation verification
    _add_adapters_args(sub)
    _add_schedule_args(sub)
    _add_mcp_args(sub)
    _add_history_args(sub)
    _add_trends_args(sub)
    _add_policy_args(sub)  # Policy-as-Code commands
    _add_tools_args(sub)  # Tool management commands
    _add_validate_args(sub)  # Pre-release validation
    add_build_args(sub)  # Docker build commands

    return ap


def parse_args():
    """Parse command-line arguments for jmo CLI."""
    ap = build_parser()

    try:
        return ap.parse_args()
    except SystemExit as e:
        # Only suppress exit(0) for help/version during pytest
        # Let errors (exit code != 0) propagate naturally
        if os.getenv("PYTEST_CURRENT_TEST") and e.code == 0:
            return argparse.Namespace()
        raise


def _check_scan_tools(
    args, requested_tools: list[str]
) -> tuple[list[str] | None, list[str]]:
    """
    Check tool availability before a scan, and install what is missing.

    Something is missing when a requested tool is not installed, or when
    YARA-X's engine is installed and the pinned rules JMo fetches for it are
    not. Then:
    1. Under --allow-missing-tools or --no-install nothing is installed and
       nothing is asked, and inside JMo's image (DOCKER_CONTAINER=1) neither.
    2. When nobody can answer, the scan says so and installs what is missing
       before it starts.
    3. At a terminal it asks, and "Install" is the default answer.

    Args:
        args: Parsed command line arguments
        requested_tools: List of tool names requested for the scan

    Returns:
        (tools to scan, missing tool names). The first element is every
        requested tool when the scan goes ahead. It is empty only when the user
        chose [3] Cancel scan, and None only when they pressed Ctrl-C at the
        prompt or during the install (both logged here): `cmd_scan` exits 2 and
        130. The missing names are the requested tools that are not installed,
        after an install those whose install failed and of which the scan finds
        no other copy. YARA-X with its engine is never one of them, even when its
        rules could not be fetched: it runs, and fails without them.

        A missing tool is no longer removed from the scan (v2.0.0 Phase 3). It
        was, and on this host it then had no row anywhere: the scan jobs, which
        resolve each binary themselves, never saw it. Now each one is recorded
        as `failed:not installed`, or `skipped:not installed` under
        `--allow-missing-tools`, on every target it reads.
    """
    requested = list(requested_tools)
    try:
        from scripts.cli.tool_manager import (
            ToolManager,
            get_missing_tools_for_scan,
            needs_install,
        )

        manager = getattr(args, "_startup_tool_manager", None) or ToolManager()
        available, missing_statuses = get_missing_tools_for_scan(
            requested_tools, manager=manager
        )
        missing_names = [s.name for s in missing_statuses]

        # Neither opt-out installs or asks. With both, the scan does as under
        # --allow-missing-tools, which `cmd_scan` reads for each tool's row.
        # Inside JMo's image there is nothing to install either.
        if (
            getattr(args, "allow_missing_tools", False)
            or getattr(args, "no_install", False)
            or os.environ.get("DOCKER_CONTAINER") == "1"
        ):
            return requested, missing_names

        # YARA-X's engine (the yara extra) can be installed while the pinned
        # rules JMo fetches for it are not. It is not missing, and it runs, but
        # without rules it fails: the install still has something to do for it.
        rules_only = [
            name
            for name in available
            if (status := manager.check_tool(name)).installed and needs_install(status)
        ]
        if not missing_names and not rules_only:
            return requested, []

        def install(
            nobody_to_ask: bool,
        ) -> tuple[list[str] | None, list[str]]:
            if nobody_to_ask:
                wanted = [*missing_names, *(f"{name}'s rules" for name in rules_only)]
                _log(
                    args,
                    "WARN",
                    f"{len(available)} of the {len(requested_tools)} tool(s) "
                    "that read these targets are installed, and nobody is here "
                    "to answer, so the scan installs what is missing before it "
                    f"starts: {', '.join(wanted)}. --no-install turns this off.",
                    always=True,
                )
            still_missing = _install_missing_tools(
                args, manager, missing_names, rules_only
            )
            if still_missing is None:
                return None, missing_names
            return requested, still_missing

        # Whether anyone can answer. The TTY check alone is not that test. A
        # scan launched by a scheduler, a wrapper script or `Start-Process`
        # inherits a console, so `sys.stdin.isatty()` is True while no human
        # will ever type into it. Measured on Windows with JMO_NON_INTERACTIVE=1
        # set: this printed "6 of 29 tool(s) not installed ... Choice [2]:" and
        # waited indefinitely -- killed after 60s with no scanner started.
        #
        # JMO_NON_INTERACTIVE exists for exactly that case, and every other
        # prompt in this file already honours it (`_collect_email_opt_in`, and
        # the dependency-install prompt after #958). This site was the omission
        # against the file's own convention.
        #
        # Nobody to answer used to mean [2] "continue with available tools",
        # and a first scan in a pipeline ran with most scanners missing. Now it
        # means the install, the default the prompt below advertises (decided
        # 2026-12-07): a scan installs what it needs, says so, and --no-install
        # turns that off.
        if (
            not stream_is_tty(sys.stdin)
            or os.environ.get("JMO_NON_INTERACTIVE")
            or os.environ.get("CI")
        ):
            return install(nobody_to_ask=True)

        # Show what's missing
        if missing_statuses:
            print(
                f"\n{len(missing_statuses)} of {len(requested_tools)} tool(s) "
                "not installed:"
            )
            for status in missing_statuses[:5]:
                print(f"  - {status.name}")
            if len(missing_statuses) > 5:
                print(f"  ... and {len(missing_statuses) - 5} more")
        for name in rules_only:
            print(f"\n{name} is installed, without the rules JMo fetches for it.")

        print(f"\n{len(available)} tool(s) available for scanning.")
        print("\nOptions:")
        print("  [1] Install what is missing now")
        print("  [2] Continue (the missing tools are recorded as not installed)")
        print("  [3] Cancel scan")

        while True:
            try:
                choice = input("\nChoice [1]: ").strip() or "1"
            except EOFError:
                # Nobody is there to answer. That is the same situation as a
                # non-tty, so it takes the same branch: install, which is also
                # the default this prompt advertises.
                #
                # `stream_is_tty(sys.stdin)` above does not catch this: under Git Bash
                # on Windows, under any launcher that inherits a console but
                # leaves stdin empty, and for a stdin of `NUL`, it returns True
                # while stdin is already at EOF. Returning `[]` here once made a
                # detached `jmo scan` cancel itself, writing no results directory
                # and nothing to stderr. `tool_commands.py` reached the same
                # conclusion for the install prompt; the two paths must not
                # disagree about what EOF means.
                print("\nNo input available.")
                return install(nobody_to_ask=True)
            except KeyboardInterrupt:
                # A person deciding to stop, unlike EOF which is the absence of
                # a person. Cancelling is what they asked for.
                _log(args, "ERROR", "Scan cancelled at the missing-tool prompt.")
                return None, missing_names

            if choice == "1":
                return install(nobody_to_ask=False)
            elif choice == "2":
                return requested, missing_names
            elif choice == "3":
                _log(args, "ERROR", "Scan cancelled: you chose [3] Cancel scan.")
                return [], missing_names
            else:
                print("Please enter 1, 2, or 3")

    except ImportError as e:
        # Tool manager not available - continue with all requested tools
        logger.debug(f"Tool check unavailable: {e}")
        return requested_tools, []
    except (
        Exception
    ) as e:  # Acceptable: graceful degradation for optional pre-flight check
        logger.warning(f"Tool check failed: {e}")
        return requested_tools, []


def _copy_a_scan_runs(tool: str) -> str | None:
    """The program that a scan runs for a tool, asked for as the scan asks for it
    on each target, or None. An answer that cannot be had is None as well: a
    lookup can raise, and a name can have no descriptor."""
    try:
        from scripts.cli.scan_jobs import tool_loop

        descriptor = tool_loop._descriptor(tool)
        return tool_loop._resolve(descriptor, tool_loop.find_tool)
    except Exception as e:  # Acceptable: the scan goes on, and asks again
        logger.debug(f"Could not tell which copy of {tool} the scan runs: {e}")
        return None


def _install_missing_tools(
    args, manager, missing: list[str], rules_only: list[str]
) -> list[str] | None:
    """
    Install a scan's missing tools, one after another, and the pinned rules of
    each tool in `rules_only`, whose engine is installed (YARA-X).

    Each tool gets a line before and after its install, with how long it took,
    the installer's message for a failure in full, and every warning the
    installer returns (a download that was not verified, OSV databases that
    could not be fetched). A tool whose install fails stays missing, unless the
    scan finds a copy of it all the same: ZAP on PATH as `zap`, which the check
    before the install does not ask for, or one that the failed install put back.
    The line says which of the two it is, and the scan goes on.

    Returns:
        The names in `missing` that were not installed and that the scan finds no
        copy of, also when the installer did not start, or None when Ctrl-C stopped
        the install (logged here: `cmd_scan` exits 130).
    """
    import time

    names = [*missing, *rules_only]
    still_missing: list[str] = []
    done = 0
    started = time.monotonic()
    try:
        # Inside the Ctrl-C handling: the import and the construction come right
        # after the line that says the scan will download.
        try:
            from scripts.cli.tool_installer import ToolInstaller

            installer = ToolInstaller()
        except Exception as e:  # Acceptable: ImportError included; the scan goes on
            _log(
                args,
                "ERROR",
                f"The tool installer did not start, nothing was installed: {e}",
            )
            return [name for name in missing if _copy_a_scan_runs(name) is None]

        for number, name in enumerate(names, 1):
            what = f"{name}'s rules" if name in rules_only else name
            _log(args, "INFO", f"Installing {what} ({number} of {len(names)})...")
            tool_started = time.monotonic()
            try:
                result = installer.install_tool(name)
                success, message = result.success, result.message
                warning = result.warning
            except (
                Exception
            ) as e:  # Acceptable: one tool's install must not stop the scan
                success, message, warning = False, f"{type(e).__name__}: {e}", None
            took = f"{time.monotonic() - tool_started:.0f} s"
            if success:
                done += 1
                _log(args, "INFO", f"Installed {what} in {took}: {message}")
            elif name in rules_only:
                _log(
                    args,
                    "ERROR",
                    f"{what} could not be fetched ({took}): {message}. Its engine "
                    "is installed, so it runs, and fails without them.",
                )
            else:
                copy = _copy_a_scan_runs(name)
                if copy is None:
                    still_missing.append(name)
                    then = "The scan goes on without it."
                else:
                    then = f"The scan uses the copy at {copy}."
                _log(
                    args,
                    "ERROR",
                    f"{name} could not be installed ({took}): "
                    f"{message.rstrip('.')}. {then}",
                )
            if warning:
                _log(args, "WARN", f"{name}: {warning}", always=True)
    except KeyboardInterrupt:
        _log(args, "ERROR", "Scan cancelled during the tool install.")
        return None
    finally:
        # What is on disk may have changed, so the shared ToolManager's memoised
        # answers may be stale: this is the one moment in a run when that happens.
        manager.invalidate_status_cache()

    _log(
        args,
        "INFO",
        f"Install finished in {time.monotonic() - started:.0f} s: {done} of "
        f"{len(names)} installed.",
    )
    return still_missing


def _warn_critical_updates(tools: list[str] | None = None, manager=None) -> None:
    """
    Show non-blocking warning if critical tools have updates.

    This is called at the start of scans to remind users about important updates.
    It does not block execution, just prints a warning.

    Args:
        tools: Restrict the check to these tools. A scan can only be affected by
            a tool it actually runs, and every tool inspected costs a
            `--version` subprocess - unrestricted, this probes the whole
            registry (32 tools measured, including `ruff` and `shfmt`, for a
            one-tool scan).
    """
    # Skip in Docker (tools bundled in image)
    if os.environ.get("DOCKER_CONTAINER"):
        return

    try:
        from scripts.cli.tool_manager import ToolManager

        if manager is None:
            manager = ToolManager()
        critical_outdated = manager.get_critical_outdated(restrict_to=tools)

        if critical_outdated:
            _safe_print("\n" + "=" * 60)
            _safe_print("  CRITICAL TOOL UPDATES AVAILABLE")
            _safe_print("=" * 60)
            for status in critical_outdated[:3]:
                _safe_print(
                    f"  - {status.name}: {status.installed_version} -> {status.expected_version}"
                )
            if len(critical_outdated) > 3:
                _safe_print(f"  ... and {len(critical_outdated) - 3} more")
            _safe_print("\n  Run 'jmo tools update --critical-only' to update")
            _safe_print("=" * 60 + "\n")
    except ImportError:
        pass  # Tool manager not available
    except (
        Exception
    ) as e:  # Acceptable: graceful degradation for optional update notification
        logger.debug(f"Critical update check failed: {e}")


def _check_first_run() -> bool:
    """Check if this is user's first time running jmo."""
    config_path = Path.home() / ".jmo" / "config.yml"
    if not config_path.exists():
        return True
    try:
        import yaml

        with open(config_path, encoding="utf-8") as f:
            config = yaml.safe_load(f) or {}
        return not config.get("onboarding_completed", False)
    except (FileNotFoundError, OSError) as e:
        logger.debug(f"Config file not found or inaccessible: {e}")
        return False
    except ImportError as e:
        logger.debug(f"PyYAML not available: {e}")
        return False
    except (yaml.YAMLError, ValueError, TypeError) as e:
        # YAML parsing errors, invalid config structure, type errors
        logger.debug(f"Config file parsing error: {e}")
        return False


def _update_jmo_config(config_path: Path, updates: dict[str, Any]) -> None:
    """Read-modify-write ``~/.jmo/config.yml``, preserving keys we do not set.

    Every write in the first-run flow used to build a fresh dict and dump it
    over the file, so the invalid-email branch wrote ``{onboarding_completed:
    True}`` alone and discarded everything else the file held -- a real one on
    this machine carried ``scan_count: 685`` (#931). ``_show_kofi_reminder``
    already loads-then-updates; this is the same discipline, in one place, for
    the five sites that did not.

    Never raises: first-run bookkeeping must not take down the scan that
    triggered it, and the caller has no better recovery than carrying on.
    """
    import yaml

    config: dict[str, Any] = {}
    if config_path.exists():
        try:
            with open(config_path, encoding="utf-8") as f:
                config = yaml.safe_load(f) or {}
            if not isinstance(config, dict):
                # A config.yml holding a list or scalar is not something we can
                # merge into. Treat it as empty rather than crashing, and say so.
                logger.debug(f"{config_path} is not a mapping; starting fresh")
                config = {}
        except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError) as e:
            logger.debug(f"Failed to read {config_path}, not merging: {e}")
            config = {}

    config.update(updates)

    try:
        config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(config_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(config, f, default_flow_style=False)
    except (OSError, PermissionError, UnicodeEncodeError, yaml.YAMLError) as e:
        logger.debug(f"Failed to write {config_path}: {e}")


def _collect_email_opt_in(args) -> None:
    """Non-intrusive email collection on first run."""
    # Skip if not interactive (Docker, CI/CD, etc.)
    if not stream_is_tty(sys.stdin):
        return

    # Skip if running in Docker or CI environment
    if os.environ.get("JMO_NON_INTERACTIVE") or os.environ.get("CI"):
        return

    # Skip if running in a Docker container (detected by DOCKER_CONTAINER env)
    if os.environ.get("DOCKER_CONTAINER") == "1":
        return

    _safe_print("\n🎉 Welcome to JMo Security!\n")
    _safe_print("📧 Get notified about new features, updates, and security tips?")
    print("   (We'll never spam you. Unsubscribe anytime.)\n")

    try:
        email = input("   Enter email (or press Enter to skip): ").strip()
    except (EOFError, KeyboardInterrupt):
        # Handle non-interactive environments gracefully
        return

    config_path = Path.home() / ".jmo" / "config.yml"
    config_path.parent.mkdir(exist_ok=True)

    if email and "@" in email:
        # Subscribe (audience + welcome). Fails silently if resend
        # unavailable or API unreachable — never blocks CLI.
        try:
            from scripts.core.email_service import (
                subscribe_to_newsletter,
                validate_email,
            )

            if validate_email(email):
                subscribed, welcomed = subscribe_to_newsletter(email, source="cli")

                # Track pending_subscription so a future `jmo subscribe --retry`
                # can re-attempt the audience add when offline at signup time.
                _update_jmo_config(
                    config_path,
                    {
                        "email": email,
                        "email_opt_in": True,
                        "onboarding_completed": True,
                        "pending_subscription": not subscribed,
                    },
                )

                if subscribed and welcomed:
                    _safe_print(
                        "\n✅ Thanks! Check your inbox for a welcome message.\n"
                    )
                elif subscribed:
                    _safe_print("\n✅ Your subscription is confirmed.\n")
                else:
                    # Audience add failed — saved locally, retry path available.
                    # No `jmo subscribe` command exists, and the
                    # `pending_subscription` flag written above is never read
                    # back, so there is no CLI retry path to advertise (#790).
                    # Point at the page that does exist.
                    _safe_print(
                        "\n✅ Thanks! Saved your address locally, but signup"
                        " did not complete.\n   Finish it at"
                        " https://jmotools.com/subscribe.html\n"
                    )
                    _log(
                        args,
                        "DEBUG",
                        "Email saved locally but subscription unconfirmed",
                    )
            else:
                _safe_print("\n❌ Invalid email address. Skipping...\n")
                # Mark onboarding complete even if email invalid
                _update_jmo_config(config_path, {"onboarding_completed": True})
        except (ImportError, OSError, PermissionError, UnicodeEncodeError) as e:
            # There used to be a separate `except ImportError` here that printed
            # "Thanks! You're all set." Its own comment said it covered "resend
            # not installed" -- but email_service catches that itself at module
            # scope and sets RESEND_AVAILABLE = False, so the guarded import
            # succeeds either way and the branch could not be reached. Measured
            # with resend genuinely absent: import OK, RESEND_AVAILABLE False,
            # subscribe_to_newsletter() -> (False, False), which lands in the
            # honest `else` above (#931).
            #
            # It is folded in here rather than deleted outright because the sole
            # caller does not guard this function, so a real ImportError would
            # take down `jmo scan`. What does not survive is the message: this
            # path sent nothing, so it must not claim the user is all set.
            logger.debug(f"Email collection error (non-blocking): {e}")
            _safe_print(
                "\n✅ Thanks! Saved your address locally, but signup did not"
                " complete.\n   Finish it at"
                " https://jmotools.com/subscribe.html\n"
            )
            _update_jmo_config(
                config_path,
                {
                    "email": email,
                    "email_opt_in": True,
                    "onboarding_completed": True,
                    "pending_subscription": True,
                },
            )
            _log(args, "DEBUG", f"Email collection error (non-blocking): {e}")
    else:
        # `jmo config` is not a subcommand -- the parser has 20 and that is not
        # one of them (#790). Name the page that actually works.
        _safe_print("\n👍 No problem! You can always subscribe later at:")
        print("   https://jmotools.com/subscribe.html\n")

        # Mark onboarding complete even if skipped
        _update_jmo_config(config_path, {"onboarding_completed": True})


def _show_kofi_reminder(args) -> None:
    """Show Ko-Fi support reminder every 3rd scan (non-intrusive).

    Tracks scan count in ~/.jmo/config.yml and displays friendly reminder
    every 3 scans to support full-time development.

    Returns before it creates ``~/.jmo`` or reads the config when nobody is
    there to read the reminder (#1506): CI, cron, a pipe, a redirect. That is
    this file's usual "no one will answer" test (stdin not a terminal,
    ``JMO_NON_INTERACTIVE``, ``CI``, ``DOCKER_CONTAINER``) plus stdout, because
    the reminder is output and a scan redirected to a file from a terminal has
    a live stdin and no reader. Counting those scans edited the real config of
    whoever ran them.
    """
    if (
        not stream_is_tty(sys.stdin)
        or not stream_is_tty(sys.stdout)
        or os.environ.get("JMO_NON_INTERACTIVE")
        or os.environ.get("CI")
        or os.environ.get("DOCKER_CONTAINER") == "1"
    ):
        return

    config_path = Path.home() / ".jmo" / "config.yml"
    config_path.parent.mkdir(exist_ok=True)

    # Load existing config
    config: dict[str, Any] = {}
    if config_path.exists():
        try:
            import yaml

            with open(config_path, encoding="utf-8") as f:
                config = yaml.safe_load(f) or {}
        except (ImportError, OSError) as e:
            logger.debug(f"Failed to load config file: {e}")
        except (yaml.YAMLError, ValueError, TypeError) as e:
            # YAML parsing errors, invalid config structure, type errors
            logger.debug(f"Config file parsing error: {e}")

    # Increment scan count
    scan_count = config.get("scan_count", 0) + 1
    config["scan_count"] = scan_count

    # Save updated config
    try:
        import yaml

        with open(config_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(config, f, default_flow_style=False)
    except (ImportError, OSError, PermissionError, UnicodeEncodeError) as e:
        logger.debug(
            f"Failed to save scan count to config: {e}"
        )  # Fail silently, don't block workflow

    # Show Ko-Fi message every 3rd scan
    if scan_count % 3 == 0:
        _safe_print(
            "\n"
            + "=" * 70
            + "\n"
            + "💚 Enjoying JMo Security? Support full-time development!\n"
            + "   → https://ko-fi.com/jmogaming\n"
            + "\n"
            + "   Your support funds ongoing development of this open-source\n"
            + "   security orchestrator and helps keep it free for everyone.\n"
            + "\n"
            + f"   You've run {scan_count} scans - thank you for using JMo Security!\n"
            + "=" * 70
            + "\n"
        )


def _get_max_workers(args, eff: dict, cfg) -> int | None:
    """Determine max_workers from CLI args, effective settings, env var, or config.

    Priority order:
    1. --threads CLI flag, else the config file's threads (both via `eff`)
    2. JMO_THREADS environment variable
    3. Config file threads
    5. Auto-detect (75% of CPU cores, min 2, max 16)

    Returns:
        int: Number of worker threads, or None to let ThreadPoolExecutor decide

    """
    # Check effective settings (from CLI or config)
    threads_val = eff.get("threads")
    if threads_val is not None:
        # Support 'auto' keyword
        if isinstance(threads_val, str) and threads_val.lower() == "auto":
            return _auto_detect_threads(args)
        return max(1, int(threads_val))

    # Check environment variable
    env_threads = os.getenv("JMO_THREADS")
    if env_threads:
        try:
            if env_threads.lower() == "auto":
                return _auto_detect_threads(args)
            return max(1, int(env_threads))
        except (ValueError, TypeError) as e:
            logger.debug(f"Invalid JMO_THREADS value: {e}")

    # Check config file
    if cfg.threads is not None:
        if isinstance(cfg.threads, str) and cfg.threads.lower() == "auto":
            return _auto_detect_threads(args)
        return max(1, int(cfg.threads))

    # Default: Auto-detect
    return _auto_detect_threads(args)


def _auto_detect_threads(args) -> int:
    """Auto-detect optimal thread count based on CPU cores.

    Wrapper around shared cpu_utils.auto_detect_threads() with logging.

    Args:
        args: CLI arguments (for logging)

    Returns:
        int: Optimal thread count

    """
    return _auto_detect_threads_shared(log_fn=lambda level, msg: _log(args, level, msg))


class ProgressTracker:
    """Simple progress tracker for scan operations (no external dependencies).

    Tracks completed/total targets and provides formatted progress updates.
    Thread-safe for concurrent scan operations.

    Features:
    - Spinner animation for running tools (distinguishes from completed)
    - Elapsed time display for long-running tools
    - Background refresh thread for smooth animation
    """

    # Braille spinner frames for smooth animation
    _SPINNER_FRAMES: ClassVar[list[str]] = [
        "⠋",
        "⠙",
        "⠹",
        "⠸",
        "⠼",
        "⠴",
        "⠦",
        "⠧",
        "⠇",
        "⠏",
    ]

    def __init__(self, total: int, args, total_tools: int = 0):
        """Initialize progress tracker.

        Args:
            total: Total number of targets to scan
            args: CLI arguments (for logging)
            total_tools: Total number of tools to run (for tool-level progress)

        """
        import threading

        self.total = total
        self.completed = 0
        self.args = args
        # RLock, not Lock: update_tool() holds this lock and then calls log()
        # for the "retrying", "timeout" and "no_output" statuses, and log()
        # acquires it too. With a plain Lock that is an unconditional deadlock
        # -- the whole scan hangs forever on the first tool retry or timeout,
        # because the stuck worker never completes its future. Measured: those
        # three statuses never returned; "start"/"success"/"error" did.
        self._lock = threading.RLock()
        self._start_time: float | None = None
        # Tool-level progress tracking
        self.total_tools = total_tools
        self.tools_completed = 0
        self.tools_in_progress: set[str] = set()
        # Tools already counted as completed, so a tool reporting twice counts once
        self._completed_base_tools: set[str] = set()
        # Elapsed time tracking for running tools
        self._tool_start_times: dict[str, float] = {}
        # Spinner animation state
        self._spinner_idx = 0
        # Background refresh thread control
        self._stop_refresh = False
        self._refresh_thread: threading.Thread | None = None

    def start(self):
        """Start progress tracking timer and background refresh thread."""
        import time

        self._start_time = time.time()
        self._start_refresh_thread()

    def __enter__(self) -> ProgressTracker:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def stop(self):
        """Stop the background refresh thread."""
        self._stop_refresh = True
        if self._refresh_thread and self._refresh_thread.is_alive():
            self._refresh_thread.join(timeout=0.5)

    def _start_refresh_thread(self):
        """Start background thread to refresh display every 250ms."""
        import threading

        def refresh_loop():
            import time

            while not self._stop_refresh:
                time.sleep(0.25)
                with self._lock:
                    if self.tools_in_progress:
                        self._refresh_display()

        self._stop_refresh = False
        self._refresh_thread = threading.Thread(target=refresh_loop, daemon=True)
        self._refresh_thread.start()

    def _format_elapsed(self, elapsed: float) -> str:
        """Format elapsed time as human-readable string."""
        if elapsed < 60:
            return f"{int(elapsed)}s"
        else:
            mins = int(elapsed // 60)
            secs = int(elapsed % 60)
            return f"{mins}m{secs}s"

    @staticmethod
    def _write_progress_line(progress_line: str) -> None:
        """Write a carriage-return progress line through the fallback table.

        These three call sites used `print(..., file=sys.stderr)`, which reaches
        only `harden_console_streams`' `errors="replace"` -- the guarantee that
        nothing crashes, not the layer that renders something readable. The
        spinner frames are Braille (U+280B..U+280F) and **all ten are
        unrenderable in cp1252, cp437 and cp850**, i.e. in every codec a real
        Windows console uses, so the animation was a motionless `?` for the
        length of the scan. `safe_write` applies `UNICODE_FALLBACKS` first,
        which now maps the ten frames onto a rotating ASCII cycle that still
        animates. The substitutes are one character wide, so the `:<70`
        padding still clears the previous line exactly.

        Only to a terminal: each frame overwrites the last there, but a file
        keeps them all, and a 20-minute scan redirected to a log left 46 KB of
        frames around 6 real lines (#1082). The per-target lines go through
        `log()` and reach a log either way.
        """
        if not stream_is_tty(sys.stderr):
            return
        safe_write(f"{progress_line:<70}", sys.stderr)
        sys.stderr.flush()

    def _refresh_display(self):
        """Refresh progress line with current elapsed time and spinner.

        Called by background thread to keep display updated during long-running tools.
        Must be called with self._lock held.
        """
        import time

        if not self.tools_in_progress or self.total_tools <= 0:
            return

        # Show longest-running tool (most relevant for user waiting)
        oldest_tool = min(
            self.tools_in_progress,
            key=lambda t: self._tool_start_times.get(t, time.time()),
        )
        elapsed = time.time() - self._tool_start_times.get(oldest_tool, time.time())
        elapsed_str = self._format_elapsed(elapsed)

        spinner = self._SPINNER_FRAMES[self._spinner_idx % len(self._SPINNER_FRAMES)]
        self._spinner_idx += 1

        percentage = int((self.tools_completed / self.total_tools) * 100)
        progress_line = (
            f"\r[{self.tools_completed}/{self.total_tools}] "
            f"{spinner} {oldest_tool} ({elapsed_str}) [{percentage}%]"
        )
        self._write_progress_line(progress_line)

    def update(
        self,
        target_type: str,
        target_name: str,
        statuses: Mapping[str, ToolRun],
        elapsed: float = 0.0,
    ):
        """Update progress after completing a target scan.

        Args:
            target_type: Type of target (repo, image, url, etc.)
            target_name: Name/identifier of target
            statuses: The target's rows by tool. The success symbol is derived
                from these and nothing else.
            elapsed: Seconds this target took, measured in the worker.

        The symbol used to be ``"✓" if elapsed >= 0 else "✗"`` -- a duration
        deciding a success question -- while the only caller passed a hardcoded
        ``elapsed=1.0``. Both halves of the ternary were therefore constant, and
        a target whose every tool failed printed the same ``✓`` as a clean one
        (#809). ``(1s)`` was the same fiction; the duration is now real.
        """
        import time

        summary = summarize_target(statuses)
        outcome = summary.outcome
        failed_tools = summary.failed
        # A gap in the environment rather than a correct decision about this
        # target. Only these earn a WARN when everything else ran (#1081).
        missing_tools = summary.not_installed

        with self._lock:
            self.completed += 1
            # An image a GitLab target names is found mid-scan, after the
            # total was counted: it grows the total rather than reading
            # `[2/1]` and 200% (#1409).
            self.total = max(self.total, self.completed)
            percentage = int((self.completed / self.total) * 100)
            status_symbol = {
                TARGET_OK: "✓",
                TARGET_PARTIAL: "⚠",
                TARGET_FAILED: "✗",
                # Hollow, so it reads as neither pass nor fail at a glance --
                # which is what "no tool ran here" is.
                TARGET_NOT_ATTEMPTED: "○",
            }[outcome]

            # Calculate ETA
            if self._start_time and self.completed > 0:
                total_elapsed = time.time() - self._start_time
                avg_time_per_target = total_elapsed / self.completed
                remaining = self.total - self.completed
                eta_seconds = int(avg_time_per_target * remaining)
                eta_str = self._format_duration(eta_seconds)
            else:
                eta_str = "calculating..."

            # Format progress message
            message = (
                f"[{self.completed}/{self.total}] {status_symbol} {target_type}: {target_name} "
                f"({self._format_duration(int(elapsed))}) | "
                f"Progress: {percentage}% | ETA: {eta_str}"
            )

            # The level carries the outcome too, for anyone reading the JSON
            # log stream rather than the glyph. A symbol alone is not enough:
            # `--json-logs` consumers filter on `level`, and at INFO a total
            # failure was indistinguishable from a clean scan there as well.
            if outcome == TARGET_FAILED:
                _log(
                    self.args,
                    "ERROR",
                    f"{message} - contributed NO findings: "
                    + (
                        f"every tool failed ({', '.join(failed_tools)})"
                        if failed_tools
                        else "no tool ran against this target"
                    ),
                )
            elif outcome == TARGET_NOT_ATTEMPTED and missing_tools:
                # Not an error: --allow-missing-tools is what makes this
                # reachable and the run still exits 0. But an empty stub from a
                # secret scanner that never ran satisfies a zero-secrets
                # policy, so it cannot be silent either (#825).
                _log(
                    self.args,
                    "WARN",
                    f"{message} - NO tool ran against this target, so its empty "
                    f"output is NOT a clean result: {', '.join(summary.skipped)}",
                )
            elif outcome == TARGET_NOT_ATTEMPTED:
                # Every tool here had nothing of its kind to scan (`--tools
                # hadolint`, no Dockerfile): a correct result, not #825's gap.
                _log(
                    self.args,
                    "INFO",
                    f"{message} - no tool ran, none had anything here to scan: "
                    f"{', '.join(summary.skipped)}",
                )
            elif outcome == TARGET_PARTIAL:
                # A failed tool that kept findings is named with what it kept
                # and what failed: that target was "contributed NO findings"
                # while its report held them (#1369).
                _log(
                    self.args,
                    "WARN",
                    f"{message} - findings MISSING from "
                    f"{len(failed_tools)} failed tool(s): "
                    f"{', '.join(failed_tools)}"
                    + "".join(f"; {kept}" for kept in summary.kept),
                )
            elif missing_tools:
                # The tools that ran all succeeded, so this is not a warning
                # about the scan -- but which tools were stubbed is still the
                # difference between "clean" and "not looked at".
                #
                # Only a tool that is not installed: one that had nothing to
                # scan is reported once at the end of the run, at INFO. Gating
                # hadolint on content (#1081) would otherwise put this WARN on every
                # target without a Dockerfile, which is most of them.
                _log(
                    self.args,
                    "WARN",
                    f"{message} - {len(missing_tools)} tool(s) were stubbed and "
                    f"did NOT run: {', '.join(missing_tools)}",
                )
            else:
                _log(self.args, "INFO", message)

    def _format_duration(self, seconds: int) -> str:
        """Format duration in human-readable format."""
        if seconds < 60:
            return f"{seconds}s"
        elif seconds < 3600:
            mins = seconds // 60
            secs = seconds % 60
            return f"{mins}m {secs}s"
        else:
            hours = seconds // 3600
            mins = (seconds % 3600) // 60
            return f"{hours}h {mins}m"

    def log(self, level: str, message: str) -> None:
        """Log message, clearing the \\r line first for clean output.

        Args:
            level: Log level (INFO, WARN, ERROR)
            message: Log message
        """
        with self._lock:
            # Clear current \r line, print on new line. Only a terminal has a
            # progress line to clear; in a log it was `\r` frames (#1082).
            if stream_is_tty(sys.stderr):
                print("\r" + " " * 70 + "\r", end="", file=sys.stderr, flush=True)
            print(f"[{level}] {message}", file=sys.stderr)

    def update_tool(
        self,
        tool_name: str,
        status: str,
        findings_count: int = 0,
        *,
        message: str = "",
        attempt: int = 1,
        max_attempts: int = 1,
        **kwargs,
    ) -> None:
        """Update progress when a tool starts or completes.

        Args:
            tool_name: Name of the tool
            status: "start"/"success"/"no_output"/"error"/"retrying"/"timeout"
            findings_count: Number of findings (unused for now)
            message: Optional message (e.g., timeout reason)
            attempt: Current attempt number (for retries)
            max_attempts: Maximum attempts configured
            **kwargs: Forward compatibility for future parameters
        """
        with self._lock:
            # Handle intermediate statuses (retrying/timeout)
            if status == "retrying":
                self.log(
                    "WARN",
                    f"{tool_name}: Retry {attempt}/{max_attempts} - {message}",
                )
                return  # Don't update completion count

            if status == "timeout":
                self.log(
                    "ERROR",
                    f"{tool_name}: Timed out after {max_attempts} attempts",
                )
                # Fall through to mark as failed

            if status == "no_output":
                self.log(
                    "ERROR",
                    f"{tool_name}: exited with an accepted code but wrote no "
                    f"output file - its findings are MISSING from this scan",
                )
                # Fall through to mark as failed

            if status == "start":
                import time

                self.tools_in_progress.add(tool_name)
                self._tool_start_times[tool_name] = time.time()

                # Show running tool with spinner (distinguishes from completed)
                if self.total_tools > 0:
                    percentage = int((self.tools_completed / self.total_tools) * 100)
                    spinner = self._SPINNER_FRAMES[
                        self._spinner_idx % len(self._SPINNER_FRAMES)
                    ]
                    self._spinner_idx += 1
                    progress_line = (
                        f"\r[{self.tools_completed}/{self.total_tools}] "
                        f"{spinner} {tool_name} (0s) [{percentage}%]"
                    )
                    self._write_progress_line(progress_line)
            else:
                # Tool/phase completed (success, error, or timeout)
                self.tools_in_progress.discard(tool_name)
                # Clean up start time
                self._tool_start_times.pop(tool_name, None)

                # Only count this as a completed tool if it hasn't been counted yet.
                if tool_name not in self._completed_base_tools:
                    self._completed_base_tools.add(tool_name)
                    self.tools_completed += 1

                if self.total_tools > 0:
                    percentage = int((self.tools_completed / self.total_tools) * 100)
                    # Checkmark for success, X for failure - clearly shows COMPLETED
                    status_icon = "✓" if status == "success" else "✗"

                    # Show inline progress (overwrites previous line)
                    # Display the base tool name for consistency
                    progress_line = (
                        f"\r[{self.tools_completed}/{self.total_tools}] "
                        f"{status_icon} {tool_name} [{percentage}%]"
                    )
                    # Pad to clear leftover characters
                    self._write_progress_line(progress_line)

                    # Print newline and stop refresh when all tools complete.
                    # The newline ends the progress line, so only a terminal,
                    # which got one, gets it (#1082).
                    if self.tools_completed >= self.total_tools:
                        self._stop_refresh = True
                        if stream_is_tty(sys.stderr):
                            print(file=sys.stderr)


def cmd_scan(args) -> int:
    """Scan security targets (repos, images, IaC, URLs, GitLab, K8s) with multiple tools.

    REFACTORED VERSION: Uses scan_orchestrator and scan_jobs modules for clean separation.
    Complexity reduced from 321 to ~15 (95% improvement).
    """
    import time

    # Clear tool warning deduplication tracker at scan start (Fix 1.3 - Issue #3)
    from scripts.cli.scan_utils import clear_tool_warnings
    from scripts.core.tool_descriptors import UnknownToolError

    # True only once this run's .scan_metadata.json is written: until then the
    # results directory may hold an earlier run's, which `jmo ci` must not
    # report as this one's.
    setattr(args, SCAN_WROTE_RESULTS, False)
    setattr(args, SCAN_RAISED, False)

    # Usage errors first, exit 2, before anything prompts or writes.
    if getattr(args, "encrypt_findings", False):
        # The history write needs both, and it comes only after every tool has
        # run: without one the scan used to finish, store nothing and exit 0.
        # `jmo ci` stops on this 2 as well.
        missing = []
        if not os.environ.get("JMO_ENCRYPTION_KEY"):
            missing.append("JMO_ENCRYPTION_KEY is not set")
        try:
            import importlib

            importlib.import_module("cryptography.fernet")
        except ImportError:
            missing.append(
                "the cryptography package cannot be imported; add it with: "
                + CRYPTOGRAPHY_INSTALL_HINT
            )
        if missing:
            _log(
                args,
                "ERROR",
                "--encrypt-findings cannot encrypt the findings: "
                + " and ".join(missing)
                + ". Nothing was scanned.",
            )
            return 2
    if getattr(args, "dest", None) and not getattr(args, "tsv", None):
        _log(
            args,
            "ERROR",
            "--dest only applies to --tsv: it names where --tsv clones the "
            "repositories it lists",
        )
        return 2
    if getattr(args, "api_spec", None) and not getattr(args, "url", None):
        # Without a target zap attacked the servers the definition names:
        # 1,278 requests to them, none to the API meant (#1331, measured).
        _log(
            args,
            "ERROR",
            "--api-spec needs --url: zap imports the definition and sends its "
            "operations to --url, the API to attack, never to the servers the "
            "definition names",
        )
        return 2
    if getattr(args, "api_spec", None) and len(getattr(args, "url", None) or []) > 1:
        # `--url` is repeatable (#1423), and a definition is the API of one.
        # Decided 2026-11-05: several --url with one --api-spec exits 2.
        _log(
            args,
            "ERROR",
            "--api-spec needs exactly one --url, the API zap sends the "
            "definition's operations to; list the other URLs in --urls-file",
        )
        return 2
    # Before anything loads the config: the defaults in place of a file that
    # cannot be used could leave a gate off, and an unreadable one raised.
    if config_file_refused(args, _log):
        return 2
    try:
        eff = _effective_scan_settings(args)
    except UnknownToolError as exc:
        _log(args, "ERROR", f"{getattr(args, 'config', 'jmo.yml')} tools: {exc}")
        return 2
    if not eff["tools"]:
        # Decided before anything scans, so a usage error: it used to exit 1
        # in silence after pre-flight, or raise in Docker, where pre-flight is
        # skipped (#1317).
        _log(
            args,
            "ERROR",
            "No tool to run: "
            + (
                "--skip-tools removed every requested tool"
                if eff["skip_tools"]
                else f"`tools:` in {getattr(args, 'config', 'jmo.yml')} is empty"
            )
            + ". Name at least one with --tools.",
        )
        return 2
    # The report after the scan refuses these too, but only once every tool has
    # run. `jmo ci` stops on this 2 as well.
    if settings_refused(
        load_config_with_env_overrides(getattr(args, "config", None)), args, _log
    ):
        return 2

    clear_tool_warnings()

    # Check for first-run email prompt (non-blocking)
    if _check_first_run():
        _collect_email_opt_in(args)

    # Wall clock for the scan phase, handed to the report phase through
    # .scan_metadata.json so `jmo history` can show a real duration (#981).
    # Started here rather than at the top of the function so an interactive
    # first-run prompt is not counted as scan time, and `perf_counter` rather
    # than `monotonic` because monotonic is the coarser of the two on Windows.
    scan_started = time.perf_counter()

    cfg = load_config(args.config)
    tools = eff["tools"]
    results_dir = Path(args.results_dir)

    # One ToolManager for the whole startup path. It memoises check_tool, and
    # startup asks the same questions three times (this warning, the
    # missing-tool pre-flight in _check_scan_tools, and the summary behind the
    # "Starting scan with X/Y" line). Sharing the instance is what turns that
    # into one sweep; separate instances each pay the full cost.
    _startup_tm = None
    try:
        from scripts.cli.tool_manager import ToolManager

        _startup_tm = ToolManager()
    except ImportError:
        pass
    args._startup_tool_manager = _startup_tm

    # Create ScanConfig from effective settings
    scan_config = ScanConfig(
        tools=tools,
        results_dir=results_dir,
        timeout=int(eff["timeout"] or 600),
        retries=(
            eff["retries"]
            if not isinstance(eff["retries"], int)
            else int(eff["retries"] or 0)
        ),
        max_workers=_get_max_workers(args, eff, cfg),
        memory_budget_mb=eff.get("memory_budget_mb"),
        include_patterns=eff.get("include", []) or [],
        exclude_patterns=eff.get("exclude", []) or [],
        allow_missing_tools=getattr(args, "allow_missing_tools", False),
        explicit_tools=bool(eff.get("explicit_tools")),
    )

    # Use ScanOrchestrator to discover all targets
    orchestrator = ScanOrchestrator(scan_config)
    targets = orchestrator.discover_targets(args)

    # Validate at least one target. A scan that scanned nothing is not a
    # success: `jmo scan --repo "$REPO" || exit 1` used to pass when $REPO was
    # a typo, because this returned 0. Same call as #788 made for
    # `jmo tools check`. The two cases are reported differently because they
    # are different mistakes.
    #
    # 2 here and at the six exits below, as `jmo ci` gives: nothing was
    # checked. 1 says a check ran and the answer is negative (#1703, decided
    # 2026-11-28; a scan that raised keeps its 1, decided 2026-11-27).
    if targets.is_empty():
        if targets.rejected:
            _log(
                args,
                "ERROR",
                "Every target was rejected, so nothing was scanned: "
                + "; ".join(targets.rejected),
            )
        else:
            _log(
                args,
                "ERROR",
                "No scan targets provided (repos, images, IaC files, URLs, "
                "GitLab, or K8s resources).",
            )
        return 2

    # Log scan targets summary
    _log(args, "INFO", f"Scan targets: {targets.summary()}")

    # --- What this scan can resume ---
    # Decided before anything is installed, asked about a tool or written: a
    # scan with other targets than the stopped one's is refused with the results
    # directory as it was. It would skip a completed target by its name, and
    # could give that target's folder to another (#2000). An error of the file
    # system on the way is no answer: the scan ends, with or without `--resume`.
    from scripts.cli.scan_orchestrator import identify_targets, without_new_results_dir
    from scripts.cli.scan_session import (
        SESSION_FILE,
        ScanSession,
        compute_config_hash,
        delete_session,
        format_differences,
        format_session_summary,
        load_session,
        save_session,
        validate_session_results,
    )

    session_path = results_dir / SESSION_FILE
    config_hash = compute_config_hash(Path(getattr(args, "config", "jmo.yml")))
    explicit_resume = getattr(args, "resume", False)
    at_terminal = stream_is_tty(sys.stdin) and stream_is_tty(sys.stdout)
    resumable: ScanSession | None = None
    resumed_targets = targets
    left_out: list[Path] = []
    existing = None if getattr(args, "no_resume", False) else load_session(session_path)
    results_there = False
    differences: list[str] = []
    unlike = "the targets are not those of the stopped scan"
    remedy = "Give the same targets"
    if (
        existing is not None
        and existing.config_hash == config_hash
        and existing.completed_count > 0
    ):
        # First, and then alone: what is asked below goes by the stored names.
        differences = existing.other_encoding()
        if differences:
            unlike = "a name can mean another file than in the stopped scan"
            remedy = "Run it under the stopped scan's file-system encoding"
    asked = "look at the stopped scan's results in"
    try:
        if (
            existing is not None
            and existing.config_hash == config_hash
            and not differences
        ):
            results_there = validate_session_results(existing, results_dir)
            if results_there and existing.completed_count > 0:
                asked = "determine the place of"
                resumed_targets, left_out = without_new_results_dir(
                    targets, results_dir, existing
                )
                differences = existing.differences(
                    identify_targets(resumed_targets, comparing=True)
                )
    except OSError as exc:
        _log(
            args,
            "ERROR",
            f"Could not {asked} {exc.filename or results_dir} "
            f"({exc.strerror or type(exc).__name__}), so nothing was scanned. "
            "Try again, or start afresh with --no-resume.",
        )
        return 2
    if existing is None:
        pass
    elif existing.config_hash != config_hash:
        _log(args, "WARN", "Config changed since last session, starting fresh scan.")
    elif differences:
        said = format_differences(differences, len(targets.rejected))
        if explicit_resume:
            _log(
                args,
                "ERROR",
                f"--resume: {unlike}, so nothing was scanned. {remedy}, or start "
                f"again with --no-resume. {said}",
            )
            return 2
        if at_terminal:
            _log(
                args,
                "WARN",
                f"{unlike.capitalize()}, starting fresh scan. {said}",
            )
    elif not results_there:
        _log(args, "WARN", "Previous session results missing, starting fresh scan.")
    elif existing.completed_count > 0:
        resumable = existing
    if resumable is not None and explicit_resume:
        # Here already, so that no tool is asked about for what is left out.
        targets = resumed_targets

    # Startup asks only the requested tools some target here reads, so after
    # discovery: zap's `-version` alone was 25.9 s of a repository scan's 44.5 s
    # startup, where zap cannot run (#1581). A tool left out still gets its
    # `skipped` row. A refused target is refused above, before any is asked.
    from scripts.cli.scan_orchestrator import tools_read_by

    runnable = tools_read_by(targets, tools)

    # Check for critical tool updates (non-blocking warning). Scoped, as an
    # empty list and never None: unscoped it probes every tool in the registry,
    # 32 `--version` subprocesses for a scan that requested one.
    _warn_critical_updates(runnable, manager=_startup_tm)

    # Tool availability pre-flight (skipped in Docker mode). It installs what
    # is missing when nobody can answer, asks at a terminal, and can be
    # cancelled; it no longer removes a missing tool, whose row on every target
    # it reads says `not installed`. The names were
    # validated against the matrix above, so none carries anything a shell
    # would read.
    missing_tools: list[str] = []
    if runnable and not os.environ.get("DOCKER_CONTAINER"):
        checked, missing_tools = _check_scan_tools(args, runnable)
        if checked is None:
            # Ctrl-C at the prompt or during the install, which logged it: 130,
            # as during the scan.
            return 130
        if not checked:
            # The user chose [3] Cancel scan, which logged it.
            return 2
        if getattr(args, "allow_missing_tools", False) and set(runnable) <= set(
            missing_tools
        ):
            # #811: the flag records an explicit empty result for a tool the
            # user knows they lack. With every tool these targets read missing
            # there is nothing to scan with, and a CI job asserting only
            # `rc != 0` must be able to tell this from the failure it meant to
            # test, so it is said.
            _log(
                args,
                "ERROR",
                "--allow-missing-tools was given, but none of the requested "
                "tool(s) that read these targets are installed, so there is "
                f"nothing to scan with: {', '.join(missing_tools)}",
            )
            return 2
        if missing_tools:
            _log(
                args,
                "WARN",
                f"{len(missing_tools)} requested tool(s) are not installed and "
                f"will not run: {', '.join(missing_tools)}",
            )

    # Setup results directories for each target type
    try:
        orchestrator.setup_results_directories(targets)
    except OSError as exc:
        _log(
            args,
            "ERROR",
            f"Could not make the results directory {exc.filename or results_dir} "
            f"({exc.strerror or type(exc).__name__}), so nothing was scanned.",
        )
        return 2

    # Prepare per-tool config. A `--timeout` given here wins over a tool's
    # floor (#1486); `jmo.yml`'s does not.
    from scripts.cli.scan_utils import cli_timeout_over_floors

    per_tool_config = cli_timeout_over_floors(
        eff.get("per_tool", {}) or {}, tools, getattr(args, "timeout", None)
    )

    # --- Session checkpointing ---
    scan_session: ScanSession | None = None
    if resumable is not None:
        summary = format_session_summary(resumable)
        if explicit_resume:
            _log(args, "INFO", f"Resuming: {summary}")
            scan_session = resumable
        elif at_terminal:
            # Interactive: prompt user
            _log(args, "INFO", summary)
            try:
                answer = input("Resume previous scan? [Y/n] ").strip().lower()
                if answer in ("", "y", "yes"):
                    scan_session = resumable
                    _log(
                        args,
                        "INFO",
                        f"Resuming: skipping {resumable.completed_count} completed target(s)",
                    )
            except (EOFError, KeyboardInterrupt):
                pass  # Starts fresh, Ctrl-C too (#1759).
        # Non-interactive (CI): default to fresh

    if scan_session is not None:
        targets = resumed_targets
        if left_out:
            _log(
                args,
                "INFO",
                f"Not scanning {', '.join(str(repo) for repo in left_out)}: the "
                "results directory is there, and it was no target of the stopped "
                "scan",
            )
    else:
        # A new session, written over the file of the scan before: from the
        # first moment to the last one of the two says that a scan has not
        # finished (#2000).
        import uuid

        scan_session = ScanSession(
            session_id=str(uuid.uuid4()),
            config_hash=config_hash,
            started_at=time.time(),
            pid=os.getpid(),
        )
        for t in identify_targets(targets):
            scan_session.register_target(
                t.target_type, t.target_id, tools, source=t.source, folder=t.folder
            )
        if not save_session(scan_session, session_path):
            # The scan writes its metadata there at its end, so it would
            # normally fail then, after all its work.
            _log(
                args,
                "ERROR",
                f"Could not write {session_path}, the sign of a scan that has not "
                "finished. Without it a stopped scan could not be told from a "
                "finished one, so nothing was scanned.",
            )
            return 2

    total_targets = targets.total_count()

    # Ctrl-C and SIGTERM stop the scan (v2.0.0 Phase 7, B4). The scanners run
    # in sessions of their own, so the signal never reaches them: measured, the
    # handler here only logged it, and 5 s later jmo and 5 scanners were still
    # running; the scan then finished, reported and exited 0. Now no tool run
    # starts after it and every running process tree is killed. Decided
    # 2026-11-05: exit 130 with no report, the session saved for
    # `jmo scan --resume` (after the scan returns, not here, where it could
    # land mid-checkpoint). A second signal exits at once.
    from scripts.core.tool_runner import (
        clear_stop,
        contain_process_tree,
        request_stop,
        stop_requested,
        sweep_stale_temp_dirs,
    )

    clear_stop()
    # What a killed jmo's runs left in ~/.jmo/tmp: a trufflehog clone holds
    # the scanned repository's history.
    sweep_stale_temp_dirs()
    # Windows: every process jmo starts dies with it, however jmo exits (B3).
    contain_process_tree()
    signals_seen = [0]

    def _handle_stop(signum, frame):
        signals_seen[0] += 1
        killed = request_stop()
        if signals_seen[0] > 1:
            os._exit(130)
        _log(
            args,
            "WARN",
            f"Stopping the scan: {killed} running tool(s) stopped. Press Ctrl-C "
            "again to quit at once.",
        )

    # Given back when the scan ends: left installed, the next Ctrl-C (in `jmo
    # ci`'s report, or a test session) only set the stop and was swallowed.
    previous = {
        sig: signal.signal(sig, _handle_stop) for sig in (signal.SIGINT, signal.SIGTERM)
    }

    def _restore_signals() -> None:
        for sig, handler in previous.items():
            signal.signal(sig, handler if handler is not None else signal.SIG_DFL)

    # Initialize progress tracker with tool count
    # Use Rich progress display for wizard scans with human-readable output
    total_tools = len(tools)
    use_rich_progress = (
        getattr(args, "from_wizard", False)
        and getattr(args, "human_logs", False)
        and sys.stderr.isatty()
    )

    # Log scan start message. Every requested tool gets a row on every target,
    # so the count is what was asked for; the not-installed ones are named,
    # because truncating that list hides which findings will be absent.
    missing_note = (
        f" ({len(missing_tools)} not installed: {', '.join(missing_tools)})"
        if missing_tools
        else ""
    )
    _log(
        args,
        "INFO",
        f"Starting scan with {total_tools} requested tool(s) for "
        f"{total_targets} target(s){missing_note}",
    )
    # Read once, here, so the scan holds the budget this line names.
    scan_config.memory_budget_mb = orchestrator.get_effective_memory_budget()
    _log(
        args,
        "INFO",
        f"Tool runs held to {scan_config.memory_budget_mb} MB of memory and "
        f"{orchestrator.get_effective_max_workers()} at a time",
    )

    # Per-target outcomes, so the exit code can reflect them. `scan_all`'s
    # return value was discarded at both call sites below, which is why a target
    # that produced nothing could not affect the exit code however loudly the
    # scanner reported it (#809).
    scan_results: list[tuple[str, str, dict[str, ToolRun]]] = []

    if use_rich_progress:
        # Use Rich-based progress tracker for clean, thread-safe display
        from scripts.cli.rich_progress import RichScanProgressTracker

        rich_progress = RichScanProgressTracker(
            total_targets=total_targets,
            total_tools=total_tools,
            args=args,
        )

        # Execute scans with Rich progress context
        try:
            with rich_progress:
                scan_results = orchestrator.scan_all(
                    targets,
                    per_tool_config,
                    progress_callback=rich_progress.update,
                    tool_progress_callback=rich_progress.update_tool,
                    session=scan_session,
                    session_path=session_path,
                )
        except KeyboardInterrupt:
            _log(args, "WARN", "Scan interrupted by user")
            return 130
        except Exception as e:  # Acceptable: top-level scan error handler — re-raises unless allow_missing_tools
            _log(args, "ERROR", f"Scan failed: {e}")
            if not scan_config.allow_missing_tools:
                raise
            setattr(args, SCAN_RAISED, True)
            return 1
        finally:
            _restore_signals()
    else:
        # Use original carriage-return based progress tracker
        progress = ProgressTracker(total_targets, args, total_tools=total_tools)
        progress.start()

        # Create progress callback for orchestrator (target-level)
        def progress_callback(target_type, target_id, statuses, elapsed=0.0):
            """Update progress tracker when scan completes.

            This closure used to drop `statuses` and pass `elapsed=1.0`, which
            is how a target whose every tool failed rendered `✓ ... (1s)`.
            """
            progress.update(target_type, target_id, statuses, elapsed=elapsed)

        # Create tool-level progress callback
        def tool_progress_callback(
            tool_name: str, status: str, findings_count: int = 0, **kwargs
        ):
            """Update progress tracker when individual tool starts/completes."""
            progress.update_tool(tool_name, status, findings_count)

        # Execute scans via orchestrator (replaces 158 lines of inline logic)
        try:
            scan_results = orchestrator.scan_all(
                targets,
                per_tool_config,
                progress_callback,
                tool_progress_callback=tool_progress_callback,
                session=scan_session,
                session_path=session_path,
            )
        except KeyboardInterrupt:
            _log(args, "WARN", "Scan interrupted by user")
            return 130
        except Exception as e:  # Acceptable: top-level scan error handler — re-raises unless allow_missing_tools
            _log(args, "ERROR", f"Scan failed: {e}")
            if not scan_config.allow_missing_tools:
                raise
            setattr(args, SCAN_RAISED, True)
            return 1
        finally:
            # Its refresh thread wakes 4 times a second until stopped: never
            # stopped here, every in-process scan left one behind, 114 alive
            # at the end of a `tests/cli` session (#1208).
            progress.stop()
            _restore_signals()

    if stop_requested():
        if scan_session is not None:
            save_session(scan_session, session_path)
        done = scan_session.completed_count if scan_session is not None else 0
        _log(
            args,
            "WARN",
            f"Scan stopped by Ctrl-C: {done} of {total_targets} target(s) "
            "completed, and no report was written. Run `jmo scan --resume` with "
            "the same arguments to finish it.",
        )
        return 130

    # A target whose every tool failed contributed nothing to this scan. That
    # was reported correctly by each scanner, recorded correctly in
    # scan-timings.json, and then reached neither the progress line nor the exit
    # code -- so `jmo scan` exited 0 over a GitLab target it could not
    # authenticate to and a k8s target that died in argument parsing (#809).
    #
    # Deliberately scoped to targets where *nothing* ran, not to any tool
    # failure: individual tool failures are already reported per tool, and the
    # matrix legitimately has tools that do not apply everywhere. The line
    # this draws is "did this target produce anything at all".
    failed_targets = [
        str(name)
        for _type, name, rows in scan_results
        if classify_target_outcome(rows) == TARGET_FAILED
    ]
    if failed_targets:
        _log(
            args,
            "ERROR",
            f"{len(failed_targets)} of {len(scan_results)} target(s) produced no "
            f"findings because no tool ran successfully against them: "
            f"{', '.join(failed_targets)}",
        )

    # Per target, which tools were stubbed rather than run (#825). The stub is
    # a real file containing that tool's own empty-result shape, so nothing
    # downstream can tell it from a clean scan -- which is how a `zero-secrets`
    # policy passes on a run where no secret scanner executed. The run still
    # exits on findings alone: `--allow-missing-tools` bought that.
    #
    # Only `not installed`. A tool the target had nothing for (hadolint on a
    # repository with no Dockerfile) produced an empty file that is simply correct, and
    # warning about it in these words would fire on most repositories (#1081).
    stubbed_by_target = {
        str(name): missing
        for _type, name, rows in scan_results
        if (
            missing := [
                r.tool
                for r in rows.values()
                if r.state is State.SKIPPED and r.reason is Reason.NOT_INSTALLED
            ]
        )
    }
    if stubbed_by_target:
        total_stubbed = sum(len(v) for v in stubbed_by_target.values())
        _log(
            args,
            "WARN",
            f"{total_stubbed} tool run(s) across {len(stubbed_by_target)} of "
            f"{len(scan_results)} target(s) were STUBBED, not executed. Their "
            f"output files are empty because nothing looked, which is not the "
            f"same as finding nothing: "
            + "; ".join(
                f"{target}: {', '.join(tools_)}"
                for target, tools_ in sorted(stubbed_by_target.items())
            ),
        )

    # Benign, so INFO rather than WARN - but still said out loud, because "why
    # is there no hadolint output?" is a question a user will ask and the answer
    # should not require reading scan-timings.json. A tool that reads no target
    # of this type at all is left out: every image target would list ten.
    skipped_by_target = {
        str(name): skipped
        for _type, name, rows in scan_results
        if (
            skipped := [
                f"{r.tool} ({r.reason})"
                for r in rows.values()
                if r.state is State.SKIPPED
                and r.reason is not Reason.NOT_INSTALLED
                and r.reason not in OFF_TARGET_REASONS
            ]
        )
    }
    if skipped_by_target:
        total_skipped = sum(len(v) for v in skipped_by_target.values())
        _log(
            args,
            "INFO",
            f"{total_skipped} tool(s) were SKIPPED with nothing to scan: "
            + "; ".join(
                f"{target}: {', '.join(tools_)}"
                for target, tools_ in sorted(skipped_by_target.items())
            ),
        )

    # Show Ko-Fi support reminder
    _show_kofi_reminder(args)

    _log(args, "INFO", f"Scan complete. Results written to {results_dir}")

    # Write scan metadata for the report phase
    scan_metadata_path = results_dir / ".scan_metadata.json"
    scan_metadata = {
        "tools": tools,
        "timestamp": datetime.now(UTC).isoformat(),
        # The targets the scan recorded, not the ones asked for: an image a
        # GitLab target names is found mid-scan (#1311), and the report counts
        # the folders it reads, so the count before the scan disagreed with it.
        "target_count": len(scan_results),
        # The report phase stores this in history. It has no clock of its own
        # that means anything here: its `elapsed` measures the ~30 seconds of
        # aggregation, not the ~20 minutes of scanning, and a wrong number reads
        # as measured where N/A is honestly empty (#981).
        "duration_seconds": round(time.perf_counter() - scan_started, 3),
        # One row per requested tool per target: ran, skipped:<reason> or
        # failed:<reason>, with its seconds (#722). Carried across the
        # scan->report handoff for `scan_tool_runs`, and written from what every
        # target returned, so a target whose scanner raised - and so wrote no
        # scan-timings.json - is here too. A stub is indistinguishable from a
        # clean result once the scan process is gone; its row is not (#825).
        "tool_runs": [
            {"target": str(name), "target_type": target_type, **row.to_dict()}
            for target_type, name, rows in scan_results
            for row in rows.values()
        ],
        # The paths actually scanned. store_scan() needs these to record git
        # context for the right repository: `results_dir/individual-repos/<name>`
        # is an OUTPUT directory, so walking up from it finds whatever repo
        # happens to contain the results folder, not the repo that was scanned
        # (#780). Absolute, because the report phase may run from elsewhere.
        "repo_paths": [str(Path(r).resolve()) for r in targets.repos],
    }
    # The folders this scan wrote, so that its report can leave out those of an
    # earlier scan into the same directory (`folders_of_earlier_scans`). A target
    # whose folder is not known, an image that failed before it had one, would be
    # taken for an earlier scan's, so then nothing is said of any folder.
    own = scan_session.targets.values()
    if all(target.folder for target in own):
        scan_metadata["target_folders"] = sorted(
            {f"{TARGET_FOLDERS[t.target_type]}/{t.folder}" for t in own}
        )
    scan_metadata_path.write_text(json.dumps(scan_metadata), encoding="utf-8")

    # Clean exit: delete session file (no crash recovery needed). After the
    # metadata, never before: while the session file is there, the metadata is
    # read as an earlier scan's (`scan_unfinished`), which it still is when the
    # write above fails (#1979).
    delete_session(session_path)
    setattr(args, SCAN_WROTE_RESULTS, True)
    wizard_outcome.note(scanned=True)

    # BUG #2 FIX: Automatically run report phase to aggregate findings and store history
    # This ensures --no-store-history flag (default: enabled) actually works
    #
    # `jmo ci` sets skip_auto_report: it runs its own report immediately after
    # this call, with the --fail-on/--policy flags a scan namespace does not
    # carry. Running both wrote every artifact twice and stored two history rows
    # for one scan. Nothing on any parser sets this attribute -- it is the
    # internal handshake between cmd_ci and cmd_scan, and absence means "report
    # normally", so a bare `jmo scan` is unaffected.
    if getattr(args, "skip_auto_report", False):
        return 1 if failed_targets else 0

    _log(args, "INFO", "Running report phase to aggregate findings...")

    # Add missing report-specific arguments to namespace
    if not hasattr(args, "results_dir_pos"):
        args.results_dir_pos = None
    if not hasattr(args, "results_dir_opt"):
        args.results_dir_opt = str(results_dir)
    if not hasattr(args, "out"):
        args.out = None  # Will default to results_dir/summaries
    if not hasattr(args, "fail_on"):
        args.fail_on = None
    if not hasattr(args, "profile"):
        args.profile = False
    if not hasattr(args, "threads"):
        args.threads = None
    if not hasattr(args, "policies"):
        args.policies = None
    if not hasattr(args, "allow_missing_tools"):
        args.allow_missing_tools = False

    # This scan has ended, also when its session file could not be removed (#1998).
    report_code = _cmd_report_impl(args, _log, scan_ended=True)

    # Report's threshold verdict wins when it fails -- it is the more specific
    # answer. Otherwise a target that produced nothing is itself a failure: the
    # run cannot honestly claim success for a target it never scanned. Same call
    # as #788 and #806, and a user-visible behaviour change for the CHANGELOG.
    if report_code != 0:
        return report_code
    return 1 if failed_targets else 0


def cmd_report(args) -> int:
    """Wrapper for report orchestrator."""
    return _cmd_report_impl(args, _log)


def cmd_ci(args) -> int:
    """Wrapper for CI orchestrator."""

    # It reports only on a scan of its own that has ended: `cmd_scan` returns to
    # the report from one place, after `delete_session` (#1998).
    def report(report_args, log_fn) -> int:
        return _cmd_report_impl(report_args, log_fn, scan_ended=True)

    return _cmd_ci_impl(args, cmd_scan, report)


def cmd_adapters(args) -> int:
    """Handle 'jmo adapters' subcommand for plugin management."""
    from scripts.core.plugin_loader import get_available_adapters, get_plugin_registry

    if args.adapters_command == "list":
        # List all available adapters (lazy-loads each to get metadata)
        registry = get_plugin_registry()
        available = get_available_adapters()

        print(f"Found {len(available)} adapter plugins:\n")

        for name in sorted(available):
            # Trigger lazy load to get metadata
            adapter = registry.get(name)
            if adapter:
                metadata = registry.get_metadata(name)
                if metadata:
                    print(f"  {name:<15} v{metadata.version:<8} {metadata.description}")
                else:
                    print(f"  {name:<15} (loaded, no metadata)")
            else:
                print(f"  {name:<15} (failed to load)")

        return 0

    elif args.adapters_command == "validate":
        # Validate specific adapter file
        plugin_file = Path(args.file)
        if not plugin_file.exists():
            print(f"Error: File not found: {plugin_file}")
            return 1

        try:
            # Try to load plugin
            from scripts.core.plugin_loader import PluginLoader, PluginRegistry

            plugin_registry = PluginRegistry()
            loader = PluginLoader(plugin_registry)
            registered = loader._load_plugin(plugin_file)
        except (
            Exception
        ) as e:  # Acceptable: plugin validation — report error without crashing CLI
            _safe_print(f"❌ Invalid plugin: {e}")
            return 1

        # The one condition this command exists to check. `_load_plugin` treats
        # "imported fine but defines no AdapterPlugin" as a warning, not an
        # error, so keying success off "no exception raised" passed any
        # importable Python file: `x = 1` reported "✅ Valid plugin" and exit 0.
        if registered is None:
            _safe_print(
                f"❌ Invalid plugin: {plugin_file} defines no AdapterPlugin "
                "subclass with usable metadata"
            )
            return 1

        _safe_print(f"✅ Valid plugin: {plugin_file} (registers '{registered}')")
        return 0

    return 0


def cmd_wizard(args):
    """Run interactive wizard for guided scanning."""
    # Import wizard module
    wizard_script = Path(__file__).resolve().parent / "wizard.py"
    if not wizard_script.exists():
        sys.stderr.write("ERROR: wizard.py not found\n")
        return 1

    # Import and run wizard
    sys.path.insert(0, str(wizard_script.parent))
    from wizard import run_wizard

    # Determine execution mode from flags
    # --docker means use_docker=True, --native means use_docker=False
    # Neither flag means None (let wizard detect/prompt)
    use_docker = None
    if getattr(args, "docker", False):
        use_docker = True
    elif getattr(args, "native", False):
        use_docker = False

    # Handle --mode diff: delegate to diff wizard
    if getattr(args, "mode", "scan") == "diff":
        from wizard import run_diff_wizard

        return run_diff_wizard(
            use_docker=use_docker or False,
            yes=getattr(args, "yes", False),
            baseline=getattr(args, "baseline", None),
            current=getattr(args, "current", None),
        )

    return run_wizard(
        yes=args.yes,
        emit_script=args.emit_script,
        emit_make=args.emit_make_target,
        emit_gha=args.emit_gha,
        analyze_trends=getattr(args, "analyze_trends", False),
        export_trends_html=getattr(args, "export_trends_html", False),
        export_trends_json=getattr(args, "export_trends_json", False),
        policies=getattr(args, "policies", None),
        skip_policies=getattr(args, "skip_policies", False),
        db_path=getattr(args, "db", None),
        # Preset options for automation
        target_type=getattr(args, "target_type", None),
        target=getattr(args, "target", None),
        use_docker=use_docker,
        auto_fix=getattr(args, "auto_fix", False),
        install_deps=getattr(args, "install_deps", False),
        threads=getattr(args, "threads", None),
        timeout=getattr(args, "timeout", None),
        fail_on=getattr(args, "fail_on", None),
        results_dir=getattr(args, "results_dir", None),
    )


def cmd_setup(args):
    """Run tool verification and installation.

    This is a wrapper around `jmo tools` commands for backwards compatibility.
    Replaces the previous bash script implementation to work cross-platform.
    """
    # --force-reinstall only acts on an install or on the script of one. Without
    # either, this command only looks, and the table it printed read as a
    # reinstall that was done.
    force = args.force_reinstall
    if force and not (args.auto_install or args.print_commands):
        sys.stderr.write(
            "ERROR: --force-reinstall needs --auto-install "
            "(or --print-commands, to print the commands only)\n"
        )
        return 2

    from scripts.cli.tool_commands import cmd_tools_check, cmd_tools_install

    # --print-commands: Show what would be installed without installing
    if args.print_commands:
        # Create args for tools install --dry-run --print-script
        tools_args = argparse.Namespace(
            tools=[],
            dry_run=False,
            print_script=True,
            yes=False,
            sequential=False,
            jobs=4,
            force=force,
        )
        return cmd_tools_install(tools_args)

    # --auto-install: Install missing tools
    if args.auto_install:
        tools_args = argparse.Namespace(
            tools=[],
            dry_run=False,
            print_script=False,
            yes=True,  # Non-interactive
            sequential=False,
            jobs=4,
            force=force,
        )
        rc = cmd_tools_install(tools_args)
        if rc != 0 and args.strict:
            sys.stderr.write("ERROR: Tool setup failed\n")
        return rc

    # Default: Check tool status
    tools_args = argparse.Namespace(
        tools=[],
        json=False,
    )
    rc = cmd_tools_check(tools_args)

    # In strict mode, exit non-zero if tools are missing
    if args.strict and rc != 0:
        sys.stderr.write("ERROR: Some tools are missing (strict mode)\n")
        return 1

    return rc


def _check_mcp_dependencies() -> tuple[bool, str | None]:
    """Check if MCP dependencies are properly installed.

    Returns:
        Tuple of (is_ok, error_message). If is_ok is True, error_message is None.
    """
    # Check 1: Is pydantic v2+ installed? (MCP requires TypeAdapter from pydantic v2)
    try:
        import pydantic
    except ImportError:
        return False, "mcp_missing"

    if not hasattr(pydantic, "TypeAdapter"):
        return False, "pydantic_v1"

    # Check 2: Is MCP SDK installed?
    # Probe the same symbol jmo_server.py imports. mcp 2.0 renamed FastMCP ->
    # MCPServer with no compatibility shim, so probing the old path would report
    # "mcp_missing" for an SDK that is in fact installed and working.
    try:
        from mcp.server import MCPServer  # noqa: F401
    except ImportError:
        return False, "mcp_missing"

    return True, None


def _prompt_install_dependency(dep_type: str) -> bool:
    """Prompt user to install missing dependency and run pip install if confirmed.

    Args:
        dep_type: Either 'pydantic_v1' or 'mcp_missing'

    Returns:
        True if installation was attempted, False if user declined.
    """
    import subprocess

    if dep_type == "pydantic_v1":
        sys.stderr.write(
            "\n⚠️  MCP requires pydantic v2+, but you have pydantic v1 installed.\n"
        )
        sys.stderr.write(
            "   This is a common issue when other packages pin pydantic to v1.\n\n"
        )
        hint_package = "pydantic>=2.11.0"
        install_package = "pydantic>=2.11.0"
    else:
        sys.stderr.write("\n⚠️  MCP SDK is not installed.\n\n")
        hint_package = "jmo-security[mcp]"
        install_package = "mcp[cli]>=2.2.0"

    # Do not read stdin unless a human is on the other end of it.
    #
    # The only caller is cmd_mcp_server, where stdin IS the MCP client's
    # JSON-RPC pipe. A pipe with data waiting does not raise EOFError -- input()
    # succeeds and returns the client's first message, normally the `initialize`
    # request. That does not start with y/yes/empty, so the branch declined, the
    # command returned 1, and the client saw a connection that closed after
    # swallowing its handshake -- a symptom pointing away from the real cause
    # (#958). The EOFError guard below cannot help: EOF is not what happens.
    #
    # This is the guard the other prompt sites in this file already use --
    # _collect_email_opt_in checks isatty and JMO_NON_INTERACTIVE/CI, and the
    # resume prompt checks isatty on both streams. This one was the omission
    # against the file's own convention, not a missing convention.
    if (
        not stream_is_tty(sys.stdin)
        or os.environ.get("JMO_NON_INTERACTIVE")
        or os.environ.get("CI")
    ):
        sys.stderr.write(
            f"  Not installing automatically: stdin is not a terminal.\n"
            f"  Install it with: pip install '{hint_package}'\n"
        )
        return False

    try:
        response = input(f"Install {install_package}? [Y/n]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False

    if response in ("", "y", "yes"):
        sys.stderr.write(f"\nInstalling {install_package}...\n")
        try:
            from scripts.cli.installers.pip_installer import python_command

            result = subprocess.run(
                python_command("-m", "pip", "install", install_package),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            if result.returncode == 0:
                sys.stderr.write(f"✓ {install_package} installed successfully!\n\n")
                return True
            else:
                sys.stderr.write(f"✗ Installation failed: {result.stderr[:200]}\n")
                sys.stderr.write(f"  Try manually: pip install '{hint_package}'\n")
                return False
        except subprocess.TimeoutExpired:
            sys.stderr.write("✗ Installation timed out. Try manually.\n")
            return False
    else:
        sys.stderr.write(
            f"\nSkipped. To install manually: pip install '{hint_package}'\n"
        )
        return False


def cmd_mcp_server(args):
    """Start MCP server for AI-powered remediation."""
    # Check MCP dependencies before attempting import
    is_ok, dep_issue = _check_mcp_dependencies()
    if not is_ok and dep_issue:
        if _prompt_install_dependency(dep_issue):
            # Re-check after installation
            is_ok, dep_issue = _check_mcp_dependencies()
            if not is_ok:
                sys.stderr.write(f"\n✗ Dependencies still not satisfied: {dep_issue}\n")
                sys.stderr.write(
                    "  You may need to restart your terminal or check for conflicts.\n"
                )
                sys.stderr.write("  Run: pip check | grep pydantic\n")
                return 1
        else:
            return 1

    # The server module reads both folders from the environment when it is imported.
    # An option wins, also an empty one, which names the working folder; then the
    # variable, unless it is empty; then the default.
    for variable, option, default in (
        ("MCP_RESULTS_DIR", args.results_dir, "./results"),
        ("MCP_REPO_ROOT", args.repo_root, "."),
    ):
        if option is None:
            option = _expand_home(os.environ.get(variable) or default)
        os.environ[variable] = str(Path(option).resolve())

    # This set MCP_API_KEY, which nothing in scripts/jmo_mcp/ reads -- the
    # server reads JMO_MCP_API_KEYS. So `--api-key`, advertised as "enables
    # production mode", set an env var no code consulted. The name is corrected
    # here; enforcement is still absent, and the server now says so at startup
    # instead of logging "Authentication: enabled".
    if args.api_key:
        os.environ["JMO_MCP_API_KEYS"] = args.api_key

    # Configure logging based on args
    if args.human_logs:
        os.environ["MCP_HUMAN_LOGS"] = "1"
    if args.log_level:
        os.environ["MCP_LOG_LEVEL"] = args.log_level

    try:
        # Import MCP server (lazy import to avoid startup cost)
        from scripts.jmo_mcp.jmo_server import mcp

        # Log server start info
        sys.stderr.write("Starting JMo Security MCP Server...\n")
        sys.stderr.write(f"Results directory: {os.environ['MCP_RESULTS_DIR']}\n")
        sys.stderr.write(f"Repository root: {os.environ['MCP_REPO_ROOT']}\n")
        sys.stderr.write("Transport: stdio (for Claude Desktop, GitHub Copilot)\n")
        sys.stderr.write("\nServer ready. AI tools can now connect.\n")
        sys.stderr.write("Press Ctrl+C to stop.\n\n")

        # Run MCP server (blocking call - uses stdio transport by default)
        mcp.run()

        return 0

    except ImportError as e:
        sys.stderr.write("ERROR: MCP SDK not installed.\n")
        sys.stderr.write("Install with: pip install 'jmo-security[mcp]'\n")
        sys.stderr.write(f"\nDetails: {e}\n")
        return 1
    except FileNotFoundError as e:
        sys.stderr.write("ERROR: Scan results not found.\n")
        sys.stderr.write("Run a scan first: jmo scan --repo <path>\n")
        sys.stderr.write(f"\nDetails: {e}\n")
        return 1
    except KeyboardInterrupt:
        sys.stderr.write("\n\nMCP server stopped by user.\n")
        return 0
    except Exception as e:  # Acceptable: top-level MCP server error handler — must not crash parent process
        sys.stderr.write(f"ERROR: MCP server failed: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_attest(args) -> int:
    """Generate attestation for scan results.

    Args:
        args: Parsed command-line arguments

    Returns:
        0 on success, non-zero on error

    """
    subject_path = Path(args.subject)
    # is_file(), not exists(): a directory passed here used to reach open() and
    # surface as a raw PermissionError traceback. A path that is not a readable
    # file means nothing was attested — a usage error (2).
    if not subject_path.is_file():
        _log(args, "ERROR", f"Subject file not found: {args.subject}")
        return 2

    # --rekor only takes effect through --sign. Exiting 0 having done nothing
    # let a CI step "succeed" with no transparency-log entry to show for it.
    if getattr(args, "rekor", False) and not getattr(args, "sign", False):
        _log(
            args,
            "ERROR",
            "--rekor requires --sign (signing is what uploads to Rekor)",
        )
        return 2

    # Load scan arguments if provided
    scan_args = {}
    if hasattr(args, "scan_args") and args.scan_args:
        if not Path(args.scan_args).is_file():
            _log(args, "ERROR", f"Scan args file not found: {args.scan_args}")
            return 2
        with open(args.scan_args, encoding="utf-8") as f:
            scan_args = json.load(f)

    # Get tools list
    tools = getattr(args, "tools", None) or scan_args.get("tools", [])

    # Generate provenance
    from scripts.core.attestation.provenance import ProvenanceGenerator

    generator = ProvenanceGenerator()
    statement = generator.generate(
        findings_path=subject_path,
        tools=tools,
        targets=scan_args.get("repos", []),
        # Only claim these when the scan actually reported them. They were
        # written as a fixed threads=4/timeout=600 into every attestation ever
        # produced, which is an unmeasured value stated as provenance.
        threads=scan_args.get("threads"),
        timeout=scan_args.get("timeout"),
    )

    # Determine output path
    if hasattr(args, "output") and args.output:
        output_path = args.output
    else:
        output_path = str(subject_path) + ".att.json"

    # Save attestation
    attestation_path = Path(output_path)
    attestation_path.parent.mkdir(parents=True, exist_ok=True)
    attestation_path.write_text(json.dumps(statement, indent=2), encoding="utf-8")

    _log(args, "INFO", f"Generated attestation: {output_path}")

    # Sign if requested (Phase 3: implemented)
    if hasattr(args, "sign") and args.sign:
        try:
            from scripts.core.attestation.signer import SigstoreSigner

            _log(args, "INFO", "Signing attestation with Sigstore...")
            signer = SigstoreSigner()
            sign_result = signer.sign(str(attestation_path))

            _log(args, "INFO", "✅ Attestation signed successfully")
            _log(args, "INFO", f"  Signature: {sign_result['signature_path']}")
            _log(args, "INFO", f"  Certificate: {sign_result['certificate_path']}")
            _log(args, "INFO", f"  Bundle: {sign_result['bundle_path']}")
            if sign_result.get("rekor_entry"):
                _log(args, "INFO", f"  Rekor entry: {sign_result['rekor_entry']}")

        except (
            Exception
        ) as e:  # Acceptable: signing is optional — report failure without crashing
            _log(args, "ERROR", f"Signing failed: {e}")
            return 1

    # Note: Rekor upload happens automatically during signing
    if (
        hasattr(args, "rekor")
        and args.rekor
        and not (hasattr(args, "sign") and args.sign)
    ):
        _log(
            args,
            "WARN",
            "Rekor upload requires --sign flag (signing automatically uploads to Rekor)",
        )

    return 0


def cmd_verify(args) -> int:
    """Verify attestation for scan results.

    Args:
        args: Parsed command-line arguments

    Returns:
        0 if verification succeeds, 1 if it ran and failed, 2 if a path does
        not exist so nothing was verified.

    """
    from scripts.core.attestation.verifier import AttestationVerifier

    subject_path = Path(args.subject)
    # A missing path means nothing was verified, which is a usage error (2),
    # not a negative verdict (1). Returning 1 made "you typo'd the filename"
    # indistinguishable from "this artifact is forged".
    if not subject_path.is_file():
        _log(args, "ERROR", f"Subject file not found: {args.subject}")
        return 2

    # Determine attestation path
    if hasattr(args, "attestation") and args.attestation:
        attestation_path = args.attestation
    else:
        attestation_path = str(subject_path) + ".att.json"

    if not Path(attestation_path).is_file():
        _log(args, "ERROR", f"Attestation not found: {attestation_path}")
        return 2

    # Signature checking is opt-in and all-or-nothing: it needs a bundle AND
    # an expected signer. Half a signature check is not a weaker check, it is
    # a different claim, so the partial cases are usage errors rather than
    # quietly-skipped work.
    cert_identity = getattr(args, "cert_identity", None)
    cert_oidc_issuer = getattr(args, "cert_oidc_issuer", None)
    signature_path = getattr(args, "signature", None)
    check_rekor = getattr(args, "rekor_check", False)

    if bool(cert_identity) != bool(cert_oidc_issuer):
        _log(
            args,
            "ERROR",
            "--cert-identity and --cert-oidc-issuer must be given together",
        )
        return 2

    if cert_identity:
        if not signature_path:
            signature_path = attestation_path + ".sigstore.json"
        if not Path(signature_path).is_file():
            _log(args, "ERROR", f"Signature bundle not found: {signature_path}")
            return 2
    elif signature_path or check_rekor:
        _log(
            args,
            "ERROR",
            "checking a signature requires --cert-identity and "
            "--cert-oidc-issuer naming the signer you expect",
        )
        return 2

    # Create verifier
    verifier = AttestationVerifier()

    # Verify attestation
    result = verifier.verify(
        subject_path=str(subject_path),
        attestation_path=attestation_path,
        signature_path=signature_path,
        check_rekor=check_rekor,
        cert_identity=cert_identity,
        cert_oidc_issuer=cert_oidc_issuer,
    )

    if result.is_valid:
        _log(args, "INFO", "✅ Attestation verified successfully")
        _log(args, "INFO", f"  Subject: {result.subject_name}")
        algorithm = (result.subject_digest_algorithm or "digest").upper()
        _log(args, "INFO", f"  {algorithm}: {result.subject_digest}")
        _log(args, "INFO", f"  Builder: {result.builder_id}")
        _log(args, "INFO", f"  Build time: {result.build_time or 'not recorded'}")

        if signature_path:
            _log(args, "INFO", f"  Signature: verified ({signature_path})")
        else:
            _log(
                args,
                "WARN",
                "  Signature: NOT CHECKED - pass --cert-identity and "
                "--cert-oidc-issuer to check one",
            )

        if result.rekor_entry:
            _log(args, "INFO", f"  Rekor entry: {result.rekor_entry}")

        # Non-CRITICAL indicators do not fail verification, but they were
        # computed and stored and then never shown to anyone - so a subject
        # named ../../../etc/passwd and a localhost builder both printed
        # "verified successfully" with nothing else said.
        _log_tamper_indicators(args, result.tamper_indicators)

        return 0
    else:
        _log(args, "ERROR", "❌ Attestation verification FAILED")
        _log(args, "ERROR", f"  Reason: {result.error_message}")

        if result.tamper_detected:
            # Say which artifact moved. A CRITICAL timestamp or builder
            # anomaly is tampering with the *attestation*; reporting every one
            # of them as "Subject has been modified" sends the reader to the
            # wrong file.
            what = (
                "Subject has been modified"
                if result.error_message == "Subject digest mismatch"
                else "Attestation has been altered"
            )
            _log(args, "ERROR", f"  ⚠️  TAMPER DETECTED - {what}!")

        _log_tamper_indicators(args, result.tamper_indicators)

        return 1


def _log_tamper_indicators(args, indicators) -> None:
    """Report tamper indicators that did not by themselves fail verification.

    Args:
        args: Parsed command-line arguments (for log routing)
        indicators: TamperIndicator list from the verification result
    """
    for indicator in indicators or []:
        if indicator.severity.value == "CRITICAL":
            continue  # already reported as the failure reason
        _log(
            args,
            "WARN",
            f"  [{indicator.severity.value}] {indicator.description}",
        )


def main():
    # Before parse_args(): argparse writes --help and usage errors straight to
    # the console, and those paths must survive a non-UTF-8 codec too.
    harden_console_streams()

    args = parse_args()
    # Asked before anything is written, the record below included. --help and
    # --version have already ended, in parse_args().
    refusal = home_folder_refusal()
    # Once the arguments are parsed, before any command runs: forget an earlier
    # call's handle, so that only a scan or ci command writes to the wizard's,
    # and take its variable away, so that no tool the scan starts inherits it.
    # A refused run keeps no record.
    wizard_outcome.begin(not refusal and getattr(args, "cmd", None) in ("scan", "ci"))

    try:
        # Handle empty namespace (--help called during pytest)
        if not hasattr(args, "cmd"):
            return 0

        if refusal:
            print(refusal, file=sys.stderr)
            return 2
        settle_search_paths()

        # Route the scan path's stdlib loggers through the same stream and format
        # as _log(). Until this existed they fell to logging.lastResort, which is
        # pinned at WARNING with no formatter - so `--log-level DEBUG` could not
        # reach them and their output was bare among otherwise-JSON lines.
        configure_scan_logging(args)

        # Route to appropriate command handler
        if args.cmd == "wizard":
            return cmd_wizard(args)
        elif args.cmd == "setup":
            return cmd_setup(args)
        elif args.cmd == "report":
            return cmd_report(args)
        elif args.cmd == "scan":
            return cmd_scan(args)
        elif args.cmd == "ci":
            return cmd_ci(args)
        elif args.cmd == "adapters":
            return cmd_adapters(args)
        elif args.cmd == "schedule":
            return cmd_schedule(args)
        elif args.cmd == "mcp-server":
            return cmd_mcp_server(args)
        elif args.cmd == "history":
            return cmd_history(args)
        elif args.cmd == "trends":
            return cmd_trends(args)
        elif args.cmd == "diff":
            return cmd_diff(args)
        elif args.cmd == "attest":
            return cmd_attest(args)
        elif args.cmd == "verify":
            return cmd_verify(args)
        elif args.cmd == "policy":
            return cmd_policy(args)
        elif args.cmd == "tools":
            from scripts.cli.tool_commands import cmd_tools

            return cmd_tools(args)
        elif args.cmd == "validate":
            from scripts.cli.validate_commands import cmd_validate

            return cmd_validate(args)
        elif args.cmd == "build":
            return cmd_build(args)
        else:
            sys.stderr.write(f"Unknown command: {args.cmd}\n")
            return 1
    finally:
        # The last fact for the wizard that started this run (#1760). A failed
        # note writes nothing after it, so a record with `ended` holds every
        # fact this run noted, and the wizard trusts no other record.
        wizard_outcome.note(ended=True)


_LEVEL_COLORS = {
    "DEBUG": "\x1b[36m",
    "INFO": "\x1b[32m",
    "WARN": "\x1b[33m",
    "ERROR": "\x1b[31m",
}


def _log(args, level: str, message: str, *, always: bool = False) -> None:
    # `always`: a line no log level hides, such as the one that says a scan is
    # about to download its missing tools.
    level = level.upper()
    cfg_level = None
    try:
        cfg = load_config(getattr(args, "config", None))
        cfg_level = getattr(cfg, "log_level", None)
    # OSError: an unreadable config, which the command refuses through here.
    except (OSError, ConfigurationException, AttributeError) as e:
        logger.debug(f"Config loading failed in _log: {e}")
        cfg_level = None
    cli_level = getattr(args, "log_level", None)
    effective = (cli_level or cfg_level or "INFO").upper()
    rank = {"DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40}
    if not always and rank.get(level, 20) < rank.get(effective, 20):
        return
    if getattr(args, "human_logs", False):
        use_color = stream_supports_color(sys.stderr)
        color = _LEVEL_COLORS.get(level, "") if use_color else ""
        reset = "\x1b[0m" if color else ""
        ts = datetime.now(UTC).strftime("%H:%M:%S")
        # safe_write probes the payload against the stream's real codec, applies
        # the fallback table, then replaces only what the table missed. The
        # hand-rolled version this replaces decided from the encoding's NAME and
        # listed cp1252/ascii/latin-1 - so on cp437 and cp850, the codecs a real
        # Windows console actually uses, it did nothing and the table was lost.
        # Measured: "Scan complete OK" rendered "?" there instead of "[v]".
        safe_write(f"{color}{level:5}{reset} {ts} {message}\n", stream=sys.stderr)
        return
    rec = {
        "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "level": level,
        "msg": message,
    }
    sys.stderr.write(json.dumps(rec) + "\n")


class _ScanLogFormatter(logging.Formatter):
    """Render stdlib records the way `_log()` renders its own.

    Two streams describing one scan must not look different: `_log()` emits
    JSON, and without this the stdlib records went out through Python's
    `lastResort` handler, which has no formatter at all - so "its findings are
    MISSING from this scan" arrived as a bare line among JSON.
    """

    def __init__(self, human: bool, color: bool | None = None) -> None:
        super().__init__()
        self.human = human
        self.color = color

    def format(self, record: logging.LogRecord) -> str:
        level = "WARN" if record.levelname == "WARNING" else record.levelname
        message = record.getMessage()
        if self.human:
            use_color = (
                stream_supports_color(sys.stderr) if self.color is None else self.color
            )
            color = _LEVEL_COLORS.get(level, "") if use_color else ""
            reset = "\x1b[0m" if color else ""
            ts = datetime.now(UTC).strftime("%H:%M:%S")
            return f"{color}{level:5}{reset} {ts} {message}"
        line = {
            "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "level": level,
            "msg": message,
        }
        # Detail a log consumer wants and a reader does not, passed as
        # `extra={"jmo_fields": {...}}` (#1082). It never replaces the line's
        # own keys.
        fields = getattr(record, "jmo_fields", None) or {}
        line.update({k: v for k, v in fields.items() if k not in line})
        return json.dumps(line)


_SCAN_LOG_HANDLER: logging.Handler | None = None
_SCAN_LOG_PRIOR_STATE: tuple[bool, int] | None = None


def configure_scan_logging(args) -> None:
    """Make `--log-level` reach the loggers the scan actually uses.

    `_log()` is jmo.py's own JSON logger and honours `--log-level`. Everything
    under `scripts/core` and `scripts/cli/scan_jobs` uses stdlib `logging`,
    which nothing configured - measured, root level WARNING with no handlers,
    so `logging.lastResort` was in play. That made the scanner's `idle`
    diagnostic ("implemented and installed, but this repository had nothing for
    it to look at"), logged at DEBUG, unreachable at every flag setting - one
    third of the three-state tool accounting could never be seen.

    Attached to the `scripts` logger rather than the root logger on purpose: at
    DEBUG the root logger would also surface every third-party library's
    internals, burying the diagnostics this exists to reveal.

    The default stays WARNING, which is what `lastResort` already imposed, so
    normal runs are unchanged in verbosity - only in format, and in the fact
    that DEBUG is now reachable at all.
    """
    global _SCAN_LOG_HANDLER, _SCAN_LOG_PRIOR_STATE

    scripts_logger = logging.getLogger("scripts")
    # Snapshot once, on the first configure, so repeated calls stay idempotent
    # and `reset_scan_logging()` restores the *original* state rather than
    # whatever the previous configure left behind.
    if _SCAN_LOG_PRIOR_STATE is None:
        _SCAN_LOG_PRIOR_STATE = (scripts_logger.propagate, scripts_logger.level)
    if _SCAN_LOG_HANDLER is not None:
        scripts_logger.removeHandler(_SCAN_LOG_HANDLER)
        _SCAN_LOG_HANDLER = None

    level_name = (getattr(args, "log_level", None) or "WARN").upper()
    level = {
        "DEBUG": logging.DEBUG,
        "INFO": logging.INFO,
        "WARN": logging.WARNING,
        "WARNING": logging.WARNING,
        "ERROR": logging.ERROR,
    }.get(level_name, logging.WARNING)

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        _ScanLogFormatter(
            bool(getattr(args, "human_logs", False)),
            color=stream_supports_color(sys.stderr),
        )
    )
    handler.setLevel(level)

    scripts_logger.setLevel(level)
    scripts_logger.addHandler(handler)
    # Stops a *configured* root logger printing every scan record a second
    # time in its own format - `scripts/jmo_mcp/jmo_server.py` calls
    # `logging.basicConfig()` at import, so that root is real, not theoretical.
    #
    # It is NOT about `logging.lastResort`, which an earlier version of this
    # comment claimed: `Logger.callHandlers` only falls back to lastResort when
    # it finds *zero* handlers in the whole chain, and the handler just added
    # above guarantees it finds one. Measured, root unconfigured: 1 line with
    # propagate either way.
    #
    # Because this mutates a process-global tree, it must be undoable - see
    # `reset_scan_logging()`.
    scripts_logger.propagate = False
    _SCAN_LOG_HANDLER = handler


def reset_scan_logging() -> None:
    """Undo `configure_scan_logging()`, restoring the `scripts` logger.

    Both mutations above are process-global and neither is self-limiting, so
    in a long-lived process - a pytest session, or the MCP server, which both
    scans and logs - the last scan's settings apply to everything afterwards.

    The level is the one that bites hardest, and it is worth naming precisely
    because it is easy to misattribute to `propagate`. `logger.info()` first
    asks `isEnabledFor(INFO)`, which resolves the *effective* level by walking
    up to the nearest ancestor carrying an explicit one. Once `scripts` holds
    an explicit WARNING, every `scripts.*` child discards INFO records **at
    the source**, before any handler is consulted - and `caplog.at_level(INFO)`
    cannot help, because it raises the level of the *root* logger, which the
    walk stops short of.

    Measured consequence: `caplog.text` is `''` for every later INFO assertion
    against a `scripts.*` logger, while WARNING and ERROR assertions still
    pass. That asymmetry is the signature - six INFO-asserting
    `test_policy_reporter` tests failed in CI while the two WARNING/ERROR ones
    beside them passed, and the whole set was written off as load flakes
    because each passes in isolation.
    """
    global _SCAN_LOG_HANDLER, _SCAN_LOG_PRIOR_STATE

    scripts_logger = logging.getLogger("scripts")
    if _SCAN_LOG_HANDLER is not None:
        scripts_logger.removeHandler(_SCAN_LOG_HANDLER)
        _SCAN_LOG_HANDLER = None
    if _SCAN_LOG_PRIOR_STATE is not None:
        propagate, level = _SCAN_LOG_PRIOR_STATE
        scripts_logger.propagate = propagate
        scripts_logger.setLevel(level)
        _SCAN_LOG_PRIOR_STATE = None


if __name__ == "__main__":
    raise SystemExit(main())
