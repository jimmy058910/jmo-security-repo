#!/usr/bin/env python3
"""
Interactive wizard for guided security scanning.

Provides step-by-step prompts for beginners to:
- Choose target repositories
- Configure execution mode (native/Docker)
- Preview and execute scan
- Generate reusable artifacts (Makefile/shell/GitHub Actions)

Examples:
    jmotools wizard                          # Interactive mode
    jmotools wizard --yes                    # Use defaults
    jmotools wizard --docker                 # Force Docker mode
    jmotools wizard --emit-gha workflow.yml  # Generate GHA workflow
"""

from __future__ import annotations

import json
import logging
import os
import shlex
import subprocess  # nosec B404 - CLI needs subprocess
import sys
import tempfile
from pathlib import Path
from typing import IO, TYPE_CHECKING

from scripts.cli.cpu_utils import get_cpu_count
from scripts.cli.terminal import stdin_closed
from scripts.cli.wizard_flows.base_flow import PromptHelper, TargetDetector
from scripts.cli.wizard_flows.command_builder import (
    build_command_parts,
    docker_output_dirs,
)

# Phase 1 refactor: Import from new modules
from scripts.cli.wizard_flows.config_models import (
    TargetConfig,
    WizardConfig,
    scan_defaults,
)

# Phase 4 refactor: Import diff wizard from diff_flow module
# Re-exported for backward compatibility with tests
from scripts.cli.wizard_flows.diff_flow import (
    DiffArgs,  # noqa: F401
    run_diff_wizard_impl,
)
from scripts.cli.wizard_flows.target_configurators import (
    configure_gitlab_target as _configure_gitlab,
)
from scripts.cli.wizard_flows.target_configurators import (
    configure_iac_target as _configure_iac,
)
from scripts.cli.wizard_flows.target_configurators import (
    configure_image_target as _configure_image,
)
from scripts.cli.wizard_flows.target_configurators import (
    configure_k8s_target as _configure_k8s,
)
from scripts.cli.wizard_flows.target_configurators import (
    configure_repo_target as _configure_repo,
)
from scripts.cli.wizard_flows.target_configurators import (
    configure_url_target as _configure_url,
)

# Phase 2 refactor: Import tool checking from tool_checker module
# Used functions
# Re-exported for backward compatibility with tests
from scripts.cli.wizard_flows.tool_checker import (  # noqa: F401
    _auto_fix_tools,
    _check_policy_tools,
    _collect_missing_dependencies,
    _install_missing_tools_interactive,
    _install_opa_tool,
    _show_all_fix_commands,
    check_tools_for_matrix,
)

# Phase 3 refactor: Import trend analysis from trend_flow module
# Used functions
# Re-exported for backward compatibility with tests
from scripts.cli.wizard_flows.trend_flow import (  # noqa: F401
    CompareArgs,
    TrendArgs,
    _compare_scans_interactive,
    _explain_metrics_interactive,
    _export_trends_interactive,
    _run_trend_command_interactive,
    explore_trends_interactive,
    offer_trend_analysis_after_scan,
)
from scripts.cli.wizard_flows.ui_helpers import (
    TOOL_TIME_ESTIMATES,  # noqa: F401 - re-exported for backward compat
    WIZARD_TOTAL_STEPS,
    calculate_time_estimate,
    format_time_range,
)
from scripts.cli.wizard_flows.ui_helpers import (
    UNICODE_FALLBACKS as _UNICODE_FALLBACKS,  # noqa: F401 - re-exported for tests
)
from scripts.cli.wizard_flows.ui_helpers import (
    prompt_choice as _prompt_choice,
)
from scripts.cli.wizard_flows.ui_helpers import (
    prompt_text as _prompt_text,
)
from scripts.cli.wizard_flows.ui_helpers import (
    safe_print as _safe_print,
)
from scripts.cli.wizard_flows.ui_helpers import (
    select_mode as _select_mode,
)
from scripts.cli.wizard_flows.validators import (
    check_docker_running,
    detect_docker,
    detect_iac_type,
    validate_k8s_context,
    validate_path,
    validate_url,
)
from scripts.cli.wizard_generators import (
    generate_github_actions,
    generate_makefile_target,
    generate_shell_script,
)
from scripts.core.exceptions import ToolExecutionException
from scripts.core.home_folder import home_folder_refusal
from scripts.core.program_start import run_program
from scripts.core.search_path import settle_search_paths
from scripts.core.tool_registry import TOOL_MATRIX, TOOL_SCAN_TYPES
from scripts.core.wizard_outcome import VARIABLE as OUTCOME_VARIABLE

if TYPE_CHECKING:  # pragma: no cover - annotation only
    from scripts.cli.tool_manager import ToolManager

# Configure logging
logger = logging.getLogger(__name__)


# Backward-compat: _get_db_path delegates to WizardConfig.get_db_path
def _get_db_path() -> Path:
    """Get the history database path, respecting a custom --history-db.

    Returns:
        Path to SQLite history database
    """
    return WizardConfig.get_db_path()


# No __version__ here on purpose. This module used to declare "1.0.5" while
# jmo.py said 1.0.8 -- three releases of drift in a value nothing read (#875).
# A second declaration that no code, test or docs consult is only a trap for
# whoever finds it and believes it. The version the tool reports lives at
# scripts/cli/jmo.py:__version__, and anything needing it at runtime should
# call scripts.core.jmo_version.get_jmo_version(), which resolves from
# installed distribution metadata and falls back to pyproject.toml.


# Use PromptHelper from wizard_flows for all prompting/coloring
_prompter = PromptHelper()
_colorize = _prompter.colorize
_print_header = _prompter.print_header
_print_step = _prompter.print_step


# Use PromptHelper.prompt_yes_no for all yes/no prompts
_prompt_yes_no = _prompter.prompt_yes_no  # Direct delegation to PromptHelper


# Use Docker detection from validators module
_detect_docker = detect_docker
_check_docker_running = check_docker_running


# Use TargetDetector from wizard_flows for all target detection
_detector = TargetDetector()
_detect_repos_in_dir = _detector.detect_repos  # Backward compat alias

# Use validators from wizard_flows module (imported above)
_validate_path = validate_path
_validate_url = validate_url
_detect_iac_type = detect_iac_type
_validate_k8s_context = validate_k8s_context


def _apply_target_preset(
    target_config: TargetConfig, target_type: str, target: str
) -> None:
    """Apply preset target values to a TargetConfig.

    Maps the target_type and target CLI arguments to the appropriate
    TargetConfig fields for non-interactive wizard runs.

    Args:
        target_config: TargetConfig instance to populate
        target_type: One of 'repo', 'image', 'iac', 'url'
        target: The target value (path, image name, or URL)
    """
    target_config.type = target_type

    if target_type == "repo":
        # Repo target: can be a single repo path or directory containing repos
        path = Path(target).resolve()
        if path.is_file():
            # If it's a file, assume it's a targets file
            target_config.repo_mode = "targets"
            target_config.repo_path = str(path)
        elif path.is_dir():
            # A directory of repositories only when its subdirectories are
            # repositories. Anything else is one target: an unpacked project has
            # no .git, and scanned as a directory of repositories its own root
            # files went unscanned.
            if (path / ".git").exists() or not _detector.detect_repos(path):
                target_config.repo_mode = "repo"
            else:
                target_config.repo_mode = "repos-dir"
            target_config.repo_path = str(path)
        else:
            # Path doesn't exist yet - treat as repos-dir
            target_config.repo_mode = "repos-dir"
            target_config.repo_path = str(path)

    elif target_type == "image":
        # Container image: can be a single image or a file with image list
        if Path(target).is_file():
            target_config.images_file = target
        else:
            # Assume it's an image name (e.g., nginx:latest, bkimminich/juice-shop)
            target_config.image_name = target

    elif target_type == "iac":
        # IaC target: path to IaC files
        path = Path(target).resolve()
        target_config.iac_path = str(path)
        # Try to auto-detect IaC type
        if path.exists():
            target_config.iac_type = _detect_iac_type(path) or "terraform"
        else:
            target_config.iac_type = "terraform"  # Default

    elif target_type == "url":
        # URL target: can be a single URL or file with URLs
        if Path(target).is_file():
            target_config.urls_file = target
        elif target.startswith(("http://", "https://")):
            target_config.url = target
        else:
            # Assume it's a URL without protocol
            target_config.url = f"https://{target}"


def select_execution_mode(force_docker: bool = False) -> bool:
    """Step 1: Select execution mode (native vs Docker).

    Uses numbered selection for consistency (Fix 3.2).
    """
    _print_step(1, WIZARD_TOTAL_STEPS, "Select Execution Mode")

    has_docker = _detect_docker()
    docker_running = _check_docker_running() if has_docker else False

    if force_docker:
        if not has_docker:
            print(_colorize("Warning: Docker requested but not found", "yellow"))
            return False
        if not docker_running:
            print(_colorize("Warning: Docker not running", "yellow"))
            return False
        print("Docker mode: " + _colorize("FORCED (via --docker flag)", "green"))
        return True

    # Show status
    print(
        f"\nDocker available: {_colorize('Yes' if has_docker else 'No', 'green' if has_docker else 'red')}"
    )
    if has_docker:
        print(
            f"Docker running: {_colorize('Yes' if docker_running else 'No', 'green' if docker_running else 'yellow')}"
        )

    if not has_docker:
        print(_colorize("\nDocker not detected. Using native mode.", "yellow"))
        return False

    if not docker_running:
        print(_colorize("\nDocker daemon not running. Using native mode.", "yellow"))
        return False

    # Numbered selection for consistency (Fix 3.2)
    print("\nExecution mode:")
    print("  1. Docker - Isolated container (recommended)")
    print("  2. Native - Direct tool execution")

    choice = input("\nChoice [1]: ").strip()
    use_docker = choice != "2"  # Default to Docker (1)

    return use_docker


def select_target_type() -> str:
    """
    Step 2: Select target TYPE (repo, image, iac, url, gitlab, k8s).

    Returns:
        Target type string
    """
    _print_step(2, WIZARD_TOTAL_STEPS, "Select Scan Target Type")

    # Use _select_mode helper
    return _select_mode(
        "Target types",
        [
            ("repo", "Repositories (local Git repos)"),
            ("image", "Container images (Docker/OCI)"),
            ("iac", "Infrastructure as Code (Terraform/CloudFormation/K8s)"),
            ("url", "Web applications and APIs (DAST)"),
            ("gitlab", "GitLab repositories (remote)"),
            ("k8s", "Kubernetes clusters (live)"),
        ],
        default="repo",
    )


def tools_for_target_type(target_type: str) -> list[str]:
    """The tools a scan of `target_type` runs, in TOOL_MATRIX order.

    The wizard's scan has one target type and never narrows `--tools`, so this
    is what the scan's own `tools_read_by` keeps (#1581), and the only tools
    worth checking: zap's version probe took 8.5 s of each pass over the whole
    matrix, for a repository scan that never runs zap (#1584).
    """
    return [tool for tool in TOOL_MATRIX if tool in TOOL_SCAN_TYPES[target_type]]


# Target configuration functions now delegated to target_configurators module
def configure_repo_target() -> TargetConfig:
    """Configure repository scanning (delegates to target_configurators module)."""
    config = _configure_repo(TargetConfig, _print_step, WIZARD_TOTAL_STEPS)
    return config  # type: ignore[no-any-return]  # Delegated function returns TargetConfig


def configure_image_target() -> TargetConfig:
    """Configure container image scanning (delegates to target_configurators module)."""
    config = _configure_image(TargetConfig, _print_step, WIZARD_TOTAL_STEPS)
    return config  # type: ignore[no-any-return]  # Delegated function returns TargetConfig


def configure_iac_target() -> TargetConfig:
    """Configure IaC file scanning (delegates to target_configurators module)."""
    config = _configure_iac(TargetConfig, _print_step, WIZARD_TOTAL_STEPS)
    return config  # type: ignore[no-any-return]  # Delegated function returns TargetConfig


def configure_url_target() -> TargetConfig:
    """Configure web URL scanning (delegates to target_configurators module)."""
    config = _configure_url(TargetConfig, _print_step, WIZARD_TOTAL_STEPS)
    return config  # type: ignore[no-any-return]  # Delegated function returns TargetConfig


def configure_gitlab_target() -> TargetConfig:
    """Configure GitLab scanning (delegates to target_configurators module)."""
    config = _configure_gitlab(TargetConfig, _print_step, WIZARD_TOTAL_STEPS)
    return config  # type: ignore[no-any-return]  # Delegated function returns TargetConfig


def configure_k8s_target() -> TargetConfig:
    """Configure Kubernetes scanning (delegates to target_configurators module)."""
    config = _configure_k8s(TargetConfig, _print_step, WIZARD_TOTAL_STEPS)
    return config  # type: ignore[no-any-return]  # Delegated function returns TargetConfig


def _own_timeouts(tools: list[str] | None) -> list[str]:
    """This scan's tools with a `per_tool.<tool>.timeout` in jmo.yml, which
    wins over any other timeout, a typed one included."""
    from scripts.core.config import load_config

    per_tool = load_config("jmo.yml").per_tool
    return sorted(
        tool
        for tool in (TOOL_MATRIX if tools is None else tools)
        if isinstance((per_tool.get(tool) or {}).get("timeout"), int)
        and per_tool[tool]["timeout"] > 0
    )


def _timeout_text(seconds: int, tools: list[str] | None, typed: bool) -> str:
    """A timeout as this scan's tools get it: "600s", or
    "600s (opengrep, zap: 900s)" naming each tool that gets another value.

    Resolved by the scan's own functions over jmo.yml's `per_tool`: a tool's
    own timeout wins outright, a typed `--timeout` wins over a minimum (#1486),
    and the default does not. The screen said `Timeout: 600s` while opengrep
    and zap got 900 s (#1627)."""
    from scripts.cli.scan_utils import cli_timeout_over_floors, tool_timeout
    from scripts.core.config import load_config

    names = list(TOOL_MATRIX if tools is None else tools)
    per_tool = load_config("jmo.yml").per_tool
    if typed:
        per_tool = cli_timeout_over_floors(per_tool, names, seconds)
    by_value: dict[int, list[str]] = {}
    for tool in names:
        value = tool_timeout(per_tool, tool, seconds)
        if value != seconds:
            by_value.setdefault(value, []).append(tool)
    apart = "; ".join(
        f"{', '.join(sorted(group))}: {value}s"
        for value, group in sorted(by_value.items())
    )
    return f"{seconds}s ({apart})" if apart else f"{seconds}s"


def configure_advanced(
    manager: ToolManager | None = None, tools: list[str] | None = None
) -> tuple[int | None, int | None, str]:
    """
    Step 4: Configure advanced options.

    Args:
        manager: The wizard's ToolManager, whose statuses the pre-flight has
            already probed; a new one probes every tool again.
        tools: The tools this scan runs; the whole matrix when None.

    Returns:
        Tuple of (threads, timeout, fail_on)
    """
    _print_step(4, WIZARD_TOTAL_STEPS, "Advanced Configuration")

    cpu_count = get_cpu_count()
    default_threads, default_timeout = scan_defaults()

    # Use ToolManager for consistent tool counts (single source of truth)
    from scripts.cli.tool_manager import ToolManager

    tm = ToolManager() if manager is None else manager
    summary = tm.get_tool_summary(tools)

    print("\nDefaults:")
    print(f"  Threads: {default_threads}")
    print(f"  Timeout: {_timeout_text(default_timeout, tools, typed=False)}")
    print(f"  Tools: {summary.total} ({summary.execution_ready} ready)")
    print(f"\nSystem: {cpu_count} CPU cores detected")

    if not _prompt_yes_no("\nCustomize advanced settings?", default=False):
        return None, None, ""

    # Threads, on the timeout's rule below: only a number the user types is
    # returned, so a kept default never becomes `--threads` and jmo.yml's
    # `threads: auto` stays auto.
    print(f"\nThread count (1-{cpu_count * 2})")
    print("  Lower = more thorough, Higher = faster (if I/O bound)")
    threads_str = _prompt_text(f"Threads [{default_threads}]")
    threads: int | None = None
    if threads_str:
        try:
            threads = max(1, min(int(threads_str), cpu_count * 2))
        except ValueError:
            print(f"  Not a number: keeping the default ({default_threads})")

    # Timeout. Only a number the user types is returned: it becomes
    # `--timeout`, which wins over a tool's minimum (#1486), so the default
    # passed back as a number gave opengrep and zap 600 s, not 900 s (#1627).
    # The prompt reads `Timeout [N]: ` as before, with no default to fill in,
    # so a blank answer stays blank.
    print("\nPer-tool timeout in seconds")
    kept = _timeout_text(default_timeout, tools, typed=False)
    own = _own_timeouts(tools)
    if kept != f"{default_timeout}s" or own:
        hint = f"  Blank keeps the default, {kept}; a number typed here applies to every tool"
        if own:
            hint += f" but {', '.join(own)}, whose jmo.yml per_tool timeout wins"
        print(hint)
    timeout_str = _prompt_text(f"Timeout [{default_timeout}]")
    timeout: int | None = None
    if timeout_str:
        try:
            timeout = max(60, int(timeout_str))
        except ValueError:
            print(f"  Not a number: keeping the default ({default_timeout}s)")

    # Fail-on severity
    print("\nFail on severity threshold (for CI/CD)")
    print("  CRITICAL > HIGH > MEDIUM > LOW > INFO")
    fail_on_choices = [
        ("", "Don't fail (default)"),
        ("critical", "CRITICAL only"),
        ("high", "HIGH or above"),
        ("medium", "MEDIUM or above"),
    ]
    fail_on = _prompt_choice("Fail on:", fail_on_choices, default="")

    return threads, timeout, fail_on.upper() if fail_on else ""


def _display_target_details(target: TargetConfig) -> None:
    """Display target configuration details."""
    if target.type == "repo":
        print(f"    Mode: {target.repo_mode}")
        if target.repo_mode == "tsv":
            print(f"    TSV: {target.tsv_path}")
            print(f"    Dest: {target.tsv_dest}")
        else:
            print(f"    Path: {target.repo_path}")
    elif target.type == "image":
        if target.image_name:
            print(f"    Image: {target.image_name}")
        elif target.images_file:
            print(f"    Images file: {target.images_file}")
    elif target.type == "iac":
        print(f"    Type: {target.iac_type}")
        print(f"    File: {target.iac_path}")
    elif target.type == "url":
        if target.url:
            print(f"    URL: {target.url}")
            if target.api_spec:
                print(f"    API spec: {target.api_spec}")
        elif target.urls_file:
            print(f"    URLs file: {target.urls_file}")
    elif target.type == "gitlab":
        print(f"    GitLab URL: {target.gitlab_url}")
        print(f"    Token: {'***' if target.gitlab_token else 'NOT SET'}")
        if target.gitlab_repo:
            print(f"    Repo: {target.gitlab_repo}")
    elif target.type == "k8s":
        print(f"    Context: {target.k8s_context}")
        if target.k8s_all_namespaces:
            print("    Namespaces: ALL")
        else:
            print(f"    Namespace: {target.k8s_namespace}")


def review_and_confirm(
    config: WizardConfig,
    manager: ToolManager | None = None,
    tools: list[str] | None = None,
) -> bool:
    """
    Step 5: Review configuration and confirm.

    Shows dynamic time estimate based on available tools (Fix 2.2 - Issue #10).
    Uses ToolStatusSummary for consistent tool counts across wizard/scan.

    Args:
        config: The configuration to review
        manager: The wizard's ToolManager, as for configure_advanced
        tools: The tools this scan runs; the whole matrix when None

    Returns:
        True if user confirms, False otherwise
    """
    _print_step(5, WIZARD_TOTAL_STEPS, "Review Configuration")

    default_threads, default_timeout = scan_defaults()

    # Use ToolStatusSummary for consistent counts (single source of truth)
    try:
        from scripts.cli.tool_manager import ToolManager

        tm = ToolManager() if manager is None else manager
        # check_matrix first: get_tool_summary then reads the memoised statuses
        tool_statuses = tm.check_matrix(tools)
        summary = tm.get_tool_summary(tools)

        # Get execution-ready tools for time estimate
        available_tools = [
            name for name, status in tool_statuses.items() if status.execution_ready
        ]
    except Exception:
        # Fallback: estimate for every tool the scan runs if the check fails
        summary = None
        available_tools = list(TOOL_MATRIX if tools is None else tools)

    # Calculate dynamic estimate based on available tools
    min_time, max_time = calculate_time_estimate(available_tools)
    dynamic_estimate = format_time_range(min_time, max_time)

    print("\n" + _colorize("Configuration Summary:", "bold"))
    print(f"  Mode: {_colorize('Docker' if config.use_docker else 'Native', 'green')}")
    print(f"  Target Type: {_colorize(config.target.type, 'green')}")

    # Display target-specific details using helper
    _display_target_details(config.target)
    if config.target.type == "repo" and config.target.repo_mode == "tsv":
        # Clones never prompt: a row git cannot reach fails by name.
        if config.use_docker:
            note = (
                "The container has no git credentials, so only public "
                "repositories clone; run natively for private ones."
            )
        else:
            note = (
                "Rows clone with your own git credentials (a credential helper "
                "or an ssh key in an agent); nothing prompts, so a row that needs "
                "a password or a new host key fails by name."
            )
        print(_colorize(f"    Note: {note}", "yellow"))

    print(f"  Results: {config.results_dir}")

    threads = config.threads or default_threads
    print(f"  Threads: {threads}")
    if config.timeout is None:
        print(f"  Timeout: {_timeout_text(default_timeout, tools, typed=False)}")
    else:
        print(f"  Timeout: {_timeout_text(config.timeout, tools, typed=True)}")

    if config.fail_on:
        print(f"  Fail on: {_colorize(config.fail_on, 'yellow')}")

    # Show tools ready out of the matrix (consistent denominator)
    if summary:
        print(
            f"\n  Tools: {_colorize(f'{summary.execution_ready}/{summary.total}', 'green')} ready"
        )
    else:
        # Fallback display
        print(f"\n  Tools: {_colorize(str(len(available_tools)), 'green')} available")

    # Show first 3 available tools
    tools_preview = ", ".join(available_tools[:3])
    if len(available_tools) > 3:
        tools_preview += "..."
    print(f"         ({tools_preview})")

    # Dynamic time estimate
    print(f"  Estimated time: {_colorize(dynamic_estimate, 'yellow')}")

    return _prompt_yes_no("\nProceed with scan?", default=True)


# Use command builder from wizard_flows module
_build_command_parts = build_command_parts


def generate_command(config: WizardConfig) -> str:
    """
    Generate the jmotools/jmo command from config (for display/export).

    Supports all 6 target types: repo, image, iac, url, gitlab, k8s.

    POSIX-quoted, because `--emit-script` and `--emit-make` write it into a
    shell line: joined with bare spaces, a path with a space became two
    arguments and a `$` in it was expanded.
    """
    return shlex.join(_build_command_parts(config))


def generate_command_list(config: WizardConfig) -> list[str]:
    """
    Generate the command as a list for secure subprocess execution.

    This function builds the command as a list of arguments to avoid shell injection.
    Use this for actual execution, not generate_command() which is for display only.
    """
    return _build_command_parts(config)


def _outcome_channel() -> IO[bytes] | None:
    """An anonymous temporary file, with no name in any folder by the time the
    scan starts, whose handle the scan inherits to write what it did
    (scripts/core/wizard_outcome.py). None on Windows, since a nonempty
    `pass_fds` is POSIX only, or when it cannot be made, or takes number 0, 1
    or 2 because the wizard's own standard stream of that number is closed."""
    if sys.platform == "win32":
        return None
    try:
        channel = tempfile.TemporaryFile()  # noqa: SIM115 - execute_scan closes it
    except OSError:
        return None
    if channel.fileno() < 3:
        # The scan would take that number as its own standard stream.
        try:
            channel.close()
        except OSError:  # the scan runs without a channel all the same
            pass
        return None
    return channel


def _read_outcome(channel: IO[bytes]) -> dict | None:
    """The scan's record, a JSON object with `started` and `ended` both true,
    from the first 4 KiB of the channel; None for anything else, which proves
    nothing. A scan killed part-way, or one whose note of an earlier fact
    failed, has no `ended`."""
    try:
        channel.seek(0)
        record = json.loads(channel.read(4096))
    except (OSError, ValueError, RecursionError):
        return None
    if (
        isinstance(record, dict)
        and record.get("started") is True
        and record.get("ended") is True
    ):
        return record
    return None


def _failed_tools(results_dir: str | Path) -> list[str]:
    """The tools whose rows in the scan's `.scan_metadata.json` in
    `results_dir` have the state `failed`, sorted and each named once. A file
    that is absent, cannot be read or is not shaped as `jmo scan` writes it (an
    object whose `tool_runs` is a list of objects, each with a string `tool`)
    gives no names; a row not so shaped is passed over. It never raises."""
    try:
        record = json.loads(
            (Path(results_dir) / ".scan_metadata.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError, RecursionError):
        return []
    runs = record.get("tool_runs") if isinstance(record, dict) else None
    if not isinstance(runs, list):
        return []
    return sorted(
        {
            row["tool"]
            for row in runs
            if isinstance(row, dict)
            and row.get("state") == "failed"
            and isinstance(row.get("tool"), str)
            and row["tool"]
        }
    )


def _print_scan_completion_summary(
    config: WizardConfig,
    exit_code: int,
    tools_executed: int | None = None,
    tools_total: int | None = None,
    outcome: dict | None = None,
) -> None:
    """Print a completion summary after scan finishes.

    Shows what ran and where results are.

    Args:
        config: Wizard configuration
        exit_code: Scan exit code (0=clean, 1=findings, other=error)
        tools_executed: Number of tools that ran (if known)
        tools_total: Number of tools the scan runs; the matrix's when None
        outcome: What the scan wrote that it did, from _read_outcome; None when
            it left no complete record, one with `started` and `ended`, which
            proves nothing. Only a complete record without `reporting` changes
            the summary.
    """
    print()
    print("═" * 54)
    print(_colorize("  Scan Completion Summary", "bold"))
    print("═" * 54)
    print()
    print(f"  Target: {config.target.type} - {_get_target_display(config)}")
    print(f"  Exit code: {exit_code}")
    print()

    # Show tool execution info if available
    if tools_executed is not None:
        total = len(TOOL_MATRIX) if tools_total is None else tools_total
        print(f"  Tools executed: {tools_executed}/{total}")

    print()
    print(f"  Results: {config.results_dir}/")
    print()

    if outcome is not None and outcome.get("reporting") is not True:
        # This run's report never reached its writers, so a count in the
        # results folder would be an earlier run's (#1760).
        if outcome.get("scanned") is True:
            line = f"Scan ran, but no report was written (code: {exit_code})"
        elif exit_code == 2:
            line = "Nothing was scanned (code: 2) - no report was written"
        else:
            line = f"Scan stopped (code: {exit_code}) - no report was written"
        print(_colorize(f"  {line}", "red"))
        print("═" * 54)
        return

    # Status message based on actual finding count (not just exit code)
    finding_count = 0
    findings_file = Path(config.results_dir) / "summaries" / "findings.json"
    if findings_file.exists():
        import json as _json

        try:
            data = _json.loads(findings_file.read_text(encoding="utf-8"))
            finding_count = len(data.get("findings", []))
        except (OSError, ValueError):
            pass

    if finding_count > 0:
        print(
            _colorize(f"  Scan completed - {finding_count} findings detected", "yellow")
        )
    elif exit_code == 0:
        # A tool that failed added nothing to the count, so "no findings" alone
        # would hide it; the scan's own record names it.
        failed = _failed_tools(config.results_dir)
        if failed:
            print(
                _colorize(
                    "  Scan completed - no findings, but findings are missing "
                    "from failed tool(s): " + ", ".join(failed),
                    "yellow",
                )
            )
        else:
            print(_colorize("  Scan completed - no findings", "green"))
    else:
        print(_colorize(f"  Scan completed with errors (code: {exit_code})", "red"))

    print("═" * 54)


def _get_target_display(config: WizardConfig) -> str:
    """Get a display string for the target configuration."""
    target = config.target
    if target.type == "repo":
        return target.repo_path or "."
    elif target.type == "image":
        return target.image_name or target.images_file or "N/A"
    elif target.type == "iac":
        return target.iac_path or "N/A"
    elif target.type == "url":
        return target.url or target.urls_file or "N/A"
    else:
        return "N/A"


def _say_policy_names_stay_out(config: WizardConfig) -> None:
    """Say so when a Docker command is given --policy names, which it does not
    carry (#1775), while it passes the JMO_POLICY_* variables by name (#1776).

    Said where the wizard runs or shows the command, and before it writes one
    into a script or a Makefile, which run later.
    """
    if config.use_docker and config.policies:
        print(
            "\nThe --policy names are not passed into the container: it "
            "evaluates what the JMO_POLICY_* variables and the jmo.yml in its "
            "working folder /scan set (a repository target's own, otherwise "
            "the image's), with JMo's built-in policies."
        )


def execute_scan(
    config: WizardConfig,
    yes: bool = False,
    manager: ToolManager | None = None,
    tools: list[str] | None = None,
) -> int:
    """
    Step 7: Execute the scan.

    Args:
        config: Wizard configuration
        yes: Skip prompts and use defaults
        manager: The wizard's ToolManager, as for configure_advanced
        tools: The tools this scan runs; the whole matrix when None

    Returns:
        Exit code from scan
    """
    _print_step(6, WIZARD_TOTAL_STEPS, "Execute Scan")

    _say_policy_names_stay_out(config)

    command = generate_command(config)
    # Run by hand, a Docker command needs the directories it mounts first: the
    # engine creates a missing one as root, where the image cannot write.
    output_dirs = docker_output_dirs(config)
    lines = [shlex.join(["mkdir", "-p", *output_dirs])] if output_dirs else []
    lines.append(command)

    print("\n" + _colorize("Generated command:", "bold"))
    for line in lines:
        print(_colorize(f"  {line}", "green"))
    print()

    # In non-interactive mode, auto-execute without prompting
    if not yes and not _prompt_yes_no("Execute now?", default=True):
        print("\nCommand saved. You can run it later:")
        for line in lines:
            print(f"  {line}")
        return 0

    print(_colorize("\nStarting scan...", "blue"))
    print()

    # Execute via subprocess
    channel = None
    try:
        # Both Docker and native execution use subprocess for consistency and security
        command_list = generate_command_list(config)

        env = os.environ.copy()
        # The command carries no token (it is printed, and written into
        # scripts); `jmo` and Docker's `-e GITLAB_TOKEN` read it from here.
        if config.target.type == "gitlab" and config.target.gitlab_token:
            env["GITLAB_TOKEN"] = config.target.gitlab_token
        if not config.use_docker:
            # The handle the scan writes what it did through (#1760). Docker
            # mode opens none and reads none.
            channel = _outcome_channel()
            if channel:
                env[OUTCOME_VARIABLE] = str(channel.fileno())
            else:
                env.pop(OUTCOME_VARIABLE, None)

        # Docker creates a missing bind-mount source as root, and the image's
        # user (uid 1000) cannot write it (measured: `mkdir: Permission
        # denied`). Create what the container writes first.
        for directory in output_dirs:
            Path(directory).mkdir(parents=True, exist_ok=True)

        result = run_program(
            command_list,
            shell=False,  # IMPORTANT: shell=False prevents command injection
            check=False,
            env=env,
            pass_fds=(channel.fileno(),) if channel else (),
        )
        outcome = _read_outcome(channel) if channel else None

        # Get tool execution info for summary
        tools_executed = None
        try:
            from scripts.cli.tool_manager import ToolManager

            tm = ToolManager() if manager is None else manager
            summary = tm.get_tool_summary(tools)
            tools_executed = summary.execution_ready
        except ImportError:
            pass

        # Print completion summary (Windows UX improvement)
        _print_scan_completion_summary(
            config,
            result.returncode,
            tools_executed,
            None if tools is None else len(tools),
            outcome,
        )

        # Print results guide after scan completes
        if result.returncode == 0 or result.returncode == 1:
            print(
                "\n"
                + _colorize("📖 Learn how to triage and act on your findings:", "blue")
            )
            print("  - Quick triage (30 min): docs/RESULTS_QUICK_REFERENCE.md")
            print("  - Complete guide: docs/RESULTS_GUIDE.md")
        return result.returncode

    except KeyboardInterrupt:
        print(_colorize("\n\nScan cancelled by user", "yellow"))
        return 130
    except ToolExecutionException as e:
        # Tool execution failed (exit code, timeout, etc.)
        print(_colorize(f"\n\nTool execution failed: {e.tool}", "red"))
        logger.error(f"Tool execution failed: {e}")
        return e.return_code if hasattr(e, "return_code") else 1
    except (OSError, subprocess.CalledProcessError) as e:
        # System errors (permissions, missing files, subprocess failures)
        print(_colorize(f"\n\nScan failed: {e}", "red"))
        logger.error(f"Scan execution error: {e}", exc_info=True)
        return 1
    except Exception as e:
        # Unexpected errors - log with full traceback
        print(_colorize(f"\n\nScan failed: {e}", "red"))
        logger.error(f"Unexpected scan failure: {e}", exc_info=True)
        return 1
    finally:
        if channel:
            try:
                channel.close()
            except OSError:  # the scan's own exit code stands
                pass


# Tool checking functions now imported from tool_checker module (Phase 2 refactor)


def run_wizard(
    yes: bool = False,
    force_docker: bool = False,
    emit_make: str | None = None,
    emit_script: str | None = None,
    emit_gha: str | None = None,
    analyze_trends: bool = False,
    export_trends_html: bool = False,
    export_trends_json: bool = False,
    policies: list[str] | None = None,
    skip_policies: bool = False,
    db_path: str | None = None,
    # Preset options for automation
    target_type: str | None = None,
    target: str | None = None,
    use_docker: bool | None = None,
    auto_fix: bool = False,
    install_deps: bool = False,
    threads: int | None = None,
    timeout: int | None = None,
    fail_on: str | None = None,
    results_dir: str | None = None,
) -> int:
    """
    Run the interactive wizard.

    Args:
        yes: Skip prompts and use defaults
        force_docker: Force Docker mode (convenience alias for use_docker=True)
        emit_make: Generate Makefile target to this file
        emit_script: Generate shell script to this file
        emit_gha: Generate GitHub Actions workflow to this file
        analyze_trends: Automatically analyze trends after scan (non-interactive)
        export_trends_html: Export trend report as HTML after scan
        export_trends_json: Export trend report as JSON after scan
        policies: List of policies to evaluate after scan (e.g., ['owasp-top-10', 'zero-secrets'])
        skip_policies: Ignore `policies`, and do not offer policy evaluation after
            the scan. The scan still evaluates what jmo.yml or a JMO_POLICY_*
            variable turns on; in Docker mode, what the jmo.yml inside the
            container does
        db_path: Path to the history database (default: .jmo/history.db)
        target_type: Preset target type (repo/image/iac/url)
        target: Preset target value (path, image name, or URL)
        use_docker: Preset execution mode (True=Docker, False=native, None=prompt)
        auto_fix: Automatically install missing tools without prompting
        install_deps: Automatically install missing dependencies (Java)
        threads: Preset thread count for scanning
        timeout: Preset per-tool timeout in seconds
        fail_on: Preset severity threshold for CI failures
        results_dir: Preset output directory for scan results

    Returns:
        Exit code
    """
    # Set custom db_path for this wizard run (via WizardConfig class method)
    WizardConfig.set_db_path(db_path)

    # Presets fully specify the wizard when target_type and target are both given
    has_full_presets = target_type is not None and target is not None
    if not (yes or has_full_presets) and stdin_closed():
        # Its first question could never be answered: say so now, not after
        # the tool pre-flight (35-73 s) and a traceback (#1553).
        print(
            "jmo wizard asks questions, and stdin is closed, so nothing can "
            "answer them. Run it in a terminal, or pass --yes (with "
            "--target-type and --target) to run without questions."
        )
        return 2

    _print_header("JMo Security Wizard")
    print("Welcome! This wizard will guide you through your first security scan.")
    print("Press Ctrl+C at any time to cancel.")

    config = WizardConfig()
    # Read by a Docker-mode command, the emitted ones included (#1776).
    config.skip_policies = skip_policies
    # The two other emit options win over --emit-gha, below.
    writes_workflow = bool(emit_gha) and not (emit_make or emit_script)

    try:
        # One ToolManager for the whole run. Its status memo is per instance,
        # and each step that read tool status used to build its own, so every
        # matrix tool was probed four times before the scan started: 49 s (#1584).
        from scripts.cli.tool_manager import ToolManager

        manager = ToolManager()

        if yes or has_full_presets:
            # Non-interactive mode: use presets or defaults
            if has_full_presets:
                print("\n" + _colorize("Using preset configuration", "blue"))
            else:
                print(
                    "\n" + _colorize("Non-interactive mode: using defaults", "yellow")
                )

            # Execution mode: preset > force_docker > auto-detect
            if use_docker is not None:
                config.use_docker = use_docker
            elif force_docker:
                config.use_docker = _detect_docker() and _check_docker_running()
            else:
                # Default to native mode for automation
                config.use_docker = False

            # Target configuration: use presets or defaults
            if target_type and target:
                _apply_target_preset(config.target, target_type, target)
            else:
                # The working directory, read as a preset is: a repository or a
                # project is one target, and only a directory of repositories is
                # scanned as one. It was repos-dir whatever it held.
                _apply_target_preset(config.target, "repo", str(Path.cwd()))

            # Advanced settings: use presets or defaults
            config.results_dir = results_dir or "results"
            config.threads = threads
            config.timeout = timeout
            config.fail_on = fail_on or ""

            # Tool check for non-interactive mode: the tools this target's scan
            # runs, which are the ones `--auto-fix` installs when missing
            tools = tools_for_target_type(config.target.type)
            should_continue, _ = check_tools_for_matrix(
                yes=True,
                use_docker=config.use_docker,
                auto_fix=auto_fix,
                install_deps=install_deps,
                tools=tools,
                manager=manager,
            )
            if not should_continue:
                return 0

            # OPA pre-flight check (for policy evaluation)
            should_continue, policies_enabled = _check_policy_tools(
                policies,
                skip_policies,
                yes=True,
                use_docker=config.use_docker,
                for_workflow=writes_workflow,
            )
            if not should_continue:
                return 0
            config.policies_enabled = policies_enabled
        else:
            # Interactive mode with new multi-target selection
            config.use_docker = select_execution_mode(force_docker)

            # Step 2: the target type decides which tools the scan runs, so it
            # is asked before any tool is checked (#1584)
            target_type = select_target_type()
            tools = tools_for_target_type(target_type)

            # Tool pre-flight check (only for native mode)
            should_continue, _ = check_tools_for_matrix(
                yes=False, use_docker=config.use_docker, tools=tools, manager=manager
            )
            if not should_continue:
                print(_colorize("\nWizard cancelled", "yellow"))
                return 0

            # Version drift check (only for native mode)
            if not config.use_docker:
                from scripts.cli.scan_utils import check_version_drift_before_scan

                # The pre-flight's manager: it reads the statuses already
                # probed rather than probing every tool a second time
                if not check_version_drift_before_scan(
                    tools, interactive=True, manager=manager
                ):
                    print(_colorize("\nWizard cancelled", "yellow"))
                    return 0

            # OPA pre-flight check (for policy evaluation)
            should_continue, policies_enabled = _check_policy_tools(
                policies,
                skip_policies,
                yes=False,
                use_docker=config.use_docker,
                for_workflow=writes_workflow,
            )
            if not should_continue:
                print(_colorize("\nWizard cancelled", "yellow"))
                return 0
            config.policies_enabled = policies_enabled

            # Step 3: Configure target (dispatch to appropriate function)
            if target_type == "repo":
                config.target = configure_repo_target()
            elif target_type == "image":
                config.target = configure_image_target()
            elif target_type == "iac":
                config.target = configure_iac_target()
            elif target_type == "url":
                config.target = configure_url_target()
            elif target_type == "gitlab":
                config.target = configure_gitlab_target()
            elif target_type == "k8s":
                config.target = configure_k8s_target()

            threads, timeout, fail_on = configure_advanced(manager, tools)
            config.threads = threads
            config.timeout = timeout
            config.fail_on = fail_on

            if not review_and_confirm(config, manager, tools):
                print(_colorize("\nWizard cancelled", "yellow"))
                return 0

        # A native scan's command carries the names, and so does a workflow, in
        # both modes. The report there evaluates them, and warns about a name
        # that is no policy's.
        config.policies = list(policies or []) if config.policies_enabled else []

        # Handle artifact generation
        if emit_make:
            _say_policy_names_stay_out(config)
            command = generate_command(config)
            content = generate_makefile_target(config, command)
            # Bytes, not write_text: on Windows that writes CRLF, and a `\r`
            # breaks make recipes and Linux bash (`set: pipefail: invalid option`).
            Path(emit_make).write_bytes(content.encode("utf-8"))
            print(f"\n{_colorize('Generated:', 'green')} {emit_make}")
            return 0

        if emit_script:
            _say_policy_names_stay_out(config)
            command = generate_command(config)
            content = generate_shell_script(config, command)
            script_path = Path(emit_script)
            try:
                script_path.parent.mkdir(parents=True, exist_ok=True)
                script_path.write_bytes(content.encode("utf-8"))  # LF, as above
            except OSError as e:
                print(f"Error: Could not write to {emit_script}: {e}")
                return 1
            # Set execute permission (no effect on Windows, which lacks Unix permission bits)
            try:
                script_path.chmod(0o755)
            except OSError:
                pass  # Windows doesn't support Unix permissions
            print(f"\n{_colorize('Generated:', 'green')} {emit_script}")
            return 0

        if emit_gha:
            content = generate_github_actions(config)
            gha_path = Path(emit_gha)
            gha_path.parent.mkdir(parents=True, exist_ok=True)
            gha_path.write_bytes(content.encode("utf-8"))  # LF, as above
            if config.policies:
                print(
                    "\nThe workflow evaluates the --policy names, in place of the "
                    "policies jmo.yml names, with JMo's built-in policies: your own "
                    "policies in ~/.jmo/policies are not on the runner."
                )
            print(f"\n{_colorize('Generated:', 'green')} {emit_gha}")
            return 0

        # Execute scan
        # Skip confirmation when using presets (has_full_presets) or --yes flag
        result = execute_scan(
            config, yes=yes or has_full_presets, manager=manager, tools=tools
        )

        # Handle trend analysis after successful scan (if ≥2 scans exist)
        if result == 0 or result == 1:  # Success (0 = clean, 1 = findings)
            history_db_path = _get_db_path()

            # Non-interactive trend analysis
            if analyze_trends or export_trends_html or export_trends_json:
                if not history_db_path.exists():
                    print(
                        _colorize(
                            "\n⚠ No history database found (need ≥2 scans)", "yellow"
                        )
                    )
                else:
                    try:
                        from scripts.core.history_db import get_connection

                        conn = get_connection(history_db_path)
                        cursor = conn.execute("SELECT COUNT(*) FROM scans")
                        scan_count = cursor.fetchone()[0]

                        if scan_count < 2:
                            print(
                                _colorize(
                                    f"\n⚠ Only {scan_count} scan(s) in history (need ≥2)",
                                    "yellow",
                                )
                            )
                        else:
                            if analyze_trends:
                                print(
                                    _colorize("\n📊 Running trend analysis...", "blue")
                                )
                                # No pause: with stdin closed it would raise
                                # EOFError and skip the exports below
                                _run_trend_command_interactive(
                                    history_db_path, "analyze", last_n=30, pause=False
                                )

                            if export_trends_html or export_trends_json:
                                print(
                                    _colorize("\n📊 Exporting trend reports...", "blue")
                                )
                                from scripts.cli.trend_formatters import (
                                    format_html_report,
                                    format_json_report,
                                )
                                from scripts.core.trend_analyzer import TrendAnalyzer

                                with TrendAnalyzer(history_db_path) as analyzer:
                                    report = analyzer.analyze_trends(last_n=30)

                                if export_trends_html:
                                    output_file = (
                                        Path(config.results_dir)
                                        / "summaries"
                                        / "trend_report.html"
                                    )
                                    output_file.parent.mkdir(
                                        parents=True, exist_ok=True
                                    )
                                    html_content = format_html_report(report)
                                    output_file.write_text(
                                        html_content, encoding="utf-8"
                                    )
                                    print(
                                        _colorize(
                                            f"✓ HTML report: {output_file}", "green"
                                        )
                                    )

                                if export_trends_json:
                                    output_file = (
                                        Path(config.results_dir)
                                        / "summaries"
                                        / "trend_report.json"
                                    )
                                    output_file.parent.mkdir(
                                        parents=True, exist_ok=True
                                    )
                                    json_content = format_json_report(report)
                                    output_file.write_text(
                                        json_content, encoding="utf-8"
                                    )
                                    print(
                                        _colorize(
                                            f"✓ JSON report: {output_file}", "green"
                                        )
                                    )

                    except Exception as e:
                        _safe_print(
                            _colorize(f"\n⚠ Trend analysis failed: {e}", "yellow")
                        )
                        logger.debug(f"Trend analysis error: {e}")
            elif not (yes or has_full_presets):
                # Interactive offers (only if no non-interactive flags)
                # Skip when using presets or --yes flag (automation mode)
                # 1. Policy evaluation (Phase 2.5)
                # Create args-like object with policy flags
                import argparse

                policy_args = argparse.Namespace(
                    policies=policies,
                    skip_policies=skip_policies,
                    yes=yes,
                )
                offer_policy_evaluation_after_scan(config.results_dir, policy_args)
                # 2. Trend analysis
                offer_trend_analysis_after_scan(config.results_dir)

        return result

    except KeyboardInterrupt:
        print(_colorize("\n\nWizard cancelled", "yellow"))
        return 130
    except EOFError:
        # `jmo wizard < /dev/null`, or a pipe that ran out of answers.
        print(
            _colorize(
                "\n\nWizard stopped: stdin ended before every question was "
                "answered. Run it in a terminal, or pass --yes.",
                "yellow",
            )
        )
        return 1
    except (OSError, ValueError, RuntimeError) as e:
        # System/configuration errors (file I/O, invalid inputs, etc.)
        print(_colorize(f"\n\nWizard error: {e}", "red"))
        logger.error(f"Wizard configuration error: {e}", exc_info=True)
        return 1
    except Exception as e:
        # Unexpected errors - log with full traceback
        print(_colorize(f"\n\nWizard error: {e}", "red"))
        logger.error(f"Unexpected wizard failure: {e}", exc_info=True)
        return 1


def offer_policy_evaluation_after_scan(results_dir: str, args) -> None:
    """
    Offer policy evaluation after scan completes.

    Prompts user to evaluate security policies against scan findings.
    Respects CLI flags: --policies, --skip-policies.

    Args:
        results_dir: Results directory from completed scan
        args: Parsed CLI arguments with policy flags
    """
    import json
    from pathlib import Path

    # Check if user explicitly skipped policies via CLI
    if getattr(args, "skip_policies", False):
        logger.debug("Policy evaluation skipped via --skip-policies flag")
        return

    # Load findings from scan results
    findings_path = Path(results_dir) / "summaries" / "findings.json"
    if not findings_path.exists():
        logger.debug(
            f"Findings not found at {findings_path}, skipping policy evaluation"
        )
        return

    try:
        findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
        # Handle both v1.0.0 wrapper format and legacy list format
        if isinstance(findings_data, dict) and "findings" in findings_data:
            findings = findings_data["findings"]
        elif isinstance(findings_data, list):
            findings = findings_data
        else:
            logger.warning(f"Unexpected findings format: {type(findings_data)}")
            findings = []

        if not findings:
            logger.debug("No findings to evaluate, skipping policy evaluation")
            return

        # Import policy flow module
        from scripts.cli.wizard_flows.policy_flow import policy_evaluation_menu

        # Determine non-interactive mode
        non_interactive = getattr(args, "yes", False)

        # Call policy evaluation menu
        policy_results = policy_evaluation_menu(
            Path(results_dir),
            findings,
            non_interactive=non_interactive,
        )

        if policy_results:
            logger.info(
                f"Policy evaluation completed: {len(policy_results)} policies evaluated"
            )

    except Exception as e:
        # Don't block user if policy evaluation fails
        _safe_print(_colorize(f"\n⚠ Policy evaluation failed: {e}", "yellow"))
        logger.debug(f"Policy evaluation error: {e}")


# Trend analysis functions moved to wizard_flows/trend_flow.py (Phase 3 refactor)


def run_diff_wizard(
    use_docker: bool = False,
    yes: bool = False,
    baseline: str | None = None,
    current: str | None = None,
) -> int:
    """Run the diff wizard for comparing scans.

    This is a thin wrapper that delegates to the implementation
    in wizard_flows/diff_flow.py (Phase 4 refactor).

    Guides user through:
    1. Scan selection from history (or directory paths)
    2. Filter options (severity, tools, categories)
    3. Output format selection
    4. Diff execution and preview

    Args:
        use_docker: Whether to use Docker mode
        yes: Non-interactive mode (use defaults, skip prompts)
        baseline: Baseline results directory (for non-interactive diff)
        current: Current results directory (for non-interactive diff)

    Returns:
        Exit code (0 = success, 1 = error, 2 = nothing can answer, 130 = cancelled)
    """
    if not yes and stdin_closed():
        print(
            "jmo wizard --mode diff asks questions, and stdin is closed, so "
            "nothing can answer them. Run it in a terminal, or pass --yes "
            "--baseline DIR --current DIR."
        )
        return 2
    return run_diff_wizard_impl(
        use_docker=use_docker, yes=yes, baseline=baseline, current=current
    )


def main() -> int:
    """CLI entry point."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Interactive wizard for security scanning and diff analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Add mode selector
    parser.add_argument(
        "--mode",
        choices=["scan", "diff"],
        default="scan",
        help="Wizard mode: scan (default) or diff",
    )

    parser.add_argument(
        "--yes", "-y", action="store_true", help="Non-interactive mode (use defaults)"
    )
    parser.add_argument(
        "--docker", action="store_true", help="Force Docker execution mode"
    )
    parser.add_argument(
        "--emit-make-target",
        metavar="FILE",
        nargs="?",
        const="Makefile.jmo",
        type=str,
        help="Generate Makefile target (default: Makefile.jmo)",
    )
    parser.add_argument(
        "--emit-script",
        metavar="FILE",
        nargs="?",
        const="jmo-scan.sh",
        type=str,
        help="Generate shell script (default: jmo-scan.sh)",
    )
    parser.add_argument(
        "--emit-gha",
        metavar="FILE",
        nargs="?",
        const=".github/workflows/jmo-security.yml",
        type=str,
        help="Generate GitHub Actions workflow (default: .github/workflows/jmo-security.yml)",
    )

    # Trend analysis flags (v1.0.0+)
    parser.add_argument(
        "--analyze-trends",
        action="store_true",
        help="Automatically analyze trends after scan (non-interactive)",
    )
    parser.add_argument(
        "--export-trends-html",
        action="store_true",
        help="Export trend report as HTML after scan",
    )
    parser.add_argument(
        "--export-trends-json",
        action="store_true",
        help="Export trend report as JSON after scan",
    )

    # Policy evaluation flags (v1.0.0+)
    parser.add_argument(
        "--policy",
        action="append",
        dest="policies",
        help="Policy to evaluate after scan (can be specified multiple times, e.g., --policy owasp-top-10 --policy zero-secrets)",
    )
    parser.add_argument(
        "--skip-policies",
        action="store_true",
        help="Ignore the --policy names, and do not offer policy evaluation after "
        "the scan. The scan still evaluates the policies that jmo.yml or a "
        "JMO_POLICY_* variable turns on. In Docker mode it gets no JMO_POLICY_* "
        "variable, and evaluates those of the jmo.yml inside the container",
    )

    # Diff mode arguments
    parser.add_argument(
        "--baseline",
        metavar="DIR",
        help="Baseline results directory for diff comparison (use with --mode diff --yes)",
    )
    parser.add_argument(
        "--current",
        metavar="DIR",
        help="Current results directory for diff comparison (use with --mode diff --yes)",
    )

    args = parser.parse_args()

    refusal = home_folder_refusal()
    if refusal:
        print(refusal, file=sys.stderr)
        return 2
    settle_search_paths()

    if args.mode == "diff":
        return run_diff_wizard(
            use_docker=args.docker,
            yes=args.yes,
            baseline=getattr(args, "baseline", None),
            current=getattr(args, "current", None),
        )
    else:
        return run_wizard(
            yes=args.yes,
            force_docker=args.docker,
            emit_make=args.emit_make_target,
            emit_script=args.emit_script,
            emit_gha=args.emit_gha,
            analyze_trends=args.analyze_trends,
            export_trends_html=args.export_trends_html,
            export_trends_json=args.export_trends_json,
            policies=args.policies,
            skip_policies=args.skip_policies,
        )


if __name__ == "__main__":
    raise SystemExit(main())
