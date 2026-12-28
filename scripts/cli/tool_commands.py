"""
CLI command handlers for `jmo tools`.

Provides check, install, update, list, and outdated subcommands
for managing security tool installations.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from scripts.cli.installers.pip_installer import python_command
from scripts.cli.terminal import ask, stream_is_tty
from scripts.cli.tool_manager import (
    ToolManager,
    ToolStatus,
    needs_install,
    print_tool_status_table,
)
from scripts.core.install_config import ISOLATED_TOOLS
from scripts.core.paths import clean_isolated_venvs
from scripts.core.program_start import run_program
from scripts.core.secure_temp import remove_tree
from scripts.core.tool_descriptors import REMOVED_TOOLS, removed_tools_message
from scripts.core.tool_registry import (
    BUILTIN_TOOLS,
    DEPENDENCY_MISSING,
    POLICY_ENGINE,
    TOOL_MATRIX,
    ToolRegistry,
)
from scripts.core.validation import validate_version

if TYPE_CHECKING:
    pass


# ANSI color codes for terminal output
class Colors:
    """ANSI color codes."""

    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[1;33m"
    BLUE = "\033[0;34m"
    CYAN = "\033[0;36m"
    NC = "\033[0m"  # No Color

    @classmethod
    def supports_color(cls) -> bool:
        """Check if terminal supports color."""
        if not sys.stdout.isatty():
            return False
        if sys.platform == "win32":
            # Windows console may not support ANSI
            import os

            return bool(os.environ.get("TERM") or os.environ.get("WT_SESSION"))
        return True


def colorize(text: str, color: str) -> str:
    """
    Colorize text for terminal output.

    Args:
        text: Text to colorize
        color: Color name ('red', 'green', 'yellow', 'blue', 'cyan')

    Returns:
        Colorized text if terminal supports it, otherwise plain text
    """
    if not Colors.supports_color():
        return text

    color_map = {
        "red": Colors.RED,
        "green": Colors.GREEN,
        "yellow": Colors.YELLOW,
        "blue": Colors.BLUE,
        "cyan": Colors.CYAN,
    }
    code = color_map.get(color, "")
    if code:
        return f"{code}{text}{Colors.NC}"
    return text


def cmd_tools(args: argparse.Namespace) -> int:
    """
    Main dispatcher for `jmo tools` subcommands.

    Args:
        args: Parsed command line arguments

    Returns:
        Exit code (0 for success, 1 for failure)
    """
    subcommand: str | None = getattr(args, "tools_command", None)

    handlers = {
        "check": cmd_tools_check,
        "install": cmd_tools_install,
        "update": cmd_tools_update,
        "list": cmd_tools_list,
        "outdated": cmd_tools_outdated,
        "uninstall": cmd_tools_uninstall,
        "debug": cmd_tools_debug,
        "clean": cmd_tools_clean,  # Phase 5: Clean isolated venvs
    }

    handler = handlers.get(subcommand) if subcommand else None
    if handler:
        return handler(args)

    # No subcommand - show status summary
    return cmd_tools_check(args)


def _status_json(status: ToolStatus) -> dict:
    """The machine-readable fields of one tool's status."""
    return {
        "installed": status.installed,
        "installed_version": status.installed_version,
        "expected_version": status.expected_version,
        "is_outdated": status.is_outdated,
        "is_critical": status.is_critical,
        "execution_ready": status.execution_ready,
        # Why it is not ready, as the table prints it; None when it is.
        "execution_warning": status.execution_warning,
        "binary_path": status.binary_path,
    }


def _osv_missing_ecosystems(statuses: dict[str, ToolStatus]) -> list[str] | None:
    """Which of osv-scanner's ecosystems have no offline database cached.

    Cheap: `present_ecosystems` only stats files, no network. Returns `None`
    when osv-scanner is not installed or not among the tools being checked,
    so a caller can tell "nothing to report" from "checked, all present".
    """
    osv_status = statuses.get("osv-scanner")
    if osv_status is None or not osv_status.installed:
        return None

    from scripts.core.osv_database import ECOSYSTEMS, present_ecosystems

    return sorted(set(ECOSYSTEMS) - present_ecosystems())


def _refuse_removed_tools(tools: list[str]) -> int | None:
    """Exit code 2, after saying so, when any named tool is one v2.0.0 removed:
    a usage error, as `--tools semgrep` is. Without it `check` read the name as
    a tool that is merely missing. None when every name is still a name."""
    removed = [t for t in tools if t in REMOVED_TOOLS]
    if not removed:
        return None
    print(f"error: {removed_tools_message(removed)}", file=sys.stderr)
    return 2


def _refuse_unknown_tools(tools: list[str]) -> int | None:
    """Exit code 2, after saying so, when any named tool is not one JMo knows,
    a removed one included: a usage error, as `--tools no-such-tool` is. Without
    it `install --dry-run` offered to install the name and exited 0. None when
    every name is known."""
    known = [*TOOL_MATRIX, POLICY_ENGINE]
    if all(t in known for t in tools):
        return None
    # versions.yaml also pins tools no scan runs (shfmt), which `jmo tools list`
    # shows. It cannot replace the two above: it has no row for jmo-native or
    # yara-x.
    known += [t.name for t in ToolRegistry().get_all_tools() if t.name not in known]

    removed = [t for t in tools if t in REMOVED_TOOLS]
    unknown = [t for t in tools if t not in known and t not in REMOVED_TOOLS]
    parts = []
    if removed:
        parts.append(removed_tools_message(removed))
    if unknown:
        parts.append(
            f"unknown tool {', '.join(repr(t) for t in unknown)}. "
            f"The tools are: {', '.join(known)}"
        )
    if not parts:
        return None
    print(f"error: {'; '.join(parts)}", file=sys.stderr)
    return 2


def cmd_tools_check(args: argparse.Namespace) -> int:
    """
    Check tool installation status.

    Usage:
        jmo tools check                    # Every scanner, plus the policy engine
        jmo tools check trivy opengrep     # Check specific tools

    With no tool names the table is the scan matrix (TOOL_MATRIX) and the
    policy engine gets a line of its own below it: opa evaluates policies in
    the report phase and scans nothing, so it is not one of the scanners.

    Returns:
        0 when every checked tool is installed and able to run, 1 otherwise
    """
    tools = getattr(args, "tools", None) or []
    refused = _refuse_removed_tools(tools)
    if refused is not None:
        return refused
    manager = ToolManager()
    output_json = getattr(args, "json", False)

    policy_engine: ToolStatus | None = None
    if tools:
        statuses = {t: manager.check_tool(t) for t in tools}
        title = f"Tool Status ({len(tools)} tools)"
    else:
        statuses = manager.check_matrix()
        policy_engine = manager.check_tool(POLICY_ENGINE)
        title = f"Tool Status ({len(statuses)} scanners)"

    everything = list(statuses.values()) + ([policy_engine] if policy_engine else [])
    # A tool that cannot run contributes nothing to a scan, the same as a
    # missing one, so both fail the check (#788, #1136).
    rc = 0 if all(s.installed and s.execution_ready for s in everything) else 1

    # Informational only: a missing offline database does not fail the check
    # (osv-scanner is still installed and execution_ready; it fails only the
    # lockfiles whose ecosystem has no database, at scan time), but a user
    # would otherwise have no cheap way to see it coming.
    missing_osv_dbs = _osv_missing_ecosystems(statuses)

    if output_json:
        data: dict = {"tools": {name: _status_json(s) for name, s in statuses.items()}}
        if policy_engine is not None:
            data["policy_engine"] = {
                "name": POLICY_ENGINE,
                **_status_json(policy_engine),
            }
        if missing_osv_dbs:
            data["osv_scanner_missing_databases"] = missing_osv_dbs
        print(json.dumps(data, indent=2))
        return rc

    # Print table
    print(f"\n{title}\n")
    print_tool_status_table(statuses, colorize, show_hints=True)

    if policy_engine is not None:
        if not policy_engine.installed:
            engine = (
                colorize("MISSING", "red") + f" -> jmo tools install {POLICY_ENGINE}"
            )
        elif not policy_engine.execution_ready:
            engine = colorize("NOT READY", "yellow") + (
                f" - {policy_engine.execution_warning}"
                if policy_engine.execution_warning
                else ""
            )
        else:
            engine = (
                colorize("OK", "green") + f" {policy_engine.installed_version or '-'}"
            )
        print(f"\nPolicy engine: {POLICY_ENGINE}  {engine}")

    missing = [s for s in everything if not s.installed]
    outdated = [s for s in statuses.values() if s.is_outdated]
    # Installed and unable to run. For a scan this is the same outcome as
    # missing - zap without Java exits 1 and writes nothing - so it belongs in
    # the summary and in the exit code, not only in the table (#1136).
    not_ready = [s for s in everything if s.installed and not s.execution_ready]

    print()
    if not_ready:
        print(
            colorize(
                f"{len(not_ready)} tool(s) installed but not able to run",
                "yellow",
            )
        )
        for s in not_ready:
            print(f"  - {s.name}: {s.execution_warning or 'cannot run'}")

    if missing_osv_dbs:
        print(
            colorize(
                f"osv-scanner: {len(missing_osv_dbs)} offline database(s) missing "
                f"({', '.join(missing_osv_dbs)})",
                "yellow",
            )
        )
        print("Run `jmo tools update` to fetch them")

    if missing:
        print(colorize(f"{len(missing)} tool(s) missing", "red"))
        print("Run `jmo tools install` to install")

    if outdated:
        critical = [s for s in outdated if s.is_critical]
        msg = f"{len(outdated)} tool(s) outdated"
        if critical:
            msg += f" ({len(critical)} critical)"
        print(colorize(msg, "yellow"))
        print("Run `jmo tools update` to update")

    if not missing and not outdated and not not_ready and not missing_osv_dbs:
        print(colorize("All tools installed and up to date!", "green"))

    return rc


def cmd_tools_debug(args: argparse.Namespace) -> int:
    """
    Debug version detection for a specific tool.

    Usage:
        jmo tools debug shellcheck    # Debug shellcheck version detection
        jmo tools debug zap           # Debug ZAP version detection

    This command shows:
    - Binary path found
    - Version command used
    - Raw stdout/stderr output
    - Pattern matching result

    Returns:
        0 on success
    """
    import platform
    import subprocess

    from scripts.cli.tool_manager import (
        VERSION_COMMANDS,
        VERSION_PATTERNS,
        VERSION_TIMEOUTS,
        ToolManager,
    )

    tools = getattr(args, "tools", None) or []
    if getattr(args, "all", False) is True:
        tools = list(TOOL_MATRIX)
    if not tools:
        print("Usage: jmo tools debug <tool_name>")
        print("Example: jmo tools debug shellcheck")
        return 1

    # Show system info first
    print(f"\n{'=' * 60}")
    print("System Information")
    print(f"{'=' * 60}")
    print(f"Platform: {platform.system()}")
    print(f"Machine: {platform.machine()}")
    print(f"Python: {platform.python_version()}")

    manager = ToolManager()

    for tool_name in tools:
        print(f"\n{'=' * 60}")
        print(f"Debugging version detection for: {colorize(tool_name, 'cyan')}")
        print(f"{'=' * 60}")

        # Get tool info
        tool_info = manager.registry.get_tool(tool_name)
        if tool_info:
            binary_name = tool_info.get_binary_name()
            print(f"Expected version: {tool_info.version}")
        elif tool_name in BUILTIN_TOOLS:
            binary_name = tool_name
            print("Expected version: JMo's own (built into JMo)")
        else:
            binary_name = tool_name
            print(f"Warning: Tool '{tool_name}' not found in registry")

        print(f"Binary name: {binary_name}")

        # Find binary
        binary_path = manager._find_binary(binary_name)
        if binary_path:
            print(f"Binary path: {colorize(binary_path, 'green')}")
            # Show file type (helps diagnose architecture mismatches)
            try:
                file_result = run_program(
                    ["file", binary_path],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                )
                if file_result.returncode == 0:
                    print(f"File type: {file_result.stdout.strip()}")
            except (
                FileNotFoundError,
                PermissionError,
                subprocess.TimeoutExpired,
                OSError,
            ):
                # 'file' command unavailable: missing (FileNotFoundError) on slim
                # base images without the `file` package, or partial PATH match
                # that resolves to a non-executable (PermissionError on execve).
                # Catch the broader OSError umbrella to cover other edge cases.
                pass
        else:
            print(f"Binary path: {colorize('NOT FOUND', 'red')}")
            print("\nThe tool binary could not be found in PATH or ~/.jmo/bin/")
            continue

        # Determine version command
        if tool_name in VERSION_COMMANDS:
            version_cmd_config = VERSION_COMMANDS[tool_name]
            # Handle platform-specific commands (dict) vs universal commands (list)
            if isinstance(version_cmd_config, dict):
                current_platform = platform.system().lower()
                if current_platform == "darwin":
                    current_platform = "macos"
                cmd_template = version_cmd_config.get(current_platform)
                if not cmd_template:
                    cmd_template = version_cmd_config.get("default")
                if not cmd_template:
                    cmd_template = [binary_path, "--version"]
                cmd = list(cmd_template)
                print(
                    f"Version command: {' '.join(cmd)} (platform: {current_platform})"
                )
            else:
                cmd = list(version_cmd_config)
                print(f"Version command: {' '.join(cmd)}")
            cmd[0] = binary_path
        else:
            cmd = [binary_path, "--version"]
            print(f"Version command: {' '.join(cmd)} (default)")

        # Get timeout
        timeout = VERSION_TIMEOUTS.get(tool_name, 10)
        print(f"Timeout: {timeout}s")

        # Show pattern
        pattern = VERSION_PATTERNS.get(tool_name, VERSION_PATTERNS["default"])
        print(f"Pattern: {pattern.pattern}")

        # Run version command
        print("\n--- Running version command ---")
        try:
            result = run_program(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=manager._get_clean_env(),
            )
            print(f"Exit code: {result.returncode}")
            print(f"\nstdout ({len(result.stdout)} chars):")
            if result.stdout:
                print(f"  {result.stdout[:500]!r}")
            else:
                print("  (empty)")
            print(f"\nstderr ({len(result.stderr)} chars):")
            if result.stderr:
                print(f"  {result.stderr[:500]!r}")
            else:
                print("  (empty)")

            # Try parsing
            output = (result.stdout or "") + (result.stderr or "")
            if output.strip():
                match = pattern.search(output)
                print("\n--- Pattern matching ---")
                if match:
                    print(f"Matched version: {colorize(match.group(1), 'green')}")
                else:
                    print(f"Pattern match: {colorize('NO MATCH', 'red')}")
                    # Try default pattern as fallback
                    default_match = VERSION_PATTERNS["default"].search(output)
                    if default_match:
                        print(
                            f"Default pattern matched: {default_match.group(1)} "
                            f"(consider updating tool-specific pattern)"
                        )
            else:
                print(f"\n{colorize('No output to parse', 'yellow')}")

        except subprocess.TimeoutExpired:
            print(f"{colorize(f'TIMEOUT after {timeout}s', 'red')}")
            print("The tool is taking too long to respond.")
            print("This may indicate a Java startup issue or missing dependencies.")
        except FileNotFoundError:
            print(f"{colorize('Binary not executable or not found', 'red')}")
        except PermissionError:
            print(f"{colorize('Permission denied executing binary', 'red')}")
        except Exception as e:
            print(f"{colorize(f'Error: {type(e).__name__}: {e}', 'red')}")

    return 0


def _nobody_to_answer() -> bool:
    """Whether a confirmation would wait on no one: jmo.py's prompts' test.

    A terminal on stdin is not enough. A wrapper that sends the output to a log
    and leaves its console on stdin hides the question, and the command waits
    unseen, so a run that says it is unattended is believed.
    """
    return (
        not stream_is_tty(sys.stdin)
        or bool(os.environ.get("JMO_NON_INTERACTIVE"))
        or bool(os.environ.get("CI"))
        or os.environ.get("DOCKER_CONTAINER") == "1"
    )


def cmd_tools_install(args: argparse.Namespace) -> int:
    """
    Install missing tools.

    Usage:
        jmo tools install                     # Install all missing (parallel)
        jmo tools install trivy opengrep       # Install specific tools
        jmo tools install --force             # Reinstall the installed ones too
        jmo tools install --dry-run           # Show what would be installed
        jmo tools install --print-script      # Print install script
        jmo tools install --sequential        # Install sequentially (slower)
        jmo tools install --jobs 8            # Use 8 parallel workers

    Returns:
        0 on success, 1 on failure, 2 when a named tool does not exist
    """
    tools_arg = getattr(args, "tools", None) or []
    refused = _refuse_unknown_tools(tools_arg)
    if refused is not None:
        return refused
    manager = ToolManager()
    dry_run = getattr(args, "dry_run", False)
    print_script = getattr(args, "print_script", False)
    yes = getattr(args, "yes", False)
    sequential = getattr(args, "sequential", False)
    jobs = getattr(args, "jobs", 4)
    # Ensure jobs is an integer (handles MagicMock in tests)
    if not isinstance(jobs, int):
        jobs = 4
    max_workers = min(jobs, 8)  # Cap at 8

    force = getattr(args, "force", False)
    # Ensure force is a real bool (handles MagicMock in tests), mirroring the
    # `jobs` guard above. A MagicMock attribute is truthy, so `bool(getattr(...))`
    # silently makes force=True and routes *every* tool into the install list.
    if not isinstance(force, bool):
        force = False

    # Determine which tools to install
    if tools_arg:
        # Specific tools requested
        missing = []
        for t in tools_arg:
            if t in BUILTIN_TOOLS:
                # --force included: there is nothing of it to download.
                print(f"{t}: built into JMo, nothing to install")
                continue
            status = manager.check_tool(t)
            # needs_install: also yara-x, whose engine ships with JMo and whose
            # pinned rules are what this command provides.
            if force or needs_install(status):
                missing.append(status)
            elif not status.execution_ready:
                # Present but unable to run, for a reason this command cannot
                # fix (zap without Java): say so rather than printing a bare
                # "already installed".
                print(
                    f"{t}: installed ({status.installed_version}) but not ready"
                    f" - {status.execution_warning}"
                )
            else:
                print(f"{t}: already installed ({status.installed_version})")
    elif force:
        # The tools a bare install considers, each as if named with --force: one
        # after another, the installed ones too. Two kinds stay off the list: a
        # tool built into JMo has nothing to download, and an absent engine is
        # an extra of JMo that this command cannot add (#1577).
        missing = [
            s
            for s in manager.check_matrix([*TOOL_MATRIX, POLICY_ENGINE]).values()
            if s.name not in BUILTIN_TOOLS
            and (s.installed or s.name not in DEPENDENCY_MISSING)
        ]
        sequential = True
    else:
        # Every scanner, plus the policy engine: policy evaluation is on by
        # default (jmo.yml policy.auto_evaluate), so a default install that
        # left opa out would leave that step with nothing to run.
        missing = manager.get_missing_tools([*TOOL_MATRIX, POLICY_ENGINE])

    if not missing:
        # Nothing this command can install is not the same as every tool ready:
        # a default tool can be off the list and still not run (yara-x without
        # its [yara] extra, #1577). Statuses are cached, so this re-checks
        # nothing. A named tool has already said where it stands, above.
        not_ready = (
            []
            if tools_arg
            else [
                s
                for s in manager.check_matrix([*TOOL_MATRIX, POLICY_ENGINE]).values()
                if not s.execution_ready
            ]
        )
        if not_ready:
            print(colorize("Nothing to install, but these tools cannot run:", "yellow"))
            for status in not_ready:
                print(
                    f"  {status.name}: {status.execution_warning or status.install_hint}"
                )
            return 0
        print(colorize("All tools are already installed!", "green"))
        return 0

    # Print script mode
    if print_script:
        # `yes is True`, as `force` is guarded above: a stand-in argument whose
        # every attribute is truthy must not put `--yes` on every line.
        script = _generate_install_script(
            missing, manager.platform, force=force, yes=yes is True
        )
        print(script)
        return 0

    # Show what will be installed
    print(f"\n{len(missing)} tool(s) to install:\n")
    for status in missing:
        critical = " [CRITICAL]" if status.is_critical else ""
        print(f"  - {status.name}{critical}")

    print(f"\nPlatform: {manager.platform}")
    if not sequential:
        print(f"Mode: Parallel (max {max_workers} workers)")
    else:
        print("Mode: Sequential")
    print()

    # Dry run mode - show preview and exit (no confirmation needed)
    if dry_run:
        print(colorize("\n[DRY RUN] Would install:", "cyan"))
        for status in missing:
            print(f"  {status.name}: {status.install_hint}")
        return 0

    # Interactive confirmation (only for actual install)
    #
    # `sys.stdin.isatty()` is not a reliable non-interactivity test: under Git
    # Bash on Windows it returns True while stdin is already at EOF, so `input()`
    # ran and raised an unhandled EOFError with a traceback - making `jmo tools
    # install` unusable from CI, cron, Docker builds and any scan runner.
    # EOF means nobody is there to answer, which is the same situation as a
    # non-tty, so it takes the same branch: proceed. So does a run marked
    # unattended (_nobody_to_answer). (The uninstall prompt below defaults the
    # other way on purpose - it is destructive.)
    if not yes and not _nobody_to_answer():
        try:
            response = input("Proceed with installation? [Y/n] ").strip().lower()
        except EOFError:
            response = ""
        if response and response != "y":
            print("Installation cancelled")
            return 0

    # Actually install
    # Import installer here to avoid circular imports
    from scripts.cli.tool_installer import ToolInstaller, print_install_progress

    installer = ToolInstaller()

    # Install the tools
    if tools_arg or force:
        # Specific tools, or every tool with --force: one at a time, since only
        # install_tool() takes `force`
        from scripts.cli.tool_installer import InstallProgress

        progress = InstallProgress(total=len(missing))
        for number, status in enumerate(missing, 1):
            if not tools_arg:
                print(f"[{number}/{len(missing)}] Installing {status.name}...")
            result = installer.install_tool(status.name, force=True)
            progress.add_result(result)
    elif sequential:
        # Sequential installation mode (--sequential flag)
        def progress_callback(tool_name: str, current: int, total: int) -> None:
            print(f"[{current}/{total}] Installing {tool_name}...")

        installer.set_progress_callback(progress_callback)
        progress = installer.install_tools([s.name for s in missing])
    else:
        # Default: Parallel installation mode
        print(
            colorize(f"\n[Parallel] Installing with {max_workers} workers...\n", "cyan")
        )
        progress = installer.install_tools_parallel(
            [s.name for s in missing],
            skip_installed=True,
            max_workers=max_workers,
            show_progress=sys.stdout.isatty(),
        )

    # Print results
    print_install_progress(progress, colorize)

    # Summary
    if progress.failed == 0:
        return 0
    else:
        print("\nSome tools failed to install. Run with --print-script for hints.")
        return 1


def _refresh_osv_databases() -> bool:
    """Fill osv-scanner's offline vulnerability databases (Task O2, decision 6).

    OSV publishes each ecosystem's zip independently (the eleven ecosystems
    JMo fetches), so one HTTP error or a corrupt zip does not stop the rest -- a
    machine that already has some of the eleven keeps the ones a refresh fails on;
    `fetch_ecosystem`'s atomic replace never trades a good file for a bad one.

    Returns True only when every ecosystem refreshed, so the caller's exit
    code can say a refresh failed.
    """
    from scripts.core import osv_database

    print("\nRefreshing osv-scanner's offline vulnerability databases...")
    results = osv_database.fetch_all()
    failed = [r for r in results if not r.success]
    ok = len(results) - len(failed)
    if failed:
        print(
            colorize(
                f"osv-scanner databases: {ok}/{len(results)} refreshed, "
                f"{len(failed)} failed",
                "yellow",
            )
        )
        for r in failed:
            print(f"  - {r.ecosystem}: {r.message}")
        print("Re-run `jmo tools update` to retry the failed ecosystem(s).")
    else:
        print(
            colorize(f"osv-scanner databases: {ok}/{len(results)} refreshed", "green")
        )
    return not failed


def cmd_tools_update(args: argparse.Namespace) -> int:
    """
    Update outdated tools.

    Usage:
        jmo tools update                  # Update all outdated
        jmo tools update --critical-only  # Update critical tools only
        jmo tools update trivy            # Update specific tool
    """
    manager = ToolManager()
    critical_only = getattr(args, "critical_only", False)
    tools_arg = getattr(args, "tools", None) or []
    yes = getattr(args, "yes", False)

    # Determine which tools to update
    if tools_arg:
        outdated = []
        for t in tools_arg:
            if t in BUILTIN_TOOLS:
                print(f"{t}: built into JMo, updated with JMo itself")
                continue
            status = manager.check_tool(t)
            if status.installed and status.is_outdated:
                outdated.append(status)
            elif not status.installed:
                print(f"{t}: not installed")
            else:
                print(f"{t}: already up to date ({status.installed_version})")
    elif critical_only:
        outdated = manager.get_critical_outdated()
    else:
        outdated = manager.get_outdated_tools()

    # osv-scanner's offline vulnerability databases are OSV's own daily data
    # (decision 6), independent of the pinned binary version in versions.yaml,
    # so a bare `jmo tools update` (no specific tool names -- the "refresh
    # everything" invocation) refreshes them even when osv-scanner itself is
    # already current and so never appears in `outdated`, and so does
    # `jmo tools update osv-scanner`. A targeted `jmo tools update
    # <other-tool>` leaves osv-scanner alone, same as it leaves every other
    # tool not named. When osv-scanner DOES get reinstalled below,
    # `ToolInstaller._post_install` already covers the refresh; skip it here
    # in that case so the ~280 MB set is not fetched twice in one run.
    refresh_osv_now = (
        (not tools_arg or "osv-scanner" in tools_arg)
        and manager.check_tool("osv-scanner").installed
        and not any(s.name == "osv-scanner" for s in outdated)
    )

    if not outdated:
        # The refresh is this run's only work, so its failure is the
        # command's: no all-clear, and a nonzero exit a script can see.
        if refresh_osv_now and not _refresh_osv_databases():
            return 1
        print(colorize("All tools are up to date!", "green"))
        return 0

    # Show what will be updated
    print(f"\n{len(outdated)} tool(s) to update:\n")
    print(f"{'Tool':<20}  {'Current':<12}  {'Latest':<12}  {'Priority'}")
    print("-" * 60)
    for status in outdated:
        priority = colorize("CRITICAL", "red") if status.is_critical else "normal"
        print(
            f"{status.name:<20}  {status.installed_version or '?':<12}  "
            f"{status.expected_version or '?':<12}  {priority}"
        )

    print()

    # Interactive confirmation
    # See cmd_tools_install: isatty() can be True with stdin already at EOF.
    if not yes and not _nobody_to_answer():
        try:
            response = input("Proceed with updates? [Y/n] ").strip().lower()
        except EOFError:
            response = ""
        if response and response != "y":
            print("Update cancelled")
            return 0

    # Actually update (reinstall with force)
    from scripts.cli.tool_installer import (
        InstallProgress,
        ToolInstaller,
        print_install_progress,
    )

    installer = ToolInstaller()

    # Set up progress callback
    def progress_callback(tool_name: str, current: int, total: int) -> None:
        print(f"[{current}/{total}] Updating {tool_name}...")

    installer.set_progress_callback(progress_callback)

    progress = InstallProgress(total=len(outdated))
    for status in outdated:
        # Force reinstall to update
        result = installer.install_tool(status.name, force=True)
        progress.add_result(result)

    databases_ok = _refresh_osv_databases() if refresh_osv_now else True

    # Print results
    print_install_progress(progress, colorize)

    # Summary
    if progress.failed == 0 and databases_ok:
        print(
            colorize(
                f"\nAll {progress.successful} tool(s) updated successfully!", "green"
            )
        )
        return 0
    else:
        print(
            colorize(
                f"\n{progress.successful} updated, {progress.failed} failed", "yellow"
            )
        )
        if not databases_ok:
            print(
                colorize(
                    "osv-scanner's database refresh failed (see its summary above)",
                    "yellow",
                )
            )
        return 1


def cmd_tools_list(args: argparse.Namespace) -> int:
    """
    List available tools.

    Usage:
        jmo tools list                    # List all registered tools
    """
    output_json = getattr(args, "json", False)

    registry = ToolRegistry()
    tools = registry.get_all_tools()
    title = f"All registered tools ({len(tools)} tools)"

    if output_json:
        tools_data = [
            {
                "name": t.name,
                "version": t.version,
                "category": t.category,
                "critical": t.critical,
                "description": t.description,
            }
            for t in tools
        ]
        print(json.dumps(tools_data, indent=2))
        return 0

    print(f"\n{title}\n")
    print(f"{'Tool':<20}  {'Version':<12}  {'Category':<15}  {'Critical'}")
    print("-" * 65)

    for t in sorted(tools, key=lambda x: x.name):
        critical = colorize("YES", "red") if t.critical else ""
        print(f"{t.name:<20}  {t.version:<12}  {t.category:<15}  {critical}")

    return 0


def cmd_tools_outdated(args: argparse.Namespace) -> int:
    """
    Show only outdated tools.

    This used to call itself "a shortcut for `jmo tools check --outdated`",
    a flag `jmo tools check` does not define - it exits 2 with
    `unrecognized arguments: --outdated` (#1137). There is no shortcut; this
    subcommand is the only way to ask the question.

    Usage:
        jmo tools outdated
        jmo tools outdated --critical-only
    """
    manager = ToolManager()
    critical_only = getattr(args, "critical_only", False)
    output_json = getattr(args, "json", False)

    if critical_only:
        outdated = manager.get_critical_outdated()
    else:
        outdated = manager.get_outdated_tools()

    if output_json:
        data = [
            {
                "name": s.name,
                "installed_version": s.installed_version,
                "expected_version": s.expected_version,
                "is_critical": s.is_critical,
            }
            for s in outdated
        ]
        print(json.dumps(data, indent=2))
        return 1 if any(s.is_critical for s in outdated) else 0

    if not outdated:
        print(colorize("All tools are up to date!", "green"))
        return 0

    print(f"\n{len(outdated)} outdated tool(s):\n")
    print(f"{'Tool':<20}  {'Installed':<12}  {'Latest':<12}  {'Priority'}")
    print("-" * 60)

    for s in outdated:
        priority = colorize("CRITICAL", "red") if s.is_critical else "normal"
        print(
            f"{s.name:<20}  {s.installed_version or '?':<12}  "
            f"{s.expected_version or '?':<12}  {priority}"
        )

    print()
    print("Run `jmo tools update` to update all")
    if any(s.is_critical for s in outdated):
        print("Run `jmo tools update --critical-only` to update critical tools only")

    # Return error code if critical updates pending
    return 1 if any(s.is_critical for s in outdated) else 0


def _generate_install_script(
    missing: list[ToolStatus],
    platform: str,
    *,
    force: bool = False,
    yes: bool = False,
) -> str:
    """
    Generate shell script to install missing tools.

    Each tool is installed at the version versions.yaml pins (#1632); the apt
    and pip lines printed before did not enforce it. A tool is a line
    `jmo tools install <name>`, with `jmo` by its bare name, as every such line
    was before: the script needs `jmo` on PATH where it runs. The line carries:

    - `--force` when the script was printed with it, or a tool present in an
      older version reads "already installed" and is not reinstalled;
    - `--yes` when the script was printed with it, and on the lines that
      replace an apt or pip line, which never asked. Every other line was
      `jmo tools install <name>` before and asks at a terminal, as it did.

    A tool with a PyPI package that JMo does not isolate (ruff) is a line
    `pip install <package>==<pin>` instead, as said in the loop below.

    Args:
        missing: List of missing tool statuses
        platform: Target platform
        force: Whether the script was asked for with `--force`
        yes: Whether the script was asked for with `--yes`

    Returns:
        Shell script as string
    """
    lines = [
        "#!/bin/bash",
        "# JMo Security - Tool Installation Script",
        f"# Generated for platform: {platform}",
        "# Run with: bash install-tools.sh",
        "",
        "set -e",
        "",
    ]

    registry = ToolRegistry()

    for status in missing:
        tool = registry.get_tool(status.name)
        if not tool:
            lines.append(f"# {status.name}: Unknown tool")
            continue

        lines.append(f"# Install {status.name}")
        # A PyPI tool that JMo does not keep in an environment of its own
        # (ruff): `jmo tools install` would put it into JMo's own Python
        # environment, where JMo does not find it when that environment's
        # programs are not on PATH (pipx). `pip install` puts it into the
        # environment that runs the script, as the base's line did, now at the
        # pinned version.
        # Isolation is decided by the name asked for, before the version is
        # read; with no valid pin, the tool keeps its `jmo tools install` line.
        # Neither flag: pip does not ask, and with the pin it does nothing when
        # exactly that version is there and replaces any other version, a newer
        # one included.
        if (
            tool.pypi_package
            and status.name not in ISOLATED_TOOLS
            and validate_version(tool.version, status.name)
        ):
            lines.append(f"pip install {tool.pypi_package}=={tool.version}")
            lines.append("")
            continue
        flags = ["--force"] if force else []
        # The two lines that never asked, decided as before and in that order:
        # `sudo apt-get install -y` on Linux, else `pip install`.
        never_asked = (platform == "linux" and tool.apt_package) or tool.pypi_package
        if yes or never_asked:
            flags.append("--yes")
        lines.append(" ".join(["jmo", "tools", "install", status.name, *flags]))
        lines.append("")

    return "\n".join(lines)


def cmd_tools_uninstall(args: argparse.Namespace) -> int:
    """
    Remove JMo Security's data, keeping the tools, or with --all all of ~/.jmo.

    Usage:
        jmo tools uninstall              # Remove JMo's data, keep the tools
        jmo tools uninstall --all        # Remove the whole ~/.jmo folder
        jmo tools uninstall --dry-run    # Show what would be removed

    Without --all, the entries of ~/.jmo named in _UNINSTALL_REMOVES go, those
    in _UNINSTALL_KEEPS stay, and every other entry is left in place and named;
    ~/.jmo itself goes when nothing is left in it, unless it is a link, which
    is left. Both modes remove the jmo-security package where pip shows it.

    Returns:
        0 when done, cancelled or a dry run; 1 when a removal failed
    """
    import shutil

    uninstall_all = getattr(args, "all", False)
    dry_run = getattr(args, "dry_run", False)
    yes = getattr(args, "yes", False)

    # Collect items to remove
    jmo_dir = Path.home() / ".jmo"

    print("\n" + "=" * 60)
    if uninstall_all:
        print("  JMo Security - Uninstall --all")
        print("  This will remove the whole ~/.jmo folder, the tools in it")
        print("  and your own policies and adapters included")
    else:
        print("  JMo Security - Suite Uninstall")
        print("  This will remove JMo's data but KEEP the security tools")
    print("=" * 60)

    # === Part 1: JMo Suite removal ===
    print("\n" + colorize("JMo Suite:", "bold"))

    to_remove: list[Path] = []
    to_keep: list[Path] = []
    to_leave: list[Path] = []
    jmo_existed = jmo_dir.exists()
    # A linked ~/.jmo: the plain mode works inside the folder it points to and
    # leaves the link, and so that folder, where they are.
    jmo_is_link = jmo_existed and not uninstall_all and _is_link(jmo_dir)
    if jmo_is_link:
        print(f"  ~/.jmo is a link to {jmo_dir.resolve()}: the link is left in place")
    if jmo_existed:
        # Directories are listed by name, files with their size.
        #
        # A directory size meant `rglob("*")` plus a `stat()` per file across
        # the whole of `~/.jmo`, before this command printed anything or asked
        # anything. Measured on a machine with the `balanced` toolchain
        # installed, `~/.jmo/tools` alone holds 165,419 files: the command sat
        # silent for **89 seconds** to produce two numbers, and `--dry-run` did
        # not escape it because the listing runs first. Nothing else ever read
        # the sizes (#1207).
        #
        # A capped walk was considered and rejected: a few thousand files out
        # of 165,419 yields a lower bound two orders of magnitude under the
        # truth, and a wrong number in front of an irreversible delete is worse
        # than no number. A file's size stays, because that is one `stat()` and
        # it is exact.
        #
        # Sorted, so the listing and the order of removal are the same on
        # every filesystem.
        entries = sorted(jmo_dir.iterdir(), key=lambda entry: entry.name)
        if not entries:
            print("  (empty)")
        for entry in entries:
            if uninstall_all or entry.name in _UNINSTALL_REMOVES:
                to_remove.append(entry)
            elif entry.name in _UNINSTALL_KEEPS:
                to_keep.append(entry)
            else:
                to_leave.append(entry)
    else:
        print("  ~/.jmo not found (already clean)")

    # Check for pip-installed jmo package
    jmo_pip_installed = _check_pip_package("jmo-security")

    removed_lines = [_uninstall_entry_line(entry) for entry in to_remove]
    # Without --all, ~/.jmo itself goes when nothing would be left in it.
    if jmo_existed and not (uninstall_all or jmo_is_link or to_keep or to_leave):
        removed_lines.append("  - ~/.jmo itself (nothing would be left in it)")
    if jmo_pip_installed:
        removed_lines.append("  - jmo-security (pip package)")
    for heading, lines in (
        ("Will be removed:", removed_lines),
        (
            "Will be kept (the security tools):",
            [_uninstall_entry_line(entry) for entry in to_keep],
        ),
        (
            "Will be left in place:",
            [_uninstall_entry_line(entry) for entry in to_leave],
        ),
    ):
        if lines:
            print(heading)
            print("\n".join(lines))

    # === Part 2: Tools removal (only if --all) ===
    tools_to_remove = []
    if uninstall_all:
        print("\n" + colorize("Security Tools:", "bold"))
        tools_to_remove = _get_installed_tools()

        if tools_to_remove:
            # Group by install method
            pip_tools = [t for t in tools_to_remove if t[1] == "pip"]
            binary_tools = [t for t in tools_to_remove if t[1] == "binary"]

            if pip_tools:
                print(f"  pip: {', '.join(t[0] for t in pip_tools)}")
                print(
                    "  Note: pip-installed tool packages in your Python environment "
                    "are left in place for manual removal (pip uninstall <package>); "
                    "isolated virtual environments under ~/.jmo/tools/ are removed "
                    "with ~/.jmo."
                )
            if binary_tools:
                print(f"  binary: {', '.join(t[0] for t in binary_tools)}")
        else:
            print("  No JMo-managed tools found")

    # === Confirmation ===
    print()
    if dry_run:
        print(colorize("[DRY RUN] No changes made.", "cyan"))
        return 0

    if not yes:
        if uninstall_all:
            prompt = (
                "Remove the whole ~/.jmo folder, your own policies and adapters "
                "included? This cannot be undone! [y/N]: "
            )
        elif removed_lines:
            prompt = "Remove what is listed under 'Will be removed'? [y/N]: "
        else:
            prompt = "Nothing will be removed. Continue? [y/N]: "

        try:
            answer = ask(prompt)
        except KeyboardInterrupt:
            answer = None
        if answer is None:
            # Stdin closed or ended: nobody agreed to a removal (#1553).
            print("\nCancelled.")
            return 0

        if answer.strip().lower() != "y":
            print("Cancelled.")
            return 0

    # === Execute removal ===
    print()
    errors = []
    jmo_removed = False

    if uninstall_all:
        # --all: the whole ~/.jmo, as before
        if jmo_dir.exists():
            try:
                print(f"Removing {jmo_dir}...", end=" ", flush=True)
                shutil.rmtree(jmo_dir)
                print(colorize("done", "green"))
            except Exception as e:
                print(colorize(f"failed: {e}", "red"))
                errors.append(str(e))
    else:
        # One entry at a time, so one that cannot go does not keep the rest.
        for entry in to_remove:
            try:
                print(f"Removing {entry}...", end=" ", flush=True)
                _remove_uninstall_entry(entry)
                print(colorize("done", "green"))
            except Exception as e:
                print(colorize(f"failed: {e}", "red"))
                errors.append(f"{entry}: {e}")
        # ~/.jmo itself goes only when nothing is left in it, and by `rmdir`,
        # which cannot take anything that was kept or left in place with it.
        if jmo_existed and not jmo_is_link:
            try:
                if not any(jmo_dir.iterdir()):
                    print(f"Removing {jmo_dir} (now empty)...", end=" ", flush=True)
                    jmo_dir.rmdir()
                    jmo_removed = True
                    print(colorize("done", "green"))
            except Exception as e:
                print(colorize(f"failed: {e}", "red"))
                errors.append(f"{jmo_dir}: {e}")

    # Remove tools if --all (before uninstalling jmo-security)
    if uninstall_all and tools_to_remove:
        print("\nRemoving JMo-managed tools...")
        _uninstall_tools(tools_to_remove, errors)

    # Uninstall pip package last so package files stay intact until earlier steps finish
    package_removed = False
    if jmo_pip_installed:
        try:
            print("Uninstalling jmo-security pip package...", end=" ", flush=True)
            import subprocess

            result = subprocess.run(
                python_command("-m", "pip", "uninstall", "-y", "jmo-security"),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            if result.returncode == 0:
                package_removed = True
                print(colorize("done", "green"))
            else:
                print(colorize("failed", "yellow"))
        except Exception as e:
            print(colorize(f"failed: {e}", "red"))
            errors.append(str(e))

    # === Summary ===
    print("\n" + "=" * 60)
    if errors:
        print(colorize(f"Completed with {len(errors)} error(s)", "yellow"))
        for err in errors[:3]:
            print(f"  - {err}")
    elif uninstall_all:
        if jmo_existed:
            print(
                colorize(
                    "Removed the whole ~/.jmo folder, your own policies and "
                    "adapters included.",
                    "green",
                )
            )
    else:
        # Each sentence only when it is so: with no error, every entry listed
        # to remove is gone.
        if to_remove and to_keep:
            done = "Removed JMo's data from ~/.jmo and kept the security tools."
        elif to_remove:
            done = "Removed JMo's data from ~/.jmo."
        elif to_keep:
            done = "Kept the security tools in ~/.jmo; it held no JMo data."
        else:
            done = ""
        if done:
            print(colorize(done, "green"))
        if jmo_removed:
            print(colorize("Removed ~/.jmo itself: nothing was left in it.", "green"))
    if jmo_is_link:
        print("Left the link ~/.jmo in place.")
    if package_removed:
        print("JMo Security removed: pip uninstalled the jmo-security package.")
    else:
        print("pip did not remove the jmo-security package. If it is installed,")
        print(
            "remove it the way you installed it "
            "(for a uv install: uv tool uninstall jmo-security)."
        )
    print("=" * 60)

    return 1 if errors else 0


# What `jmo tools uninstall` without --all does with each top-level entry of
# ~/.jmo. JMo's own data goes. The security tools JMo installed stay:
# the programs, checkov's own environment, YARA-X's rules, osv-scanner's
# database and ZAP's home. Every other entry is left in place and named: the
# user's policies/ and adapters/, a history.db, and anything a later version
# adds until it is listed here.
_UNINSTALL_REMOVES = ("config.yml", "schedules.json", "cache", "tmp")
_UNINSTALL_KEEPS = ("bin", "tools", "yara-rules", "osv-db", "zap-home")


def _is_link(path: Path) -> bool:
    """A symbolic link or a Windows junction: removed as a link, never followed."""
    return path.is_symlink() or path.is_junction()


def _uninstall_entry_line(entry: Path) -> str:
    """One line of the uninstall listing: a folder by name, a file with its size.

    Never walks into a folder, and never follows a link.
    """
    if _is_link(entry):
        return f"  - {entry.name} (link)"
    if entry.is_dir():
        return f"  - {entry.name}/"
    return f"  - {entry.name} ({_format_size(entry.lstat().st_size)})"


def _remove_uninstall_entry(entry: Path) -> None:
    """Remove one top-level entry of ~/.jmo, a link as a link; raise if any stays."""
    if _is_link(entry) or not entry.is_dir():
        entry.unlink()
    else:
        remove_tree(entry, raise_on_error=True)


def _check_pip_package(package: str) -> bool:
    """Check if a pip package is installed."""
    import subprocess

    try:
        result = subprocess.run(
            python_command("-m", "pip", "show", package),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        return result.returncode == 0
    except Exception:
        return False


def _get_installed_tools() -> list[tuple[str, str]]:
    """
    Get list of installed JMo-managed tools.

    Returns:
        List of (tool_name, install_method) tuples
    """
    from scripts.cli.tool_manager import ToolManager

    tools = []
    try:
        manager = ToolManager()
        # Check all tools in registry
        all_statuses = manager.check_all_tools()
    except FileNotFoundError:
        return []

    for name, status in all_statuses.items():
        if status.installed:
            # Determine install method
            tool_info = manager.registry.get_tool(name)
            if tool_info:
                if tool_info.pypi_package:
                    tools.append((name, "pip"))
                else:
                    tools.append((name, "binary"))

    return tools


def _uninstall_tools(tools: list[tuple[str, str]], errors: list[str]) -> None:
    """Clean up JMo-managed tool binaries and report pip-installed tools."""
    pip_tools = [name for name, method in tools if method == "pip"]

    if pip_tools:
        print(
            "  Pip-installed packages in your Python environment are left in place "
            "for manual removal (run `pip uninstall <package>` for any you installed "
            "there; isolated virtual environments under ~/.jmo/tools/ are removed "
            "with ~/.jmo)."
        )

    # Binary tools - remove from ~/.jmo/bin
    jmo_bin = Path.home() / ".jmo" / "bin"
    if jmo_bin.exists():
        try:
            print("  Removing ~/.jmo/bin/...")
            import shutil

            shutil.rmtree(jmo_bin)
            print(colorize("    done", "green"))
        except Exception as e:
            print(colorize(f"    failed: {e}", "red"))
            errors.append(f"binary removal: {e}")


def _format_size(size_bytes: int) -> str:
    """Format size in human-readable form."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
    else:
        return f"{size_bytes / (1024 * 1024 * 1024):.1f} GB"


def cmd_tools_clean(args: argparse.Namespace) -> int:
    """
    Clean isolated virtual environments (Phase 5).

    Removes the isolated venvs of the Python tools (checkov).
    Useful when you need to fix a corrupted installation or reclaim disk space.

    Usage:
        jmo tools clean           # Show what would be removed (dry run)
        jmo tools clean --force   # Actually remove the isolated venvs

    Returns:
        0 on success, 1 if errors occurred
    """
    force = getattr(args, "force", False)

    print("\n" + "=" * 60)
    print("  JMo Security - Isolated Venv Cleanup")
    print("=" * 60)

    # Get list of venvs to clean
    if force:
        print(colorize("\nRemoving isolated virtual environments...", "yellow"))
        removed = clean_isolated_venvs(dry_run=False)
    else:
        print("\nDry run - showing what would be removed:")
        removed = clean_isolated_venvs(dry_run=True)

    if not removed:
        print(colorize("\nNo isolated venvs found.", "cyan"))
        print("Location: ~/.jmo/tools/venvs/")
        return 0

    print(f"\n{len(removed)} isolated venv(s):")
    for path in removed:
        if force:
            print(f"  {colorize('[REMOVED]', 'green')} {path}")
        else:
            print(f"  {colorize('[would remove]', 'cyan')} {path}")

    print()
    if force:
        print(colorize(f"Cleaned {len(removed)} isolated venv(s).", "green"))
        print("\nTo reinstall tools in isolated venvs, run:")
        print("  jmo tools install checkov")
    else:
        print("To actually remove these, run:")
        print(colorize("  jmo tools clean --force", "cyan"))

    print("=" * 60)
    return 0
