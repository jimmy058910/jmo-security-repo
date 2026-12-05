#!/usr/bin/env python3
"""
Policy-as-Code CLI commands for JMo Security.

Provides jmo policy * commands for managing OPA policies:
- jmo policy list - List all available policies
- jmo policy validate <policy> - Validate policy syntax
- jmo policy test <policy> - Test policy with findings
- jmo policy show <policy> - Display policy metadata
- jmo policy install <policy> - Install policy to user directory

Author: JMo Security
License: MIT
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

from scripts.core.exceptions import (
    OPANotFoundException,
    PolicyUnreadableException,
)
from scripts.core.policy_engine import (
    PolicyEngine,
    UserPolicies,
    builtin_policies_dir,
    user_policies_dir,
)
from scripts.core.reporters.compliance_reporter import FRAMEWORK_TAGS_NOTICE

# This module used to define its own _safe_print, deciding from the encoding's
# NAME whether output was safe. cp437 and cp850 - the OEM codepages a real
# Windows console uses - are not on any such list, so the substitution never ran
# there and the fallback table was lost exactly where it was meant to help.
# The canonical helper probes the payload against the stream's real codec
# instead. Importing under the old private name keeps the five call sites below
# unchanged.
from scripts.core.unicode_utils import safe_print as _safe_print

logger = logging.getLogger(__name__)


def _hint(message: str) -> None:
    """Print a recovery hint the user will actually see.

    These hints used to go out at `logger.info`. `jmo policy` declares no
    `--log-level` flag, so `configure_scan_logging` reads `args.log_level` as
    absent and pins the `scripts` logger to WARNING -- which discards INFO
    records at the source, for every `scripts.*` child, at every flag setting.
    Six `logger.info` calls in this module were therefore unreachable, including
    all four "Available policies" lines. Measured: `jmo policy validate
    zero-secret` printed "Policy not found: zero-secret" and nothing else, so
    the one thing that would have shown the user the missing "s" never rendered.

    stderr, because stdout is reserved for programmatic output.
    """
    print(message, file=sys.stderr)


def _report_policy_not_found(policy_name: str, available: list[str]) -> int:
    """Report an unknown policy name together with the names that would work.

    Returns the exit code to use: **2**, a usage error. Naming a policy that
    does not exist means nothing was evaluated, and that must be
    distinguishable from a policy that ran and failed. Both used to return 1
    (#925), so a CI script could not tell a blocked release from a typo -- and
    the typo is the dangerous one, because it looks like a working gate.
    """
    logger.error(f"Policy not found: {policy_name}")
    if available:
        _hint(f"Available policies: {', '.join(available)}")
    return 2


def get_builtin_policies_dir() -> Path:
    """Get builtin policies directory (one resolver for checkout and wheel)."""
    return builtin_policies_dir()


def get_user_policies_dir() -> Path:
    """Get user policies directory."""
    return user_policies_dir()


def discover_policies() -> dict[str, Path]:
    """Discover all available policies (builtin + user).

    For the names on offer. Which file a name means is `_find_policy`'s to
    say: this leaves out a user directory that cannot be listed.

    Returns:
        Dict mapping policy name to policy path
    """
    policies = {}

    # Builtin policies
    builtin_dir = get_builtin_policies_dir()
    if builtin_dir.exists():
        for policy_file in builtin_dir.glob("*.rego"):
            policies[policy_file.stem] = policy_file

    # User policies (override builtin with same name)
    policies.update(UserPolicies(get_user_policies_dir()).files)

    return policies


def _find_policy(policy_name: str) -> Path | int:
    """The file this policy name means, or the exit code to return without one.

    That code is **2** for a user policy that cannot be read, as for an unknown
    name: nothing was checked (decided 2026-11-18). The built-in policy of the
    same name does not stand in for it.
    """
    try:
        user_policy = UserPolicies(get_user_policies_dir()).find(policy_name)
    except PolicyUnreadableException as e:
        logger.error(f"Policy '{policy_name}' could not be used: {e}")
        return 2
    if user_policy is not None:
        return user_policy

    policies = discover_policies()
    if policy_name not in policies:
        return _report_policy_not_found(policy_name, sorted(policies))
    return policies[policy_name]


def cmd_policy_list(args: argparse.Namespace) -> int:
    """List all available policies.

    Args:
        args: Parsed command-line arguments

    Returns:
        Exit code (0 = success, 1 = error)
    """
    builtin_dir = get_builtin_policies_dir()
    user_dir = get_user_policies_dir()

    # Before OPA is looked for: it may be in the same unreadable ~/.jmo, and
    # its error then stands for this one.
    found = UserPolicies(user_dir)
    exit_code = 0
    if found.unlisted:
        # What follows is then not the whole answer: any built-in policy it
        # lists may be overridden.
        logger.error(f"User policies could not be listed: {found.unlisted}")
        exit_code = 1

    engine = PolicyEngine()

    # Discover builtin policies
    builtin_policies = []
    if builtin_dir.exists():
        for policy_file in sorted(builtin_dir.glob("*.rego")):
            metadata = engine.get_metadata(policy_file)
            builtin_policies.append(
                {
                    "name": policy_file.stem,
                    "path": policy_file,
                    "metadata": metadata,
                    "source": "builtin",
                }
            )

    # Discover user policies
    user_policies = []
    for policy_file in sorted(found.files.values()):
        metadata = engine.get_metadata(policy_file)
        user_policies.append(
            {
                "name": policy_file.stem,
                "path": policy_file,
                "metadata": metadata,
                "source": "user",
            }
        )

    # Display results
    if not builtin_policies and not user_policies:
        print("No policies found.")
        print(f"\nBuiltin directory: {builtin_dir}")
        print(f"User directory: {user_dir}")
        return exit_code

    # Builtin policies
    if builtin_policies:
        print(f"Built-in Policies ({len(builtin_policies)}):")
        print("=" * 80)
        for policy_obj in builtin_policies:
            policy = cast(dict[str, Any], policy_obj)
            meta = cast(dict[str, Any], policy["metadata"])
            policy_name = str(policy["name"])
            version = meta.get("version", "unknown")
            desc = meta.get("description", "No description")
            print(f"  {policy_name:25s} v{version:10s} {desc}")
        print()

    # User policies
    if user_policies:
        print(f"User Policies ({len(user_policies)}):")
        print("=" * 80)
        for policy_obj in user_policies:
            policy = cast(dict[str, Any], policy_obj)
            meta = cast(dict[str, Any], policy["metadata"])
            policy_name = str(policy["name"])
            version = meta.get("version", "unknown")
            desc = meta.get("description", "No description")
            print(f"  {policy_name:25s} v{version:10s} {desc}")
        print()

    # Count addressable policies, not files. `discover_policies()` resolves a
    # user copy over the builtin of the same name, so a shadowed pair is ONE
    # policy: after `jmo policy install zero-secrets` this line said "Total: 6
    # policies" while only 5 names could be passed to validate / test / show.
    builtin_names = {str(cast(dict[str, Any], p)["name"]) for p in builtin_policies}
    user_names = {str(cast(dict[str, Any], p)["name"]) for p in user_policies}
    shadowed = sorted(builtin_names & user_names)

    total = f"Total: {len(builtin_names | user_names)} policies"
    if shadowed:
        total += f" ({len(shadowed)} builtin overridden: {', '.join(shadowed)})"
    print(total)
    print(f"\n{FRAMEWORK_TAGS_NOTICE}")
    return exit_code


def cmd_policy_validate(args: argparse.Namespace) -> int:
    """Validate policy syntax.

    Args:
        args: Parsed command-line arguments (requires args.policy)

    Returns:
        Exit code (0 = valid, 1 = invalid, 2 = it could not be checked)
    """
    policy_name = args.policy

    # Find policy
    policy_path = _find_policy(policy_name)
    if isinstance(policy_path, int):
        return policy_path

    # Validate
    engine = PolicyEngine()
    try:
        is_valid, error = engine.validate_policy(policy_path)
    except OSError as e:
        # Nothing was checked, so this says nothing about the policy.
        logger.error(f"Policy '{policy_name}' could not be checked: {e}")
        return 2
    except subprocess.TimeoutExpired as e:
        # Nor here: OPA gave no answer, so the policy is neither valid nor not.
        logger.error(
            f"Policy '{policy_name}' could not be checked: "
            f"OPA timed out after {e.timeout:g} seconds"
        )
        return 2

    if is_valid:
        _safe_print(f"✅ Policy '{policy_name}' is valid")
        print(f"   Path: {policy_path}")
        return 0
    else:
        _safe_print(f"❌ Policy '{policy_name}' is invalid")
        print(f"   Path: {policy_path}")
        print(f"\nError:\n{error}")
        return 1


def cmd_policy_test(args: argparse.Namespace) -> int:
    """Test policy with findings file.

    Args:
        args: Parsed command-line arguments (requires args.policy, args.findings_file)

    Returns:
        Exit code (0 = passed, 1 = policy failed or runtime error,
        2 = usage error, a user policy that cannot be read, or OPA timed
        out on the policy). See "Exit Codes" in docs/CLI_REFERENCE.md.
    """
    policy_name = args.policy
    findings_file = Path(args.findings_file)

    # Validate findings file. A path that does not exist is a usage error: no
    # policy was evaluated, so this must not look like a failing gate (#925).
    if not findings_file.exists():
        logger.error(f"Findings file not found: {findings_file}")
        return 2

    # Find policy
    policy_path = _find_policy(policy_name)
    if isinstance(policy_path, int):
        return policy_path

    # Test policy
    engine = PolicyEngine()

    try:
        result = engine.test_policy(policy_path, findings_file)

        # Display results
        print(f"Policy Test: {policy_name}")
        print("=" * 80)
        print(f"Policy: {policy_path}")
        print(f"Findings: {findings_file}")
        print()

        if result.passed:
            _safe_print("✅ PASSED")
        else:
            _safe_print("❌ FAILED")

        print()
        # `message` and the warnings below are authored inside the .rego
        # policy and carry emoji. They used to go through bare print(), so
        # on a Windows console they degraded to a bare "?" two lines under a
        # correctly rendered "[OK]" from the _safe_print call above.
        _safe_print(f"Message: {result.message}")
        print(f"Violations: {result.violation_count}")
        print(f"Warnings: {len(result.warnings)}")

        if result.violations:
            print("\nViolations:")
            for i, violation in enumerate(result.violations, 1):
                # json.dumps defaults to ensure_ascii=True, so this is
                # already pure ASCII and must not be substituted into.
                print(f"  {i}. {json.dumps(violation, indent=4)}")

        if result.warnings:
            print("\nWarnings:")
            for warning in result.warnings:
                _safe_print(f"  - {warning}")

        return 0 if result.passed else 1

    except subprocess.TimeoutExpired as e:
        # The policy was not evaluated, and 1 would say that it failed.
        logger.error(
            f"Policy '{policy_name}' could not be evaluated: "
            f"OPA timed out after {e.timeout:g} seconds"
        )
        return 2
    except Exception as e:
        logger.error(f"Policy test failed: {e}")
        return 1


def cmd_policy_show(args: argparse.Namespace) -> int:
    """Display policy metadata.

    Args:
        args: Parsed command-line arguments (requires args.policy)

    Returns:
        Exit code (0 = success, 1 = error)
    """
    policy_name = args.policy

    # Find policy
    policy_path = _find_policy(policy_name)
    if isinstance(policy_path, int):
        return policy_path

    # Get metadata
    engine = PolicyEngine()
    metadata = engine.get_metadata(policy_path)

    # Display
    print(f"Policy: {policy_name}")
    print("=" * 80)
    print(f"Path: {policy_path}")
    print(
        f"Source: {'builtin' if get_builtin_policies_dir() in policy_path.parents else 'user'}"
    )
    print()

    if metadata:
        print("Metadata:")
        for key, value in sorted(metadata.items()):
            if isinstance(value, list):
                print(f"  {key}: {', '.join(value)}")
            else:
                print(f"  {key}: {value}")
    else:
        print("No metadata found in policy")
    print(f"\n{FRAMEWORK_TAGS_NOTICE}")

    # Show first 20 lines of policy
    print("\nPolicy Content (first 20 lines):")
    print("-" * 80)
    lines = policy_path.read_text(encoding="utf-8").split("\n")
    for line in lines[:20]:
        print(line)
    if len(lines) > 20:
        print(f"... ({len(lines) - 20} more lines)")

    return 0


def cmd_policy_install(args: argparse.Namespace) -> int:
    """Install policy to user directory.

    Args:
        args: Parsed command-line arguments (requires args.policy)

    Returns:
        Exit code (0 = success, 1 = error)
    """
    policy_name = args.policy

    # Find builtin policy
    builtin_dir = get_builtin_policies_dir()
    policy_path = builtin_dir / f"{policy_name}.rego"

    if not policy_path.exists():
        logger.error(f"Builtin policy not found: {policy_name}")

        # List available builtin policies
        available = (
            [p.stem for p in builtin_dir.glob("*.rego")] if builtin_dir.exists() else []
        )
        if available:
            _hint(f"Available builtin policies: {', '.join(sorted(available))}")

        # Usage error: nothing was installed because the name does not exist.
        return 2

    # Create user directory if needed
    user_dir = get_user_policies_dir()
    user_dir.mkdir(parents=True, exist_ok=True)

    # Check if already installed
    user_policy_path = user_dir / f"{policy_name}.rego"
    # `lexists`: `exists()` is False for a link to nowhere, and the copy below
    # then wrote the built-in policy through it without --force.
    if os.path.lexists(user_policy_path):
        if not args.force:
            logger.warning(
                f"Policy '{policy_name}' already installed at: {user_policy_path}"
            )
            _hint("Use --force to overwrite.")
            return 1
        logger.warning(f"Overwriting existing policy: {user_policy_path}")

    # Copy policy
    shutil.copy2(policy_path, user_policy_path)

    _safe_print(f"✅ Installed policy '{policy_name}' to: {user_policy_path}")
    print("\nYou can now customize the policy and use it with:")
    print(f"  jmo report --policy {policy_name}")

    return 0


def cmd_policy(args: argparse.Namespace) -> int:
    """Main entry point for jmo policy commands.

    Args:
        args: Parsed command-line arguments

    Returns:
        Exit code from subcommand
    """
    try:
        # Dispatch to subcommand
        if args.policy_command == "list":
            return cmd_policy_list(args)
        elif args.policy_command == "validate":
            return cmd_policy_validate(args)
        elif args.policy_command == "test":
            return cmd_policy_test(args)
        elif args.policy_command == "show":
            return cmd_policy_show(args)
        elif args.policy_command == "install":
            return cmd_policy_install(args)
        else:
            logger.error(f"Unknown policy command: {args.policy_command}")
            return 2
    except OPANotFoundException as exc:
        # Four of the five subcommands build a PolicyEngine, whose constructor
        # calls _verify_opa_available() and raises this. Nothing caught it and
        # main() has no top-level handler, so the exception reached Python's
        # default excepthook: `jmo policy list` answered a first-run condition
        # -- a machine where opa is not installed yet --
        # with an 18-line traceback whose last line was the friendly
        # INSTALL_INSTRUCTIONS the exception class exists to carry.
        #
        # `jmo report --policy` already degraded gracefully here
        # (policy_reporter logs "Policy evaluation skipped: ..." at WARN), so
        # this only brings the `policy` command into line with the rest of the
        # CLI. `install` is a file copy and never reaches the engine.
        logger.error(str(exc))
        return 1
