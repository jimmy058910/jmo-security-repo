"""Command building utilities for wizard workflows."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from scripts.cli.wizard_flows.config_models import WizardConfig
from scripts.cli.wizard_generators import JMO_DOCKER_IMAGE_FULL

# Where a Docker-mode scan sees the wizard's history database directory.
DOCKER_HISTORY_DIR = "/history"

# The policy settings that docs/POLICY_AS_CODE.md documents as variables.
POLICY_ENV_VARS = (
    "JMO_POLICY_ENABLED",
    "JMO_POLICY_AUTO_EVALUATE",
    "JMO_POLICY_DEFAULT_POLICIES",
    "JMO_POLICY_FAIL_ON_VIOLATION",
)

if TYPE_CHECKING:
    from scripts.cli.wizard import TargetConfig


def build_repo_args(target: TargetConfig, use_docker: bool = False) -> list[str]:
    """Build command arguments for repository targets."""
    args = []

    if use_docker:
        # Docker mode: the container sees only its mounts, so the target is
        # always /scan, and repo_mode decides what the scan makes of it. This
        # ignored repo_mode and passed --repos-dir for every mode: a single
        # repository was scanned as a directory of repositories (each
        # subdirectory, never its own root files), and a targets file was
        # mounted where a directory belongs.
        if target.repo_mode == "targets":
            raise ValueError(
                "Docker mode cannot scan a targets file: it lists paths on this "
                "machine, which the container cannot see. Use repos-dir on the "
                "directory that holds the repositories, or run natively."
            )
        if target.repo_mode == "tsv":
            # The TSV read-only; the clones in the destination the wizard asked
            # for, so they persist and a second run fast-forwards them. Not
            # under /results, which a CI job uploads whole.
            tsv_abs = str(Path(target.tsv_path).resolve())
            dest_abs = str(Path(target.tsv_dest).resolve())
            return [
                "-v",
                f"{tsv_abs}:/repos.tsv:ro",
                "-v",
                f"{dest_abs}:/repos-tsv",
                "--tsv",
                "/repos.tsv",
                "--dest",
                "/repos-tsv",
            ]
        if target.repo_path and target.repo_mode in ("repo", "repos-dir"):
            repo_abs = str(Path(target.repo_path).resolve())
            flag = "--repo" if target.repo_mode == "repo" else "--repos-dir"
            return ["-v", f"{repo_abs}:/scan", flag, "/scan"]
    else:
        # Native mode: normalize backslashes for cross-platform script compatibility
        if target.repo_mode == "repo":
            args.extend(["--repo", target.repo_path.replace("\\", "/")])
        elif target.repo_mode == "repos-dir":
            args.extend(["--repos-dir", target.repo_path.replace("\\", "/")])
        elif target.repo_mode == "targets":
            args.extend(["--targets", target.repo_path.replace("\\", "/")])
        elif target.repo_mode == "tsv":
            # `jmo scan --tsv` has no default destination, so always name one.
            args.extend(
                [
                    "--tsv",
                    target.tsv_path.replace("\\", "/"),
                    "--dest",
                    target.tsv_dest.replace("\\", "/"),
                ]
            )

    return args


def build_image_args(target: TargetConfig, use_docker: bool = False) -> list[str]:
    """Build command arguments for container image targets."""
    args = []

    if target.image_name:
        args.extend(["--image", target.image_name])
    elif target.images_file:
        if use_docker:
            # Mount images file for Docker
            file_abs = str(Path(target.images_file).resolve())
            args.extend(
                ["-v", f"{file_abs}:/images.txt", "--images-file", "/images.txt"]
            )
        else:
            args.extend(["--images-file", target.images_file])

    return args


def build_iac_args(target: TargetConfig, use_docker: bool = False) -> list[str]:
    """Build command arguments for IaC targets."""
    args = []

    if use_docker:
        # Mount IaC file for Docker
        if target.iac_path:
            iac_abs = str(Path(target.iac_path).resolve())
            args.extend(["-v", f"{iac_abs}:/scan/iac-file"])
            args.append(f"--{target.iac_type}")
            args.append("/scan/iac-file")
    else:
        args.append(f"--{target.iac_type}")
        args.append(target.iac_path)

    return args


def build_url_args(target: TargetConfig, use_docker: bool = False) -> list[str]:
    """Build command arguments for web URL targets."""
    args = []

    if target.api_spec and not target.url:
        # `jmo scan` exits 2 on it: zap attacks --url with the definition.
        raise ValueError("--api-spec needs --url: the API zap attacks with it")
    if target.url:
        args.extend(["--url", target.url])
        if target.api_spec:
            spec = target.api_spec
            if use_docker and not spec.startswith(("http://", "https://")):
                # The container sees only its mounts, so a file is mounted.
                spec_abs = Path(spec).resolve()
                inside = f"/api-spec{spec_abs.suffix}"
                args.extend(["-v", f"{spec_abs}:{inside}:ro"])
                spec = inside
            args.extend(["--api-spec", spec])
    elif target.urls_file:
        if use_docker:
            file_abs = str(Path(target.urls_file).resolve())
            args.extend(["-v", f"{file_abs}:/urls.txt", "--urls-file", "/urls.txt"])
        else:
            args.extend(["--urls-file", target.urls_file])

    return args


def build_gitlab_args(target: TargetConfig, use_docker: bool = False) -> list[str]:
    """Build command arguments for GitLab targets."""
    args = []

    if target.gitlab_url:
        args.extend(["--gitlab-url", target.gitlab_url])
    # No --gitlab-token: this command is printed and written into scripts. The
    # token reaches `jmo` as GITLAB_TOKEN in its environment (execute_scan;
    # Docker forwards it by name in build_command_parts).
    if target.gitlab_repo:
        args.extend(["--gitlab-repo", target.gitlab_repo])

    return args


def build_k8s_args(target: TargetConfig, use_docker: bool = False) -> list[str]:
    """Build command arguments for Kubernetes targets."""
    args = []

    if target.k8s_context:
        args.extend(["--k8s-context", target.k8s_context])
    if target.k8s_all_namespaces:
        args.append("--k8s-all-namespaces")
    elif target.k8s_namespace:
        args.extend(["--k8s-namespace", target.k8s_namespace])

    return args


def docker_output_dirs(config: WizardConfig) -> list[str]:
    """The host directories a Docker-mode scan writes through its mounts.

    Docker creates a missing bind-mount source owned by root, and the image
    runs as uid 1000, which cannot write it: the scan fails at its first write
    (measured, #1305). Whatever runs the command creates these first:
    `execute_scan`, and the script and Makefile the wizard emits (#1307).
    Resolved as `build_command_parts` mounts them.
    """
    if not config.use_docker:
        return []
    dirs = [str(Path(config.results_dir).resolve())]
    if config.target.type == "repo" and config.target.repo_mode == "tsv":
        dirs.append(str(Path(config.target.tsv_dest).resolve()))
    dirs.append(str(WizardConfig.get_db_path().resolve().parent))
    return dirs


def build_command_parts(config: WizardConfig) -> list[str]:
    """
    Build complete command parts from wizard configuration.

    Args:
        config: Wizard configuration

    Returns:
        List of command components for execution
    """
    # A severity threshold makes it `jmo ci` (scan, report, then exit on the
    # threshold): `jmo scan` defines no --fail-on, and argparse resolved
    # `--fail-on HIGH` as the prefix of --fail-on-store-error, leaving HIGH as
    # an unrecognised argument, so every wizard run with a threshold exited 2.
    # `jmo scan` defines no --policy either, so a policy makes it `jmo ci` too.
    # Native only: the container does not mount ~/.jmo/policies, so a name
    # there could find the built-in policy that the user's own one replaces.
    # So can a name in JMO_POLICY_DEFAULT_POLICIES, which a Docker command
    # passes on below: accepted there, because #1776 asks for the variables.
    policies = [] if config.use_docker else list(config.policies)
    subcommand = "ci" if config.fail_on or policies else "scan"

    if config.use_docker:
        # Docker command base
        cmd_parts = ["docker", "run", "--rm"]

        # Add volume mounts (collected from target-specific builders)
        target_args = _get_target_args_with_volumes(config.target, use_docker=True)
        volume_mounts = [
            arg
            for i, arg in enumerate(target_args)
            if arg == "-v" or (i > 0 and target_args[i - 1] == "-v")
        ]
        cmd_parts.extend(volume_mounts)

        # Results mount (convert to absolute path)
        results_abs = str(Path(config.results_dir).resolve())
        cmd_parts.extend(["-v", f"{results_abs}:/results"])

        # The history persists through a mount of the wizard's own database
        # directory: inside a `--rm` container it was lost (#1484).
        history = WizardConfig.get_db_path().resolve()
        cmd_parts.extend(["-v", f"{history.parent}:{DOCKER_HISTORY_DIR}"])

        # A bare `-e NAME` forwards the variable's value from the environment,
        # so the token never appears in the command.
        if config.target.type == "gitlab" and config.target.gitlab_token:
            cmd_parts.extend(["-e", "GITLAB_TOKEN"])

        # The policy settings a native scan reads from its environment reached
        # no Docker-mode scan (#1776). Each goes by name alone, set or not: the
        # script and the Makefile run later, with what is set where they run.
        # None with --skip-policies: the container then evaluates what the
        # jmo.yml in its working folder /scan sets (a repository target's
        # own, otherwise the image's), with JMo's built-in policies, and
        # nothing else, as before #1776.
        if not config.skip_policies:
            for name in POLICY_ENV_VARS:
                cmd_parts.extend(["-e", name])

        # The threshold a native scan merges findings at reached no Docker-mode
        # scan either (#2044). By name alone, set or not, as above; and with
        # --skip-policies too, since it is no policy setting.
        cmd_parts.extend(["-e", "JMO_DEDUP_THRESHOLD"])

        # Image and base command
        cmd_parts.append(JMO_DOCKER_IMAGE_FULL)
        cmd_parts.append(subcommand)

        # Add target flags (non-volume args)
        target_flags = [
            arg for arg in target_args if arg not in volume_mounts and arg != "-v"
        ]
        cmd_parts.extend(target_flags)

        cmd_parts.extend(["--results-dir", "/results"])
        cmd_parts.extend(["--history-db", f"{DOCKER_HISTORY_DIR}/{history.name}"])

    else:
        # Native command
        cmd_parts = ["jmo", subcommand]

        # Add target-specific flags
        cmd_parts.extend(_get_target_args_with_volumes(config.target, use_docker=False))

        # Results directory (normalize backslashes for script compatibility)
        if config.results_dir:
            cmd_parts.extend(["--results-dir", config.results_dir.replace("\\", "/")])

        # Where the wizard reads the history back (#1484). The default is the
        # scan's own, said outright so the two cannot drift apart again.
        cmd_parts.extend(
            ["--history-db", str(WizardConfig.get_db_path()).replace("\\", "/")]
        )

    # Advanced options, for both branches. They lived in the native branch
    # only, so Docker mode dropped the threshold, threads, timeout,
    # --allow-missing-tools and --human-logs without a word (#1277).
    if config.threads is not None:
        cmd_parts.extend(["--threads", str(config.threads)])
    if config.timeout is not None:
        cmd_parts.extend(["--timeout", str(config.timeout)])
    if config.fail_on:
        cmd_parts.extend(["--fail-on", config.fail_on.upper()])
    if config.allow_missing_tools:
        cmd_parts.append("--allow-missing-tools")
    if config.human_logs:
        cmd_parts.append("--human-logs")
    for name in policies:
        cmd_parts.extend(["--policy", name])

    return cmd_parts


def _get_target_args_with_volumes(target: TargetConfig, use_docker: bool) -> list[str]:
    """Get target-specific arguments including volume mounts for Docker."""
    if target.type == "repo":
        return build_repo_args(target, use_docker)
    elif target.type == "image":
        return build_image_args(target, use_docker)
    elif target.type == "iac":
        return build_iac_args(target, use_docker)
    elif target.type == "url":
        return build_url_args(target, use_docker)
    elif target.type == "gitlab":
        return build_gitlab_args(target, use_docker)
    elif target.type == "k8s":
        return build_k8s_args(target, use_docker)
    return []
