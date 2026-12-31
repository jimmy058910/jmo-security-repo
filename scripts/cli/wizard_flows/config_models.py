"""
Configuration models for the wizard.

Contains dataclasses for:
- TargetConfig: Target-specific configuration for a single scan target
- WizardConfig: Full configuration collected by the wizard

These models are pure data containers with no dependencies on UI or scan logic,
making them safe to import anywhere without circular dependency risks.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scripts.core.history_db import DEFAULT_DB_PATH

# The timeout a scan uses when neither the wizard nor jmo.yml sets one: the
# same value as the shipped jmo.yml's top level and `jmo scan`'s own fallback.
DEFAULT_TIMEOUT = 600


def scan_defaults(config_path: str = "jmo.yml") -> tuple[int | str, int]:
    """Threads and per-tool timeout a scan gets when the wizard sets neither.

    Read from the top level of jmo.yml (what `jmo scan` itself falls back to).
    Threads is jmo.yml's number, else "auto": with `threads: auto`, or none,
    the scan sizes its pool from the CPU count. This read 4 for both, which
    the wizard then showed and, kept at its prompt, passed as `--threads 4`.

    Args:
        config_path: jmo.yml to read; a missing file means the defaults.

    Returns:
        (threads or "auto", timeout_seconds)
    """
    from scripts.core.config import load_config

    cfg = load_config(config_path)
    threads: int | str = cfg.threads if isinstance(cfg.threads, int) else "auto"
    timeout = cfg.timeout or DEFAULT_TIMEOUT
    return threads, timeout


class TargetConfig:
    """Target-specific configuration for a single scan target."""

    def __init__(self) -> None:
        self.type: str = "repo"  # repo, image, iac, url, gitlab, k8s

        # Repository targets (existing)
        self.repo_mode: str = ""  # repo, repos-dir, targets, tsv
        self.repo_path: str = ""
        self.tsv_path: str = ""
        self.tsv_dest: str = "repos-tsv"

        # Container image targets (v0.6.0+)
        self.image_name: str = ""
        self.images_file: str = ""

        # IaC targets (v0.6.0+)
        self.iac_type: str = ""  # terraform, cloudformation, k8s-manifest
        self.iac_path: str = ""

        # Web URL targets (v0.6.0+)
        self.url: str = ""
        self.urls_file: str = ""
        self.api_spec: str = ""

        # GitLab targets (v0.6.0+)
        self.gitlab_url: str = "https://gitlab.com"
        self.gitlab_token: str = ""  # Prefer GITLAB_TOKEN env var
        self.gitlab_repo: str = ""  # group/repo format

        # Kubernetes targets (v0.6.0+)
        self.k8s_context: str = ""
        self.k8s_namespace: str = ""
        self.k8s_all_namespaces: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "type": self.type,
            "repo_mode": self.repo_mode,
            "repo_path": self.repo_path,
            "tsv_path": self.tsv_path,
            "tsv_dest": self.tsv_dest,
            "image_name": self.image_name,
            "images_file": self.images_file,
            "iac_type": self.iac_type,
            "iac_path": self.iac_path,
            "url": self.url,
            "urls_file": self.urls_file,
            "api_spec": self.api_spec,
            "gitlab_url": self.gitlab_url,
            "gitlab_token": "***" if self.gitlab_token else "",  # Redact token
            "gitlab_repo": self.gitlab_repo,
            "k8s_context": self.k8s_context,
            "k8s_namespace": self.k8s_namespace,
            "k8s_all_namespaces": self.k8s_all_namespaces,
        }


class WizardConfig:
    """Configuration collected by the wizard.

    Attributes:
        use_docker: Whether to use Docker execution mode
        target: Target-specific configuration
        results_dir: Directory for scan results
        threads: Number of parallel threads (None = jmo.yml / scan default)
        timeout: Per-tool timeout in seconds (None = jmo.yml / scan default)
        fail_on: Severity threshold for CI failures (empty = don't fail)
        allow_missing_tools: Whether to continue if some tools are missing
        human_logs: Whether to use human-readable log format
        analyze_trends: Enable trend analysis (v1.0.0+)
        export_trends_html: Export trends as HTML dashboard
        export_trends_json: Export trends as JSON
        policies_enabled: Whether OPA policy evaluation is enabled
        policies: The `--policy` names, kept when policy evaluation is
            enabled. A native command carries them, and a GitHub Actions
            workflow in both modes; a `docker run` command does not
        skip_policies: `--skip-policies` was given. Read by a Docker-mode
            command only, which then passes no policy setting
        _custom_db_path: Custom database path (internal, set via set_db_path)
    """

    # Class-level custom db_path (replaces module-level global)
    _custom_db_path: str | None = None

    def __init__(self) -> None:
        self.use_docker: bool = False
        self.target: TargetConfig = TargetConfig()
        self.results_dir: str = "results"
        self.threads: int | None = None
        self.timeout: int | None = None
        self.fail_on: str = ""
        self.allow_missing_tools: bool = True
        self.human_logs: bool = True
        # Trend analysis flags (v1.0.0+)
        self.analyze_trends: bool = False
        self.export_trends_html: bool = False
        self.export_trends_json: bool = False
        # Policy evaluation flag (set by OPA pre-flight check)
        self.policies_enabled: bool = False
        self.policies: list[str] = []
        self.skip_policies: bool = False

    @classmethod
    def set_db_path(cls, path: str | None) -> None:
        """Set custom database path.

        Args:
            path: Custom path to history database, or None to use default
        """
        cls._custom_db_path = path

    @classmethod
    def get_db_path(cls) -> Path:
        """Get the history database path, respecting a custom --history-db.

        The default is the scan's: `.jmo/history.db` in the working directory.
        It was `~/.jmo/history.db`, so the wizard read a database its own scans
        never wrote unless it ran from the home directory (#1484).

        Returns:
            Path to SQLite history database
        """
        if cls._custom_db_path:
            return Path(cls._custom_db_path).expanduser().resolve()
        return DEFAULT_DB_PATH

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "use_docker": self.use_docker,
            "target": self.target.to_dict(),
            "results_dir": self.results_dir,
            "threads": self.threads,
            "timeout": self.timeout,
            "fail_on": self.fail_on,
            "allow_missing_tools": self.allow_missing_tools,
            "human_logs": self.human_logs,
            "analyze_trends": self.analyze_trends,
            "export_trends_html": self.export_trends_html,
            "export_trends_json": self.export_trends_json,
            "policies_enabled": self.policies_enabled,
        }
