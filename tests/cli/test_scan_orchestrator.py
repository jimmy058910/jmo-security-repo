"""
Unit tests for scripts/cli/scan_orchestrator.py

Tests the ScanOrchestrator class extracted from cmd_scan() as part of PHASE 1 refactoring.
"""

import codecs
import json
import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli.scan_orchestrator import (
    ScanConfig,
    ScanOrchestrator,
    ScanTargets,
    _detect_msys_path_mangling,
    _is_terraform_state,
    identify_targets,
    repo_result_names,
)
from scripts.cli.scan_session import (
    ScanSession,
    found_image_id,
    load_session,
    save_session,
)
from scripts.core import tool_runner
from scripts.core.scan_timings import State, ToolRun
from tests.conftest import needs_permissions, path_mode, unix_only


class TestScanTargets:
    """Test ScanTargets dataclass"""

    def test_empty_targets(self):
        """Test creating empty ScanTargets"""
        targets = ScanTargets()

        assert len(targets.repos) == 0
        assert len(targets.images) == 0
        assert len(targets.iac_files) == 0
        assert len(targets.urls) == 0
        assert len(targets.gitlab_repos) == 0
        assert len(targets.k8s_resources) == 0
        assert targets.total_count() == 0
        assert targets.is_empty() is True

    def test_targets_with_repos(self):
        """Test ScanTargets with repositories"""
        targets = ScanTargets(repos=[Path("/repo1"), Path("/repo2"), Path("/repo3")])

        assert len(targets.repos) == 3
        assert targets.total_count() == 3
        assert targets.is_empty() is False

    def test_targets_with_multiple_types(self):
        """Test ScanTargets with multiple target types"""
        targets = ScanTargets(
            repos=[Path("/repo1")],
            images=["nginx:latest", "redis:alpine"],
            iac_files=[("terraform", Path("main.tf"))],
            urls=["https://example.com"],
            gitlab_repos=["group/project"],
            k8s_resources=["prod:default"],
        )

        assert targets.total_count() == 7
        assert targets.is_empty() is False

    def test_summary_string(self):
        """Test human-readable summary generation"""
        targets = ScanTargets(
            repos=[Path("/repo1"), Path("/repo2")],
            images=["nginx:latest"],
            urls=["https://example.com", "https://test.com"],
        )

        summary = targets.summary()

        assert "2 repos" in summary
        assert "1 images" in summary
        assert "2 URLs" in summary

    def test_to_dict_conversion(self, tmp_path):
        """Test converting targets to dictionary"""
        repo1 = tmp_path / "repo1"
        iac_file = tmp_path / "main.tf"

        targets = ScanTargets(
            repos=[repo1],
            images=["nginx:latest"],
            iac_files=[("terraform", iac_file)],
        )

        data = targets.to_dict()

        assert data["repos"] == [str(repo1)]
        assert data["images"] == ["nginx:latest"]
        assert data["iac_files"] == [("terraform", str(iac_file))]
        assert data["total_count"] == 3


class TestScanConfig:
    """Test ScanConfig dataclass"""

    def test_valid_config(self):
        """Test creating a valid ScanConfig"""
        config = ScanConfig(
            tools=["trufflehog", "semgrep", "trivy"],
            results_dir=Path("/tmp/results"),
            timeout=600,
            retries=1,
            max_workers=4,
        )

        assert config.tools == ["trufflehog", "semgrep", "trivy"]
        assert config.results_dir == Path("/tmp/results")
        assert config.timeout == 600
        assert config.retries == 1
        assert config.max_workers == 4

    def test_default_values(self):
        """Test default configuration values"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
        )

        assert config.timeout == 600  # Default
        assert config.retries == 0  # Default
        assert config.max_workers is None  # Default (auto)
        assert config.include_patterns == []  # Default
        assert config.exclude_patterns == []  # Default
        assert config.allow_missing_tools is False  # Default

    def test_empty_tools_raises_error(self):
        """Test that empty tools list raises ValueError"""
        with pytest.raises(ValueError, match="At least one tool must be specified"):
            ScanConfig(
                tools=[],
                results_dir=Path("/tmp/results"),
            )

    def test_negative_timeout_raises_error(self):
        """Test that negative timeout raises ValueError"""
        with pytest.raises(ValueError, match="Timeout must be positive"):
            ScanConfig(
                tools=["trufflehog"],
                results_dir=Path("/tmp/results"),
                timeout=-1,
            )

    def test_negative_retries_raises_error(self):
        """Test that negative retries raises ValueError"""
        with pytest.raises(ValueError, match="Retries must be non-negative"):
            ScanConfig(
                tools=["trufflehog"],
                results_dir=Path("/tmp/results"),
                retries=-1,
            )

    def test_invalid_max_workers_raises_error(self):
        """Test that max_workers < 1 raises ValueError"""
        with pytest.raises(ValueError, match="max_workers must be >= 1"):
            ScanConfig(
                tools=["trufflehog"],
                results_dir=Path("/tmp/results"),
                max_workers=0,
            )


class TestScanOrchestrator:
    """Test ScanOrchestrator class"""

    def test_orchestrator_initialization(self):
        """Test creating a ScanOrchestrator"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
        )

        orchestrator = ScanOrchestrator(config)

        assert orchestrator.config == config

    def test_discover_repos_single_repo(self, tmp_path):
        """Test discovering a single repository"""
        test_repo = tmp_path / "test-repo"
        test_repo.mkdir()

        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=tmp_path / "results",
        )
        orchestrator = ScanOrchestrator(config)

        # Mock args with single repo
        args = MagicMock()
        args.repo = str(test_repo)
        args.repos_dir = None
        args.targets = None

        repos = orchestrator._discover_repos(args)
        # Single repo should be the configured repo
        assert len(repos) == 1
        assert repos[0] == test_repo

    def test_discover_repos_directory(self, tmp_path):
        """Test discovering repos from a directory"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
        )
        orchestrator = ScanOrchestrator(config)

        # Create test repositories
        (tmp_path / "repo1").mkdir()
        (tmp_path / "repo2").mkdir()
        (tmp_path / "repo3").mkdir()

        # Mock args with repos-dir
        args = MagicMock()
        args.repo = None
        args.repos_dir = str(tmp_path)
        args.targets = None

        repos = orchestrator._discover_repos(args)

        assert len(repos) == 3
        repo_names = {r.name for r in repos}
        assert repo_names == {"repo1", "repo2", "repo3"}

    def test_discover_repos_from_targets_file(self, tmp_path):
        """Test discovering repos from a targets file"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
        )
        orchestrator = ScanOrchestrator(config)

        # Create test repos
        repo1 = tmp_path / "repo1"
        repo2 = tmp_path / "repo2"
        repo1.mkdir()
        repo2.mkdir()

        # Create targets file
        targets_file = tmp_path / "targets.txt"
        targets_file.write_text(
            f"{repo1}\n# Comment line\n{repo2}\n\n"  # Empty line
        )

        # Mock args with targets file
        args = MagicMock()
        args.repo = None
        args.repos_dir = None
        args.targets = str(targets_file)

        repos = orchestrator._discover_repos(args)

        assert len(repos) == 2
        assert repo1 in repos
        assert repo2 in repos

    def test_discover_images_single(self):
        """Test discovering a single container image"""
        config = ScanConfig(
            tools=["trivy"],
            results_dir=Path("/tmp/results"),
        )
        orchestrator = ScanOrchestrator(config)

        args = MagicMock()
        args.image = ["nginx:latest"]
        args.images_file = None

        images = orchestrator._discover_images(args)

        assert len(images) == 1
        assert images[0] == "nginx:latest"

    def test_discover_images_from_file(self, tmp_path):
        """Test discovering images from a file"""
        config = ScanConfig(
            tools=["trivy"],
            results_dir=Path("/tmp/results"),
        )
        orchestrator = ScanOrchestrator(config)

        # Create images file
        images_file = tmp_path / "images.txt"
        images_file.write_text("nginx:latest\n# Comment\nredis:alpine\npostgres:14\n")

        args = MagicMock()
        args.image = None
        args.images_file = str(images_file)

        images = orchestrator._discover_images(args)

        assert len(images) == 3
        assert "nginx:latest" in images
        assert "redis:alpine" in images
        assert "postgres:14" in images

    def test_discover_iac_files(self, tmp_path):
        """Test discovering IaC files"""
        config = ScanConfig(
            tools=["checkov"],
            results_dir=Path("/tmp/results"),
        )
        orchestrator = ScanOrchestrator(config)

        # Create IaC files
        tf_file = tmp_path / "main.tf"
        cf_file = tmp_path / "stack.yaml"
        k8s_file = tmp_path / "deployment.yaml"
        tf_file.touch()
        cf_file.touch()
        k8s_file.touch()

        args = MagicMock()
        args.terraform_state = str(tf_file)
        args.cloudformation = str(cf_file)
        args.k8s_manifest = str(k8s_file)

        iac_files = orchestrator._discover_iac_files(args)

        assert len(iac_files) == 3
        types = [t for t, _ in iac_files]
        assert "terraform" in types
        assert "cloudformation" in types
        assert "k8s" in types

    def test_discover_urls_single(self):
        """Test discovering a single URL"""
        config = ScanConfig(
            tools=["zap"],
            results_dir=Path("/tmp/results"),
        )
        orchestrator = ScanOrchestrator(config)

        args = MagicMock()
        args.url = ["https://example.com"]
        args.urls_file = None
        args.api_spec = None

        urls = orchestrator._discover_urls(args)

        assert len(urls) == 1
        assert urls[0] == "https://example.com"

    def test_discover_gitlab_repos(self):
        """Test discovering GitLab repositories"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
        )
        orchestrator = ScanOrchestrator(config)

        args = MagicMock()
        args.gitlab_repo = "mygroup/myproject"
        args.gitlab_url = "https://gitlab.com"
        args.gitlab_token = ""
        args.gitlab_group = None

        gitlab_repos = orchestrator._discover_gitlab_repos(args)

        assert len(gitlab_repos) == 1
        assert isinstance(gitlab_repos[0], dict)
        assert gitlab_repos[0]["full_path"] == "mygroup/myproject"
        assert gitlab_repos[0]["group"] == "mygroup"
        assert gitlab_repos[0]["repo"] == "myproject"
        assert gitlab_repos[0]["name"] == "mygroup_myproject"
        assert gitlab_repos[0]["url"] == "https://gitlab.com"

    def test_discover_k8s_resources(self):
        """Test discovering Kubernetes resources"""
        config = ScanConfig(
            tools=["trivy"],
            results_dir=Path("/tmp/results"),
        )
        orchestrator = ScanOrchestrator(config)

        args = MagicMock()
        args.k8s_context = "prod"
        args.k8s_namespace = "default"
        args.k8s_all_namespaces = False

        k8s_resources = orchestrator._discover_k8s_resources(args)

        assert len(k8s_resources) == 1
        assert isinstance(k8s_resources[0], dict)
        assert k8s_resources[0]["context"] == "prod"
        assert k8s_resources[0]["namespace"] == "default"
        assert k8s_resources[0]["name"] == "prod_default"

    def test_filter_repos_include_patterns(self, tmp_path):
        """Test filtering repos with include patterns"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
            include_patterns=["test-*", "demo-*"],
        )
        orchestrator = ScanOrchestrator(config)

        repos = [
            tmp_path / "test-repo1",
            tmp_path / "demo-repo2",
            tmp_path / "prod-repo3",
        ]

        filtered = orchestrator._filter_repos(repos)

        assert len(filtered) == 2
        names = {r.name for r in filtered}
        assert names == {"test-repo1", "demo-repo2"}

    def test_filter_repos_exclude_patterns(self, tmp_path):
        """Test filtering repos with exclude patterns"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
            exclude_patterns=["test-*"],
        )
        orchestrator = ScanOrchestrator(config)

        repos = [
            tmp_path / "test-repo1",
            tmp_path / "prod-repo2",
            tmp_path / "demo-repo3",
        ]

        filtered = orchestrator._filter_repos(repos)

        assert len(filtered) == 2
        names = {r.name for r in filtered}
        assert names == {"prod-repo2", "demo-repo3"}

    def test_setup_results_directories(self, tmp_path):
        """Test creating results directory structure"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=tmp_path,
        )
        orchestrator = ScanOrchestrator(config)

        targets = ScanTargets(
            repos=[Path("/repo1")],
            images=["nginx:latest"],
            iac_files=[("terraform", Path("main.tf"))],
        )

        orchestrator.setup_results_directories(targets)

        # Check that directories were created
        assert (tmp_path / "individual-repos").exists()
        assert (tmp_path / "individual-images").exists()
        assert (tmp_path / "individual-iac").exists()

        # These should NOT be created (no targets)
        assert not (tmp_path / "individual-web").exists()
        assert not (tmp_path / "individual-gitlab").exists()
        assert not (tmp_path / "individual-k8s").exists()

    def test_validate_targets_with_targets(self):
        """Test validating targets when targets exist"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
        )
        orchestrator = ScanOrchestrator(config)

        targets = ScanTargets(repos=[Path("/repo1")])

        assert orchestrator.validate_targets(targets) is True

    def test_validate_targets_empty(self):
        """Test validating targets when no targets exist"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
        )
        orchestrator = ScanOrchestrator(config)

        targets = ScanTargets()

        assert orchestrator.validate_targets(targets) is False

    def test_get_effective_max_workers_from_config(self):
        """Test getting max_workers from config"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
            max_workers=8,
        )
        orchestrator = ScanOrchestrator(config)

        assert orchestrator.get_effective_max_workers() == 8

    def test_get_effective_max_workers_default(self):
        """Test getting default max_workers"""
        config = ScanConfig(
            tools=["trufflehog"],
            results_dir=Path("/tmp/results"),
            max_workers=None,
        )
        orchestrator = ScanOrchestrator(config)

        workers = orchestrator.get_effective_max_workers()

        assert workers >= 1  # Should use default (4) or env var

    def test_get_summary(self, tmp_path):
        """Test generating orchestration summary"""
        config = ScanConfig(
            tools=["trufflehog", "semgrep"],
            results_dir=tmp_path,
            timeout=300,
            max_workers=4,
        )
        orchestrator = ScanOrchestrator(config)

        targets = ScanTargets(
            repos=[Path("/repo1"), Path("/repo2")],
            images=["nginx:latest"],
        )

        summary = orchestrator.get_summary(targets)

        assert summary["config"]["tools"] == ["trufflehog", "semgrep"]
        assert summary["config"]["timeout"] == 300
        assert summary["config"]["max_workers"] == 4
        assert summary["targets"]["total_count"] == 3
        assert summary["validation"]["has_targets"] is True

    def test_discover_targets_integration(self, tmp_path):
        """Test full target discovery integration"""
        config = ScanConfig(
            tools=["trufflehog", "semgrep"],
            results_dir=tmp_path,
        )
        orchestrator = ScanOrchestrator(config)

        # Create test repos
        (tmp_path / "repos" / "repo1").mkdir(parents=True)
        (tmp_path / "repos" / "repo2").mkdir(parents=True)

        # Mock args with multiple target types
        args = MagicMock()
        args.repo = None
        args.repos_dir = str(tmp_path / "repos")
        args.targets = None
        args.image = ["nginx:latest"]
        args.images_file = None
        args.terraform_state = None
        args.cloudformation = None
        args.k8s_manifest = None
        args.url = ["https://example.com"]
        args.urls_file = None
        args.api_spec = None
        args.gitlab_repo = None
        args.gitlab_group = None
        args.k8s_context = None

        targets = orchestrator.discover_targets(args)

        assert len(targets.repos) == 2
        assert len(targets.images) == 1
        assert len(targets.urls) == 1
        assert targets.total_count() == 4


class TestMsysPathDetection:
    """Test MSYS path mangling detection for Docker on Windows Git Bash."""

    def test_detects_program_files_git_path(self):
        """Should detect paths containing 'Program Files/Git' (MSYS telltale sign)."""
        # Standard Git for Windows installation path
        assert (
            _detect_msys_path_mangling("C:/Program Files/Git/scan/juice-shop") is True
        )
        assert (
            _detect_msys_path_mangling("C:\\Program Files\\Git\\scan\\juice-shop")
            is True
        )
        # Different drive letter
        assert _detect_msys_path_mangling("D:/Program Files/Git/usr/bin") is True

    def test_detects_windows_path_in_docker(self, monkeypatch):
        """Should detect Windows drive paths when DOCKER_CONTAINER=1."""
        monkeypatch.setenv("DOCKER_CONTAINER", "1")
        # The image is Linux: pinned, so the Windows shard tests the same thing.
        monkeypatch.setattr("scripts.cli.scan_orchestrator.sys.platform", "linux")

        # Any Windows path inside Docker container is likely MSYS-mangled
        assert _detect_msys_path_mangling("C:/Users/test/project") is True
        assert _detect_msys_path_mangling("D:\\Projects\\myrepo") is True

    def test_docker_variable_on_native_windows_flags_no_drive_path(self, monkeypatch):
        """On native Windows every path has a drive letter, so the variable alone
        must not make them all mangled (#1558): only the MSYS telltale does."""
        monkeypatch.setenv("DOCKER_CONTAINER", "1")
        monkeypatch.setattr("scripts.cli.scan_orchestrator.sys.platform", "win32")

        assert _detect_msys_path_mangling("C:/Users/test/project") is False
        assert _detect_msys_path_mangling("D:\\Projects\\myrepo") is False
        assert _detect_msys_path_mangling("C:/Program Files/Git/scan/x") is True

    def test_ignores_windows_path_outside_docker(self, monkeypatch):
        """Should NOT flag Windows paths when NOT in Docker (native Windows use)."""
        monkeypatch.delenv("DOCKER_CONTAINER", raising=False)

        # Normal Windows paths outside Docker are valid
        assert _detect_msys_path_mangling("C:/Users/test/project") is False
        assert _detect_msys_path_mangling("D:\\Projects\\myrepo") is False

    def test_ignores_normal_unix_paths(self):
        """Should NOT flag normal Unix paths."""
        assert _detect_msys_path_mangling("/scan/juice-shop") is False
        assert _detect_msys_path_mangling("/home/user/project") is False
        assert _detect_msys_path_mangling("./relative/path") is False

    def test_handles_empty_and_none(self):
        """Should handle empty and None paths gracefully."""
        assert _detect_msys_path_mangling("") is False
        assert _detect_msys_path_mangling(None) is False


class TestWarnMsysPathMangling:
    """Test MSYS path mangling warning output."""

    def test_warn_msys_path_mangling_output(self, capsys):
        """Test that warning function outputs correct message."""
        from scripts.cli.scan_orchestrator import _warn_msys_path_mangling

        _warn_msys_path_mangling("C:/Program Files/Git/scan/myrepo")

        captured = capsys.readouterr()
        # Warning goes to stderr
        assert "MSYS PATH CONVERSION DETECTED" in captured.err
        assert "MSYS_NO_PATHCONV=1" in captured.err
        assert "Git Bash" in captured.err

    def test_warn_truncates_long_paths(self, capsys):
        """Test that very long paths are truncated in warning."""
        from scripts.cli.scan_orchestrator import _warn_msys_path_mangling

        long_path = "C:/Program Files/Git/" + "a" * 100
        _warn_msys_path_mangling(long_path)

        captured = capsys.readouterr()
        # Path should be truncated to 50 chars
        assert "..." in captured.err


class TestDiscoverUrlsFromFile:
    """Test URL discovery from file."""

    def test_urls_from_file(self, tmp_path):
        """Test reading URLs from a file."""
        urls_file_path = tmp_path / "urls.txt"
        urls_file_path.write_text("https://example.com\nhttps://test.com\n")

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"])
        orchestrator = ScanOrchestrator(config)

        args = MagicMock()
        args.url = None
        args.urls_file = str(urls_file_path)
        args.api_spec = None

        urls = orchestrator._discover_urls(args)
        assert len(urls) == 2
        assert "https://example.com" in urls
        assert "https://test.com" in urls

    def test_urls_file_with_comments(self, tmp_path):
        """Test that comment lines are skipped."""
        urls_file_path = tmp_path / "urls.txt"
        urls_file_path.write_text(
            "# This is a comment\nhttps://example.com\n# Another comment\n"
        )

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"])
        orchestrator = ScanOrchestrator(config)

        args = MagicMock()
        args.url = None
        args.urls_file = str(urls_file_path)
        args.api_spec = None

        urls = orchestrator._discover_urls(args)
        assert len(urls) == 1
        assert "https://example.com" in urls

    def test_urls_file_with_empty_lines(self, tmp_path):
        """Test that empty lines are skipped."""
        urls_file_path = tmp_path / "urls.txt"
        urls_file_path.write_text("\n\nhttps://example.com\n\n")

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"])
        orchestrator = ScanOrchestrator(config)

        args = MagicMock()
        args.url = None
        args.urls_file = str(urls_file_path)
        args.api_spec = None

        urls = orchestrator._discover_urls(args)
        assert len(urls) == 1

    def test_urls_file_with_invalid_urls(self, tmp_path, caplog):
        """Test that invalid URLs are skipped with warning."""
        import logging

        urls_file_path = tmp_path / "urls.txt"
        urls_file_path.write_text("https://example.com\nnot-a-valid-url\n")

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"])
        orchestrator = ScanOrchestrator(config)

        args = MagicMock()
        args.url = None
        args.urls_file = str(urls_file_path)
        args.api_spec = None

        with caplog.at_level(logging.WARNING):
            urls = orchestrator._discover_urls(args)

        # Only valid URL should be returned
        assert len(urls) == 1
        assert "https://example.com" in urls


class TestGetEffectiveMaxWorkers:
    """Test max workers calculation."""

    def test_config_max_workers_takes_precedence(self, tmp_path):
        """Test that config max_workers is used when set."""
        config = ScanConfig(results_dir=tmp_path, tools=["trivy"], max_workers=8)
        orchestrator = ScanOrchestrator(config)

        assert orchestrator.get_effective_max_workers() == 8

    def test_env_var_used_when_no_config(self, tmp_path, monkeypatch):
        """Test JMO_THREADS environment variable."""
        monkeypatch.setenv("JMO_THREADS", "6")

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"], max_workers=None)
        orchestrator = ScanOrchestrator(config)

        assert orchestrator.get_effective_max_workers() == 6

    def test_env_var_invalid_uses_default(self, tmp_path, monkeypatch):
        """Test invalid JMO_THREADS falls back to default."""
        monkeypatch.setenv("JMO_THREADS", "invalid")

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"], max_workers=None)
        orchestrator = ScanOrchestrator(config)

        # Should fall back to default 4
        assert orchestrator.get_effective_max_workers() == 4

    def test_env_var_zero_becomes_one(self, tmp_path, monkeypatch):
        """Test that JMO_THREADS=0 becomes 1 (min)."""
        monkeypatch.setenv("JMO_THREADS", "0")

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"], max_workers=None)
        orchestrator = ScanOrchestrator(config)

        # Should be at least 1
        assert orchestrator.get_effective_max_workers() >= 1

    def test_default_when_no_config_or_env(self, tmp_path, monkeypatch):
        """Test default value when nothing is set."""
        monkeypatch.delenv("JMO_THREADS", raising=False)

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"], max_workers=None)
        orchestrator = ScanOrchestrator(config)

        # Default is 4
        assert orchestrator.get_effective_max_workers() == 4


class TestScanAll:
    """Test scan_all method for parallel scanning of multiple targets."""

    def test_scan_repos_parallel(self, tmp_path):
        """Test scanning multiple repos in parallel."""
        config = ScanConfig(results_dir=tmp_path, tools=["trivy"])
        orchestrator = ScanOrchestrator(config)

        repo1 = tmp_path / "repo1"
        repo1.mkdir()
        repo2 = tmp_path / "repo2"
        repo2.mkdir()

        targets = ScanTargets(repos=[repo1, repo2])

        # Mock the scan_repository function from scan_jobs module
        with patch("scripts.cli.scan_jobs.scan_repository") as mock_scan:
            mock_scan.return_value = ("repo1", {"trivy": {"status": "success"}})

            results = orchestrator.scan_all(targets, {})

        assert len(results) == 2

    def test_scan_images_parallel(self, tmp_path):
        """Test scanning multiple images in parallel."""
        config = ScanConfig(results_dir=tmp_path, tools=["trivy"])
        orchestrator = ScanOrchestrator(config)

        targets = ScanTargets(images=["nginx:latest", "redis:alpine"])

        with patch("scripts.cli.scan_jobs.scan_image") as mock_scan:
            mock_scan.return_value = ("nginx:latest", {"trivy": {"status": "success"}})

            results = orchestrator.scan_all(targets, {})

        assert len(results) == 2

    def test_scan_iac_parallel(self, tmp_path):
        """Test scanning IaC files in parallel."""
        config = ScanConfig(results_dir=tmp_path, tools=["checkov"])
        orchestrator = ScanOrchestrator(config)

        iac_file = tmp_path / "main.tf"
        iac_file.write_text("# terraform")

        targets = ScanTargets(iac_files=[("terraform", iac_file)])

        with patch("scripts.cli.scan_jobs.scan_iac_file") as mock_scan:
            mock_scan.return_value = ("main.tf", {"checkov": {"status": "success"}})

            results = orchestrator.scan_all(targets, {})

        assert len(results) == 1

    def test_scan_urls_parallel(self, tmp_path):
        """Test scanning URLs in parallel."""
        config = ScanConfig(results_dir=tmp_path, tools=["nikto"])
        orchestrator = ScanOrchestrator(config)

        targets = ScanTargets(urls=["https://example.com", "https://test.com"])

        with patch("scripts.cli.scan_jobs.scan_url") as mock_scan:
            mock_scan.return_value = ("example.com", {"nikto": {"status": "success"}})

            results = orchestrator.scan_all(targets, {})

        assert len(results) == 2

    def test_scan_gitlab_repos_parallel(self, tmp_path):
        """Test scanning GitLab repos in parallel."""
        config = ScanConfig(results_dir=tmp_path, tools=["gitleaks"])
        orchestrator = ScanOrchestrator(config)

        targets = ScanTargets(gitlab_repos=[{"group": "org", "name": "repo1"}])

        with patch("scripts.cli.scan_jobs.scan_gitlab_repo") as mock_scan:
            mock_scan.return_value = ("org_repo1", {"gitleaks": {"status": "success"}})

            results = orchestrator.scan_all(targets, {})

        assert len(results) == 1

    def test_scan_k8s_resources_parallel(self, tmp_path):
        """Test scanning K8s resources in parallel."""
        config = ScanConfig(results_dir=tmp_path, tools=["kubescape"])
        orchestrator = ScanOrchestrator(config)

        targets = ScanTargets(
            k8s_resources=[{"context": "prod", "namespace": "default"}]
        )

        with patch("scripts.cli.scan_jobs.scan_k8s_resource") as mock_scan:
            mock_scan.return_value = (
                "prod_default",
                {"kubescape": {"status": "success"}},
            )

            results = orchestrator.scan_all(targets, {})

        assert len(results) == 1

    def test_scan_handles_exception(self, tmp_path):
        """Test that exceptions from one target don't stop others."""
        config = ScanConfig(results_dir=tmp_path, tools=["trivy"])
        orchestrator = ScanOrchestrator(config)

        targets = ScanTargets(images=["nginx:latest", "redis:alpine"])

        with patch("scripts.cli.scan_jobs.scan_image") as mock_scan:
            # First call succeeds, second throws exception
            mock_scan.side_effect = [
                ("nginx:latest", {"trivy": {"status": "success"}}),
                Exception("Scan failed"),
            ]

            results = orchestrator.scan_all(targets, {})

        # Both should have results (second will be partial)
        assert len(results) == 2

    def test_scan_with_progress_callback(self, tmp_path):
        """Test progress callback is called."""
        config = ScanConfig(results_dir=tmp_path, tools=["trivy"])
        orchestrator = ScanOrchestrator(config)

        repo = tmp_path / "repo"
        repo.mkdir()
        targets = ScanTargets(repos=[repo])

        progress_calls = []

        def progress_callback(target_type, target_id, statuses, elapsed=0.0):
            progress_calls.append((target_type, target_id, statuses, elapsed))

        with patch("scripts.cli.scan_jobs.scan_repository") as mock_scan:
            mock_scan.return_value = ("repo", {"trivy": True})

            orchestrator.scan_all(targets, {}, progress_callback=progress_callback)

        assert len(progress_calls) == 1
        assert progress_calls[0][0] == "repo"
        # The status map has to arrive, because it is the only thing that can
        # distinguish a target that produced findings from one that produced
        # nothing. The callback was already being handed it and the two
        # implementations both declared the parameter `elapsed: float` (#809).
        assert progress_calls[0][2] == {"trivy": True}
        # And the duration has to be measured, not invented.
        assert isinstance(progress_calls[0][3], float)
        assert progress_calls[0][3] >= 0.0


class TestInvalidUrlWarning:
    """Test warning for invalid URLs in direct url argument."""

    def test_invalid_url_logs_warning(self, tmp_path, caplog):
        """Test that invalid URL argument logs warning."""
        import logging

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"])
        orchestrator = ScanOrchestrator(config)

        class Args:
            url = ["not-a-valid-url"]  # Single invalid URL
            urls_file = None
            api_spec = None

        with caplog.at_level(logging.WARNING):
            urls = orchestrator._discover_urls(Args())

        # No URLs should be returned
        assert len(urls) == 0
        # Warning should be logged
        assert "invalid url" in caplog.text.lower()

    def test_valid_url_no_warning(self, tmp_path, caplog):
        """Test that valid URL doesn't log warning."""
        import logging

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"])
        orchestrator = ScanOrchestrator(config)

        class Args:
            url = ["https://example.com"]  # Valid URL
            urls_file = None
            api_spec = None

        with caplog.at_level(logging.WARNING):
            urls = orchestrator._discover_urls(Args())

        # URL should be returned
        assert len(urls) == 1
        assert "https://example.com" in urls


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


class TestUnroutedToolsAreReported:
    """A requested tool that matches no target type in this scan must say so.

    `filter_tools_for_scan_type` is a bare list comprehension: it drops tools
    and returns, telling nobody. On a `deep` scan of a repository that silently
    removed `nuclei` (URL-only) and `lynis` (absent from TOOL_SCAN_TYPES["repo"]
    despite having a repository implementation), and neither appeared in any
    stream or artifact for the whole run - not in the scanner's `unresolved`,
    `not_implemented` or `idle` diagnostics, not in the progress display, and
    not in `.scan_metadata.json`.

    Being filtered is usually correct - nuclei genuinely cannot scan a
    repository - but "correctly skipped" and "silently vanished" have to look
    different to whoever reads the output, or every skip reads as a scan.
    """

    def _orchestrator(self, tmp_path, tools, explicit=True):
        cfg = ScanConfig(
            tools=tools,
            results_dir=tmp_path / "results",
            timeout=60,
            retries=0,
            explicit_tools=explicit,
        )
        return ScanOrchestrator(cfg)

    def test_url_only_tool_on_a_repo_scan_is_reported(self, tmp_path, caplog):
        """A named tool. (lynis, the other case this covered, left in v2.0.0 and
        is now refused at parse time: #1279.)"""
        import logging

        repo = tmp_path / "proj"
        repo.mkdir()

        targets = ScanTargets()
        targets.repos = [repo]

        orch = self._orchestrator(tmp_path, ["trufflehog", "nuclei"])

        with (
            patch("scripts.cli.scan_jobs.scan_repository", return_value=("proj", {})),
            caplog.at_level(logging.DEBUG),
        ):
            orch.scan_all(targets, per_tool_config={})

        assert "no target type in this scan" in caplog.text
        assert "nuclei" in caplog.text, (
            f"nuclei was dropped from a repo scan without a word:\n{caplog.text}"
        )

    def test_routed_tool_is_not_reported_as_unrouted(self, tmp_path, caplog):
        """trufflehog does apply to repositories; it must not be named."""
        import logging

        repo = tmp_path / "proj"
        repo.mkdir()

        targets = ScanTargets()
        targets.repos = [repo]

        orch = self._orchestrator(tmp_path, ["trufflehog"])

        with (
            patch("scripts.cli.scan_jobs.scan_repository", return_value=("proj", {})),
            caplog.at_level(logging.DEBUG),
        ):
            orch.scan_all(targets, per_tool_config={})

        assert "no target type in this scan" not in caplog.text


class TestRejectedTargetsAreNamed:
    """Discovery must say which target it refused, and why.

    Eight degenerate inputs used to produce one identical message - "No scan
    targets provided" - at exit code 0, so a typo'd path, a missing targets
    file and an empty directory were indistinguishable from asking for nothing
    (#805, #806). `--image` and `--url` already warned; the six path-based
    flags dropped silently.
    """

    @staticmethod
    def _args(**kw):
        from types import SimpleNamespace

        base = {
            "repo": None,
            "repos_dir": None,
            "targets": None,
            "image": None,
            "images_file": None,
            "terraform_state": None,
            "cloudformation": None,
            "k8s_manifest": None,
            "url": None,
            "urls_file": None,
            "api_spec": None,
            "gitlab_url": None,
            "gitlab_repo": None,
            "gitlab_group": None,
            "k8s_context": None,
            "k8s_namespace": None,
            "k8s_all_namespaces": False,
        }
        base.update(kw)
        # `--url` (#1423) and `--image` (#1704) are repeatable: the parser
        # gives a list.
        for repeatable in ("url", "image"):
            if isinstance(base[repeatable], str):
                base[repeatable] = [base[repeatable]]
        return SimpleNamespace(**base)

    @staticmethod
    def _orchestrator(tmp_path):
        return ScanOrchestrator(
            ScanConfig(tools=["trufflehog"], results_dir=tmp_path / "results")
        )

    @pytest.mark.parametrize(
        "flag,value_factory,fragment",
        [
            ("repo", lambda t: str(t / "nope"), "--repo"),
            ("repos_dir", lambda t: str(t / "nope_dir"), "--repos-dir"),
            ("targets", lambda t: str(t / "nope.txt"), "--targets"),
            ("terraform_state", lambda t: str(t / "nope.tfstate"), "--terraform-state"),
            ("cloudformation", lambda t: str(t / "nope.yaml"), "--cloudformation"),
            ("k8s_manifest", lambda t: str(t / "nope.yaml"), "--k8s-manifest"),
        ],
    )
    def test_missing_path_is_named_not_dropped(
        self, tmp_path, flag, value_factory, fragment
    ):
        orch = self._orchestrator(tmp_path)
        targets = orch.discover_targets(self._args(**{flag: value_factory(tmp_path)}))

        assert targets.is_empty()
        assert targets.rejected, f"{fragment} was dropped without a reason"
        assert any(fragment in r for r in targets.rejected)

    def test_empty_repos_dir_is_distinguished_from_a_missing_one(self, tmp_path):
        empty = tmp_path / "empty"
        empty.mkdir()

        orch = self._orchestrator(tmp_path)
        targets = orch.discover_targets(self._args(repos_dir=str(empty)))

        assert targets.is_empty()
        assert any("no subdirectories" in r for r in targets.rejected)

    def test_targets_file_names_each_missing_line(self, tmp_path):
        listing = tmp_path / "targets.txt"
        listing.write_text("# a comment\n/definitely/not/here\n\n", encoding="utf-8")

        orch = self._orchestrator(tmp_path)
        targets = orch.discover_targets(self._args(targets=str(listing)))

        assert targets.is_empty()
        assert any("/definitely/not/here" in r for r in targets.rejected)

    def test_invalid_image_and_url_also_count_as_rejections(self, tmp_path):
        """These already logged a warning but nothing acted on it."""
        orch = self._orchestrator(tmp_path)

        image_targets = orch.discover_targets(self._args(image="not a valid image!!"))
        assert image_targets.rejected

        url_targets = orch.discover_targets(self._args(url="ftp://evil.example"))
        assert url_targets.rejected

    def test_no_target_flag_at_all_records_no_rejection(self, tmp_path):
        """Asking for nothing is a different mistake from asking for something
        that does not exist, and must stay distinguishable."""
        orch = self._orchestrator(tmp_path)
        targets = orch.discover_targets(self._args())

        assert targets.is_empty()
        assert targets.rejected == []

    def test_rejections_do_not_leak_between_calls(self, tmp_path):
        orch = self._orchestrator(tmp_path)
        orch.discover_targets(self._args(repo=str(tmp_path / "nope")))
        second = orch.discover_targets(self._args())

        assert second.rejected == []


STATE_REASON = "is Terraform state, which no tool JMo runs reads"

# A state file as Terraform writes it: `lineage` and `serial` at the top level.
STATE = {
    "version": 4,
    "terraform_version": "1.9.8",
    "serial": 0,
    "lineage": "5d3e0f6a-1b2c-4d5e-8f90-a1b2c3d4e5f6",
    "outputs": {},
    "resources": [],
}


@pytest.fixture
def read_paths(monkeypatch):
    """Every path read through `Path.read_bytes` while the test runs, which is
    how the state check reads a file. Other code may read files too, so a test
    asks about its own path only."""
    paths: list[Path] = []
    real = Path.read_bytes

    def spy(self):
        paths.append(self)
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", spy)
    return paths


class TestTerraformStateIsRefused:
    """No tool JMo runs reads Terraform state, so a scan of a state file read
    nothing and ended clean. Each of the three IaC file options refuses one,
    under its own name, and lets every other file through as before."""

    @staticmethod
    def _discover(tmp_path, **kw):
        orch = TestRejectedTargetsAreNamed._orchestrator(tmp_path)
        return orch.discover_targets(TestRejectedTargetsAreNamed._args(**kw))

    @staticmethod
    def _file(tmp_path, name: str, content: bytes) -> Path:
        path = tmp_path / name
        path.write_bytes(content)
        return path

    @pytest.mark.parametrize(
        "name", ["terraform.tfstate", "terraform.tfstate.backup", "TERRAFORM.TFSTATE"]
    )
    def test_a_state_name_is_refused_whatever_it_holds(self, tmp_path, name):
        """Empty, so only the name can decide."""
        path = self._file(tmp_path, name, b"")

        targets = self._discover(tmp_path, terraform_state=str(path))

        assert targets.rejected == [f"--terraform-state {path}: {STATE_REASON}"]
        assert targets.iac_files == []

    @pytest.mark.parametrize(
        ("attr", "flag"),
        [
            ("terraform_state", "--terraform-state"),
            ("cloudformation", "--cloudformation"),
            ("k8s_manifest", "--k8s-manifest"),
        ],
    )
    def test_state_content_is_refused_under_each_option(self, tmp_path, attr, flag):
        path = self._file(tmp_path, "state.json", json.dumps(STATE).encode())

        targets = self._discover(tmp_path, **{attr: str(path)})

        assert targets.rejected == [f"{flag} {path}: {STATE_REASON}"]
        assert targets.iac_files == []

    @pytest.mark.parametrize(
        "content",
        [
            pytest.param(
                codecs.BOM_UTF8 + json.dumps(STATE).encode(), id="byte-order-mark"
            ),
            pytest.param(
                json.dumps({"lineage": None, "serial": 0}).encode(),
                id="keys-whose-values-are-empty",
            ),
        ],
    )
    def test_state_content_is_refused_in_every_form(self, tmp_path, content):
        path = self._file(tmp_path, "state.json", content)

        targets = self._discover(tmp_path, terraform_state=str(path))

        assert targets.rejected == [f"--terraform-state {path}: {STATE_REASON}"]
        assert targets.iac_files == []

    def test_the_whole_file_is_read(self, tmp_path):
        content = json.dumps({"padding": "x" * (1 << 20), **STATE}).encode()
        assert content.index(b'"lineage"') > 1 << 20
        path = self._file(tmp_path, "state.json", content)

        targets = self._discover(tmp_path, terraform_state=str(path))

        assert targets.rejected == [f"--terraform-state {path}: {STATE_REASON}"]
        assert targets.iac_files == []

    @pytest.mark.parametrize(
        ("name", "content"),
        [
            pytest.param("main.tf", b"", id="empty-tf"),
            pytest.param(
                "main.tf",
                b'resource "aws_s3_bucket" "logs" {\n  bucket = "logs"\n}\n',
                id="tf",
            ),
            pytest.param(
                "plan.json",
                json.dumps(
                    {
                        "format_version": "1.2",
                        "terraform_version": "1.9.8",
                        "planned_values": {"root_module": {}},
                        "resource_changes": [],
                    }
                ).encode(),
                id="plan-json",
            ),
            pytest.param(
                "show.json",
                json.dumps(
                    {
                        "format_version": "1.0",
                        "terraform_version": "1.9.8",
                        "values": {"root_module": {"resources": []}},
                    }
                ).encode(),
                id="show-json",
            ),
            pytest.param(
                "template.json",
                json.dumps(
                    {
                        "AWSTemplateFormatVersion": "2010-09-09",
                        "Resources": {
                            "Logs": {
                                "Type": "AWS::S3::Bucket",
                                "Metadata": {"lineage": "a", "serial": 1},
                            }
                        },
                    }
                ).encode(),
                id="nested-keys",
            ),
            pytest.param(
                "list.json", json.dumps(["lineage", "serial"]).encode(), id="list"
            ),
            pytest.param(
                "only-lineage.json",
                json.dumps({"lineage": "a", "resources": []}).encode(),
                id="lineage-alone",
            ),
            pytest.param(
                "only-serial.json",
                json.dumps({"serial": 1, "resources": []}).encode(),
                id="serial-alone",
            ),
            pytest.param("state.json", json.dumps(STATE).encode("utf-16"), id="utf-16"),
            pytest.param("deep.json", b'{"a":' * 200_000, id="deeply-nested"),
        ],
    )
    def test_a_file_that_is_not_state_is_still_a_target(self, tmp_path, name, content):
        path = self._file(tmp_path, name, content)

        targets = self._discover(tmp_path, terraform_state=str(path))

        assert targets.rejected == []
        assert targets.iac_files == [("terraform", path)]

    def test_state_that_is_not_valid_utf8_is_a_target(self, tmp_path):
        """Decoded strictly: one bad byte in a value, and it is not state."""
        content = json.dumps({**STATE, "lineage": "LINEAGE"}).encode()
        content = content.replace(b"LINEAGE", b"5d3e\xff0f6a")
        path = self._file(tmp_path, "state.json", content)

        targets = self._discover(tmp_path, terraform_state=str(path))

        assert targets.rejected == []
        assert targets.iac_files == [("terraform", path)]

    def test_a_name_that_only_holds_the_suffix_is_a_target(self, tmp_path):
        """The name must end in the suffix, not merely hold it."""
        path = self._file(tmp_path, "prod.tfstate.json", b"{}")

        targets = self._discover(tmp_path, terraform_state=str(path))

        assert targets.rejected == []
        assert targets.iac_files == [("terraform", path)]

    @pytest.mark.parametrize("trailing", ["", "/"])
    def test_a_folder_with_a_state_name_is_refused_by_its_name(
        self, tmp_path, trailing
    ):
        folder = tmp_path / "x.tfstate"
        folder.mkdir()
        value = str(folder) + trailing

        targets = self._discover(tmp_path, terraform_state=value)

        assert targets.rejected == [f"--terraform-state {value}: {STATE_REASON}"]
        assert targets.iac_files == []

    @unix_only
    def test_a_link_is_judged_by_the_content_it_leads_to(self, tmp_path):
        real = self._file(tmp_path, "pulled", json.dumps(STATE).encode())
        link = tmp_path / "current.json"
        link.symlink_to(real)

        targets = self._discover(tmp_path, terraform_state=str(link))

        assert targets.rejected == [f"--terraform-state {link}: {STATE_REASON}"]
        assert targets.iac_files == []

    @unix_only
    def test_a_link_with_a_state_name_is_refused_by_its_own_name(self, tmp_path):
        real = self._file(tmp_path, "main.tf", b'resource "aws_s3_bucket" "a" {}\n')
        link = tmp_path / "alias.tfstate"
        link.symlink_to(real)

        targets = self._discover(tmp_path, terraform_state=str(link))

        assert targets.rejected == [f"--terraform-state {link}: {STATE_REASON}"]
        assert targets.iac_files == []

    @unix_only
    def test_a_link_to_a_state_name_is_judged_by_its_content(self, tmp_path):
        """The name of what it leads to does not count, only its content."""
        real = self._file(tmp_path, "e.tfstate", b"")
        link = tmp_path / "alias.json"
        link.symlink_to(real)

        targets = self._discover(tmp_path, terraform_state=str(link))

        assert targets.rejected == []
        assert targets.iac_files == [("terraform", link)]

    def test_a_missing_state_file_is_refused_as_missing(self, tmp_path):
        value = str(tmp_path / "nope.tfstate")

        targets = self._discover(tmp_path, terraform_state=value)

        assert targets.rejected == [f"--terraform-state {value}: file does not exist"]

    def test_a_folder_is_not_read(self, tmp_path, read_paths):
        folder = tmp_path / "state.json"
        folder.mkdir()

        targets = self._discover(tmp_path, terraform_state=str(folder))

        assert targets.iac_files == [("terraform", folder)]
        assert folder not in read_paths

    def test_a_regular_file_is_read_to_check_it(self, tmp_path, read_paths):
        """The control for the one above: the spy sees the read."""
        path = self._file(tmp_path, "main.tf", b"")

        self._discover(tmp_path, terraform_state=str(path))

        assert path in read_paths

    @needs_permissions
    def test_state_that_cannot_be_read_is_not_refused_as_state(self, tmp_path):
        path = self._file(tmp_path, "state.json", json.dumps(STATE).encode())

        with path_mode(path, 0):
            targets = self._discover(tmp_path, terraform_state=str(path))

        assert targets.rejected == []
        assert targets.iac_files == [("terraform", path)]

    def test_a_read_that_fails_is_not_state_and_does_not_raise(
        self, tmp_path, monkeypatch
    ):
        """The same on Windows, where a mode takes nothing away."""
        path = self._file(tmp_path, "state.json", json.dumps(STATE).encode())
        real = Path.read_bytes

        def refuse(self):
            if self == path:
                raise PermissionError(13, os.strerror(13), str(self))
            return real(self)

        monkeypatch.setattr(Path, "read_bytes", refuse)

        targets = self._discover(tmp_path, terraform_state=str(path))

        assert targets.rejected == []
        assert targets.iac_files == [("terraform", path)]

    def test_a_state_name_is_refused_before_anything_is_read(
        self, tmp_path, monkeypatch
    ):
        """The name decides first: one that cannot be read is still refused."""
        path = self._file(tmp_path, "locked.tfstate", json.dumps(STATE).encode())
        real = Path.read_bytes
        tried: list[Path] = []

        def refuse(self):
            if self == path:
                tried.append(self)
                raise PermissionError(13, os.strerror(13), str(self))
            return real(self)

        monkeypatch.setattr(Path, "read_bytes", refuse)

        targets = self._discover(tmp_path, terraform_state=str(path))

        assert targets.rejected == [f"--terraform-state {path}: {STATE_REASON}"]
        assert targets.iac_files == []
        assert tried == []

    @needs_permissions
    def test_a_state_name_that_cannot_be_read_is_refused(self, tmp_path):
        path = self._file(tmp_path, "locked.tfstate", json.dumps(STATE).encode())

        with path_mode(path, 0):
            targets = self._discover(tmp_path, terraform_state=str(path))

        assert targets.rejected == [f"--terraform-state {path}: {STATE_REASON}"]
        assert targets.iac_files == []

    def test_a_file_too_large_to_read_is_not_state_and_does_not_raise(
        self, tmp_path, monkeypatch, caplog
    ):
        """A file of several gigabytes can raise MemoryError on the read: the
        base never read it, so it must still reach the tools."""
        path = self._file(tmp_path, "big.json", json.dumps(STATE).encode())
        real = Path.read_bytes

        def too_large(self):
            if self == path:
                raise MemoryError
            return real(self)

        monkeypatch.setattr(Path, "read_bytes", too_large)

        assert _is_terraform_state(path) is False
        with caplog.at_level(logging.WARNING):
            targets = self._discover(tmp_path, cloudformation=str(path))

        assert targets.rejected == []
        assert targets.iac_files == [("cloudformation", path)]
        assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


class TestApiSpecIsDiscovered:
    """`--api-spec` is advertised in `jmo scan --help` and was a no-op (#807).

    The only code that handled it was jmo.py's _iter_urls, which nothing had
    called since discovery moved to ScanOrchestrator. That dead helper has
    since been deleted (#808); these tests guard the live path.
    """

    @staticmethod
    def _args(**kw):
        return TestRejectedTargetsAreNamed._args(**kw)

    @staticmethod
    def _orchestrator(tmp_path):
        return ScanOrchestrator(
            ScanConfig(tools=["zap"], results_dir=tmp_path / "results")
        )

    API = "http://127.0.0.1:8080"

    def test_a_local_spec_is_paired_with_the_url_it_attacks(self, tmp_path):
        """zap imports it and sends its operations to `--url` (#1331): the
        spec is not a target of its own. Absolute, since zap runs from its
        own directory."""
        spec = tmp_path / "openapi.json"
        spec.write_bytes(b'{"openapi": "3.0.3"}')

        orch = self._orchestrator(tmp_path)
        targets = orch.discover_targets(self._args(url=self.API, api_spec=str(spec)))

        assert targets.urls == [self.API]
        assert targets.api_specs == {self.API: str(spec.absolute())}
        assert targets.rejected == []

    def test_a_relative_spec_is_made_absolute(self, tmp_path, monkeypatch):
        (tmp_path / "openapi.json").write_bytes(b"{}")
        monkeypatch.chdir(tmp_path)

        targets = self._orchestrator(tmp_path).discover_targets(
            self._args(url=self.API, api_spec="openapi.json")
        )

        assert targets.api_specs == {self.API: str(tmp_path / "openapi.json")}

    def test_a_spec_served_over_http_is_paired_as_its_url(self, tmp_path):
        spec = "https://example.com/openapi.json"
        targets = self._orchestrator(tmp_path).discover_targets(
            self._args(url=self.API, api_spec=spec)
        )

        assert targets.urls == [self.API]
        assert targets.api_specs == {self.API: spec}

    def test_with_a_urls_file_the_spec_pairs_with_url_only(self, tmp_path):
        urls_file = tmp_path / "urls.txt"
        urls_file.write_bytes(b"http://other.test\n")
        spec = "https://example.com/openapi.json"

        targets = self._orchestrator(tmp_path).discover_targets(
            self._args(url=self.API, urls_file=str(urls_file), api_spec=spec)
        )

        assert targets.urls == [self.API, "http://other.test"]
        assert targets.api_specs == {self.API: spec}

    @pytest.mark.parametrize(
        ("name", "why"),
        [("gone.json", "spec file does not exist"), ("specs", "is not a file")],
    )
    def test_an_unreadable_spec_takes_its_url_with_it(self, tmp_path, name, why):
        """Scanned without it, the API is a page with no links: nothing the
        spec lists is requested, and the run reads clean. Both are named."""
        (tmp_path / "specs").mkdir()
        spec = str(tmp_path / name)

        targets = self._orchestrator(tmp_path).discover_targets(
            self._args(url=self.API, api_spec=spec)
        )

        assert targets.is_empty()
        assert targets.api_specs == {}
        assert targets.rejected == [
            f"--api-spec {spec}: {why}",
            f"--url {self.API}: not scanned without its --api-spec ({why})",
        ]

    def test_a_url_the_urls_file_also_lists_is_said_to_be_scanned_without_it(
        self, tmp_path, caplog
    ):
        """The `--urls-file` line asked for a plain scan of the same URL, and
        it gets one: the log said `--url` was "not scanned" while it was."""
        urls_file = tmp_path / "urls.txt"
        urls_file.write_bytes(f"{self.API}\n".encode())
        spec = str(tmp_path / "gone.json")

        with caplog.at_level(logging.WARNING):
            targets = self._orchestrator(tmp_path).discover_targets(
                self._args(url=self.API, urls_file=str(urls_file), api_spec=spec)
            )

        assert targets.urls == [self.API]
        assert targets.api_specs == {}
        assert targets.rejected == [f"--api-spec {spec}: spec file does not exist"]
        said = [r.getMessage() for r in caplog.records if self.API in r.getMessage()]
        assert said == [
            f"--url {self.API}: scanned without its --api-spec (spec file does "
            "not exist), as --urls-file lists it too"
        ]

    @pytest.mark.parametrize(
        ("tools", "warned"), [(["nuclei"], True), (["zap"], False)]
    )
    def test_a_spec_no_tool_of_the_scan_reads_is_said_to_be_unused(
        self, tmp_path, caplog, tools, warned
    ):
        """Only zap imports a definition: with `--tools nuclei` the spec was
        accepted and ignored, nothing said."""
        spec = "https://example.com/openapi.json"
        orch = ScanOrchestrator(
            ScanConfig(tools=tools, results_dir=tmp_path / "results")
        )

        with caplog.at_level(logging.WARNING):
            orch.discover_targets(self._args(url=self.API, api_spec=spec))

        said = [r.getMessage() for r in caplog.records if "only zap" in r.getMessage()]
        assert said == (
            [
                f"--api-spec {spec}: only zap imports a definition, and this scan "
                "does not run zap, so it is not used"
            ]
            if warned
            else []
        )

    def test_a_spec_without_a_url_is_refused_by_name(self, tmp_path):
        """`jmo scan` exits 2 on this before discovery; a caller that reaches
        discovery anyway gets the reason, not a scan of the spec's servers."""
        targets = self._orchestrator(tmp_path).discover_targets(
            self._args(api_spec="https://example.com/openapi.json")
        )

        assert targets.is_empty()
        assert len(targets.rejected) == 1
        assert "needs --url" in targets.rejected[0]


class TestTargetFilesAreDecodedAndSplitPortably:
    """Line handling and decoding for --images-file and --urls-file.

    These behaviours were covered only by tests/cli/test_multi_target_helpers.py,
    which exercised jmo.py's `_iter_*` helpers -- a parallel implementation that
    nothing called. Those six helpers and their 53 tests were deleted in #808;
    this class re-homes the two that describe behaviour the live path still has,
    so the assurance survives the deletion instead of going with it.

    Only two, deliberately. The deleted file also carried CRLF cases, and
    re-homing them was tried and reverted: `Path.read_text()` opens with
    `newline=None`, so universal newlines converts "\\r\\n" to "\\n" *during the
    read*. A CRLF assertion here therefore holds no matter how the parsing loop
    is mutated -- it tests CPython, not JMo. Both candidates survived every
    mutation of `.splitlines()` and `.strip()` and were dropped rather than
    added to the vacuous-assertion pile (#979).

    Fixture content is written with `write_bytes`: `write_text` translates "\\n"
    to os.linesep on Windows, which would make the bytes under test differ by
    platform.
    """

    @staticmethod
    def _orchestrator(tmp_path):
        return ScanOrchestrator(ScanConfig(results_dir=tmp_path, tools=["trivy"]))

    @staticmethod
    def _args(**kw):
        args = MagicMock()
        args.image = None
        args.images_file = None
        args.url = None
        args.urls_file = None
        args.api_spec = None
        for key, value in kw.items():
            setattr(args, key, value)
        return args

    def test_images_file_comments_and_padding_are_not_targets(self, tmp_path):
        """Comment and blank lines are skipped, not rejected.

        Asserting `_rejected` is empty as well as the target list matters: a
        comment that reached the validator would be *refused*, which still
        yields one image but now reports a bogus rejection to the user.
        """
        images_file = tmp_path / "images.txt"
        images_file.write_bytes(
            b"# registry images\n\n  nginx:latest  \n\n# trailing note\n"
        )

        orch = self._orchestrator(tmp_path)
        images = orch._discover_images(self._args(images_file=str(images_file)))

        assert images == ["nginx:latest"]
        assert orch._rejected == []

    def test_urls_file_is_decoded_as_utf8_not_the_locale_codec(self, tmp_path):
        """A non-ASCII line must round-trip verbatim into the rejection message.

        Decoded with a Windows locale codec instead of UTF-8, "héllo" arrives as
        "hÃ©llo" -- so the user is told a target they never typed was skipped.
        Asserting the exact text is what makes the codec observable at all.
        """
        urls_file = tmp_path / "urls.txt"
        urls_file.write_bytes("https://example.com\nhéllo-not-a-url\n".encode())

        orch = self._orchestrator(tmp_path)
        urls = orch._discover_urls(self._args(urls_file=str(urls_file)))

        assert urls == ["https://example.com"]
        assert any("héllo-not-a-url" in r for r in orch._rejected), orch._rejected


class TestUniqueResultNames:
    """#1303: results land in individual-repos/<name>, so two repositories of
    one folder name shared one folder, and the last writer's findings stood
    for both. Each name must be unique, case-insensitively as Windows is."""

    def test_a_name_that_does_not_collide_is_unchanged(self, tmp_path):
        repos = [tmp_path / "work" / "app", tmp_path / "work" / "api"]

        assert repo_result_names(repos) == ["app", "api"]

    def test_a_collision_takes_the_parent_as_a_prefix(self, tmp_path):
        repos = [
            tmp_path / "alice" / "app",
            tmp_path / "x" / "api",
            tmp_path / "bob" / "app",
        ]

        assert repo_result_names(repos) == ["alice__app", "api", "bob__app"]

    @pytest.mark.parametrize(("first", "second"), [("App", "app"), ("app", "App")])
    def test_names_differing_only_in_case_collide(self, tmp_path, first, second):
        """Both orders: a count keyed on one spelling is right in one of them."""
        repos = [tmp_path / "alice" / first, tmp_path / "bob" / second]

        assert repo_result_names(repos) == [f"alice__{first}", f"bob__{second}"]

    def test_a_collision_the_prefix_does_not_settle_takes_a_suffix(self, tmp_path):
        repos = [tmp_path / "a" / "alice" / "app", tmp_path / "b" / "Alice" / "app"]

        assert repo_result_names(repos) == ["alice__app", "Alice__app-2"]

    def test_a_prefixed_name_never_takes_a_plain_name_already_used(self, tmp_path):
        repos = [
            tmp_path / "x" / "alice__app",
            tmp_path / "alice" / "app",
            tmp_path / "bob" / "app",
        ]

        assert repo_result_names(repos) == ["alice__app", "alice__app-2", "bob__app"]

    def test_scan_all_gives_each_repository_its_own_folder(self, tmp_path):
        """Measured before the fix through `jmo scan`: two `app` repositories
        of two findings each reported 2 findings from 1 folder; after, 4 from 2."""
        repos = [tmp_path / "work" / "app", tmp_path / "oss" / "app"]
        for repo in repos:
            repo.mkdir(parents=True)
        orch = ScanOrchestrator(
            ScanConfig(results_dir=tmp_path / "results", tools=["trivy"])
        )

        with patch("scripts.cli.scan_jobs.scan_repository") as scan:
            scan.side_effect = lambda repo, *a, result_name, **k: (result_name, {})
            results = orch.scan_all(ScanTargets(repos=repos), {})

        assert sorted(c.kwargs["result_name"] for c in scan.call_args_list) == [
            "oss__app",
            "work__app",
        ]
        assert sorted(name for _, name, _ in results) == ["oss__app", "work__app"]


def test_no_gitlab_group_placeholder_is_ever_a_target(tmp_path):
    """`--gitlab-group` is gone (issue #1407, Phase 8 PR A), and with it the
    placeholder discovery built from it: one target named `group:<name>`, which
    cloned `<url>/group:<name>.git` and wrote its results under a folder whose
    colon is an NTFS alternate data stream. A caller that still sets the
    attribute gets nothing from it."""
    from types import SimpleNamespace

    orch = ScanOrchestrator(ScanConfig(tools=["trufflehog"], results_dir=tmp_path))
    args = SimpleNamespace(
        gitlab_url="https://gitlab.example.com",
        gitlab_token="t",
        gitlab_repo=None,
        gitlab_group="platform",
    )

    assert orch._discover_gitlab_repos(args) == []


class TestCtrlCKeepsWhatFinished:
    """A target whose job ended before Ctrl-C is checkpointed, so `--resume`
    does not scan it again; one whose job ended after it is not. When targets
    were collected in the order of submission, every target behind a slow one
    lost its checkpoint (review of PR 7b)."""

    def test_only_the_cut_short_target_is_scanned_again(self, tmp_path):
        import threading

        from scripts.cli.scan_orchestrator import _run_timed
        from scripts.core import tool_runner
        from scripts.core.scan_timings import Reason, State, ToolRun

        config = ScanConfig(results_dir=tmp_path, tools=["trivy"], max_workers=2)
        orchestrator = ScanOrchestrator(config)
        slow, fast = tmp_path / "slow", tmp_path / "fast"
        slow.mkdir()
        fast.mkdir()
        fast_done = threading.Event()

        def scan(repo, *args, **kwargs):
            if Path(repo).name == "fast":
                return "fast", {"trivy": ToolRun("trivy", State.RAN)}
            assert fast_done.wait(10)
            tool_runner.request_stop()
            return "slow", {"trivy": ToolRun("trivy", State.FAILED, Reason.INTERRUPTED)}

        def run_timed(job, repo, *args, **kwargs):
            ended = _run_timed(job, repo, *args, **kwargs)
            if Path(repo).name == "fast":
                fast_done.set()  # its whole job, so the stop comes after it
            return ended

        session = MagicMock()
        session.found_images.return_value = {}
        session.is_target_completed.return_value = False
        try:
            with (
                patch("scripts.cli.scan_jobs.scan_repository", side_effect=scan),
                patch("scripts.cli.scan_orchestrator._run_timed", run_timed),
                patch("scripts.cli.scan_session.save_session"),
            ):
                orchestrator.scan_all(
                    ScanTargets(repos=[slow, fast]),
                    {},
                    session=session,
                    session_path=tmp_path / "s.json",
                )
            # `scan_all` takes an assertion that fails in `scan` for a failed
            # job, so without this the test passed where nothing was stopped.
            assert tool_runner.stop_requested()
        finally:
            tool_runner.clear_stop()

        completed = [c.args[1] for c in session.mark_target_complete.call_args_list]
        assert completed == ["fast"]


RAN = {"trivy": ToolRun("trivy", State.RAN)}
# How long a stand-in job waits for what its test is about. It is reached only
# when the test fails, and the Windows job stops a test after 60 s.
LIMIT = 20


def _wait_for(*events):
    """Whether each event came, all within one LIMIT."""
    deadline = time.monotonic() + LIMIT
    return [e.wait(max(0.0, deadline - time.monotonic())) for e in events]


class TestATargetIsRecordedWhenItFinishes:
    """The targets were collected in the order of submission: while the first was
    being scanned, none that had finished behind it was checkpointed or shown,
    and a killed scan scanned them all again (#1908).

    The jobs are stand-ins that wait for events. `scan_all` takes an assertion
    that fails in one for a failed target, so each notes what it saw and the test
    asserts it afterwards."""

    @pytest.fixture
    def scan(self, tmp_path):
        """`scan_all` over `targets`, with a session of its own: the targets
        returned, those checkpointed, and those shown."""

        def run(targets, workers, on_progress=lambda name: None):
            config = ScanConfig(
                results_dir=tmp_path / "results", tools=["trivy"], max_workers=workers
            )
            session = ScanSession("s", "h", started_at=0.0, pid=1)
            for t in identify_targets(targets):
                session.register_target(
                    t.target_type, t.target_id, config.tools, folder=t.folder
                )
            shown = []

            def progress(target_type, target_id, rows, elapsed=0.0):
                shown.append(target_id)
                on_progress(target_id)

            path = tmp_path / "session.json"
            save_session(session, path)
            results = ScanOrchestrator(config).scan_all(
                targets, {}, progress, session=session, session_path=path
            )
            saved = load_session(path)
            assert saved is not None
            done = [target_id for _, target_id in saved.completed_targets]
            return [name for _, name, _ in results], done, shown

        yield run
        tool_runner.clear_stop()

    @staticmethod
    def _repos(tmp_path, *names):
        for name in names:
            (tmp_path / name).mkdir()
        return ScanTargets(repos=[tmp_path / name for name in names])

    def test_while_a_slower_one_submitted_first_is_still_scanned(
        self, tmp_path, monkeypatch, scan
    ):
        """One of each target type, and a repository whose scanner raises, which
        is shown as failed and not checkpointed. All of it is written by the
        thread that runs `scan_all`: the session has no lock."""
        targets = self._repos(tmp_path, "slow", "raises")
        targets.images = ["nginx:1.27"]
        targets.iac_files = [("terraform", tmp_path / "main.tf")]
        targets.urls = ["https://example.com"]
        targets.gitlab_repos = [{"full_path": "group/app"}]
        targets.k8s_resources = [{"context": "prod", "namespace": "default"}]
        ids = [t.target_id for t in identify_targets(targets)]
        saved, shown = threading.Event(), threading.Event()
        came, names, threads = [], set(), set()

        def save(session, path):
            written = save_session(session, path)
            threads.add(threading.current_thread())
            if written and session.completed_count == len(ids) - 2:
                saved.set()
            return written

        def on_progress(name):
            threads.add(threading.current_thread())
            names.add(name)
            if names == set(ids) - {"slow"}:
                shown.set()

        def job(*args, result_name="", **kwargs):
            if result_name == "raises":
                raise RuntimeError("scanner exploded")
            if result_name == "slow":
                came.extend(_wait_for(saved, shown))
            return "the target", RAN

        for scanner in (
            "scan_repository",
            "scan_image",
            "scan_iac_file",
            "scan_url",
            "scan_gitlab_repo",
            "scan_k8s_resource",
        ):
            monkeypatch.setattr(f"scripts.cli.scan_jobs.{scanner}", job)
        monkeypatch.setattr("scripts.cli.scan_session.save_session", save)

        _, done, order = scan(targets, len(ids), on_progress)

        assert came == [True, True], "checkpointed, shown"
        assert order[-1] == "slow"
        assert sorted(done) == sorted(set(ids) - {"raises"})
        assert threads == {threading.current_thread()}

    def test_the_results_keep_the_order_of_submission(self, monkeypatch, scan):
        """`cmd_scan` names targets and writes `tool_runs` in the order returned:
        each GitLab target is followed by the images found in it, whichever
        finished first, and one whose scanner raised keeps its place."""
        last_shown = threading.Event()
        came = []
        found = {"g/first": "alpine:3.19", "g/last": "nginx:1.27"}

        def job(info, *args, images, **kwargs):
            name = info["full_path"]
            if name != "g/last":
                came.extend(_wait_for(last_shown))
            if name == "g/raises":
                raise RuntimeError("scanner exploded")
            images.claim(found[name], name)
            images.add(name, found[name], RAN)
            return name, RAN

        monkeypatch.setattr("scripts.cli.scan_jobs.scan_gitlab_repo", job)
        targets = ScanTargets(
            gitlab_repos=[
                {"full_path": name} for name in ("g/first", "g/raises", "g/last")
            ]
        )

        results, done, _ = scan(
            targets, 3, lambda name: name == "g/last" and last_shown.set()
        )

        assert results == [
            "g/first",
            "alpine:3.19",
            "g/raises",
            "g/last",
            "nginx:1.27",
        ]
        assert {found_image_id(image) for image in found.values()} <= set(done)
        assert came == [True, True], "the last target was shown first"

    def test_those_found_finished_at_once_come_in_the_order_of_submission(
        self, tmp_path, monkeypatch, scan
    ):
        """The first progress line is held until the last job has started, so the
        one worker has finished the seven between them by then."""
        names = [f"r{n}" for n in range(9)]
        last_started = threading.Event()
        came = []

        def job(*args, result_name, **kwargs):
            if result_name == names[-1]:
                last_started.set()
            return result_name, RAN

        monkeypatch.setattr("scripts.cli.scan_jobs.scan_repository", job)

        _, _, shown = scan(
            self._repos(tmp_path, *names),
            1,
            lambda name: came or came.extend(_wait_for(last_started)),
        )

        assert came == [True]
        assert shown == names

    def test_a_target_not_yet_started_never_starts_after_a_stop(
        self, tmp_path, monkeypatch, scan
    ):
        submitted, scanned, cancelled = [], [], []
        submit = ThreadPoolExecutor.submit

        def recorded(self, *args, **kwargs):
            submitted.append(submit(self, *args, **kwargs))
            return submitted[-1]

        def job(*args, result_name, **kwargs):
            scanned.append(result_name)
            if result_name == "two":
                tool_runner.request_stop()
                deadline = time.monotonic() + LIMIT
                while time.monotonic() < deadline and not (
                    len(submitted) == 4 and all(f.cancelled() for f in submitted[2:])
                ):
                    time.sleep(0.01)
                cancelled.extend(f.cancelled() for f in submitted)
            return result_name, RAN

        monkeypatch.setattr(ThreadPoolExecutor, "submit", recorded)
        monkeypatch.setattr("scripts.cli.scan_jobs.scan_repository", job)

        results, done, shown = scan(
            self._repos(tmp_path, "one", "two", "three", "four"), 1
        )

        assert cancelled == [False, False, True, True]
        assert scanned == results == ["one", "two"]
        # `two` ended after the stop, which may have cut it short.
        assert done == shown == ["one"]

    def test_a_stop_is_seen_while_targets_keep_finishing(
        self, tmp_path, monkeypatch, scan
    ):
        """No wait ended without a finished target, and the stop was asked about
        only after one that did: every target behind it was still started. The
        sleep is what keeps them finishing, for four seconds."""
        names = [f"r{n}" for n in range(40)]
        scanned = []

        def job(*args, result_name, **kwargs):
            scanned.append(result_name)
            if result_name == names[0]:
                tool_runner.request_stop()
            else:
                time.sleep(0.1)
            return result_name, RAN

        monkeypatch.setattr("scripts.cli.scan_jobs.scan_repository", job)

        results, done, shown = scan(self._repos(tmp_path, *names), 1)

        assert names[-1] not in scanned
        assert results == scanned
        assert done == shown == []
