"""
Tests for parallel tool installation functionality.

Tests cover:
- ParallelInstallProgress thread safety
- Batch pip installation
- Concurrent binary downloads
- Signal handling and cancellation
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli.tool_installer import (
    InstallProgress,
    InstallResult,
    ParallelInstallProgress,
)
from scripts.cli.tool_manager import ToolStatus
from scripts.core.tool_registry import ToolRegistry


class TestParallelInstallProgress:
    """Tests for thread-safe progress tracking."""

    def test_initialization(self):
        """Test basic initialization."""
        progress = ParallelInstallProgress(total=10)
        assert progress.total == 10
        assert progress.completed == 0
        assert progress.failed == 0
        assert progress.skipped == 0
        assert len(progress.current_tools) == 0
        assert len(progress.results) == 0
        assert not progress.is_cancelled()

    def test_on_start_tracks_current_tools(self):
        """Test that on_start adds tool to current_tools list."""
        progress = ParallelInstallProgress(total=5)
        progress.on_start("tool1")
        progress.on_start("tool2")

        assert "tool1" in progress.current_tools
        assert "tool2" in progress.current_tools
        assert len(progress.current_tools) == 2

    def test_on_complete_success(self):
        """Test successful completion updates counters."""
        progress = ParallelInstallProgress(total=5)
        progress.on_start("tool1")

        result = InstallResult(tool_name="tool1", success=True, method="pip")
        progress.on_complete("tool1", result)

        assert progress.completed == 1
        assert progress.failed == 0
        assert "tool1" not in progress.current_tools
        assert len(progress.results) == 1

    def test_on_complete_failure(self):
        """Test failed completion updates counters."""
        progress = ParallelInstallProgress(total=5)
        progress.on_start("tool1")

        result = InstallResult(tool_name="tool1", success=False, message="Error")
        progress.on_complete("tool1", result)

        assert progress.completed == 0
        assert progress.failed == 1
        assert "tool1" not in progress.current_tools

    def test_on_complete_skipped(self):
        """Test skipped tools update counters correctly."""
        progress = ParallelInstallProgress(total=5)

        result = InstallResult(tool_name="tool1", success=True, method="skipped")
        progress.on_complete("tool1", result)

        assert progress.skipped == 1
        assert progress.completed == 0

    def test_get_status_line(self):
        """Test status line generation."""
        progress = ParallelInstallProgress(total=10)
        progress.on_start("tool1")
        progress.on_start("tool2")

        status = progress.get_status_line()
        assert "[0/10]" in status
        assert "tool1" in status or "tool2" in status

    def test_get_status_line_truncates_many_tools(self):
        """Test status line truncates when many tools are active."""
        progress = ParallelInstallProgress(total=10)
        for i in range(5):
            progress.on_start(f"tool{i}")

        status = progress.get_status_line()
        assert "+2" in status  # 5 tools, shows 3 + "+2"

    def test_cancellation(self):
        """Test cancellation mechanism."""
        progress = ParallelInstallProgress(total=10)
        assert not progress.is_cancelled()

        progress.cancel()
        assert progress.is_cancelled()

    def test_to_install_progress_conversion(self):
        """Test conversion to legacy InstallProgress."""
        progress = ParallelInstallProgress(total=10)

        # Add some results
        progress.on_complete(
            "tool1", InstallResult(tool_name="tool1", success=True, method="pip")
        )
        progress.on_complete(
            "tool2", InstallResult(tool_name="tool2", success=False, message="Error")
        )
        progress.on_complete(
            "tool3", InstallResult(tool_name="tool3", success=True, method="skipped")
        )

        legacy = progress.to_install_progress()

        assert isinstance(legacy, InstallProgress)
        assert legacy.total == 10
        assert legacy.successful == 1
        assert legacy.failed == 1
        assert legacy.skipped == 1
        assert len(legacy.results) == 3

    def test_concurrent_updates_thread_safety(self):
        """Verify progress tracks correctly under concurrent updates."""
        progress = ParallelInstallProgress(total=100)

        def update_progress(i: int):
            progress.on_start(f"tool_{i}")
            # Small delay to increase chance of race conditions
            time.sleep(0.001)
            progress.on_complete(
                f"tool_{i}",
                InstallResult(tool_name=f"tool_{i}", success=True, method="pip"),
            )

        with ThreadPoolExecutor(max_workers=10) as executor:
            list(executor.map(update_progress, range(100)))

        assert progress.completed == 100
        assert len(progress.current_tools) == 0
        assert len(progress.results) == 100

    def test_no_race_conditions_stress_test(self):
        """Stress test for race conditions with rapid updates."""
        progress = ParallelInstallProgress(total=50)
        errors = []

        def stress_test(i: int):
            try:
                for _ in range(50):
                    progress.on_start(f"t{i}")
                    progress.on_complete(
                        f"t{i}",
                        InstallResult(tool_name=f"t{i}", success=True, method="pip"),
                    )
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=stress_test, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert len(errors) == 0
        # Total operations: 10 threads * 50 iterations = 500 completions
        assert progress.completed == 500

    def test_mixed_success_failure_concurrent(self):
        """Test concurrent updates with mixed success/failure results."""
        progress = ParallelInstallProgress(total=100)

        def update(i: int):
            progress.on_start(f"tool_{i}")
            success = i % 2 == 0  # Even tools succeed, odd fail
            result = InstallResult(
                tool_name=f"tool_{i}",
                success=success,
                method="pip" if success else None,
                message=None if success else "Error",
            )
            progress.on_complete(f"tool_{i}", result)

        with ThreadPoolExecutor(max_workers=10) as executor:
            list(executor.map(update, range(100)))

        assert progress.completed == 50  # Even numbers
        assert progress.failed == 50  # Odd numbers
        assert len(progress.results) == 100


class TestBatchPipInstall:
    """Tests for batch pip installation."""

    @patch("scripts.cli.tool_installer.subprocess.run")
    def test_batch_pip_install_success(self, mock_run):
        """Test successful batch pip install."""
        from scripts.cli.tool_installer import ToolInstaller

        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        # Create proper mocks
        mock_registry = MagicMock()
        mock_manager = MagicMock()

        # Set up tool info
        tool_info = MagicMock()
        tool_info.pypi_package = "package1"
        tool_info.version = "1.0.0"
        mock_registry.get_tool.return_value = tool_info

        # Set up manager status
        status = MagicMock()
        status.installed_version = "1.0.0"
        mock_manager.check_tool.return_value = status

        with (
            patch.object(
                ToolInstaller,
                "registry",
                new_callable=lambda: property(lambda self: mock_registry),
            ),
            patch.object(
                ToolInstaller,
                "manager",
                new_callable=lambda: property(lambda self: mock_manager),
            ),
        ):
            installer = ToolInstaller.__new__(ToolInstaller)
            installer._registry = mock_registry
            installer._manager = mock_manager

            progress = ParallelInstallProgress(total=2)
            results = installer._batch_pip_install(["tool1", "tool2"], progress)

            assert len(results) == 2
            assert all(r.success for r in results)
            assert all(r.method == "pip_batch" for r in results)

    @patch("scripts.cli.tool_installer.subprocess.run")
    def test_a_batch_install_ends_in_each_tools_post_install(self, mock_run):
        """yara's wheel carries no rules; `_post_install` is what fetches them.

        Every other install path ends in `_post_install`. The batch did not, and
        yara is the one pip tool outside an isolated venv, so the default
        parallel `jmo tools install` printed `[OK] yara` and left it with no
        rules: `jmo tools check` read it not ready, "yara would report every
        scan clean" (measured 2026-10-21, Debian 13).
        """
        from scripts.cli.tool_installer import ToolInstaller

        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        registry, manager = MagicMock(), MagicMock()
        registry.get_tool.return_value = MagicMock(
            pypi_package="yara-python", version="4.5.4"
        )
        manager.check_tool.return_value = MagicMock(installed_version="4.5.4")
        installer = ToolInstaller(registry=registry, manager=manager)

        def fetch_rules(tool_name, result):
            result.message += " + rules"
            return result

        with patch.object(installer, "_post_install", side_effect=fetch_rules) as post:
            results = installer._batch_pip_install(
                ["yara"], ParallelInstallProgress(total=1)
            )

        assert [c.args[0] for c in post.call_args_list] == ["yara"]
        assert results[0].message.endswith(" + rules")
        manager.invalidate_status_cache.assert_called_with("yara")

    @patch("scripts.cli.tool_installer.subprocess.run")
    def test_batch_pip_install_fallback_on_failure(self, mock_run):
        """Test fallback to individual installs on batch failure."""
        from scripts.cli.tool_installer import ToolInstaller

        # First call fails (batch)
        mock_run.return_value = MagicMock(returncode=1, stderr="batch error")

        # Create proper mocks
        mock_registry = MagicMock()
        mock_manager = MagicMock()

        tool_info = MagicMock()
        tool_info.pypi_package = "package1"
        tool_info.version = "1.0.0"
        mock_registry.get_tool.return_value = tool_info

        installer = ToolInstaller.__new__(ToolInstaller)
        installer._registry = mock_registry
        installer._manager = mock_manager
        installer.install_tool = MagicMock(
            return_value=InstallResult(tool_name="tool1", success=True, method="pip")
        )

        progress = ParallelInstallProgress(total=2)
        _results = installer._batch_pip_install(["tool1", "tool2"], progress)

        # Should fall back to individual installs
        assert installer.install_tool.call_count == 2


class TestInstallToolThreadsafe:
    """Tests for thread-safe tool installation wrapper."""

    def test_returns_cancelled_when_cancelled(self):
        """Test that cancelled progress returns cancelled result."""
        from scripts.cli.tool_installer import ToolInstaller

        with patch.object(ToolInstaller, "__init__", return_value=None):
            installer = ToolInstaller()
            progress = ParallelInstallProgress(total=1)
            progress.cancel()

            result = installer._install_tool_threadsafe("tool1", progress)

            assert not result.success
            assert "cancelled" in result.message.lower()

    def test_wraps_exceptions(self):
        """Test that exceptions are caught and returned as failed results."""
        from scripts.cli.tool_installer import ToolInstaller

        with patch.object(ToolInstaller, "__init__", return_value=None):
            installer = ToolInstaller()
            installer.install_tool = MagicMock(side_effect=RuntimeError("Test error"))

            progress = ParallelInstallProgress(total=1)
            result = installer._install_tool_threadsafe("tool1", progress)

            assert not result.success
            assert "Test error" in result.message


def _installed_status() -> MagicMock:
    """A ToolStatus stand-in that install_tools_parallel will skip.

    The skip needs `installed` AND no `version_error`; a bare MagicMock's
    `version_error` is itself a truthy MagicMock, which would send the tool on
    to a real install instead.
    """
    status = MagicMock()
    status.installed = True
    status.installed_version = "1.0.0"
    status.version_error = None
    return status


class TestInstallToolsParallel:
    """Tests for the main parallel installation function."""

    def test_empty_tool_list(self):
        """An empty tool list installs nothing."""
        from scripts.cli.tool_installer import ToolInstaller

        # Create mock installer
        mock_registry = MagicMock()
        mock_manager = MagicMock()

        installer = ToolInstaller.__new__(ToolInstaller)
        installer._registry = mock_registry
        installer._manager = mock_manager

        progress = installer.install_tools_parallel([], show_progress=False)

        assert progress.total == 0
        mock_manager.check_tool.assert_not_called()

    def test_deduplication(self):
        """Test that duplicate tools are deduplicated."""
        from scripts.cli.tool_installer import ToolInstaller

        # Create mock installer
        mock_registry = MagicMock()
        mock_manager = MagicMock()

        # All tools already installed
        mock_manager.check_tool.return_value = _installed_status()

        installer = ToolInstaller.__new__(ToolInstaller)
        installer._registry = mock_registry
        installer._manager = mock_manager

        progress = installer.install_tools_parallel(
            ["tool1", "tool1", "tool2", "tool1"],
            skip_installed=True,
            show_progress=False,
        )

        # Should only check 2 unique tools
        assert mock_manager.check_tool.call_count == 2
        assert progress.total == 2

    def test_all_tools_skipped(self):
        """Test when all tools are already installed."""
        from scripts.cli.tool_installer import ToolInstaller

        # Create mock installer
        mock_registry = MagicMock()
        mock_manager = MagicMock()

        mock_manager.check_tool.return_value = _installed_status()

        installer = ToolInstaller.__new__(ToolInstaller)
        installer._registry = mock_registry
        installer._manager = mock_manager

        progress = installer.install_tools_parallel(
            ["tool1", "tool2"],
            skip_installed=True,
            show_progress=False,
        )

        assert progress.skipped == 2
        assert progress.successful == 0
        assert progress.failed == 0


class TestMaxWorkersLimit:
    """Tests for max_workers limit enforcement."""

    def test_max_workers_capped_at_8(self):
        """Test that max_workers is capped at 8."""
        from scripts.cli.tool_installer import ToolInstaller

        # Create mock installer
        mock_registry = MagicMock()
        mock_manager = MagicMock()

        # A binary tool (no PyPI package), so it reaches the install stage
        tool_info = MagicMock()
        tool_info.pypi_package = None
        mock_registry.get_tool.return_value = tool_info

        installer = ToolInstaller.__new__(ToolInstaller)
        installer._registry = mock_registry
        installer._manager = mock_manager
        installer._install_without_progress = MagicMock()

        # Even if user requests 100 workers, it should be capped
        installer.install_tools_parallel(
            ["tool1"],
            max_workers=100,  # Should be capped to 8
            show_progress=False,
        )

        installer._install_without_progress.assert_called_once()
        pip_tools, other_tools, _progress, max_workers = (
            installer._install_without_progress.call_args.args
        )
        assert (pip_tools, other_tools) == ([], ["tool1"])
        assert max_workers == 8


# #1696: what a bare `jmo tools install` skips. Its list is made by
# `needs_install`, and the install paths skipped by `installed` instead, so
# yara-x, whose engine imports while the rules JMo fetches for it are missing,
# was dropped before install_tool, the one place that fetches them.

BOTH_PATHS = pytest.mark.parametrize(
    "sequential", [False, True], ids=["parallel", "sequential"]
)


def _installed(name: str, **fields) -> ToolStatus:
    return ToolStatus(name=name, **({"installed": True} | fields))


#: yara-x as `ToolManager.check_tool` reads it with its engine and no pinned rules.
YARA_X_WITHOUT_RULES = _installed(
    "yara-x",
    installed_version="1.24.0",
    execution_ready=False,
    missing_deps=["yara-rules"],
)


def _bare_install(statuses: dict[str, ToolStatus], sequential: bool):
    """Install `statuses` as a bare `jmo tools install` does, `--sequential` or not.

    The registry is the real one, which has no row for yara-x: a MagicMock
    registry gives every tool a PyPI package and sends yara-x to the pip batch.
    install_tool and the pip batch only record what reaches them.
    """
    from scripts.cli.tool_installer import ToolInstaller

    manager = MagicMock()
    manager.check_tool.side_effect = statuses.__getitem__
    installer = ToolInstaller(registry=ToolRegistry(), manager=manager)
    with (
        patch.object(
            installer,
            "install_tool",
            side_effect=lambda name, *a, **k: InstallResult(
                tool_name=name, success=True, method="binary"
            ),
        ) as install,
        patch.object(installer, "_batch_pip_install", return_value=[]) as batch,
    ):
        if sequential:
            progress = installer.install_tools(list(statuses))
        else:
            progress = installer.install_tools_parallel(
                list(statuses), skip_installed=True, show_progress=False
            )
    return progress, install, batch


@BOTH_PATHS
def test_yara_x_without_its_rules_reaches_install_tool(sequential):
    progress, install, batch = _bare_install(
        {
            "yara-x": YARA_X_WITHOUT_RULES,
            "trivy": _installed("trivy", installed_version="0.74.0"),
        },
        sequential,
    )

    assert "yara-x" not in [t for c in batch.call_args_list for t in c.args[0]]
    assert [c.args[0] for c in install.call_args_list] == ["yara-x"]
    methods = {r.tool_name: r.method for r in progress.results}
    assert methods == {"yara-x": "binary", "trivy": "skipped"}


@BOTH_PATHS
def test_an_installed_tool_that_needs_nothing_is_skipped_as_before(sequential):
    progress, install, _ = _bare_install(
        {"trivy": _installed("trivy", installed_version="0.74.0")}, sequential
    )

    install.assert_not_called()
    assert progress.skipped == 1
    assert progress.results == [
        InstallResult(
            tool_name="trivy",
            success=True,
            method="skipped",
            message="Already installed (v0.74.0)",
            version_installed="0.74.0",
        )
    ]


@BOTH_PATHS
def test_zap_without_java_is_still_skipped(sequential):
    """Installed, and unable to run for a reason this command cannot repair:
    Java is a command a user installs, not something JMo fetches."""
    zap = _installed(
        "zap",
        installed_version="2.17.0",
        execution_ready=False,
        execution_warning="Missing: java",
        missing_deps=["java"],
    )

    progress, install, _ = _bare_install({"zap": zap}, sequential)

    install.assert_not_called()
    assert [r.method for r in progress.results] == ["skipped"]


def test_the_parallel_path_still_reinstalls_a_tool_that_crashed_at_its_probe():
    crashed = _installed("trivy", version_error="startup crash: ImportError")

    progress, install, _ = _bare_install({"trivy": crashed}, sequential=False)

    assert [c.args[0] for c in install.call_args_list] == ["trivy"]
    assert progress.skipped == 0
