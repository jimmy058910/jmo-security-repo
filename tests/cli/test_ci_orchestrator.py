"""
Tests for ci_orchestrator.py - CI command orchestration.

Coverage targets:
- cmd_ci orchestrates scan + report
- ScanArgs adapter with all attributes
- ReportArgs adapter with all attributes
- Return exit code from report command
- Default values for missing attributes
- Path conversion for results_dir
- All target types (repo, image, IaC, web, GitLab, K8s)
- History database flags
- Policy flags
- Output format flags
"""

import argparse
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli.ci_orchestrator import SCAN_WROTE_RESULTS, cmd_ci
from scripts.core.tool_registry import TOOL_MATRIX


@pytest.fixture
def minimal_args():
    """Create minimal CI arguments."""

    class Args:
        repo = "/path/to/repo"
        results_dir = "results"
        config = "jmo.yml"

    return Args()


@pytest.fixture
def complete_args():
    """Create complete CI arguments with all possible fields."""

    class Args:
        # Repository scanning
        repo = "/path/to/repo"
        repos_dir = "/path/to/repos"
        targets = "/path/to/targets.txt"
        # Container image scanning
        image = ["nginx:latest"]
        images_file = "/path/to/images.txt"
        # IaC scanning
        terraform_state = "/path/to/terraform.tfstate"
        cloudformation = "/path/to/cloudformation.yaml"
        k8s_manifest = "/path/to/k8s.yaml"
        # Web app/API scanning
        url = "https://example.com"
        urls_file = "/path/to/urls.txt"
        api_spec = "/path/to/api.yaml"
        # GitLab integration
        gitlab_url = "https://gitlab.com"
        gitlab_token = "glpat-token"
        gitlab_repo = "myrepo"
        # Kubernetes cluster scanning
        k8s_context = "minikube"
        k8s_namespace = "default"
        k8s_all_namespaces = True
        # Other options
        results_dir = "results-custom"
        config = "custom-jmo.yml"
        tools = ["trivy", "semgrep"]
        timeout = 900
        threads = 8
        allow_missing_tools = True
        log_level = "DEBUG"
        human_logs = True
        # History database flags
        store_history = True
        history_db = "/path/to/history.db"
        # Report options
        fail_on = "HIGH"
        profile = True
        json = True
        md = True
        html = True
        sarif = True
        yaml = True
        # Policy flags
        policies = ["no_high_severity", "require_cwe"]
        fail_on_policy_violation = True

    return Args()


def test_cmd_ci_minimal_args(minimal_args):
    """Test cmd_ci with minimal arguments."""
    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        rc = cmd_ci(minimal_args, mock_scan, mock_report)

    # Verify scan was called
    assert mock_scan.called
    scan_args = mock_scan.call_args[0][0]
    assert scan_args.repo == "/path/to/repo"
    assert scan_args.results_dir == "results"
    assert scan_args.config == "jmo.yml"

    # Verify report was called
    assert mock_report.called
    report_args = mock_report.call_args[0][0]
    assert report_args.results_dir == "results"
    assert report_args.config == "jmo.yml"

    # Verify return code from report
    assert rc == 0


def test_cmd_ci_complete_args(complete_args):
    """Test cmd_ci with all possible arguments."""
    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=2)

    with patch("scripts.cli.jmo._log"):
        rc = cmd_ci(complete_args, mock_scan, mock_report)

    # Verify scan was called with all arguments
    scan_args = mock_scan.call_args[0][0]
    assert scan_args.repo == "/path/to/repo"
    assert scan_args.repos_dir == "/path/to/repos"
    assert scan_args.targets == "/path/to/targets.txt"
    assert scan_args.image == ["nginx:latest"]
    assert scan_args.images_file == "/path/to/images.txt"
    assert scan_args.terraform_state == "/path/to/terraform.tfstate"
    assert scan_args.cloudformation == "/path/to/cloudformation.yaml"
    assert scan_args.k8s_manifest == "/path/to/k8s.yaml"
    assert scan_args.url == "https://example.com"
    assert scan_args.urls_file == "/path/to/urls.txt"
    assert scan_args.api_spec == "/path/to/api.yaml"
    assert scan_args.gitlab_url == "https://gitlab.com"
    assert scan_args.gitlab_token == "glpat-token"
    assert scan_args.gitlab_repo == "myrepo"
    assert scan_args.k8s_context == "minikube"
    assert scan_args.k8s_namespace == "default"
    assert scan_args.k8s_all_namespaces is True
    assert scan_args.results_dir == "results-custom"
    assert scan_args.config == "custom-jmo.yml"
    assert scan_args.tools == ["trivy", "semgrep"]
    assert scan_args.timeout == 900
    assert scan_args.threads == 8
    assert scan_args.allow_missing_tools is True
    assert scan_args.log_level == "DEBUG"
    assert scan_args.human_logs is True
    assert scan_args.store_history is True
    assert scan_args.history_db == "/path/to/history.db"

    # Verify report was called with all arguments
    report_args = mock_report.call_args[0][0]
    assert report_args.results_dir == "results-custom"
    assert report_args.results_dir_pos == "results-custom"
    assert report_args.results_dir_opt == "results-custom"
    assert report_args.out is None
    assert report_args.config == "custom-jmo.yml"
    assert report_args.fail_on == "HIGH"
    assert report_args.profile is True
    assert report_args.threads == 8
    assert report_args.log_level == "DEBUG"
    assert report_args.human_logs is True
    assert report_args.json is True
    assert report_args.md is True
    assert report_args.html is True
    assert report_args.sarif is True
    assert report_args.yaml is True
    assert report_args.store_history is True
    assert report_args.history_db == "/path/to/history.db"
    assert report_args.policies == ["no_high_severity", "require_cwe"]
    assert report_args.fail_on_policy_violation is True

    # Verify return code from report (not scan)
    assert rc == 2


def test_cmd_ci_return_codes():
    """Test cmd_ci returns exit code from report command."""

    class Args:
        repo = "/repo"
        results_dir = "results"
        config = "jmo.yml"

    for expected_rc in [0, 1, 2]:
        mock_scan = MagicMock(return_value=0)
        mock_report = MagicMock(return_value=expected_rc)

        with patch("scripts.cli.jmo._log"):
            rc = cmd_ci(Args(), mock_scan, mock_report)

        assert rc == expected_rc


def test_cmd_ci_scan_args_defaults():
    """A sparse caller still gets the attributes the scan phase cannot do without.

    This used to enumerate the 26 fields `ScanArgs` manufactured, and that is
    precisely why the drift it should have caught was invisible: a test that
    lists what the mirror *set* has no way to notice what it did not.
    `--skip-tools`, `--resume`, `--no-resume`, `--no-store-raw-findings`,
    `--encrypt-findings` and `--collect-metadata` were all absent from both the
    mirror and this list, and both were green.

    The forwarder now copies the caller's namespace, so absent stays absent and
    the consumers' own `getattr` defaults apply. Only the attributes read as a
    bare `args.X` must be filled in -- see `test_ci_arg_forwarding.py`, which
    derives that set from the consumers rather than restating it.
    """

    class Args:
        repo = "/repo"

    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    scan_args = mock_scan.call_args[0][0]
    assert scan_args.repo == "/repo"
    assert scan_args.results_dir == "results"
    assert scan_args.config == "jmo.yml"
    # Not supplied by the caller and not read without a default: left absent
    # rather than invented, so nothing masks a flag that failed to arrive.
    assert not hasattr(scan_args, "gitlab_token")


def test_cmd_ci_report_args_defaults():
    """As above, for the report phase.

    `results_dir` is normalized through `Path` and mirrored onto the positional
    and optional dests `jmo report` reads; `out` is forced to None so reports
    land in `<results>/summaries`.
    """

    class Args:
        results_dir = "results"

    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    report_args = mock_report.call_args[0][0]
    assert report_args.results_dir == "results"
    assert report_args.results_dir_pos == "results"
    assert report_args.results_dir_opt == "results"
    assert report_args.out is None
    assert report_args.config == "jmo.yml"
    assert report_args.fail_on is None
    assert report_args.profile is False
    assert report_args.threads is None
    assert report_args.policies is None


def test_cmd_ci_results_dir_path_conversion():
    """Test ReportArgs converts results_dir to string."""

    class Args:
        results_dir = Path("/path/to/results")

    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    report_args = mock_report.call_args[0][0]
    # Path should be converted to string (platform-independent check)
    assert isinstance(report_args.results_dir, str)
    assert "path" in report_args.results_dir.lower()
    assert "results" in report_args.results_dir.lower()


def test_cmd_ci_calls_scan_then_report():
    """Test cmd_ci calls scan before report."""
    call_order = []

    def mock_scan(args):
        call_order.append("scan")
        return 0

    def mock_report(args, log_fn):
        call_order.append("report")
        return 0

    class Args:
        repo = "/repo"
        results_dir = "results"

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    assert call_order == ["scan", "report"]


def test_cmd_ci_report_receives_log_function():
    """Test cmd_ci passes _log function to cmd_report."""
    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    class Args:
        repo = "/repo"
        results_dir = "results"

    with patch("scripts.cli.jmo._log") as mock_log:
        cmd_ci(Args(), mock_scan, mock_report)

    # Verify report was called with 2 arguments (args, log_fn)
    assert mock_report.call_count == 1
    assert len(mock_report.call_args[0]) == 2
    # Second argument should be _log function
    assert mock_report.call_args[0][1] == mock_log


def test_cmd_ci_container_image_args():
    """Test cmd_ci with container image scanning arguments."""

    class Args:
        image = ["nginx:latest"]
        images_file = "/path/to/images.txt"
        results_dir = "results"

    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    scan_args = mock_scan.call_args[0][0]
    assert scan_args.image == ["nginx:latest"]
    assert scan_args.images_file == "/path/to/images.txt"


def test_cmd_ci_iac_args():
    """Test cmd_ci with IaC scanning arguments."""

    class Args:
        terraform_state = "/path/to/terraform.tfstate"
        cloudformation = "/path/to/cloudformation.yaml"
        k8s_manifest = "/path/to/k8s.yaml"
        results_dir = "results"

    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    scan_args = mock_scan.call_args[0][0]
    assert scan_args.terraform_state == "/path/to/terraform.tfstate"
    assert scan_args.cloudformation == "/path/to/cloudformation.yaml"
    assert scan_args.k8s_manifest == "/path/to/k8s.yaml"


def test_cmd_ci_web_scanning_args():
    """Test cmd_ci with web app/API scanning arguments."""

    class Args:
        url = "https://example.com"
        urls_file = "/path/to/urls.txt"
        api_spec = "/path/to/api.yaml"
        results_dir = "results"

    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    scan_args = mock_scan.call_args[0][0]
    assert scan_args.url == "https://example.com"
    assert scan_args.urls_file == "/path/to/urls.txt"
    assert scan_args.api_spec == "/path/to/api.yaml"


def test_cmd_ci_gitlab_args():
    """Test cmd_ci with GitLab integration arguments."""

    class Args:
        gitlab_url = "https://gitlab.com"
        gitlab_token = "glpat-token"
        gitlab_repo = "myrepo"
        results_dir = "results"

    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    scan_args = mock_scan.call_args[0][0]
    assert scan_args.gitlab_url == "https://gitlab.com"
    assert scan_args.gitlab_token == "glpat-token"
    assert scan_args.gitlab_repo == "myrepo"


def test_cmd_ci_k8s_args():
    """Test cmd_ci with Kubernetes cluster scanning arguments."""

    class Args:
        k8s_context = "minikube"
        k8s_namespace = "default"
        k8s_all_namespaces = True
        results_dir = "results"

    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    scan_args = mock_scan.call_args[0][0]
    assert scan_args.k8s_context == "minikube"
    assert scan_args.k8s_namespace == "default"
    assert scan_args.k8s_all_namespaces is True


def test_cmd_ci_history_database_args():
    """Test cmd_ci with history database arguments."""

    class Args:
        store_history = True
        history_db = "/path/to/history.db"
        results_dir = "results"
        repo = "/repo"

    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    scan_args = mock_scan.call_args[0][0]
    assert scan_args.store_history is True
    assert scan_args.history_db == "/path/to/history.db"

    report_args = mock_report.call_args[0][0]
    assert report_args.store_history is True
    assert report_args.history_db == "/path/to/history.db"


def test_cmd_ci_policy_args():
    """Test cmd_ci with policy arguments."""

    class Args:
        policies = ["no_high_severity", "require_cwe"]
        fail_on_policy_violation = True
        results_dir = "results"
        repo = "/repo"

    mock_scan = MagicMock(return_value=0)
    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        cmd_ci(Args(), mock_scan, mock_report)

    report_args = mock_report.call_args[0][0]
    assert report_args.policies == ["no_high_severity", "require_cwe"]
    assert report_args.fail_on_policy_violation is True


# `test_cmd_ci_output_format_args` was deleted here. `ReportArgs` set five
# fields -- `json`, `md`, `html`, `sarif`, `yaml` -- under a comment reading
# "Output format flags (used by report_orchestrator)". Measured: no parser
# defines any of them (`jmo report` has 11 dests, `jmo ci` 40, none of these),
# and `report_orchestrator` reads none of them; the only `getattr(args, "json")`
# calls in `scripts/cli/` are in `history_commands`, `tool_commands` and
# `validate_commands`. Which report formats are written is decided by
# `cfg.outputs`, guarded since chunk 10 by `KNOWN_OUTPUTS`.
#
# The test asserted the mirror had copied the five fields, which it always had,
# so it was green for a contract that did not exist on either side of the copy.


class TestStrictVersions:
    """Tests for strict_versions CI mode."""

    def test_strict_versions_no_drift(self):
        """Test strict_versions passes when no version drift."""

        class Args:
            strict_versions = True
            repo = "/repo"
            results_dir = "results"

        mock_scan = MagicMock(return_value=0)
        mock_report = MagicMock(return_value=0)
        mock_manager = MagicMock()
        mock_manager.get_version_drift.return_value = []

        with (
            patch("scripts.cli.jmo._log"),
            patch("scripts.cli.tool_manager.ToolManager", return_value=mock_manager),
        ):
            rc = cmd_ci(Args(), mock_scan, mock_report)

        assert rc == 0
        assert mock_scan.called
        assert mock_report.called

    def test_strict_versions_tools_behind_fails(self):
        """Test strict_versions fails when tools are behind expected versions."""

        class Args:
            strict_versions = True
            repo = "/repo"
            results_dir = "results"

        mock_scan = MagicMock(return_value=0)
        mock_report = MagicMock(return_value=0)
        mock_manager = MagicMock()
        mock_manager.get_version_drift.return_value = [
            {
                "tool": "trivy",
                "installed": "0.49.0",
                "expected": "0.50.0",
                "direction": "behind",
                "critical": True,
            },
            {
                "tool": "semgrep",
                "installed": "1.59.0",
                "expected": "1.60.0",
                "direction": "behind",
                "critical": False,
            },
        ]

        with (
            patch("scripts.cli.jmo._log"),
            patch("scripts.cli.tool_manager.ToolManager", return_value=mock_manager),
            patch("sys.stderr"),
        ):
            rc = cmd_ci(Args(), mock_scan, mock_report)

        # Should fail with return code 1
        assert rc == 1
        # Scan and report should NOT be called
        assert not mock_scan.called
        assert not mock_report.called

    def test_strict_versions_tools_unknown_fails(self):
        """Test strict_versions fails when tool versions are unknown."""

        class Args:
            strict_versions = True
            repo = "/repo"
            results_dir = "results"

        mock_scan = MagicMock(return_value=0)
        mock_report = MagicMock(return_value=0)
        mock_manager = MagicMock()
        mock_manager.get_version_drift.return_value = [
            {
                "tool": "custom-tool",
                "installed": "unknown",
                "expected": "1.0.0",
                "direction": "unknown",
                "critical": False,
            },
        ]

        with (
            patch("scripts.cli.jmo._log"),
            patch("scripts.cli.tool_manager.ToolManager", return_value=mock_manager),
            patch("sys.stderr"),
        ):
            rc = cmd_ci(Args(), mock_scan, mock_report)

        assert rc == 1
        assert not mock_scan.called

    def test_strict_versions_tools_ahead_passes(self):
        """Test strict_versions passes when tools are ahead (OK)."""

        class Args:
            strict_versions = True
            repo = "/repo"
            results_dir = "results"

        mock_scan = MagicMock(return_value=0)
        mock_report = MagicMock(return_value=0)
        mock_manager = MagicMock()
        mock_manager.get_version_drift.return_value = [
            {
                "tool": "trivy",
                "installed": "0.51.0",
                "expected": "0.50.0",
                "direction": "ahead",
                "critical": True,
            },
        ]

        with (
            patch("scripts.cli.jmo._log"),
            patch("scripts.cli.tool_manager.ToolManager", return_value=mock_manager),
            patch("sys.stderr"),
        ):
            rc = cmd_ci(Args(), mock_scan, mock_report)

        # Should pass - ahead is OK
        assert rc == 0
        assert mock_scan.called
        assert mock_report.called

    @pytest.mark.parametrize(
        ("cfg_body", "tools", "skip_tools", "expected"),
        [
            (None, None, None, list(TOOL_MATRIX)),
            ("tools: [trivy, hadolint]\n", None, None, ["trivy", "hadolint"]),
            ("tools: [hadolint]\n", ["trivy", "semgrep"], ["semgrep"], ["trivy"]),
        ],
        ids=["matrix-by-default", "config-tools", "cli-tools-minus-skipped"],
    )
    def test_strict_versions_checks_the_resolved_tools(
        self, tmp_path, cfg_body, tools, skip_tools, expected
    ):
        """The versions checked are the tools this run will use.

        Same resolution as the scan: `--tools`, else jmo.yml `tools:`, else
        TOOL_MATRIX, minus `--skip-tools`. Checking a wider set fails CI on a
        tool that was never going to run; a narrower one passes a stale one.
        """
        cfg = tmp_path / "jmo.yml"
        if cfg_body is not None:
            cfg.write_bytes(cfg_body.encode("utf-8"))

        args = argparse.Namespace(
            strict_versions=True,
            config=str(cfg),
            tools=tools,
            skip_tools=skip_tools,
            repo="/repo",
            results_dir="results",
        )
        mock_manager = MagicMock()
        mock_manager.get_version_drift.return_value = []

        with (
            patch("scripts.cli.jmo._log"),
            patch("scripts.cli.tool_manager.ToolManager", return_value=mock_manager),
        ):
            cmd_ci(args, MagicMock(return_value=0), MagicMock(return_value=0))

        mock_manager.get_version_drift.assert_called_once_with(expected)

    def test_strict_versions_mixed_drift(self):
        """Test strict_versions with mixed ahead/behind drift."""

        class Args:
            strict_versions = True
            repo = "/repo"
            results_dir = "results"

        mock_scan = MagicMock(return_value=0)
        mock_report = MagicMock(return_value=0)
        mock_manager = MagicMock()
        # Some tools ahead, some behind - should fail because of behind
        mock_manager.get_version_drift.return_value = [
            {
                "tool": "trivy",
                "installed": "0.51.0",
                "expected": "0.50.0",
                "direction": "ahead",
                "critical": True,
            },
            {
                "tool": "semgrep",
                "installed": "1.58.0",
                "expected": "1.60.0",
                "direction": "behind",
                "critical": False,
            },
        ]

        with (
            patch("scripts.cli.jmo._log"),
            patch("scripts.cli.tool_manager.ToolManager", return_value=mock_manager),
            patch("sys.stderr"),
        ):
            rc = cmd_ci(Args(), mock_scan, mock_report)

        # Should fail because of behind tool
        assert rc == 1
        assert not mock_scan.called

    def test_strict_versions_false_skips_check(self):
        """Test that strict_versions=False skips version check."""

        class Args:
            strict_versions = False
            repo = "/repo"
            results_dir = "results"

        mock_scan = MagicMock(return_value=0)
        mock_report = MagicMock(return_value=0)

        with (
            patch("scripts.cli.jmo._log"),
            patch("scripts.cli.tool_manager.ToolManager") as mock_tm_class,
        ):
            rc = cmd_ci(Args(), mock_scan, mock_report)

        # ToolManager should not be instantiated
        assert not mock_tm_class.called
        assert rc == 0


@pytest.mark.parametrize("report_rc", [0, 1])
def test_a_scan_usage_error_stops_ci_before_the_report(minimal_args, report_rc):
    """`cmd_scan` exits 2 on a usage error (an unknown name in jmo.yml's
    `tools:`, `--dest` without `--tsv`) before it scans anything. The report
    would then read whatever an earlier run left in results/, store it in
    history as a new scan, and a failing threshold would replace the 2."""
    mock_scan = MagicMock(return_value=2)
    mock_report = MagicMock(return_value=report_rc)

    with patch("scripts.cli.jmo._log"):
        rc = cmd_ci(minimal_args, mock_scan, mock_report)

    assert rc == 2
    assert not mock_report.called, "the report ran over results no scan wrote"


def test_a_scan_stopped_by_ctrl_c_writes_no_report(minimal_args):
    """Decided 2026-11-05: after Ctrl-C a scan exits 130 with no report. `jmo
    ci` ran its report anyway, over the killed runs' partial output, and stored
    it in history as a scan. The real `cmd_scan` returns 130 before it marks
    this run's results written, so the stub does the same: the code passes
    through and is not turned into the 2 of a scan that wrote nothing."""

    def mock_scan(scan_args):
        setattr(scan_args, SCAN_WROTE_RESULTS, False)
        return 130

    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        rc = cmd_ci(minimal_args, mock_scan, mock_report)

    assert rc == 130
    assert not mock_report.called, "the report ran over a scan Ctrl-C stopped"


@pytest.mark.parametrize("scan_rc", [0, 1])
def test_a_scan_that_wrote_nothing_is_2_whatever_it_returned(minimal_args, scan_rc):
    """The guard behind the exit codes, which needs a stub: every exit the real
    `cmd_scan` takes before it writes returns 2 or 130, or marks that the scan
    raised (the class below). One added later might return something else, and
    over an earlier run's results its 1 would read as that run's findings and
    its 0 as a pass."""

    def mock_scan(scan_args):
        setattr(scan_args, SCAN_WROTE_RESULTS, False)
        return scan_rc

    mock_report = MagicMock(return_value=0)

    with patch("scripts.cli.jmo._log"):
        rc = cmd_ci(minimal_args, mock_scan, mock_report)

    assert rc == 2
    assert not mock_report.called, "the report ran over results no scan wrote"


class TestAScanThatWroteNothing:
    """`jmo scan` and `jmo ci` through the real `cmd_scan`, at every exit it
    takes before this run writes its `.scan_metadata.json`.

    Over a results directory an earlier run filled, the report would read that
    run's results and store them in history as a new scan. Measured before
    #1699's fix: a rejected `--repo` exited 1, stored a second history row and
    rewrote `summaries/`. So the report is skipped.

    Each exits 2: nothing was checked, and to a `--fail-on` gate 1 means a
    finding reached the threshold. Skipping the report first returned the
    scan's 1, and the tests here ran only over an earlier scan, where the old
    code gave 1 too. On an empty results directory the report had refused with
    2, which is what `jmo ci --repo <missing>` exited before. So each case runs
    over both. There are two exceptions. A scan that raised is a runtime error,
    which exits 1 with `--allow-missing-tools` as it does without it. Ctrl-C at
    the install prompt exits 130, as it does during a scan.

    `jmo scan` went on exiting 1 at these exits after #1718 gave `jmo ci` its
    2, so the same mistake read differently in each (#1703). Every case now
    asks both commands and expects one answer.

    A fake `cmd_scan` cannot test this: it would only say what the fake was
    told to say."""

    @pytest.fixture(params=["over an earlier scan", "into an empty directory"])
    def ci(self, request, tmp_path, monkeypatch):
        import sys
        import types

        from scripts.cli import jmo
        from scripts.cli.tool_manager import ToolManager, ToolStatus

        project = tmp_path / "proj"
        project.mkdir()
        (project / "README.md").write_bytes(b"# proj\n")
        results = tmp_path / "results"
        earlier: bytes | None = None
        if request.param == "over an earlier scan":
            (results / "individual-repos" / "earlier").mkdir(parents=True)
            (results / "individual-repos" / "earlier" / "trivy.json").write_bytes(b"{}")
            earlier = b'{"tools": ["trivy"], "timestamp": "2026-01-01T00:00:00+00:00"}'
            (results / ".scan_metadata.json").write_bytes(earlier)

        monkeypatch.setattr(
            ToolManager,
            "check_tool",
            lambda _self, name, *_a, **_k: ToolStatus(name=name, installed=True),
        )
        # Nothing ever runs: a tool the scan reaches reads as not found.
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.tool_loop.find_tool", lambda *_a, **_k: None
        )
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("CI", "true")
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
        report = MagicMock(return_value=0)
        monkeypatch.setattr(jmo, "_cmd_report_impl", report)

        def run(
            *argv: str, command: str = "ci", tools: tuple[str, ...] = ("trivy",)
        ) -> int:
            full = [
                "jmo",
                command,
                *argv,
                "--tools",
                *tools,
                "--results-dir",
                str(results),
                "--history-db",
                str(tmp_path / "history.db"),
            ]
            handler = {"scan": jmo.cmd_scan, "ci": jmo.cmd_ci}[command]
            with patch.object(sys, "argv", full):
                return handler(jmo.parse_args())

        def both(*argv: str, **kw) -> dict[str, int]:
            """Each command's exit code, `jmo scan` first. In these cases
            neither writes `.scan_metadata.json`, though a scan that raised
            leaves its checkpoint."""
            return {name: run(*argv, command=name, **kw) for name in ("scan", "ci")}

        def metadata() -> bytes | None:
            path = results / ".scan_metadata.json"
            return path.read_bytes() if path.exists() else None

        return types.SimpleNamespace(
            run=run,
            both=both,
            report=report,
            project=project,
            earlier=earlier,
            metadata=metadata,
        )

    def test_every_target_rejected(self, ci, tmp_path):
        missing = str(tmp_path / "does-not-exist")
        assert ci.both("--repo", missing) == {"scan": 2, "ci": 2}
        assert not ci.report.called, "the report ran over results no scan wrote"
        assert ci.metadata() == ci.earlier

    def test_no_target_at_all(self, ci):
        assert ci.both() == {"scan": 2, "ci": 2}
        assert not ci.report.called
        assert ci.metadata() == ci.earlier

    @pytest.mark.parametrize(
        ("answer", "code"),
        [("3", 2), (KeyboardInterrupt, 130)],
        ids=["choice-3", "ctrl-c"],
    )
    def test_stopping_at_the_install_prompt(self, ci, monkeypatch, answer, code):
        """Through the real pre-flight, as on a terminal. `[3]` is an answer:
        2. Ctrl-C exits 130 (decided 2026-11-28)."""
        from scripts.cli import jmo
        from scripts.cli.tool_manager import ToolManager, ToolStatus

        monkeypatch.setattr(
            ToolManager,
            "check_tool",
            lambda _self, name, *_a, **_k: ToolStatus(
                name=name, installed=name != "trivy"
            ),
        )
        for name in ("CI", "JMO_NON_INTERACTIVE", "DOCKER_CONTAINER"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setattr(jmo, "stream_is_tty", lambda _stream: True)
        monkeypatch.setattr(jmo, "_check_first_run", lambda: False)
        prompt = MagicMock(side_effect=[answer, answer])
        monkeypatch.setattr("builtins.input", prompt)

        codes = ci.both("--repo", str(ci.project), tools=("trivy", "hadolint"))

        assert codes == {"scan": code, "ci": code}
        assert prompt.call_count == 2, "each command must ask"
        assert not ci.report.called
        assert ci.metadata() == ci.earlier

    def test_nothing_to_scan_with(self, ci):
        with patch(
            "scripts.cli.jmo._check_scan_tools", return_value=(["trivy"], ["trivy"])
        ):
            codes = ci.both("--repo", str(ci.project), "--allow-missing-tools")
        assert codes == {"scan": 2, "ci": 2}
        assert not ci.report.called
        assert ci.metadata() == ci.earlier

    def test_the_scan_raised(self, ci):
        """A runtime error, which the exit-code table puts under 1. `cmd_scan`
        catches it only under `--allow-missing-tools`; the test below is the
        same error without that flag, where it propagates and the process
        exits 1. Both give 1, and neither reports an earlier run's results."""
        from scripts.cli.scan_orchestrator import ScanOrchestrator

        with patch.object(ScanOrchestrator, "scan_all", side_effect=RuntimeError("x")):
            codes = ci.both("--repo", str(ci.project), "--allow-missing-tools")
        assert codes == {"scan": 1, "ci": 1}
        assert not ci.report.called
        assert ci.metadata() == ci.earlier

    @pytest.mark.parametrize("command", ["scan", "ci"])
    def test_the_scan_raised_without_allow_missing_tools(self, ci, command):
        from scripts.cli.scan_orchestrator import ScanOrchestrator

        with (
            patch.object(ScanOrchestrator, "scan_all", side_effect=RuntimeError("x")),
            pytest.raises(RuntimeError),
        ):
            ci.run("--repo", str(ci.project), command=command)
        assert not ci.report.called
        assert ci.metadata() == ci.earlier

    @pytest.mark.parametrize("command", ["scan", "ci"])
    def test_a_scan_whose_target_failed_is_still_reported(self, ci, command):
        """The control: a scan that ran and wrote this run's results, whose
        failed target is part of the answer. It stays 1 and is reported."""
        assert ci.run("--repo", str(ci.project), command=command) == 1
        assert ci.report.call_count == 1
        assert ci.metadata() != ci.earlier
