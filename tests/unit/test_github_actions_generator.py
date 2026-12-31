"""Unit tests for GitHub Actions workflow generator.

Tests cover:
- Basic workflow generation
- Multi-target support (all 6 target types)
- Notification steps (Slack)
- SARIF upload step
- Artifact upload step
- Cron triggers
- YAML formatting
- Actionlint validation (if actionlint available)
"""

import shutil
import stat
import subprocess
import sys

import pytest
import yaml

from scripts.core.schedule_manager import (
    BackendConfig,
    JobTemplateSpec,
    ScanSchedule,
    ScheduleMetadata,
    ScheduleSpec,
)
from scripts.core.workflow_generators.github_actions import (
    WORKFLOW_PERMISSIONS,
    GitHubActionsGenerator,
)


@pytest.fixture
def basic_schedule():
    """Create a basic schedule for testing."""
    return ScanSchedule(
        metadata=ScheduleMetadata(
            name="nightly-scan",
            labels={},
            annotations={"description": "Nightly security scan"},
            creationTimestamp="2025-10-31T00:00:00Z",
        ),
        spec=ScheduleSpec(
            schedule="0 2 * * *",
            timezone="UTC",
            suspend=False,
            backend=BackendConfig(type="github-actions"),
            jobTemplate=JobTemplateSpec(
                targets={"repositories": {"repos_dir": "~/repos"}},
                options={},
                results={},
                notifications={"enabled": False},
            ),
        ),
        status={},
    )


def test_basic_workflow_generation(basic_schedule):
    """Test basic workflow generation with minimal configuration."""
    generator = GitHubActionsGenerator()
    workflow_yaml = generator.generate(basic_schedule)

    # Parse YAML
    workflow = yaml.safe_load(workflow_yaml)

    # Verify structure
    assert workflow["name"] == "JMo Security Scan: nightly-scan"
    assert "on" in workflow
    assert workflow["on"]["schedule"] == [{"cron": "0 2 * * *"}]
    assert "workflow_dispatch" in workflow["on"]
    assert "permissions" in workflow
    assert workflow["permissions"]["contents"] == "read"
    assert workflow["permissions"]["security-events"] == "write"
    assert "jobs" in workflow
    assert "security-scan" in workflow["jobs"]


def test_multi_target_support():
    """Test workflow generation with all 6 target types."""
    schedule = ScanSchedule(
        metadata=ScheduleMetadata(
            name="comprehensive-scan",
            labels={},
            annotations={"description": "Scan all target types"},
            creationTimestamp="2025-10-31T00:00:00Z",
        ),
        spec=ScheduleSpec(
            schedule="0 3 * * *",
            timezone="UTC",
            suspend=False,
            backend=BackendConfig(type="github-actions"),
            jobTemplate=JobTemplateSpec(
                targets={
                    "repositories": {"repos_dir": "~/repos"},
                    "images": ["nginx:latest", "postgres:15"],
                    "iac": {"terraform_state": "terraform.tfstate"},
                    "web": {"urls": ["https://example.com"]},
                    "gitlab": {"repo": "mygroup/myrepo", "token": "secret"},
                    "kubernetes": {"context": "prod", "namespace": "default"},
                },
                options={},
                results={},
                notifications={"enabled": False},
            ),
        ),
        status={},
    )

    generator = GitHubActionsGenerator()
    workflow_yaml = generator.generate(schedule)
    workflow = yaml.safe_load(workflow_yaml)

    # Extract scan command from run step
    job = workflow["jobs"]["security-scan"]
    scan_step = [s for s in job["steps"] if "Run JMo Security Scan" in s["name"]][0]
    scan_cmd = scan_step["run"]

    # Verify all target types present.
    #
    # Only this one is quoted: every argument now goes through shlex.quote, and
    # `~` is the sole value here that shlex considers unsafe -- the eight
    # assertions below are unchanged, which is the evidence the quoting is
    # minimal rather than blanket. Quoting does suppress shell tilde expansion;
    # that trade-off, and why `~` was not usable in this position anyway, is
    # explained at tests/integration/test_schedule_cli.py and tracked in #926.
    assert "--repos-dir '~/repos'" in scan_cmd
    assert "--image nginx:latest" in scan_cmd
    assert "--image postgres:15" in scan_cmd
    assert "--terraform-state terraform.tfstate" in scan_cmd
    assert "--url https://example.com" in scan_cmd
    assert "--gitlab-repo mygroup/myrepo" in scan_cmd
    # The token goes by environment, never on the command line.
    assert "--gitlab-token" not in scan_cmd
    assert scan_step["env"] == {"GITLAB_TOKEN": "${{ secrets.GITLAB_TOKEN }}"}
    assert "--k8s-context prod" in scan_cmd
    assert "--k8s-namespace default" in scan_cmd
    # v2.0.0 has no scan profiles; `jmo scan` rejects --profile-name (exit 2).
    assert "--profile-name" not in scan_cmd


def test_notification_steps():
    """Test Slack notification steps generation."""
    schedule = ScanSchedule(
        metadata=ScheduleMetadata(
            name="notify-scan",
            labels={},
            annotations={"description": "Scan with Slack notifications"},
            creationTimestamp="2025-10-31T00:00:00Z",
        ),
        spec=ScheduleSpec(
            schedule="0 4 * * *",
            timezone="UTC",
            suspend=False,
            backend=BackendConfig(type="github-actions"),
            jobTemplate=JobTemplateSpec(
                targets={"repositories": {"repos_dir": "~/repos"}},
                options={},
                results={},
                notifications={
                    "enabled": True,
                    "channels": [
                        {
                            "type": "slack",
                            "url": "https://hooks.slack.com/...",
                            "events": ["failure", "success"],
                        }
                    ],
                },
            ),
        ),
        status={},
    )

    generator = GitHubActionsGenerator()
    workflow_yaml = generator.generate(schedule)
    workflow = yaml.safe_load(workflow_yaml)

    # Check notification steps present
    job = workflow["jobs"]["security-scan"]
    step_names = [s["name"] for s in job["steps"]]

    assert "Notify Slack on failure" in step_names
    assert "Notify Slack on success" in step_names

    # Verify failure step uses failure() condition
    failure_step = [s for s in job["steps"] if s["name"] == "Notify Slack on failure"][
        0
    ]
    assert failure_step["if"] == "failure()"
    assert failure_step["uses"] == "slackapi/slack-github-action@v4"

    # Verify success step uses success() condition
    success_step = [s for s in job["steps"] if s["name"] == "Notify Slack on success"][
        0
    ]
    assert success_step["if"] == "success()"


def test_sarif_upload_step(basic_schedule):
    """Test SARIF upload step for GitHub Security."""
    generator = GitHubActionsGenerator()
    workflow_yaml = generator.generate(basic_schedule)
    workflow = yaml.safe_load(workflow_yaml)

    # Verify SARIF upload step
    job = workflow["jobs"]["security-scan"]
    sarif_step = [s for s in job["steps"] if "Upload SARIF" in s["name"]][0]

    assert sarif_step["uses"] == "github/codeql-action/upload-sarif@v4"
    assert sarif_step["with"]["sarif_file"] == "results/summaries/findings.sarif"
    assert sarif_step["if"] == "always()"


def test_artifact_upload_step():
    """Test artifact upload step with retention policy."""
    schedule = ScanSchedule(
        metadata=ScheduleMetadata(
            name="artifact-scan",
            labels={},
            annotations={"description": "Scan with artifact upload"},
            creationTimestamp="2025-10-31T00:00:00Z",
        ),
        spec=ScheduleSpec(
            schedule="0 6 * * *",
            timezone="UTC",
            suspend=False,
            backend=BackendConfig(type="github-actions"),
            jobTemplate=JobTemplateSpec(
                targets={"repositories": {"repos_dir": "~/repos"}},
                options={},
                results={"retention_days": 30},
                notifications={"enabled": False},
            ),
        ),
        status={},
    )

    generator = GitHubActionsGenerator()
    workflow_yaml = generator.generate(schedule)
    workflow = yaml.safe_load(workflow_yaml)

    # Verify artifact upload step
    job = workflow["jobs"]["security-scan"]
    artifact_step = [s for s in job["steps"] if "Upload scan results" in s["name"]][0]

    assert artifact_step["uses"] == "actions/upload-artifact@v7"
    assert "artifact-scan" in artifact_step["with"]["name"]
    assert artifact_step["with"]["path"] == "results/summaries/"
    assert artifact_step["with"]["retention-days"] == 30
    assert artifact_step["if"] == "always()"


def test_cron_trigger():
    """Test cron trigger and manual workflow_dispatch."""
    schedule = ScanSchedule(
        metadata=ScheduleMetadata(
            name="cron-test",
            labels={},
            annotations={"description": "Test cron trigger"},
            creationTimestamp="2025-10-31T00:00:00Z",
        ),
        spec=ScheduleSpec(
            schedule="*/15 * * * *",  # Every 15 minutes
            timezone="UTC",
            suspend=False,
            backend=BackendConfig(type="github-actions"),
            jobTemplate=JobTemplateSpec(
                targets={"repositories": {"repos_dir": "~/repos"}},
                options={},
                results={},
                notifications={"enabled": False},
            ),
        ),
        status={},
    )

    generator = GitHubActionsGenerator()
    workflow_yaml = generator.generate(schedule)
    workflow = yaml.safe_load(workflow_yaml)

    # Verify triggers
    assert workflow["on"]["schedule"] == [{"cron": "*/15 * * * *"}]
    assert "workflow_dispatch" in workflow["on"]


def test_yaml_formatting(basic_schedule):
    """Test that generated YAML is valid and well-formatted."""
    generator = GitHubActionsGenerator()
    workflow_yaml = generator.generate(basic_schedule)

    # Parse and re-serialize to verify validity
    workflow = yaml.safe_load(workflow_yaml)
    _ = yaml.dump(workflow)  # Verify it can be re-serialized

    assert workflow is not None
    assert isinstance(workflow, dict)
    assert "name" in workflow
    assert "jobs" in workflow


@pytest.mark.skipif(
    not shutil.which("actionlint"), reason="Requires actionlint installed"
)
def test_actionlint_validation(basic_schedule):
    """Test that workflow passes actionlint validation.

    This test requires actionlint to be installed.
    Skip by default since it's an external dependency.
    """
    import subprocess
    import tempfile
    from pathlib import Path

    generator = GitHubActionsGenerator()
    workflow_yaml = generator.generate(basic_schedule)

    # Write to temporary file
    with tempfile.NamedTemporaryFile(
        encoding="utf-8", mode="w", suffix=".yml", delete=False
    ) as f:
        f.write(workflow_yaml)
        temp_file = Path(f.name)

    try:
        # Run actionlint
        result = subprocess.run(
            ["actionlint", str(temp_file)],
            capture_output=True,
            text=True,
            check=False,
        )

        # Should pass without errors
        assert result.returncode == 0, (
            f"actionlint failed: {result.stdout}\n{result.stderr}"
        )
    finally:
        temp_file.unlink()


@pytest.mark.skipif(sys.platform == "win32", reason="runs the step under sh")
def test_the_scan_step_mounts_a_checkout_whose_path_has_a_space(tmp_path):
    """`-v $(pwd):/workspace` left the substitution unquoted, so the shell split
    a checkout path holding a space into two arguments (shellcheck SC2046)."""
    import os
    import subprocess

    schedule = ScanSchedule.from_simple_args(
        name="nightly", cron="0 2 * * *", image="nginx:1.27"
    )
    workflow = yaml.safe_load(GitHubActionsGenerator().generate(schedule))
    (step,) = [
        s for s in workflow["jobs"]["security-scan"]["steps"] if "JMo" in s["name"]
    ]
    checkout = tmp_path / "my repo"
    checkout.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    docker.chmod(0o755)

    done = subprocess.run(
        ["sh", "-c", step["run"]],
        cwd=checkout,
        env={**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=60,
    )

    args = done.stdout.splitlines()
    assert done.returncode == 0, done.stderr
    assert args[args.index("-v") + 1] == f"{checkout}:/workspace"


# Written out: the constant compared with itself would prove nothing.
_PERMISSIONS_TEXT = """permissions:
  contents: read
  actions: read  # The SARIF upload needs it in a private repository
  security-events: write  # For the SARIF upload
"""
_FOLDER_STEP = {
    "name": "Open the results folder",
    "run": 'if [ -L results ]; then echo "results is a symbolic link, not opened" '
    ">&2; exit 1; fi; mkdir -p results && chmod 777 results",
}


def _exported(schedule, *slack_events: str) -> str:
    if slack_events:
        schedule.spec.jobTemplate.notifications = {
            "enabled": True,
            "channels": [{"type": "slack", "events": list(slack_events)}],
        }
    return GitHubActionsGenerator().generate(schedule)


def test_the_exported_workflow_declares_its_permissions_once_at_the_top(basic_schedule):
    """The SARIF upload needs `actions: read` too, in a private repository."""
    workflow = yaml.safe_load(_exported(basic_schedule))

    assert list(workflow) == ["name", "on", "permissions", "jobs"]
    assert list(workflow["permissions"].items()) == [
        ("contents", "read"),
        ("actions", "read"),
        ("security-events", "write"),
    ]
    assert [job for job in workflow["jobs"].values() if "permissions" in job] == []


def test_both_programs_write_one_permissions_text(basic_schedule):
    from scripts.cli.wizard_flows.config_models import WizardConfig
    from scripts.cli.wizard_generators import generate_github_actions

    text = _exported(basic_schedule)
    block = text[text.index("\npermissions:") + 1 : text.index("\njobs:") + 1]

    assert WORKFLOW_PERMISSIONS == _PERMISSIONS_TEXT
    assert block == _PERMISSIONS_TEXT
    for use_docker in (False, True):
        config = WizardConfig()
        config.use_docker = use_docker
        assert f"\n\n{_PERMISSIONS_TEXT}\njobs:\n" in generate_github_actions(config)


@pytest.mark.parametrize("slack_events", [(), ("failure", "success")])
def test_the_results_folder_is_opened_between_the_checkout_and_the_scan(
    basic_schedule, slack_events
):
    """The image runs as uid 1000 and the runner as uid 1001, so the container
    cannot make the folder in the checkout."""
    workflow = yaml.safe_load(_exported(basic_schedule, *slack_events))
    steps = workflow["jobs"]["security-scan"]["steps"]

    assert [step["name"] for step in steps] == [
        "Checkout code",
        "Open the results folder",
        "Run JMo Security Scan",
        "Upload scan results",
        "Upload SARIF to GitHub Security",
        *(f"Notify Slack on {event}" for event in slack_events),
    ]
    assert steps[1] == _FOLDER_STEP


def test_the_rest_of_the_exported_workflow_is_as_it_was(basic_schedule):
    workflow = yaml.safe_load(_exported(basic_schedule))
    del workflow["permissions"]
    workflow["jobs"]["security-scan"]["steps"].remove(_FOLDER_STEP)

    assert workflow == {
        "name": "JMo Security Scan: nightly-scan",
        "on": {"schedule": [{"cron": "0 2 * * *"}], "workflow_dispatch": {}},
        "jobs": {
            "security-scan": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {"name": "Checkout code", "uses": "actions/checkout@v7"},
                    {
                        "name": "Run JMo Security Scan",
                        "run": 'docker run --rm -v "$(pwd)":/workspace '
                        "ghcr.io/jimmy058910/jmo-security:latest scan "
                        "--repos-dir '~/repos' --results-dir /workspace/results "
                        "--human-logs",
                    },
                    {
                        "name": "Upload scan results",
                        "uses": "actions/upload-artifact@v7",
                        "with": {
                            "name": "jmo-results-nightly-scan-${{ github.run_number }}",
                            "path": "results/summaries/",
                            "retention-days": 90,
                        },
                        "if": "always()",
                    },
                    {
                        "name": "Upload SARIF to GitHub Security",
                        "uses": "github/codeql-action/upload-sarif@v4",
                        "with": {"sarif_file": "results/summaries/findings.sarif"},
                        "if": "always()",
                    },
                ],
            }
        },
    }


def _run_folder_step(schedule, checkout) -> subprocess.CompletedProcess:
    """The step's own command, from a generated workflow, as a runner starts it."""
    steps = yaml.safe_load(_exported(schedule))["jobs"]["security-scan"]["steps"]
    (run,) = [step["run"] for step in steps if step["name"] == _FOLDER_STEP["name"]]
    return subprocess.run(
        ["sh", "-e", "-c", run],
        cwd=checkout,
        capture_output=True,
        text=True,
        timeout=60,
    )


runs_sh = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None,
    reason="runs the step under a real sh, and reads Unix modes",
)


@runs_sh
@pytest.mark.parametrize("there", [False, True], ids=["no-folder", "folder"])
def test_the_folder_step_opens_the_folder_of_the_checkout(
    basic_schedule, there, tmp_path
):
    results = tmp_path / "results"
    if there:
        results.mkdir(mode=0o700)

    done = _run_folder_step(basic_schedule, tmp_path)

    assert (done.returncode, done.stderr) == (0, "")
    assert stat.S_IMODE(results.stat().st_mode) == 0o777


@runs_sh
@pytest.mark.parametrize("target", ["sibling", "gone"])
def test_the_folder_step_opens_nothing_behind_a_link(basic_schedule, target, tmp_path):
    """The repository can hold a link named `results`. `chmod` follows it, and
    opened a folder outside the checkout to every user."""
    checkout, sibling = tmp_path / "checkout", tmp_path / "sibling"
    checkout.mkdir()
    sibling.mkdir(mode=0o700)
    try:
        (checkout / "results").symlink_to(f"../{target}", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this system does not let the test make a symbolic link")

    done = _run_folder_step(basic_schedule, checkout)

    assert done.returncode == 1
    assert "results is a symbolic link, not opened" in done.stderr
    assert stat.S_IMODE(sibling.stat().st_mode) == 0o700
    assert {path.name for path in tmp_path.iterdir()} == {"checkout", "sibling"}
