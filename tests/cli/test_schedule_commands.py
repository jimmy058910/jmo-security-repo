"""Unit tests for jmo schedule command handlers.

Tests cover all 9 schedule subcommands:
- create: Create new schedule
- list: List all schedules
- get: Get schedule details
- update: Update schedule
- export: Export workflow file
- install: Install to local cron
- uninstall: Remove from cron
- delete: Delete schedule
- validate: Validate schedule configuration

Architecture Note:
- Tests use mock ScheduleManager to avoid file I/O
- Tests use mock CronInstaller to avoid system crontab changes
- Tests use mock workflow generators for export tests
"""

import json
import sys
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import yaml

from scripts.cli.schedule_commands import (
    _cmd_schedule_create,
    _cmd_schedule_delete,
    _cmd_schedule_export,
    _cmd_schedule_get,
    _cmd_schedule_install,
    _cmd_schedule_list,
    _cmd_schedule_uninstall,
    _cmd_schedule_update,
    _cmd_schedule_validate,
    cmd_schedule,
)
from scripts.core.cron_installer import (
    CronInstallError,
    CronNotAvailableError,
    UnsupportedPlatformError,
)
from scripts.core.schedule_manager import (
    BackendConfig,
    JobTemplateSpec,
    ScanSchedule,
    ScheduleManager,
    ScheduleMetadata,
    ScheduleSpec,
    ScheduleStatus,
)


def create_mock_args(**kwargs: Any) -> MagicMock:
    """Create mock argparse Namespace with explicit attributes.

    This avoids MagicMock auto-creation issues where attributes
    return MagicMock objects instead of None.

    Args:
        **kwargs: Attribute name-value pairs to set

    Returns:
        MagicMock with explicitly set attributes
    """
    args = MagicMock(spec=[])

    # Define ALL expected attributes with None defaults
    all_attrs = {
        "schedule_action": None,
        "name": None,
        "cron": None,
        "timezone": "UTC",
        "backend": "local-cron",
        "description": None,
        "label": None,
        "repos_dir": None,
        "image": None,
        "url": None,
        "slack_webhook": None,
        "format": "table",
        "output": None,
        "suspend": False,
        "resume": False,
        "force": False,
    }

    # Override with provided values
    all_attrs.update(kwargs)

    # Explicitly set attributes
    for key, value in all_attrs.items():
        setattr(args, key, value)

    return args


@pytest.fixture
def sample_schedule():
    """Create a sample schedule for testing."""
    return ScanSchedule(
        metadata=ScheduleMetadata(
            name="nightly-deep",
            labels={"env": "prod", "team": "security"},
            annotations={"description": "Nightly deep scan"},
            creationTimestamp="2025-10-31T00:00:00Z",
        ),
        spec=ScheduleSpec(
            schedule="0 2 * * *",
            timezone="UTC",
            suspend=False,
            backend=BackendConfig(type="github-actions"),
            jobTemplate=JobTemplateSpec(
                targets={
                    "repositories": {"repos_dir": "~/repos"},
                    "images": ["nginx:latest", "redis:alpine"],
                    "web": {"urls": ["https://example.com"]},
                },
                options={"allow_missing_tools": True, "threads": 4},
                results={"retention_days": 90},
                notifications={
                    "enabled": True,
                    "channels": [
                        {
                            "type": "slack",
                            "url": "https://hooks.slack.com/test",
                            "events": ["failure", "success"],
                        }
                    ],
                },
            ),
        ),
        status=ScheduleStatus(),
    )


# ========== Test Category 1: cmd_schedule (Router) ==========


def test_cmd_schedule_routes_to_create():
    """Test cmd_schedule routes to create subcommand."""
    args = create_mock_args(
        schedule_action="create", name="test", cron="0 2 * * *", repos_dir="~/repos"
    )

    with patch("scripts.cli.schedule_commands._cmd_schedule_create") as mock_create:
        mock_create.return_value = 0
        result = cmd_schedule(args)

    assert result == 0
    mock_create.assert_called_once()


def test_cmd_schedule_routes_to_list():
    """Test cmd_schedule routes to list subcommand."""
    args = create_mock_args(schedule_action="list")

    with patch("scripts.cli.schedule_commands._cmd_schedule_list") as mock_list:
        mock_list.return_value = 0
        result = cmd_schedule(args)

    assert result == 0
    mock_list.assert_called_once()


def test_cmd_schedule_routes_to_get():
    """Test cmd_schedule routes to get subcommand."""
    args = create_mock_args(schedule_action="get", name="test")

    with patch("scripts.cli.schedule_commands._cmd_schedule_get") as mock_get:
        mock_get.return_value = 0
        result = cmd_schedule(args)

    assert result == 0
    mock_get.assert_called_once()


def test_cmd_schedule_routes_to_update():
    """Test cmd_schedule routes to update subcommand."""
    args = create_mock_args(schedule_action="update", name="test")

    with patch("scripts.cli.schedule_commands._cmd_schedule_update") as mock_update:
        mock_update.return_value = 0
        result = cmd_schedule(args)

    assert result == 0
    mock_update.assert_called_once()


def test_cmd_schedule_routes_to_export():
    """Test cmd_schedule routes to export subcommand."""
    args = create_mock_args(schedule_action="export", name="test")

    with patch("scripts.cli.schedule_commands._cmd_schedule_export") as mock_export:
        mock_export.return_value = 0
        result = cmd_schedule(args)

    assert result == 0
    mock_export.assert_called_once()


def test_cmd_schedule_routes_to_install():
    """Test cmd_schedule routes to install subcommand."""
    args = create_mock_args(schedule_action="install", name="test")

    with patch("scripts.cli.schedule_commands._cmd_schedule_install") as mock_install:
        mock_install.return_value = 0
        result = cmd_schedule(args)

    assert result == 0
    mock_install.assert_called_once()


def test_cmd_schedule_routes_to_uninstall():
    """Test cmd_schedule routes to uninstall subcommand."""
    args = create_mock_args(schedule_action="uninstall", name="test")

    with patch(
        "scripts.cli.schedule_commands._cmd_schedule_uninstall"
    ) as mock_uninstall:
        mock_uninstall.return_value = 0
        result = cmd_schedule(args)

    assert result == 0
    mock_uninstall.assert_called_once()


def test_cmd_schedule_routes_to_delete():
    """Test cmd_schedule routes to delete subcommand."""
    args = create_mock_args(schedule_action="delete", name="test", force=True)

    with patch("scripts.cli.schedule_commands._cmd_schedule_delete") as mock_delete:
        mock_delete.return_value = 0
        result = cmd_schedule(args)

    assert result == 0
    mock_delete.assert_called_once()


def test_cmd_schedule_routes_to_validate():
    """Test cmd_schedule routes to validate subcommand."""
    args = create_mock_args(schedule_action="validate", name="test")

    with patch("scripts.cli.schedule_commands._cmd_schedule_validate") as mock_validate:
        mock_validate.return_value = 0
        result = cmd_schedule(args)

    assert result == 0
    mock_validate.assert_called_once()


def test_cmd_schedule_unknown_action():
    """Test cmd_schedule with unknown action."""
    args = create_mock_args(schedule_action="unknown")

    with patch("scripts.cli.schedule_commands._error") as mock_error:
        result = cmd_schedule(args)

    assert result == 1
    mock_error.assert_called_once()
    assert "Unknown schedule action" in mock_error.call_args[0][0]


def test_cmd_schedule_exception_handling():
    """Test cmd_schedule reports a user-caused failure with its context.

    The handler was a blanket `except Exception: _error(str(e))`, which printed
    a bare message with no file and no schedule name, and swallowed genuine
    programming errors into the same one-line report (#934). It now names the
    exception type and the schedules file, so the two assertions below moved
    from `assert_called_once_with("Test error")` to checking that the message
    is present and that the file is too.
    """
    args = create_mock_args(
        schedule_action="create", name="test", cron="0 2 * * *", repos_dir="~/repos"
    )

    with patch("scripts.cli.schedule_commands._cmd_schedule_create") as mock_create:
        mock_create.side_effect = ValueError("Test error")
        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = cmd_schedule(args)

    assert result == 1
    reported = " ".join(str(c[0][0]) for c in mock_error.call_args_list)
    assert "Test error" in reported
    assert "ValueError" in reported
    assert "schedules.json" in reported


# ========== Test Category 2: _cmd_schedule_create ==========


def test_create_schedule_success():
    """Test creating a new schedule successfully."""
    args = create_mock_args(
        schedule_action="create",
        name="test-schedule",
        cron="0 2 * * *",
        timezone="UTC",
        backend="github-actions",
        description="Test description",
        label=["env=prod", "team=security"],
        repos_dir="~/repos",
    )

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.create = MagicMock()

        with patch("scripts.cli.schedule_commands._success") as mock_success:
            with patch("scripts.cli.schedule_commands._info") as _mock_info:
                result = _cmd_schedule_create(args, mock_manager)

    assert result == 0
    mock_manager.create.assert_called_once()
    mock_success.assert_called()


def test_create_schedule_invalid_cron():
    """Test creating schedule with invalid cron expression."""
    args = create_mock_args(
        name="test",
        cron="invalid cron",
        repos_dir="~/repos",
    )

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_create(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "Invalid cron expression" in mock_error.call_args[0][0]


def test_create_schedule_invalid_label_format():
    """Test creating schedule with invalid label format."""
    args = create_mock_args(
        name="test",
        cron="0 2 * * *",
        label=["invalid"],  # Missing = separator
        repos_dir="~/repos",
    )

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_create(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "Invalid label format" in mock_error.call_args[0][0]


def test_create_schedule_no_targets():
    """Test creating schedule without any targets."""
    args = create_mock_args(
        name="test",
        cron="0 2 * * *",
        # No repos_dir, image, or url
    )

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_create(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "No targets specified" in mock_error.call_args[0][0]


def test_create_schedule_with_images():
    """Test creating schedule with container images."""
    args = create_mock_args(
        name="test",
        cron="0 2 * * *",
        image=["nginx:latest", "redis:alpine"],
    )

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.create = MagicMock()

        with patch("scripts.cli.schedule_commands._success"):
            with patch("scripts.cli.schedule_commands._info"):
                result = _cmd_schedule_create(args, mock_manager)

    assert result == 0
    # Verify targets include images
    create_call = mock_manager.create.call_args[0][0]
    assert "images" in create_call.spec.jobTemplate.targets
    assert create_call.spec.jobTemplate.targets["images"] == [
        "nginx:latest",
        "redis:alpine",
    ]


def test_create_schedule_with_slack_notifications():
    """Test creating schedule with Slack notifications."""
    args = create_mock_args(
        name="test",
        cron="0 2 * * *",
        repos_dir="~/repos",
        slack_webhook="https://hooks.slack.com/test",
    )

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.create = MagicMock()

        with patch("scripts.cli.schedule_commands._success"):
            with patch("scripts.cli.schedule_commands._info"):
                result = _cmd_schedule_create(args, mock_manager)

    assert result == 0
    # Verify notifications configured
    create_call = mock_manager.create.call_args[0][0]
    assert create_call.spec.jobTemplate.notifications["enabled"] is True
    assert len(create_call.spec.jobTemplate.notifications["channels"]) == 1


# ========== Test Category 3: _cmd_schedule_list ==========


def test_list_schedules_table_format(sample_schedule):
    """Test listing schedules in table format."""
    args = create_mock_args(format="table")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.list.return_value = [sample_schedule]

        with patch(
            "scripts.cli.schedule_commands._print_schedules_table"
        ) as mock_print:
            result = _cmd_schedule_list(args, mock_manager)

    assert result == 0
    mock_print.assert_called_once_with([sample_schedule])


def test_list_schedules_json_format(sample_schedule, capsys):
    """Test listing schedules in JSON format."""
    args = create_mock_args(format="json")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.list.return_value = [sample_schedule]

        result = _cmd_schedule_list(args, mock_manager)

    assert result == 0
    captured = capsys.readouterr()
    # Verify valid JSON output
    parsed = json.loads(captured.out)
    assert len(parsed) == 1
    assert parsed[0]["metadata"]["name"] == "nightly-deep"


def test_list_schedules_yaml_format(sample_schedule, capsys):
    """Test listing schedules in YAML format."""
    args = create_mock_args(format="yaml")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.list.return_value = [sample_schedule]

        result = _cmd_schedule_list(args, mock_manager)

    assert result == 0
    captured = capsys.readouterr()
    # Verify valid YAML output
    parsed = yaml.safe_load(captured.out)
    assert len(parsed) == 1
    assert parsed[0]["metadata"]["name"] == "nightly-deep"


def test_list_schedules_with_label_filter(sample_schedule):
    """Test listing schedules with label filters."""
    args = create_mock_args(
        format="table",
        label=["env=prod", "team=security"],
    )

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.list.return_value = [sample_schedule]

        with patch(
            "scripts.cli.schedule_commands._print_schedules_table"
        ) as mock_print:
            result = _cmd_schedule_list(args, mock_manager)

    assert result == 0
    mock_print.assert_called_once_with([sample_schedule])


def test_list_schedules_invalid_label_format():
    """Test listing schedules with invalid label format."""
    args = create_mock_args(
        format="table",
        label=["invalid"],  # Missing = separator
    )

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_list(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "Invalid label filter" in mock_error.call_args[0][0]


# ========== Test Category 4: _cmd_schedule_get ==========


def test_get_schedule_json_format(sample_schedule, capsys):
    """Test getting schedule in JSON format."""
    args = create_mock_args(name="nightly-deep", format="json")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        result = _cmd_schedule_get(args, mock_manager)

    assert result == 0
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["metadata"]["name"] == "nightly-deep"


def test_get_schedule_yaml_format(sample_schedule, capsys):
    """Test getting schedule in YAML format."""
    args = create_mock_args(name="nightly-deep", format="yaml")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        result = _cmd_schedule_get(args, mock_manager)

    assert result == 0
    captured = capsys.readouterr()
    parsed = yaml.safe_load(captured.out)
    assert parsed["metadata"]["name"] == "nightly-deep"


def test_get_schedule_not_found():
    """Test getting non-existent schedule."""
    args = create_mock_args(name="nonexistent", format="json")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = None

        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_get(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "not found" in mock_error.call_args[0][0]


# ========== Test Category 5: _cmd_schedule_update ==========


def test_update_schedule_cron(sample_schedule):
    """Test updating schedule cron expression."""
    args = create_mock_args(name="nightly-deep", cron="0 3 * * *")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule
        mock_manager.update = MagicMock()

        with patch("scripts.cli.schedule_commands._success") as mock_success:
            result = _cmd_schedule_update(args, mock_manager)

    assert result == 0
    mock_manager.update.assert_called_once()
    assert sample_schedule.spec.schedule == "0 3 * * *"
    mock_success.assert_called()


def test_update_schedule_suspend(sample_schedule):
    """Test suspending a schedule."""
    args = create_mock_args(name="nightly-deep", suspend=True)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule
        mock_manager.update = MagicMock()

        with patch("scripts.cli.schedule_commands._success"):
            result = _cmd_schedule_update(args, mock_manager)

    assert result == 0
    assert sample_schedule.spec.suspend is True


def test_update_schedule_resume(sample_schedule):
    """Test resuming a suspended schedule."""
    sample_schedule.spec.suspend = True
    args = create_mock_args(name="nightly-deep", resume=True)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule
        mock_manager.update = MagicMock()

        with patch("scripts.cli.schedule_commands._success"):
            result = _cmd_schedule_update(args, mock_manager)

    assert result == 0
    assert sample_schedule.spec.suspend is False


def test_update_schedule_not_found():
    """Test updating non-existent schedule."""
    args = create_mock_args(name="nonexistent", cron="0 3 * * *")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = None

        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_update(args, mock_manager)

    assert result == 1
    mock_error.assert_called()


def test_update_schedule_invalid_cron(sample_schedule):
    """Test updating schedule with invalid cron expression."""
    args = create_mock_args(name="nightly-deep", cron="invalid cron")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_update(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "Invalid cron expression" in mock_error.call_args[0][0]


# ========== Test Category 6: _cmd_schedule_export ==========


def test_export_github_actions_workflow(sample_schedule, capsys):
    """Test exporting GitHub Actions workflow."""
    args = create_mock_args(name="nightly-deep", backend=None, output=None)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands.GitHubActionsGenerator") as MockGen:
            mock_gen = MockGen.return_value
            mock_gen.generate.return_value = "name: test\non: schedule\n"

            result = _cmd_schedule_export(args, mock_manager)

    assert result == 0
    captured = capsys.readouterr()
    assert "name: test" in captured.out


def test_export_gitlab_ci_workflow(sample_schedule, capsys):
    """Test exporting GitLab CI workflow."""
    sample_schedule.spec.backend.type = "gitlab-ci"
    args = create_mock_args(name="nightly-deep", backend=None, output=None)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands.GitLabCIGenerator") as MockGen:
            mock_gen = MockGen.return_value
            mock_gen.generate.return_value = "security-scan:\n  script: jmo scan\n"

            result = _cmd_schedule_export(args, mock_manager)

    assert result == 0
    captured = capsys.readouterr()
    assert "security-scan:" in captured.out


def test_export_to_file(sample_schedule, tmp_path):
    """Test exporting workflow to file."""
    output_file = tmp_path / "workflow.yml"
    args = create_mock_args(name="nightly-deep", backend=None, output=str(output_file))

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands.GitHubActionsGenerator") as MockGen:
            mock_gen = MockGen.return_value
            mock_gen.generate.return_value = "name: test\n"

            with patch("scripts.cli.schedule_commands._success") as mock_success:
                result = _cmd_schedule_export(args, mock_manager)

    assert result == 0
    assert output_file.exists()
    assert output_file.read_text() == "name: test\n"
    mock_success.assert_called()


def test_export_schedule_not_found():
    """Test exporting non-existent schedule."""
    args = create_mock_args(name="nonexistent", backend=None, output=None)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = None

        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_export(args, mock_manager)

    assert result == 1
    mock_error.assert_called()


def test_export_unsupported_backend(sample_schedule):
    """Test exporting with unsupported backend type."""
    sample_schedule.spec.backend.type = "local-cron"
    args = create_mock_args(name="nightly-deep", backend=None, output=None)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_export(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "Cannot export backend type" in mock_error.call_args[0][0]


# These use the real manager and the real generators: the mocks above hide what
# an export holds.
SLACK_ADDRESS = "https://hooks.slack.example/services/T00/B00/MADEUP"


@pytest.mark.parametrize("webhook", [SLACK_ADDRESS, None])
def test_gitlab_steps_name_the_slack_variable(tmp_path, capsys, webhook):
    """The exported job reads a variable, so `create` says to define it."""
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")
    args = create_mock_args(
        name="nightly",
        cron="0 2 * * *",
        backend="gitlab-ci",
        repos_dir=".",
        slack_webhook=webhook,
    )
    assert _cmd_schedule_create(args, manager) == 0
    export = create_mock_args(name="nightly", backend=None)
    assert _cmd_schedule_export(export, manager) == 0

    captured = capsys.readouterr()
    assert SLACK_ADDRESS not in captured.out + captured.err
    assert ("notify-slack-failure-0" in yaml.safe_load(captured.out)) is bool(webhook)
    # Whole lines: a part of one also matches "unmasked" and SLACK_WEBHOOK_URL_2.
    steps = ["Export workflow: jmo schedule export nightly >> .gitlab-ci.yml"]
    if webhook:
        steps.append(
            "Define SLACK_WEBHOOK_URL, the address of the Slack webhook, as a masked "
            "CI/CD variable in GitLab: Settings > CI/CD > Variables"
        )
    steps.append("Commit and push to GitLab")
    printed = captured.err.partition("Next steps:\n")[2].splitlines()
    assert printed == [f"    {n}. {step}" for n, step in enumerate(steps, 1)]


_NO_EVENTS = {"type": "slack", "url": SLACK_ADDRESS}


def _store_with_channels(schedule, tmp_path, channels, enabled=True):
    """Store `schedule` with these notification channels, in a manager of its own."""
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")
    schedule.spec.jobTemplate.notifications = {"enabled": enabled, "channels": channels}
    manager.create(schedule)
    return manager


@pytest.mark.parametrize("backend", ["github-actions", "gitlab-ci"])
@pytest.mark.parametrize(
    ("enabled", "channels", "left_out", "has_slack"),
    [
        (True, [_NO_EVENTS], 1, False),
        (True, [_NO_EVENTS | {"events": []}], 1, False),
        (True, [_NO_EVENTS | {"events": ["finished"]}], 1, False),
        (True, [_NO_EVENTS, _NO_EVENTS | {"events": ["success"]}, _NO_EVENTS], 2, True),
        (True, [_NO_EVENTS | {"events": ["failure", "success"]}], 0, True),
        (True, [_NO_EVENTS | {"events": ["failure"]}], 0, True),
        (True, [_NO_EVENTS | {"events": ["success"]}], 0, True),
        (False, [_NO_EVENTS], 0, False),
        (True, [{"type": "email", "to": "team@example.com"}], 0, False),
    ],
    ids=["none", "empty", "other", "two", "both", "failure", "success", "off", "email"],
)
def test_export_says_which_slack_channels_it_leaves_out(
    sample_schedule, tmp_path, capsys, backend, enabled, channels, left_out, has_slack
):
    """Such a channel exports nothing, and only this line tells the user."""
    manager = _store_with_channels(sample_schedule, tmp_path, channels, enabled)
    args = create_mock_args(name="nightly-deep", backend=backend)

    assert _cmd_schedule_export(args, manager) == 0

    captured = capsys.readouterr()
    assert yaml.safe_load(captured.out)
    assert ("slack" in captured.out.lower()) is has_slack
    assert SLACK_ADDRESS not in captured.err
    # All of stderr, with the mark of a warning.
    line = (
        f"\u26a0 Slack channels left out of this export: {left_out}. A channel's "
        f'"events" needs "failure" or "success"; add it in {manager.schedules_file}.'
    )
    assert captured.err.splitlines() == ([line] if left_out else [])


@pytest.mark.parametrize("backend", ["github-actions", "gitlab-ci"])
def test_export_without_stderr_holds_only_the_file(
    sample_schedule, tmp_path, capsys, monkeypatch, backend
):
    """`2>&-` makes `sys.stderr` None, and `safe_print` then writes to stdout."""
    manager = _store_with_channels(sample_schedule, tmp_path, [_NO_EVENTS])
    args = create_mock_args(name="nightly-deep", backend=backend)
    assert _cmd_schedule_export(args, manager) == 0
    exported = yaml.safe_load(capsys.readouterr().out)

    monkeypatch.setattr(sys, "stderr", None)
    assert _cmd_schedule_export(args, manager) == 0
    text = capsys.readouterr().out
    assert "left out" not in text
    assert list(yaml.safe_load(text)) == list(exported)


def test_a_failed_export_names_no_slack_channel(sample_schedule, tmp_path, capsys):
    """The line describes the exported file, so without a file there is none."""
    manager = _store_with_channels(sample_schedule, tmp_path, [_NO_EVENTS])
    stored = manager.schedules_file.read_text(encoding="utf-8")
    edited = stored.replace("nginx:latest", "${{ secrets.X }}")
    manager.schedules_file.write_text(edited, encoding="utf-8")

    with pytest.raises(ValueError, match="images"):
        _cmd_schedule_export(
            create_mock_args(name="nightly-deep", backend=None), manager
        )
    assert "Slack" not in capsys.readouterr().err


# ========== Test Category 7: _cmd_schedule_install ==========


def test_install_schedule_success(sample_schedule):
    """Test installing schedule to crontab."""
    args = create_mock_args(name="nightly-deep")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands.CronInstaller") as MockInstaller:
            mock_installer = MockInstaller.return_value
            mock_installer.install.return_value = True

            with patch("scripts.cli.schedule_commands._success") as mock_success:
                with patch("scripts.cli.schedule_commands._info") as mock_info:
                    result = _cmd_schedule_install(args, mock_manager)

    assert result == 0
    mock_success.assert_called()
    mock_info.assert_called()


def test_install_schedule_not_found():
    """Test installing non-existent schedule."""
    args = create_mock_args(name="nonexistent")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = None

        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_install(args, mock_manager)

    assert result == 1
    mock_error.assert_called()


def test_install_schedule_unsupported_platform(sample_schedule):
    """Test installing on unsupported platform (e.g., Windows)."""
    args = create_mock_args(name="nightly-deep")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands.CronInstaller") as MockInstaller:
            MockInstaller.side_effect = UnsupportedPlatformError(
                "Windows not supported"
            )

            with patch("scripts.cli.schedule_commands._error") as mock_error:
                result = _cmd_schedule_install(args, mock_manager)

    assert result == 1
    mock_error.assert_called()


def test_install_schedule_cron_not_available(sample_schedule):
    """Test installing when crontab command not available."""
    args = create_mock_args(name="nightly-deep")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands.CronInstaller") as MockInstaller:
            mock_installer = MockInstaller.return_value
            mock_installer.install.side_effect = CronNotAvailableError(
                "crontab not found"
            )

            with patch("scripts.cli.schedule_commands._error") as mock_error:
                result = _cmd_schedule_install(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "Cron installation failed" in mock_error.call_args[0][0]


def test_install_schedule_cron_install_error(sample_schedule):
    """Test installing when crontab install fails."""
    args = create_mock_args(name="nightly-deep")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands.CronInstaller") as MockInstaller:
            mock_installer = MockInstaller.return_value
            mock_installer.install.side_effect = CronInstallError("Permission denied")

            with patch("scripts.cli.schedule_commands._error") as mock_error:
                result = _cmd_schedule_install(args, mock_manager)

    assert result == 1
    mock_error.assert_called()


# ========== Test Category 8: _cmd_schedule_uninstall ==========


def test_uninstall_schedule_success():
    """Test uninstalling schedule from crontab."""
    args = create_mock_args(name="nightly-deep")

    with patch("scripts.cli.schedule_commands.CronInstaller") as MockInstaller:
        mock_installer = MockInstaller.return_value
        mock_installer.uninstall.return_value = True

        with patch("scripts.cli.schedule_commands._success") as mock_success:
            result = _cmd_schedule_uninstall(args, mock_installer)

    assert result == 0
    mock_success.assert_called()


def test_uninstall_schedule_not_found():
    """Test uninstalling non-existent schedule from crontab."""
    args = create_mock_args(name="nonexistent")

    with patch("scripts.cli.schedule_commands.CronInstaller") as MockInstaller:
        mock_installer = MockInstaller.return_value
        mock_installer.uninstall.return_value = False

        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_uninstall(args, mock_installer)

    assert result == 1
    mock_error.assert_called()
    assert "not found in crontab" in mock_error.call_args[0][0]


def test_uninstall_schedule_unsupported_platform():
    """Test uninstalling on unsupported platform."""
    args = create_mock_args(name="nightly-deep")

    with patch("scripts.cli.schedule_commands.CronInstaller") as MockInstaller:
        MockInstaller.side_effect = UnsupportedPlatformError("Windows not supported")

        with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
            mock_manager = MockManager.return_value
            with patch("scripts.cli.schedule_commands._error") as mock_error:
                result = _cmd_schedule_uninstall(args, mock_manager)

    assert result == 1
    mock_error.assert_called()


# ========== Test Category 9: _cmd_schedule_delete ==========


def test_delete_schedule_with_force(sample_schedule):
    """Test deleting schedule with --force flag."""
    args = create_mock_args(name="nightly-deep", force=True)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule
        mock_manager.delete = MagicMock()

        with patch("scripts.cli.schedule_commands._success") as mock_success:
            result = _cmd_schedule_delete(args, mock_manager)

    assert result == 0
    mock_manager.delete.assert_called_once_with("nightly-deep")
    mock_success.assert_called()


def test_delete_schedule_with_confirmation(sample_schedule):
    """Test deleting schedule with user confirmation."""
    args = create_mock_args(name="nightly-deep", force=False)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule
        mock_manager.delete = MagicMock()

        with patch("builtins.input", return_value="yes"):
            with patch("scripts.cli.schedule_commands._warn") as mock_warn:
                with patch("scripts.cli.schedule_commands._success") as mock_success:
                    result = _cmd_schedule_delete(args, mock_manager)

    assert result == 0
    mock_warn.assert_called()
    mock_manager.delete.assert_called_once()
    mock_success.assert_called()


def test_delete_schedule_cancelled(sample_schedule):
    """Test cancelling schedule deletion."""
    args = create_mock_args(name="nightly-deep", force=False)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("builtins.input", return_value="no"):
            with patch("scripts.cli.schedule_commands._info") as mock_info:
                result = _cmd_schedule_delete(args, mock_manager)

    assert result == 0
    mock_info.assert_called()
    # Verify delete was NOT called
    mock_manager.delete.assert_not_called()


def test_delete_schedule_not_found():
    """Test deleting non-existent schedule."""
    args = create_mock_args(name="nonexistent", force=True)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = None

        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_delete(args, mock_manager)

    assert result == 1
    mock_error.assert_called()


def test_delete_schedule_declines_on_eof(sample_schedule):
    """A closed stdin declines the delete instead of raising (#789).

    `schedule delete` was the only prompt in the CLI that raised EOFError on a
    non-TTY, exiting with a traceback rather than declining to act -- and it
    guards a destructive action. `history prune`, `tools uninstall`, the
    first-run prompt and the resume prompt all decline.

    The fix landed in a45e5b4 with no test, so nothing would have noticed it
    being reverted. This is that test.
    """
    args = create_mock_args(name="nightly-deep", force=False)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("builtins.input", side_effect=EOFError):
            with patch("scripts.cli.schedule_commands._info") as mock_info:
                result = _cmd_schedule_delete(args, mock_manager)

    assert result == 0, "a declined delete is not an error"
    mock_manager.delete.assert_not_called()
    mock_info.assert_called()


def test_delete_schedule_declines_on_keyboard_interrupt(sample_schedule):
    """Ctrl-C at the confirmation prompt is also a decline, not a traceback."""
    args = create_mock_args(name="nightly-deep", force=False)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("builtins.input", side_effect=KeyboardInterrupt):
            with patch("scripts.cli.schedule_commands._info"):
                result = _cmd_schedule_delete(args, mock_manager)

    assert result == 0
    mock_manager.delete.assert_not_called()


def test_force_still_deletes_without_reading_stdin(sample_schedule):
    """Negative control: declining on EOF must not have disarmed --force.

    Guarding the prompt by never deleting would pass both tests above.
    """
    args = create_mock_args(name="nightly-deep", force=True)

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        def _boom(*a, **k):
            raise AssertionError("--force read stdin")

        with patch("builtins.input", side_effect=_boom):
            with patch("scripts.cli.schedule_commands._success"):
                result = _cmd_schedule_delete(args, mock_manager)

    assert result == 0
    mock_manager.delete.assert_called_once()


# ========== Test Category 10: _cmd_schedule_validate ==========


def test_validate_schedule_success(sample_schedule):
    """Test validating a valid schedule."""
    args = create_mock_args(name="nightly-deep")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands._success") as mock_success:
            result = _cmd_schedule_validate(args, mock_manager)

    assert result == 0
    # Should be called 4 times: cron valid, targets valid, backend valid, overall valid
    assert mock_success.call_count == 4


def test_validate_schedule_not_found():
    """Test validating non-existent schedule."""
    args = create_mock_args(name="nonexistent")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = None

        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_validate(args, mock_manager)

    assert result == 1
    mock_error.assert_called()


def test_validate_schedule_invalid_cron(sample_schedule):
    """Test validating schedule with invalid cron expression."""
    sample_schedule.spec.schedule = "invalid cron"
    args = create_mock_args(name="nightly-deep")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands._error") as mock_error:
            result = _cmd_schedule_validate(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "Invalid cron expression" in mock_error.call_args[0][0]


def test_validate_schedule_no_targets(sample_schedule):
    """Test validating schedule with no targets."""
    sample_schedule.spec.jobTemplate.targets = {}
    args = create_mock_args(name="nightly-deep")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands._success") as _mock_success:
            with patch("scripts.cli.schedule_commands._error") as mock_error:
                result = _cmd_schedule_validate(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "No targets configured" in mock_error.call_args[0][0]


def test_validate_schedule_unknown_backend(sample_schedule):
    """Test validating schedule with unknown backend type."""
    sample_schedule.spec.backend.type = "unknown-backend"
    args = create_mock_args(name="nightly-deep")

    with patch("scripts.cli.schedule_commands.ScheduleManager") as MockManager:
        mock_manager = MockManager.return_value
        mock_manager.get.return_value = sample_schedule

        with patch("scripts.cli.schedule_commands._success") as _mock_success:
            with patch("scripts.cli.schedule_commands._error") as mock_error:
                result = _cmd_schedule_validate(args, mock_manager)

    assert result == 1
    mock_error.assert_called()
    assert "Unknown backend type" in mock_error.call_args[0][0]


# ========== Test Category 11: Utility Functions ==========


def test_print_schedules_table_empty():
    """Test printing empty schedules table."""
    with patch("scripts.cli.schedule_commands._info") as mock_info:
        from scripts.cli.schedule_commands import _print_schedules_table

        _print_schedules_table([])

    mock_info.assert_called_once_with("No schedules found")


def test_print_schedules_table_with_data(sample_schedule, capsys):
    """Test printing schedules table with data."""
    from scripts.cli.schedule_commands import _print_schedules_table

    _print_schedules_table([sample_schedule])

    captured = capsys.readouterr()
    assert "NAME" in captured.out
    assert "BACKEND" in captured.out
    assert "PROFILE" not in captured.out
    assert "CRON" in captured.out
    assert "STATUS" in captured.out
    assert "nightly-deep" in captured.out
    assert "github-actions" in captured.out
    assert "0 2 * * *" in captured.out
    assert "ACTIVE" in captured.out


def test_print_schedules_table_suspended(sample_schedule, capsys):
    """Test printing schedules table with suspended schedule."""
    sample_schedule.spec.suspend = True
    from scripts.cli.schedule_commands import _print_schedules_table

    _print_schedules_table([sample_schedule])

    captured = capsys.readouterr()
    assert "SUSPENDED" in captured.out


def test_success_message(capsys, monkeypatch):
    """Colour is emitted only when the destination can render it.

    This asserted `"\\x1b[32m" in captured.err` unconditionally -- under
    capsys stderr is a pipe, so the assertion was only satisfiable by the
    unguarded escape it was meant to document. `jmo schedule create 2>log`
    therefore wrote literal escape bytes into the log. Both arms are pinned
    here: a colour-capable stream gets the escape, a pipe does not, and the
    message survives either way.
    """
    from scripts.cli import schedule_commands

    monkeypatch.setattr(schedule_commands, "_use_color", lambda: True)
    schedule_commands._success("Test message")
    colored = capsys.readouterr().err
    assert "Test message" in colored
    assert "\x1b[32m" in colored  # Green color code

    monkeypatch.setattr(schedule_commands, "_use_color", lambda: False)
    schedule_commands._success("Test message")
    plain = capsys.readouterr().err
    assert "Test message" in plain
    assert "\x1b[" not in plain


def test_info_message(capsys):
    """Test info message formatting."""
    from scripts.cli.schedule_commands import _info

    _info("Test message")

    captured = capsys.readouterr()
    assert "Test message" in captured.err


def test_warn_message(capsys, monkeypatch):
    """Warning colour is guarded the same way as success. See test_success_message."""
    from scripts.cli import schedule_commands

    monkeypatch.setattr(schedule_commands, "_use_color", lambda: True)
    schedule_commands._warn("Test message")
    colored = capsys.readouterr().err
    assert "Test message" in colored
    assert "\x1b[33m" in colored  # Yellow color code

    monkeypatch.setattr(schedule_commands, "_use_color", lambda: False)
    schedule_commands._warn("Test message")
    assert "\x1b[" not in capsys.readouterr().err


def test_error_message(capsys, monkeypatch):
    """Error colour is guarded the same way as success. See test_success_message."""
    from scripts.cli import schedule_commands

    monkeypatch.setattr(schedule_commands, "_use_color", lambda: True)
    schedule_commands._error("Test message")
    colored = capsys.readouterr().err
    assert "Test message" in colored
    assert "\x1b[31m" in colored  # Red color code

    monkeypatch.setattr(schedule_commands, "_use_color", lambda: False)
    schedule_commands._error("Test message")
    assert "\x1b[" not in capsys.readouterr().err
