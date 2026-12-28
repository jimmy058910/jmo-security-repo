"""Integration tests for GitLab CI workflow generation."""

import json
import os
import re
import shutil
import subprocess

import pytest
import yaml

from scripts.core.schedule_manager import (
    JobTemplateSpec,
    ScanSchedule,
    ScheduleManager,
    ScheduleMetadata,
    ScheduleSpec,
)
from scripts.core.workflow_generators.gitlab_ci import GitLabCIGenerator
from tests.conftest import IS_WINDOWS

SLACK_ADDRESS = "https://hooks.slack.example/services/T00/B00/MADEUP"
BOTH_EVENTS = ["failure", "success"]


def test_end_to_end_gitlab_ci_generation(tmp_path):
    """Test complete workflow: create schedule -> generate GitLab CI -> validate YAML."""
    # Step 1: Create schedule using ScheduleManager
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")

    metadata = ScheduleMetadata(
        name="nightly-security-scan",
        labels={"env": "production", "team": "security"},
        annotations={"description": "Nightly comprehensive security audit"},
    )

    spec = ScheduleSpec(
        schedule="0 2 * * *",
        timezone="UTC",
        startingDeadlineSeconds=3600,
        jobTemplate=JobTemplateSpec(
            targets={
                "repositories": {
                    "repos_dir": ".",
                    "include": ["src/**"],
                    "exclude": ["node_modules/**"],
                },
                "images": ["myapp:latest"],
                # `web.urls`, which is what `jmo schedule create --url` writes
                # and what the GitHub Actions generator and the cron installer
                # both read. This fixture used a flat `urls` key that only this
                # generator looked at and nothing produced -- so the test
                # passed while `jmo schedule create --url ... ; jmo schedule
                # export --backend gitlab-ci` dropped the URL entirely. The
                # legacy flat form is covered separately by
                # test_gitlab_ci_accepts_legacy_flat_urls_key.
                "web": {"urls": ["https://api.myapp.com"]},
            },
            results={
                "base_dir": "./jmo-results",
                "path_template": "{schedule.name}/{date}/{time}",
                "retention_days": 90,
            },
            options={"allow_missing_tools": True, "threads": 4, "fail_on": "HIGH"},
            notifications={
                "enabled": True,
                "channels": [
                    {
                        "type": "slack",
                        "url": SLACK_ADDRESS,
                        "events": ["failure", "success"],
                    }
                ],
            },
        ),
    )

    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created_schedule = manager.create(schedule)

    # Verify schedule was created
    assert created_schedule.metadata.uid is not None
    assert created_schedule.status.nextScheduleTime is not None

    # Step 2: Generate GitLab CI workflow
    generator = GitLabCIGenerator()
    workflow_yaml = generator.generate(created_schedule)
    assert SLACK_ADDRESS not in workflow_yaml

    # Step 3: Parse and validate generated YAML
    workflow = yaml.safe_load(workflow_yaml)

    # Validate global variables
    assert "variables" in workflow
    assert "RESULTS_DIR" in workflow["variables"]
    assert "nightly-security-scan" in workflow["variables"]["RESULTS_DIR"]

    # Validate security-scan job
    assert "security-scan" in workflow
    job = workflow["security-scan"]
    assert job["image"] == "ghcr.io/jimmy058910/jmo-security:latest"
    assert job["stage"] == "test"
    assert job["timeout"] == "1h"  # 3600 seconds / 60 = 60 minutes = 1h
    assert job["allow_failure"] is True  # allow_missing_tools

    # Validate script commands
    script = job["script"]
    assert isinstance(script, list)
    assert "mkdir -p ${RESULTS_DIR}" in script
    scan_cmd = " ".join(script)
    # v2.0.0 has no scan profiles; `jmo scan` rejects --profile-name (exit 2).
    assert "--profile-name" not in scan_cmd
    assert "--repos-dir ." in scan_cmd
    # Not emitted, deliberately: `jmo scan` defines no --include-pattern /
    # --exclude-pattern, so emitting them produced a command that exits 2
    # (#928). The feature lives in jmo.yml's `include:` / `exclude:` instead.
    assert "--include-pattern" not in scan_cmd
    assert "--exclude-pattern" not in scan_cmd
    # shlex.quote leaves a value that needs no quoting alone, so these are bare.
    # The hand-rolled f"--image '{image}'" this replaced could not survive a
    # value containing a single quote; the quoting-is-applied-when-needed arm is
    # pinned by test_gitlab_ci_quotes_values_that_need_it.
    assert "--image myapp:latest" in scan_cmd
    assert "--url https://api.myapp.com" in scan_cmd
    assert "--fail-on HIGH" in scan_cmd
    assert "--threads 4" in scan_cmd
    assert "--allow-missing-tools" in scan_cmd

    # Validate artifacts configuration
    artifacts = job["artifacts"]
    assert artifacts["when"] == "always"
    assert "${RESULTS_DIR}/summaries/" in artifacts["paths"]
    assert artifacts["reports"]["sast"] == "${RESULTS_DIR}/summaries/findings.sarif"
    assert artifacts["expire_in"] == "90 days"

    # Validate rules
    rules = job["rules"]
    assert len(rules) == 2
    assert rules[0]["if"] == '$CI_PIPELINE_SOURCE == "schedule"'
    assert rules[1]["if"] == '$CI_PIPELINE_SOURCE == "web"'

    # Validate notification jobs
    assert "notify-slack-failure-0" in workflow
    assert "notify-slack-success-0" in workflow

    failure_job = workflow["notify-slack-failure-0"]
    assert failure_job["stage"] == ".post"
    assert failure_job["image"] == "curlimages/curl:latest"
    assert failure_job["rules"][0]["when"] == "on_failure"

    success_job = workflow["notify-slack-success-0"]
    assert success_job["rules"][0]["when"] == "on_success"

    # Step 4: Verify workflow can be written to file
    workflow_file = tmp_path / ".gitlab-ci.yml"
    workflow_file.write_text(workflow_yaml, encoding="utf-8")

    # Verify file is valid YAML
    with open(workflow_file, encoding="utf-8") as f:
        reloaded = yaml.safe_load(f)
    assert reloaded["security-scan"]["image"] == job["image"]


def test_minimal_gitlab_ci_generation(tmp_path):
    """Test GitLab CI generation with minimal configuration."""
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")

    metadata = ScheduleMetadata(name="minimal-scan")
    spec = ScheduleSpec(
        schedule="0 3 * * *",
        timezone="America/New_York",
        jobTemplate=JobTemplateSpec(
            targets={"repositories": {"repos_dir": "."}},
            results={},
            options={},
            notifications={"enabled": False},
        ),
    )

    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created_schedule = manager.create(schedule)

    # Generate workflow
    generator = GitLabCIGenerator()
    workflow_yaml = generator.generate(created_schedule)
    workflow = yaml.safe_load(workflow_yaml)

    # Verify minimal configuration works
    job = workflow["security-scan"]
    assert job["timeout"] == "30m"  # the one default when no deadline is set
    assert "allow_failure" not in job  # not set when allow_missing_tools is False

    # Verify no threshold check logic needed (GitLab fails on exit code)
    script = " ".join(job["script"])
    assert "--fail-on" not in script

    # Verify no notification jobs
    assert "notify-slack-failure-0" not in workflow
    assert "notify-slack-success-0" not in workflow

    # Verify timezone is in header comment
    assert "America/New_York" in workflow_yaml


def test_gitlab_ci_with_all_target_types(tmp_path):
    """Test GitLab CI generation with all target types configured."""
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")

    metadata = ScheduleMetadata(name="comprehensive-scan")
    spec = ScheduleSpec(
        schedule="0 1 * * 0",  # Weekly Sunday 1 AM
        timezone="UTC",
        jobTemplate=JobTemplateSpec(
            targets={
                "repositories": {
                    "repos_dir": "./repos",
                    "include": ["app-*", "service-*"],
                    "exclude": ["*-deprecated"],
                },
                "images": ["nginx:latest", "postgres:16-alpine", "redis:7-alpine"],
                # One URL: a spec is the API of exactly one (#1423, decided
                # 2026-11-05). Several URLs reach the scan in
                # tests/unit/test_schedule_urls_reach_scan.py.
                "web": {
                    "urls": ["https://api.example.com"],
                    "api_spec": "./openapi.yaml",
                },
                # This test is named for "all target types" and carried three
                # of six, so it could not fail for the thing its name promises
                # -- which is exactly #928: GitLab dropped iac, gitlab and
                # kubernetes (and web.api_spec) with valid YAML and rc 0.
                "iac": {
                    "terraform_state": "./infra.tfstate",
                    "cloudformation": "./stack.yaml",
                    "k8s_manifest": "./deploy.yaml",
                },
                "gitlab": {"repo": "group/project"},
                "kubernetes": {"context": "prod", "namespace": "payments"},
            },
            results={"base_dir": "./results", "retention_days": 60},
            options={"threads": 8, "timeout": 600, "allow_missing_tools": True},
            notifications={"enabled": False},
        ),
    )

    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created_schedule = manager.create(schedule)

    # Generate workflow
    generator = GitLabCIGenerator()
    workflow_yaml = generator.generate(created_schedule)
    workflow = yaml.safe_load(workflow_yaml)

    # Verify all target types are in the scan command
    script = " ".join(workflow["security-scan"]["script"])

    # Repository targets. include/exclude are deliberately absent: `jmo scan`
    # defines no flag for them (#928) -- they belong in jmo.yml.
    assert "--repos-dir ./repos" in script
    assert "--include-pattern" not in script
    assert "--exclude-pattern" not in script

    # Image targets (bare: shlex.quote leaves these alone)
    assert "--image nginx:latest" in script
    assert "--image postgres:16-alpine" in script
    assert "--image redis:7-alpine" in script

    # URL targets
    assert "--url https://api.example.com" in script
    assert "--api-spec ./openapi.yaml" in script

    # IaC targets
    assert "--terraform-state ./infra.tfstate" in script
    assert "--cloudformation ./stack.yaml" in script
    assert "--k8s-manifest ./deploy.yaml" in script

    # GitLab targets
    assert "--gitlab-repo group/project" in script

    # Kubernetes targets
    assert "--k8s-context prod" in script
    assert "--k8s-namespace payments" in script

    # Options
    assert "--threads 8" in script
    assert "--timeout 600" in script
    assert "--allow-missing-tools" in script


def test_gitlab_ci_artifact_retention(tmp_path):
    """Test artifact retention days configuration."""
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")

    # Test default retention (90 days)
    metadata = ScheduleMetadata(name="default-retention")
    spec = ScheduleSpec(
        schedule="0 2 * * *",
        timezone="UTC",
        jobTemplate=JobTemplateSpec(
            targets={"repositories": {"repos_dir": "."}},
            results={},  # No retention_days specified
            options={},
            notifications={"enabled": False},
        ),
    )
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)

    generator = GitLabCIGenerator()
    workflow = yaml.safe_load(generator.generate(created))
    assert workflow["security-scan"]["artifacts"]["expire_in"] == "90 days"

    # Test custom retention
    metadata.name = "custom-retention"
    spec.jobTemplate.results = {"retention_days": 30}
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)

    workflow = yaml.safe_load(generator.generate(created))
    assert workflow["security-scan"]["artifacts"]["expire_in"] == "30 days"


def test_gitlab_ci_timeout_formats(tmp_path):
    """Test timeout formatting for different durations."""
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")
    generator = GitLabCIGenerator()

    # Test timeout < 60 minutes (format: "30m")
    metadata = ScheduleMetadata(name="short-timeout")
    spec = ScheduleSpec(
        schedule="0 2 * * *",
        timezone="UTC",
        startingDeadlineSeconds=1800,  # 30 minutes
        jobTemplate=JobTemplateSpec(
            targets={"repositories": {"repos_dir": "."}},
            results={},
            options={},
            notifications={"enabled": False},
        ),
    )
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)
    workflow = yaml.safe_load(generator.generate(created))
    assert workflow["security-scan"]["timeout"] == "30m"

    # Test timeout = 60 minutes (format: "1h")
    metadata.name = "one-hour"
    spec.startingDeadlineSeconds = 3600
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)
    workflow = yaml.safe_load(generator.generate(created))
    assert workflow["security-scan"]["timeout"] == "1h"

    # Test timeout with hours and minutes (format: "2h 30m")
    metadata.name = "mixed-timeout"
    spec.startingDeadlineSeconds = 9000  # 150 minutes = 2h 30m
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)
    workflow = yaml.safe_load(generator.generate(created))
    assert workflow["security-scan"]["timeout"] == "2h 30m"

    # No deadline: the one default (there is no profile to vary it by)
    metadata.name = "no-deadline"
    spec.startingDeadlineSeconds = None
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)
    workflow = yaml.safe_load(generator.generate(created))
    assert workflow["security-scan"]["timeout"] == "30m"


def test_gitlab_ci_notification_events(tmp_path):
    """Test notification job generation for different event types."""
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")
    generator = GitLabCIGenerator()

    # Test failure-only notification
    metadata = ScheduleMetadata(name="failure-only")
    spec = ScheduleSpec(
        schedule="0 2 * * *",
        timezone="UTC",
        jobTemplate=JobTemplateSpec(
            targets={"repositories": {"repos_dir": "."}},
            results={},
            options={},
            notifications={
                "enabled": True,
                "channels": [
                    {
                        "type": "slack",
                        "url": "https://hooks.slack.com/services/FAILURE",
                        "events": ["failure"],
                    }
                ],
            },
        ),
    )
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)
    workflow = yaml.safe_load(generator.generate(created))

    assert "notify-slack-failure-0" in workflow
    assert "notify-slack-success-0" not in workflow

    # Test success-only notification
    metadata.name = "success-only"
    spec.jobTemplate.notifications["channels"][0]["events"] = ["success"]
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)
    workflow = yaml.safe_load(generator.generate(created))

    assert "notify-slack-failure-0" not in workflow
    assert "notify-slack-success-0" in workflow

    # Test multiple channels
    metadata.name = "multi-channel"
    spec.jobTemplate.notifications["channels"] = [
        {
            "type": "slack",
            "url": "https://hooks.slack.com/services/CHANNEL1",
            "events": ["failure"],
        },
        {
            "type": "slack",
            "url": "https://hooks.slack.com/services/CHANNEL2",
            "events": ["success"],
        },
    ]
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)
    workflow = yaml.safe_load(generator.generate(created))

    assert "notify-slack-failure-0" in workflow
    assert "notify-slack-success-1" in workflow


def test_gitlab_ci_header_comments(tmp_path):
    """Test that generated YAML includes helpful header comments."""
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")
    generator = GitLabCIGenerator()

    metadata = ScheduleMetadata(
        name="test-schedule", annotations={"description": "Test security scan"}
    )
    spec = ScheduleSpec(
        schedule="0 2 * * *",
        timezone="America/Los_Angeles",
        jobTemplate=JobTemplateSpec(
            targets={"repositories": {"repos_dir": "."}},
            results={},
            options={},
            notifications={"enabled": False},
        ),
    )
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)

    workflow_yaml = generator.generate(created)

    # Verify header comments
    assert "# This file was generated by JMo Security Schedule Manager" in workflow_yaml
    assert "# Schedule: test-schedule" in workflow_yaml
    assert "# Cron: 0 2 * * *" in workflow_yaml
    # A header describing a scan profile would describe something v2.0.0 lacks.
    assert "# Profile:" not in workflow_yaml
    assert "# Timezone: America/Los_Angeles" in workflow_yaml
    assert "# Description: Test security scan" in workflow_yaml
    assert "jmo schedule export test-schedule" in workflow_yaml
    assert "Settings > CI/CD > Schedules" in workflow_yaml


def test_gitlab_ci_rules_configuration(tmp_path):
    """Test that GitLab CI rules allow both scheduled and manual triggers."""
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")
    generator = GitLabCIGenerator()

    metadata = ScheduleMetadata(name="test-rules")
    spec = ScheduleSpec(
        schedule="0 2 * * *",
        timezone="UTC",
        jobTemplate=JobTemplateSpec(
            targets={"repositories": {"repos_dir": "."}},
            results={},
            options={},
            notifications={"enabled": False},
        ),
    )
    schedule = ScanSchedule(metadata=metadata, spec=spec)
    created = manager.create(schedule)

    workflow = yaml.safe_load(generator.generate(created))
    rules = workflow["security-scan"]["rules"]

    # Verify rules allow both scheduled and manual (web) pipelines
    assert len(rules) == 2
    assert any(r["if"] == '$CI_PIPELINE_SOURCE == "schedule"' for r in rules)
    assert any(r["if"] == '$CI_PIPELINE_SOURCE == "web"' for r in rules)


def _schedule_with_targets(tmp_path, name, targets):
    """Build and persist a minimal schedule carrying `targets`."""
    manager = ScheduleManager(config_dir=tmp_path / ".jmo")
    spec = ScheduleSpec(
        schedule="0 2 * * *",
        timezone="UTC",
        jobTemplate=JobTemplateSpec(
            targets=targets,
            results={},
            options={},
            notifications={"enabled": False},
        ),
    )
    return manager.create(ScanSchedule(metadata=ScheduleMetadata(name=name), spec=spec))


def test_gitlab_ci_reads_the_shape_the_cli_writes(tmp_path):
    """`--url` reaches the GitLab job, not just the GitHub Actions one.

    `jmo schedule create --url X` persists targets["web"]["urls"], which the
    GitHub Actions generator and the cron installer both read. This generator
    read a flat targets["urls"] instead, so the URL was silently dropped from
    every GitLab export -- rc 0, valid YAML, no warning. The fixtures in this
    module all used the flat key, so they agreed with the generator and with
    nothing the product emits.
    """
    created = _schedule_with_targets(
        tmp_path, "cli-shape", {"web": {"urls": ["https://cli.example.com"]}}
    )
    script = " ".join(
        yaml.safe_load(GitLabCIGenerator().generate(created))["security-scan"]["script"]
    )
    assert "--url https://cli.example.com" in script


def test_gitlab_ci_accepts_legacy_flat_urls_key(tmp_path):
    """Schedules written before the fix still export their URLs."""
    created = _schedule_with_targets(
        tmp_path, "legacy-shape", {"urls": ["https://legacy.example.com"]}
    )
    script = " ".join(
        yaml.safe_load(GitLabCIGenerator().generate(created))["security-scan"]["script"]
    )
    assert "--url https://legacy.example.com" in script


def test_gitlab_ci_quotes_values_that_need_it(tmp_path):
    """A target with shell metacharacters is quoted, not interpolated raw.

    The generator used a hand-rolled f"--image '{image}'", which quotes nothing
    a value can escape from, and left --repos-dir unquoted entirely. Both are
    interpolated into the job's `script:` shell line.

    Both arms matter and are asserted separately: the quoting must appear when
    the value needs it, and the earlier tests pin that it does NOT appear when
    the value is ordinary. A test that only checked "is quoted" would pass on a
    generator that quoted everything, and one that only checked "is bare" would
    pass on the unsafe version this replaced.
    """
    import shlex

    created = _schedule_with_targets(
        tmp_path,
        "needs-quoting",
        {
            "repositories": {"repos_dir": "/tmp/r; touch /tmp/PWNED"},
            "images": ["evil'; id; '"],
            "web": {"urls": ["https://x/?a=1 b"]},
        },
    )
    script = " ".join(
        yaml.safe_load(GitLabCIGenerator().generate(created))["security-scan"]["script"]
    )

    # The injected command must not survive as a separate shell word.
    assert "; touch /tmp/PWNED" not in script.replace(
        shlex.quote("/tmp/r; touch /tmp/PWNED"), ""
    )
    # Round-tripping the emitted line through the shell lexer must give back
    # exactly the original values -- the property the quoting exists for.
    words = shlex.split(script)
    assert "/tmp/r; touch /tmp/PWNED" in words
    assert "evil'; id; '" in words
    assert "https://x/?a=1 b" in words


def test_gitlab_ci_quotes_the_options_too(tmp_path):
    """--threads and --timeout reached the `script:` line unquoted.

    The targets on the same line were quoted, and so was the threshold, so a
    hand-edited schedule could still inject through the two options. GitHub
    Actions quotes every argument; this is the same property.
    """
    import shlex

    created = _schedule_with_targets(
        tmp_path, "options-need-quoting", {"repositories": {"repos_dir": "/srv/r"}}
    )
    created.spec.jobTemplate.options = {"threads": "4; id", "timeout": "$(id)"}
    script = " ".join(
        yaml.safe_load(GitLabCIGenerator().generate(created))["security-scan"]["script"]
    )

    words = shlex.split(script.replace("\\\n", " "))
    assert words[words.index("--threads") + 1] == "4; id"
    assert words[words.index("--timeout") + 1] == "$(id)"


def _slack_export(tmp_path, channels, name="nightly", enabled=True):
    """Store a schedule, then give it these channels and return its GitLab export."""
    created = _schedule_with_targets(
        tmp_path, name, {"repositories": {"repos_dir": "."}}
    )
    created.spec.jobTemplate.notifications = {"enabled": enabled, "channels": channels}
    return GitLabCIGenerator().generate(created)


def _slack_channel(number, events):
    return {"type": "slack", "url": f"{SLACK_ADDRESS}{number}", "events": events}


def test_gitlab_ci_never_holds_a_slack_address(tmp_path):
    """The export is committed, and whoever has the address can post with it.

    Each channel's jobs read a variable of that channel. The second channel has
    no job, so it takes no number: the third reads SLACK_WEBHOOK_URL_2.
    """
    channels = [
        _slack_channel(1, BOTH_EVENTS),
        _slack_channel(2, []),
        _slack_channel(3, BOTH_EVENTS),
    ]
    text = _slack_export(tmp_path, channels)

    assert SLACK_ADDRESS not in text
    jobs = yaml.safe_load(text)
    reads = {name: job["script"] for name, job in jobs.items() if "notify" in name}
    assert list(reads) == [
        "notify-slack-failure-0",
        "notify-slack-success-0",
        "notify-slack-failure-2",
        "notify-slack-success-2",
    ]
    for name, script in reads.items():
        # One item: the runner writes an `echo` before each one.
        [command] = script
        variable = "SLACK_WEBHOOK_URL" + ("_2" if name.endswith("2") else "")
        assert command.startswith(f'curl -X POST "${variable}" ')
        assert "\n" not in command
        assert not command.endswith("\\")


def test_gitlab_ci_exports_a_slack_channel_without_url(tmp_path):
    """The generator does not read the address, so a missing one is no error."""
    text = _slack_export(tmp_path, [{"type": "slack", "events": ["failure"]}])
    [command] = yaml.safe_load(text)["notify-slack-failure-0"]["script"]
    assert '"$SLACK_WEBHOOK_URL"' in command


@pytest.mark.parametrize(
    ("events", "later"),
    [
        ([BOTH_EVENTS], []),
        ([BOTH_EVENTS, ["failure"]], ["_2: read by notify-slack-failure-1"]),
        (
            [BOTH_EVENTS, ["failure"], ["success"]],
            [
                "_2: read by notify-slack-failure-1",
                "_3: read by notify-slack-success-2",
            ],
        ),
        (
            [BOTH_EVENTS, [], BOTH_EVENTS],
            ["_2: read by notify-slack-failure-2, notify-slack-success-2"],
        ),
    ],
    ids=["1", "2", "3", "left-out"],
)
def test_gitlab_ci_header_names_the_slack_variables(tmp_path, events, later):
    """The job fails until the user defines them, so the file says which."""
    # Whole lines: a part of one also matches "unmasked" and SLACK_WEBHOOK_URL_2.
    text = _slack_export(tmp_path, [_slack_channel(n, e) for n, e in enumerate(events)])
    lines = [
        "# IMPORTANT: Define masked CI/CD variables via GitLab UI:",
        "#   Settings > CI/CD > Variables",
        "#   Each holds the address of a Slack webhook, which is a secret.",
        "#   - SLACK_WEBHOOK_URL: read by notify-slack-failure-0, notify-slack-success-0",
        *(f"#   - SLACK_WEBHOOK_URL{line}" for line in later),
    ]
    assert re.findall("(?im)^#.*(?:slack|mask|variable).*", text) == lines
    assert ("SLACK_WEBHOOK_URL_2" in text) is bool(later)

    # The header and the jobs agree: each Slack job stands under one variable, and
    # that is the one, and the only one, that its command reads.
    named = [
        (job, variable)
        for variable, readers in re.findall(r"(?m)^#   - (\w+): read by (.*)$", text)
        for job in readers.split(", ")
    ]
    jobs = {name: job for name, job in yaml.safe_load(text).items() if "slack" in name}
    assert sorted(job for job, _ in named) == sorted(jobs)
    for job, variable in named:
        [command] = jobs[job]["script"]
        assert f' "${variable}" ' in command
        assert set(re.findall(r"\w*SLACK\w*", command)) == {variable}


@pytest.mark.parametrize(
    ("enabled", "events"), [(False, BOTH_EVENTS), (True, [])], ids=["off", "no-events"]
)
def test_gitlab_ci_header_names_no_variable_without_a_slack_job(
    tmp_path, enabled, events
):
    text = _slack_export(tmp_path, [_slack_channel(1, events)], enabled=enabled)
    assert "SLACK_WEBHOOK_URL" not in text
    assert "CI/CD > Variables" not in text


@pytest.mark.skipif(IS_WINDOWS, reason="The script is for a POSIX shell")
@pytest.mark.parametrize(
    ("name", "odd"),
    [
        ("nightly", ""),
        ("nightly", " \"'\\$(id)`id`%s&\u00e9"),
        ("the owner's scan", ""),
        ("${CI_PIPELINE_ID}", ""),
    ],
    ids=["plain", "odd-values", "quote-in-name", "variable-as-name"],
)
@pytest.mark.parametrize("shell", ["bash", "sh", "busybox sh"])
def test_gitlab_ci_slack_script_sends_the_message(tmp_path, shell, name, odd):
    """Run as GitLab's runner runs it, the job sends its values as valid JSON.

    The runner writes an `echo` before each `script` item. The image's shell and
    `sed` are BusyBox's, so that case uses both.
    """
    tools = tmp_path / "tools"
    tools.mkdir()
    curl = tools / "curl"
    curl.write_text('#!/bin/sh\nprintf \'%s\\0\' "$@" > "$SENT"\n', encoding="utf-8")
    curl.chmod(0o755)
    program, *applet = shell.split()
    if applet:
        if not shutil.which(program):
            pytest.skip("busybox is not installed")
        (tools / "sed").symlink_to(shutil.which(program))
    path = f"{tools}{os.pathsep}{os.environ['PATH']}"
    assert shutil.which("curl", path=path) == str(curl), "the real curl would run"

    pipeline, project = f"4711{odd}", f"group/app{odd}"
    branch, url = f"main{odd}", f"https://gitlab.example/p/4711{odd}"
    sent = tmp_path / "sent"
    env = os.environ | {
        "PATH": path,
        "SENT": str(sent),
        "SLACK_WEBHOOK_URL": f"{SLACK_ADDRESS}-A",
        "SLACK_WEBHOOK_URL_2": f"{SLACK_ADDRESS}-B",
        "CI_PIPELINE_ID": pipeline,
        "CI_PROJECT_PATH": project,
        "CI_COMMIT_REF_NAME": branch,
        "CI_PIPELINE_URL": url,
    }
    channels = [_slack_channel(1, BOTH_EVENTS), _slack_channel(2, BOTH_EVENTS)]
    workflow = yaml.safe_load(_slack_export(tmp_path, channels, name))

    for job, address, text, color in (
        ("failure-0", "-A", "\U0001f6a8 JMo Security Scan Failed", "#dc3545"),
        ("success-1", "-B", "\u2705 JMo Security Scan Completed", "#28a745"),
    ):
        lines = ["set -e"]
        for item in workflow[f"notify-slack-{job}"]["script"]:
            lines += ["echo '$ next item'", item]
        command = [shutil.which(program), *applet, "-c", "\n".join(lines)]
        result = subprocess.run(
            command, env=env, capture_output=True, text=True, timeout=30
        )
        assert result.returncode == 0, result.stderr

        *request, body = os.fsdecode(sent.read_bytes()).split("\0")[:-1]
        assert request == [
            *("-X", "POST", f"{SLACK_ADDRESS}{address}"),
            *("-H", "Content-Type: application/json", "-d"),
        ]
        titles = ["Schedule", "Pipeline", "Project", "Branch"]
        values = [name, pipeline, project, branch]
        attachment = {
            "color": color,
            "fields": [
                {"title": title, "value": value, "short": True}
                for title, value in zip(titles, values, strict=True)
            ],
            "actions": [{"type": "button", "text": "View Pipeline", "url": url}],
        }
        assert json.loads(body) == {"text": text, "attachments": [attachment]}
