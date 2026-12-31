# Schedule Management Guide

**Complete guide to automated scan scheduling with JMo Security**

## Table of Contents

- [Overview](#overview)
- [Quick Start](#quick-start)
- [Schedule Concepts](#schedule-concepts)
- [Creating Schedules](#creating-schedules)
- [Managing Schedules](#managing-schedules)
- [GitLab CI Integration](#gitlab-ci-integration)
- [Slack Notifications](#slack-notifications)
- [GitHub Actions Integration](#github-actions-integration)
- [Local Cron Integration](#local-cron-integration)
- [Advanced Configuration](#advanced-configuration)
- [Troubleshooting](#troubleshooting)

## Overview

JMo Security's schedule management system enables automated, recurring security scans with:

- **Kubernetes-inspired API**: Familiar patterns for DevOps teams (metadata, spec, status)
- **Cron-based scheduling**: five-field cron expressions. No backend applies the schedule's timezone: the GitLab export writes it as a comment, for you to set in GitLab; GitHub Actions runs in UTC, and local cron in the timezone of the machine's cron
- **Multiple backends**: GitLab CI, GitHub Actions, local cron
- **Slack notifications**: Success/failure alerts to team channels
- **Local persistence**: Schedules stored in `~/.jmo/schedules.json` with secure permissions

## Quick Start

### Basic Weekly Scan (CLI)

This is the supported way to create a schedule. The Python examples throughout
the rest of this guide are the internal API the CLI is built on; reach for them
only if you are embedding JMo, and read the target-shape note below first.

```bash
# Create -- --name and --cron are required
jmo schedule create \
  --name weekly-scan \
  --cron "0 2 * * 1" \
  --repos-dir ~/repos \
  --backend local-cron \
  --label team=security --label environment=production

# Inspect
jmo schedule list
jmo schedule get weekly-scan
jmo schedule validate weekly-scan

# Write it into your crontab (Linux and macOS), from the folder the scan should run in
jmo schedule install weekly-scan

# Change it, and install it again: the crontab holds a copy
jmo schedule update weekly-scan --cron "0 4 * * 1"
jmo schedule install weekly-scan

# Remove it from the crontab, then from the stored schedules
jmo schedule uninstall weekly-scan
jmo schedule delete weekly-scan --force
```

For GitLab CI or GitHub Actions, export a workflow file instead:

```bash
jmo schedule create --name image-scan --cron "0 2 * * 1" --image nginx:latest --backend gitlab-ci
jmo schedule export image-scan --output .gitlab-ci.yml
```

An exported job has its own checkout and nothing else of your machine, so a `--repos-dir`
that names a folder of yours is not there. If that folder is the only target, the scan ends
with exit code 2.
`jmo schedule create` has no option for a single repository. To scan the checkout itself,
create the schedule with the [Python API](#basic-weekly-scan-python-api) and the target
`{"repositories": {"repo": "."}}` for GitLab CI, or `{"repositories": {"repo": "/workspace"}}`
for GitHub Actions, whose exported job mounts the checkout there.

Names must start with a letter and contain only letters, digits, hyphens or
underscores (1-64 characters) — `jmo schedule create` rejects anything else,
because `jmo schedule install` would.

### Target shapes

`targets` is a nested mapping, and every consumer — both workflow generators
and the cron installer — keys off these top-level names. A target under any
other key is **ignored**: the export succeeds, the YAML is valid, and the scan
runs without it (with no other target, it ends with exit code 2). The GitLab
export logs a warning that names the key; the GitHub Actions export and
`jmo schedule install` say nothing. One older key is an exception: the GitLab
export, and only that one, also reads a top-level `urls` list.

| Target | Shape | CLI flag |
|---|---|---|
| Repositories | `{"repositories": {"repos_dir": "/repos"}}` (or `"repo"`) | `--repos-dir` |
| Container images | `{"images": ["nginx:latest", ...]}` | `--image` (repeatable) |
| Web URLs | `{"web": {"urls": ["https://...", ...]}}` | `--url` (repeatable) |
| IaC files | `{"iac": {"terraform_state": ..., "cloudformation": ..., "k8s_manifest": ...}}` | — |
| GitLab | `{"gitlab": {"repo": ..., "url": ..., "token": ...}}` | — |
| Kubernetes | `{"kubernetes": {"context": ..., "namespace": ...}}` | — |

A GitLab target's optional `url` is a self-hosted instance's address; without
it the scan uses gitlab.com. Every backend passes it on as `--gitlab-url`.
`ScanSchedule.from_simple_args(gitlab_url=...)` stores it as `jmo scan` clones
from it (a bare host becomes `https://<host>`), and a URL `jmo scan` would
refuse (`ssh://`, a user or `@` before the host, a `%` escape, ...) is refused
when the schedule is stored and again when it is exported or installed.
`jmo schedule validate` makes the same checks. The GitLab target takes only the
keys `repo`, `url` and `token`: any other (a misspelt `gitlab_url`,
say) is refused, because a URL under another name would be dropped and the
instance's token sent to gitlab.com. A `group` is refused too: name one project
in `repo`. A `url` needs a `repo` to clone from it, and `targets.gitlab` must be
a mapping.

GitHub Actions, GitLab CI and local cron each emit all six target types.

### Basic Weekly Scan (Python API)

```python
from scripts.core.schedule_manager import (
    ScheduleManager, ScanSchedule, ScheduleMetadata,
    ScheduleSpec, BackendConfig, JobTemplateSpec
)

# Initialize manager
manager = ScheduleManager()

# Create schedule
schedule = ScanSchedule(
    metadata=ScheduleMetadata(
        name="weekly-scan",
        labels={"team": "security", "environment": "production"}
    ),
    spec=ScheduleSpec(
        schedule="0 2 * * 1",  # Every Monday at 2 AM UTC
        timezone="UTC",
        backend=BackendConfig(type="gitlab-ci"),
        jobTemplate=JobTemplateSpec(
            targets={"repositories": {"repo": "."}},  # The GitLab job's checkout
            results={"base_dir": "./jmo-results", "retention_days": 90},
            options={"fail_on": "HIGH"},
            notifications={
                "enabled": True,
                "channels": [
                    {
                        "type": "slack",
                        "url": "https://hooks.slack.com/services/YOUR/WEBHOOK/URL",
                        "events": ["failure", "success"]
                    }
                ]
            }
        )
    )
)

# Save schedule
manager.create(schedule)
print(f"✅ Created schedule: {schedule.metadata.name}")
print(f"Next run: {schedule.status.nextScheduleTime}")
```

The keys of `results` that an export or the cron installer reads are `base_dir` (GitLab CI and
local cron), `path_template` (GitLab CI) and `retention_days` (GitLab CI and GitHub Actions). A
Slack channel sends a message only for the events that its `events` lists.

### Export to GitLab CI

```bash
# Export schedule as GitLab CI YAML
jmo schedule export weekly-scan > .gitlab-ci.yml
```

Two lines of the file have to be changed before you commit it, and its Slack jobs need a CI/CD
variable: see [Generated YAML Structure](#generated-yaml-structure).

Or programmatically:

```python
from scripts.core.schedule_manager import ScheduleManager
from scripts.core.workflow_generators.gitlab_ci import GitLabCIGenerator

manager = ScheduleManager()
generator = GitLabCIGenerator()
schedule = manager.get("weekly-scan")
yaml_content = generator.generate(schedule)
print(yaml_content)
```

## Schedule Concepts

### Kubernetes-Inspired Architecture

Schedules follow Kubernetes CronJob patterns for familiarity:

```yaml
apiVersion: jmo.security/v1alpha1
kind: ScanSchedule
metadata:
  name: nightly-scan
  uid: 550e8400-e29b-41d4-a716-446655440000
  labels:
    team: security
    environment: prod
  annotations:
    description: "Nightly security scan for production repos"
  creationTimestamp: "2025-10-29T02:00:00Z"
  generation: 1
spec:
  schedule: "0 2 * * *"
  timezone: "UTC"
  suspend: false
  concurrencyPolicy: "Forbid"
  startingDeadlineSeconds: 300
  successfulJobsHistoryLimit: 30
  failedJobsHistoryLimit: 10
  backend:
    type: "gitlab-ci"
    config: {}
  jobTemplate:
    targets:
      repositories:
        repo: "."
    results:
      base_dir: "./jmo-results"
      retention_days: 90
    options:
      fail_on: "HIGH"
    notifications:
      enabled: true
      channels:
        - type: "slack"
          url: "https://hooks.slack.com/services/..."
          events: ["failure", "success"]
status:
  conditions:
    - type: "Ready"
      status: "True"
      lastTransitionTime: "2025-10-29T02:00:00Z"
      reason: "Created"
      message: "Schedule created successfully"
  nextScheduleTime: "2025-10-30T02:00:00Z"
  lastScheduleTime: null
  lastSuccessfulTime: null
  active: 0
  succeeded: 0
  failed: 0
```

### Cron Syntax

Standard cron format with 5 fields:

```text
┌───────────── minute (0 - 59)
│ ┌───────────── hour (0 - 23)
│ │ ┌───────────── day of month (1 - 31)
│ │ │ ┌───────────── month (1 - 12)
│ │ │ │ ┌───────────── day of week (0 - 7, Sunday = 0 or 7)
│ │ │ │ │
* * * * *
```

**Common patterns:**

```python
# Every day at 2 AM UTC
schedule="0 2 * * *"

# Every Monday at 2 AM UTC
schedule="0 2 * * 1"

# Every 6 hours
schedule="0 */6 * * *"

# Every weekday at 9 AM UTC
schedule="0 9 * * 1-5"

# First day of month at midnight
schedule="0 0 1 * *"

# Every 15 minutes (for testing)
schedule="*/15 * * * *"
```

### Concurrency Policies

`concurrencyPolicy` (`Forbid`, the default, `Allow` or `Replace`) is stored with the
schedule and not applied: no export and no cron line changes with it. To keep scans from
overlapping, set it up in the exported workflow or in GitLab.

## Creating Schedules

### Basic Schedule

```python
from scripts.core.schedule_manager import *

manager = ScheduleManager()

schedule = ScanSchedule(
    metadata=ScheduleMetadata(name="basic-scan"),
    spec=ScheduleSpec(
        schedule="0 2 * * *",
        jobTemplate=JobTemplateSpec(
            # The checkout, where the exported GitHub Actions job mounts it
            # (GitHub Actions is the default backend)
            targets={"repositories": {"repo": "/workspace"}},
            results={"retention_days": 90},
            options={}
        )
    )
)

manager.create(schedule)
```

### Multi-Target Schedule

Scan multiple target types in one schedule:

```python
schedule = ScanSchedule(
    metadata=ScheduleMetadata(name="comprehensive-scan"),
    spec=ScheduleSpec(
        schedule="0 3 * * 1",  # Weekly Monday 3 AM
        jobTemplate=JobTemplateSpec(
            targets={
                "repositories": {"repo": "/workspace"},
                "images": ["nginx:latest", "postgres:15"],
                "web": {"urls": ["https://api.example.com"]},
                "kubernetes": {"context": "prod"}
            },
            results={"retention_days": 90},
            options={"fail_on": "HIGH", "threads": 8}
        )
    )
)
```

### Schedule with Labels

Use labels for filtering and organization:

```python
schedule = ScanSchedule(
    metadata=ScheduleMetadata(
        name="prod-backend-scan",
        labels={
            "team": "backend",
            "environment": "production",
            "priority": "critical"
        },
        annotations={
            "owner": "security-team@example.com",
            "description": "Production backend services security scan"
        }
    ),
    spec=ScheduleSpec(schedule="0 1 * * *", ...)
)
```

## Managing Schedules

### List All Schedules

```python
manager = ScheduleManager()

# List all
schedules = manager.list()
for s in schedules:
    print(f"{s.metadata.name}: {s.spec.schedule} (next: {s.status.nextScheduleTime})")

# Filter by labels
prod_schedules = manager.list(labels={"environment": "production"})
```

### Get Specific Schedule

```python
schedule = manager.get("weekly-scan")
if schedule:
    print(f"Schedule: {schedule.metadata.name}")
    print(f"Cron: {schedule.spec.schedule}")
    print(f"Next run: {schedule.status.nextScheduleTime}")
else:
    print("Schedule not found")
```

### Update Schedule

```python
# Get existing schedule
schedule = manager.get("weekly-scan")

# Modify schedule
schedule.spec.schedule = "0 3 * * *"  # Change to 3 AM
schedule.spec.jobTemplate.options["fail_on"] = "CRITICAL"  # Raise the threshold
schedule.spec.suspend = True  # Only marks it: see Suspend/Resume Schedule

# Save changes
manager.update(schedule)
print(f"✅ Updated schedule (generation {schedule.metadata.generation})")
```

### Delete Schedule

```python
success = manager.delete("weekly-scan")
if success:
    print("✅ Schedule deleted")
else:
    print("❌ Schedule not found")
```

### Suspend/Resume Schedule

```python
# Suspend
schedule = manager.get("weekly-scan")
schedule.spec.suspend = True
manager.update(schedule)

# Resume
schedule.spec.suspend = False
manager.update(schedule)
```

`suspend` (`jmo schedule update weekly-scan --suspend` on the command line) only marks the
schedule in `jmo schedule list`. The exports stay the same, and a job that is already installed
or exported keeps running. To stop it, run `jmo schedule uninstall weekly-scan`, or disable the
workflow or the pipeline schedule.

## GitLab CI Integration

### Generate GitLab CI YAML

```python
from scripts.core.workflow_generators.gitlab_ci import GitLabCIGenerator

manager = ScheduleManager()
generator = GitLabCIGenerator()

schedule = manager.get("weekly-scan")
yaml_content = generator.generate(schedule)

# Write to .gitlab-ci.yml
with open(".gitlab-ci.yml", "w") as f:
    f.write(yaml_content)
```

### Generated YAML Structure

For the schedule of [the Python example above](#basic-weekly-scan-python-api) the generator
writes the following. The scan command is shown here on one line; the generator breaks it over
several:

```yaml
# This file was generated by JMo Security Schedule Manager
# Schedule: weekly-scan
# Cron: 0 2 * * 1
# Timezone: UTC
# ...
variables:
  RESULTS_DIR: ./jmo-results/weekly-scan/${CI_PIPELINE_CREATED_AT}/${CI_PIPELINE_IID}
security-scan:
  image: ghcr.io/jimmy058910/jmo-security:latest
  stage: test
  timeout: 30m
  script:
  - mkdir -p ${RESULTS_DIR}
  - jmo ci --repo . --results-dir ${RESULTS_DIR} --fail-on HIGH --human-logs
  artifacts:
    when: always
    paths:
    - ${RESULTS_DIR}/summaries/
    reports:
      sast: ${RESULTS_DIR}/summaries/findings.sarif
    expire_in: 90 days
  rules:
  - if: $CI_PIPELINE_SOURCE == "schedule"
  - if: $CI_PIPELINE_SOURCE == "web"
```

With a Slack channel that lists both events, the jobs `notify-slack-failure-0` and
`notify-slack-success-0` follow, in the `.post` stage. They read the webhook's address from the
CI/CD variable `SLACK_WEBHOOK_URL`, and the file does not hold it. Define the variable in GitLab
under **Settings > CI/CD > Variables** and mask it. The second channel that sends reads
`SLACK_WEBHOOK_URL_2`, and so on: the head of the file names each variable and the jobs that
read it.

Change two lines by hand after each export, before you commit the file:

- **`image:`** GitLab's runner needs an image that starts a shell, and this one starts `jmo`.
  Write it with an empty entry point:

  ```yaml
  image:
    name: ghcr.io/jimmy058910/jmo-security:latest
    entrypoint: [""]
  ```

- **`sast:`** Change it to `sarif:`, the report type for a SARIF file. It needs GitLab 19.2 or
  newer on the Ultimate tier. On other tiers the file is kept as an ordinary artifact, through
  `paths:`.

### Configure GitLab Pipeline Schedule

1. Navigate to **CI/CD > Schedules** in GitLab
2. Click **New schedule**
3. Configure:
   - **Description**: `Weekly Security Scan`
   - **Interval Pattern**: Custom (use cron syntax from schedule)
   - **Cron timezone**: `UTC`
   - **Target branch**: `main`
4. Save schedule
5. GitLab will run `.gitlab-ci.yml` on schedule

## Slack Notifications

### Setup Slack Webhook

1. Go to [Slack API: Incoming Webhooks](https://api.slack.com/messaging/webhooks)
2. Create new app or select existing app
3. Enable Incoming Webhooks
4. Add New Webhook to Workspace
5. Select channel (e.g., `#security-alerts`)
6. Copy webhook URL: `https://hooks.slack.com/services/T00/B00/XXX`

### Configure Notifications

```python
schedule = ScanSchedule(
    metadata=ScheduleMetadata(name="prod-scan"),
    spec=ScheduleSpec(
        schedule="0 2 * * *",
        jobTemplate=JobTemplateSpec(
            targets={"repositories": {"repo": "/workspace"}},
            results={"retention_days": 90},
            options={},
            notifications={
                "enabled": True,
                "channels": [
                    {
                        "type": "slack",
                        "url": "https://hooks.slack.com/services/T00/B00/XXX",
                        "events": ["failure", "success"]
                    }
                ]
            }
        )
    )
)
```

The `url` is stored with the schedule, and no export writes it into its file. Define the address
where the exported file reads it: in GitLab as the masked CI/CD variable `SLACK_WEBHOOK_URL`, in
GitHub as the repository secret of the same name.

### Multiple Slack Channels

```python
notifications={
    "enabled": True,
    "channels": [
        {
            "type": "slack",
            "url": "https://hooks.slack.com/services/T00/B00/XXX",  # #security
            "events": ["failure", "success"]
        },
        {
            "type": "slack",
            "url": "https://hooks.slack.com/services/T00/B01/YYY",  # #devops
            "events": ["failure"]
        }
    ]
}
```

The GitLab export reads one CI/CD variable for each channel that sends: here `SLACK_WEBHOOK_URL`
for #security and `SLACK_WEBHOOK_URL_2` for #devops. The GitHub Actions export reads the secret
`SLACK_WEBHOOK_URL` for all of them, so they post to one address until you give the secret
another name in the steps of the second channel.

### Notification Message Format

Each message says whether the scan completed or failed, and names the schedule. Beyond that:

- The GitLab job's message has fields for the pipeline, the project and the branch, and a button for the pipeline
- The GitHub Actions step's message has a link to the run

Neither holds the findings, the commit or the duration of the scan.

### Security Best Practices

**DO NOT hardcode webhook URLs in code:**

```python
# ❌ BAD - Hardcoded secret
notifications={
    "enabled": True,
    "channels": [{"type": "slack", "url": "https://hooks.slack.com/...", "events": ["failure"]}]
}

# ✅ GOOD - Use environment variable
import os
notifications={
    "enabled": True,
    "channels": [{"type": "slack", "url": os.environ["SLACK_WEBHOOK_URL"], "events": ["failure"]}]
}

# ✅ GOOD - Use GitLab CI variable
# In .gitlab-ci.yml:
# SLACK_WEBHOOK_URL is configured as masked CI/CD variable
```

## GitHub Actions Integration

### Generate GitHub Actions Workflow (Recommended)

The `GitHubActionsGenerator` produces a complete workflow YAML from a `ScanSchedule` object. This
example exports `basic-scan`, the schedule created under [Basic Schedule](#basic-schedule):

```python
from scripts.core.schedule_manager import ScheduleManager
from scripts.core.workflow_generators.github_actions import GitHubActionsGenerator

manager = ScheduleManager()
generator = GitHubActionsGenerator()

schedule = manager.get("basic-scan")
yaml_content = generator.generate(schedule)

# Write to .github/workflows/jmo-nightly.yml
with open(".github/workflows/jmo-nightly.yml", "w") as f:
    f.write(yaml_content)
```

Or via the CLI export:

```bash
jmo schedule export basic-scan --backend github-actions > .github/workflows/jmo-nightly.yml
```

### Generated Workflow Structure

The generator emits a complete pipeline:

- **Name:** `JMo Security Scan: <schedule-name>`
- **Triggers:** cron schedule (from `spec.schedule`) + manual `workflow_dispatch`
- **Permissions:** `contents: read`, `actions: read` (the SARIF upload needs it in a private repository), `security-events: write` (for the SARIF upload)
- **Job:** runs on `ubuntu-latest`: checks out the code, makes the `results` folder and opens it to every user, runs `jmo scan` (`jmo ci` when the schedule has a `fail_on`) in the `ghcr.io/jimmy058910/jmo-security` image with `docker run`, uploads the results as an artifact and uploads SARIF. When notifications are enabled (`"enabled": True` in the schedule's `notifications`), it also posts to Slack for each event, `success` or `failure`, that a Slack channel lists

The job mounts the checkout at `/workspace`, so the schedule's repository target has to be
`{"repositories": {"repo": "/workspace"}}`. The image runs as uid 1000 and a GitHub-hosted runner
as uid 1001, so the step "Open the results folder" makes the folder before the scan. It stops, and
no scan runs, when `results` is a symbolic link. A file you exported earlier does not have this
step: export it again.

The Slack steps read the webhook address from a repository secret named
`SLACK_WEBHOOK_URL`. Add it under **Settings → Secrets and variables → Actions**. Without
it those steps fail, and the job with them.

### Action versions

The generated workflow names each action by its major version, such as
`actions/checkout@v7`, so fixes within that version reach you by themselves. These
versions need a runner at 2.327.1 or newer, which matters only if you host your own. A
file you exported earlier keeps the versions it was written with: export it again to move.

A tag can be moved by whoever controls the action. To rule that out, replace each tag with
the full commit it points to and keep the version as a comment:

```yaml
uses: actions/checkout@<40-character commit>  # v7.0.1
```

A pinned action gets no fixes by itself, so turn on
[Dependabot for GitHub Actions](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/keeping-your-actions-up-to-date-with-dependabot)
when you do this. It updates the commit and the comment together.

### Manual GitHub Actions Workflow (Advanced)

If you want full control over the workflow without the generator, use this template as a starting point:

```yaml
# .github/workflows/security-scan.yml
name: Security Scan

on:
  schedule:
    - cron: '0 2 * * 1'  # Every Monday at 2 AM UTC
  workflow_dispatch:

permissions:
  contents: read
  actions: read  # The SARIF upload needs it in a private repository
  security-events: write  # Required for the SARIF upload

jobs:
  security-scan:
    runs-on: ubuntu-latest

    steps:
      - name: Checkout code
        uses: actions/checkout@v7

      - name: Run security scan
        run: |
          # The image runs as uid 1000 and the runner as uid 1001:
          # make the folders the container writes, and open them
          mkdir -p results .jmo
          chmod 777 results .jmo
          docker run --rm \
            -v "$PWD:/scan" \
            -w /scan \
            ghcr.io/jimmy058910/jmo-security:latest \
            ci --repo . --results-dir /scan/results --fail-on HIGH

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: results/summaries/findings.sarif

      - name: Upload results
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: security-results
          path: results/summaries/

      - name: Notify Slack on success
        if: success()
        uses: slackapi/slack-github-action@v4
        with:
          webhook: ${{ secrets.SLACK_WEBHOOK_URL }}
          webhook-type: incoming-webhook
          payload: |
            {
              "text": "✅ Security Scan Completed",
              "blocks": [
                {
                  "type": "section",
                  "text": {
                    "type": "mrkdwn",
                    "text": "*Security Scan: security-scan*\n*Status:* ✅ Success\n*Run:* <${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}|#${{ github.run_number }}>\n*Commit:* ${{ github.sha }} by ${{ github.actor }}"
                  }
                }
              ]
            }

      - name: Notify Slack on failure
        if: failure()
        uses: slackapi/slack-github-action@v4
        with:
          webhook: ${{ secrets.SLACK_WEBHOOK_URL }}
          webhook-type: incoming-webhook
          payload: |
            {
              "text": "❌ Security Scan Failed",
              "blocks": [
                {
                  "type": "section",
                  "text": {
                    "type": "mrkdwn",
                    "text": "*Security Scan: security-scan*\n*Status:* ❌ Failed\n*Run:* <${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}|#${{ github.run_number }}>\n*Commit:* ${{ github.sha }} by ${{ github.actor }}"
                  }
                }
              ]
            }
```

## Local Cron Integration

### Shell Script Generation

A dedicated shell-script generator is not yet implemented (only `gitlab_ci.py` and `github_actions.py` ship in `scripts/core/workflow_generators/` today). For local cron, create the schedule with `--backend local-cron` and run `jmo schedule install <name>` from the folder the scan should run in (Linux and macOS): it writes the crontab entry. Use the manual setup below when you want a script of your own.

### Manual Cron Setup

1. Create scan script:

```bash
#!/bin/bash
# /usr/local/bin/jmo-weekly-scan.sh

set -euo pipefail

# cron starts a job with PATH=/usr/bin:/bin: add the folder that `command -v jmo` names
PATH="$HOME/.local/bin:$PATH"

# Configuration
REPOS_DIR="/path/to/repos"
RESULTS_DIR="/path/to/results/$(date +%Y-%m-%d)"
SLACK_WEBHOOK="https://hooks.slack.com/services/..."

# Run scan
jmo ci --repos-dir "$REPOS_DIR" --results-dir "$RESULTS_DIR" --fail-on HIGH

# Generate reports
jmo report "$RESULTS_DIR"

# Notify Slack on success
curl -X POST "$SLACK_WEBHOOK" \
  -H 'Content-Type: application/json' \
  -d "{\"text\": \"✅ Security scan completed: $RESULTS_DIR\"}"
```

2. Make executable:

```bash
chmod +x /usr/local/bin/jmo-weekly-scan.sh
```

3. Add to crontab:

```bash
# Edit crontab
crontab -e

# Add schedule (every Monday at 2 AM)
0 2 * * 1 /usr/local/bin/jmo-weekly-scan.sh >> $HOME/jmo-scan.log 2>&1
```

4. Verify cron job:

```bash
crontab -l
```

Cron gives a scan no terminal, so on a machine without the scanners a scheduled scan installs
them on its first run, as [Pre-Scan Tool Checks](USER_GUIDE.md#pre-scan-tool-checks)
describes. So does the cron line that `jmo schedule install` writes. In a script of your own,
`--no-install` turns this off. `jmo schedule create` has no option for it: to keep a
schedule's scans from installing, list only installed tools under `tools:` in the `jmo.yml`
of the folder where you ran `jmo schedule install`.

## Advanced Configuration

### History Limits

`successfulJobsHistoryLimit` and `failedJobsHistoryLimit` are stored with the schedule and not
applied. To set how many days GitLab CI or GitHub Actions keeps the results, use
`retention_days`:

```python
jobTemplate=JobTemplateSpec(
    targets={"repositories": {"repo": "."}},
    results={"retention_days": 30},  # 90 when it is not set
    options={}
)
```

### Starting Deadline

In a GitLab export, `startingDeadlineSeconds` sets the job's `timeout:`, in whole minutes: how
long the scan may run, not how late it may start. Without it the timeout is 30 minutes. The
GitHub Actions export and local cron ignore it.

```python
spec=ScheduleSpec(
    schedule="0 2 * * *",
    startingDeadlineSeconds=3600  # timeout: 1h in the GitLab export
)
```

### Backend-Specific Configuration

`BackendConfig` takes a `config` mapping, which is stored with the schedule and not applied. To
set runner tags, retries or another image, edit the exported file.

## Troubleshooting

### Schedule Not Running

**Check that the job is installed or exported:** a stored schedule runs nothing by itself.

- Local cron: `crontab -l` lists the job once `jmo schedule install` has run
- GitHub Actions: the exported workflow is committed
- GitLab CI: the exported file is committed, and a pipeline schedule exists in GitLab

A schedule that `jmo schedule list` shows as `SUSPENDED` is not stopped by that: see
[Suspend/Resume Schedule](#suspendresume-schedule).

**Verify cron syntax:**

```python
from croniter import croniter
from datetime import datetime

try:
    cron = croniter("0 2 * * *", datetime.now())
    next_run = cron.get_next(datetime)
    print(f"✅ Valid cron, next run: {next_run}")
except ValueError as e:
    print(f"❌ Invalid cron: {e}")
```

### Slack Notifications Not Working

**Test webhook directly:**

```bash
curl -X POST 'https://hooks.slack.com/services/YOUR/WEBHOOK/URL' \
  -H 'Content-Type: application/json' \
  -d '{"text": "Test notification from JMo Security"}'
```

**Check GitLab CI variable:**

1. Go to **Settings > CI/CD > Variables**
2. Verify that each variable the head of the exported file names (`SLACK_WEBHOOK_URL`, and `SLACK_WEBHOOK_URL_2` when a second channel sends) exists and is not expired
3. If the pipeline runs on a branch that is not protected, make sure the variable is not marked as protected. Keep it masked

### Permission Denied: schedules.json

```bash
# Fix permissions
chmod 600 ~/.jmo/schedules.json

# Verify
ls -la ~/.jmo/schedules.json
# Should show: -rw------- (owner read/write only)
```

### Next Run Time Not Updating

```python
from datetime import datetime, timezone
from croniter import croniter

schedule = manager.get("weekly-scan")
now = datetime.now(timezone.utc)
cron = croniter(schedule.spec.schedule, now)
schedule.status.nextScheduleTime = cron.get_next(datetime).isoformat()
manager.update(schedule)
print(f"✅ Updated next run: {schedule.status.nextScheduleTime}")
```

### GitLab CI YAML Not Generating Correctly

```python
# Print what the generator writes
generator = GitLabCIGenerator()
schedule = manager.get("weekly-scan")

yaml_content = generator.generate(schedule)
print("=" * 80)
print("GENERATED YAML:")
print("=" * 80)
print(yaml_content)
```

## See Also

- [USER_GUIDE.md](USER_GUIDE.md) — Complete user guide with all CLI commands
- [Slack Integration Examples](examples/slack-notifications.md) — Real-world Slack integration patterns
- [GitLab CI Examples](examples/.gitlab-ci.yml) — Example GitLab CI configurations
- [ROADMAP.md](../ROADMAP.md) — Future schedule management features

## Need Help?

- **Bug reports**: [GitHub Issues](https://github.com/jimmy058910/jmo-security-repo/issues)
- **Questions**: [GitHub Discussions](https://github.com/jimmy058910/jmo-security-repo/discussions)
- **Documentation**: [docs.jmotools.com](https://docs.jmotools.com)
