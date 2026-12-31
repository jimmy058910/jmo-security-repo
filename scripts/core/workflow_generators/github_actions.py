"""GitHub Actions workflow generator for JMo Security scheduled scans.

Generates .github/workflows/*.yml files from ScanSchedule objects.
"""

from __future__ import annotations

import json
import shlex
from typing import Any

import yaml

from scripts.core.schedule_manager import (
    ScanSchedule,
    gitlab_target_url,
    reject_api_spec_without_url,
    reject_workflow_expressions,
)

# What the steps of the exported workflow, and of the wizard's in both modes,
# need of the job's token. A repository whose default token is read-only gave
# the SARIF upload no write permission. The block takes away every permission it
# does not name, so a step that needs another one has to add it here.
WORKFLOW_PERMISSIONS = """permissions:
  contents: read
  actions: read  # The SARIF upload needs it in a private repository
  security-events: write  # For the SARIF upload
"""


class GitHubActionsGenerator:
    """Generate GitHub Actions workflows from ScanSchedule."""

    def __init__(self):
        """Initialize the generator."""

    def generate(self, schedule: ScanSchedule) -> str:
        """Generate complete GitHub Actions workflow YAML.

        Args:
            schedule: ScanSchedule object to convert

        Returns:
            str: Complete YAML workflow content

        Example:
            >>> gen = GitHubActionsGenerator()
            >>> yaml_content = gen.generate(schedule)
            >>> with open('.github/workflows/jmo-nightly.yml', 'w') as f:
            ...     f.write(yaml_content)
        """
        # Also checked when a schedule is stored; this is for one edited by hand.
        reject_workflow_expressions(schedule)
        head = {
            "name": self._workflow_name(schedule),
            "on": self._generate_triggers(schedule),
        }
        jobs = {"jobs": {"security-scan": self._generate_job(schedule)}}

        # The permissions go in as text: `yaml.dump` writes no comment.
        return (
            yaml.dump(head, sort_keys=False, default_flow_style=False)
            + WORKFLOW_PERMISSIONS
            + yaml.dump(jobs, sort_keys=False, default_flow_style=False)
        )

    def _workflow_name(self, schedule: ScanSchedule) -> str:
        """Generate workflow name from schedule metadata.

        Args:
            schedule: ScanSchedule object

        Returns:
            str: Human-readable workflow name
        """
        return f"JMo Security Scan: {schedule.metadata.name}"

    def _generate_triggers(self, schedule: ScanSchedule) -> dict[str, Any]:
        """Generate workflow triggers (cron + manual dispatch).

        Args:
            schedule: ScanSchedule object

        Returns:
            dict: GitHub Actions trigger configuration
        """
        return {
            "schedule": [{"cron": schedule.spec.schedule}],
            "workflow_dispatch": {},  # Allow manual triggers
        }

    def _generate_job(self, schedule: ScanSchedule) -> dict[str, Any]:
        """Generate security-scan job definition.

        Args:
            schedule: ScanSchedule object

        Returns:
            dict: Complete job configuration
        """
        steps: list[dict[str, Any]] = [
            self._checkout_step(),
            self._open_results_step(),
            self._scan_step(schedule),
            self._upload_results_step(schedule),
            self._upload_sarif_step(),
        ]

        # Add notification steps if enabled
        if schedule.spec.jobTemplate.notifications.get("enabled"):
            steps.extend(self._notification_steps(schedule))

        job = {"runs-on": "ubuntu-latest", "steps": steps}

        return job

    def _checkout_step(self) -> dict[str, Any]:
        """Generate repository checkout step.

        Returns:
            dict: Checkout step configuration
        """
        return {"name": "Checkout code", "uses": "actions/checkout@v7"}

    def _open_results_step(self) -> dict[str, Any]:
        """Generate the step that makes the results folder and opens it.

        The image runs as uid 1000 and a GitHub-hosted runner as uid 1001, so
        the container cannot create `results/` in the mounted checkout. Both
        commands follow a link, and the repository can hold one of that name:
        the step stops there, or it would open a folder outside the checkout.

        Returns:
            dict: Results folder step configuration
        """
        return {
            "name": "Open the results folder",
            "run": "if [ -L results ]; then "
            'echo "results is a symbolic link, not opened" >&2; exit 1; fi; '
            "mkdir -p results && chmod 777 results",
        }

    def _scan_step(self, schedule: ScanSchedule) -> dict[str, Any]:
        """Generate JMo scan step using Docker image.

        Args:
            schedule: ScanSchedule object

        Returns:
            dict: Scan step configuration with all target types
        """
        args = self._build_scan_args(schedule)
        gitlab = schedule.spec.jobTemplate.targets.get("gitlab") or {}
        if not gitlab.get("token"):
            return {
                "name": "Run JMo Security Scan",
                "run": f'docker run --rm -v "$(pwd)":/workspace ghcr.io/jimmy058910/jmo-security:latest {args}',
            }
        # The token reaches the container by environment, never argv, where the
        # process list shows it: GitHub sets it on the step and `-e` forwards it
        # by name, as the wizard's own Docker command does. `jmo scan` reads
        # GITLAB_TOKEN when no --gitlab-token is given.
        return {
            "name": "Run JMo Security Scan",
            "env": {"GITLAB_TOKEN": "${{ secrets.GITLAB_TOKEN }}"},  # nosec B105 - a secret reference, not a password
            "run": f'docker run --rm -v "$(pwd)":/workspace -e GITLAB_TOKEN ghcr.io/jimmy058910/jmo-security:latest {args}',
        }

    def _build_scan_args(self, schedule: ScanSchedule) -> str:
        """Build jmo scan command arguments.

        Supports all 6 target types:
        - Repositories (--repo, --repos-dir)
        - Container images (--image)
        - IaC files (--terraform-state, --cloudformation, --k8s-manifest)
        - Web URLs (--url, --api-spec)
        - GitLab repos (--gitlab-repo)
        - Kubernetes clusters (--k8s-context, --k8s-namespace)

        Args:
            schedule: ScanSchedule object

        Returns:
            str: Complete command line arguments
        """
        spec = schedule.spec.jobTemplate
        # A severity threshold makes it `jmo ci`: `jmo scan` has no --fail-on,
        # and `--fail-on HIGH` resolved as the prefix of --fail-on-store-error,
        # leaving HIGH unrecognised, so the step exited 2 (#1277).
        fail_on = spec.options.get("fail_on")
        args = ["ci" if fail_on else "scan"]

        # Add targets based on type
        targets = spec.targets

        # 1. Repositories
        if "repositories" in targets:
            repos = targets["repositories"]
            if "repo" in repos:
                args.extend(["--repo", repos["repo"]])
            if "repos_dir" in repos:
                args.extend(["--repos-dir", repos["repos_dir"]])

        # 2. Container Images
        if "images" in targets:
            for image in targets["images"]:
                args.extend(["--image", image])

        # 3. IaC Files
        if "iac" in targets:
            iac = targets["iac"]
            if "terraform_state" in iac:
                args.extend(["--terraform-state", iac["terraform_state"]])
            if "cloudformation" in iac:
                args.extend(["--cloudformation", iac["cloudformation"]])
            if "k8s_manifest" in iac:
                args.extend(["--k8s-manifest", iac["k8s_manifest"]])

        # 4. Web URLs
        if "web" in targets:
            web = targets["web"]
            reject_api_spec_without_url(web)
            if "urls" in web:
                for url in web["urls"]:
                    args.extend(["--url", url])
            if "api_spec" in web:
                args.extend(["--api-spec", web["api_spec"]])

        # 5. GitLab Repos
        if "gitlab" in targets:
            gitlab = targets["gitlab"]
            # Without it a self-hosted instance's project is cloned from
            # gitlab.com, which is offered the instance's token.
            gitlab_url = gitlab_target_url(gitlab)
            if gitlab_url:
                args.extend(["--gitlab-url", gitlab_url])
            if "repo" in gitlab:
                args.extend(["--gitlab-repo", gitlab["repo"]])
            # A token is passed by environment: see _scan_step.

        # 6. Kubernetes Clusters
        if "kubernetes" in targets:
            k8s = targets["kubernetes"]
            if "context" in k8s:
                args.extend(["--k8s-context", k8s["context"]])
            if "namespace" in k8s:
                args.extend(["--k8s-namespace", k8s["namespace"]])
            elif k8s.get("all_namespaces"):
                args.append("--k8s-all-namespaces")

        # Add results directory
        args.extend(["--results-dir", "/workspace/results"])

        # Add options
        opts = spec.options
        if opts.get("allow_missing_tools"):
            args.append("--allow-missing-tools")
        if "threads" in opts:
            args.extend(["--threads", str(opts["threads"])])
        # Read by GitLab and dropped here, silently.
        if "timeout" in opts:
            args.extend(["--timeout", str(opts["timeout"])])
        if fail_on:
            args.extend(["--fail-on", fail_on])

        # Human-readable logs for GitHub Actions
        args.append("--human-logs")

        # Quote every element before it lands in the step's `run:` shell line.
        #
        # This used to be a bare `" ".join(args)`. The values come straight from
        # `jmo schedule create --repos-dir/--image/--url/...`, so
        # `--repos-dir '/tmp/r; touch /tmp/PWNED'` produced a workflow whose
        # `run:` line ended the docker command at the `;` and executed the rest
        # in the runner, with the job's permissions; `$(id)` substituted for the
        # same reason. The everyday version of the same bug is quieter and hits
        # more people: a path containing a space split into two arguments.
        #
        # `shlex.quote` is what `cron_installer._generate_cron_entry` already
        # uses for these identical fields -- the cron path validated and quoted
        # them while this one did neither. Runners are Linux, so POSIX quoting
        # is the correct dialect. Flags and ordinary paths are returned
        # unchanged. No value here may hold `${{`, which GitHub expands before
        # the shell sees the line, quoted or not: `generate` refuses one.
        return " ".join(shlex.quote(arg) for arg in args)

    def _upload_results_step(self, schedule: ScanSchedule) -> dict[str, Any]:
        """Generate artifact upload step.

        Args:
            schedule: ScanSchedule object

        Returns:
            dict: Upload artifact step configuration
        """
        retention_days = schedule.spec.jobTemplate.results.get("retention_days", 90)

        return {
            "name": "Upload scan results",
            "uses": "actions/upload-artifact@v7",
            "with": {
                "name": f"jmo-results-{schedule.metadata.name}-${{{{ github.run_number }}}}",
                "path": "results/summaries/",
                "retention-days": retention_days,
            },
            "if": "always()",
        }

    def _upload_sarif_step(self) -> dict[str, Any]:
        """Generate SARIF upload step for GitHub Security.

        Returns:
            dict: SARIF upload step configuration
        """
        return {
            "name": "Upload SARIF to GitHub Security",
            "uses": "github/codeql-action/upload-sarif@v4",
            "with": {"sarif_file": "results/summaries/findings.sarif"},
            "if": "always()",
        }

    def _notification_steps(self, schedule: ScanSchedule) -> list[dict[str, Any]]:
        """Generate Slack/email notification steps.

        Args:
            schedule: ScanSchedule object

        Returns:
            list: List of notification step configurations
        """
        steps = []
        channels = schedule.spec.jobTemplate.notifications.get("channels", [])

        for channel in channels:
            if channel["type"] == "slack":
                # Failure notification
                if "failure" in channel.get("events", []):
                    steps.append(
                        {
                            "name": "Notify Slack on failure",
                            "if": "failure()",
                            "uses": "slackapi/slack-github-action@v4",
                            "with": {
                                "webhook": "${{ secrets.SLACK_WEBHOOK_URL }}",
                                "webhook-type": "incoming-webhook",
                                "payload": self._slack_payload(schedule, "failure"),
                            },
                        }
                    )

                # Success notification
                if "success" in channel.get("events", []):
                    steps.append(
                        {
                            "name": "Notify Slack on success",
                            "if": "success()",
                            "uses": "slackapi/slack-github-action@v4",
                            "with": {
                                "webhook": "${{ secrets.SLACK_WEBHOOK_URL }}",
                                "webhook-type": "incoming-webhook",
                                "payload": self._slack_payload(schedule, "success"),
                            },
                        }
                    )

        return steps

    def _slack_payload(self, schedule: ScanSchedule, event_type: str) -> str:
        """Generate Slack notification payload.

        Args:
            schedule: ScanSchedule object
            event_type: "success" or "failure"

        Returns:
            str: JSON-encoded Slack payload
        """
        if event_type == "failure":
            emoji = "🚨"
            title = "JMo Security Scan Failed"
            message = f"Security scan *{schedule.metadata.name}* failed"
        else:
            emoji = "✅"
            title = "JMo Security Scan Completed"
            message = f"Security scan *{schedule.metadata.name}* completed successfully"

        payload = {
            "text": f"{emoji} {title}",
            "blocks": [
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"{message}\nRun: <${{{{ github.server_url }}}}/${{{{ github.repository }}}}/actions/runs/${{{{ github.run_id }}}}|View Details>",
                    },
                }
            ],
        }

        return json.dumps(payload)
