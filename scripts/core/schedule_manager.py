"""Schedule management following Kubernetes CronJob API patterns."""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field, fields
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

from scripts.core.validation import gitlab_clone_base

if TYPE_CHECKING:
    from croniter import croniter

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

# `jmo scan` puts `--repo`, `--repos-dir` and `--targets` in one mutually
# exclusive group, so a schedule carrying more than one of them renders a
# command that exits 2 in every consumer -- at scan time, in CI, long after the
# schedule was accepted (#1020).
#
# The rule is stated here rather than derived at run time because
# `scripts/core/` must not import `scripts/cli/`; `check_import_direction.py`
# enforces that, and it is right to. Restating a rule is a mirror, and mirrors
# drift, so `tests/unit/test_schedule_mutually_exclusive_targets.py` reads the
# real parser and fails if this set stops matching the group it describes --
# including if a fourth option joins it.
#
# Only the first two are reachable from a schedule today: no consumer emits
# `--targets` or `--tsv`. They are listed because the authority lists them, not
# because a generator uses them.
MUTUALLY_EXCLUSIVE_REPOSITORY_KEYS: tuple[str, ...] = (
    "repo",
    "repos_dir",
    "targets",
    "tsv",
)

# The `targets["repositories"]` key each scan flag corresponds to. Keeping the
# mapping explicit is what lets the test compare two vocabularies without
# guessing at a transformation between them.
REPOSITORY_KEY_TO_SCAN_FLAG: dict[str, str] = {
    "repo": "--repo",
    "repos_dir": "--repos-dir",
    "targets": "--targets",
    "tsv": "--tsv",
}


def read_cron(expression: str, start: datetime | None = None) -> croniter:
    """The schedule a cron expression names, from `start` on. Raises what croniter
    raises for a bad one. The library is loaded here, when a schedule is read."""
    from croniter import croniter

    return croniter(expression, start)


class ConflictingTargetsError(ValueError):
    """A schedule names more than one mutually exclusive repository target."""


def _reject_conflicting_repository_targets(repositories: dict[str, Any]) -> None:
    """Raise if `repositories` names more than one exclusive target.

    Checks the whole set rather than the one pair that was filed, so a future
    writer that reaches `targets` is covered without another fix.
    """
    named = [
        key
        for key in MUTUALLY_EXCLUSIVE_REPOSITORY_KEYS
        if repositories.get(key) not in (None, "", [], {})
    ]
    if len(named) > 1:
        flags = ", ".join(REPOSITORY_KEY_TO_SCAN_FLAG[key] for key in named)
        raise ConflictingTargetsError(
            f"schedule names {len(named)} mutually exclusive repository targets "
            f"({', '.join(named)}). `jmo scan` accepts only one of {flags}, so "
            f"this schedule would render a command that exits 2 in every "
            f"consumer. Pass exactly one."
        )


class SpecWithoutTargetError(ValueError):
    """A schedule names an OpenAPI definition and no URL for zap to attack."""


def reject_api_spec_without_url(web: dict[str, Any]) -> None:
    """Raise if `web` names an `api_spec` and not exactly one of `urls`.

    `jmo scan --api-spec` needs `--url`: zap imports the definition and sends
    its operations there, and without one it attacked the servers the
    definition names (#1331). With several `--url` it pairs with none of them:
    decided 2026-11-05, that exits 2 too (#1423). A schedule holding either
    renders that command in every consumer. Called where a schedule is built
    and by each generator, since `schedules.json` can be edited by hand.
    """
    if not web.get("api_spec"):
        return
    urls = web.get("urls") or []
    if not urls:
        raise SpecWithoutTargetError(
            f"schedule names web.api_spec ({web['api_spec']}) and no web.urls: "
            "`jmo scan --api-spec` needs --url, the API zap attacks with the "
            "definition, so this schedule would render a command that exits 2. "
            "Add the API's address as a URL."
        )
    if len(urls) > 1:
        raise SpecWithoutTargetError(
            f"schedule names web.api_spec ({web['api_spec']}) and {len(urls)} "
            "web.urls: `jmo scan --api-spec` needs exactly one --url, the API "
            "zap attacks with the definition, so this schedule would render a "
            "command that exits 2. Keep the API's URL here and scan the others "
            "in a schedule of their own."
        )


class InvalidGitLabUrlError(ValueError):
    """A schedule names a GitLab URL that `jmo scan --gitlab-url` would refuse."""


class WorkflowExpressionError(ValueError):
    """A schedule value holds `${{`, which GitHub Actions evaluates."""


GITHUB_EXPRESSION = "${{"


def reject_github_expression(value: str, where: str) -> None:
    """Raise if `value`, a value a user wrote, holds GitHub's `${{`.

    GitHub evaluates `${{ ... }}` anywhere in a workflow before the shell sees
    the line, quotes included, so `--image 'alpine:3.19${{ secrets.X }}'` put
    the secret in the command (#1552). Passing the value through `env:` would
    not help: GitHub evaluates expressions in `env:` values too. No target, path
    or option needs the sequence. The message names the field, not the value,
    which may hold credentials.
    """
    if GITHUB_EXPRESSION in value:
        raise WorkflowExpressionError(
            f"{where} holds `" + GITHUB_EXPRESSION + "`, which GitHub Actions "
            "evaluates as an expression before the shell runs: a workflow made "
            "from it would substitute whatever it names, a secret included. No "
            "scan value needs it; remove it."
        )


def _strings(value: Any, where: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, dict):
        for key, item in value.items():
            # A key is written by the user too (a label's name, say).
            yield f"{where} (one of its keys)", str(key)
            yield from _strings(item, f"{where}.{key}")
    elif isinstance(value, list | tuple):
        for index, item in enumerate(value):
            yield from _strings(item, f"{where}[{index}]")


def reject_workflow_expressions(schedule: ScanSchedule) -> None:
    """Raise if any value of `schedule` holds `${{`; see `reject_github_expression`.

    Every string of its metadata and spec, not only the ones an exporter reads
    today: the name reaches the workflow's `name:` and artifact name, and a
    hand-edited `schedules.json` skips the CLI's name check.
    """
    data = schedule.to_dict()
    for part in ("metadata", "spec"):
        for where, text in _strings(data[part], part):
            reject_github_expression(text, where)


# The only keys of `targets["gitlab"]` that any consumer reads.
GITLAB_TARGET_KEYS: tuple[str, ...] = ("repo", "url", "token")


def gitlab_target_url(gitlab: Any) -> str | None:
    """The `--gitlab-url` a schedule's `targets["gitlab"]` needs, or None.

    None when the target names no URL, which `jmo scan` reads as gitlab.com.
    Otherwise the URL as `scan_gitlab_repo` clones from it (`gitlab_clone_base`,
    the one check of a GitLab URL): a bare host becomes `https://<host>`.
    Without `--gitlab-url` a scan of a self-hosted instance cloned gitlab.com and
    offered it the instance's token, so every writer and every generator asks
    this, and a URL the scan would refuse is refused where the schedule is built
    or stored, not when it first fires. The message never repeats the URL, which
    may carry credentials typed into it.

    The target is checked whole, because a URL under another name never reaches
    this check: `{"repo": ..., "gitlab_url": ...}` exported with no `--gitlab-url`
    and the instance's token went to gitlab.com. So a key outside
    `GITLAB_TARGET_KEYS` is refused (named: a key is not a secret, a value may
    be), as is a target that is not a mapping, and a URL with no `repo` to
    clone from it. A `group` is refused by name: `--gitlab-group` was removed
    until JMo lists a group's projects (issue #1407), and a schedule written
    before then still holds one.

    Raises:
        InvalidGitLabUrlError: The target is not a mapping, has an unknown key,
            or has a `url` that is not text, that the scan would refuse, or that
            has nothing to clone.
    """
    if not isinstance(gitlab, dict):
        raise InvalidGitLabUrlError(
            "targets.gitlab must be a mapping with the keys "
            + ", ".join(GITLAB_TARGET_KEYS)
        )
    if "group" in gitlab:
        raise InvalidGitLabUrlError(
            "targets.gitlab.group is not supported: JMo cannot list a group's "
            "projects yet, and the scan it made instead cloned nothing. Name "
            "one project in gitlab.repo (group/project)."
        )
    unknown = sorted(str(key) for key in gitlab if key not in GITLAB_TARGET_KEYS)
    if unknown:
        raise InvalidGitLabUrlError(
            "targets.gitlab has the key "
            + ", ".join(repr(key) for key in unknown)
            + ", which nothing reads (a misspelt url key would clone from "
            "gitlab.com with the instance's token); its keys are "
            + ", ".join(GITLAB_TARGET_KEYS)
        )
    raw = gitlab.get("url")
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise InvalidGitLabUrlError(
            "gitlab.url must be text, the GitLab instance's URL"
        )
    if not raw.strip():
        return None
    try:
        url = gitlab_clone_base(raw)
    except ValueError as exc:
        raise InvalidGitLabUrlError(
            f"gitlab.url is a URL `jmo scan --gitlab-url` would refuse: {exc}"
        ) from None
    if not gitlab.get("repo"):
        raise InvalidGitLabUrlError(
            "gitlab.url names an instance, and gitlab.repo names nothing to "
            "clone from it"
        )
    return url


def reject_unusable_gitlab_target(schedule: ScanSchedule) -> None:
    """Raise if `schedule`'s GitLab target is one the generators would refuse.

    Called by the manager before it stores a schedule, so a schedule built any
    way (the factory, the CLI, a `ScanSchedule(...)` written out by hand) cannot
    be stored with one, and by `jmo schedule validate`, so it says what `export`
    and `install` say. Not called when the file is read: one hand-edited
    schedule must not take out `list`, and the generators check it again.
    """
    targets = schedule.spec.jobTemplate.targets
    if "gitlab" in targets:
        gitlab_target_url(targets["gitlab"])


@dataclass
class ScheduleMetadata:
    """Kubernetes-style metadata."""

    name: str
    uid: str = field(default_factory=lambda: str(uuid.uuid4()))
    labels: dict[str, str] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)
    creationTimestamp: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )
    generation: int = 1


@dataclass
class BackendConfig:
    """Backend-specific configuration."""

    type: str  # "github-actions" | "gitlab-ci" | "local-cron"
    config: dict[str, Any] = field(default_factory=dict)


@dataclass
class JobTemplateSpec:
    """Scan job specification."""

    targets: dict[str, Any]
    results: dict[str, Any]
    options: dict[str, Any]
    notifications: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScheduleSpec:
    """Schedule specification (Kubernetes CronJob-inspired)."""

    schedule: str  # Cron syntax
    timezone: str = "UTC"
    suspend: bool = False
    concurrencyPolicy: str = "Forbid"  # Forbid|Allow|Replace
    startingDeadlineSeconds: int | None = None
    successfulJobsHistoryLimit: int = 30
    failedJobsHistoryLimit: int = 10
    backend: BackendConfig = field(
        default_factory=lambda: BackendConfig(type="github-actions")
    )
    jobTemplate: JobTemplateSpec = field(
        default_factory=lambda: JobTemplateSpec(targets={}, results={}, options={})
    )


@dataclass
class ScheduleStatus:
    """Runtime status."""

    conditions: list[dict[str, Any]] = field(default_factory=list)
    lastScheduleTime: str | None = None
    lastSuccessfulTime: str | None = None
    nextScheduleTime: str | None = None
    active: int = 0
    succeeded: int = 0
    failed: int = 0


@dataclass
class ScanSchedule:
    """Complete schedule resource."""

    apiVersion: str = "jmo.security/v1alpha1"
    kind: str = "ScanSchedule"
    metadata: ScheduleMetadata = field(
        default_factory=lambda: ScheduleMetadata(name="")
    )
    spec: ScheduleSpec = field(
        default_factory=lambda: ScheduleSpec(
            schedule="",
            jobTemplate=JobTemplateSpec(targets={}, results={}, options={}),
        )
    )
    status: ScheduleStatus = field(default_factory=lambda: ScheduleStatus())

    def to_dict(self) -> dict:
        """Convert schedule to dictionary for JSON/YAML serialization."""
        return asdict(self)

    @classmethod
    def from_simple_args(
        cls,
        name: str,
        cron: str,
        repos_dir: str | None = None,
        backend: str = "github-actions",
        labels: dict[str, str] | None = None,
        **kwargs,
    ) -> ScanSchedule:
        """Convenience factory for creating schedules with simplified args.

        This method provides a simpler API for tests and CLI usage:

        ScanSchedule.from_simple_args(
            name="nightly-scan",
            cron="0 2 * * *",
            repos_dir="~/repos",
            labels={"env": "prod"}
        )

        Instead of the verbose nested structure:

        ScanSchedule(
            metadata=ScheduleMetadata(name="nightly-scan", labels={"env": "prod"}),
            spec=ScheduleSpec(
                schedule="0 2 * * *",
                jobTemplate=JobTemplateSpec(
                    targets={"repos_dir": "~/repos"},
                    ...
                )
            )
        )
        """
        # Build targets in the nested shape the consumers actually read.
        #
        # This used to write flat keys -- targets["repos_dir"], targets["image"],
        # targets["url"] and so on. Every consumer (both workflow generators and
        # the cron installer) reads the nested shape the CLI writes:
        # targets["repositories"]["repos_dir"], targets["images"], and
        # targets["web"]["urls"]. The two sets were entirely disjoint -- six keys
        # written, seven read, zero in common -- so a schedule built through this
        # factory exported a workflow that ran `jmo scan` with **no target at
        # all**, and did it at rc 0 with valid YAML and no warning. That is also
        # the shape docs/SCHEDULE_GUIDE.md's Quick Start taught.
        targets: dict[str, Any] = {}

        repo = kwargs.pop("repo", None)
        if repos_dir or repo:
            repositories: dict[str, Any] = {}
            if repo:
                repositories["repo"] = repo
            if repos_dir:
                repositories["repos_dir"] = repos_dir
            # Reject at the point of entry, where the caller can still fix it.
            # Accepting both here is a write-now/fail-later defect: the schedule
            # stores cleanly, and every consumer then renders a `jmo scan`
            # command that exits 2 the first time the cron fires.
            _reject_conflicting_repository_targets(repositories)
            targets["repositories"] = repositories

        # `--image` and `--url` are repeatable on the CLI and the consumers
        # iterate them, so a bare scalar is normalised to a one-element list
        # rather than silently iterating its characters.
        if "image" in kwargs:
            image = kwargs.pop("image")
            targets["images"] = [image] if isinstance(image, str) else list(image)

        web: dict[str, Any] = {}
        if "url" in kwargs:
            url = kwargs.pop("url")
            web["urls"] = [url] if isinstance(url, str) else list(url)
        if "api_spec" in kwargs:
            web["api_spec"] = kwargs.pop("api_spec")
        if web:
            reject_api_spec_without_url(web)
            targets["web"] = web

        iac = {
            key: kwargs.pop(key)
            for key in ("terraform_state", "cloudformation", "k8s_manifest")
            if key in kwargs
        }
        if iac:
            targets["iac"] = iac

        gitlab: dict[str, Any] = {}
        if "gitlab_repo" in kwargs:
            gitlab["repo"] = kwargs.pop("gitlab_repo")
        # A self-hosted instance's address. The target is checked whole, then
        # stored as `jmo scan` clones from it; a blank one is the gitlab.com
        # default and is not stored.
        if "gitlab_url" in kwargs:
            gitlab["url"] = kwargs.pop("gitlab_url")
        if gitlab:
            url = gitlab_target_url(gitlab)
            if url:
                gitlab["url"] = url
            else:
                gitlab.pop("url", None)
        if gitlab:
            targets["gitlab"] = gitlab

        kubernetes: dict[str, Any] = {}
        if "k8s_context" in kwargs:
            kubernetes["context"] = kwargs.pop("k8s_context")
        if "k8s_namespace" in kwargs:
            kubernetes["namespace"] = kwargs.pop("k8s_namespace")
        if kubernetes:
            targets["kubernetes"] = kubernetes

        # Build results config
        results = kwargs.pop("results", {"dir": "./results"})

        # Build options
        options = kwargs.pop("options", {})

        # Build annotations (description stored here)
        annotations = kwargs.pop("annotations", {})
        if "description" in kwargs:
            annotations["description"] = kwargs.pop("description")

        backend_config = kwargs.pop("backend_config", {})
        timezone = kwargs.pop("timezone", "UTC")
        suspend = kwargs.pop("suspend", False)

        # Whatever is left was read by nothing above. It used to be dropped, so
        # a typo, or `profile=` after v2.0.0 removed profiles, built a schedule
        # silently missing what the caller asked for (#1277).
        if kwargs:
            raise TypeError(
                "from_simple_args() got unexpected keyword argument(s): "
                + ", ".join(sorted(kwargs))
            )

        # Create nested structure
        return cls(
            metadata=ScheduleMetadata(
                name=name,
                labels=labels or {},
                annotations=annotations,
            ),
            spec=ScheduleSpec(
                schedule=cron,
                backend=BackendConfig(type=backend, config=backend_config),
                jobTemplate=JobTemplateSpec(
                    targets=targets,
                    results=results,
                    options=options,
                ),
                timezone=timezone,
                suspend=suspend,
            ),
        )


class ScheduleManager:
    """Manage scan schedules with Kubernetes-inspired API."""

    def __init__(self, config_dir: Path | None = None):
        # `Path.home()`, not `os.environ["HOME"]`. Every other consumer of
        # ~/.jmo resolves it with Path.home() -- 24 sites, covering history,
        # policies, tool installs, the EPSS/KEV caches and config.yml. This was
        # the only one that read HOME, and on Windows the two disagree:
        # Path.home() reads USERPROFILE and never consults HOME, so a user who
        # sets HOME (routine for git and ssh) got their schedules in one
        # directory and everything else in another, silently.
        #
        # The old branch's comment said "for testing", and Path.home() still
        # honours HOME on POSIX -- so that affordance survives exactly where it
        # ever worked. `config_dir` is the injection point that works on every
        # platform, and it is what the tests already pass.
        self.config_dir = config_dir if config_dir is not None else Path.home() / ".jmo"
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.schedules_file = self.config_dir / "schedules.json"
        self._ensure_file_exists()

    def _ensure_file_exists(self):
        """Create schedules.json if not exists with secure permissions (0o600)."""
        if not self.schedules_file.exists():
            manifest = {
                "apiVersion": "jmo.security/v2",
                "kind": "ScheduleManifest",
                "metadata": {
                    "version": "2.0.0",
                    "created_at": datetime.now(UTC).isoformat(),
                },
                "schedules": [],
            }
            self.schedules_file.write_text(
                json.dumps(manifest, indent=2), encoding="utf-8"
            )
            # Set secure permissions (read/write for owner only)
            self.schedules_file.chmod(0o600)

    def create(self, schedule: ScanSchedule) -> ScanSchedule:
        """Create new schedule."""
        # Validate cron syntax
        try:
            read_cron(schedule.spec.schedule)
        except ValueError as e:
            raise ValueError(f"Invalid cron syntax: {e}") from e

        reject_unusable_gitlab_target(schedule)
        reject_workflow_expressions(schedule)

        # Compute next run time
        now = datetime.now(UTC)
        schedule.status.nextScheduleTime = self._next_run(schedule.spec.schedule, now)

        # Add condition
        schedule.status.conditions.append(
            {
                "type": "Ready",
                "status": "True",
                "lastTransitionTime": now.isoformat(),
                "reason": "Created",
                "message": "Schedule created successfully",
            }
        )

        # Load existing manifest
        manifest = json.loads(self.schedules_file.read_text(encoding="utf-8"))

        # Check for duplicate name
        if any(
            s["metadata"]["name"] == schedule.metadata.name
            for s in manifest["schedules"]
        ):
            raise ValueError(f"Schedule '{schedule.metadata.name}' already exists")

        # Append and save
        manifest["schedules"].append(self._to_dict(schedule))
        self.schedules_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        return schedule

    def list(self, labels: dict[str, str] | None = None) -> list[ScanSchedule]:
        """List schedules, optionally filtered by labels."""
        manifest = json.loads(self.schedules_file.read_text(encoding="utf-8"))
        schedules = [self._from_dict(s) for s in manifest["schedules"]]

        if labels:
            schedules = [
                s
                for s in schedules
                if all(s.metadata.labels.get(k) == v for k, v in labels.items())
            ]

        return schedules

    def get(self, name: str) -> ScanSchedule | None:
        """Get schedule by name."""
        schedules = self.list()
        for schedule in schedules:
            if schedule.metadata.name == name:
                return schedule
        return None

    def update(self, schedule: ScanSchedule) -> ScanSchedule:
        """Update existing schedule, recomputing the next run time.

        The recompute is the point. `update` used to persist the new cron and
        leave `status.nextScheduleTime` at the value derived from the *old*
        one, so `jmo schedule get` reported a next run the schedule could never
        produce: after changing `0 2 * * *` to `30 5 * * 1`, it still read
        Friday 02:00 for a Monday-05:30 schedule -- three days and three and a
        half hours out, on the wrong weekday, at rc 0 with a success message.
        """
        reject_unusable_gitlab_target(schedule)
        reject_workflow_expressions(schedule)

        manifest = json.loads(self.schedules_file.read_text(encoding="utf-8"))

        # Find and replace
        for i, s in enumerate(manifest["schedules"]):
            if s["metadata"]["name"] == schedule.metadata.name:
                schedule.metadata.generation += 1
                schedule.status.nextScheduleTime = self._next_run(
                    schedule.spec.schedule
                )
                manifest["schedules"][i] = self._to_dict(schedule)
                break
        else:
            raise ValueError(f"Schedule '{schedule.metadata.name}' not found")

        self.schedules_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return schedule

    def delete(self, name: str) -> bool:
        """Delete schedule by name."""
        manifest = json.loads(self.schedules_file.read_text(encoding="utf-8"))
        original_count = len(manifest["schedules"])

        manifest["schedules"] = [
            s for s in manifest["schedules"] if s["metadata"]["name"] != name
        ]

        if len(manifest["schedules"]) == original_count:
            return False  # Not found

        self.schedules_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return True

    @staticmethod
    def _next_run(cron_expr: str, now: datetime | None = None) -> str:
        """Next fire time for `cron_expr`, as an ISO-8601 string."""
        base = now or datetime.now(UTC)
        return read_cron(cron_expr, base).get_next(datetime).isoformat()

    def _to_dict(self, schedule: ScanSchedule) -> dict:
        """Convert dataclass to dict."""
        return asdict(schedule)

    def _rehydrate(
        self, cls: type[_T], data: dict[str, Any], *, where: str, name: str
    ) -> _T:
        """Build *cls* from *data*, tolerating keys *cls* does not declare.

        Splatting the stored dict straight in made **one** unrecognised key
        anywhere in the file take out *every* schedule: `list()` rehydrates the
        whole manifest in one pass, and `get`/`update`/`export`/`install`/
        `uninstall`/`validate` all route through it. Only `create` and `delete`
        read the raw JSON, so `jmo schedule delete` was the sole way back.

        An unknown key means "written by a newer version", which is exactly
        what a long-lived user file whose format already records an
        `apiVersion` should survive. A *missing* required key is a different
        thing -- genuine corruption -- and still raises, because inventing a
        default there would report a schedule the user never wrote.

        The filter is derived from ``dataclasses.fields``, not a hand-kept
        allowlist: a new field must become loadable without a second edit.
        """
        known = {f.name for f in fields(cls)}  # type: ignore[arg-type]
        unknown = sorted(set(data) - known)
        if unknown:
            # Warn rather than drop silently. `update` re-serialises with
            # `asdict`, so a tolerated key nobody mentions is deleted from the
            # file one command later -- silent data loss dressed as leniency.
            logger.warning(
                "%s: ignoring unrecognised %s key(s) %s in %s. "
                "This schedule was probably written by a newer version of jmo; "
                "these keys are dropped if the schedule is updated.",
                name,
                where,
                ", ".join(unknown),
                self.schedules_file,
            )
        return cls(**{k: v for k, v in data.items() if k in known})

    def _from_dict(self, data: dict) -> ScanSchedule:
        """Convert dict to dataclass."""
        # Name first: it is what makes the warnings below identify *which*
        # schedule in the manifest carries the surprise. Read defensively --
        # a manifest broken enough to lack it should still produce warnings
        # that say so rather than a KeyError from the logging call.
        name = str(data.get("metadata", {}).get("name", "<unnamed>"))

        # Reconstruct nested dataclasses
        metadata = self._rehydrate(
            ScheduleMetadata, data["metadata"], where="metadata", name=name
        )
        backend = self._rehydrate(
            BackendConfig, data["spec"]["backend"], where="spec.backend", name=name
        )
        # A schedule stored before v2.0.0 carries the scan profile it ran.
        # Profiles are gone, so the key is dropped here rather than reported by
        # _rehydrate as "written by a newer version", which it was not.
        job_data = dict(data["spec"]["jobTemplate"])
        job_data.pop("profile", None)
        job_template = self._rehydrate(
            JobTemplateSpec,
            job_data,
            where="spec.jobTemplate",
            name=name,
        )
        spec = self._rehydrate(
            ScheduleSpec,
            {**data["spec"], "backend": backend, "jobTemplate": job_template},
            where="spec",
            name=name,
        )
        status = self._rehydrate(
            ScheduleStatus, data["status"], where="status", name=name
        )

        return ScanSchedule(
            apiVersion=data["apiVersion"],
            kind=data["kind"],
            metadata=metadata,
            spec=spec,
            status=status,
        )
