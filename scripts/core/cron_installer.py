"""Local cron installer for JMo Security scheduled scans.

Installs ScanSchedule objects to system crontab on Linux/macOS.
Windows is not supported (use GitHub Actions or GitLab CI instead).

Security: All user inputs (schedule names, paths, URLs) are validated
before inclusion in crontab entries to prevent command injection.
"""

from __future__ import annotations

import platform
import shlex
import subprocess
from pathlib import PurePosixPath

from scripts.core.schedule_manager import (
    InvalidGitLabUrlError,
    ScanSchedule,
    SpecWithoutTargetError,
    gitlab_target_url,
    reject_api_spec_without_url,
)
from scripts.core.validation import (
    validate_container_image,
    validate_cron_expression,
    validate_path_safe,
    validate_positive_int,
    validate_schedule_name,
    validate_url,
)

# `crontab` reads or writes one small file; a run longer than this is hung.
CRONTAB_TIMEOUT = 30


class UnsupportedPlatformError(Exception):
    """Platform does not support local cron."""


class CronNotAvailableError(Exception):
    """Cron is not available on this system."""


class CronInstallError(Exception):
    """Failed to install cron entry."""


class CronValidationError(Exception):
    """Invalid input detected during cron entry generation.

    Security: This exception is raised when user inputs fail validation,
    preventing potential command injection attacks.
    """


class CronLinePathError(CronValidationError):
    """The folder to enter or the launcher to call cannot go on a crontab line.

    Not the schedule's fault: they come from where and how `jmo schedule
    install` was run, so its handler reports them, not with the schedule file.
    """


def _line_path(path: str, what: str) -> str:
    """`path`, as one shell word for the crontab line, or CronLinePathError.

    cron ends a job at a new line and reads what follows as a job of its own,
    and it starts the job in the home folder, where a relative path means
    something else. `validate_path_safe` is not used: it refuses ordinary
    characters, and quoting makes any other path one word.
    """
    if any(char in path for char in "\n\r\0"):
        raise CronLinePathError(
            f"The {what} {path!r} holds a new line, carriage return or NUL, "
            f"where cron would end the job's line"
        )
    # The crontab is written as UTF-8 with replacement: a name that is not
    # UTF-8 would reach cron changed, and the install would still succeed.
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        raise CronLinePathError(
            f"The {what} {path!r} is not valid UTF-8, which the crontab is "
            f"written in, so cron would get another name"
        ) from None
    # Not accepted, by choice. Each `%` is written outside the quotes, so
    # the backslash sits inside them and cron would hand such a path over
    # whole; allowing it is a change of its own.
    if "\\%" in path:
        raise CronLinePathError(
            f"The {what} {path!r} holds a backslash directly before a %, "
            f"which the installer does not accept"
        )
    if not PurePosixPath(path).is_absolute():
        raise CronLinePathError(f"The {what} {path!r} is not an absolute path")
    # Each `%` bare, outside the quotes, and the pieces between quoted one by
    # one: the line-wide escape then makes each `%` `\%`. Vixie cron turns
    # that into `%` before the shell reads the line; BusyBox cron hands the
    # line over as it is, and the shell reads `\%` as `%` outside quotes but
    # keeps the backslash inside them, where `cd` would not find the folder.
    return "%".join(shlex.quote(piece) for piece in path.split("%"))


class CronInstaller:
    """Install ScanSchedule to system crontab (Linux/macOS only)."""

    MARKER_START = "# JMo Security Schedule: "
    MARKER_END = "# End JMo Schedule"

    def __init__(self):
        """Initialize the cron installer.

        Raises:
            UnsupportedPlatformError: If platform is not Linux or macOS
        """
        self.platform = platform.system()
        if self.platform not in ("Linux", "Darwin"):
            raise UnsupportedPlatformError(
                f"Local cron not supported on {self.platform}. "
                f"Use GitHub Actions: jmo schedule export --backend github-actions"
            )

    def install(
        self,
        schedule: ScanSchedule,
        launcher: str | None = None,
        folder: str | None = None,
    ) -> bool:
        """Install schedule to crontab.

        Args:
            schedule: ScanSchedule object to install
            launcher: The absolute path of the `jmo` the line calls, in place
                of a plain `jmo`, which cron looks for on its own PATH
            folder: The absolute path of the folder the line enters before
                the scan; cron otherwise starts it in the home folder

        Returns:
            bool: True if installation successful

        Raises:
            CronNotAvailableError: If crontab command not found
            CronInstallError: If crontab installation fails
            CronValidationError: If schedule contains invalid input
            CronLinePathError: If `launcher` or `folder` cannot go on the line

        Example:
            >>> installer = CronInstaller()
            >>> installer.install(schedule)
            True
        """
        # Security: Validate schedule name before use in crontab
        schedule_name = schedule.metadata.name
        if not validate_schedule_name(schedule_name):
            raise CronValidationError(
                f"Invalid schedule name: '{schedule_name}'. "
                f"Schedule names must be alphanumeric with hyphens/underscores."
            )

        # Get current crontab
        current = self._get_crontab()

        # Remove any existing entries for this schedule
        current = self._remove_schedule_entries(current, schedule_name)

        # Generate and append new entry (includes additional validation)
        entry = self._generate_cron_entry(schedule, launcher, folder)
        current.append(entry)

        # Install updated crontab
        return self._set_crontab(current)

    def uninstall(self, schedule_name: str) -> bool:
        """Remove schedule from crontab.

        Args:
            schedule_name: Name of schedule to remove

        Returns:
            bool: True if removal successful, False if not found

        Raises:
            CronNotAvailableError: If crontab command not found
            CronInstallError: If crontab update fails
            CronValidationError: If schedule name is invalid

        Example:
            >>> installer = CronInstaller()
            >>> installer.uninstall("nightly-deep")
            True
        """
        # Security: Validate schedule name before use in crontab matching
        if not validate_schedule_name(schedule_name):
            raise CronValidationError(
                f"Invalid schedule name: '{schedule_name}'. "
                f"Schedule names must be alphanumeric with hyphens/underscores."
            )

        current = self._get_crontab()
        filtered = self._remove_schedule_entries(current, schedule_name)

        if len(filtered) == len(current):
            return False  # Not found

        return self._set_crontab(filtered)

    def list_installed(self) -> list[str]:
        """List all JMo schedules in crontab.

        Returns:
            list: List of schedule names

        Raises:
            CronNotAvailableError: If crontab command not found

        Example:
            >>> installer = CronInstaller()
            >>> installer.list_installed()
            ['nightly-deep', 'weekly-balanced']
        """
        current = self._get_crontab()
        schedules = []

        for line in current:
            if line.startswith(self.MARKER_START):
                name = line[len(self.MARKER_START) :].strip()
                schedules.append(name)

        return schedules

    def _get_crontab(self) -> list[str]:
        """Get current crontab as list of lines.

        Returns:
            list: List of crontab lines (empty if no crontab)

        Raises:
            CronNotAvailableError: If crontab command not found
            CronInstallError: If crontab does not answer in time
        """
        try:
            result = subprocess.run(
                ["crontab", "-l"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=CRONTAB_TIMEOUT,
            )
            if result.returncode == 0:
                return (
                    result.stdout.strip().split("\n") if result.stdout.strip() else []
                )
            return []
        except FileNotFoundError:
            raise CronNotAvailableError("crontab command not found")
        except subprocess.TimeoutExpired:
            raise CronInstallError(
                f"crontab -l did not answer within {CRONTAB_TIMEOUT} s"
            ) from None

    def _set_crontab(self, lines: list[str]) -> bool:
        """Set crontab from list of lines.

        Args:
            lines: List of crontab lines

        Returns:
            bool: True if successful

        Raises:
            CronInstallError: If crontab installation fails
        """
        content = "\n".join(lines) + "\n"

        try:
            result = subprocess.run(
                ["crontab", "-"],
                input=content,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                check=True,
                timeout=CRONTAB_TIMEOUT,
            )
            return result.returncode == 0
        except subprocess.CalledProcessError as e:
            raise CronInstallError(f"Failed to install crontab: {e.stderr}")
        except subprocess.TimeoutExpired:
            raise CronInstallError(
                f"crontab did not finish installing within {CRONTAB_TIMEOUT} s"
            ) from None

    def _remove_schedule_entries(
        self, lines: list[str], schedule_name: str
    ) -> list[str]:
        """Remove all lines for a specific schedule.

        Uses marker-based approach to safely remove entries without
        affecting other cron jobs.

        Args:
            lines: List of crontab lines
            schedule_name: Name of schedule to remove

        Returns:
            list: Filtered list of crontab lines
        """
        filtered = []
        skip = False

        for line in lines:
            if line.startswith(f"{self.MARKER_START}{schedule_name}"):
                skip = True
                continue
            elif skip and line.startswith(self.MARKER_END):
                skip = False
                continue
            elif not skip:
                filtered.append(line)

        return filtered

    def _generate_cron_entry(
        self,
        schedule: ScanSchedule,
        launcher: str | None = None,
        folder: str | None = None,
    ) -> str:
        """Generate cron entry for schedule.

        Format, with neither `launcher` nor `folder`:
            # JMo Security Schedule: nightly
            0 2 * * * jmo scan --repos-dir ~/repos --results-dir "$HOME"/jmo-results/$(date +\\%Y-\\%m-\\%d)
            # End JMo Schedule

        With both, as `jmo schedule install` gives them, the job line is:
            0 2 * * * cd /home/me/project && PYTHONPATH= /home/me/.local/bin/jmo scan --repos-dir ~/repos --results-dir "$HOME"/jmo-results/$(date +\\%Y-\\%m-\\%d) --history-db "$HOME"/.jmo/history.db

        Args:
            schedule: ScanSchedule object
            launcher: The absolute path of the `jmo` to call, in place of
                `jmo`
            folder: The absolute path of the folder to enter first

        Returns:
            str: Multi-line cron entry with markers

        Raises:
            CronValidationError: If any input fails validation

        Security:
            All user inputs are validated before inclusion in the cron command
            to prevent command injection attacks.
        """
        spec = schedule.spec.jobTemplate

        # Security: Validate cron schedule expression
        cron_schedule = schedule.spec.schedule
        if not validate_cron_expression(cron_schedule):
            raise CronValidationError(
                f"Invalid cron expression: '{cron_schedule}'. "
                f"Expected 5-field cron format (e.g., '0 2 * * *')."
            )

        # Build jmo command with validated inputs. A severity threshold makes it
        # `jmo ci`: `jmo scan` has no --fail-on, and `--fail-on HIGH` resolved
        # as the prefix of --fail-on-store-error, leaving HIGH unrecognised, so
        # the installed cron job exited 2 every time it fired (#1277).
        # cron starts a job with PATH=/usr/bin:/bin (crontab(5)), which does
        # not find a `jmo` in ~/.local/bin (#1776): `jmo schedule install`
        # names the one that is running.
        fail_on = spec.options.get("fail_on")
        jmo = "jmo" if launcher is None else _line_path(launcher, "jmo launcher")
        jmo_cmd = f"{jmo} ci" if fail_on else f"{jmo} scan"

        # Add targets with validation
        targets = spec.targets

        # 1. Repositories
        if "repositories" in targets:
            repos = targets["repositories"]
            if "repo" in repos:
                repo_path = repos["repo"]
                if not validate_path_safe(repo_path, "repo"):
                    raise CronValidationError(f"Invalid repo path: '{repo_path}'")
                jmo_cmd += f" --repo {shlex.quote(repo_path)}"
            if "repos_dir" in repos:
                repos_dir = repos["repos_dir"]
                if not validate_path_safe(repos_dir, "repos_dir"):
                    raise CronValidationError(f"Invalid repos_dir path: '{repos_dir}'")
                jmo_cmd += f" --repos-dir {shlex.quote(repos_dir)}"

        # 2. Container Images
        if "images" in targets:
            for image in targets["images"]:
                if not validate_container_image(image):
                    raise CronValidationError(f"Invalid container image: '{image}'")
                jmo_cmd += f" --image {shlex.quote(image)}"

        # 3. IaC Files
        if "iac" in targets:
            iac = targets["iac"]
            if "terraform_state" in iac:
                tf_path = iac["terraform_state"]
                if not validate_path_safe(tf_path, "terraform_state"):
                    raise CronValidationError(
                        f"Invalid terraform_state path: '{tf_path}'"
                    )
                jmo_cmd += f" --terraform-state {shlex.quote(tf_path)}"
            if "cloudformation" in iac:
                cf_path = iac["cloudformation"]
                if not validate_path_safe(cf_path, "cloudformation"):
                    raise CronValidationError(
                        f"Invalid cloudformation path: '{cf_path}'"
                    )
                jmo_cmd += f" --cloudformation {shlex.quote(cf_path)}"
            if "k8s_manifest" in iac:
                k8s_path = iac["k8s_manifest"]
                if not validate_path_safe(k8s_path, "k8s_manifest"):
                    raise CronValidationError(
                        f"Invalid k8s_manifest path: '{k8s_path}'"
                    )
                jmo_cmd += f" --k8s-manifest {shlex.quote(k8s_path)}"

        # 4. Web URLs
        if "web" in targets:
            web = targets["web"]
            try:
                reject_api_spec_without_url(web)
            except SpecWithoutTargetError as exc:
                raise CronValidationError(str(exc)) from exc
            if "urls" in web:
                for url in web["urls"]:
                    if not validate_url(url):
                        raise CronValidationError(f"Invalid URL: '{url}'")
                    jmo_cmd += f" --url {shlex.quote(url)}"
            if "api_spec" in web:
                api_path = web["api_spec"]
                if not validate_path_safe(api_path, "api_spec"):
                    raise CronValidationError(f"Invalid api_spec path: '{api_path}'")
                jmo_cmd += f" --api-spec {shlex.quote(api_path)}"

        # 5. GitLab Repos (requires token from environment)
        if "gitlab" in targets:
            gitlab = targets["gitlab"]
            # Without it a self-hosted instance's project is cloned from
            # gitlab.com, which is offered the instance's token. The message
            # never repeats the URL, which may carry credentials.
            try:
                gitlab_url = gitlab_target_url(gitlab)
            except InvalidGitLabUrlError as exc:
                raise CronValidationError(str(exc)) from exc
            if gitlab_url:
                jmo_cmd += f" --gitlab-url {shlex.quote(gitlab_url)}"
            if "repo" in gitlab:
                gitlab_repo = gitlab["repo"]
                # GitLab repo format: group/project - validate no injection
                if not validate_path_safe(gitlab_repo, "gitlab_repo"):
                    raise CronValidationError(f"Invalid GitLab repo: '{gitlab_repo}'")
                jmo_cmd += f" --gitlab-repo {shlex.quote(gitlab_repo)}"
            # Token expected in environment variable GITLAB_TOKEN

        # 6. Kubernetes Clusters (requires kubectl config)
        if "kubernetes" in targets:
            k8s = targets["kubernetes"]
            if "context" in k8s:
                k8s_context = k8s["context"]
                if not validate_schedule_name(k8s_context):
                    raise CronValidationError(f"Invalid K8s context: '{k8s_context}'")
                jmo_cmd += f" --k8s-context {shlex.quote(k8s_context)}"
            if "namespace" in k8s:
                k8s_ns = k8s["namespace"]
                if not validate_schedule_name(k8s_ns):
                    raise CronValidationError(f"Invalid K8s namespace: '{k8s_ns}'")
                jmo_cmd += f" --k8s-namespace {shlex.quote(k8s_ns)}"
            elif k8s.get("all_namespaces"):
                jmo_cmd += " --k8s-all-namespaces"

        # Add results dir with date expansion
        results_base = spec.results.get("base_dir", "~/jmo-results")
        if not validate_path_safe(results_base, "results_base"):
            raise CronValidationError(f"Invalid results base path: '{results_base}'")
        # A shell expands `~` only unquoted at the start of a word, and jmo does
        # not expand --results-dir, so the quoted default '~/jmo-results' sent
        # every scan into a directory literally named `~` under cron's working
        # directory. "$HOME" expands inside double quotes; the rest stays quoted.
        if results_base == "~" or results_base.startswith("~/"):
            base_word = '"$HOME"' + (
                shlex.quote(results_base[1:]) if results_base != "~" else ""
            )
        elif results_base.startswith("~"):
            # `~bob/x` has no quoted form a shell expands; quoting it would
            # create a directory literally named `~bob`.
            raise CronValidationError(
                f"Unsupported results base path: '{results_base}'. Use ~/... "
                f"or an absolute path."
            )
        else:
            base_word = shlex.quote(results_base)
        jmo_cmd += f" --results-dir {base_word}/$(date +%Y-%m-%d)"

        # Add options with validation
        opts = spec.options
        if opts.get("allow_missing_tools"):
            jmo_cmd += " --allow-missing-tools"
        if "threads" in opts:
            threads = opts["threads"]
            if not validate_positive_int(threads, "threads", max_value=64):
                raise CronValidationError(f"Invalid threads value: '{threads}'")
            jmo_cmd += f" --threads {threads}"
        # Read by GitLab and dropped here and by GitHub Actions, silently.
        if "timeout" in opts:
            timeout = opts["timeout"]
            if not validate_positive_int(timeout, "timeout"):
                raise CronValidationError(f"Invalid timeout value: '{timeout}'")
            jmo_cmd += f" --timeout {timeout}"
        if fail_on:
            valid_severities = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
            if fail_on.upper() not in valid_severities:
                raise CronValidationError(
                    f"Invalid fail_on value: '{fail_on}'. "
                    f"Valid: {', '.join(valid_severities)}"
                )
            jmo_cmd += f" --fail-on {shlex.quote(fail_on)}"

        # cron starts a job in the home folder, so the scan read the home
        # folder's jmo.yml, and found every relative path from there, where a
        # scan by hand from the project finds them in the project (#1776). If
        # the folder is gone when cron fires, `&&` stops the line at the `cd`.
        if folder is not None:
            where = _line_path(folder, "folder to run the scan in")
            # With no --history-db a scan stores into .jmo/history.db under
            # the folder it runs in: the home folder, before the `cd`. Kept
            # there, as cron's shell expands it, so a project folder that is
            # read-only does not lose the history while the scan exits 0.
            jmo_cmd += f' --history-db "$HOME"{shlex.quote("/.jmo/history.db")}'
            # A crontab can set PYTHONPATH for its jobs. In the folder, an
            # empty or relative entry names the folder, or one in it, so JMo
            # and the scanners it starts would import a module the project
            # holds, as the cron account. Empty, Python reads it as unset. An
            # absolute entry goes too, for JMo and every scanner it starts.
            jmo_cmd = f"cd {where} && PYTHONPATH= {jmo_cmd}"

        # crontab(5): an unescaped `%` ends the command and the rest goes to
        # stdin. The `$(date +%Y-%m-%d)` above was written that way, so every
        # installed job reached the shell as `... $(date +` and never started;
        # a `%` in a path cut the line the same way. cron turns `\%` into `%`.
        jmo_cmd = jmo_cmd.replace("%", r"\%")

        # Multi-line entry with markers
        entry = f"""
{self.MARKER_START}{schedule.metadata.name}
{cron_schedule} {jmo_cmd}
{self.MARKER_END}
""".strip()

        return entry
