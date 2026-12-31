"""Local cron installer for JMo Security scheduled scans.

Installs ScanSchedule objects to system crontab on Linux/macOS.
Windows is not supported (use GitHub Actions or GitLab CI instead).

Security: All user inputs (schedule names, paths, URLs) are validated
before inclusion in crontab entries to prevent command injection.
"""

from __future__ import annotations

import platform
import re
import shlex
import subprocess
from pathlib import PurePosixPath
from typing import Any

from scripts.core.program_start import run_program
from scripts.core.schedule_manager import (
    InvalidGitLabUrlError,
    ScanSchedule,
    SpecWithoutTargetError,
    gitlab_target_url,
    reject_api_spec_without_url,
)
from scripts.core.validation import (
    SCHEDULE_NAME_PATTERN,
    validate_container_image,
    validate_cron_expression,
    validate_path_safe,
    validate_positive_int,
    validate_schedule_name,
    validate_url,
)

# `crontab` reads or writes one small file; a run longer than this is hung.
CRONTAB_TIMEOUT = 30

# What `crontab -l` says when the user has no crontab yet, with exit 1 and nothing
# listed: exactly one of these, and at most one line end. Any other answer that
# is not a clean listing has to stop the command: what is written next replaces
# the whole crontab, so a job that was not listed is lost.
#   no crontab for NAME             cronie, Vixie cron (Debian's too)
#   crontab: no crontab for NAME    macOS
#   crontab: can't open 'NAME': No such file or directory    BusyBox, which
#       opens the file by the user's name alone; a path is another file
#   no crontab                      the stand-in of the acceptance gate
_USER = rb"[A-Za-z0-9_.@-]+\$?"
NO_CRONTAB = re.compile(
    rb"(?:(?:crontab: )?no crontab for " + _USER + rb"|no crontab"
    rb"|crontab: can't open '" + _USER + rb"': No such file or directory)(?:\r?\n)?"
)

# A byte that can go on a schedule's name (SCHEDULE_NAME_PATTERN).
_NAME_BYTE = re.compile(rb"[A-Za-z0-9_-]")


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


def _line_word(value: Any) -> str:
    r"""`value` as one shell word of the crontab line, whichever cron reads it.

    Each `%` bare, outside the quotes, and the pieces between quoted one by
    one: the line-wide escape then makes each `%` `\%`. Vixie cron turns that
    into `%` before the shell reads the line; BusyBox cron hands the line over
    as it is, and the shell reads `\%` as `%` outside quotes but keeps the
    backslash inside them, which names another path.

    Text without a `%`, and a value that is not text, are what `shlex.quote`
    makes of them: a schedule can store `null`, which it writes as `''`.
    """
    if not isinstance(value, str) or "%" not in value:
        return shlex.quote(value)
    return "%".join(shlex.quote(piece) for piece in value.split("%"))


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
    # A schedule's line is written as UTF-8 with replacement: a name that is
    # not UTF-8 would reach cron changed, and the install would still succeed.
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
    return _line_word(path)


def _printed(stderr: bytes) -> str:
    """What `crontab` printed on standard error, for a message."""
    return stderr.decode("utf-8", errors="replace").strip() or "no error message"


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
            CronInstallError: If the crontab cannot be read whole, a line
                of it might be lost or changed, or the write fails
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

        # Generate the new entry first (includes additional validation), so a
        # schedule that cannot be written stops before the crontab is read
        entry = self._generate_cron_entry(schedule, launcher, folder)

        # Get current crontab
        current = self._get_crontab()

        # Remove any existing entries for this schedule
        kept = self._remove_schedule_entries(current, schedule_name)
        block = entry.encode("utf-8", errors="replace").split(b"\n")

        # Write only what a removal could take out again: the new block, read as
        # a removal reads it, has to be the schedule's only one, inside no other
        own = [one for one in self._blocks(kept + block) if one[1] == schedule_name]
        if own != [(len(kept), schedule_name, 0)]:
            # By its number in the crontab as it is, not as it would be written
            unfinished = self._blocks(current + block)[-1][2]
            raise CronInstallError(
                f"line {unfinished} of the crontab starts the block of another "
                f"schedule, which has no '{self.MARKER_END}' line, so the block of "
                f"'{schedule_name}' would stand inside it and could not be removed "
                f"again. Nothing was changed. Complete or remove the unfinished "
                f"block at that line with crontab -e, then try again"
            )

        # Install updated crontab
        return self._set_crontab(kept + block)

    def uninstall(self, schedule_name: str) -> bool:
        """Remove schedule from crontab.

        Args:
            schedule_name: Name of schedule to remove

        Returns:
            bool: True if removal successful, False if not found

        Raises:
            CronNotAvailableError: If crontab command not found
            CronInstallError: If the crontab cannot be read whole, a line
                of it might be lost or changed, or the write fails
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
        kept = self._remove_schedule_entries(current, schedule_name)

        if len(kept) == len(current):
            return False  # Not found

        return self._set_crontab(kept)

    def list_installed(self) -> list[str]:
        """List all JMo schedules in crontab.

        Each well-formed block that does not stand inside another one is
        listed. A removal can still stop, for another line of the crontab.

        Returns:
            list: List of schedule names

        Raises:
            CronNotAvailableError: If crontab command not found
            CronInstallError: If the crontab cannot be read whole

        Example:
            >>> installer = CronInstaller()
            >>> installer.list_installed()
            ['nightly-deep', 'weekly-balanced']
        """
        blocks = self._blocks(self._get_crontab())
        return [name for _start, name, inside in blocks if not inside]

    def _blocks(self, lines: list[bytes]) -> list[tuple[int, str, int]]:
        """Every block in the crontab, for list, install and uninstall alike.

        For each: the index of its first line, its schedule's name, and the
        number of the line above it that starts another block which has not
        ended there, or 0.
        """
        blocks = []
        unfinished = 0
        position = 0
        while position < len(lines):
            name = self._block_name(lines, position)
            if name is not None:
                blocks.append((position, name, unfinished))
                unfinished = 0  # by this block's end line
                position += 3
                continue
            marker = self._marker_like(lines[position])
            position += 1
            if marker == self.MARKER_START:
                unfinished = position
            elif marker == self.MARKER_END:
                unfinished = 0
        return blocks

    def _block_name(self, lines: list[bytes], start: int) -> str | None:
        """The schedule whose block starts at `lines[start]`, or None.

        A block is the three lines JMo writes: the start marker with the name,
        the job, the end marker. Every release wrote these. Both markers are
        compared exactly, and no end is looked for further on, since any other
        line near a marker may be the user's. The job is any one line that is
        not a marker, so one switched off with a `#` belongs to its block.
        """
        block = lines[start : start + 3]
        if (
            len(block) < 3
            or not block[0].startswith(self.MARKER_START.encode())
            or self._marker_like(block[1])
            or block[2] != self.MARKER_END.encode()
        ):
            return None
        name = block[0][len(self.MARKER_START) :].decode("utf-8", errors="replace")
        return name if SCHEDULE_NAME_PATTERN.match(name) else None

    def _marker_like(self, line: bytes) -> str | None:
        """MARKER_START or MARKER_END when a line looks like that marker, of
        any schedule: with white space around it, or more text after it."""
        line = line.strip()
        for marker in (self.MARKER_START, self.MARKER_END):
            if line.startswith(marker.rstrip().encode()):
                return marker
        return None

    def _names_schedule(self, line: bytes, schedule_name: str) -> bool:
        """Whether a line looks like the start marker of this schedule: its
        name follows the marker and ends there, whatever comes after it."""
        if self._marker_like(line) != self.MARKER_START:
            return False
        after = line.strip()[len(self.MARKER_START.rstrip()) :].lstrip()
        name = schedule_name.encode()
        return after.startswith(name) and not _NAME_BYTE.match(after, len(name))

    def _get_crontab(self) -> list[bytes]:
        """Get current crontab as list of lines.

        In bytes: the other lines are the user's, in any encoding, and text
        mode would also turn a carriage return into a new line.

        Returns:
            list: List of crontab lines (empty if no crontab)

        Raises:
            CronNotAvailableError: If crontab command not found
            CronInstallError: If crontab does not answer in time, or its
                answer is neither a clean listing nor that the user has no
                crontab
        """
        try:
            result = run_program(
                ["crontab", "-l"],
                capture_output=True,
                check=False,
                timeout=CRONTAB_TIMEOUT,
            )
        except FileNotFoundError:
            raise CronNotAvailableError("crontab command not found") from None
        except subprocess.TimeoutExpired:
            raise CronInstallError(
                f"crontab -l did not answer within {CRONTAB_TIMEOUT} s"
            ) from None
        except OSError as e:
            raise CronInstallError(f"crontab -l could not be started: {e}") from e

        if result.returncode != 0 or result.stderr:
            if (
                result.returncode == 1
                and not result.stdout
                and NO_CRONTAB.fullmatch(result.stderr)
            ):
                return []
            raise CronInstallError(
                f"crontab -l ended with exit code {result.returncode} after "
                f"listing {len(result.stdout)} bytes, and said: "
                f"{_printed(result.stderr)}. So the jobs in the crontab are not "
                f"known for certain. Nothing was changed. If this user has no "
                f"crontab yet, make one with crontab -e and run the command again"
            )

        lines = result.stdout.split(b"\n")
        # What follows the last new line is a line of its own, unless empty.
        if lines.pop():
            raise CronInstallError(
                f"line {len(lines) + 1} of the crontab, the last one, does not end "
                f"with a new line. cron needs one, and adding it could start a job "
                f"that does not run today. Nothing was changed. If the line is "
                f"complete, add the new line with crontab -e, then try again"
            )
        return lines

    def _set_crontab(self, lines: list[bytes]) -> bool:
        """Set crontab from list of lines.

        Args:
            lines: List of crontab lines, each without its new line

        Returns:
            bool: True if successful

        Raises:
            CronInstallError: If crontab installation fails, or prints an
                error and exits 0
        """
        content = b"".join(line + b"\n" for line in lines)

        try:
            result = run_program(
                ["crontab", "-"],
                input=content,
                capture_output=True,
                check=True,
                timeout=CRONTAB_TIMEOUT,
            )
        except subprocess.CalledProcessError as e:
            raise CronInstallError(
                f"Failed to install crontab: {_printed(e.stderr)}"
            ) from e
        except subprocess.TimeoutExpired:
            raise CronInstallError(
                f"crontab did not finish installing within {CRONTAB_TIMEOUT} s"
            ) from None

        # BusyBox's `crontab -` exits 0 after a write error, on a full disk for
        # one, with the shortened crontab in place.
        if result.stderr:
            raise CronInstallError(
                f"crontab took the new crontab and printed: "
                f"{_printed(result.stderr)}. The crontab may have been written "
                f"incompletely: look at it with crontab -l"
            )
        return True

    def _remove_schedule_entries(
        self, lines: list[bytes], schedule_name: str
    ) -> list[bytes]:
        """Remove the blocks of a specific schedule.

        Every other line is returned as `crontab -l` printed it, in the same
        order, also one that looks like the marker of another schedule.

        A limit: Debian's and Ubuntu's `crontab -l` prints a carriage return as
        the two characters `\\r` and a backspace as `\\b`, anywhere in a line.
        Both are ordinary text too, as in `printf 'a\\r\\n'` or `grep '\\bword'`,
        and the crontab cannot be read another way, so they are written back
        as printed. Only a line that ends in `\\r`, with no backslash before it,
        is refused: it is most likely one saved with Windows line ends. The job
        between the schedule's own markers goes with its block, however it ends.

        Args:
            lines: List of crontab lines
            schedule_name: Name of schedule to remove

        Returns:
            list: Filtered list of crontab lines

        Raises:
            CronInstallError: If a line looks like the schedule's start marker
                and does not start a block as JMo wrote it, a block of the
                schedule stands inside another one, or another line ends in
                the two characters `\\r`. The message gives the line's number
                and not its text, which can hold a password. (What `crontab`
                itself prints when a read or a write fails is repeated.)
        """
        own = {
            start: inside
            for start, name, inside in self._blocks(lines)
            if name == schedule_name
        }
        filtered: list[bytes] = []
        position = 0

        while position < len(lines):
            if position in own:
                # A job line does not name its schedule, so the one between
                # these markers may be the other schedule's.
                if own[position]:
                    raise CronInstallError(
                        f"line {position + 1} of the crontab starts the block of "
                        f"schedule '{schedule_name}' inside the block that line "
                        f"{own[position]} starts, so which job belongs to which "
                        f"schedule is not known. Nothing was changed. Separate the "
                        f"blocks of the two schedules with crontab -e, then try again"
                    )
                position += 3
                continue
            line = lines[position]
            position += 1  # from here on, the line's number
            if line.endswith(rb"\r") and not line.endswith(rb"\\r"):
                raise CronInstallError(
                    f"line {position} of the crontab ends in the two characters "
                    f"\\r. They may be text of your own, or stand for a carriage "
                    f"return, which crontab -l on Debian and Ubuntu prints that "
                    f"way, as after a line saved with Windows line ends. JMo cannot "
                    f"tell which, and writing the line back would put the two "
                    f"characters in place of a carriage return. Nothing was "
                    f"changed. You can look at the line with crontab -e"
                )
            if self._names_schedule(line, schedule_name):
                raise CronInstallError(
                    f"line {position} of the crontab names schedule "
                    f"'{schedule_name}', but the block there is not as JMo wrote "
                    f"it: the line '{self.MARKER_START}{schedule_name}', the job "
                    f"on one line, and the line '{self.MARKER_END}', with nothing "
                    f"added. "
                    f"Nothing was changed. Repair or remove that block with "
                    f"crontab -e, then try again"
                )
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
                jmo_cmd += f" --repo {_line_word(repo_path)}"
            if "repos_dir" in repos:
                repos_dir = repos["repos_dir"]
                if not validate_path_safe(repos_dir, "repos_dir"):
                    raise CronValidationError(f"Invalid repos_dir path: '{repos_dir}'")
                jmo_cmd += f" --repos-dir {_line_word(repos_dir)}"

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
                jmo_cmd += f" --terraform-state {_line_word(tf_path)}"
            if "cloudformation" in iac:
                cf_path = iac["cloudformation"]
                if not validate_path_safe(cf_path, "cloudformation"):
                    raise CronValidationError(
                        f"Invalid cloudformation path: '{cf_path}'"
                    )
                jmo_cmd += f" --cloudformation {_line_word(cf_path)}"
            if "k8s_manifest" in iac:
                k8s_path = iac["k8s_manifest"]
                if not validate_path_safe(k8s_path, "k8s_manifest"):
                    raise CronValidationError(
                        f"Invalid k8s_manifest path: '{k8s_path}'"
                    )
                jmo_cmd += f" --k8s-manifest {_line_word(k8s_path)}"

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
                    jmo_cmd += f" --url {_line_word(url)}"
            if "api_spec" in web:
                api_path = web["api_spec"]
                if not validate_path_safe(api_path, "api_spec"):
                    raise CronValidationError(f"Invalid api_spec path: '{api_path}'")
                jmo_cmd += f" --api-spec {_line_word(api_path)}"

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
                jmo_cmd += f" --gitlab-url {_line_word(gitlab_url)}"
            if "repo" in gitlab:
                gitlab_repo = gitlab["repo"]
                # GitLab repo format: group/project - validate no injection
                if not validate_path_safe(gitlab_repo, "gitlab_repo"):
                    raise CronValidationError(f"Invalid GitLab repo: '{gitlab_repo}'")
                jmo_cmd += f" --gitlab-repo {_line_word(gitlab_repo)}"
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
                _line_word(results_base[1:]) if results_base != "~" else ""
            )
        elif results_base.startswith("~"):
            # `~bob/x` has no quoted form a shell expands; quoting it would
            # create a directory literally named `~bob`.
            raise CronValidationError(
                f"Unsupported results base path: '{results_base}'. Use ~/... "
                f"or an absolute path."
            )
        else:
            base_word = _line_word(results_base)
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

        # cron ends a job at a line break. Not every check above sees one at the
        # end of a value, and the block would then have a fourth line, which is
        # not taken for JMo's when the schedule is installed again or removed.
        job = f"{cron_schedule} {jmo_cmd}"
        if "\n" in job or "\r" in job:
            raise CronValidationError(
                f"A setting of schedule '{schedule.metadata.name}' holds a line "
                f"break, where cron would end the job"
            )

        # Multi-line entry with markers
        entry = f"""
{self.MARKER_START}{schedule.metadata.name}
{job}
{self.MARKER_END}
""".strip()

        return entry
