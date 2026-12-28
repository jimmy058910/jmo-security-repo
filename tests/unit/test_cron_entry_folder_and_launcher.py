"""The crontab line enters a folder and calls a launcher, when it is given them,
and hands jmo each path and address of the schedule whole.

`jmo schedule install` wrote a line that called plain `jmo`, and cron starts a
job in the home folder with PATH=/usr/bin:/bin (crontab(5)). So a `jmo` in
~/.local/bin was not found (exit 127), and where one was found the scan read
the home folder's jmo.yml and not the project's (#1776). The installer now
takes the folder to enter and the launcher to call, and builds them into the
line as one shell word each.

A crontab can set PYTHONPATH for its jobs. Once the line enters the project, an
empty or relative entry there names the project, or a folder in it, so a
module the project holds would be imported by JMo. So a line that enters a
folder starts the launcher with PYTHONPATH empty, which Python reads as unset.

crontab(5): a `%` that is not escaped ends the command, so the installer
writes every `%` of the line as `\\%`. Vixie cron (cronie) turns `\\%` into `%`
before the shell reads the line; BusyBox cron hands the shell the line as it
is written, and the shell reads `\\%` outside quotes as `%` but keeps the
backslash inside them. So each `%` of the folder, of the launcher and of a value
that the schedule names (#1868) is written bare, outside the quotes, and the shell
gets it whole under both.

These tests hold the installer alone. tests/cli/test_schedule_install_cron_line.py
runs the real `jmo schedule install`.
"""

from __future__ import annotations

import re
import shlex
import subprocess
from pathlib import Path

import pytest

from scripts.core.cron_installer import CronInstaller, CronValidationError
from scripts.core.schedule_manager import (
    JobTemplateSpec,
    ScanSchedule,
    ScheduleMetadata,
    ScheduleSpec,
)
from tests.conftest import IS_WINDOWS

pytestmark = pytest.mark.skipif(
    IS_WINDOWS,
    reason="Local cron is Linux and macOS only, and these tests run /bin/sh",
)

# A name that a shell would split, expand or run, and that cron would cut at
# the `%` unless it is written `\%`.
HOSTILE = "it's $(touch x) 100%"


def _schedule(options: dict | None = None) -> ScanSchedule:
    return ScanSchedule(
        metadata=ScheduleMetadata(name="nightly"),
        spec=ScheduleSpec(
            schedule="0 2 * * *",
            jobTemplate=JobTemplateSpec(
                targets={"repositories": {"repos_dir": "/srv/repos"}},
                results={},
                options=options or {},
            ),
        ),
    )


def _job_line(entry: str) -> str:
    """The entry's one line that is not a marker comment."""
    (line,) = [one for one in entry.splitlines() if not one.startswith("#")]
    return line


def cron_reads(command: str) -> str:
    """What cron hands the shell of a job's command (cronie's do_command.c,
    as Vixie cron before it): a backslash escapes the character after it, an
    escaped `%` loses its backslash and any other escaped character keeps it,
    and the first `%` not escaped ends the command (the rest is its stdin).
    So backslashes pair up: two backslashes and a `%` are one backslash, then
    a `%` that ends the command."""
    kept: list[str] = []
    escaped = False
    for char in command:
        if escaped:
            if char == "%":
                kept[-1] = "%"
            else:
                kept.append(char)
            escaped = False
        elif char == "\\":
            kept.append(char)
            escaped = True
        elif char == "%":
            break
        else:
            kept.append(char)
    return "".join(kept)


def _command(entry: str) -> str:
    """What cron hands the shell: the job line from its sixth field on."""
    return cron_reads(_job_line(entry).split(None, 5)[5])


def test_with_a_schedule_alone_the_entry_is_the_one_it_always_was():
    """Every caller from before #1776 passes a schedule alone, and gets this
    entry byte for byte."""
    entry = CronInstaller()._generate_cron_entry(_schedule())

    assert entry == (
        "# JMo Security Schedule: nightly\n"
        "0 2 * * * jmo scan --repos-dir /srv/repos"
        ' --results-dir "$HOME"/jmo-results/$(date +\\%Y-\\%m-\\%d)\n'
        "# End JMo Schedule"
    )


def test_the_command_enters_the_folder_then_calls_the_launcher():
    """Only the start of the command changes: the rest is the line as before."""
    before = _command(CronInstaller()._generate_cron_entry(_schedule()))

    entry = CronInstaller()._generate_cron_entry(
        _schedule(), launcher="/opt/jmo/bin/jmo", folder="/srv/project"
    )

    assert _command(entry).startswith(
        "cd /srv/project && PYTHONPATH= /opt/jmo/bin/jmo scan "
    )
    assert _command(entry) == (
        "cd /srv/project && PYTHONPATH= /opt/jmo/bin/jmo"
        + before.removeprefix("jmo")
        + ' --history-db "$HOME"/.jmo/history.db'
    )


@pytest.mark.parametrize("launcher", ["/opt/jmo/bin/jmo", None])
@pytest.mark.parametrize("subcommand", ["scan", "ci"])
def test_a_line_that_enters_a_folder_starts_jmo_with_no_import_path(
    launcher, subcommand
):
    """`jmo scan`, and `jmo ci` for a schedule with a threshold, called by
    its path or, when the install could not tell which jmo ran it, by the
    plain word `jmo`."""
    options = {"fail_on": "HIGH"} if subcommand == "ci" else {}

    entry = CronInstaller()._generate_cron_entry(
        _schedule(options), launcher=launcher, folder="/srv/project"
    )

    assert _command(entry).startswith(
        f"cd /srv/project && PYTHONPATH= {launcher or 'jmo'} {subcommand} "
    )


@pytest.mark.parametrize("launcher", ["/opt/jmo/bin/jmo", None])
def test_a_line_that_enters_no_folder_leaves_the_import_path_alone(launcher):
    """The job then starts in the home folder, as every line did before
    #1776, and gets the crontab's PYTHONPATH as it always did."""
    entry = CronInstaller()._generate_cron_entry(_schedule(), launcher=launcher)

    assert "PYTHONPATH" not in entry
    assert _command(entry).startswith(f"{launcher or 'jmo'} scan ")


def test_hostile_names_reach_the_shell_as_one_word_each(tmp_path):
    """A space, a quote, a command substitution and a `%` in either name.

    The command is run as cron runs it, from another folder: the stand-in
    launcher must start, in the folder, and nothing else may run.
    """
    folder = tmp_path / f"project {HOSTILE}"
    folder.mkdir()
    record = tmp_path / "record"
    launcher = tmp_path / f"bin {HOSTILE}" / "jmo"
    launcher.parent.mkdir()
    launcher.write_bytes(
        (
            "#!/bin/sh\n"
            f'{{ pwd -P; printf "%s\\n" "$@"; }} > {shlex.quote(str(record))}\n'
        ).encode()
    )
    launcher.chmod(0o755)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()

    entry = CronInstaller()._generate_cron_entry(
        _schedule(), launcher=str(launcher), folder=str(folder)
    )
    # Every `%` is escaped for cron, those in the two names included.
    assert re.search(r"(?<!\\)%", _job_line(entry)) is None
    done = subprocess.run(
        ["/bin/sh", "-c", _command(entry)],
        cwd=elsewhere,
        env={"HOME": str(elsewhere), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=60,
    )

    assert done.returncode == 0, done.stderr
    where, *argv = record.read_text(encoding="utf-8").splitlines()
    assert Path(where).resolve() == folder.resolve()
    assert argv[:3] == ["scan", "--repos-dir", "/srv/repos"]
    # Where a scan stored its history before the line entered a folder:
    # .jmo/history.db under the home folder cron starts in.
    assert argv[-2:] == ["--history-db", f"{elsewhere}/.jmo/history.db"]
    assert sorted(tmp_path.rglob("x")) == []


@pytest.mark.parametrize(
    ("launcher", "folder", "named"),
    [
        ("/opt/jmo/bin/jmo\n* * * * * touch /tmp/pwned", "/srv/project", "launcher"),
        ("/opt/jmo/bin/jmo", "/srv/project\n* * * * * touch /tmp/pwned", "folder"),
        ("/opt/jmo/bin/jmo\r", "/srv/project", "launcher"),
        ("/opt/jmo/bin/jmo", "/srv/pro\x00ject", "folder"),
        ("bin/jmo", "/srv/project", "launcher"),
        ("/opt/jmo/bin/jmo", "project", "folder"),
        # os.fsdecode of the bytes `caf\xe9`, which are not UTF-8.
        ("/opt/jmo/bin/jmo", "/srv/caf\udce9", "folder"),
        ("/opt/j\udcffmo/bin/jmo", "/srv/project", "launcher"),
        ("/opt/jmo/bin/jmo", "/srv/100\\%", "folder"),
        ("/opt/jmo\\%/bin/jmo", "/srv/project", "launcher"),
    ],
    ids=[
        "newline-in-launcher",
        "newline-in-folder",
        "carriage-return-in-launcher",
        "nul-in-folder",
        "relative-launcher",
        "relative-folder",
        "not-utf8-folder",
        "not-utf8-launcher",
        "backslash-percent-folder",
        "backslash-percent-launcher",
    ],
)
def test_a_folder_or_launcher_that_cron_cannot_take_is_refused(launcher, folder, named):
    """cron ends a job at a new line and reads the rest as a job of its own,
    and a relative path means nothing from the home folder cron starts in.
    The crontab is written as UTF-8 with replacement, so a name that is not
    UTF-8 would reach cron changed. A backslash directly before a `%` is not
    accepted, by choice (see the test below)."""
    with pytest.raises(CronValidationError, match=named):
        CronInstaller()._generate_cron_entry(
            _schedule(), launcher=launcher, folder=folder
        )


def _recording_launcher(path: Path, record: Path) -> Path:
    """A stand-in launcher that notes the folder it starts in and the path it
    was started by."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        (
            "#!/bin/sh\n"
            f'{{ pwd -P; printf "%s\\n" "$0"; }} > {shlex.quote(str(record))}\n'
        ).encode()
    )
    path.chmod(0o755)
    return path


def _run_the_job(entry: str, reading: str, record: Path, tmp_path: Path) -> list[str]:
    """Run the job's command with a real `sh`, from another folder, as cron
    hands it over: Vixie cron after its reading of `%` and backslashes,
    BusyBox cron as it is written. Returns what the launcher noted."""
    command = _job_line(entry).split(None, 5)[5]
    if reading == "vixie":
        command = cron_reads(command)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(exist_ok=True)
    record.unlink(missing_ok=True)
    done = subprocess.run(
        ["/bin/sh", "-c", command],
        cwd=elsewhere,
        env={"HOME": str(elsewhere), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=60,
    )
    assert done.returncode == 0, (reading, command, done.stderr)
    return record.read_text(encoding="utf-8").splitlines()


def _what_the_shell_makes_of(
    entry: str, reading: str, record: Path, tmp_path: Path
) -> tuple[Path, str]:
    """The folder the launcher started in and the path it was started by, when
    the job runs as `_run_the_job` says."""
    where, started = _run_the_job(entry, reading, record, tmp_path)
    return Path(where), started


# Names with a `%`. All but the last also hold a space or a quote, so the
# rest of the name is quoted for the shell.
PERCENT_NAMES = {
    "one": "100% coverage",
    "two-in-a-row": "100%% sure",
    "at-the-start": "%at the start",
    "at-the-end": "at the end%",
    "at-both-ends": "%at both ends%",
    "beside-a-quote": "it's 100%",
    "nothing-else-to-quote": "100%",
}


@pytest.mark.parametrize("reading", ["vixie", "busybox"])
@pytest.mark.parametrize("name", list(PERCENT_NAMES.values()), ids=list(PERCENT_NAMES))
def test_a_percent_in_the_folder_or_launcher_reaches_the_shell_under_either_cron(
    name, reading, tmp_path
):
    """A folder and a launcher whose last name is `name`, run by a real `sh`
    from the line as Vixie cron hands it over and as BusyBox cron does: the
    launcher must start, by its own path, in the folder."""
    folder = tmp_path / "projects" / name
    folder.mkdir(parents=True)
    record = tmp_path / "record"
    launcher = _recording_launcher(tmp_path / "bin" / name, record)

    entry = CronInstaller()._generate_cron_entry(
        _schedule(), launcher=str(launcher), folder=str(folder)
    )

    where, started = _what_the_shell_makes_of(entry, reading, record, tmp_path)
    assert where == folder.resolve()
    assert started == str(launcher)


# Paths a schedule may name. `validate_path_safe` refuses one with a quote, which
# a web address may have.
PERCENT_VALUES = {
    "beside-a-space": "/srv/100% coverage/repos",
    "first-and-last": "%at both ends%",
    "two-in-a-row": "/srv/100%% sure",
    "after-a-backslash": "/srv/a\\% b",
}
PERCENT_ADDRESS = "https://h.example/it's%20b"


@pytest.mark.parametrize("reading", ["vixie", "busybox"])
@pytest.mark.parametrize("under_home", [True, False], ids=["home", "as-given"])
@pytest.mark.parametrize(
    "value", list(PERCENT_VALUES.values()), ids=list(PERCENT_VALUES)
)
def test_a_percent_in_a_schedules_values_reaches_jmo_under_either_cron(
    value, under_home, reading, tmp_path
):
    """Every option whose value can hold a `%`, on one line that a real `sh`
    runs as Vixie cron hands it over and as BusyBox cron does: a stand-in jmo
    must be given each value whole (#1868).

    The results folder has two forms: under the home folder, which the shell
    expands, and any other path. The line adds the date to it.
    """
    record = tmp_path / "record"
    jmo = tmp_path / "bin" / "jmo"
    jmo.parent.mkdir()
    jmo.write_bytes(
        f'#!/bin/sh\nprintf "%s\\n" "$@" > {shlex.quote(str(record))}\n'.encode()
    )
    jmo.chmod(0o755)
    schedule = _schedule()
    schedule.spec.jobTemplate.targets = {
        "repositories": {"repo": value, "repos_dir": value},
        "iac": {
            "terraform_state": value,
            "cloudformation": value,
            "k8s_manifest": value,
        },
        "web": {"urls": [PERCENT_ADDRESS], "api_spec": value},
        "gitlab": {"url": PERCENT_ADDRESS, "repo": value},
    }
    in_home = "/" + value.removeprefix("/")
    schedule.spec.jobTemplate.results = {
        "base_dir": f"~{in_home}" if under_home else value
    }

    entry = CronInstaller()._generate_cron_entry(schedule, launcher=str(jmo))
    subcommand, *argv = _run_the_job(entry, reading, record, tmp_path)

    assert subcommand == "scan"
    given = dict(zip(argv[::2], argv[1::2], strict=True))
    given["--results-dir"], day = given["--results-dir"].rsplit("/", 1)
    assert re.fullmatch(r"\d{4}-\d\d-\d\d", day)
    assert given == {
        "--repo": value,
        "--repos-dir": value,
        "--terraform-state": value,
        "--cloudformation": value,
        "--k8s-manifest": value,
        "--url": PERCENT_ADDRESS,
        "--api-spec": value,
        "--gitlab-url": PERCENT_ADDRESS,
        "--gitlab-repo": value,
        "--results-dir": (
            f"{tmp_path / 'elsewhere'}{in_home}" if under_home else value
        ),
    }


@pytest.mark.parametrize(
    "name",
    ["project", "my project", "it's mine", "$(touch x) `y`"],
    ids=["plain", "space", "quote", "substitution"],
)
def test_a_path_without_a_percent_is_written_as_it_was(name):
    """One shell word each, quoted as a whole where it needs quoting."""
    folder, launcher = f"/srv/{name}", f"/opt/{name}/bin/jmo"

    entry = CronInstaller()._generate_cron_entry(
        _schedule(), launcher=launcher, folder=folder
    )

    assert (
        _job_line(entry)
        .split(None, 5)[5]
        .startswith(
            f"cd {shlex.quote(folder)} && PYTHONPATH= {shlex.quote(launcher)} scan "
        )
    )


@pytest.mark.parametrize(
    "name",
    ["100%", "a\\b%c", "100\\%", "100\\\\%", "100\\\\\\%"],
    ids=["percent", "backslash-apart", "one-backslash", "two-backslashes", "three"],
)
def test_a_backslash_before_a_percent_is_refused_and_other_names_reach_the_shell(
    name, tmp_path
):
    """A folder whose name has a backslash directly before a `%` is refused,
    whatever the run of backslashes: not accepted, by choice. Any other
    folder reaches a real `sh` whole, from the line as Vixie cron hands it
    over and as BusyBox cron does."""
    folder = tmp_path / "projects" / name
    record = tmp_path / "record"
    launcher = _recording_launcher(tmp_path / "bin" / "jmo", record)

    try:
        entry = CronInstaller()._generate_cron_entry(
            _schedule(), launcher=str(launcher), folder=str(folder)
        )
    except CronValidationError:
        refused = True
    else:
        refused = False
        folder.mkdir(parents=True)
        for reading in ("vixie", "busybox"):
            where, _ = _what_the_shell_makes_of(entry, reading, record, tmp_path)
            assert where == folder.resolve(), reading

    assert refused == ("\\%" in name)
