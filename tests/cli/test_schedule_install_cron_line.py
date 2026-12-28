"""`jmo schedule install` writes a line that runs where cron runs it (#1776).

cron starts a job in the home folder with PATH=/usr/bin:/bin (crontab(5)). The
line called plain `jmo`, so a `jmo` in ~/.local/bin, where README.md's install
puts it, was not found (exit 127). Where one was found, the scan read the home
folder's jmo.yml and not the project's, and lost the project's policy
settings. The line now enters the folder the install was run from, and calls
the `jmo` that ran the install by the path it was started with, with
PYTHONPATH empty, so no import path set in the crontab names the project:

    0 2 * * * cd /home/me/project && PYTHONPATH= /home/me/.local/bin/jmo scan ...

Each test runs the real command through launchers of its own: Python scripts
named `jmo`, started through their own `#!` line as an installed console
script is, and bound to this checkout. Each child gets its own HOME and a
stand-in `crontab` that keeps what is installed in a file.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.core.cron_installer import CronInstaller
from scripts.core.schedule_manager import ScanSchedule, ScheduleManager
from tests.conftest import IS_WINDOWS, scanner_states
from tests.unit.test_cron_entry_folder_and_launcher import (
    _job_line,
    _schedule,
    cron_reads,
)
from tests.unit.test_cron_installer_keeps_other_jobs import only_the_stand_in
from tests.unit.test_own_children_import_path import plant

pytestmark = pytest.mark.skipif(
    IS_WINDOWS,
    reason="Local cron is Linux and macOS only, and these tests run /bin/sh "
    "and launchers started through a #! line",
)

# The checkout that holds this file: every launcher imports its `scripts`.
CHECKOUT = Path(__file__).resolve().parents[2]
# What cron gives a user's job, unless the crontab sets more (crontab(5)).
CRON_PATH = "/usr/bin:/bin"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())
    path.chmod(0o755)
    return path


def _launcher(path: Path) -> Path:
    """A `jmo` as an installed one is: a Python script started by its `#!` line.

    So `sys.argv[0]` is the path it was started by. It imports this checkout,
    not whatever `scripts` package the interpreter has installed.
    """
    return _write(
        path,
        f"#!{sys.executable}\n"
        "import sys\n"
        f"sys.path.insert(0, {str(CHECKOUT)!r})\n"
        "from scripts.cli.jmo import main\n"
        "sys.exit(main())\n",
    )


def _recorder(path: Path, record: Path) -> Path:
    """A stand-in `jmo` that notes where it runs, its arguments, its
    PYTHONPATH, and the two files that a scan there finds by relative paths."""
    out = shlex.quote(str(record))
    return _write(
        path,
        "#!/bin/sh\n"
        f"mkdir -p {out}\n"
        f"pwd -P > {out}/folder\n"
        f'printf "%s\\n" "$@" > {out}/argv\n'
        f'printf "%s" "${{PYTHONPATH:-}}" > {out}/pythonpath\n'
        f"cat jmo.yml > {out}/jmo.yml 2>/dev/null\n"
        f"cat rules/company.yar > {out}/company.yar 2>/dev/null\n"
        "exit 0\n",
    )


class Machine:
    """A user's machine in small: a home folder, and a stand-in `crontab`."""

    def __init__(self, root: Path) -> None:
        self.home = root / "home"
        self.home.mkdir()
        self.crontab = root / "crontab.txt"
        self.cron_bin = root / "cron-bin"
        kept = shlex.quote(str(self.crontab))
        _write(
            self.cron_bin / "crontab",
            "#!/bin/sh\n"
            'case "$1" in\n'
            f'  -l) [ -f {kept} ] || {{ echo "no crontab" >&2; exit 1; }}\n'
            f"      /bin/cat {kept} ;;\n"
            f"  -)  /bin/cat > {kept} ;;\n"
            f'  *)  /bin/cat "$1" > {kept} ;;\n'
            "esac\n",
        )

    def env(self, *path: Path, **more: str) -> dict[str, str]:
        """The child's environment: on PATH the stand-in `crontab` and the
        given folders. Not /usr/bin or /bin, which hold the user's own: `jmo
        schedule` starts no other program that it needs."""
        env = {
            "HOME": str(self.home),
            "PATH": os.pathsep.join([str(self.cron_bin), *map(str, path)]),
            **more,
        }
        only_the_stand_in(self.cron_bin / "crontab", env["PATH"])
        return env

    def jmo(
        self, argv: list[str], cwd: Path, *path: Path, **more: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            argv,
            cwd=cwd,
            env=self.env(*path, **more),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=60,
        )

    def create(
        self,
        jmo: list[str],
        project: Path,
        *path: Path,
        repos: Path | None = None,
        **more: str,
    ) -> None:
        """`jmo schedule create` for the local cron backend, as the journey
        does, for the repositories in `repos`, by default `<project>/repos`."""
        repos = project / "repos" if repos is None else repos
        created = self.jmo(
            [
                *jmo,
                *("schedule", "create", "--name", "nightly", "--cron", "0 2 * * *"),
                *("--repos-dir", str(repos), "--backend", "local-cron"),
            ],
            project,
            *path,
            **more,
        )
        assert created.returncode == 0, created.stderr

    def install(
        self, jmo: list[str], project: Path, *path: Path, **more: str
    ) -> subprocess.CompletedProcess[str]:
        return self.jmo(
            [*jmo, "schedule", "install", "nightly"], project, *path, **more
        )

    def line(self, busybox: bool = False) -> str:
        """The installed command, as cron hands it to the shell: from the sixth
        field on, read by Vixie cron's rule for `%` and backslashes, or as it
        is written, which is how BusyBox cron hands it over."""
        lines = self.crontab.read_text(encoding="utf-8").splitlines()
        (entry,) = [one for one in lines if one.strip() and not one.startswith("#")]
        command = entry.split(None, 5)[5]
        return command if busybox else cron_reads(command)

    def words(self) -> list[str]:
        """The installed command's words, with `$(date ...)` as one word."""
        return shlex.split(re.sub(r"\$\(date [^)]*\)", "DATE", self.line()))

    def run_as_cron(
        self, timeout: int = 60, busybox: bool = False, **crontab: str
    ) -> subprocess.CompletedProcess[str]:
        """Run the installed command as cron does: with /bin/sh, from the home
        folder, with cron's PATH, and any variable the crontab sets."""
        return subprocess.run(
            ["/bin/sh", "-c", self.line(busybox)],
            cwd=self.home,
            env={
                "HOME": str(self.home),
                "LOGNAME": "cron-test",
                "SHELL": "/bin/sh",
                "PATH": CRON_PATH,
                **crontab,
            },
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )


@pytest.fixture
def machine(tmp_path: Path) -> Machine:
    made = Machine(tmp_path)
    made.env()  # fails here, before the test, unless `crontab` is the stand-in
    return made


def _project(root: Path, config: bytes | None = None) -> Path:
    (root / "repos").mkdir(parents=True)
    if config is not None:
        (root / "jmo.yml").write_bytes(config)
    return root


def test_the_line_calls_the_jmo_that_ran_the_install(tmp_path, machine):
    """Not another `jmo` that comes first on PATH.

    `/usr/bin/jmo schedule install` with a virtual environment's `jmo` first
    on PATH must not name the environment's: that is another program, and it
    can be removed. And plain `jmo`, found through PATH, is the first one there.
    """
    project = _project(tmp_path / "project")
    first = _launcher(tmp_path / "a" / "bin" / "jmo")
    second = _launcher(tmp_path / "b" / "bin" / "jmo")
    on_path = (first.parent, second.parent)
    machine.create([str(second)], project, *on_path)

    by_its_path = machine.install([str(second)], project, *on_path)
    assert by_its_path.returncode == 0, by_its_path.stderr
    assert machine.words()[3:6] == ["PYTHONPATH=", str(second), "scan"]

    through_path = machine.install(["jmo"], project, *on_path)
    assert through_path.returncode == 0, through_path.stderr
    assert machine.words()[3:6] == ["PYTHONPATH=", str(first), "scan"]


def test_the_launcher_is_named_by_the_path_it_was_started_by(tmp_path, machine):
    """Made absolute with its components kept, `..` and symlinks included.

    `<tmp>/link/../bin/jmo` with `link` pointing into `<tmp>/other/sub` is
    `<tmp>/other/bin/jmo` to the kernel, and `<tmp>/bin/jmo` once `..` is
    taken away as text, as `os.path.abspath` does.
    """
    started = _launcher(tmp_path / "other" / "bin" / "jmo")
    (tmp_path / "other" / "sub").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "other" / "sub")
    decoy = _recorder(tmp_path / "bin" / "jmo", tmp_path / "decoy-ran")
    given = f"{tmp_path}/link/../bin/jmo"
    assert os.path.samefile(given, started)
    assert os.path.samefile(os.path.abspath(given), decoy)
    project = _project(tmp_path / "project")
    machine.create([given], project)

    installed = machine.install([given], project)

    assert installed.returncode == 0, installed.stderr
    assert not (tmp_path / "decoy-ran").exists()
    assert machine.words()[3:6] == [
        "PYTHONPATH=",
        str(Path(given).absolute()),
        "scan",
    ]


def test_cron_runs_it_in_the_project_folder_with_the_project_files(tmp_path, machine):
    """From the home folder, with its own jmo.yml, and cron's PATH.

    This test proves where the scan starts and what it finds there. That a
    real scan from there gives the verdict of the same scan by hand is the
    acceptance gate's journey for #1776 (J12.1776).
    """
    project = _project(tmp_path / "project", b"# the project's jmo.yml\n")
    (project / "rules").mkdir()
    (project / "rules" / "company.yar").write_bytes(
        b"rule company { condition: true }\n"
    )
    (machine.home / "jmo.yml").write_bytes(b"# the home folder's jmo.yml\n")
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], project)
    installed = machine.install([str(launcher)], project)
    assert installed.returncode == 0, installed.stderr

    record = tmp_path / "record"
    _recorder(launcher, record)  # the file the line calls, after the install
    ran = machine.run_as_cron()

    assert ran.returncode == 0, ran.stderr
    where = (record / "folder").read_text(encoding="utf-8").strip()
    assert Path(where).resolve() == project.resolve()
    assert (record / "jmo.yml").read_bytes() == b"# the project's jmo.yml\n"
    assert (record / "company.yar").read_bytes() == (
        b"rule company { condition: true }\n"
    )
    assert (record / "argv").read_text(encoding="utf-8").split()[:3] == [
        "scan",
        "--repos-dir",
        str(project / "repos"),
    ]


def test_a_jmo_yml_added_after_the_install_is_the_one_read(tmp_path, machine):
    """No config is named on the line, so the scan reads the project's, when
    it fires, and never the home folder's."""
    project = _project(tmp_path / "second-project")
    (machine.home / "jmo.yml").write_bytes(b"# the home folder's jmo.yml\n")
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], project)
    installed = machine.install([str(launcher)], project)
    assert installed.returncode == 0, installed.stderr

    (project / "jmo.yml").write_bytes(b"# added to the project afterwards\n")
    record = tmp_path / "record"
    _recorder(launcher, record)
    ran = machine.run_as_cron()

    assert ran.returncode == 0, ran.stderr
    assert (record / "jmo.yml").read_bytes() == b"# added to the project afterwards\n"


def test_when_the_folder_is_gone_nothing_runs(tmp_path, machine):
    """`cd` fails, and `&&` stops the line before the scan.

    The same line runs the stand-in first, while the folder is there: a line
    that cron could not start at all would leave no record either.
    """
    project = _project(tmp_path / "project")
    launcher = _launcher(tmp_path / "bin" / "jmo")  # outside the project
    machine.create([str(launcher)], project)
    installed = machine.install([str(launcher)], project)
    assert installed.returncode == 0, installed.stderr
    record = tmp_path / "record"
    _recorder(launcher, record)
    while_there = machine.run_as_cron()
    assert while_there.returncode == 0, while_there.stderr
    assert (record / "folder").is_file()
    shutil.rmtree(record)

    shutil.rmtree(project)
    ran = machine.run_as_cron()

    assert ran.returncode != 0
    assert not record.exists()


def test_run_as_python_m_the_line_calls_plain_jmo_and_says_so(tmp_path, machine):
    """`python -m scripts.cli.jmo` names no `jmo` that cron could call.

    The install still succeeds, as before, and the line still enters the
    folder, but cron will look for `jmo` on its own PATH, so the user is told.
    """
    project = _project(tmp_path / "project")
    python_m = [sys.executable, "-m", "scripts.cli.jmo"]
    machine.create(python_m, project, PYTHONPATH=str(CHECKOUT))

    installed = machine.install(python_m, project, PYTHONPATH=str(CHECKOUT))

    assert installed.returncode == 0, installed.stderr
    words = machine.words()
    assert words[0] == "cd"
    assert Path(words[1]).resolve() == project.resolve()
    assert words[2:6] == ["&&", "PYTHONPATH=", "jmo", "scan"]
    said = " ".join(installed.stderr.split())
    assert "could not tell which jmo is running" in said
    assert "/usr/bin:/bin unless the crontab sets another" in said


def test_a_schedule_that_stores_null_for_an_option_installs(tmp_path, machine):
    """The Python interface stores `null` for an API definition that is not
    given. Such a schedule always installed, with this line."""
    project = _project(tmp_path / "project")
    launcher = _launcher(tmp_path / "bin" / "jmo")
    given = {"backend": "local-cron", "url": "https://example.test", "api_spec": None}
    schedule = ScanSchedule.from_simple_args("optional", "5 1 * * *", **given)
    ScheduleManager(config_dir=machine.home / ".jmo").create(schedule)

    installed = machine.jmo([str(launcher), "schedule", "install", "optional"], project)

    assert installed.returncode == 0, installed.stderr
    folder, jmo = shlex.quote(str(project.resolve())), shlex.quote(str(launcher))
    assert machine.crontab.read_text(encoding="utf-8") == (
        "# JMo Security Schedule: optional\n"
        f"5 1 * * * cd {folder} && PYTHONPATH= {jmo} scan"
        " --url https://example.test --api-spec ''"
        ' --results-dir "$HOME"/jmo-results/$(date +\\%Y-\\%m-\\%d)'
        ' --history-db "$HOME"/.jmo/history.db\n'
        "# End JMo Schedule\n"
    )


# Where a schedule can hold `null` or empty text, and the line that JMo wrote for either
# before #1868 changed how a `%` is written, copied from a run of that JMo. It refused a
# URL that is either, and a results folder that is `null`.
EMPTY_VALUES = {
    "repo": lambda value: {"repositories": {"repo": value}},
    "repos_dir": lambda value: {"repositories": {"repos_dir": value}},
    "terraform_state": lambda value: {"iac": {"terraform_state": value}},
    "cloudformation": lambda value: {"iac": {"cloudformation": value}},
    "k8s_manifest": lambda value: {"iac": {"k8s_manifest": value}},
    "api_spec": lambda value: {
        "web": {"urls": ["https://h.example"], "api_spec": value}
    },
    "gitlab_url": lambda value: {"gitlab": {"url": value, "repo": "group/project"}},
    "gitlab_repo": lambda value: {"gitlab": {"repo": value}},
}
EMPTY_LINES = r"""
repo: 0 2 * * * jmo scan --repo '' --results-dir "$HOME"/jmo-results/$(date +\%Y-\%m-\%d)
repos_dir: 0 2 * * * jmo scan --repos-dir '' --results-dir "$HOME"/jmo-results/$(date +\%Y-\%m-\%d)
terraform_state: 0 2 * * * jmo scan --terraform-state '' --results-dir "$HOME"/jmo-results/$(date +\%Y-\%m-\%d)
cloudformation: 0 2 * * * jmo scan --cloudformation '' --results-dir "$HOME"/jmo-results/$(date +\%Y-\%m-\%d)
k8s_manifest: 0 2 * * * jmo scan --k8s-manifest '' --results-dir "$HOME"/jmo-results/$(date +\%Y-\%m-\%d)
api_spec: 0 2 * * * jmo scan --url https://h.example --api-spec '' --results-dir "$HOME"/jmo-results/$(date +\%Y-\%m-\%d)
gitlab_url: 0 2 * * * jmo scan --gitlab-repo group/project --results-dir "$HOME"/jmo-results/$(date +\%Y-\%m-\%d)
gitlab_repo: 0 2 * * * jmo scan --gitlab-repo '' --results-dir "$HOME"/jmo-results/$(date +\%Y-\%m-\%d)
results: 0 2 * * * jmo scan --repos-dir /srv/repos --results-dir ''/$(date +\%Y-\%m-\%d)
results under home: 0 2 * * * jmo scan --repos-dir /srv/repos --results-dir "$HOME"/$(date +\%Y-\%m-\%d)
"""
EMPTY_LINE = dict(one.split(": ", 1) for one in EMPTY_LINES.strip().splitlines())


@pytest.mark.parametrize("value", [None, ""], ids=["null", "empty"])
@pytest.mark.parametrize("where", list(EMPTY_VALUES))
def test_a_value_stored_as_null_or_empty_is_written_as_it_always_was(where, value):
    schedule = _schedule()
    schedule.spec.jobTemplate.targets = EMPTY_VALUES[where](value)

    entry = CronInstaller()._generate_cron_entry(schedule)
    assert _job_line(entry) == EMPTY_LINE[where]


@pytest.mark.parametrize(
    ("where", "folder"), [("results", ""), ("results under home", "~")]
)
def test_an_empty_results_folder_is_written_as_it_always_was(where, folder):
    schedule = _schedule()
    schedule.spec.jobTemplate.results = {"base_dir": folder}

    entry = CronInstaller()._generate_cron_entry(schedule)
    assert _job_line(entry) == EMPTY_LINE[where]


def test_the_confirmation_names_the_folder_and_the_command(tmp_path, machine):
    """So a user who reinstalls from the wrong folder can see it."""
    project = _project(tmp_path / "project")
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], project)

    installed = machine.install([str(launcher)], project)

    assert installed.returncode == 0, installed.stderr
    assert "Installed schedule 'nightly' to crontab" in installed.stderr
    assert f"Runs in: {project.resolve()}" in installed.stderr
    assert "stops if this folder is moved or deleted" in installed.stderr
    assert f"Calls: {launcher}" in installed.stderr


def test_a_folder_cron_cannot_enter_is_refused_by_name(tmp_path, machine):
    """A new line in the folder's name would end the cron job there.

    The error names the folder, and not the schedule file, which is not at
    fault; nothing is installed.
    """
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], _project(tmp_path / "project"))
    project = tmp_path / "pro\nject"
    project.mkdir()

    installed = machine.install([str(launcher)], project)

    assert installed.returncode == 1
    assert "folder" in installed.stderr
    assert repr(str(project.resolve())) in installed.stderr
    assert "Schedule file" not in installed.stderr
    assert "Traceback" not in installed.stderr
    assert not machine.crontab.exists()


def test_a_current_folder_that_cannot_be_read_is_an_error_not_a_traceback(
    tmp_path, machine
):
    """The folder the install is run from was removed before it started."""
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], _project(tmp_path / "project"))
    doomed = tmp_path / "doomed"
    doomed.mkdir()

    installed = machine.jmo(
        [
            "/bin/sh",
            "-c",
            '/bin/rmdir "$PWD" && exec "$0" schedule install nightly',
            str(launcher),
        ],
        doomed,
    )

    assert installed.returncode == 1, installed.stderr
    assert "current folder" in installed.stderr
    assert "Traceback" not in installed.stderr
    assert not machine.crontab.exists()


@pytest.mark.parametrize("command", ["install", "uninstall"])
def test_a_crontab_that_cannot_be_read_is_reported_and_not_replaced(
    command, tmp_path, machine
):
    """`crontab -` replaces the whole crontab, so after a failed `crontab -l`
    the user's other jobs were gone (#1868). The user is told what it said."""
    project = _project(tmp_path / "project")
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], project)
    jobs = b"0 1 * * * /usr/bin/backup.sh\n"
    machine.crontab.write_bytes(jobs)
    _write(
        machine.cron_bin / "crontab",
        "#!/bin/sh\n"
        '[ "$1" = -l ] && { echo "tester: Permission denied" >&2; exit 1; }\n'
        f"/bin/cat > {shlex.quote(str(machine.crontab))}\n",
    )

    done = machine.jmo([str(launcher), "schedule", command, "nightly"], project)

    assert done.returncode == 1, done.stderr
    assert "tester: Permission denied" in done.stderr
    assert "Nothing was changed" in done.stderr
    assert "Traceback" not in done.stderr
    assert machine.crontab.read_bytes() == jobs


def test_a_schedule_name_that_ends_in_a_new_line_is_not_stored(tmp_path, machine):
    """`$` in the name's pattern also matched before a last new line. Such a
    schedule was installed again beside itself, and not found by its name."""
    launcher = _launcher(tmp_path / "bin" / "jmo")

    created = machine.jmo(
        [
            *(str(launcher), "schedule", "create", "--name", "nightly\n"),
            *("--cron", "0 2 * * *", "--repos-dir", "/srv/repos"),
        ],
        _project(tmp_path / "project"),
    )

    assert created.returncode == 1, created.stderr
    assert "Invalid schedule name" in created.stderr
    stored = (machine.home / ".jmo" / "schedules.json").read_text(encoding="utf-8")
    assert "nightly" not in stored


@pytest.fixture
def read_only():
    """Make folders mode 555 and put their mode back before they are removed.

    Skipped as root, which writes into a folder whatever its mode."""
    if os.geteuid() == 0:
        pytest.skip("root writes into a folder whatever its mode")
    made: list[tuple[Path, int]] = []

    def make(folder: Path) -> Path:
        made.append((folder, folder.stat().st_mode & 0o777))
        folder.chmod(0o555)
        return folder

    yield make
    for folder, mode in reversed(made):
        folder.chmod(mode)


def test_the_history_stays_where_a_scheduled_scan_always_stored_it(tmp_path, machine):
    """With no --history-db a scan stores into .jmo/history.db under the
    folder it runs in, which was the home folder cron starts in. The line now
    enters the project, so it says where, and cron's shell expands it."""
    project = _project(tmp_path / "project")
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], project)
    installed = machine.install([str(launcher)], project)
    assert installed.returncode == 0, installed.stderr

    record = tmp_path / "record"
    _recorder(launcher, record)
    ran = machine.run_as_cron()

    assert ran.returncode == 0, ran.stderr
    argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    assert argv[-2:] == ["--history-db", f"{machine.home}/.jmo/history.db"]


def test_from_a_read_only_project_it_starts_there_and_keeps_the_history_home(
    tmp_path, machine, read_only
):
    """A project the scan cannot write into still gets its scan: the line
    starts the launcher in the project, and the history is under the home."""
    project = _project(tmp_path / "project")
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], project)
    read_only(project)
    installed = machine.install([str(launcher)], project)
    assert installed.returncode == 0, installed.stderr

    record = tmp_path / "record"
    _recorder(launcher, record)
    ran = machine.run_as_cron()

    assert ran.returncode == 0, ran.stderr
    where = (record / "folder").read_text(encoding="utf-8").strip()
    assert Path(where).resolve() == project.resolve()
    argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    assert argv[-2:] == ["--history-db", f"{machine.home}/.jmo/history.db"]


def test_a_real_scheduled_scan_of_a_read_only_project_stores_its_history_at_home(
    tmp_path, machine, read_only
):
    """The real `jmo`, run as cron runs the installed line, from a project
    that is read-only and holds a package of its own called `scripts` that
    raises when imported.

    jmo-native, the one scanner its jmo.yml names, needs nothing installed or
    downloaded, and starts on JMo's interpreter in the project: it must run,
    and import JMo's `scripts`, not the project's. The scan must be stored in
    the home folder's history, and nothing may be created in the project.
    """
    project = _project(tmp_path / "project", b"tools:\n  - jmo-native\n")
    (project / "repos" / "app").mkdir()
    (project / "repos" / "app" / "index.js").write_bytes(b"console.log('hello')\n")
    (project / "scripts").mkdir()
    (project / "scripts" / "__init__.py").write_bytes(
        b'raise SystemExit("the project\'s own scripts package ran")\n'
    )
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], project)
    before = sorted(project.rglob("*"))
    read_only(project)
    installed = machine.install([str(launcher)], project)
    assert installed.returncode == 0, installed.stderr

    ran = machine.run_as_cron(timeout=300)

    assert ran.returncode == 0, ran.stderr[-3000:]
    assert "the project's own" not in ran.stderr
    (results,) = (machine.home / "jmo-results").iterdir()
    assert scanner_states(results)["jmo-native"] == "ran"
    with sqlite3.connect(machine.home / ".jmo" / "history.db") as db:
        (stored,) = db.execute("SELECT COUNT(*) FROM scans").fetchone()
    assert stored == 1
    assert sorted(project.rglob("*")) == before


def test_a_folder_whose_name_is_not_utf8_is_refused_by_name(tmp_path, machine):
    """The crontab is written as UTF-8 with replacement, so the line would
    name another folder, and the install said it had worked."""
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], _project(tmp_path / "project"))
    folder = os.fsencode(tmp_path) + b"/caf\xe9"
    try:
        os.mkdir(folder)
    except OSError as e:  # macOS file systems take UTF-8 names only
        pytest.skip(f"this file system refuses a name that is not UTF-8: {e}")

    installed = machine.jmo(
        [str(launcher), "schedule", "install", "nightly"], Path(os.fsdecode(folder))
    )

    assert installed.returncode == 1, installed.stderr
    assert "not valid UTF-8" in installed.stderr
    assert "caf\\udce9" in installed.stderr  # named, escaped
    assert "Traceback" not in installed.stderr
    assert not machine.crontab.exists()


def test_a_folder_with_a_backslash_before_a_percent_is_refused_by_name(
    tmp_path, machine
):
    """Not accepted, by choice, whatever the run of backslashes: the error
    names the folder, and nothing is installed."""
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], _project(tmp_path / "project"))
    folder = tmp_path / "100\\%"
    folder.mkdir()

    installed = machine.install([str(launcher)], folder)

    assert installed.returncode == 1, installed.stderr
    assert "backslash directly before a %" in installed.stderr
    assert repr(str(folder.resolve())) in installed.stderr
    assert "Traceback" not in installed.stderr
    assert not machine.crontab.exists()


def test_the_launcher_starts_with_no_import_path_from_the_crontab(tmp_path, machine):
    """A crontab's `PYTHONPATH=src:/opt/lib` reaches the job's shell, which
    the line then starts the launcher from with PYTHONPATH empty."""
    project = _project(tmp_path / "project")
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], project)
    installed = machine.install([str(launcher)], project)
    assert installed.returncode == 0, installed.stderr

    record = tmp_path / "record"
    _recorder(launcher, record)
    ran = machine.run_as_cron(PYTHONPATH=f"src:{tmp_path / 'lib'}")

    assert ran.returncode == 0, ran.stderr
    assert (record / "pythonpath").read_text(encoding="utf-8") == ""


@pytest.mark.parametrize("entries", ["relative", "absolute"])
def test_a_scheduled_scan_imports_nothing_through_the_crontabs_import_path(
    entries, tmp_path, machine
):
    """The real `jmo`, run as cron runs the installed line, with a PYTHONPATH
    the crontab sets.

    With `src:`, the relative entry and the empty one named the home folder,
    before the line entered the project; there they name `src/` and the
    project itself, which hold a `json.py`, a `yaml.py` and a `yara_x.py`
    that raise when imported. JMo imports `json` and `yaml` at once, and its
    jmo-native child imports them too. An absolute entry is dropped as well,
    which the owner accepted: a `PYTHONPATH` the crontab sets reaches no
    scheduled scan installed with a folder.
    """
    project = _project(tmp_path / "project", b"tools:\n  - jmo-native\n")
    (project / "repos" / "app").mkdir()
    (project / "repos" / "app" / "index.js").write_bytes(b"console.log('hello')\n")
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], project)
    installed = machine.install([str(launcher)], project)
    assert installed.returncode == 0, installed.stderr
    record = tmp_path / "imported"
    record.mkdir()
    if entries == "relative":
        plant(project / "src", record, "src")
        plant(project, record, "the-project")
        crontab_path = "src:"
    else:
        plant(tmp_path / "lib", record, "an-absolute-entry")
        crontab_path = str(tmp_path / "lib")

    ran = machine.run_as_cron(timeout=300, PYTHONPATH=crontab_path)

    assert sorted(entry.name for entry in record.iterdir()) == [], ran.stderr[-3000:]
    assert ran.returncode == 0, ran.stderr[-3000:]
    (results,) = (machine.home / "jmo-results").iterdir()
    assert scanner_states(results)["jmo-native"] == "ran"


def test_a_real_scheduled_scan_from_a_folder_with_a_percent_runs_under_busybox_cron(
    tmp_path, machine
):
    """The real `jmo`, run from the line as BusyBox cron hands it to the
    shell: as it is written, with no reading of `%` or backslashes.

    The project folder is `100% coverage`, and its jmo.yml names jmo-native.
    The schedule's repositories are in another folder with a space and a `%`,
    which the line names too (#1868).
    """
    project = tmp_path / "100% coverage"
    project.mkdir()
    (project / "jmo.yml").write_bytes(b"tools:\n  - jmo-native\n")
    repos = tmp_path / "all 100% repos"
    (repos / "app").mkdir(parents=True)
    (repos / "app" / "index.js").write_bytes(b"console.log('hello')\n")
    launcher = _launcher(tmp_path / "bin" / "jmo")
    machine.create([str(launcher)], project, repos=repos)
    installed = machine.install([str(launcher)], project)
    assert installed.returncode == 0, installed.stderr
    assert "\\%" in machine.line(busybox=True)

    ran = machine.run_as_cron(timeout=300, busybox=True)

    assert ran.returncode == 0, ran.stderr[-3000:]
    (results,) = (machine.home / "jmo-results").iterdir()
    assert scanner_states(results)["jmo-native"] == "ran"
    with sqlite3.connect(machine.home / ".jmo" / "history.db") as db:
        (stored,) = db.execute("SELECT COUNT(*) FROM scans").fetchone()
    assert stored == 1
