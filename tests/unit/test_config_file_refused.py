"""A config file JMo cannot use must not turn the policy gate off (#1774).

`jmo report --config absent.yml` used the defaults, in which no policy is
enforced, and exited 0 on a policy that failed. So did a `jmo.yml` that holds
a list, that is a link to nothing, or that cannot be read, and `--config ''`.
`jmo report`, `jmo scan` and `jmo ci` now exit 2 before they load the file, and
the error names it. A `jmo.yml` that is not there, or is empty, still means the
defaults when `--config` did not name it.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.cli import jmo
from scripts.cli.report_orchestrator import config_file_refused
from scripts.core import config
from scripts.core.config import config_file_problem, load_config
from tests.conftest import needs_permissions, path_mode, unix_only

ENFORCED = "policy:\n  fail_on_violation: true\n"
LIST = "- policy\n- fail_on_violation\n"


# --------------------------------------------------------------------------
# config_file_problem
# --------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["", None])
def test_no_path_that_was_not_named_is_the_defaults(path):
    """A namespace built by hand, with no config: the defaults, as before."""
    assert config_file_problem(path, named=False) is None


@unix_only
@pytest.mark.parametrize("named", [True, False])
def test_a_link_to_nothing_is_named_without_its_target(named, tmp_path):
    """The target is not shown: the repository holding the link chooses it."""
    path = tmp_path / "jmo.yml"
    path.symlink_to(tmp_path / "secret-target.yml")

    problem = config_file_problem(str(path), named)

    assert problem is not None
    assert str(path) in problem
    assert "secret-target" not in problem


@needs_permissions
def test_a_folder_jmo_cannot_search_hides_only_an_unnamed_file(tmp_path):
    """Named, the file is refused. Not named, it is the defaults, as before."""
    folder = tmp_path / "locked"
    folder.mkdir()
    path = folder / "settings.yml"
    path.write_bytes(ENFORCED.encode())

    with path_mode(folder, 0):
        named = config_file_problem(str(path), named=True)
        unnamed = config_file_problem(str(path), named=False)

    assert named is not None
    assert str(path) in named
    assert unnamed is None


@pytest.fixture
def opened(monkeypatch):
    """Every path opened through `os.open` while the test runs. Other threads
    may open files too, so a test asks about its own path only."""
    paths: list[str] = []
    real = os.open

    def spy(path, *args, **kwargs):
        paths.append(str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(config.os, "open", spy)
    return paths


def test_a_folder_is_not_opened(tmp_path, opened):
    assert config_file_problem(str(tmp_path), named=True) is None
    assert str(tmp_path) not in opened


@unix_only
def test_a_pipe_is_not_opened(tmp_path, opened):
    """Opened, a pipe with no writer would hold the command up."""
    path = tmp_path / "jmo.yml"
    os.mkfifo(path)

    assert config_file_problem(str(path), named=True) is None
    assert str(path) not in opened


def test_a_regular_file_is_opened_to_check_it(tmp_path, opened):
    """The control for the two above: the spy sees an open."""
    path = tmp_path / "jmo.yml"
    path.write_bytes(ENFORCED.encode())

    assert config_file_problem(str(path), named=True) is None
    assert str(path) in opened


# --------------------------------------------------------------------------
# --config: whether it was given
# --------------------------------------------------------------------------


@pytest.mark.parametrize("command", ["report", "scan", "ci"])
@pytest.mark.parametrize(
    ("option", "value"),
    [
        (["--config", "settings.yml"], "settings.yml"),
        (["--config=settings.yml"], "settings.yml"),
        (["--config", ""], ""),
        (["--config="], ""),
    ],
)
def test_config_given_in_either_form_is_marked(command, option, value, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["jmo", command, *option])

    args = jmo.parse_args()

    assert args.config == value
    assert args.config_named is True


@pytest.mark.parametrize("command", ["report", "scan", "ci"])
def test_the_default_config_is_not_marked(command, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["jmo", command])

    args = jmo.parse_args()

    assert args.config == "jmo.yml"
    assert getattr(args, "config_named", False) is False


# --------------------------------------------------------------------------
# The commands
# --------------------------------------------------------------------------


class Reached(Exception):
    """Raised by whatever a refused command must never get to."""


@pytest.fixture
def run(tmp_path, monkeypatch):
    """Runs `jmo <command> [options]` in a folder of its own."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "repo").mkdir()
    (tmp_path / "results" / "individual-repos" / "repo").mkdir(parents=True)

    def reached(*args, **kwargs):
        raise Reached

    monkeypatch.setattr(jmo, "_check_first_run", reached)
    monkeypatch.setattr("scripts.cli.report_orchestrator.gather_results", reached)

    def command(name: str, *options: str) -> int:
        target = ["results"] if name == "report" else ["--repo", "repo"]
        argv = ["jmo", name, *target, *options, "--human-logs"]
        monkeypatch.setattr(sys, "argv", argv)
        return getattr(jmo, f"cmd_{name}")(jmo.parse_args())

    return command


def refused(run, tmp_path, capsys, command: str, word: str, *options: str) -> None:
    assert run(command, *options) == 2
    assert word in capsys.readouterr().err
    assert not (tmp_path / "results" / "summaries").exists()


COMMANDS = ["report", "scan", "ci"]


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize(
    "option", [["--config", "absent.yml"], ["--config=absent.yml"]]
)
def test_a_named_file_that_is_not_there_stops_the_command(
    command, option, run, tmp_path, capsys
):
    (tmp_path / "jmo.yml").write_bytes(ENFORCED.encode())

    refused(run, tmp_path, capsys, command, "absent.yml", *option)


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("option", [["--config", ""], ["--config="]])
def test_an_empty_config_option_stops_the_command(
    command, option, run, tmp_path, capsys
):
    (tmp_path / "jmo.yml").write_bytes(ENFORCED.encode())

    refused(run, tmp_path, capsys, command, "--config", *option)


@pytest.mark.parametrize("command", COMMANDS)
def test_a_jmo_yml_that_holds_a_list_stops_the_command(command, run, tmp_path, capsys):
    (tmp_path / "jmo.yml").write_bytes(LIST.encode())

    refused(run, tmp_path, capsys, command, "jmo.yml")


@unix_only
@pytest.mark.parametrize("command", COMMANDS)
def test_a_jmo_yml_that_links_to_nothing_stops_the_command(
    command, run, tmp_path, capsys
):
    (tmp_path / "jmo.yml").symlink_to("gone.yml")

    refused(run, tmp_path, capsys, command, "jmo.yml")


@needs_permissions
@pytest.mark.parametrize("command", COMMANDS)
def test_a_jmo_yml_jmo_cannot_read_stops_the_command(command, run, tmp_path, capsys):
    """Unnamed too, for scan and ci (decided 2026-12-03). Before, scan and
    report raised PermissionError where they loaded it."""
    path = tmp_path / "jmo.yml"
    path.write_bytes(ENFORCED.encode())

    with path_mode(path, 0):
        refused(run, tmp_path, capsys, command, "jmo.yml")


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize(
    ("text", "options"),
    [
        (None, []),  # no jmo.yml: the defaults
        ("", []),  # an empty one: the defaults
        (ENFORCED, []),
        (ENFORCED, ["--config", "jmo.yml"]),
        (ENFORCED, ["--config=jmo.yml"]),
    ],
)
def test_a_config_jmo_can_use_does_not_stop_the_command(
    command, text, options, run, tmp_path
):
    """The controls: without them, the refusals above could come from anything."""
    if text is not None:
        (tmp_path / "jmo.yml").write_bytes(text.encode())

    with pytest.raises(Reached):
        run(command, *options)


def test_arguments_built_by_hand_with_a_missing_config_are_as_before(
    tmp_path, monkeypatch
):
    """A caller that builds its own namespace never typed --config, so its
    missing file is the defaults, as it was."""
    monkeypatch.chdir(tmp_path)
    logged: list[str] = []
    args = SimpleNamespace(config="missing.yml")

    assert config_file_refused(args, lambda a, level, msg: logged.append(msg)) is False
    assert logged == []
    assert vars(args) == {"config": "missing.yml"}  # read, never written


# --------------------------------------------------------------------------
# What the refusal leans on
# --------------------------------------------------------------------------


@needs_permissions
def test_log_does_not_raise_on_a_config_it_cannot_read(tmp_path, capsys):
    """`_log` reloads the config for its log level. On an unreadable one it
    raised PermissionError, so the refusal could not be said."""
    path = tmp_path / "jmo.yml"
    path.write_bytes(ENFORCED.encode())
    args = SimpleNamespace(config=str(path), log_level=None, human_logs=True)

    with path_mode(path, 0):
        jmo._log(args, "ERROR", "said")

    assert "said" in capsys.readouterr().err


def test_a_list_is_still_the_defaults_with_its_warning_and_one_refusal(
    tmp_path, caplog
):
    """Every other command that loads it sees what it saw before; only
    `settings_refused` reads `invalid`."""
    path = tmp_path / "jmo.yml"
    path.write_bytes(LIST.encode())

    with caplog.at_level(logging.WARNING, logger="scripts.core.config"):
        cfg = load_config(str(path))

    assert "top-level mapping" in caplog.text
    (problem,) = cfg.invalid
    assert str(path) in problem
    cfg.invalid = []
    assert cfg == config.Config()


# --------------------------------------------------------------------------
# The Makefile's report targets
# --------------------------------------------------------------------------

MAKEFILE = Path(__file__).resolve().parents[2] / "Makefile"
# Records its arguments, one a line, in place of the `python3` a recipe runs.
FAKE_PYTHON = '#!/bin/sh\nprintf "%s\\n" "$@" > "$FAKE_PYTHON_LOG"\n'


@pytest.mark.skipif(sys.platform == "win32", reason="runs the Makefile under sh")
@pytest.mark.parametrize("target", ["report", "profile", "capture-screenshot"])
@pytest.mark.parametrize("value", [None, "my settings.yml"])
def test_a_make_target_names_a_config_only_when_config_is_set(target, value, tmp_path):
    """These recipes passed `--config jmo.yml` themselves, which `jmo` now takes
    as a file the user named, so with no jmo.yml they exited 2. Unset, CONFIG
    gives no `--config`; set, its value is passed whole."""
    if shutil.which("make") is None:
        pytest.skip("make is not installed")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").write_text(FAKE_PYTHON, encoding="utf-8")
    (bin_dir / "python3").chmod(0o755)
    log = tmp_path / "argv.log"
    # Nothing from an outer make or shell may set CONFIG for this one.
    outer = ("CONFIG", "MAKEFLAGS", "MFLAGS", "MAKELEVEL")
    env = {k: v for k, v in os.environ.items() if k not in outer}
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["FAKE_PYTHON_LOG"] = str(log)
    argv = ["make", "-s", "-f", str(MAKEFILE), target, "RESULTS_DIR=results"]
    if value is not None:
        argv.append(f"CONFIG={value}")

    # capture-screenshot then fails at its capture step, which needs a browser.
    subprocess.run(argv, cwd=tmp_path, env=env, capture_output=True, timeout=60)

    args = log.read_text(encoding="utf-8").splitlines()
    assert args[:3] == ["scripts/cli/jmo.py", "report", "results"]
    if value is None:
        assert "--config" not in args
    else:
        assert args[args.index("--config") + 1] == value
