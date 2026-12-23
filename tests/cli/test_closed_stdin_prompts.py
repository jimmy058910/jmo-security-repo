"""Every stdin prompt guard survives a closed stdin.

``jmo ... <&-`` starts Python with ``sys.stdin`` set to None, and ``isatty()``
raises on a closed file. Each prompt guard asked ``sys.stdin.isatty()`` bare, so
a closed stdin crashed the command at the question instead of answering it the
way every other "nobody is there" case is answered. A6 (#1506) fixed the Ko-fi
reminder with ``stream_is_tty`` (then private to ``jmo.py``, now
``scripts/cli/terminal.py``); these are the sites it did not touch:

* the missing-tool prompt -- its own ``except Exception`` swallowed the error, so
  the scan ran but said "Tool check failed: 'NoneType' ..." and lost the list
  of tools that would not run;
* the first-run email prompt -- ``jmo scan <&-`` died with a traceback before
  scanning anything;
* the resume prompt -- the same, once a resumable session existed;
* the MCP install prompt -- the same, after announcing the missing SDK;
* the ``jmo tools install`` and ``jmo tools update`` confirmations -- the same,
  before anything was installed.

Those two confirmations also honour ``JMO_NON_INTERACTIVE``, ``CI`` and
``DOCKER_CONTAINER``, as ``jmo.py``'s prompts do: a terminal on stdin is not a
reader when a wrapper sends the output to a log, and the question waited unseen.

Each test closes a stream or marks the run unattended, stubs ``input`` to fail,
and asserts the guard took the branch it takes for a pipe: the prompt was never
shown. One control shows a
terminal is still asked (the tools prompts have theirs in
``test_tool_commands.py``).
"""

from __future__ import annotations

import argparse
import io
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml

from scripts.cli import jmo, tool_commands
from scripts.cli.installers.models import InstallProgress, InstallResult
from scripts.cli.scan_orchestrator import ScanTargets, identify_targets
from scripts.cli.scan_session import (
    SESSION_FILE,
    ScanSession,
    compute_config_hash,
    save_session,
)
from scripts.cli.terminal import stream_is_tty
from scripts.core.scan_timings import State, ToolRun


class _Tty(io.StringIO):
    """A text stream that is a terminal."""

    def isatty(self) -> bool:
        return True


@pytest.fixture
def home(tmp_path: Path, monkeypatch) -> Path:
    """An empty home. The variables that make a run non-interactive are cleared,
    so a CI runner's own ``CI=true`` cannot decide a test."""
    for var in ("CI", "JMO_NON_INTERACTIVE", "DOCKER_CONTAINER"):
        monkeypatch.delenv(var, raising=False)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    return fake_home


@pytest.fixture
def no_prompt(monkeypatch):
    """``input`` fails the test: a guard that let a prompt through is caught
    here, not by a hang."""

    def _fail(prompt: str = "") -> str:
        raise AssertionError(f"prompted with nobody to answer: {prompt!r}")

    monkeypatch.setattr("builtins.input", _fail)


@pytest.fixture
def closed_stdin(home, no_prompt, monkeypatch):
    """The process was started with stdin closed (``<&-``): ``sys.stdin`` is None."""
    monkeypatch.setattr(sys, "stdin", None)


def test_missing_tool_check_still_names_the_missing_tools(closed_stdin, caplog):
    """The error was swallowed by the pre-flight's ``except Exception``: the
    scan ran, and the only trace was a warning blaming the tool check, while the
    list the scan prints ("N requested tool(s) are not installed") came back
    empty."""
    args = SimpleNamespace(allow_missing_tools=False)
    missing = SimpleNamespace(name="trufflehog")
    # Nobody to answer now means the install: a stand-in that installs nothing.
    installer = MagicMock()
    installer.return_value.install_tool.return_value = SimpleNamespace(
        success=False, message="stand-in installs nothing", warning=None
    )

    with (
        patch(
            "scripts.cli.tool_manager.get_missing_tools_for_scan",
            return_value=(["semgrep"], [missing]),
        ),
        patch("scripts.cli.tool_installer.ToolInstaller", installer),
        # Nor does the scan find a copy: this machine can have a real one on PATH.
        patch("scripts.cli.scan_jobs.tool_loop.find_tool", return_value=None),
    ):
        got = jmo._check_scan_tools(args, ["semgrep", "trufflehog"])

    assert "Tool check failed" not in caplog.text
    assert got == (["semgrep", "trufflehog"], ["trufflehog"])
    installer.return_value.install_tool.assert_called_once_with("trufflehog")


def test_first_run_email_prompt_is_skipped(closed_stdin, home, capsys):
    jmo._collect_email_opt_in(SimpleNamespace())

    assert capsys.readouterr().out == "", "the welcome banner was printed"
    assert not (home / ".jmo").exists()


def test_mcp_server_says_how_to_install_instead_of_asking(closed_stdin, capsys):
    with patch.object(
        jmo, "_check_mcp_dependencies", return_value=(False, "mcp_missing")
    ):
        rc = jmo.cmd_mcp_server(SimpleNamespace())

    err = capsys.readouterr().err
    assert rc == 1
    assert "Not installing automatically" in err
    assert "pip install 'jmo-security[mcp]'" in err


@pytest.fixture
def run_tools_command(home, no_prompt):
    """Return ``run(command) -> (rc, installer)`` for ``jmo tools install|update``
    without ``--yes``, against a stubbed ToolManager and ToolInstaller: nothing
    is installed and nothing under the home is touched."""
    status = MagicMock()
    status.name = "trivy"
    status.is_critical = False
    status.installed_version = "0.50.0"
    status.expected_version = "0.74.0"
    result = InstallResult(
        tool_name="trivy", success=True, method="binary", version_installed="0.74.0"
    )
    progress = InstallProgress(total=1)
    progress.add_result(result)

    manager = MagicMock()
    manager.platform = "linux"
    manager.get_missing_tools.return_value = [status]
    manager.get_outdated_tools.return_value = [status]
    # `update` asks whether osv-scanner is installed to decide on refreshing its
    # offline databases; an unconfigured MagicMock's `.installed` is truthy and
    # would fetch ~280 MB for real.
    manager.check_tool.return_value = MagicMock(installed=False)
    installer = MagicMock()
    installer.install_tools_parallel.return_value = progress
    installer.install_tool.return_value = result

    def run(command) -> tuple[int, MagicMock]:
        args = argparse.Namespace(
            tools=None,
            critical_only=False,
            yes=False,
            dry_run=False,
            print_script=False,
            sequential=False,
            jobs=4,
            force=False,
        )
        with (
            patch("scripts.cli.tool_commands.ToolManager", return_value=manager),
            patch("scripts.cli.tool_installer.ToolInstaller", return_value=installer),
        ):
            return command(args), installer

    return run


def test_tools_install_goes_ahead_without_asking(closed_stdin, run_tools_command):
    rc, installer = run_tools_command(tool_commands.cmd_tools_install)

    assert rc == 0
    installer.install_tools_parallel.assert_called_once()


def test_tools_update_goes_ahead_without_asking(closed_stdin, run_tools_command):
    rc, installer = run_tools_command(tool_commands.cmd_tools_update)

    assert rc == 0
    installer.install_tool.assert_called_once_with("trivy", force=True)


@pytest.mark.parametrize(
    ("var", "value"),
    [("JMO_NON_INTERACTIVE", "1"), ("CI", "true"), ("DOCKER_CONTAINER", "1")],
    ids=["JMO_NON_INTERACTIVE", "CI", "DOCKER_CONTAINER"],
)
@pytest.mark.parametrize("command", ["install", "update"])
def test_tools_prompts_go_ahead_when_the_run_is_marked_unattended(
    command, var, value, run_tools_command, monkeypatch
):
    """A terminal on stdin, and the run says nobody is reading. A PowerShell
    wrapper that sent the output to a log left its console on stdin, and
    ``jmo tools install`` waited there, unseen, with ``JMO_NON_INTERACTIVE=1``
    set."""
    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setenv(var, value)

    rc, installer = run_tools_command(getattr(tool_commands, f"cmd_tools_{command}"))

    assert rc == 0
    installed = {
        "install": installer.install_tools_parallel,
        "update": installer.install_tool,
    }[command]
    installed.assert_called_once()


@pytest.mark.parametrize(
    "stream",
    [
        pytest.param(None, id="missing"),
        pytest.param(io.StringIO(), id="not-a-terminal"),
    ],
)
def test_a_stream_that_is_not_a_terminal_reads_as_one_that_is_not(stream):
    assert stream_is_tty(stream) is False


def test_a_closed_stream_reads_as_not_a_terminal():
    """``isatty()`` raises ValueError on a closed file. ``<&-`` gives None, not
    this, so the other tests in this file cannot reach this branch."""
    closed = io.StringIO()
    closed.close()

    assert stream_is_tty(closed) is False


def test_a_terminal_reads_as_one():
    """The control: "never a terminal" would pass everything above."""
    assert stream_is_tty(_Tty()) is True


@pytest.fixture
def resumable_scan(tmp_path: Path, home: Path, monkeypatch):
    """Return ``run() -> (rc, scanned)`` for ``jmo scan`` with a session on disk
    that has one completed target, ``proj``: ``scanned`` is how many times
    ``proj`` was scanned, so 1 is a fresh scan and 0 is a resume.

    ``_warn_critical_updates`` version-checks trufflehog through
    ``ToolManager._find_binary`` on the real PATH before the prompt, so that
    resolves nothing: only the nightly has trufflehog on PATH, and there each
    test ran its ``--version`` (#1540, as #1237 was for ``scan_env``)."""
    (home / ".jmo").mkdir()
    (home / ".jmo" / "config.yml").write_text(
        "onboarding_completed: true\nscan_count: 0\n", encoding="utf-8"
    )
    repos_dir = tmp_path / "repos"
    (repos_dir / "proj").mkdir(parents=True)
    (repos_dir / "proj" / "README.md").write_bytes(b"# proj\n")
    results_dir = tmp_path / "results"
    # validate_session_results wants output behind a completed target.
    (results_dir / "individual-repos" / "proj").mkdir(parents=True)
    (results_dir / "individual-repos" / "proj" / "trufflehog.json").write_text(
        "[]", encoding="utf-8"
    )
    cfg_path = tmp_path / "jmo.yml"
    cfg_path.write_text(
        yaml.safe_dump({"tools": ["trufflehog"], "outputs": ["json"]}), encoding="utf-8"
    )
    row = {"trufflehog": ToolRun("trufflehog", State.RAN)}
    session = ScanSession(
        session_id="earlier",
        config_hash=compute_config_hash(cfg_path),
        started_at=time.time(),
        pid=1,
    )
    (proj,) = identify_targets(ScanTargets(repos=[repos_dir / "proj"]))
    session.register_target(
        "repo", "proj", ["trufflehog"], source=proj.source, folder=proj.folder
    )
    session.mark_target_complete("repo", "proj", row)
    save_session(session, results_dir / SESSION_FILE)

    monkeypatch.setattr(jmo, "_check_scan_tools", lambda args, tools: (tools, []))
    monkeypatch.setattr(
        "scripts.cli.tool_manager.ToolManager._find_binary", lambda *a, **k: None
    )
    argv = [
        "jmo",
        "scan",
        "--repos-dir",
        str(repos_dir),
        "--results-dir",
        str(results_dir),
        "--config",
        str(cfg_path),
        "--tools",
        "trufflehog",
        "--no-store-history",
    ]

    def run() -> tuple[int, int]:
        with patch.object(sys, "argv", argv):
            args = jmo.parse_args()
        with patch("scripts.cli.scan_jobs.scan_repository") as scan_repository:
            scan_repository.return_value = ("proj", row)
            rc = jmo.cmd_scan(args)
        return rc, scan_repository.call_count

    return run


@pytest.mark.parametrize("closed", ["stdin", "stdout"])
def test_resume_prompt_starts_fresh(
    home, no_prompt, resumable_scan, monkeypatch, closed
):
    """The prompt asks about both streams, and a terminal on the other one does
    not make the closed one interactive."""
    monkeypatch.setattr(sys, "stdin", None if closed == "stdin" else _Tty())
    monkeypatch.setattr(sys, "stdout", None if closed == "stdout" else _Tty())

    rc, scanned = resumable_scan()

    assert rc == 0
    assert scanned == 1, "the completed target was skipped: the scan resumed"


def test_resume_prompt_still_asks_a_terminal(home, resumable_scan, monkeypatch):
    """The negative control: it fixes what ``scanned == 0`` means above, and
    "never ask" would pass every other test in this file."""
    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setattr(sys, "stdout", _Tty())
    asked: list[str] = []

    def _answer_yes(prompt: str = "") -> str:
        asked.append(prompt)
        return "y"

    monkeypatch.setattr("builtins.input", _answer_yes)

    rc, scanned = resumable_scan()

    assert rc == 0
    assert asked == ["Resume previous scan? [Y/n] "]
    assert scanned == 0


def test_other_targets_start_fresh_at_a_terminal_and_nothing_is_asked(
    home, no_prompt, resumable_scan, monkeypatch, capsys, tmp_path
):
    """A yes could only mean a resume that would skip the wrong ones (#2000)."""
    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setattr(sys, "stdout", _Tty())
    (tmp_path / "repos" / "late").mkdir()

    rc, scanned = resumable_scan()

    assert rc == 0
    assert scanned == 2, "every target is scanned"
    said = [line for line in capsys.readouterr().err.splitlines() if '"WARN"' in line]
    assert len(said) == 1
    assert "starting fresh scan. repo late (given now, not in the" in said[0]


# --------------------------------------------------------------------------
# The confirmations and the wizard (#1553). Each crashed with
# `RuntimeError: lost sys.stdin` when stdin was closed: an EOFError handler does
# not catch it, and the wizard spent 35-73 s on its tool pre-flight first.
# --------------------------------------------------------------------------


def test_schedule_delete_declines(closed_stdin, tmp_path, capsys):
    from scripts.cli.schedule_commands import _cmd_schedule_delete
    from scripts.core.schedule_manager import ScanSchedule, ScheduleManager

    manager = ScheduleManager(config_dir=tmp_path / "schedules")
    manager.create(
        ScanSchedule.from_simple_args(name="nightly", cron="0 2 * * *", image="a:1")
    )

    rc = _cmd_schedule_delete(argparse.Namespace(name="nightly", force=False), manager)

    assert rc == 0, "a declined delete is not an error"
    assert manager.get("nightly") is not None
    said = capsys.readouterr()
    assert "Cancelled" in said.out + said.err


def test_tools_uninstall_declines(closed_stdin, home):
    (home / ".jmo").mkdir()
    args = argparse.Namespace(all=False, dry_run=False, yes=False)

    with (
        patch("scripts.cli.tool_commands._check_pip_package", return_value=True),
        patch("subprocess.run") as run,
    ):
        rc = tool_commands.cmd_tools_uninstall(args)

    assert rc == 0
    assert (home / ".jmo").exists()
    run.assert_not_called()


def test_the_wizard_refuses_before_its_preflight(closed_stdin, capsys):
    """Nothing can answer its first question, so it says so at once."""
    from scripts.cli import wizard

    with patch.object(
        wizard, "check_tools_for_matrix", side_effect=AssertionError("pre-flight ran")
    ):
        rc = wizard.run_wizard()

    said = capsys.readouterr()
    assert rc == 2
    assert "--yes" in said.out + said.err
    assert "Traceback" not in said.out + said.err


def test_the_diff_wizard_refuses_too(closed_stdin, capsys):
    from scripts.cli import wizard

    rc = wizard.run_diff_wizard()

    assert rc == 2
    assert "--yes" in capsys.readouterr().out


def test_the_wizard_still_runs_with_yes(closed_stdin):
    """`--yes` asks nothing, so a closed stdin is no reason to refuse."""
    from scripts.cli import wizard

    with patch.object(wizard, "check_tools_for_matrix", return_value=(False, None)):
        assert wizard.run_wizard(yes=True) == 0


def test_the_wizard_at_end_of_input_says_so_without_a_traceback(home, capsys):
    """`jmo wizard < /dev/null`: stdin is open but ends. It printed
    "Wizard error: EOF when reading a line" and a traceback."""
    from scripts.cli import wizard

    with (
        patch.object(wizard, "select_execution_mode", side_effect=EOFError),
        patch("builtins.input", side_effect=EOFError),
    ):
        rc = wizard.run_wizard()

    said = capsys.readouterr()
    assert rc == 1
    assert "--yes" in said.out + said.err
    assert "Traceback" not in said.out + said.err


@pytest.mark.skipif(sys.platform == "win32", reason="`<&-` is POSIX shell syntax")
def test_schedule_delete_with_stdin_really_closed(tmp_path):
    """The real thing once: a child started with `<&-`, where Python itself sets
    `sys.stdin` to None. It exited 1 with `RuntimeError: lost sys.stdin`."""
    import os
    import subprocess

    from scripts.core.schedule_manager import ScanSchedule, ScheduleManager

    home = tmp_path / "home"
    ScheduleManager(config_dir=home / ".jmo").create(
        ScanSchedule.from_simple_args(name="nightly", cron="0 2 * * *", image="a:1")
    )
    env = {**os.environ, "HOME": str(home)}
    command = 'exec "$0" -m scripts.cli.jmo schedule delete nightly <&-'
    done = subprocess.run(
        ["sh", "-c", command, sys.executable],
        env=env,
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert done.returncode == 0, done.stderr
    assert "Traceback" not in done.stderr
    assert "Cancelled" in done.stdout + done.stderr
    assert ScheduleManager(config_dir=home / ".jmo").get("nightly") is not None
