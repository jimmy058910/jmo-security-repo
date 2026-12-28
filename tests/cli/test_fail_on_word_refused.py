"""A severity threshold that is not a severity stops the command (exit 2).

`jmo ci --fail-on HIHG`, and `fail_on: HIHG` in jmo.yml, exited 0 on a repository
with HIGH findings: one warning after the whole scan said that the gate was off.
The commands run as a user runs them, in a child process. The folder is one that
each of them would accept, so that nothing else can make them exit 2.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

from scripts.cli import jmo
from scripts.core.common_finding import SEVERITY_ORDER

SAMPLE = Path(__file__).resolve().parents[1] / "fixtures" / "samples" / "native"
SCAN = ("--repo", "app", "--tools", "jmo-native", "--no-install")
COMMANDS = {"report": ("results",), "ci": SCAN, "scan": SCAN}


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """A report downloads the CISA KEV catalogue. A proxy on a closed port makes
    that fail at once, so a command that is not refused needs no network."""
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def run(jmo_runner, tmp_path):
    """Run `jmo <command>`; return its exit code, the lines of stderr that hold
    the wrong word, and whether the folder's files are as they were."""
    shutil.copytree(SAMPLE, tmp_path / "app")
    (tmp_path / "results" / "individual-repos" / "app").mkdir(parents=True)

    def files() -> dict[Path, bytes | None]:
        return {
            path: path.read_bytes() if path.is_file() else None
            for path in tmp_path.rglob("*")
        }

    def _run(command: str, *flags: str, config: str = "") -> tuple[int, list, bool]:
        (tmp_path / "jmo.yml").write_bytes(config.encode())
        before = files()
        done = jmo_runner([command, *COMMANDS[command], *flags])
        named = [line for line in done.stderr.splitlines() if "HIHG" in line]
        return done.returncode, named, files() == before

    return _run


@pytest.mark.parametrize(
    ("command", "flag"),
    [("report", "--fail-on"), ("report", "--fail"), ("ci", "--fail-on")],
)
def test_a_wrong_flag_is_refused_before_anything_starts(run, command, flag):
    code, named, unchanged = run(command, flag, "HIHG")

    assert (code, len(named), unchanged) == (2, 1, True), named
    assert "'HIHG' is not a severity" in named[0]
    assert all(severity in named[0] for severity in SEVERITY_ORDER)


@pytest.mark.parametrize(
    ("command", "flags"),
    [
        ("report", ()),
        ("ci", ()),
        ("scan", ()),
        # The flag sets this run's threshold. The file is still wrong for a run
        # without it.
        ("report", ("--fail-on", "HIGH")),
        ("ci", ("--fail-on", "HIGH")),
    ],
)
def test_a_wrong_setting_is_refused_before_anything_starts(run, command, flags):
    code, named, unchanged = run(command, *flags, config="fail_on: HIHG\n")

    assert (code, len(named), unchanged) == (2, 1, True), named
    assert "fail_on in jmo.yml is 'HIHG', which is not a severity" in named[0]
    assert all(severity in named[0] for severity in SEVERITY_ORDER)


def test_an_empty_flag_is_no_threshold(run):
    """The control, and what a pipeline passes whose variable is empty."""
    assert run("report", "--fail-on", "", config="fail_on: ''\n") == (0, [], False)


def _parsed(monkeypatch, command: str, word: str) -> str:
    argv = ["jmo", command, *COMMANDS[command], "--fail-on", word]
    monkeypatch.setattr(sys, "argv", argv)
    return jmo.parse_args().fail_on


@pytest.mark.parametrize("command", ["report", "ci"])
@pytest.mark.parametrize("word", ["Critical", "HIGH", "medium", "Low", "INFO", ""])
def test_a_right_word_is_passed_on_as_it_was_given(monkeypatch, command, word):
    assert _parsed(monkeypatch, command, word) == word


@pytest.mark.parametrize("command", ["report", "ci"])
@pytest.mark.parametrize("word", ["none", "false", "0", " ", "HIGH ", "HIGH,LOW"])
def test_any_other_word_is_a_usage_error(monkeypatch, capsys, command, word):
    with pytest.raises(SystemExit) as exit_:
        _parsed(monkeypatch, command, word)

    assert exit_.value.code == 2
    assert f"{word!r} is not a severity" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["report", "ci"])
def test_the_help_names_the_words(monkeypatch, capsys, command):
    monkeypatch.setattr(sys, "argv", ["jmo", command, "--help"])
    jmo.parse_args()  # Under pytest it returns after the help

    shown = " ".join(capsys.readouterr().out.split())
    assert "CRITICAL, HIGH, MEDIUM, LOW or INFO" in shown
