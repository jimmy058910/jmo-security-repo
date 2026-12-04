"""`--encrypt-findings` is refused, exit 2, before the scan when it cannot encrypt.

The findings are encrypted when the report phase stores them in the history
database, after every tool has run. That needs `JMO_ENCRYPTION_KEY` and the
`cryptography` package. Without either, `jmo scan` and `jmo ci` used to run the
whole scan, write its results, fail the history write with an ERROR, and exit 0:
a run that asked for encrypted history got none, and its exit code said it had
worked. They now stop before anything is scanned or written, with an error that
names what is missing.
"""

from __future__ import annotations

import sys
import types
from pathlib import Path

import pytest

from scripts.cli import jmo

KEY = "a-secret-key-for-these-tests"


class _Started(Exception):
    """Raised where the scan would begin to discover its targets."""


@pytest.fixture
def scan(tmp_path: Path, monkeypatch):
    """Run `cmd_scan` or `cmd_ci`, recording whether the scan began.

    The scan is stopped where it would discover its targets, so a control that
    passes the check runs no scanner. `Path.home` is moved because the first-run
    check reads `~/.jmo/config.yml`.
    """
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    started: list[object] = []

    def orchestrator(config):
        started.append(config)
        raise _Started

    monkeypatch.setattr(jmo, "ScanOrchestrator", orchestrator)
    reports: list[object] = []
    monkeypatch.setattr(jmo, "_cmd_report_impl", lambda a, _log: reports.append(a) or 0)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_bytes(b"eval(input())\n")

    def run(command: str = "scan", **overrides) -> int:
        base = {
            "cmd": command,
            "repo": str(repo),
            "repos_dir": None,
            "targets": None,
            "tsv": None,
            "dest": None,
            "results_dir": str(tmp_path / "results"),
            "config": str(tmp_path / "jmo.yml"),
            "tools": ["opengrep"],
            "skip_tools": [],
            "timeout": None,
            "threads": None,
            "allow_missing_tools": False,
            "log_level": "INFO",
            "human_logs": False,
            "store_history": True,
            "history_db": str(tmp_path / "history.db"),
            "no_resume": True,
            "encrypt_findings": True,
        }
        base.update(overrides)
        args = types.SimpleNamespace(**base)
        return jmo.cmd_ci(args) if command == "ci" else jmo.cmd_scan(args)

    run.started = started  # type: ignore[attr-defined]
    run.reports = reports  # type: ignore[attr-defined]
    return run


def _no_package(monkeypatch) -> None:
    # `None` in sys.modules makes the import raise ImportError, as it does
    # where the package is not installed. It is the module the store imports.
    monkeypatch.setitem(sys.modules, "cryptography.fernet", None)


def _refused_before_the_scan(scan, tmp_path: Path, rc: int) -> None:
    assert rc == 2
    assert scan.started == [], "the scan began although it could not encrypt"
    assert scan.reports == [], "jmo ci ran its report after the refusal"
    assert not (tmp_path / "results").exists(), "results were written"
    assert not (tmp_path / "history.db").exists(), "the database was made"


@pytest.mark.parametrize("command", ["scan", "ci"])
def test_no_key_stops_the_scan_before_it_starts(
    scan, tmp_path, monkeypatch, capsys, command
):
    monkeypatch.delenv("JMO_ENCRYPTION_KEY", raising=False)

    rc = scan(command)

    _refused_before_the_scan(scan, tmp_path, rc)
    err = capsys.readouterr().err
    assert "JMO_ENCRYPTION_KEY" in err
    assert "cryptography" not in err, "it named a package that is installed"


@pytest.mark.parametrize("command", ["scan", "ci"])
def test_an_empty_key_is_no_key(scan, tmp_path, monkeypatch, capsys, command):
    """The store treats an empty value as unset, so this must too."""
    monkeypatch.setenv("JMO_ENCRYPTION_KEY", "")

    rc = scan(command)

    _refused_before_the_scan(scan, tmp_path, rc)
    assert "JMO_ENCRYPTION_KEY" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["scan", "ci"])
def test_no_cryptography_stops_the_scan_before_it_starts(
    scan, tmp_path, monkeypatch, capsys, command
):
    monkeypatch.setenv("JMO_ENCRYPTION_KEY", KEY)
    _no_package(monkeypatch)

    rc = scan(command)

    _refused_before_the_scan(scan, tmp_path, rc)
    err = capsys.readouterr().err
    assert "cryptography" in err
    assert "JMO_ENCRYPTION_KEY" not in err, "it named a key that is set"


def test_with_neither_both_are_named(scan, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("JMO_ENCRYPTION_KEY", raising=False)
    _no_package(monkeypatch)

    rc = scan()

    _refused_before_the_scan(scan, tmp_path, rc)
    err = capsys.readouterr().err
    assert "JMO_ENCRYPTION_KEY" in err and "cryptography" in err


@pytest.mark.parametrize("command", ["scan", "ci"])
def test_with_the_key_and_the_package_the_scan_starts(scan, monkeypatch, command):
    """The control: refusing the flag outright would pass every test above."""
    pytest.importorskip("cryptography.fernet")
    monkeypatch.setenv("JMO_ENCRYPTION_KEY", KEY)

    with pytest.raises(_Started):
        scan(command)

    assert len(scan.started) == 1


def test_without_the_flag_nothing_is_required(scan, monkeypatch):
    """A scan that does not ask for encryption needs neither."""
    monkeypatch.delenv("JMO_ENCRYPTION_KEY", raising=False)
    _no_package(monkeypatch)

    with pytest.raises(_Started):
        scan(encrypt_findings=False)

    assert len(scan.started) == 1
