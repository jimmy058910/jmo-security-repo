"""Regression tests for atomic report writes (#1910)."""

from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.core.reporters import (
    atomic_write,
    basic_reporter,
    csv_reporter,
    sarif_reporter,
    yaml_reporter,
)
from scripts.core.reporters.atomic_write import atomic_write_text

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX permissions, links and pipes"
)


def _stub_os(monkeypatch: pytest.MonkeyPatch, **replaced) -> None:
    """Change ``os`` for the helper alone, not for every thread in the process."""
    names = {name: getattr(os, name) for name in dir(os)}
    monkeypatch.setattr(atomic_write, "os", SimpleNamespace(**{**names, **replaced}))


def _boom(_src, _dst):
    raise OSError("disk full")


def test_atomic_write_replaces_and_creates_parents(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "report.txt"
    atomic_write_text(target, "one")
    assert target.read_text(encoding="utf-8") == "one"
    atomic_write_text(target, "two")
    assert target.read_text(encoding="utf-8") == "two"
    assert [p.name for p in target.parent.iterdir()] == ["report.txt"]


def test_failed_replace_keeps_previous_file_and_removes_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "findings.json"
    target.write_text("old good report", encoding="utf-8")
    _stub_os(monkeypatch, replace=_boom)
    with pytest.raises(OSError, match="disk full"):
        atomic_write_text(target, "partial new report")
    assert target.read_text(encoding="utf-8") == "old good report"
    assert [p.name for p in target.parent.iterdir()] == ["findings.json"]


@posix_only
def test_an_existing_report_keeps_its_permissions(tmp_path: Path) -> None:
    target = tmp_path / "findings.json"
    target.write_text("old", encoding="utf-8")
    target.chmod(0o640)
    atomic_write_text(target, "new")
    assert stat.S_IMODE(target.stat().st_mode) == 0o640


@posix_only
def test_a_new_report_gets_the_permissions_a_plain_write_gives(tmp_path: Path) -> None:
    plain = tmp_path / "plain.json"
    plain.write_text("x", encoding="utf-8")
    target = tmp_path / "findings.json"
    atomic_write_text(target, "x")
    assert target.stat().st_mode == plain.stat().st_mode


@posix_only
def test_a_symlinked_report_stays_a_link_and_its_file_is_updated(
    tmp_path: Path,
) -> None:
    real = tmp_path / "shared" / "findings.json"
    real.parent.mkdir()
    real.write_text("old", encoding="utf-8")
    link = tmp_path / "findings.json"
    link.symlink_to(real)
    atomic_write_text(link, "new")
    assert link.is_symlink()
    assert real.read_text(encoding="utf-8") == "new"


@posix_only
def test_a_pipe_is_written_to_and_not_replaced(tmp_path: Path) -> None:
    """`jmo diff --output /dev/stdout` depends on this."""
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    reader = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK)
    try:
        atomic_write_text(pipe, "report")
        assert os.read(reader, 100) == b"report"
    finally:
        os.close(reader)
    assert stat.S_ISFIFO(pipe.stat().st_mode)
    assert [p.name for p in tmp_path.iterdir()] == ["pipe"]


def test_refused_permissions_close_the_temp_file_and_remove_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Some network mounts refuse chmod. Windows cannot remove an open file."""
    target = tmp_path / "findings.json"
    target.write_text("old", encoding="utf-8")
    handles = []

    def remember(*args, **kwargs):
        handles.append(os.fdopen(*args, **kwargs))
        return handles[-1]

    def refuse(_path, _mode):
        raise PermissionError("chmod refused")

    _stub_os(monkeypatch, fdopen=remember, chmod=refuse)
    with pytest.raises(PermissionError, match="chmod refused"):
        atomic_write_text(target, "new")
    assert [handle.closed for handle in handles] == [True]
    assert target.read_text(encoding="utf-8") == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["findings.json"]


def test_atomic_write_text_preserves_explicit_newlines(tmp_path: Path) -> None:
    target = tmp_path / "report.csv"
    atomic_write_text(target, "a,b\r\n1,2\r\n", newline="")
    assert target.read_bytes() == b"a,b\r\n1,2\r\n"


@pytest.mark.parametrize(
    ("writer", "filename"),
    [
        (lambda p: basic_reporter.write_json([], p), "findings.json"),
        (lambda p: basic_reporter.write_markdown([], p), "SUMMARY.md"),
        (lambda p: yaml_reporter.write_yaml([], p, validate=False), "findings.yaml"),
        (lambda p: csv_reporter.write_csv([], p), "findings.csv"),
        (lambda p: sarif_reporter.write_sarif([], p), "findings.sarif"),
    ],
)
def test_reporters_do_not_truncate_existing_report_on_failed_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, writer, filename: str
) -> None:
    target = tmp_path / filename
    target.write_text("previous report", encoding="utf-8")
    _stub_os(monkeypatch, replace=_boom)
    with pytest.raises(OSError, match="disk full"):
        writer(target)
    assert target.read_text(encoding="utf-8") == "previous report"


def test_no_reporter_writes_reports_in_place() -> None:
    reporters_dir = Path(basic_reporter.__file__).resolve().parent
    offenders = []
    for path in sorted(reporters_dir.glob("*.py")):
        if path.name in {"atomic_write.py", "__init__.py"}:
            continue
        source = path.read_text(encoding="utf-8")
        if re.search(r"\.write_(text|bytes)\s*\(", source) or re.search(
            r"open\([^)]*[\"']w", source
        ):
            offenders.append(path.name)
    assert offenders == []
