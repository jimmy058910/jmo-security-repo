"""Regression tests for atomic report writes (#1910)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from scripts.core.reporters import (
    basic_reporter,
    csv_reporter,
    sarif_reporter,
    yaml_reporter,
)
from scripts.core.reporters.atomic_write import atomic_write_text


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
    monkeypatch.setattr("scripts.core.reporters.atomic_write.os.replace", _boom)
    with pytest.raises(OSError, match="disk full"):
        atomic_write_text(target, "partial new report")
    assert target.read_text(encoding="utf-8") == "old good report"
    assert [p.name for p in target.parent.iterdir()] == ["findings.json"]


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
    monkeypatch.setattr("scripts.core.reporters.atomic_write.os.replace", _boom)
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
        if re.search(r"\.write_text\s*\(", source) or re.search(
            r"open\([^)]*[\"']w", source
        ):
            offenders.append(path.name)
    assert offenders == []
