"""The guards in tests/conftest.py read real files, whatever a test has patched.

Each guard looks at its file again before `monkeypatch` is undone. One that
asked `Path.exists` was told what a test had made it say, and failed that test
for a write that never happened. That showed only where the real file exists,
so never on CI.
"""

from __future__ import annotations

import builtins
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from tests import conftest


def _refuse(*args: object, **kwargs: object) -> None:
    raise AssertionError("a guard used a function that a test had patched")


@contextmanager
def _patched_file_system() -> Iterator[None]:
    """Every way to look at a file that a test might replace. Undone before
    the asserts, since pytest needs the real ones to report a failure."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Path, "exists", lambda self, **kwargs: False)
        patch.setattr(Path, "stat", _refuse)
        patch.setattr(Path, "read_bytes", _refuse)
        patch.setattr(os, "stat", _refuse)
        patch.setattr(builtins, "open", _refuse)
        yield


def test_the_config_guard_reads_the_real_file(tmp_path: Path) -> None:
    config = tmp_path / "config.yml"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(conftest, "_REAL_JMO_CONFIG", config)
        absent = conftest._read_jmo_config_bytes()
        config.write_bytes(b"scan_count: 1\n")
        with _patched_file_system():
            present = conftest._read_jmo_config_bytes()

    assert absent is None
    assert present == b"scan_count: 1\n"


def test_the_history_guard_reads_the_real_files(tmp_path: Path) -> None:
    db = tmp_path / "history.db"
    absent = conftest._history_db_probe(db)
    db.write_bytes(b"main")
    (tmp_path / "history.db-wal").write_bytes(b"sidecar")
    with _patched_file_system():
        present = conftest._history_db_probe(db)

    assert absent is None
    assert present is not None
    assert (present[0], present[2]) == (len(b"main"), len(b"sidecar"))
