"""The history maintenance functions close the database they opened.

Windows cannot delete a file that is still open. `jmo history repair` deletes the
old database, so after an optimize, a migrate or a verify in the same process it
failed with "WinError 32" whenever Python had not yet collected the connection
they left open. Which runs failed depended on when that happened.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from scripts.core import history_db, history_integrity, history_migrations


def _is_open(conn: sqlite3.Connection) -> bool:
    try:
        conn.total_changes  # noqa: B018 - raises on a closed connection
    except sqlite3.ProgrammingError:
        return False
    return True


@pytest.fixture
def opened(monkeypatch: pytest.MonkeyPatch) -> list[sqlite3.Connection]:
    """Every connection opened from here on, kept alive so none is collected."""
    connections: list[sqlite3.Connection] = []
    real = history_db.get_connection

    def remember(*args, **kwargs):
        connections.append(real(*args, **kwargs))
        return connections[-1]

    for module in (history_db, history_integrity, history_migrations):
        monkeypatch.setattr(module, "get_connection", remember)
    return connections


@pytest.mark.parametrize(
    "work",
    [
        history_db.optimize_database,
        history_migrations.run_migrations,
        history_migrations.get_current_version,
        history_integrity.verify_database_integrity,
        history_integrity.recover_database,
    ],
    ids=lambda work: work.__name__,
)
def test_the_database_is_closed_afterwards(
    work, opened: list[sqlite3.Connection], tmp_path: Path
) -> None:
    db = tmp_path / "history.db"
    history_db.init_database(db)
    opened.clear()

    work(db)

    assert opened
    assert [conn for conn in opened if _is_open(conn)] == []


def test_a_repair_that_cannot_read_the_old_database_closes_it(
    opened: list[sqlite3.Connection], tmp_path: Path
) -> None:
    db = tmp_path / "history.db"
    sqlite3.connect(db).close()  # no tables, so the dump fails

    result = history_integrity.recover_database(db)

    assert result["success"] is False
    assert "Data dump failed" in result["errors"][0]
    assert opened
    assert [conn for conn in opened if _is_open(conn)] == []
