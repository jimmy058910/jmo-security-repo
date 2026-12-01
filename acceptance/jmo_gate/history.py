"""Read JMo's history database, without changing it."""

from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path
from typing import Any


def query(database: Path, sql: str) -> list[tuple[Any, ...]]:
    """The rows. A database that is not there or not as expected is JMo's
    problem, so it is the kind of error that `RowRecord.reading` reports."""
    try:
        with contextlib.closing(
            sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)
        ) as db:
            return db.execute(sql).fetchall()
    except sqlite3.Error as exc:
        raise ValueError(type(exc).__name__) from exc
