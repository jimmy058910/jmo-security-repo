#!/usr/bin/env python3
"""
Database integrity verification and recovery for JMo Security historical storage.

This module provides:
- verify_database_integrity(): Comprehensive integrity checks using PRAGMA commands
- recover_database(): Dump/reimport corrupted databases with backup preservation

Usage:
    from scripts.core.history_integrity import verify_database_integrity, recover_database

    # Verify database integrity
    result = verify_database_integrity(db_path)
    if not result["is_valid"]:
        print(f"Integrity issues: {result['errors']}")

    # Recover corrupted database
    result = recover_database(db_path)
    if result["success"]:
        print(f"Database recovered, backup at {result['backup_path']}")
"""

from __future__ import annotations

import hashlib
import itertools
import json
import logging
import os
import sqlite3
import stat
import string
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import closing
from functools import partial
from pathlib import Path
from shutil import SpecialFileError, copyfileobj
from typing import Any, BinaryIO

from scripts.core.diff_engine import read_stored_scan
from scripts.core.history_db import (
    SEVERITIES,
    _enforce_database_permissions,
    get_connection,
    init_database,
)

# Configure logging
logger = logging.getLogger(__name__)


def verify_database_integrity(db_path: Path) -> dict[str, Any]:
    """
    Verify database integrity using PRAGMA checks.

    Runs comprehensive integrity checks:
    1. PRAGMA integrity_check - Detects corruption in database structure
    2. PRAGMA foreign_key_check - Finds orphaned foreign key references
    3. PRAGMA quick_check - Fast corruption detection

    Args:
        db_path: Path to database file

    Returns:
        Dict with verification results:
        - is_valid: bool (True if all checks pass)
        - errors: List of error messages
        - integrity_check: Result of PRAGMA integrity_check
        - foreign_key_check: Result of PRAGMA foreign_key_check
        - quick_check: Result of PRAGMA quick_check
        - stats: Database statistics (tables, rows, indices)

    Example:
        >>> result = verify_database_integrity(Path(".jmo/history.db"))
        >>> if not result["is_valid"]:
        ...     print(f"Errors: {result['errors']}")
    """
    with closing(get_connection(db_path)) as conn:
        return _verify_integrity(conn, db_path)


def _verify_integrity(conn: sqlite3.Connection, db_path: Path) -> dict[str, Any]:
    """The checks of `verify_database_integrity`, on an open connection."""
    errors: list[str] = []

    logger.info(f"Verifying database integrity: {db_path}")

    # 1. PRAGMA integrity_check (comprehensive corruption detection)
    integrity_check: str | list[str]
    try:
        integrity_result = conn.execute("PRAGMA integrity_check").fetchall()
        # Result is [('ok',)] if clean, otherwise list of error messages
        if len(integrity_result) == 1 and integrity_result[0][0] == "ok":
            integrity_check = "ok"
        else:
            integrity_check = [row[0] for row in integrity_result]
            errors.extend(integrity_check)
            logger.error(f"Integrity check failed: {integrity_check}")
    except (
        Exception
    ) as e:  # Acceptable: PRAGMA may fail on corrupted DB — record as error
        integrity_check = f"error: {e}"
        errors.append(str(e))
        logger.error(f"Integrity check error: {e}")

    # 2. PRAGMA foreign_key_check (orphaned references)
    foreign_key_check: str | list[str]
    try:
        # Enable foreign keys for check
        conn.execute("PRAGMA foreign_keys = ON")
        fk_result = conn.execute("PRAGMA foreign_key_check").fetchall()

        if len(fk_result) == 0:
            foreign_key_check = "ok"
        else:
            # Each row: (table, rowid, referenced_table, fk_index)
            foreign_key_check = [
                f"Table {row[0]} row {row[1]} references missing {row[2]}"
                for row in fk_result
            ]
            errors.extend(foreign_key_check)
            logger.warning(f"Foreign key violations: {foreign_key_check}")
    except (
        Exception
    ) as e:  # Acceptable: foreign key PRAGMA may fail — record as warning
        foreign_key_check = f"error: {e}"
        logger.warning(f"Foreign key check error: {e}")

    # 3. PRAGMA quick_check (fast corruption check)
    quick_check: str | list[str]
    try:
        quick_result = conn.execute("PRAGMA quick_check").fetchall()
        if len(quick_result) == 1 and quick_result[0][0] == "ok":
            quick_check = "ok"
        else:
            quick_check = [row[0] for row in quick_result]
            errors.extend(quick_check)
            logger.error(f"Quick check failed: {quick_check}")
    except (
        Exception
    ) as e:  # Acceptable: PRAGMA may fail on corrupted DB — record as error
        quick_check = f"error: {e}"
        errors.append(str(e))
        logger.error(f"Quick check error: {e}")

    # 4. Collect database statistics
    try:
        stats = {
            "scans_count": conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
            "findings_count": conn.execute("SELECT COUNT(*) FROM findings").fetchone()[
                0
            ],
            "schema_version_count": conn.execute(
                "SELECT COUNT(*) FROM schema_version"
            ).fetchone()[0],
        }

        # Count indices
        indices = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
        ).fetchone()[0]
        stats["indices_count"] = indices

        # Database size
        stats["size_mb"] = db_path.stat().st_size / (1024 * 1024)
    except (
        Exception
    ) as e:  # Acceptable: stats collection is informational — partial results OK
        stats = {"error": str(e)}
        logger.warning(f"Stats collection error: {e}")

    is_valid = len(errors) == 0

    result = {
        "is_valid": is_valid,
        "errors": errors,
        "integrity_check": integrity_check,
        "foreign_key_check": foreign_key_check,
        "quick_check": quick_check,
        "stats": stats,
    }

    if is_valid:
        logger.info("✅ Database integrity verification PASSED")
    else:
        logger.error(f"❌ Database integrity verification FAILED: {len(errors)} errors")

    return result


def _shared_columns(
    conn: sqlite3.Connection,
    table: str,
    columns: list[str],
    rows: list[Any],
) -> tuple[list[str], list[tuple[Any, ...]], list[str]]:
    """The columns of `table` in both schemas, each row cut to them, and the
    old columns left behind."""
    # `table` is a literal at the call sites, never user input.
    current = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    keep = [i for i, name in enumerate(columns) if name in current]
    left = [f"{table}.{name}" for name in columns if name not in current]
    kept_rows = [tuple(row[i] for i in keep) for row in rows]
    return [columns[i] for i in keep], kept_rows, left


# What a repair copies. A table of the old database that is not here is named.
_COPIED_TABLES = (
    "scans",
    "findings",
    "schema_version",
    "scan_tool_runs",
    "scan_metadata",
)

# What the trigger `update_scan_counts_on_insert` adds to, in the scan of a new finding.
_COUNTS = {"total_findings", *(f"{severity.lower()}_count" for severity in SEVERITIES)}

_TO_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def _fold(name: str) -> str:
    """A name as SQLite compares it: without regard to the case of the ASCII letters."""
    return name.translate(_TO_LOWER)


def _leave_out(
    left_out: list[dict[str, Any]],
    table: str,
    reason: str,
    rows: int | None = None,
    scans: Sequence[str] = (),
) -> None:
    """Warn of what is not copied, and keep it for the result of the repair.

    `reason` never quotes a stored value but the id of a recovered scan: a target
    can be a URL with a query string, and SQLite's message on a value it could
    not decode holds that value.
    """
    logger.warning("Repair: %s%s", reason, "" if rows is None else f" ({rows} row(s))")
    left_out.append(
        {"table": table, "reason": reason, "rows": rows, "scans": list(scans)}
    )


# The scans, the findings and the schema versions are repaired as they were before the
# two tables below were copied too. So nothing from here on may end a repair: each function
# that `recover_database` calls has a guard around all that it does, and an error ends that
# step only.


def _read_table(
    conn: sqlite3.Connection, table: str, left_out: list[dict[str, Any]]
) -> tuple[list[str], list[Any]] | None:
    """The columns and rows of a table, none when an older database lacks it, and None
    when it cannot be read whole.

    Whether it is there is asked first: a missing table and a value that cannot
    be decoded are both an `OperationalError`, and only the second is a loss.
    """
    try:
        if not conn.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type = 'table' AND name = ? COLLATE NOCASE",
            (table,),
        ).fetchone():
            return [], []
        # Security: `table` is a literal at the call sites, never user input.
        cursor = conn.execute(f"SELECT * FROM {table}")  # nosec B608
        return [column[0] for column in cursor.description], cursor.fetchall()
    except Exception as exc:  # Acceptable: said, and the scans are still recovered
        _leave_out(
            left_out,
            table,
            f"{table} cannot be read whole ({type(exc).__name__}), so no row of it "
            "is copied",
        )
        return None


def _name_other_tables(
    conn: sqlite3.Connection, left_out: list[dict[str, Any]]
) -> None:
    """Name each table that the repair does not copy, such as `attestations`.
    SQLite's own (`sqlite_stat1`, which ANALYZE leaves) are no loss."""
    try:
        names = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
            )
        ]
        if not all(isinstance(name, str) for name in names):
            _leave_out(
                left_out,
                "sqlite_master",
                "sqlite_master, the list of tables, has a name that cannot be read, so "
                "that table is not copied unless it holds the scans, the findings or "
                "the schema versions",
            )
        for name in names:
            if (
                not isinstance(name, str)
                or _fold(name) in _COPIED_TABLES
                or _fold(name).startswith("sqlite_")
            ):
                continue
            quoted = name.replace('"', '""')
            rows = None
            try:
                # Security: a name from sqlite_master, quoted as an identifier.
                rows = conn.execute(f'SELECT COUNT(*) FROM "{quoted}"').fetchone()[0]  # nosec B608
            except Exception as exc:  # Acceptable: only the count is lost
                logger.debug(f"Rows of {name} not counted: {type(exc).__name__}")
            _leave_out(
                left_out,
                name,
                f"{name} is not a table that a repair copies, so look for it in the "
                "backup",
                rows,
            )
    except Exception as exc:  # Acceptable: said, and the repair copies what it can
        _leave_out(
            left_out,
            "sqlite_master",
            f"sqlite_master, the list of tables, cannot be read ({type(exc).__name__}), "
            "so a table that is not copied is not named",
        )


def _digest(read: dict[str, Any]) -> bytes:
    """The same for the same finding, or row: 7, 7.0, '7' and bytes are four values.
    Only a column holds bytes and only a payload a mapping, never under one key, so the
    form of bytes here is that of no other value."""
    form = json.dumps(
        read, sort_keys=True, default=lambda value: {"bytes": value.hex()}
    )
    return hashlib.sha256(form.encode("ascii")).digest()


_AsCompared = tuple[list[bytes], list[bytes], dict[str, bytes]]


def _as_compared(conn: sqlite3.Connection, scan_id: str) -> _AsCompared:
    """What a comparison reads of a scan, to be held against what it reads later: a
    digest of each row on its scanners, of each finding, and of the finding that holds
    each identity.

    The holder is compared and not the order of the findings: a healthy database can
    give them back in another order, and where no two of them claim one identity, a
    comparison says the same.
    """
    runs, findings, holders = read_stored_scan(conn, scan_id)
    digests = {id(finding): _digest(finding) for finding in findings}
    return (
        sorted(map(_digest, runs)),
        sorted(digests.values()),
        {identity: digests[id(finding)] for identity, finding in holders.items()},
    )


def _ask_before(
    conn: sqlite3.Connection, scans: list[Any]
) -> dict[str, _AsCompared | str] | Exception:
    """What a comparison reads of each scan in the old database, by its id, or the kind
    of error when it declines the scan. An error that is not about one scan is returned:
    it ends the copy of the scanner rows. Nothing can write to `conn` from here on."""
    asked: dict[str, _AsCompared | str] = {}
    try:
        # Only an id that is text names a scan to a comparison.
        for scan_id in sorted({r["id"] for r in scans if isinstance(r["id"], str)}):
            try:
                conn.execute("PRAGMA query_only = ON")
                asked[scan_id] = _as_compared(conn, scan_id)
            except Exception as exc:  # Acceptable: whatever a comparison raises
                asked[scan_id] = type(exc).__name__
    except Exception as exc:  # Acceptable: `_insert_tool_runs` raises it under a guard
        return exc
    return asked


def _current_names(
    conn: sqlite3.Connection, table: str, columns: list[str]
) -> list[str]:
    """`columns` as the current schema writes them: `SCAN_ID` is `scan_id` to SQLite.

    Not `own_config`. The comparison's reader finds it only as it is written
    (`_has_own_config`), so the values of an `OWN_CONFIG` would be new to it.
    """
    # Security: `table` is a literal at the call sites, never user input.
    current = {
        _fold(row[1]): row[1] for row in conn.execute(f"PRAGMA table_info({table})")
    }
    current.pop("own_config", None)
    return [current.get(_fold(name), name) for name in columns]


def _insert_together(
    conn: sqlite3.Connection, table: str, columns: list[str], rows: list[Any]
) -> str | None:
    """Insert these rows all together, or none of them: then the kind of error. An
    error on the way back is raised, and ends the copy of the whole table."""
    conn.execute("SAVEPOINT together")
    error = None
    try:
        # Security: `table` is a literal at the call sites and `columns` are names of
        # the current schema; the values are bound.
        conn.executemany(
            f"INSERT INTO {table} ({', '.join(columns)}) "  # nosec B608
            f"VALUES ({', '.join('?' * len(columns))})",
            rows,
        )
    except Exception as exc:  # Acceptable: no row of these two tables ends the repair
        conn.execute("ROLLBACK TO together")
        error = type(exc).__name__
    conn.execute("RELEASE together")
    return error


# What is left out of a table that is copied: the reason, the rows and the scans.
_Said = list[tuple[str, int, list[str]]]


def _insert_tool_runs(
    asked: dict[str, _AsCompared | str] | Exception,
    conn: sqlite3.Connection,
    columns: list[str],
    of_scan: dict[str, list[Any]],
    said: _Said,
) -> int:
    """Insert the rows on the scanners of each recovered scan, and return how many stay.

    A comparison judges a scanner by the targets it has here, so a missing row can
    make a finding of its target read as resolved (#1979). Without any row of a scan,
    nothing is resolved by it. So a scan keeps its rows only when a comparison was
    asked about it before and did not decline it, all of them went in, and it reads
    back the same.
    """
    if isinstance(asked, Exception):
        raise asked
    inserted = 0
    for scan_id, rows in of_scan.items():
        before = asked.get(scan_id)
        if before is None:
            why = f"scan {scan_id} did not have this id as text in the old database"
        elif isinstance(before, str):
            why = f"scan {scan_id} cannot be read as a comparison reads it ({before})"
        elif not rows and not before[0]:
            continue  # It had no record, and has lost none.
        elif rows and (
            refused := _insert_together(conn, "scan_tool_runs", columns, rows)
        ):
            why = f"a row of scan {scan_id} is refused ({refused})"
        elif _reads_as(conn, scan_id, before):
            inserted += len(rows)
            continue
        else:
            conn.execute("DELETE FROM scan_tool_runs WHERE scan_id = ?", (scan_id,))
            why = f"scan {scan_id} does not read back the same"
        said.append((f"{why}, so no row of this scan is copied", len(rows), [scan_id]))
    return inserted


def _reads_as(conn: sqlite3.Connection, scan_id: str, before: _AsCompared) -> bool:
    try:
        return _as_compared(conn, scan_id) == before
    except Exception:  # Acceptable: a comparison did not decline it before
        return False


def _insert_metadata(
    conn: sqlite3.Connection,
    columns: list[str],
    of_scan: dict[str, list[Any]],
    said: _Said,
) -> int:
    """Insert the metadata, and return how many rows went in. It decides nothing in a
    comparison, so a row that cannot go in is left out by itself."""
    inserted = 0
    refused: dict[str, list[str]] = {}
    for scan_id, rows in of_scan.items():
        for row in rows:
            if error := _insert_together(conn, "scan_metadata", columns, [row]):
                refused.setdefault(error, []).append(scan_id)
            else:
                inserted += 1
    for error, ids in refused.items():
        scans = list(dict.fromkeys(ids))
        why = f"rows of scan {', '.join(scans)} are refused ({error})"
        said.append((f"{why}, so they are not copied", len(ids), scans))
    return inserted


def _copy_table(
    db_path: Path,
    table: str,
    read: tuple[list[str], list[Any]] | None,
    insert: Callable[[sqlite3.Connection, list[str], dict[str, list[Any]], _Said], int],
    left_out: list[dict[str, Any]],
) -> int:
    """Copy one of the two tables into the new database, where the scans and the
    findings are stored already, and return how many of its rows are there afterwards.

    An error, whatever it is, leaves the whole table out. One entry says so then, and
    none is made for a single scan beside it. An older database that lacks the table
    has nothing to leave out.
    """
    if read is None:
        return 0  # It could not be read whole, which is said.
    columns, rows = read
    scans: list[str] = []
    said: _Said = []
    try:
        with closing(get_connection(db_path)) as conn:
            # A scan is recovered, and can be named, by the id that it has here now.
            stored = [row[0] for row in conn.execute("SELECT id FROM scans")]
            of_scan: dict[str, list[Any]] = {
                scan_id: [] for scan_id in stored if isinstance(scan_id, str)
            }
            at = [i for i, name in enumerate(columns) if _fold(name) == "scan_id"]
            ids = [row[at[0]] if at else None for row in rows]
            with_rows = set(ids)
            scans = [scan_id for scan_id in of_scan if scan_id in with_rows]
            names = _current_names(conn, table, columns)
            kept, cut_rows, lost = _shared_columns(conn, table, names, rows)
            unmatched = 0
            for scan_id, row in zip(ids, cut_rows, strict=True):
                if scan_id in of_scan:
                    of_scan[scan_id].append(row)
                else:
                    unmatched += 1
            if unmatched:
                said.append(("rows of no recovered scan are not copied", unmatched, []))
            conn.execute("BEGIN")
            inserted = insert(conn, kept, of_scan, said)
            conn.commit()
    except Exception as exc:  # Acceptable: said, and the scans are recovered already
        if columns:
            reason = (
                f"{table} cannot be copied ({type(exc).__name__}), so no row of it is"
            )
            if scans:
                reason += f". It had rows of scan {', '.join(scans)}"
            _leave_out(left_out, table, reason, len(rows), scans)
        return 0
    if lost:
        logger.warning(
            "Repair: not in the current schema, so not carried over: %s",
            ", ".join(lost),
        )
    for why, count, named in said:
        _leave_out(left_out, table, f"{table}: {why}", count, named)
    return inserted


def _seen(source: str) -> dict[str, tuple[int, int, int] | None]:
    """The size, the modification time and the inode of the database and of the two files
    that SQLite reads with it, by what is added to its name. None for an absent one."""
    seen: dict[str, tuple[int, int, int] | None] = {}
    for suffix in ("", "-wal", "-journal"):
        try:
            found = os.stat(source + suffix)
        except FileNotFoundError:
            seen[suffix] = None
        else:
            seen[suffix] = (found.st_size, found.st_mtime_ns, found.st_ino)
    return seen


def _create_private(path: Path) -> BinaryIO:
    """A new file, of mode 0600 from its first instant. Whatever has the name already,
    also a link that leads nowhere, is a `FileExistsError`."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return open(os.open(path, flags, 0o600), "wb")


def _free_names(db_path: Path) -> Iterator[Path]:
    """`<name>.backup`, `<name>.backup.2`, `<name>.backup.3` and so on, where nothing is.

    A `-wal` that an earlier backup left beside such a name counts too: SQLite would read
    it as part of the new one.
    """
    for number in itertools.count(1):
        name = f"{db_path.name}.backup" + (f".{number}" if number > 1 else "")
        path = db_path.with_name(name)
        beside = ("", "-wal", "-journal", "-shm")
        if not any(os.path.lexists(f"{path}{suffix}") for suffix in beside):
            yield path


def _back_up(db_path: Path) -> list[Path]:
    """Copy the files of the database, byte for byte, to the first free name, and return
    the copies: the main file, then its `-wal` and its `-journal` where they hold anything.

    Call it before anything opens the database: closing a connection moves the changes in
    the `-wal` into the main file. The copy is not left to SQLite, which refuses a database
    that it cannot read, and that one is to be kept too. An error or Ctrl-C leaves no file
    of this backup behind. No other file is written to or removed.
    """
    if not stat.S_ISREG(os.stat(db_path).st_mode):
        raise SpecialFileError(f"{db_path} is not a regular file")
    # SQLite follows a link, and has the `-wal` beside the file that the link leads to.
    source = os.path.realpath(db_path)
    before = _seen(source)
    side_files = [
        suffix for suffix, seen in before.items() if suffix and seen and seen[0]
    ]
    names = _free_names(db_path)
    while True:
        backup = next(names)
        made: list[Path] = []
        try:
            for suffix in (*side_files, ""):
                path = Path(f"{backup}{suffix}")
                with (
                    open(source + suffix, "rb") as original,
                    _create_private(path) as copy,
                ):
                    made.append(path)
                    copyfileobj(original, copy)
            if _seen(source) != before:
                raise RuntimeError("the database changed while it was copied")
            _enforce_database_permissions(backup)  # Of its side files too.
            return [backup, *made[:-1]]
        except BaseException as exc:
            for path in made:
                try:
                    path.unlink(missing_ok=True)
                except OSError as error:
                    logger.warning(f"Unfinished backup {path} not removed: {error}")
            # Another process can take the name after it was looked at.
            if not isinstance(exc, FileExistsError):
                raise


def recover_database(db_path: Path) -> dict[str, Any]:
    """
    Recover corrupted database by dump/reimport.

    This function:
    1. Creates a backup of the corrupted database beside it, under the first
       free name of <name>.backup, <name>.backup.2 and so on. It holds the
       files as they are on disk, the -wal and the -journal too. No earlier
       backup is replaced
    2. Reads the scans, their findings, the record of the scanners
       (`scan_tool_runs`), the metadata and the schema versions
    3. Creates a fresh database with init_database()
    4. Inserts what it read, with the columns that both schemas have. What it
       cannot copy of the scanners' record and the metadata, and any other
       table but SQLite's own, is left out and reported. The record of a scan's
       scanners is carried over whole or not at all
    5. Verifies recovery integrity

    Args:
        db_path: Path to database file to recover

    Returns:
        Dict with recovery results:
        - success: bool (True if recovery succeeded)
        - backup_path: Path to the main file of the backup (None if none was made)
        - backup_files: List of the paths of every file of the backup: the main file,
          then its -wal and its -journal if the database had them
        - database_replaced: bool (True from the moment the old database is deleted)
        - errors: List of error messages (empty if success)
        - rows_recovered: Dict of table → count of the rows inserted
        - left_out: List with one entry for each warning about rows or a table
          that was left out: table, reason, rows (None when not known) and scans
          (the ids of the recovered scans it is about). A repair that fails
          returns what it had by then. It does not change success. Columns that
          are not carried over have a warning of their own and no entry
        - recovery_time_sec: Time taken for recovery

    Example:
        >>> result = recover_database(Path(".jmo/history.db"))
        >>> if result["success"]:
        ...     print(f"Recovered, backup at {result['backup_path']}")
    """
    start_time = time.time()
    errors: list[str] = []
    left_out: list[dict[str, Any]] = []

    logger.info(f"Starting database recovery: {db_path}")

    backup_files: list[Path] = []
    replaced = False

    def outcome(rows_recovered: dict[str, int]) -> dict[str, Any]:
        return {
            "success": not errors,
            "backup_path": str(backup_files[0]) if backup_files else None,
            "backup_files": [str(path) for path in backup_files],
            "database_replaced": replaced,
            "errors": errors,
            "rows_recovered": rows_recovered,
            "left_out": left_out,
            "recovery_time_sec": time.time() - start_time,
        }

    # 1. Create backup
    try:
        backup_files = _back_up(db_path)
        logger.info(f"Created backup: {backup_files[0]}")
    except (
        Exception
    ) as e:  # Acceptable: backup failure is fatal for recovery — return early
        errors.append(f"Backup failed: {e}")
        logger.error(f"Backup creation failed: {e}")
        return outcome({})

    # 2. Dump data from corrupted database
    conn_old: sqlite3.Connection | None = None
    try:
        conn_old = get_connection(db_path)

        # Extract all data
        scans = conn_old.execute("SELECT * FROM scans").fetchall()
        findings = conn_old.execute("SELECT * FROM findings").fetchall()
        schema_versions = conn_old.execute("SELECT * FROM schema_version").fetchall()

        # Get column names before closing (needed for reimport)
        scans_columns = [
            row[1] for row in conn_old.execute("PRAGMA table_info(scans)").fetchall()
        ]
        findings_columns = [
            row[1] for row in conn_old.execute("PRAGMA table_info(findings)").fetchall()
        ]
        runs = _read_table(conn_old, "scan_tool_runs", left_out)
        metadata = _read_table(conn_old, "scan_metadata", left_out)
        _name_other_tables(conn_old, left_out)
        asked = _ask_before(conn_old, scans) if runs else {}

        logger.info(
            f"Dumped {len(scans)} scans, {len(findings)} findings, {len(schema_versions)} schema versions"
        )
    except (
        Exception
    ) as e:  # Acceptable: dump failure is fatal for recovery — return early
        errors.append(f"Data dump failed: {e}")
        logger.error(f"Data dump failed: {e}")
        return outcome({})
    finally:
        # Close connection before file operations (required on Windows)
        if conn_old is not None:
            conn_old.close()

    # 3. Create fresh database (delete old one first)
    try:
        db_path.unlink()  # Delete corrupted database
        replaced = True
        init_database(db_path)  # Create fresh schema
        _enforce_database_permissions(db_path)
        logger.info(f"Created fresh database: {db_path}")
    except (
        Exception
    ) as e:  # Acceptable: fresh DB creation failure is fatal — return early
        errors.append(f"Fresh database creation failed: {e}")
        logger.error(f"Fresh database creation failed: {e}")
        return outcome({})

    # 4. Reimport data
    conn_new: sqlite3.Connection | None = None
    try:
        conn_new = get_connection(db_path)

        # Disable foreign keys during import for flexibility
        conn_new.execute("PRAGMA foreign_keys = OFF")

        # The fresh database has the current schema, and an old database can
        # hold columns it dropped (`profile` and `target_type` in v2.0.0), so
        # copying every old column failed ("table scans has no column named
        # ...") after the old file was already gone. Only the columns both
        # schemas have are copied, in `findings` too: v1.1.0's migration added
        # `scans.scan_notes` and `findings.finding_status` by ALTER TABLE, and
        # the current schema has neither, so every database that migration ran
        # on failed to repair (review of #1321). What is left behind is said.
        scans_columns, scans, left = _shared_columns(
            conn_new, "scans", scans_columns, scans
        )
        findings_columns, findings, left_findings = _shared_columns(
            conn_new, "findings", findings_columns, findings
        )
        left += left_findings
        if left:
            logger.warning(
                "Repair: not in the current schema, so not carried over: %s",
                ", ".join(left),
            )

        # The trigger on `findings` adds one to these for each finding that goes back,
        # so with the counts that a scan had it ended with twice its findings.
        scans = [
            tuple(
                0 if column in _COUNTS else value
                for column, value in zip(scans_columns, row, strict=True)
            )
            for row in scans
        ]

        # Import scans
        # Security: scans_columns from PRAGMA table_info (internal schema metadata),
        # placeholders are "?" characters. No user input in SQL structure.
        if scans:
            # Use column names captured before closing old connection
            placeholders = ", ".join(["?"] * len(scans_columns))
            conn_new.executemany(
                f"INSERT INTO scans ({', '.join(scans_columns)}) VALUES ({placeholders})",  # nosec B608
                scans,
            )
            logger.info(f"Imported {len(scans)} scans")

        # Import findings
        # Security: findings_columns from PRAGMA table_info (internal schema metadata)
        if findings:
            # Use column names captured before closing old connection
            placeholders = ", ".join(["?"] * len(findings_columns))
            conn_new.executemany(
                f"INSERT INTO findings ({', '.join(findings_columns)}) VALUES ({placeholders})",  # nosec B608
                findings,
            )
            logger.info(f"Imported {len(findings)} findings")

        # Import schema_versions (skip if we just created 1.0.0)
        # Only import versions > 1.0.0 to avoid duplicates
        schema_versions_to_import = [sv for sv in schema_versions if sv[0] != "1.0.0"]
        if schema_versions_to_import:
            conn_new.executemany(
                "INSERT INTO schema_version (version, applied_at, applied_at_iso) VALUES (?, ?, ?)",
                schema_versions_to_import,
            )
            logger.info(f"Imported {len(schema_versions_to_import)} schema versions")

        # Re-enable foreign keys
        conn_new.execute("PRAGMA foreign_keys = ON")

        conn_new.commit()

    except (
        Exception
    ) as e:  # Acceptable: import failure is fatal for recovery — return early
        errors.append(f"Data import failed: {e}")
        logger.error(f"Data import failed: {e}")
        return outcome({})
    finally:
        if conn_new is not None:
            conn_new.close()
        _enforce_database_permissions(db_path)

    runs_in = _copy_table(
        db_path,
        "scan_tool_runs",
        runs,
        partial(_insert_tool_runs, asked),
        left_out,
    )
    metadata_in = _copy_table(
        db_path, "scan_metadata", metadata, _insert_metadata, left_out
    )
    logger.info(f"Imported {runs_in} scanner rows, {metadata_in} metadata rows")

    # 5. Verify recovery
    try:
        verification = verify_database_integrity(db_path)
        if not verification["is_valid"]:
            errors.append(
                f"Post-recovery verification failed: {verification['errors']}"
            )
            logger.warning(
                f"Post-recovery verification issues: {verification['errors']}"
            )
    except Exception as e:  # Acceptable: post-recovery verification is best-effort — recovery still succeeded
        logger.warning(f"Post-recovery verification error: {e}")

    _enforce_database_permissions(db_path)

    rows_recovered = {
        "scans": len(scans),
        "findings": len(findings),
        "schema_versions": (
            len(schema_versions_to_import) if schema_versions_to_import else 0
        ),
        "scan_tool_runs": runs_in,
        "scan_metadata": metadata_in,
    }

    recovery_time = time.time() - start_time

    if len(errors) == 0:
        logger.info(f"✅ Database recovery SUCCEEDED in {recovery_time:.2f}s")
    else:
        logger.warning(
            f"⚠️  Database recovery completed with warnings in {recovery_time:.2f}s"
        )

    return outcome(rows_recovered)
