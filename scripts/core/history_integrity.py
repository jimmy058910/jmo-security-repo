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
import json
import logging
import os
import shutil
import sqlite3
import stat
import string
import tempfile
import time
from collections.abc import Callable, Sequence
from contextlib import closing
from functools import partial
from pathlib import Path
from typing import Any

from scripts.core.diff_engine import read_stored_scan
from scripts.core.history_db import (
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


def recover_database(db_path: Path) -> dict[str, Any]:
    """
    Recover corrupted database by dump/reimport.

    This function:
    1. Creates a backup of the corrupted database (<name>.backup, beside it),
       in place of an earlier one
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
        - backup_path: Path to backup file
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

    # 1. Create backup
    backup_path = db_path.with_name(db_path.name + ".backup")
    try:
        if os.name == "nt":
            shutil.copy2(db_path, backup_path)
        else:
            src_st = os.stat(db_path)
            if not stat.S_ISREG(src_st.st_mode):
                raise shutil.SpecialFileError(f"{db_path} is not a regular file")
            with db_path.open("rb") as src:
                if backup_path.exists() and os.path.samefile(db_path, backup_path):
                    raise shutil.SameFileError(
                        f"{db_path} and {backup_path} are the same file"
                    )
                tmp_path: str | None = None
                try:
                    with tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=backup_path.parent,
                        prefix=f".{backup_path.name}.",
                        suffix=".tmp",
                        delete=False,
                    ) as dst:
                        tmp_path = dst.name
                        os.fchmod(dst.fileno(), 0o600)
                        shutil.copyfileobj(src, dst)
                    os.replace(tmp_path, backup_path)
                    tmp_path = None
                finally:
                    if tmp_path is not None:
                        try:
                            Path(tmp_path).unlink(missing_ok=True)
                        except OSError:
                            pass
        _enforce_database_permissions(backup_path)
        logger.info(f"Created backup: {backup_path}")
    except (
        Exception
    ) as e:  # Acceptable: backup failure is fatal for recovery — return early
        errors.append(f"Backup failed: {e}")
        logger.error(f"Backup creation failed: {e}")
        return {
            "success": False,
            "backup_path": None,
            "errors": errors,
            "rows_recovered": {},
            "left_out": left_out,
            "recovery_time_sec": time.time() - start_time,
        }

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
        return {
            "success": False,
            "backup_path": str(backup_path),
            "errors": errors,
            "rows_recovered": {},
            "left_out": left_out,
            "recovery_time_sec": time.time() - start_time,
        }
    finally:
        # Close connection before file operations (required on Windows)
        if conn_old is not None:
            conn_old.close()

    # 3. Create fresh database (delete old one first)
    try:
        db_path.unlink()  # Delete corrupted database
        init_database(db_path)  # Create fresh schema
        _enforce_database_permissions(db_path)
        logger.info(f"Created fresh database: {db_path}")
    except (
        Exception
    ) as e:  # Acceptable: fresh DB creation failure is fatal — return early
        errors.append(f"Fresh database creation failed: {e}")
        logger.error(f"Fresh database creation failed: {e}")
        return {
            "success": False,
            "backup_path": str(backup_path),
            "errors": errors,
            "rows_recovered": {},
            "left_out": left_out,
            "recovery_time_sec": time.time() - start_time,
        }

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
        return {
            "success": False,
            "backup_path": str(backup_path),
            "errors": errors,
            "rows_recovered": {},
            "left_out": left_out,
            "recovery_time_sec": time.time() - start_time,
        }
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

    return {
        "success": len(errors) == 0,
        "backup_path": str(backup_path),
        "errors": errors,
        "rows_recovered": rows_recovered,
        "left_out": left_out,
        "recovery_time_sec": recovery_time,
    }
