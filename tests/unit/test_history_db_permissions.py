#!/usr/bin/env python3
"""
Unit tests for history database file permissions (Phase 6 Step 6.2).

Tests that the database file is created with restrictive permissions (0o600)
to prevent unauthorized access to sensitive security findings.

Note: These tests are skipped on Windows because:
- Windows uses ACLs (Access Control Lists) instead of Unix mode bits
- os.chmod() on Windows only affects the read-only flag
- Windows security model is fundamentally different
"""

from __future__ import annotations

import os
import sqlite3
import stat
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.cli.history_commands import cmd_history_repair
from scripts.core.history_db import (
    _enforce_database_permissions,
    get_connection,
    init_database,
    optimize_database,
    store_scan,
)
from scripts.core.history_integrity import recover_database
from scripts.core.history_migrations import run_migrations

# Skip all tests in this module on Windows
pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="Unix file permissions not supported on Windows (uses ACLs instead)",
)


class TestDatabaseFilePermissions:
    """Test database file permission enforcement."""

    def test_database_file_permissions_restrictive(self, tmp_path):
        """
        Test that database file is created with 0o600 permissions.

        Security requirement: Database contains sensitive security findings
        and MUST NOT be readable by other users on the system.

        Expected permissions: 0o600 (owner read/write only)
        - Owner: read + write
        - Group: no access
        - Others: no access
        """
        # Arrange: Create test results directory
        results_dir = tmp_path / "results"
        summaries_dir = results_dir / "summaries"
        summaries_dir.mkdir(parents=True)

        # Create minimal findings.json
        import json

        findings_data = {"findings": []}
        findings_json = summaries_dir / "findings.json"
        findings_json.write_text(json.dumps(findings_data), encoding="utf-8")

        # Create individual-repos directory
        (results_dir / "individual-repos" / "test-repo").mkdir(parents=True)

        # Database path
        db_path = tmp_path / "test_history.db"

        # Act: Store scan (this creates the database)
        scan_id = store_scan(
            results_dir=results_dir,
            tools=["trivy"],
            db_path=db_path,
        )

        # Assert: Verify scan was stored
        assert scan_id is not None
        assert db_path.exists()

        # Assert: Check file permissions
        file_stat = os.stat(db_path)
        file_mode = stat.S_IMODE(file_stat.st_mode)

        # Expected: 0o600 (owner read/write only)
        expected_mode = 0o600

        assert file_mode == expected_mode, (
            f"Database permissions {oct(file_mode)} != expected {oct(expected_mode)}"
        )

        # Verify no group or other permissions
        assert not (file_mode & stat.S_IRGRP), "Group should not have read permission"
        assert not (file_mode & stat.S_IWGRP), "Group should not have write permission"
        assert not (file_mode & stat.S_IXGRP), (
            "Group should not have execute permission"
        )
        assert not (file_mode & stat.S_IROTH), "Others should not have read permission"
        assert not (file_mode & stat.S_IWOTH), "Others should not have write permission"
        assert not (file_mode & stat.S_IXOTH), (
            "Others should not have execute permission"
        )

        # Verify owner has read/write
        assert file_mode & stat.S_IRUSR, "Owner should have read permission"
        assert file_mode & stat.S_IWUSR, "Owner should have write permission"

    def test_existing_database_permissions_updated(self, tmp_path):
        """
        Test that permissions are enforced even if database already exists.

        Scenario: User manually creates database with incorrect permissions,
        or permissions are changed after creation. JMo should fix them.
        """
        # Arrange: Create database with wrong permissions
        db_path = tmp_path / "test_history.db"
        conn = get_connection(db_path)
        conn.close()

        # Set incorrect permissions (world-readable)
        os.chmod(db_path, 0o644)
        assert os.stat(db_path).st_mode & 0o777 == 0o644

        # Create test results directory
        results_dir = tmp_path / "results"
        summaries_dir = results_dir / "summaries"
        summaries_dir.mkdir(parents=True)

        import json

        findings_data = {"findings": []}
        findings_json = summaries_dir / "findings.json"
        findings_json.write_text(json.dumps(findings_data), encoding="utf-8")

        (results_dir / "individual-repos" / "test-repo").mkdir(parents=True)

        # Act: Store scan (should fix permissions)
        _ = store_scan(
            results_dir=results_dir,
            tools=["trivy"],
            db_path=db_path,
        )

        # Assert: Permissions corrected to 0o600
        file_stat = os.stat(db_path)
        file_mode = stat.S_IMODE(file_stat.st_mode)

        assert file_mode == 0o600, f"Permissions not corrected: {oct(file_mode)}"


@contextmanager
def _umask(mask: int):
    """Temporarily set the process umask and restore it on exit."""
    previous = os.umask(mask)
    try:
        yield
    finally:
        os.umask(previous)


def _file_mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _assert_db_and_sidecars_mode(db_path: Path, expected: int = 0o600) -> None:
    assert _file_mode(db_path) == expected
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{db_path}{suffix}")
        if sidecar.exists():
            assert _file_mode(sidecar) == expected


class TestHistoryPermissionEnforcement:
    """Verify POSIX 0o600 permission enforcement across DB paths and backups."""

    def test_init_database_enforces_0o600_and_preserves_parent(self, tmp_path: Path):
        """init_database enforces 0o600 on DB and WAL sidecars without changing parent mode."""
        parent = tmp_path / "custom_dir"
        parent.mkdir()
        os.chmod(parent, 0o755)
        db_path = parent / "history.db"
        wal_path = Path(f"{db_path}-wal")
        shm_path = Path(f"{db_path}-shm")

        with _umask(0o022):
            init_database(db_path)
            _assert_db_and_sidecars_mode(db_path, 0o600)
            assert _file_mode(parent) == 0o755

            # Hold an active WAL connection so -wal and -shm stay on disk.
            keeper = sqlite3.connect(str(db_path))
            try:
                keeper.execute(
                    "INSERT INTO schema_version (version, applied_at, applied_at_iso) "
                    "VALUES ('9.9.9', 1, '2026-01-01T00:00:00+00:00')"
                )
                keeper.commit()
                assert wal_path.exists() and shm_path.exists()
                os.chmod(db_path, 0o644)
                os.chmod(wal_path, 0o644)
                os.chmod(shm_path, 0o644)

                init_database(db_path)

                assert wal_path.exists() and shm_path.exists()
                assert _file_mode(db_path) == 0o600
                assert _file_mode(wal_path) == 0o600
                assert _file_mode(shm_path) == 0o600
                assert _file_mode(parent) == 0o755
            finally:
                keeper.close()

    def test_get_connection_writable_and_read_only_modes(self, tmp_path: Path):
        """Writable opens enforce 0o600 on DB and sidecars; read-only preserves mode."""
        with _umask(0o022):
            fresh_db = tmp_path / "fresh.db"
            conn = get_connection(fresh_db, read_only=False)
            try:
                conn.execute("CREATE TABLE probe (id INTEGER)")
                conn.commit()
                wal_fresh = Path(f"{fresh_db}-wal")
                shm_fresh = Path(f"{fresh_db}-shm")
                assert wal_fresh.exists() and shm_fresh.exists()
                assert _file_mode(fresh_db) == 0o600
                assert _file_mode(wal_fresh) == 0o600
                assert _file_mode(shm_fresh) == 0o600
            finally:
                conn.close()

            existing_db = tmp_path / "existing.db"
            init_database(existing_db)
            wal_path = Path(f"{existing_db}-wal")
            shm_path = Path(f"{existing_db}-shm")
            journal_path = Path(f"{existing_db}-journal")

            keeper = sqlite3.connect(str(existing_db))
            try:
                keeper.execute(
                    "INSERT INTO schema_version (version, applied_at, applied_at_iso) "
                    "VALUES ('9.9.8', 1, '2026-01-01T00:00:00+00:00')"
                )
                keeper.commit()
                journal_path.write_bytes(b"")
                for target in (existing_db, wal_path, shm_path, journal_path):
                    assert target.exists()
                    os.chmod(target, 0o644)

                conn_rw = get_connection(existing_db, read_only=False)
                try:
                    for target in (existing_db, wal_path, shm_path, journal_path):
                        assert target.exists()
                        assert _file_mode(target) == 0o600
                finally:
                    conn_rw.close()
            finally:
                keeper.close()

            ro_db = tmp_path / "readonly.db"
            init_database(ro_db)
            os.chmod(ro_db, 0o644)
            conn_ro = get_connection(ro_db, read_only=True)
            try:
                conn_ro.execute("SELECT COUNT(*) FROM scans").fetchone()
            finally:
                conn_ro.close()
            assert _file_mode(ro_db) == 0o644

    def test_symlink_sidecar_leaves_target_permissions_unchanged(self, tmp_path: Path):
        """Symlinked sidecars do not alter permissions of their targets."""
        parent = tmp_path / "parent_dir"
        parent.mkdir()
        os.chmod(parent, 0o755)
        other_file = tmp_path / "other.txt"
        other_file.write_bytes(b"data")
        os.chmod(other_file, 0o644)

        db_path = parent / "history.db"
        init_database(db_path)
        os.chmod(db_path, 0o644)

        wal_link = Path(f"{db_path}-wal")
        journal_link = Path(f"{db_path}-journal")
        wal_link.symlink_to(parent)
        journal_link.symlink_to(other_file)

        _enforce_database_permissions(db_path)

        assert _file_mode(db_path) == 0o600
        assert _file_mode(parent) == 0o755
        assert _file_mode(other_file) == 0o644

        os.chmod(db_path, 0o644)
        conn: sqlite3.Connection | None = None
        try:
            conn = get_connection(db_path, read_only=False)
        except sqlite3.OperationalError:
            pass
        finally:
            if conn is not None:
                conn.close()

        assert _file_mode(db_path) == 0o600
        assert _file_mode(parent) == 0o755
        assert _file_mode(other_file) == 0o644
        assert wal_link.is_symlink()
        assert journal_link.is_symlink()

    @pytest.mark.parametrize(
        ("initial_db_mode", "precreate_backup"),
        [
            (0o600, False),
            (0o644, False),
            (0o644, True),
        ],
    )
    def test_recover_database_enforces_0o600_on_db_sidecars_and_backup(
        self, tmp_path: Path, initial_db_mode: int, precreate_backup: bool
    ):
        """recover_database leaves DB, sidecars, and backup at 0o600, and an earlier
        backup as it was."""
        db_path = tmp_path / "recover.db"
        backup_path = db_path.with_name(f"{db_path.name}.backup")

        with _umask(0o022):
            init_database(db_path)
            original_bytes = db_path.read_bytes()
            os.chmod(db_path, initial_db_mode)
            earlier = backup_path
            old_ino: int | None = None
            if precreate_backup:
                earlier.write_bytes(b"old-backup")
                os.chmod(earlier, 0o644)
                old_ino = os.stat(earlier).st_ino
                backup_path = db_path.with_name(f"{db_path.name}.backup.2")

            result = recover_database(db_path)

            assert result["success"] is True, result["errors"]
            assert Path(result["backup_path"]) == backup_path
            assert backup_path.exists()
            assert backup_path.read_bytes() == original_bytes
            assert _file_mode(backup_path) == 0o600
            if old_ino is not None:
                assert os.stat(earlier).st_ino == old_ino
                assert earlier.read_bytes() == b"old-backup"
                assert _file_mode(earlier) == 0o644
            assert not [
                p for p in backup_path.parent.iterdir() if p.name.endswith(".tmp")
            ]
            _assert_db_and_sidecars_mode(db_path, 0o600)

            conn = get_connection(db_path, read_only=False)
            try:
                conn.execute(
                    "INSERT INTO schema_version (version, applied_at, applied_at_iso) "
                    "VALUES ('9.9.7', 1, '2026-01-01T00:00:00+00:00')"
                )
                conn.commit()
                wal_path = Path(f"{db_path}-wal")
                shm_path = Path(f"{db_path}-shm")
                assert wal_path.exists() and shm_path.exists()
                assert _file_mode(wal_path) == 0o600
                assert _file_mode(shm_path) == 0o600
            finally:
                conn.close()

    def test_recover_database_preserves_dot_backup_source_with_suffix_backup(
        self, tmp_path: Path
    ):
        """recover_database backs up already.backup to already.backup.backup at 0o600."""
        db_path = tmp_path / "already.backup"
        with _umask(0o022):
            init_database(db_path)
            original_bytes = db_path.read_bytes()

            result = recover_database(db_path)

            backup_path = db_path.with_name(f"{db_path.name}.backup")
            assert result["success"] is True, result["errors"]
            assert Path(result["backup_path"]) == backup_path
            assert backup_path.exists()
            assert backup_path.read_bytes() == original_bytes
            assert _file_mode(backup_path) == 0o600
            _assert_db_and_sidecars_mode(db_path, 0o600)
            assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]

    def test_recover_database_passes_over_alias_and_rejects_non_regular_source(
        self, tmp_path: Path
    ):
        """recover_database never writes through a symlink or hardlink at the backup's
        name that leads to the database, and rejects FIFOs."""
        for name, link_fn in (("alias.db", os.symlink), ("hardlink.db", os.link)):
            db_path = tmp_path / name
            init_database(db_path)
            original = db_path.read_bytes()
            alias = db_path.with_name(f"{db_path.name}.backup")
            link_fn(db_path, alias)
            alias_ino = os.lstat(alias).st_ino

            result = recover_database(db_path)
            assert result["success"] is True, result["errors"]
            assert result["backup_path"] == f"{alias}.2"
            assert Path(f"{alias}.2").read_bytes() == original
            assert os.lstat(alias).st_ino == alias_ino
            assert alias.is_symlink() == (link_fn is os.symlink)
            if link_fn is os.link:
                assert alias.read_bytes() == original

        fifo_db = tmp_path / "stream.db"
        os.mkfifo(fifo_db)
        fifo_backup = fifo_db.with_name(f"{fifo_db.name}.backup")
        fifo_backup.write_bytes(b"existing-backup")
        os.chmod(fifo_backup, 0o600)

        fifo_result = recover_database(fifo_db)
        assert fifo_result["success"] is False
        assert fifo_result["backup_path"] is None
        assert fifo_backup.read_bytes() == b"existing-backup"
        assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]

    def test_permission_enforcement_retains_posix_sqlite_locks(self, tmp_path: Path):
        """Permission enforcement preserves active SQLite POSIX locks."""
        probe = (
            "import sqlite3, sys; "
            "sqlite3.connect(sys.argv[1], timeout=0.05).execute('BEGIN EXCLUSIVE')"
        )

        rb_db = tmp_path / "lock_rb.db"
        conn = sqlite3.connect(str(rb_db), isolation_level=None)
        try:
            conn.execute("CREATE TABLE items (id INTEGER)")
            conn.execute("INSERT INTO items VALUES (1)")
            os.chmod(rb_db, 0o644)
            conn.execute("BEGIN")
            conn.execute("SELECT * FROM items").fetchall()

            _enforce_database_permissions(rb_db)
            assert _file_mode(rb_db) == 0o600

            proc = subprocess.run(
                [sys.executable, "-c", probe, str(rb_db)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert proc.returncode != 0
            assert "locked" in proc.stderr.lower()
        finally:
            conn.close()

        wal_db = tmp_path / "lock_wal.db"
        conn_wal = sqlite3.connect(str(wal_db), isolation_level=None)
        try:
            conn_wal.execute("PRAGMA journal_mode=WAL;")
            conn_wal.execute("CREATE TABLE items (id INTEGER)")
            conn_wal.execute("INSERT INTO items VALUES (1)")
            wal_path, shm_path = Path(f"{wal_db}-wal"), Path(f"{wal_db}-shm")
            assert wal_path.exists() and shm_path.exists()
            for target in (wal_db, wal_path, shm_path):
                os.chmod(target, 0o644)

            conn_wal.execute("BEGIN IMMEDIATE")
            conn_wal.execute("SELECT * FROM items").fetchall()
            _enforce_database_permissions(wal_db)
            conn2 = get_connection(wal_db)
            conn2.close()
            for target in (wal_db, wal_path, shm_path):
                assert _file_mode(target) == 0o600

            proc_wal = subprocess.run(
                [sys.executable, "-c", probe, str(wal_db)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert proc_wal.returncode != 0
            assert "locked" in proc_wal.stderr.lower()
        finally:
            conn_wal.close()

    def test_optimize_migrations_and_cli_repair_enforce_0o600(
        self, tmp_path: Path, capsys
    ):
        """optimize_database, run_migrations, and cmd_history_repair enforce 0o600."""
        with _umask(0o022):
            ops_db = tmp_path / "ops.db"
            init_database(ops_db)

            os.chmod(ops_db, 0o644)
            opt_result = optimize_database(ops_db)
            assert opt_result["vacuum_success"] is True
            _assert_db_and_sidecars_mode(ops_db, 0o600)

            os.chmod(ops_db, 0o644)
            mig_result = run_migrations(ops_db, "1.1.0")
            assert mig_result["applied"] == ["1.1.0"]
            assert mig_result["errors"] == []
            _assert_db_and_sidecars_mode(ops_db, 0o600)

            cli_db = tmp_path / "cli_repair.db"
            init_database(cli_db)
            os.chmod(cli_db, 0o644)
            rc = cmd_history_repair(
                SimpleNamespace(db=str(cli_db), force=True, json=True)
            )
            capsys.readouterr()

            assert rc == 0
            _assert_db_and_sidecars_mode(cli_db, 0o600)
            backup_path = cli_db.with_name(f"{cli_db.name}.backup")
            assert backup_path.exists()
            assert _file_mode(backup_path) == 0o600
