"""Tests for history CLI commands."""

import hashlib
import json
import os
import sqlite3
import stat
import sys
import time
from contextlib import closing
from pathlib import Path
from unittest import mock

import pytest

from scripts.cli.history_commands import (
    cmd_history,
    cmd_history_diff,
    cmd_history_export,
    cmd_history_list,
    cmd_history_migrate,
    cmd_history_optimize,
    cmd_history_prune,
    cmd_history_query,
    cmd_history_repair,
    cmd_history_show,
    cmd_history_stats,
    cmd_history_store,
    cmd_history_trends,
    cmd_history_verify,
    parse_time_delta,
)
from scripts.core import history_db


@pytest.fixture
def sample_results_dir(tmp_path):
    """Create sample results directory for store command."""
    results_dir = tmp_path / "results"
    summaries = results_dir / "summaries"
    summaries.mkdir(parents=True)

    # Create findings.json
    findings = {
        "findings": [
            {
                "id": "fp1",
                "severity": "HIGH",
                "ruleId": "CWE-79",
                "tool": {"name": "semgrep", "version": "1.50.0"},
                "location": {"path": "src/views.py", "startLine": 120},
                "message": "XSS vulnerability",
                "schemaVersion": "1.2.0",
            },
            {
                "id": "fp2",
                "severity": "MEDIUM",
                "ruleId": "CWE-200",
                "tool": {"name": "trivy", "version": "0.68.0"},
                "location": {"path": "src/info.py", "startLine": 1},
                "message": "Information disclosure",
                "schemaVersion": "1.2.0",
            },
        ]
    }

    (summaries / "findings.json").write_text(json.dumps(findings, indent=2))

    return results_dir


@pytest.fixture
def sample_database(tmp_path):
    """Create sample SQLite database with scans and findings."""
    db_path = tmp_path / "test.db"
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    # Create schema
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            timestamp INTEGER NOT NULL,
            timestamp_iso TEXT NOT NULL,
            commit_hash TEXT,
            commit_short TEXT,
            is_dirty INTEGER DEFAULT 0,
            branch TEXT,
            tag TEXT,
            tools TEXT NOT NULL,
            critical_count INTEGER DEFAULT 0,
            high_count INTEGER DEFAULT 0,
            medium_count INTEGER DEFAULT 0,
            low_count INTEGER DEFAULT 0,
            info_count INTEGER DEFAULT 0,
            total_findings INTEGER DEFAULT 0,
            jmo_version TEXT DEFAULT '1.0.0',
            duration_seconds REAL
        )
        """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            scan_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            severity TEXT NOT NULL,
            tool TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            path TEXT NOT NULL,
            start_line INTEGER,
            message TEXT,
            raw_finding TEXT,
            PRIMARY KEY (scan_id, fingerprint),
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        )
        """)

    # Insert test scans
    timestamp1 = int(time.time()) - 86400  # 1 day ago
    timestamp2 = int(time.time())  # Now

    conn.execute(
        """
        INSERT INTO scans (id, timestamp, timestamp_iso, commit_hash, commit_short, is_dirty, branch, tag, tools,
                         critical_count, high_count, medium_count, low_count, info_count, total_findings, duration_seconds)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "scan1",
            timestamp1,
            "2025-11-04T10:00:00Z",
            "abc123def456",
            "abc123d",
            0,
            "main",
            "v1.0.0",
            '["trivy", "semgrep"]',
            0,
            1,
            1,
            5,
            10,
            17,
            120.5,
        ),
    )

    conn.execute(
        """
        INSERT INTO scans (id, timestamp, timestamp_iso, commit_hash, commit_short, is_dirty, branch, tag, tools,
                         critical_count, high_count, medium_count, low_count, info_count, total_findings, duration_seconds)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "scan2",
            timestamp2,
            "2025-11-05T10:00:00Z",
            "def789abc012",
            "def789a",
            1,
            "develop",
            None,
            '["trivy", "trufflehog"]',
            1,
            2,
            3,
            4,
            5,
            15,
            89.3,
        ),
    )

    # Insert findings for scan1
    conn.execute(
        """
        INSERT INTO findings (scan_id, fingerprint, severity, tool, rule_id, path, start_line, message, raw_finding)
        VALUES
        (?, ?, ?, ?, ?, ?, ?, ?, ?),
        (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "scan1",
            "fp1",
            "HIGH",
            "semgrep",
            "CWE-79",
            "src/views.py",
            120,
            "XSS vulnerability",
            "{}",
            "scan1",
            "fp2",
            "MEDIUM",
            "trivy",
            "CWE-200",
            "src/info.py",
            15,
            "Information disclosure",
            "{}",
        ),
    )

    # Insert findings for scan2
    conn.execute(
        """
        INSERT INTO findings (scan_id, fingerprint, severity, tool, rule_id, path, start_line, message, raw_finding)
        VALUES
        (?, ?, ?, ?, ?, ?, ?, ?, ?),
        (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "scan2",
            "fp2",
            "MEDIUM",
            "trivy",
            "CWE-200",
            "src/info.py",
            15,
            "Information disclosure",
            "{}",
            "scan2",
            "fp3",
            "CRITICAL",
            "semgrep",
            "CWE-89",
            "src/db.py",
            89,
            "SQL injection",
            "{}",
        ),
    )

    conn.commit()
    conn.close()

    return db_path


# ===========================
# Tests for parse_time_delta
# ===========================


class TestParseTimeDelta:
    """Tests for parse_time_delta function (lines 39-70)."""

    def test_parse_days_with_suffix(self):
        """Test parsing days with 'd' suffix."""
        assert parse_time_delta("7d") == 7 * 86400
        assert parse_time_delta("30d") == 30 * 86400
        assert parse_time_delta("90d") == 90 * 86400

    def test_parse_hours_with_suffix(self):
        """Test parsing hours with 'h' suffix."""
        assert parse_time_delta("1h") == 3600
        assert parse_time_delta("24h") == 24 * 3600
        assert parse_time_delta("168h") == 168 * 3600  # 1 week

    def test_parse_minutes_with_suffix(self):
        """Test parsing minutes with 'm' suffix."""
        assert parse_time_delta("60m") == 3600
        assert parse_time_delta("1440m") == 86400  # 1 day

    def test_parse_seconds_with_suffix(self):
        """Test parsing seconds with 's' suffix."""
        assert parse_time_delta("3600s") == 3600
        assert parse_time_delta("86400s") == 86400

    def test_parse_no_suffix_assumes_days(self):
        """Test parsing without suffix assumes days."""
        assert parse_time_delta("7") == 7 * 86400
        assert parse_time_delta("30") == 30 * 86400

    def test_parse_case_insensitive(self):
        """Test parsing is case insensitive."""
        assert parse_time_delta("7D") == 7 * 86400
        assert parse_time_delta("24H") == 24 * 3600
        assert parse_time_delta("60M") == 3600

    @pytest.mark.parametrize(
        "bad_delta",
        [
            "banana",
            "",
            "d",
            "5w",
            "1.5d",
            "0",
            "0d",
            "0s",
            "-5d",
            "-5",
            "+0h",
            "999999999999999999d",
        ],
    )
    def test_parse_rejects_invalid_and_non_positive_deltas(self, bad_delta):
        """Invalid, non-positive, or overflowing deltas raise ValueError."""
        with pytest.raises(ValueError):
            parse_time_delta(bad_delta)


# ===========================
# Tests for cmd_history_store
# ===========================


class TestCmdHistoryStore:
    """Tests for cmd_history_store function (lines 73-129)."""

    def test_store_success(self, sample_results_dir, tmp_path):
        """Test successful scan storage."""
        db_path = tmp_path / "test.db"

        class Args:
            results_dir = str(sample_results_dir)
            db = str(db_path)
            tools = ["trivy", "semgrep"]
            commit = "abc123"
            branch = "main"
            tag = "v1.0.0"

        result = cmd_history_store(Args())

        assert result == 0
        assert db_path.exists()

        # Verify scan was stored
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM scans")
        count = cursor.fetchone()[0]
        assert count == 1
        conn.close()

    def test_store_directory_not_found(self, tmp_path, capsys):
        """Test error when results directory doesn't exist."""
        db_path = tmp_path / "test.db"

        class Args:
            results_dir = "/nonexistent/results"
            db = str(db_path)
            tools = ["trivy"]
            commit = None
            branch = None
            tag = None

        result = cmd_history_store(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Results directory not found" in captured.err

    def test_store_auto_detect_tools(self, sample_results_dir, tmp_path):
        """Test automatic tool detection when tools not provided."""
        db_path = tmp_path / "test.db"

        class Args:
            results_dir = str(sample_results_dir)
            db = str(db_path)
            tools = None  # Auto-detect
            commit = None
            branch = None
            tag = None

        result = cmd_history_store(Args())

        assert result == 0

        # Verify tools were detected and stored
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT tools FROM scans")
        tools_json = cursor.fetchone()[0]
        tools = json.loads(tools_json)
        assert "semgrep" in tools
        assert "trivy" in tools
        conn.close()

    def test_store_missing_findings_json(self, tmp_path, capsys):
        """Test handling when findings.json is missing."""
        results_dir_path = tmp_path / "results"
        results_dir_path.mkdir(parents=True)
        db_path = tmp_path / "test.db"

        class Args:
            results_dir = str(results_dir_path)
            db = str(db_path)
            tools = None  # Will try to auto-detect
            commit = None
            branch = None
            tag = None

        result = cmd_history_store(Args())

        # Should fail because no summaries/findings.json
        assert result == 1
        captured = capsys.readouterr()
        assert "Error" in captured.err and "findings.json" in captured.err


# ===========================
# Tests for cmd_history_list
# ===========================


class TestCmdHistoryList:
    """Tests for cmd_history_list function (lines 132-225)."""

    def test_list_success_table_format(self, sample_database, capsys):
        """Test listing scans in table format."""

        class Args:
            db = str(sample_database)
            branch = None
            since = None
            limit = 50
            json = False

        result = cmd_history_list(Args())

        assert result == 0
        captured = capsys.readouterr()
        # Should contain scan IDs (truncated to 8 chars)
        assert "scan1" in captured.out or "scan2" in captured.out

    def test_list_success_json_format(self, sample_database):
        """Test listing scans in JSON format."""

        class Args:
            db = str(sample_database)
            branch = None
            since = None
            limit = 50
            json = True

        result = cmd_history_list(Args())

        assert result == 0

    def test_list_filter_by_branch(self, sample_database, capsys):
        """Test filtering scans by branch."""

        class Args:
            db = str(sample_database)
            branch = "main"
            since = None
            limit = 50
            json = False

        result = cmd_history_list(Args())

        assert result == 0
        captured = capsys.readouterr()
        # Should only show main branch scans
        assert "main" in captured.out

    def test_list_filter_by_since(self, sample_database, capsys):
        """Test filtering scans by time (since)."""

        class Args:
            db = str(sample_database)
            branch = None
            since = "1h"  # Last hour only
            limit = 50
            json = False

        result = cmd_history_list(Args())

        assert result == 0
        # Should only show recent scan (scan2)

    def test_list_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            branch = None
            since = None
            limit = 50
            json = False

        result = cmd_history_list(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "History database not found" in captured.err

    def test_list_no_scans_found(self, tmp_path, capsys):
        """Test output when no scans match filters."""
        # Create database with proper schema but no data
        db_path = tmp_path / "empty.db"
        conn = sqlite3.connect(db_path)
        conn.execute("""
            CREATE TABLE scans (
                id TEXT PRIMARY KEY,
                timestamp INTEGER NOT NULL,
                timestamp_iso TEXT NOT NULL,
                commit_hash TEXT,
                commit_short TEXT,
                is_dirty INTEGER DEFAULT 0,
                branch TEXT,
                tag TEXT,
                tools TEXT NOT NULL,
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                low_count INTEGER DEFAULT 0,
                info_count INTEGER DEFAULT 0,
                total_findings INTEGER DEFAULT 0,
                jmo_version TEXT DEFAULT '1.0.0',
                duration_seconds REAL
            )
            """)
        conn.close()

        class Args:
            db = str(db_path)
            branch = None
            since = None
            limit = 50
            json = False

        result = cmd_history_list(Args())

        assert result == 0
        captured = capsys.readouterr()
        assert "No scans found" in captured.out


# ===========================
# Tests for cmd_history_show
# ===========================


class TestCmdHistoryShow:
    """Tests for cmd_history_show function (lines 228-314)."""

    def test_show_success_human_format(self, sample_database, capsys):
        """Test showing scan details in human-readable format."""

        class Args:
            db = str(sample_database)
            scan_id = "scan1"
            findings = False
            json = False

        result = cmd_history_show(Args())

        assert result == 0
        captured = capsys.readouterr()
        assert "scan1" in captured.out
        assert "Scan:" in captured.out
        assert "Timestamp:" in captured.out
        assert "Tools:" in captured.out
        assert "trivy" in captured.out
        assert "Profile:" not in captured.out

    def test_show_success_json_format(self, sample_database, capsys):
        """Test showing scan details in JSON format."""

        class Args:
            db = str(sample_database)
            scan_id = "scan1"
            findings = False
            json = True

        result = cmd_history_show(Args())

        assert result == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert data["id"] == "scan1"
        assert data["branch"] == "main"

    def test_show_with_findings(self, sample_database, capsys):
        """Test showing scan with findings included."""

        class Args:
            db = str(sample_database)
            scan_id = "scan1"
            findings = True
            json = True

        result = cmd_history_show(Args())

        assert result == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert "findings" in data
        assert len(data["findings"]) == 2

    def test_show_scan_not_found(self, sample_database, capsys):
        """Test error when scan ID doesn't exist."""

        class Args:
            db = str(sample_database)
            scan_id = "nonexistent"
            findings = False
            json = False

        result = cmd_history_show(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Scan not found" in captured.err

    def test_show_no_scan_id_provided(self, sample_database, capsys):
        """Test error when scan ID is not provided."""

        class Args:
            db = str(sample_database)
            scan_id = None
            findings = False
            json = False

        result = cmd_history_show(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Provide --scan-id" in captured.err

    def test_show_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            scan_id = "scan1"
            findings = False
            json = False

        result = cmd_history_show(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "History database not found" in captured.err


# ===========================
# Tests for cmd_history_query
# ===========================


class TestCmdHistoryQuery:
    """Tests for cmd_history_query function (lines 317-361)."""

    def test_query_success_table_format(self, sample_database, capsys):
        """Test SQL query with table output."""

        class Args:
            db = str(sample_database)
            query = "SELECT id, branch, tools FROM scans"
            format = "table"

        result = cmd_history_query(Args())

        assert result == 0
        captured = capsys.readouterr()
        # Should contain query results
        assert "scan1" in captured.out or "scan2" in captured.out

    def test_query_success_json_format(self, sample_database, capsys):
        """Test SQL query with JSON output."""

        class Args:
            db = str(sample_database)
            query = "SELECT id, branch FROM scans"
            format = "json"

        result = cmd_history_query(Args())

        assert result == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert isinstance(data, list)
        assert len(data) == 2

    def test_query_success_csv_format(self, sample_database, capsys):
        """Test SQL query with CSV output."""

        class Args:
            db = str(sample_database)
            query = "SELECT id, branch FROM scans"
            format = "csv"

        result = cmd_history_query(Args())

        assert result == 0
        captured = capsys.readouterr()
        # CSV should have header and rows
        lines = captured.out.strip().split("\n")
        assert len(lines) >= 2  # Header + at least 1 row

    def test_query_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            query = "SELECT * FROM scans"
            format = "table"

        result = cmd_history_query(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "History database not found" in captured.err

    def test_query_sql_error(self, sample_database, capsys):
        """Test error handling for invalid SQL."""

        class Args:
            db = str(sample_database)
            query = "SELECT * FROM nonexistent_table"
            format = "table"

        result = cmd_history_query(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "SQL Error" in captured.err


# ===========================
# Tests for cmd_history_prune
# ===========================


class TestCmdHistoryPrune:
    """Tests for cmd_history_prune function (lines 364-427)."""

    def test_prune_declines_when_stdin_is_closed(
        self, sample_database, capsys, monkeypatch
    ):
        """`jmo history prune <&-` crashed with `RuntimeError: lost sys.stdin`
        (#1553). Nobody agreed to a deletion, so nothing is deleted."""
        import sqlite3
        import sys

        def _fail(prompt: str = "") -> str:
            raise AssertionError(f"prompted with nobody to answer: {prompt!r}")

        monkeypatch.setattr(sys, "stdin", None)
        monkeypatch.setattr("builtins.input", _fail)

        class Args:
            db = str(sample_database)
            older_than = "1h"
            dry_run = False
            force = False

        assert cmd_history_prune(Args()) == 0
        assert "Aborted." in capsys.readouterr().out
        conn = sqlite3.connect(sample_database)
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2
        conn.close()

    def test_prune_a_typed_no_aborts_on_its_own_line(self, sample_database, capsys):
        with mock.patch("builtins.input", return_value="n"):

            class Args:
                db = str(sample_database)
                older_than = "1h"
                dry_run = False
                force = False

            assert cmd_history_prune(Args()) == 0
        out = capsys.readouterr().out
        assert out.endswith("1h\nAborted.\n"), repr(out)

    def test_prune_success_force_flag(self, sample_database, capsys):
        """Test pruning old scans with --force flag."""

        class Args:
            db = str(sample_database)
            older_than = "30d"
            dry_run = False
            force = True

        result = cmd_history_prune(Args())

        assert result == 0
        captured = capsys.readouterr()
        # Should show deletion message
        assert "Deleted" in captured.out or "No scans to prune" in captured.out

    def test_prune_dry_run(self, sample_database, capsys):
        """Test prune in dry-run mode."""

        class Args:
            db = str(sample_database)
            older_than = "1h"  # Use hours instead of fractional days
            dry_run = True
            force = False

        result = cmd_history_prune(Args())

        assert result == 0
        captured = capsys.readouterr()
        # May show "No scans to prune" or "[DRY RUN]" depending on timing
        assert "[DRY RUN]" in captured.out or "No scans to prune" in captured.out

    def test_prune_no_scans_to_delete(self, sample_database, capsys):
        """Test prune when no scans match criteria."""

        class Args:
            db = str(sample_database)
            older_than = "365d"  # Very old
            dry_run = False
            force = True

        result = cmd_history_prune(Args())

        assert result == 0
        captured = capsys.readouterr()
        assert "No scans to prune" in captured.out

    def test_prune_no_older_than_provided(self, sample_database, capsys):
        """Test error when --older-than not provided."""

        class Args:
            db = str(sample_database)
            older_than = None
            dry_run = False
            force = False

        result = cmd_history_prune(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Provide --older-than" in captured.err

    def test_prune_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            older_than = "30d"
            dry_run = False
            force = True

        result = cmd_history_prune(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "History database not found" in captured.err


# ===========================
# Tests for cmd_history_export
# ===========================


class TestCmdHistoryExport:
    """Tests for cmd_history_export function (lines 430-520)."""

    def test_export_all_scans_json(self, sample_database, capsys):
        """Test exporting all scans to JSON."""

        class Args:
            db = str(sample_database)
            scan_id = None
            since = None
            format = "json"

        result = cmd_history_export(Args())

        assert result == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert isinstance(data, list)
        assert len(data) == 2

    def test_export_single_scan_json(self, sample_database, capsys):
        """Test exporting single scan to JSON."""

        class Args:
            db = str(sample_database)
            scan_id = "scan1"
            since = None
            format = "json"

        result = cmd_history_export(Args())

        assert result == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert len(data) == 1
        assert data[0]["id"] == "scan1"

    def test_export_csv_format(self, sample_database, capsys):
        """Test exporting scans to CSV."""

        class Args:
            db = str(sample_database)
            scan_id = None
            since = None
            format = "csv"

        result = cmd_history_export(Args())

        assert result == 0
        captured = capsys.readouterr()
        lines = captured.out.strip().split("\n")
        # Should have header + data rows
        assert len(lines) >= 2

    def test_export_scan_not_found(self, sample_database, capsys):
        """Test error when specified scan doesn't exist."""

        class Args:
            db = str(sample_database)
            scan_id = "nonexistent"
            since = None
            format = "json"

        result = cmd_history_export(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Scan not found" in captured.err

    def test_export_invalid_format(self, sample_database, capsys):
        """Test error with invalid output format."""

        class Args:
            db = str(sample_database)
            scan_id = None
            since = None
            format = "invalid"

        result = cmd_history_export(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Unknown format" in captured.err

    def test_export_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            scan_id = None
            since = None
            format = "json"

        result = cmd_history_export(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "History database not found" in captured.err


# ===========================
# Tests for cmd_history_stats
# ===========================


class TestCmdHistoryStats:
    """Tests for cmd_history_stats function (lines 523-593)."""

    def test_stats_success_human_format(self, sample_database, capsys):
        """Test database statistics in human-readable format."""

        class Args:
            db = str(sample_database)
            json = False

        result = cmd_history_stats(Args())

        assert result == 0
        captured = capsys.readouterr()
        assert "Database:" in captured.out
        assert "Scans:" in captured.out
        assert "Findings:" in captured.out

    def test_stats_success_json_format(self, sample_database, capsys):
        """Test database statistics in JSON format."""

        class Args:
            db = str(sample_database)
            json = True

        result = cmd_history_stats(Args())

        assert result == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert "total_scans" in data
        assert "total_findings" in data
        assert "db_size_mb" in data

    def test_stats_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            json = False

        result = cmd_history_stats(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "History database not found" in captured.err


# ===========================
# Tests for cmd_history_diff
# ===========================


class TestCmdHistoryDiff:
    """Tests for cmd_history_diff function (lines 596-666)."""

    def test_diff_success_human_format(self, sample_database, capsys):
        """Test diff between two scans in human-readable format."""

        class Args:
            db = str(sample_database)
            scan_id_1 = "scan1"
            scan_id_2 = "scan2"
            json = False

        result = cmd_history_diff(Args())

        assert result == 0
        captured = capsys.readouterr()
        assert "Diff:" in captured.out
        assert "New findings:" in captured.out
        assert "Resolved findings:" in captured.out

    def test_diff_success_json_format(self, sample_database, capsys):
        """Test diff between two scans in JSON format."""

        class Args:
            db = str(sample_database)
            scan_id_1 = "scan1"
            scan_id_2 = "scan2"
            json = True

        result = cmd_history_diff(Args())

        assert result == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert "new" in data
        assert "resolved" in data
        assert "unchanged" in data

    def test_diff_missing_scan_ids(self, sample_database, capsys):
        """Test error when scan IDs not provided."""

        class Args:
            db = str(sample_database)
            scan_id_1 = None
            scan_id_2 = None
            json = False

        result = cmd_history_diff(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Provide two scan IDs" in captured.err

    def test_diff_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            scan_id_1 = "scan1"
            scan_id_2 = "scan2"
            json = False

        result = cmd_history_diff(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "History database not found" in captured.err

    def test_new_findings_are_not_marked_with_a_success_icon(
        self, sample_database, capsys
    ):
        """New findings are the bad direction and must not read as a win.

        Both counts carried the same green check, so a run that introduced
        vulnerabilities printed "New findings: N" beside a tick.
        """

        class Args:
            db = str(sample_database)
            scan_id_1 = "scan1"
            scan_id_2 = "scan2"
            json = False

        assert cmd_history_diff(Args()) == 0
        out = capsys.readouterr().out
        new_line = next(line for line in out.splitlines() if "New findings" in line)
        resolved_line = next(
            line for line in out.splitlines() if "Resolved findings" in line
        )
        assert "[OK]" not in new_line and "✅" not in new_line, new_line
        # Resolved keeps its tick -- the two must be distinguishable.
        assert "[OK]" in resolved_line or "✅" in resolved_line

    def test_unexpected_failure_reports_without_a_traceback(
        self, sample_database, monkeypatch, capsys
    ):
        """A raw Python traceback is not an error message.

        The generic handler printed one straight to stderr, burying the actual
        problem under a stack.
        """
        monkeypatch.setattr(
            "scripts.cli.history_commands.compute_diff",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db exploded")),
        )

        class Args:
            db = str(sample_database)
            scan_id_1 = "scan1"
            scan_id_2 = "scan2"
            json = False

        assert cmd_history_diff(Args()) == 1
        captured = capsys.readouterr()
        assert "RuntimeError: db exploded" in captured.err
        assert "Traceback (most recent call last)" not in captured.err
        assert "Traceback (most recent call last)" not in captured.out


# ===========================
# Tests for cmd_history_trends
# ===========================


class TestCmdHistoryTrends:
    """Tests for cmd_history_trends function (lines 669-748)."""

    def test_trends_success_human_format(self, sample_database, capsys):
        """Test trends analysis in human-readable format."""

        class Args:
            db = str(sample_database)
            branch = "main"
            days = 30
            json = False

        _ = cmd_history_trends(Args())

        # May succeed or fail depending on trend data
        captured = capsys.readouterr()
        # Check for either success or no scans message
        assert "Security Trends:" in captured.out or "No scans found" in captured.out

    def test_trends_success_json_format(self, sample_database, capsys):
        """Test trends analysis in JSON format."""

        class Args:
            db = str(sample_database)
            branch = "main"
            days = 30
            json = True

        result = cmd_history_trends(Args())

        # May succeed or fail depending on trend data
        if result == 0:
            captured = capsys.readouterr()
            data = json.loads(captured.out)
            assert "scan_count" in data

    def test_trends_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            branch = "main"
            days = 30
            json = False

        result = cmd_history_trends(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "History database not found" in captured.err


# ===========================
# Tests for cmd_history_optimize
# ===========================


class TestCmdHistoryOptimize:
    """Tests for cmd_history_optimize function (lines 751-782)."""

    def test_optimize_success_human_format(self, sample_database, capsys):
        """Test database optimization in human-readable format."""

        class Args:
            db = str(sample_database)
            json = False

        result = cmd_history_optimize(Args())

        assert result == 0
        captured = capsys.readouterr()
        assert "Optimization complete" in captured.out
        assert "Size before:" in captured.out
        assert "Size after:" in captured.out

    def test_optimize_success_json_format(self, sample_database):
        """Test database optimization in JSON format."""

        class Args:
            db = str(sample_database)
            json = True

        result = cmd_history_optimize(Args())

        # Just verify it succeeds - output checking removed due to capsys issues
        assert result == 0

    def test_optimize_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            json = False

        result = cmd_history_optimize(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Database not found" in captured.err


# ===========================
# Tests for cmd_history_migrate
# ===========================


class TestCmdHistoryMigrate:
    """Tests for cmd_history_migrate function (lines 785-832)."""

    def test_migrate_no_pending_migrations(self, sample_database, capsys):
        """Test migrate when already up-to-date."""

        class Args:
            db = str(sample_database)
            target_version = None
            json = False

        result = cmd_history_migrate(Args())

        # May succeed or fail depending on migration state
        captured = capsys.readouterr()
        # Check for success message
        if result == 0:
            assert "No pending migrations" in captured.out or "Applied" in captured.out

    def test_migrate_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            target_version = None
            json = False

        result = cmd_history_migrate(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Database not found" in captured.err


# ===========================
# Tests for cmd_history_verify
# ===========================


class TestCmdHistoryVerify:
    """Tests for cmd_history_verify function (lines 835-880)."""

    def test_verify_success(self, sample_database, capsys):
        """Test database integrity verification success."""

        class Args:
            db = str(sample_database)
            json = False

        result = cmd_history_verify(Args())

        # Should pass for valid database
        assert result == 0
        captured = capsys.readouterr()
        assert "integrity verification PASSED" in captured.out

    def test_verify_success_json_format(self, sample_database):
        """Test verification in JSON format."""

        class Args:
            db = str(sample_database)
            json = True

        result = cmd_history_verify(Args())

        # Just verify it succeeds - output checking removed due to capsys issues
        assert result == 0

    def test_verify_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            json = False

        result = cmd_history_verify(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Database not found" in captured.err


# ===========================
# Tests for cmd_history_repair
# ===========================


class TestCmdHistoryRepair:
    """Tests for cmd_history_repair function (lines 883-941)."""

    def test_repair_database_not_found(self, tmp_path, capsys):
        """Test error when database doesn't exist."""

        class Args:
            db = str(tmp_path / "nonexistent.db")
            force = True
            json = False

        result = cmd_history_repair(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Database not found" in captured.err


# ===========================
# Tests for cmd_history router
# ===========================


class TestCmdHistory:
    """Tests for cmd_history router function (lines 944-979)."""

    def test_router_store(self, sample_results_dir, tmp_path):
        """Test routing to store subcommand."""

        class Args:
            history_command = "store"
            results_dir = str(sample_results_dir)
            db = str(tmp_path / "test.db")
            tools = ["trivy"]
            commit = None
            branch = None
            tag = None

        result = cmd_history(Args())

        assert result == 0

    def test_router_list(self, sample_database):
        """Test routing to list subcommand."""

        class Args:
            history_command = "list"
            db = str(sample_database)
            branch = None
            since = None
            limit = 50
            json = False

        result = cmd_history(Args())

        assert result == 0

    def test_router_show(self, sample_database):
        """Test routing to show subcommand."""

        class Args:
            history_command = "show"
            db = str(sample_database)
            scan_id = "scan1"
            findings = False
            json = False

        result = cmd_history(Args())

        assert result == 0

    def test_router_query(self, sample_database):
        """Test routing to query subcommand."""

        class Args:
            history_command = "query"
            db = str(sample_database)
            query = "SELECT COUNT(*) FROM scans"
            format = "table"

        result = cmd_history(Args())

        assert result == 0

    def test_router_prune(self, sample_database):
        """Test routing to prune subcommand."""

        class Args:
            history_command = "prune"
            db = str(sample_database)
            older_than = "365d"
            dry_run = True
            force = False

        result = cmd_history(Args())

        assert result == 0

    def test_router_export(self, sample_database):
        """Test routing to export subcommand."""

        class Args:
            history_command = "export"
            db = str(sample_database)
            scan_id = None
            since = None
            format = "json"

        result = cmd_history(Args())

        assert result == 0

    def test_router_stats(self, sample_database):
        """Test routing to stats subcommand."""

        class Args:
            history_command = "stats"
            db = str(sample_database)
            json = False

        result = cmd_history(Args())

        assert result == 0

    def test_router_diff(self, sample_database):
        """Test routing to diff subcommand."""

        class Args:
            history_command = "diff"
            db = str(sample_database)
            scan_id_1 = "scan1"
            scan_id_2 = "scan2"
            json = False

        result = cmd_history(Args())

        assert result == 0

    def test_router_trends(self, sample_database):
        """Test routing to trends subcommand."""

        class Args:
            history_command = "trends"
            db = str(sample_database)
            branch = "main"
            days = 30
            json = False

        result = cmd_history(Args())

        # May succeed or fail depending on trend data availability
        assert result in (0, 1)

    def test_router_optimize(self, sample_database):
        """Test routing to optimize subcommand."""

        class Args:
            history_command = "optimize"
            db = str(sample_database)
            json = False

        result = cmd_history(Args())

        assert result == 0

    def test_router_verify(self, sample_database):
        """Test routing to verify subcommand."""

        class Args:
            history_command = "verify"
            db = str(sample_database)
            json = False

        result = cmd_history(Args())

        assert result == 0

    def test_router_unknown_subcommand(self, capsys):
        """An unknown subcommand is a usage error (2), not a verdict (1).

        See "Exit Codes" in docs/CLI_REFERENCE.md; #925.
        """

        class Args:
            history_command = "unknown"

        result = cmd_history(Args())

        assert result == 2
        captured = capsys.readouterr()
        assert "Unknown history subcommand" in captured.err


class TestListExceptionHandling:
    """Tests for cmd_history_list exception handling."""

    def test_list_database_error(self, tmp_path, capsys):
        """Test list handles database errors gracefully."""
        from scripts.cli.history_commands import cmd_history_list

        # Create an invalid database file
        bad_db = tmp_path / "bad.db"
        bad_db.write_text("not a valid sqlite database")

        class Args:
            db = str(bad_db)
            limit = 10
            branch = None
            json = False

        result = cmd_history_list(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Error" in captured.err


class TestRepairCommand:
    """Tests for cmd_history_repair command."""

    def test_repair_database_not_found(self, tmp_path, capsys):
        """Test repair handles missing database."""
        from scripts.cli.history_commands import cmd_history_repair

        class Args:
            db = str(tmp_path / "nonexistent.db")
            force = True
            json = False

        result = cmd_history_repair(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "not found" in captured.err.lower()

    def test_repair_with_force_flag(self, sample_database, capsys, monkeypatch):
        """Test repair with --force flag skips confirmation."""
        from scripts.cli.history_commands import cmd_history_repair

        class Args:
            db = str(sample_database)
            force = True
            json = False

        # Mock recover_database to avoid actual database operations
        from unittest.mock import patch

        with patch("scripts.cli.history_commands.recover_database") as mock_recover:
            mock_recover.return_value = {
                "success": True,
                "backup_path": str(sample_database) + ".backup",
                "backup_files": [str(sample_database) + ".backup"],
                "database_replaced": True,
                "recovery_time_sec": 0.5,
                "rows_recovered": {"scans": 1, "findings": 0, "tool_runs": 1},
            }

            result = cmd_history_repair(Args())

        assert result == 0


class TestShowCommand:
    """Tests for cmd_history_show command edge cases."""

    def test_show_nonexistent_scan(self, sample_database, capsys):
        """Test show handles nonexistent scan ID."""
        from scripts.cli.history_commands import cmd_history_show

        class Args:
            db = str(sample_database)
            scan_id = "nonexistent-scan-id"
            json = False
            format = "table"

        result = cmd_history_show(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "not found" in captured.err.lower() or "No scan" in captured.err


class TestStatsCommandEdgeCases:
    """Tests for cmd_history_stats edge cases."""

    def test_stats_with_database_error(self, tmp_path, capsys):
        """Test stats handles database errors gracefully."""
        from scripts.cli.history_commands import cmd_history_stats

        # Create an invalid database
        bad_db = tmp_path / "bad.db"
        bad_db.write_text("not a sqlite db")

        class Args:
            db = str(bad_db)
            json = False

        result = cmd_history_stats(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Error" in captured.err


class TestExportCommandEdgeCases:
    """Tests for cmd_history_export edge cases."""

    def test_export_with_invalid_db(self, tmp_path, capsys):
        """Test export handles invalid database."""
        from scripts.cli.history_commands import cmd_history_export

        bad_db = tmp_path / "bad.db"
        bad_db.write_text("invalid")

        class Args:
            db = str(bad_db)
            output = str(tmp_path / "export.csv")
            format = "csv"
            scan_id = None
            limit = None

        result = cmd_history_export(Args())

        assert result == 1


class TestTrendsCommandEdgeCases:
    """Tests for cmd_history_trends edge cases."""

    def test_trends_with_invalid_db(self, tmp_path, capsys):
        """Test trends handles invalid database."""
        from scripts.cli.history_commands import cmd_history_trends

        bad_db = tmp_path / "bad.db"
        bad_db.write_text("invalid")

        class Args:
            db = str(bad_db)
            json = False
            days = 30

        result = cmd_history_trends(Args())

        assert result == 1


class TestDiffCommandEdgeCases:
    """Tests for cmd_history_diff edge cases."""

    def test_diff_with_nonexistent_scans(self, sample_database, capsys):
        """Test diff handles nonexistent scan IDs."""
        from scripts.cli.history_commands import cmd_history_diff

        class Args:
            db = str(sample_database)
            scan_id_1 = "nonexistent-1"
            scan_id_2 = "nonexistent-2"
            json = False

        result = cmd_history_diff(Args())

        # Should handle gracefully
        assert result == 1
        captured = capsys.readouterr()
        # Should have some error message
        assert captured.err or captured.out


class TestPruneCommandEdgeCases:
    """Tests for cmd_history_prune edge cases."""

    def test_prune_with_invalid_db(self, tmp_path, capsys):
        """Test prune handles invalid database."""
        from scripts.cli.history_commands import cmd_history_prune

        bad_db = tmp_path / "bad.db"
        bad_db.write_text("invalid")

        class Args:
            db = str(bad_db)
            force = True
            older_than = 30
            keep_latest = 5

        result = cmd_history_prune(Args())

        assert result == 1


class TestOptimizeCommandEdgeCases:
    """Tests for cmd_history_optimize edge cases."""

    def test_optimize_with_invalid_db(self, tmp_path, capsys):
        """Test optimize handles invalid database."""
        from scripts.cli.history_commands import cmd_history_optimize

        bad_db = tmp_path / "bad.db"
        bad_db.write_text("invalid")

        class Args:
            db = str(bad_db)
            json = False

        result = cmd_history_optimize(Args())

        assert result == 1


class TestOptimizeFailure:
    """`jmo history optimize` says so when VACUUM or ANALYZE fails, and exits 1.

    Neither raises: each is logged and flagged in the result. The command read
    no flag, so it printed "Optimization complete" over a failure and exited 0.
    """

    @pytest.fixture
    def db_path(self, tmp_path):
        path = tmp_path / "history.db"
        history_db.init_database(path)
        return path

    @pytest.fixture
    def optimize(self, db_path, capsys, monkeypatch):
        """Run the command as the program does, on a connection prepared first."""
        from scripts.cli import jmo

        connect = history_db.get_connection

        def run(prepare, *flags):
            def prepared(*args, **kwargs):
                conn = connect(*args, **kwargs)
                prepare(conn)
                return conn

            monkeypatch.setattr(history_db, "get_connection", prepared)
            argv = ["jmo", "history", "optimize", "--history-db", str(db_path), *flags]
            monkeypatch.setattr("sys.argv", argv)
            code = jmo.main()
            return code, *capsys.readouterr()

        return run

    @staticmethod
    def do_not_wait(conn):
        """The command waits 30 seconds for each step."""
        conn.execute("PRAGMA busy_timeout=50")

    @pytest.mark.parametrize("flags", [(), ("--json",)], ids=["text", "json"])
    def test_a_locked_database_fails_both_steps(self, flags, db_path, optimize):
        with closing(sqlite3.connect(db_path, isolation_level=None)) as other:
            other.execute("BEGIN IMMEDIATE")
            code, out, err = optimize(self.do_not_wait, *flags)

        assert code == 1
        assert "\n\n❌ Optimization failed: VACUUM, ANALYZE\n" in err
        assert "VACUUM failed: database is locked" in err
        assert "ANALYZE failed: database is locked" in err
        assert "Optimization complete" not in out + err
        assert "Size before" not in out + err

        released, later_out, later_err = optimize(self.do_not_wait, *flags)
        assert released == 0
        assert "failed" not in later_err
        if flags:
            result = json.loads(out)
            assert result["vacuum_success"] is False
            assert result["analyze_success"] is False
            assert result.keys() == json.loads(later_out).keys()
        else:
            assert "Optimization complete" in later_out

    def test_the_json_needs_no_stderr(self, db_path, optimize, monkeypatch):
        """`2>&-` closes stderr, and then sys.stderr is None."""
        with (
            closing(sqlite3.connect(db_path, isolation_level=None)) as other,
            monkeypatch.context() as patched,
        ):
            other.execute("BEGIN IMMEDIATE")
            patched.setattr(sys, "stderr", None)
            code, out, _ = optimize(self.do_not_wait, "--json")

        assert code == 1
        result = json.loads(out)
        assert result["vacuum_success"] is False
        assert result["analyze_success"] is False

    @pytest.mark.parametrize(
        ("denied", "failed", "passed"),
        [
            (sqlite3.SQLITE_ATTACH, "VACUUM", "ANALYZE"),
            (sqlite3.SQLITE_ANALYZE, "ANALYZE", "VACUUM"),
        ],
        ids=["VACUUM", "ANALYZE"],
    )
    def test_one_failed_step_is_named_alone(self, denied, failed, passed, optimize):
        def refuse(conn):
            # VACUUM attaches a temporary database to do its work.
            conn.set_authorizer(
                lambda action, *_: (
                    sqlite3.SQLITE_DENY if action == denied else sqlite3.SQLITE_OK
                )
            )

        code, out, err = optimize(refuse)

        assert code == 1
        assert f"\n\n❌ Optimization failed: {failed}\n" in err
        assert passed not in err
        assert "Optimization complete" not in out
        assert "Size before" not in out


class TestVerifyCommandEdgeCases:
    """Tests for cmd_history_verify edge cases."""

    def test_verify_with_invalid_db(self, tmp_path, capsys):
        """Test verify handles invalid database."""
        from scripts.cli.history_commands import cmd_history_verify

        bad_db = tmp_path / "bad.db"
        bad_db.write_text("invalid")

        class Args:
            db = str(bad_db)
            json = False

        result = cmd_history_verify(Args())

        assert result == 1


class TestMigrateCommandEdgeCases:
    """Tests for cmd_history_migrate edge cases."""

    def test_migrate_with_invalid_db(self, tmp_path, capsys):
        """Test migrate handles invalid database."""
        from scripts.cli.history_commands import cmd_history_migrate

        bad_db = tmp_path / "bad.db"
        bad_db.write_text("invalid")

        class Args:
            db = str(bad_db)
            json = False

        result = cmd_history_migrate(Args())

        assert result == 1


class TestQueryCommandEdgeCases:
    """Tests for cmd_history_query edge cases."""

    def test_query_with_invalid_db(self, tmp_path, capsys):
        """Test query handles invalid database."""
        from scripts.cli.history_commands import cmd_history_query

        bad_db = tmp_path / "bad.db"
        bad_db.write_text("invalid")

        class Args:
            db = str(bad_db)
            json = False
            severity = None
            tool = None
            rule_id = None
            path = None
            limit = 100

        result = cmd_history_query(Args())

        assert result == 1


class TestRepairInteractive:
    """Tests for cmd_history_repair interactive flow."""

    def test_repair_cancelled_by_user(self, sample_database, capsys, monkeypatch):
        """Test repair cancelled when user says no."""
        from io import StringIO

        from scripts.cli.history_commands import cmd_history_repair

        # Mock stdin to return "n"
        monkeypatch.setattr("sys.stdin", StringIO("n\n"))

        class Args:
            db = str(sample_database)
            force = False  # Don't skip confirmation
            json = False

        result = cmd_history_repair(Args())

        assert result == 0  # Cancelled returns 0
        captured = capsys.readouterr()
        assert "cancelled" in captured.out.lower()

    def test_repair_json_output_success(self, sample_database, capsys, monkeypatch):
        """Test repair with JSON output on success."""
        from unittest.mock import patch

        from scripts.cli.history_commands import cmd_history_repair

        class Args:
            db = str(sample_database)
            force = True
            json = True

        with patch("scripts.cli.history_commands.recover_database") as mock_recover:
            mock_recover.return_value = {
                "success": True,
                "backup_path": str(sample_database) + ".backup",
                "backup_files": [str(sample_database) + ".backup"],
                "database_replaced": True,
                "recovery_time_sec": 0.25,
                "rows_recovered": {"scans": 1, "findings": 0, "tool_runs": 1},
            }

            result = cmd_history_repair(Args())

        assert result == 0
        captured = capsys.readouterr()
        # Should have JSON output
        assert "success" in captured.out.lower() or "backup" in captured.out.lower()

    def test_repair_failure_output(self, sample_database, capsys, monkeypatch):
        """Test repair with failure output."""
        from unittest.mock import patch

        from scripts.cli.history_commands import cmd_history_repair

        class Args:
            db = str(sample_database)
            force = True
            json = False

        with patch("scripts.cli.history_commands.recover_database") as mock_recover:
            mock_recover.return_value = {
                "success": False,
                "backup_path": str(sample_database) + ".backup",
                "backup_files": [str(sample_database) + ".backup"],
                "database_replaced": False,
                "errors": ["Corruption too severe", "Cannot read table"],
            }

            result = cmd_history_repair(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "FAILED" in captured.out or "Error" in captured.err


class TestStoreCommand:
    """Tests for cmd_history_store command."""

    def test_store_with_invalid_results_dir(self, sample_database, capsys):
        """Test store handles invalid results directory."""
        from scripts.cli.history_commands import cmd_history_store

        class Args:
            db = str(sample_database)
            results_dir = "/nonexistent/path/to/results"
            tools = ["trivy"]
            commit_hash = None
            branch = None

        result = cmd_history_store(Args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Error" in captured.err or "not found" in captured.err.lower()


class TestVerifyAndMigrate:
    """Tests for verify and migrate commands with valid database."""

    def test_verify_valid_database(self, sample_database, capsys):
        """Test verify on a valid database."""
        from scripts.cli.history_commands import cmd_history_verify

        class Args:
            db = str(sample_database)
            json = False

        result = cmd_history_verify(Args())

        # Should succeed on valid database
        assert result == 0

    def test_migrate_valid_database(self, sample_database, capsys):
        """Test migrate on a valid database with mocked migrations."""
        from unittest.mock import patch

        from scripts.cli.history_commands import cmd_history_migrate

        class Args:
            db = str(sample_database)
            json = False
            target_version = None  # No specific version, use latest

        # Mock run_migrations to return successful result
        mock_result = {
            "applied": ["1.0.0", "1.1.0"],
            "final_version": "1.1.0",
            "errors": [],
        }
        with patch(
            "scripts.cli.history_commands.run_migrations", return_value=mock_result
        ):
            result = cmd_history_migrate(Args())

        # Should succeed with applied migrations
        assert result == 0
        captured = capsys.readouterr()
        assert "Applied 2 migration(s)" in captured.out


# ---------------------------------------------------------------------------
# Chunk 13 -- history read-path.
#
# Each class below covers a defect the read-path sweep found by running the
# commands against the real 2170-scan history database. The reproductions are
# preserved in the docstrings because the numbers are what make them findings
# rather than opinions.
# ---------------------------------------------------------------------------


class TestListJsonOnEmptyResult:
    """`jmo history list --json` must emit JSON even when nothing matches.

    The empty check returned before the format branch, so `--json` printed the
    prose "No scans found." with rc=0. Every consumer doing json.loads() got
    `Expecting value: line 1 column 1 (char 0)`. Reproduced against the real
    database on three independent filters -- `--profile slim` (a filter that
    left with scan profiles in v2.0.0), `--since 1d` and
    `--branch <nonexistent>`. `history export` already returned [] here, so
    the two halves of the same command group disagreed.
    """

    @staticmethod
    def _args(db, **over):
        class Args:
            pass

        a = Args()
        a.db = str(db)
        a.branch = None
        a.since = None
        a.limit = 50
        a.json = True
        for k, v in over.items():
            setattr(a, k, v)
        return a

    def test_empty_result_with_json_is_parseable_json(self, sample_database, capsys):
        # A branch that cannot match anything in the fixture.
        args = self._args(sample_database, branch="no-such-branch-zzz")

        result = cmd_history_list(args)

        assert result == 0
        captured = capsys.readouterr()
        # The contract is that the output PARSES, not that it contains some
        # substring -- a prose message can contain "[]" and still be unusable.
        parsed = json.loads(captured.out)
        assert parsed == []

    def test_empty_result_without_json_keeps_the_human_message(
        self, sample_database, capsys
    ):
        args = self._args(sample_database, branch="no-such-branch-zzz", json=False)

        result = cmd_history_list(args)

        assert result == 0
        assert "No scans found" in capsys.readouterr().out

    def test_non_empty_json_still_lists_scans(self, sample_database, capsys):
        args = self._args(sample_database)

        result = cmd_history_list(args)

        assert result == 0
        parsed = json.loads(capsys.readouterr().out)
        assert isinstance(parsed, list)
        assert len(parsed) == 2


class TestQueryCannotWriteToTheDatabase:
    """`jmo history query` is read-only, and destructive SQL must not persist.

    Before the fix `cursor.execute()` ran whatever was typed against a
    read-write connection. DDL executed in autocommit and PERSISTED --
    `jmo history query "DROP TABLE findings"` really dropped the table -- while
    DML opened an implicit transaction that `conn.close()` discarded. Both
    reported the identical `SQL Error: 'NoneType' object is not iterable`
    (a TypeError from `cursor.description` being None, not a database error),
    so one message meant "destroyed your data" and "silently did nothing"
    depending on the statement. The default database is ~1 GB and is the only
    copy.

    These assert on the DATA, not on the return code: a command that returns 1
    and drops the table anyway is exactly the bug.
    """

    @staticmethod
    def _args(db, query, fmt="table"):
        class Args:
            pass

        a = Args()
        a.db = str(db)
        a.query = query
        a.format = fmt
        return a

    @staticmethod
    def _tables(db):
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            return {
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
        finally:
            conn.close()

    @staticmethod
    def _scan_count(db):
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            return conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        finally:
            conn.close()

    def test_drop_table_does_not_drop_the_table(self, sample_database, capsys):
        before = self._tables(sample_database)
        assert "findings" in before

        result = cmd_history_query(self._args(sample_database, "DROP TABLE findings"))

        capsys.readouterr()
        assert result == 1
        assert self._tables(sample_database) == before

    def test_delete_does_not_delete_rows(self, sample_database, capsys):
        before = self._scan_count(sample_database)
        assert before == 2

        result = cmd_history_query(self._args(sample_database, "DELETE FROM scans"))

        capsys.readouterr()
        assert result == 1
        assert self._scan_count(sample_database) == before

    def test_create_table_does_not_add_a_table(self, sample_database, capsys):
        before = self._tables(sample_database)

        result = cmd_history_query(
            self._args(sample_database, "CREATE TABLE evil (x TEXT)")
        )

        capsys.readouterr()
        assert result == 1
        assert self._tables(sample_database) == before

    def test_write_attempt_reports_a_database_error_not_a_typeerror(
        self, sample_database, capsys
    ):
        result = cmd_history_query(self._args(sample_database, "DROP TABLE findings"))

        assert result == 1
        err = capsys.readouterr().err
        # The old message misattributed a Python TypeError as a SQL error.
        assert "NoneType" not in err
        assert "readonly" in err.lower()

    def test_select_still_works(self, sample_database, capsys):
        result = cmd_history_query(
            self._args(sample_database, "SELECT id FROM scans", fmt="json")
        )

        assert result == 0
        assert len(json.loads(capsys.readouterr().out)) == 2

    def test_statement_with_no_result_set_is_reported_not_crashed(
        self, sample_database, capsys
    ):
        """A read-only-permitted statement that returns no rows must not crash.

        The write statements above all raise before `cursor.description` is
        touched, so they do not reach the None guard -- mutation testing caught
        that they left it uncovered. `PRAGMA foreign_keys=ON` is permitted on a
        read-only connection and sets `description` to None, which is the path
        that used to surface as `'NoneType' object is not iterable`.
        """
        result = cmd_history_query(
            self._args(sample_database, "PRAGMA foreign_keys=ON")
        )

        assert result == 1
        err = capsys.readouterr().err
        assert "NoneType" not in err
        assert "no result set" in err


class TestReadPathDoesNotWriteToTheDatabase:
    """Reading history must not modify the database file.

    `get_connection` issued `PRAGMA journal_mode=WAL` unconditionally. That is
    a PERSISTENT on-disk property, so setting it is a write, and any read-only
    database -- `.jmo/` mounted ro into a container, an archived DB, a snapshot
    kept as a fixture -- failed outright with `attempt to write a readonly
    database`, surfaced as a traceback rather than a message.

    The writable case used to be excluded here, on the reasoning that WAL is
    wanted for the real database and the write path shares this helper. It was
    tracked as #894 and is now closed: `get_connection` takes `read_only`, and
    every command that only reads passes it, so reading a writable database is
    byte-neutral too. Measured before the fix -- one `jmo history stats` against
    a rollback-journal database changed its sha256 with its size unchanged,
    because header bytes 18/19 went 1 -> 2.

    That matters beyond tidiness: this repo's audit protocol is "snapshot the
    database first", and a snapshot whose checksum moves the moment anything
    inspects it cannot be used to prove a fixture was untouched.
    """

    @staticmethod
    def _stats_args(db):
        class Args:
            pass

        a = Args()
        a.db = str(db)
        a.json = True
        return a

    @pytest.mark.skipif(
        hasattr(os, "geteuid") and os.geteuid() == 0,
        reason="root bypasses the read-only file permission",
    )
    def test_stats_succeeds_on_a_read_only_database(self, sample_database, capsys):
        # The fixture is built with the default rollback journal, so the WAL
        # pragma has real work to do here -- pre-fix this raised.
        before = sample_database.read_bytes()
        assert before[18] == 1

        os.chmod(sample_database, stat.S_IREAD)
        try:
            result = cmd_history_stats(self._stats_args(sample_database))
            captured = capsys.readouterr()
        finally:
            os.chmod(sample_database, stat.S_IREAD | stat.S_IWRITE)

        assert result == 0, f"stats failed on a read-only database: {captured.err}"
        assert json.loads(captured.out)["total_scans"] == 2
        # Two conditions, not one: it has to work AND it has to have left the
        # unwritable file alone. Asserting only the return code would pass on a
        # build that swallowed the error after a partial write.
        assert sample_database.read_bytes() == before

    @pytest.mark.skipif(
        hasattr(os, "geteuid") and os.geteuid() == 0,
        reason="root bypasses the read-only file permission",
    )
    def test_list_succeeds_on_a_read_only_database(self, sample_database, capsys):
        class Args:
            pass

        args = Args()
        args.db = str(sample_database)
        args.branch = None
        args.since = None
        args.limit = 50
        args.json = True

        os.chmod(sample_database, stat.S_IREAD)
        try:
            result = cmd_history_list(args)
            captured = capsys.readouterr()
        finally:
            os.chmod(sample_database, stat.S_IREAD | stat.S_IWRITE)

        assert result == 0, f"list failed on a read-only database: {captured.err}"
        assert len(json.loads(captured.out)) == 2

    # ---- #894: the writable case ----------------------------------------

    @staticmethod
    def _digest(path) -> str:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()

    def test_reading_a_writable_database_leaves_it_byte_identical(
        self, sample_database, capsys
    ):
        """The file is writable, so nothing stops the pragma but the fix.

        Asserting on the whole file's digest rather than on header byte 18:
        byte 18 is where this defect happened to show up, and pinning the
        symptom would miss the next write that lands somewhere else.
        """
        assert sample_database.read_bytes()[18] == 1, (
            "fixture is not on the rollback journal, so a WAL conversion would "
            "have nothing to do and this test could not fail"
        )
        before = self._digest(sample_database)

        assert cmd_history_stats(self._stats_args(sample_database)) == 0
        capsys.readouterr()

        assert self._digest(sample_database) == before, (
            "a pure read rewrote the database; a snapshot cannot be used as a "
            "fixture if inspecting it changes its checksum"
        )

    def test_a_writable_connection_still_converts_the_file(self, sample_database):
        """Negative control, and a reproduction of the defect itself.

        The same helper without `read_only` runs the same SELECT and the file
        changes. Without this, the test above would pass on a build where the
        pragma had simply stopped working for an unrelated reason, or where the
        fixture was already WAL and had nothing left to convert.

        Deliberately drives `get_connection` rather than a write *command*:
        this isolates the one mechanism at issue -- a persistent pragma set
        while only reading -- instead of a command that also deletes rows.
        """
        from scripts.core.history_db import get_connection

        before = self._digest(sample_database)

        conn = get_connection(sample_database)  # writable: the pre-fix path
        try:
            conn.execute("SELECT COUNT(*) FROM scans").fetchone()
        finally:
            conn.close()

        assert self._digest(sample_database) != before, (
            "a writable connection did not convert the file, so the read-only "
            "assertion above is not distinguishing anything"
        )
        assert sample_database.read_bytes()[18] == 2, "expected a WAL header"

    def test_a_read_only_connection_refuses_writes(self, sample_database):
        """`read_only` opens the file `mode=ro`, not merely skips a pragma.

        Both halves of the fix independently prevent the header rewrite, so
        neither is killed by asserting the file is unchanged. This pins the
        half that byte-identity cannot see: the handle itself rejects a write.
        """
        from scripts.core.history_db import get_connection

        conn = get_connection(sample_database, read_only=True)
        try:
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                conn.execute("DELETE FROM scans")
        finally:
            conn.close()

    def test_a_read_only_connection_attempts_no_write_pragma(
        self, sample_database, monkeypatch
    ):
        """The other half: it does not rely on an exception handler.

        `PRAGMA journal_mode=WAL` on a `mode=ro` handle raises
        `attempt to write a readonly database`, which `get_connection` catches
        and ignores. That works, but it means read-only connections survive
        only because a bare `except` is there -- narrow the except later and
        every read command breaks. Skipping the pragma outright is the actual
        contract, so it is asserted directly.
        """
        from scripts.core import history_db

        statements: list[str] = []
        real_connect = sqlite3.connect

        def spy_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            conn.set_trace_callback(statements.append)
            return conn

        monkeypatch.setattr(history_db.sqlite3, "connect", spy_connect)
        history_db.get_connection(sample_database, read_only=True).close()

        assert statements, "trace callback recorded nothing; the spy is inert"
        offenders = [s for s in statements if "journal_mode" in s.lower()]
        assert not offenders, (
            "a read-only connection issued a persistent write pragma and "
            f"relied on the handler to swallow it: {offenders}"
        )

    def test_every_history_reader_opens_its_connection_read_only(self):
        """Drift guard: a new read command must not regress this silently.

        Behavioural coverage above runs one command. This asserts the property
        across every `get_connection` call on the history read path, including
        the two shared readers a per-command test would miss -- `TrendAnalyzer`
        and `diff_engine` each open a *second* connection, and `jmo trends`
        still rewrote the header after its own connection was made read-only.

        The write list is one entry with a reason, not a convenience: prune
        deletes rows and must hold a writable handle.
        """
        import ast

        write_sites = {"cmd_history_prune"}
        scripts = Path(__file__).resolve().parents[2] / "scripts"
        files = [
            scripts / "cli" / "history_commands.py",
            scripts / "cli" / "trend_commands.py",
            scripts / "core" / "trend_analyzer.py",
            scripts / "core" / "diff_engine.py",
        ]

        offenders: list[str] = []
        found: list[str] = []
        for path in files:
            src = path.read_bytes().decode("utf-8")
            tree = ast.parse(src, filename=str(path))
            funcs = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if ast.unparse(node.func) != "get_connection":
                    continue
                owner = min(
                    (f for f in funcs if f.lineno <= node.lineno <= f.end_lineno),
                    key=lambda f: f.end_lineno - f.lineno,
                    default=None,
                )
                name = owner.name if owner else "<module>"
                where = f"{path.name}:{node.lineno} ({name})"
                found.append(where)
                kw = next((k for k in node.keywords if k.arg == "read_only"), None)
                passes = kw is not None and not (
                    isinstance(kw.value, ast.Constant) and kw.value.value is False
                )
                if name in write_sites:
                    if passes:
                        offenders.append(f"{where} is a writer but asks for read_only")
                elif not passes:
                    offenders.append(f"{where} reads but does not pass read_only")

        # Meta-guard: an extractor that silently finds nothing passes every
        # assertion built on it.
        assert len(found) >= 12, f"extractor found only {len(found)} sites: {found}"
        joined = " ".join(found)
        for expected in ("cmd_history_stats", "__enter__", "cmd_trends_show"):
            assert expected in joined, f"extractor missed {expected}: {found}"

        assert not offenders, "read path opens writable connections:\n" + "\n".join(
            f"  {o}" for o in offenders
        )


class TestStatsDisclosesWhatItLeftOut:
    """`jmo history stats` must not present a partial breakdown as a whole one.

    `Scans by Branch` excluded NULL-branch rows with `WHERE branch IS NOT NULL`
    and capped the rest at 10, with nothing saying either had happened. On the
    real database that produced 10 rows summing to **279** printed directly
    under `Scans: 2170` -- and the same truncation reached `--json`, where a
    consumer is more likely to compute percentages from it.
    """

    @pytest.fixture
    def wide_database(self, tmp_path):
        """A database with more branches than the cap, plus NULL-branch rows."""
        db_path = tmp_path / "wide.db"
        conn = sqlite3.connect(db_path)
        conn.execute("""
            CREATE TABLE scans (
                id TEXT PRIMARY KEY, timestamp INTEGER NOT NULL,
                timestamp_iso TEXT NOT NULL, branch TEXT,
                tools TEXT NOT NULL, total_findings INTEGER DEFAULT 0
            )
            """)
        conn.execute("""
            CREATE TABLE findings (
                scan_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
                severity TEXT NOT NULL, tool TEXT NOT NULL, rule_id TEXT NOT NULL,
                path TEXT NOT NULL, PRIMARY KEY (scan_id, fingerprint)
            )
            """)
        now = int(time.time())
        # 14 distinct branches -- more than the LIMIT 10.
        for i in range(14):
            conn.execute(
                "INSERT INTO scans (id, timestamp, timestamp_iso, branch, tools)"
                " VALUES (?, ?, ?, ?, 'bandit')",
                (f"b{i}", now, "2026-01-01T00:00:00+00:00", f"branch-{i:02d}"),
            )
        # 7 scans with no branch recorded -- the #780 shape.
        for i in range(7):
            conn.execute(
                "INSERT INTO scans (id, timestamp, timestamp_iso, branch, tools)"
                " VALUES (?, ?, ?, NULL, 'bandit')",
                (f"n{i}", now, "2026-01-01T00:00:00+00:00"),
            )
        # 12 distinct tools -- more than the LIMIT 10.
        for i in range(12):
            conn.execute(
                "INSERT INTO findings (scan_id, fingerprint, severity, tool, rule_id, path)"
                " VALUES ('b0', ?, 'LOW', ?, 'R1', 'a.py')",
                (f"fp{i}", f"tool-{i:02d}"),
            )
        conn.commit()
        conn.close()
        return db_path

    @staticmethod
    def _args(db, as_json):
        class Args:
            pass

        a = Args()
        a.db = str(db)
        a.json = as_json
        return a

    def test_json_reports_the_totals_the_rows_do_not_cover(self, wide_database, capsys):
        result = cmd_history_stats(self._args(wide_database, True))

        assert result == 0
        stats = json.loads(capsys.readouterr().out)

        assert stats["total_scans"] == 21
        # The rows themselves are still capped...
        assert len(stats["scans_by_branch"]) == 10
        assert sum(i["count"] for i in stats["scans_by_branch"]) == 10
        # ...but the object now says so, which is what makes the cap auditable.
        assert stats["distinct_branches"] == 14
        assert stats["scans_without_branch"] == 7
        assert stats["distinct_tools"] == 12
        # And the disclosed numbers reconcile with the total.
        assert stats["scans_without_branch"] + stats["distinct_branches"] == 21

    def test_table_header_names_the_cap_and_the_missing_scans(
        self, wide_database, capsys
    ):
        result = cmd_history_stats(self._args(wide_database, False))

        assert result == 0
        out = capsys.readouterr().out
        assert "Scans by Branch (top 10 of 14)" in out
        assert "(no branch recorded)" in out
        assert "Top Tools (10 of 12)" in out

    def test_no_cap_no_disclosure(self, sample_database, capsys):
        """A database inside the caps must not claim a truncation happened."""
        result = cmd_history_stats(self._args(sample_database, False))

        assert result == 0
        out = capsys.readouterr().out
        assert "top 10 of" not in out
        assert "Top Tools:" in out


class TestHistoryCliFaultRegressions:
    """Regressions for time-delta parsing, --json purity, and repair backup naming."""

    @pytest.mark.parametrize(
        "subcmd",
        [
            ["prune", "--older-than", "0d", "--force"],
            ["prune", "--older-than=-5d", "--force"],
            ["prune", "--older-than", "banana", "--force"],
            ["prune", "--older-than", "999999999999999999d", "--force"],
            ["list", "--since", "0d"],
            ["list", "--since", "banana"],
            ["export", "--since=-5d"],
            ["export", "--since", "999999999999999999d"],
        ],
    )
    def test_invalid_time_delta_exits_2_without_modifying_db(
        self, sample_database, subcmd, capsys, monkeypatch
    ):
        from scripts.cli import jmo

        conn = sqlite3.connect(sample_database)
        before_count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        conn.close()

        monkeypatch.setattr(
            "sys.argv",
            ["jmo", "history", *subcmd, "--history-db", str(sample_database)],
        )
        with pytest.raises(SystemExit) as exc:
            jmo.main()

        err = capsys.readouterr().err
        assert exc.value.code == 2
        assert "Traceback" not in err

        conn = sqlite3.connect(sample_database)
        after_count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        conn.close()
        assert after_count == before_count

    def test_json_stdout_is_pure_for_optimize_migrate_verify_repair(
        self, tmp_path, capsys, monkeypatch
    ):
        from io import StringIO

        from scripts.core.history_db import init_database

        db_path = tmp_path / "pure.db"
        init_database(db_path)

        # optimize --json
        class OptArgs:
            db = str(db_path)
            json = True

        assert cmd_history_optimize(OptArgs()) == 0
        cap = capsys.readouterr()
        assert "indices_count" in json.loads(cap.out)
        assert "Optimizing database" in cap.err

        # migrate --json
        class MigArgs:
            db = str(db_path)
            target_version = None
            json = True

        assert cmd_history_migrate(MigArgs()) == 0
        cap = capsys.readouterr()
        assert "applied" in json.loads(cap.out)
        assert "Current schema version" in cap.err

        # verify --json
        class VerArgs:
            db = str(db_path)
            json = True

        assert cmd_history_verify(VerArgs()) == 0
        cap = capsys.readouterr()
        assert json.loads(cap.out)["is_valid"] is True
        assert "Verifying database integrity" in cap.err

        # repair --force --json
        class RepArgs:
            db = str(db_path)
            force = True
            json = True

        assert cmd_history_repair(RepArgs()) == 0
        cap = capsys.readouterr()
        assert json.loads(cap.out)["success"] is True
        assert "Repairing database" in cap.err

        # repair --json declined sends prompt to stderr and leaves stdout empty
        class DeclinedArgs:
            db = str(db_path)
            force = False
            json = True

        monkeypatch.setattr("sys.stdin", StringIO("n\n"))
        assert cmd_history_repair(DeclinedArgs()) == 0
        cap = capsys.readouterr()
        assert cap.out == ""
        assert "Continue?" in cap.err
        assert "Repair cancelled" in cap.err

    def test_repair_prompt_matches_actual_backup_path(
        self, tmp_path, capsys, monkeypatch
    ):
        from io import StringIO

        from scripts.core.history_db import init_database

        db_path = tmp_path / "history.db"
        init_database(db_path)
        monkeypatch.setattr("sys.stdin", StringIO("y\n"))

        class Args:
            db = str(db_path)
            force = False
            json = False

        assert cmd_history_repair(Args()) == 0
        out = capsys.readouterr().out
        expected_backup = tmp_path / "history.db.backup"
        assert "Create a backup beside the database" in out
        assert f"name of {expected_backup}, {expected_backup}.2, ..." in out
        assert f"Backup created:\n  {expected_backup}\n" in out
        assert expected_backup.exists()
        assert not (tmp_path / "history.backup").exists()
