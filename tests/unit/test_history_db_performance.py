#!/usr/bin/env python3
"""
Performance benchmark tests for SQLite historical storage.

Phase 1.1: Performance validation for v1.0.0 release.

Tests cover:
- Large scan storage (10k+ findings)
- Query performance (10k scans)
- Vacuum operations
- Export pagination
- Memory usage

Performance Targets (declared in tests/performance/__init__.py, not in
CLAUDE.md -- see #742):
    Ideal targets (fast CI/Linux):
    - Single scan insert: <50ms
    - History list (10k scans): <100ms
    - Trend analysis (30 days): <200ms
    - Large scan (10k findings): <500ms

    Acceptable thresholds (cross-platform compatibility):
    - Single scan insert: <200ms
    - History list (10k scans): <500ms
    - Trend analysis (30 days): <500ms
    - Large scan (10k findings): <2s

Platform Performance Notes:
    - Linux CI (GitHub Actions): Fastest, typically meets ideal targets
    - macOS CI: ~30-50% slower than Linux due to file system differences
    - Windows dev machines: ~100-200% slower due to NTFS, anti-virus, etc.

These tests are designed to catch major regressions (10x+ slowdowns) while
accommodating normal platform variance. Ideal targets are documented for
reference when optimizing performance.
"""

import itertools
import json
import sqlite3
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from scripts.core.history_db import (
    batch_insert_findings,
    batch_insert_findings_optimized,
    get_connection,
    get_scan_by_id,
    init_database,
    list_scans,
    recalculate_scan_counts,
    store_scan,
    upsert_findings_batch,
)
from tests.conftest import LATENCY_SAMPLES, median_seconds_with_setup

# ============================================================================
# Fixtures
# ============================================================================


@pytest.fixture
def perf_db(tmp_path):
    """Create performance test database."""
    db_path = tmp_path / "perf.db"
    init_database(db_path)
    return db_path


@contextmanager
def seeding(db_path: Path):
    """Hold a connection on ``db_path`` open while a test seeds it.

    `store_scan` opens and closes two connections per call (`init_database`'s,
    then its own), and in WAL mode the last connection to close checkpoints and
    fsyncs: 6 device flushes per scan on a real disk, which stalled every
    process on a disk shared with other work. With this one open, no close is
    the last, and WAL checkpoints every 1000 pages instead. Measured on a
    virtual disk, 300 scans: 1800 flushes -> 29, 3.4 -> 1.0 ms per scan.
    Leaving the block is the last close, so the database file holds every row
    afterwards, as it did with a checkpoint per scan.
    """
    keeper = sqlite3.connect(db_path)
    keeper.execute("SELECT count(*) FROM scans").fetchone()  # joins the WAL
    try:
        yield
    finally:
        keeper.close()


@pytest.fixture
def large_findings_set():
    """Generate 10,000 test findings for performance testing."""
    findings = []
    for i in range(10000):
        findings.append(
            {
                "id": f"fp_{i}",
                "schemaVersion": "1.2.0",
                "severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"][i % 5],
                "ruleId": f"TEST-{i % 100}",
                "tool": {"name": "test", "version": "1.0.0"},
                "location": {"path": f"file_{i % 1000}.py", "startLine": i % 500},
                "message": f"Test finding {i}",
            }
        )
    return findings


# ============================================================================
# Large Scan Storage Performance
# ============================================================================


@pytest.mark.benchmark
@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Windows GitHub Actions runners exhibit highly variable file-system "
    "performance (8s target observed at 20+s in CI). Mirrors the same skip "
    "pattern as test_single_scan_insert_performance. Test runs reliably on "
    "Linux/macOS CI to catch regressions.",
)
def test_large_scan_storage_performance(perf_db, large_findings_set, tmp_path):
    """
    Test storing scan with 10,000 findings.

    Performance targets:
    - Ideal: <500ms (Linux CI)
    - Acceptable: <2s (macOS, fast Windows)
    - Cross-platform threshold: <8s (Linux/macOS — Windows skipped, see decorator)

    Note: Performance varies significantly across platforms:
    - Fast CI (Linux): ~400-500ms
    - macOS 3.11 CI: ~695ms
    - Windows dev machines: ~800-1500ms typical, 3-5s on heavy I/O
    - Windows GitHub Actions: 15-25s observed (skipped via skipif)

    Threshold set to 8s to accommodate Linux/macOS while catching major regressions.
    """
    # Create results directory
    results_dir = tmp_path / "results_large"
    summaries = results_dir / "summaries"
    summaries.mkdir(parents=True)

    # Write findings
    findings_file = summaries / "findings.json"
    findings_data = {
        "meta": {"jmo_version": "1.0.0"},
        "findings": large_findings_set,
    }
    findings_file.write_text(json.dumps(findings_data))

    # Measure insert time
    start = time.time()
    scan_id = store_scan(
        results_dir=results_dir,
        tools=["test"],
        db_path=perf_db,
        commit_hash="abc123",
        branch="main",
    )
    elapsed = time.time() - start

    # Assertions
    assert scan_id is not None
    # Threshold: 8s accommodates Windows disk I/O variance (observed: 4-5s)
    # while still catching major regressions. Linux/macOS: 400-700ms typical.
    assert elapsed < 8.0, (
        f"Large scan storage took {elapsed:.2f}s (target: <8s, ideal: <2s)"
    )

    # Verify retrieval performance
    start = time.time()
    conn = sqlite3.connect(perf_db)
    conn.row_factory = sqlite3.Row
    scan = get_scan_by_id(conn, scan_id)
    elapsed_retrieval = time.time() - start
    conn.close()

    assert scan is not None
    assert scan["total_findings"] == 10000
    assert elapsed_retrieval < 0.1  # <100ms retrieval


@pytest.mark.benchmark
@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Windows GitHub Actions runners exhibit highly variable file-system "
    "performance (200ms target observed at 700-1500ms in CI). The sibling test "
    "test_history_list_performance_10k_scans is already skipped here for the "
    "same reason. Test runs reliably on Linux/macOS CI to catch regressions.",
)
def test_single_scan_insert_performance(tmp_path):
    """
    Test single scan insert performance: a median over fresh databases.

    Performance requirement (tests/performance/__init__.py):
    - Single scan insert: <50ms ideal. The asserted budget is the RUNNER's,
      not that ideal -- see the comment above the assertion (#1256).
    """
    # Create minimal scan with 100 findings
    results_dir = tmp_path / "results_single"
    summaries = results_dir / "summaries"
    summaries.mkdir(parents=True)

    findings = [
        {
            "id": f"fp_{i}",
            "schemaVersion": "1.2.0",
            "severity": "MEDIUM",
            "ruleId": "TEST-001",
            "tool": {"name": "test", "version": "1.0.0"},
            "location": {"path": "file.py", "startLine": i},
            "message": f"Finding {i}",
        }
        for i in range(100)
    ]

    findings_file = summaries / "findings.json"
    findings_file.write_text(json.dumps({"findings": findings}))

    # A MEDIAN over fresh databases, not one sample (#742, #1256).
    #
    # `store_scan` writes a row, so re-running it against one database measures
    # a growing table rather than an insert into an empty one.
    # `median_seconds_with_setup` builds a fresh database per sample and keeps
    # that cost off the clock.
    def _fresh_db():
        db_path = tmp_path / f"single_{next(_counter)}.db"
        init_database(db_path)
        return db_path

    stored: list[str | None] = []

    def _store(db_path):
        stored.append(
            store_scan(
                results_dir=results_dir,
                tools=["trivy", "semgrep"],
                db_path=db_path,
                commit_hash="def456",
                branch="main",
            )
        )

    elapsed = median_seconds_with_setup(_fresh_db, _store)

    # Every sample must have stored a scan, or the median timed a failure path.
    assert len(stored) == LATENCY_SAMPLES
    assert all(scan_id is not None for scan_id in stored)
    # Threshold: 1.0s, and the number is the RUNNER's (#1256). The 2026-09-14
    # nightly failed the old 200ms budget at **311ms** on ONE cold sample on
    # ubuntu. Locally the same insert is a **15.5 / 15.6 / 15.4ms** median of
    # LATENCY_SAMPLES (Windows, 2026-09-23): a 20x spread, because this region
    # is fsync-bound SQLite I/O -- the sibling benchmark_1 measured 8.8x on the
    # same insert (#1120). 1.0s is 3.2x the slowest observed value, the bar
    # test_perf_budget_hygiene.py records; it is deliberately loose against a
    # median, which runs below a cold sample on the same machine.
    assert elapsed < 1.0, (
        f"Single scan insert took {elapsed * 1000:.1f}ms (median of "
        f"{LATENCY_SAMPLES}, expected <1000ms). Target: <50ms ideal, "
        f"~15ms local, 311ms observed on one cold GitHub-runner sample"
    )


# ============================================================================
# Query Performance with Large Datasets
# ============================================================================


@pytest.mark.benchmark
@pytest.mark.slow
# 20 minutes. Was 600 s, which this test outgrew on Linux CI as well: it is the
# cause of the intermittent `ubuntu-latest Shard 4/4` failure seen on #799, #826,
# #827 and #830 (issue #828), where a pytest-timeout dump replaces the summary
# line so the log appears to contain no pytest output at all.
#
# Measured on an idle dev machine (fast NVMe, no coverage instrumentation):
# 300 scans in 5.7 s, i.e. **~3.2 minutes** for 10 000. CI adds coverage tracing
# and shared-runner contention on top of that, which puts the real cost within a
# small factor of the old 10-minute cap -- hence "intermittent" rather than
# "always". 20 minutes restores headroom while the job's own `timeout-minutes:
# 30` stays the backstop for a genuinely hung test.
#
# Most of that cost was device flushes, not the 10 000 transactions: 6 per scan,
# 60 000 for the loop (see `seeding`, which removes them). The whole test now
# takes 11 s, 13 s under coverage. Reusing one results directory saves only 7%,
# and WAL was already on.
@pytest.mark.timeout(1200)
@pytest.mark.skipif(
    sys.platform == "win32",
    reason="10k mkdir+write+SQLite-insert on Windows NTFS exceeds the timeout; "
    "test validates SQLite query perf and runs on Linux/macOS CI",
)
def test_history_list_performance_10k_scans(perf_db, tmp_path):
    """
    Test list_scans() performance with 10k scans (target: <500ms).

    Performance requirement (tests/performance/__init__.py):
    - History list (10k scans): <100ms ideal, <500ms acceptable

    Note: This test inserts 10k scans first, which is the bulk of the time.
    The query itself is fast, but platform I/O variance affects total time.
    """
    # Insert 10,000 minimal scans
    with seeding(perf_db):
        for i in range(10000):
            results_dir = tmp_path / f"results_{i}"
            summaries = results_dir / "summaries"
            summaries.mkdir(parents=True)

            findings_file = summaries / "findings.json"
            findings_file.write_text('{"findings": []}')

            store_scan(
                results_dir=results_dir,
                tools=["trivy"],
                db_path=perf_db,
                commit_hash=f"commit_{i}",
                branch="main" if i % 2 == 0 else "dev",
            )

    # Measure query time
    conn = sqlite3.connect(perf_db)
    conn.row_factory = sqlite3.Row

    start = time.time()
    scans = list(list_scans(conn, branch="main", limit=10000))
    elapsed = time.time() - start

    conn.close()

    # Assertions
    assert len(scans) == 5000  # Half are on main branch
    assert elapsed < 0.5, f"History list query took {elapsed:.3f}s (target: <500ms)"


@pytest.mark.benchmark
def test_trend_analysis_query_performance(perf_db, tmp_path):
    """
    Test trend analysis query performance (target: <200ms).

    Performance requirement (tests/performance/__init__.py):
    - Trend analysis (30 days): <200ms
    """
    # Insert 50 scans with time series data
    import time as time_module

    base_time = int(time_module.time())

    for i in range(50):
        results_dir = tmp_path / f"results_{i}"
        summaries = results_dir / "summaries"
        summaries.mkdir(parents=True)

        # Create findings with severity distribution
        findings = [
            {
                "id": f"fp_{i}_{j}",
                "severity": ["CRITICAL", "HIGH", "MEDIUM"][j % 3],
                "ruleId": "TEST-001",
                "tool": {"name": "test", "version": "1.0.0"},
                "location": {"path": "file.py", "startLine": j},
                "message": "Test",
            }
            for j in range(20)
        ]

        findings_file = summaries / "findings.json"
        findings_file.write_text(json.dumps({"findings": findings}))

        # Store with timestamps spread over 30 days
        scan_id = store_scan(
            results_dir=results_dir,
            tools=["trivy"],
            db_path=perf_db,
            commit_hash=f"commit_{i}",
            branch="main",
        )

        # Manually update timestamp to simulate 30-day spread
        conn = sqlite3.connect(perf_db)
        timestamp = base_time - ((49 - i) * 86400 // 2)  # 30 days spread
        conn.execute(
            "UPDATE scans SET timestamp = ? WHERE id = ?", (timestamp, scan_id)
        )
        conn.commit()
        conn.close()

    # Measure trend analysis query time
    conn = sqlite3.connect(perf_db)
    conn.row_factory = sqlite3.Row

    start = time.time()
    # Simulate trend analysis query (get all scans + findings)
    scans = list(
        list_scans(conn, branch="main", since=base_time - 30 * 86400, limit=1000)
    )
    for scan in scans:
        findings = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ?", (scan["id"],)
        ).fetchall()
    elapsed = time.time() - start

    conn.close()

    # Assertions
    assert len(scans) == 50
    assert elapsed < 0.2  # <200ms target


# ============================================================================
# Vacuum Performance
# ============================================================================


@pytest.mark.benchmark
@pytest.mark.slow
@pytest.mark.timeout(300)  # 5 minutes - creates 1000 dirs, slow on Windows
def test_vacuum_on_large_database(perf_db, tmp_path):
    """
    Test VACUUM operation on database with 1000+ scans.

    Tests:
    - Insert 1000 scans
    - Delete 500 scans
    - Run vacuum
    - Verify file size reduced
    - Verify queries still fast
    """
    # Insert 1000 scans
    scan_ids = []
    with seeding(perf_db):
        for i in range(1000):
            results_dir = tmp_path / f"results_{i}"
            summaries = results_dir / "summaries"
            summaries.mkdir(parents=True)

            findings_file = summaries / "findings.json"
            findings_file.write_text('{"findings": []}')

            scan_id = store_scan(
                results_dir=results_dir,
                tools=["trivy"],
                db_path=perf_db,
                commit_hash=f"commit_{i}",
                branch="main",
            )
            scan_ids.append(scan_id)

    # Get initial file size: after `seeding`, so every row is in the file, not
    # in the write-ahead log
    initial_size = perf_db.stat().st_size

    # Delete 500 scans
    conn = sqlite3.connect(perf_db)
    for scan_id in scan_ids[:500]:
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    conn.commit()
    conn.close()

    # Run vacuum (VACUUM command)
    start = time.time()
    conn = sqlite3.connect(perf_db)
    conn.execute("VACUUM")
    conn.close()
    vacuum_time = time.time() - start

    # Verify file size reduced
    final_size = perf_db.stat().st_size
    assert final_size < initial_size

    # Verify queries still fast
    conn = sqlite3.connect(perf_db)
    conn.row_factory = sqlite3.Row

    start = time.time()
    scans = list(list_scans(conn, branch="main", limit=1000))
    query_time = time.time() - start

    conn.close()

    assert len(scans) == 500  # Only 500 remaining
    assert query_time < 0.1  # Queries still fast after vacuum
    assert vacuum_time < 2.0  # Vacuum completes in reasonable time


# ============================================================================
# Export Performance
# ============================================================================


@pytest.mark.benchmark
@pytest.mark.slow
@pytest.mark.timeout(300)  # 5 minutes - creates 1000 dirs, slow on Windows
def test_export_pagination_for_large_datasets(perf_db, tmp_path):
    """
    Test exporting 1,000 scans without memory issues.

    Note: Reduced from 10k to 1k for test speed.
    Real-world usage: 10k scans = ~30 days of hourly scans.
    """
    # Insert 1000 scans with minimal data
    with seeding(perf_db):
        for i in range(1000):
            results_dir = tmp_path / f"results_{i}"
            summaries = results_dir / "summaries"
            summaries.mkdir(parents=True)

            findings_file = summaries / "findings.json"
            findings_file.write_text('{"findings": []}')

            store_scan(
                results_dir=results_dir,
                tools=["trivy"],
                db_path=perf_db,
                commit_hash=f"commit_{i}",
                branch="main",
            )

    # Measure export time (manual JSON export)
    output_file = tmp_path / "export.json"

    start = time.time()
    conn = sqlite3.connect(perf_db)
    conn.row_factory = sqlite3.Row
    scans = list(list_scans(conn, branch="main", limit=1000))

    # Export to JSON
    export_data = {
        "scans": [dict(scan) for scan in scans],
        "total_count": len(scans),
    }

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(export_data, f, indent=2)

    conn.close()
    elapsed = time.time() - start

    # Assertions
    assert output_file.exists()
    assert output_file.stat().st_size > 0

    # Verify export completed reasonably fast
    assert elapsed < 5.0  # <5s for 1000 scans

    # Verify exported data is valid JSON
    with open(output_file, encoding="utf-8") as f:
        data = json.load(f)

    assert len(data["scans"]) == 1000


# ============================================================================
# Finding Deduplication Performance
# ============================================================================


def test_finding_deduplication_across_scans(perf_db, tmp_path):
    """
    Test fingerprint-based finding deduplication.

    Tests:
    - Insert scan A with 100 findings
    - Insert scan B with 50 same findings + 50 new
    - Verify database efficiency (deduplication working)
    """
    # Create scan A with 100 findings
    results_a = tmp_path / "results_a"
    summaries_a = results_a / "summaries"
    summaries_a.mkdir(parents=True)

    findings_a = [
        {
            "id": f"fp_{i}",  # Same fingerprints for 0-49
            "severity": "MEDIUM",
            "ruleId": "TEST-001",
            "tool": {"name": "test", "version": "1.0.0"},
            "location": {"path": "file.py", "startLine": i},
            "message": "Test",
        }
        for i in range(100)
    ]

    findings_file_a = summaries_a / "findings.json"
    findings_file_a.write_text(json.dumps({"findings": findings_a}))

    scan_a_id = store_scan(
        results_dir=results_a,
        tools=["test"],
        db_path=perf_db,
        commit_hash="scan_a",
        branch="main",
    )

    # Create scan B with 50 same + 50 new
    results_b = tmp_path / "results_b"
    summaries_b = results_b / "summaries"
    summaries_b.mkdir(parents=True)

    findings_b = [
        {
            "id": f"fp_{i}",  # 0-49 same as scan A, 100-149 new
            "severity": "MEDIUM",
            "ruleId": "TEST-001",
            "tool": {"name": "test", "version": "1.0.0"},
            "location": {"path": "file.py", "startLine": i},
            "message": "Test",
        }
        for i in list(range(50)) + list(range(100, 150))
    ]

    findings_file_b = summaries_b / "findings.json"
    findings_file_b.write_text(json.dumps({"findings": findings_b}))

    scan_b_id = store_scan(
        results_dir=results_b,
        tools=["test"],
        db_path=perf_db,
        commit_hash="scan_b",
        branch="main",
    )

    # Verify deduplication
    conn = sqlite3.connect(perf_db)

    # Count total findings rows
    total_rows = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]

    # Count unique fingerprints
    unique_fps = conn.execute(
        "SELECT COUNT(DISTINCT fingerprint) FROM findings"
    ).fetchone()[0]

    conn.close()

    # Assertions: Should have 200 rows (100 + 100) but dedupe happens at fingerprint level
    # Actually, store_scan stores per scan_id + fingerprint, so we expect 200 rows
    # But unique fingerprints should be 150 (100 from A + 50 new from B)
    assert total_rows == 200  # 100 findings * 2 scans
    assert unique_fps == 150  # 100 unique + 50 new

    # Verify retrieval still fast
    conn = sqlite3.connect(perf_db)
    conn.row_factory = sqlite3.Row

    start = time.time()
    findings_a = list(
        conn.execute(
            "SELECT * FROM findings WHERE scan_id = ?", (scan_a_id,)
        ).fetchall()
    )
    findings_b = list(
        conn.execute(
            "SELECT * FROM findings WHERE scan_id = ?", (scan_b_id,)
        ).fetchall()
    )
    elapsed = time.time() - start

    conn.close()

    assert len(findings_a) == 100
    assert len(findings_b) == 100
    assert elapsed < 0.05  # <50ms retrieval


# ============================================================================
# SQL Injection Resistance
# ============================================================================


def test_sql_injection_resistance(perf_db, tmp_path):
    """
    Test resistance to SQL injection in all queries.

    Tests:
    - Injection via scan_id
    - Injection via branch name
    - Injection via commit_hash
    - Verify queries fail gracefully, no data corruption
    """
    # Store a normal scan first
    results_dir = tmp_path / "results_normal"
    summaries = results_dir / "summaries"
    summaries.mkdir(parents=True)

    findings_file = summaries / "findings.json"
    findings_file.write_text('{"findings": []}')

    normal_scan_id = store_scan(
        results_dir=results_dir,
        tools=["trivy"],
        db_path=perf_db,
        commit_hash="abc123",
        branch="main",
    )

    conn = sqlite3.connect(perf_db)
    conn.row_factory = sqlite3.Row

    # Test 1: SQL injection via scan_id in get_scan_by_id
    malicious_scan_id = "'; DROP TABLE scans; --"
    result = get_scan_by_id(conn, malicious_scan_id)

    # Should return None (no match) without crashing
    assert result is None

    # Verify table still exists
    tables = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()
    assert any(t["name"] == "scans" for t in tables)

    # Test 2: SQL injection via branch filter in list_scans
    malicious_branch = "main' OR '1'='1"
    scans = list(list_scans(conn, branch=malicious_branch, limit=100))

    # Should return empty (no match) without exposing all scans
    assert len(scans) == 0

    # Test 3: Verify normal scan still retrievable
    normal_scan = get_scan_by_id(conn, normal_scan_id)
    assert normal_scan is not None
    assert normal_scan["commit_hash"] == "abc123"

    conn.close()


# ============================================================================

# Each median sample needs its own database file, and a fresh one per sample is
# what makes the measurement honest (#742). The counter keeps the paths unique
# without depending on timing.
_counter = itertools.count()


def _insert_scan_row(conn, scan_id: str) -> None:
    """The scan row both batch-insert benchmarks need before measuring."""
    conn.execute(
        """
        INSERT INTO scans (
            id, timestamp, timestamp_iso, tools, targets,
            total_findings, critical_count, high_count, medium_count, low_count,
            info_count, jmo_version
        ) VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, ?)
        """,
        (
            scan_id,
            int(time.time()),
            "2025-01-01T00:00:00Z",
            "[]",
            "[]",
            "1.0.0",
        ),
    )
    conn.commit()


# Batch Insert Performance (New optimized functions)
# ============================================================================


@pytest.mark.benchmark
def test_batch_insert_findings_optimized_performance(perf_db, tmp_path):
    """
    Test optimized batch insert with deferred count calculation.

    Performance comparison:
    - batch_insert_findings: ~2-5 seconds for 10k findings
    - batch_insert_findings_optimized: <1 second for 10k findings

    The optimized version bypasses per-row trigger updates by
    recalculating counts once at the end.
    """
    conn = get_connection(perf_db)

    # Create a scan first
    scan_id = "test-optimized-batch"
    conn.execute(
        """
        INSERT INTO scans (
            id, timestamp, timestamp_iso, tools, targets,
            total_findings, critical_count, high_count, medium_count, low_count, info_count,
            jmo_version
        ) VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, ?)
        """,
        (
            scan_id,
            int(time.time()),
            "2025-01-01T00:00:00Z",
            "[]",
            "[]",
            "1.0.0",
        ),
    )
    conn.commit()

    # Generate 10,000 test findings
    findings = []
    for i in range(10000):
        findings.append(
            {
                "id": f"fp_opt_{i}",
                "fingerprint": f"fp_opt_{i}",
                "severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"][i % 5],
                "ruleId": f"TEST-{i % 100}",
                "tool": {"name": "test", "version": "1.0.0"},
                "location": {"path": f"file_{i % 1000}.py", "startLine": i % 500},
                "message": f"Test finding {i}",
            }
        )

    # A MEDIAN over fresh databases, not one sample (#742).
    #
    # The measured region inserts 10,000 rows, so it cannot be repeated against
    # the same connection: sample two would measure a conflict path, not an
    # insert. `median_seconds_with_setup` rebuilds the precondition -- a fresh
    # database with the scan row and nothing else -- before each sample, and
    # excludes that cost from the clock.
    def _fresh_connection():
        db_path = tmp_path / f"opt_{next(_counter)}.db"
        init_database(db_path)
        fresh = get_connection(db_path)
        _insert_scan_row(fresh, scan_id)
        return fresh

    inserted: list[int] = []

    def _measure(fresh):
        inserted.append(batch_insert_findings_optimized(fresh, scan_id, findings))
        fresh.close()

    elapsed = median_seconds_with_setup(_fresh_connection, _measure)

    # Every sample must have done the same work; a run that inserted fewer rows
    # measured something else.
    assert inserted and set(inserted) == {10000}, (
        f"samples inserted differing row counts: {sorted(set(inserted))}"
    )

    # Verify performance target: <1 second for 10k findings
    assert elapsed < 1.0, (
        f"Optimized batch insert took {elapsed:.2f}s (median), expected <1s"
    )

    count = batch_insert_findings_optimized(conn, scan_id, findings)
    assert count == 10000

    # Verify counts are correct
    cursor = conn.execute(
        "SELECT total_findings, critical_count, high_count, medium_count, low_count, info_count FROM scans WHERE id = ?",
        (scan_id,),
    )
    row = cursor.fetchone()

    # Each severity appears 2000 times (10000 / 5 severities)
    assert row[0] == 10000  # total_findings
    assert row[1] == 2000  # critical_count
    assert row[2] == 2000  # high_count
    assert row[3] == 2000  # medium_count
    assert row[4] == 2000  # low_count
    assert row[5] == 2000  # info_count

    conn.close()


@pytest.mark.benchmark
def test_upsert_findings_batch_performance(perf_db, tmp_path):
    """
    Test batch upsert performance with conflict handling.

    The upsert function handles duplicate fingerprints gracefully,
    making it safe for retry operations.
    """
    conn = get_connection(perf_db)

    # Create a scan first
    scan_id = "test-upsert-batch"
    conn.execute(
        """
        INSERT INTO scans (
            id, timestamp, timestamp_iso, tools, targets,
            total_findings, critical_count, high_count, medium_count, low_count, info_count,
            jmo_version
        ) VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, ?)
        """,
        (
            scan_id,
            int(time.time()),
            "2025-01-01T00:00:00Z",
            "[]",
            "[]",
            "1.0.0",
        ),
    )
    conn.commit()

    # Generate 5,000 test findings
    findings = []
    for i in range(5000):
        findings.append(
            {
                "fingerprint": f"fp_upsert_{i}",
                "severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"][i % 5],
                "ruleId": f"TEST-{i % 50}",
                "tool": {"name": "test-upsert", "version": "2.0.0"},
                "location": {"path": f"file_{i % 500}.py", "startLine": i % 100},
                "message": f"Upsert finding {i}",
            }
        )

    # TWO medians over fresh databases, not two single samples (#742).
    #
    # The two regions measure genuinely different work -- an insert of 5,000
    # new fingerprints, then an update of the same 5,000 -- so each needs its
    # own precondition. Timing them in sequence against one connection is what
    # made both single-sample: the "first" upsert can only be first once.
    def _db_with_scan():
        db_path = tmp_path / f"upsert_{next(_counter)}.db"
        init_database(db_path)
        fresh = get_connection(db_path)
        _insert_scan_row(fresh, scan_id)
        return fresh

    def _db_with_findings_already_in():
        fresh = _db_with_scan()
        upsert_findings_batch(fresh, scan_id, findings)
        return fresh

    first_counts: list[int] = []

    def _measure_insert(fresh):
        first_counts.append(upsert_findings_batch(fresh, scan_id, findings))
        fresh.close()

    elapsed1 = median_seconds_with_setup(_db_with_scan, _measure_insert)
    assert first_counts and set(first_counts) == {5000}, (
        f"insert samples differed: {sorted(set(first_counts))}"
    )
    # 2.0s, not 0.5s (#1120). Both regions here are fsync-bound SQLite writes,
    # the class where hardware spread is widest. Measured on this tree, idle:
    # first region 0.13-0.14s, second region 0.52 / 0.56 / 0.58 / 0.68 / 0.68s
    # over five runs -- so the SECOND one failed its 0.5s budget 5 times out of
    # 5 on a developer Windows box while passing on both CI platforms. Under
    # 20-way parallel load the first region reached 0.53s and failed too.
    #
    # A median was already in place here (#742); it removes sampling noise and
    # cannot move a budget that was set from faster hardware. 2.0s is 3x the
    # slowest observed value, the bar `test_perf_budget_hygiene.py` records.
    assert elapsed1 < 2.0, (
        f"First upsert took {elapsed1:.2f}s (median), expected <2.0s (ideal <0.5s)"
    )

    # Modify some findings so the second region is genuinely an update.
    for f in findings[:1000]:
        f["severity"] = "CRITICAL"

    second_counts: list[int] = []

    def _measure_update(fresh):
        second_counts.append(upsert_findings_batch(fresh, scan_id, findings))
        fresh.close()

    elapsed2 = median_seconds_with_setup(_db_with_findings_already_in, _measure_update)
    assert second_counts and set(second_counts) == {5000}, (
        f"update samples differed: {sorted(set(second_counts))}"
    )
    assert elapsed2 < 2.0, (
        f"Second upsert took {elapsed2:.2f}s (median), expected <2.0s (ideal <0.5s)"
    )

    # Leave the fixture connection in the state the assertions below expect.
    upsert_findings_batch(conn, scan_id, findings)

    # Verify counts are correct after updates
    cursor = conn.execute(
        "SELECT total_findings, critical_count FROM scans WHERE id = ?",
        (scan_id,),
    )
    row = cursor.fetchone()
    assert row[0] == 5000  # Still 5000 findings (upserted, not duplicated)
    # After modification: 1000 findings (indices 0-999) changed to CRITICAL
    # Original CRITICAL: 5000/5 = 1000 (indices 0, 5, 10, ..., 4995)
    # Indices 0-999 now CRITICAL: 1000 findings
    # Of those, 200 were already CRITICAL (indices 0, 5, 10, ..., 995)
    # Net new CRITICAL: 1000 - 200 = 800, plus original 1000 = 1800
    assert row[1] == 1800  # critical_count updated correctly

    conn.close()


@pytest.mark.benchmark
def test_recalculate_scan_counts_performance(perf_db):
    """
    Test count recalculation performance.

    This function should recalculate counts in O(1) passes over the findings,
    much faster than N trigger updates.
    """
    conn = get_connection(perf_db)

    # Create a scan first
    scan_id = "test-recalc"
    conn.execute(
        """
        INSERT INTO scans (
            id, timestamp, timestamp_iso, tools, targets,
            total_findings, critical_count, high_count, medium_count, low_count, info_count,
            jmo_version
        ) VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, ?)
        """,
        (
            scan_id,
            int(time.time()),
            "2025-01-01T00:00:00Z",
            "[]",
            "[]",
            "1.0.0",
        ),
    )
    conn.commit()

    # Insert findings directly (bypassing triggers to simulate manual insertion)
    rows = []
    for i in range(10000):
        severity = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"][i % 5]
        rows.append(
            (
                scan_id,
                f"fp_recalc_{i}",
                severity,
                f"TEST-{i}",
                "test",
                "1.0.0",
                "file.py",
                i,
                i,
                "msg",
                "{}",
            )
        )

    conn.executemany(
        """
        INSERT INTO findings (
            scan_id, fingerprint, severity, rule_id, tool, tool_version,
            path, start_line, end_line, message, raw_finding
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    conn.commit()

    # Verify counts are wrong (triggers updated them incrementally)
    # Actually triggers fire on executemany too, so counts may be "correct" but
    # this test verifies recalculate works regardless

    # Manually mess up counts to test recalculation
    conn.execute(
        "UPDATE scans SET total_findings = 0, critical_count = 0, high_count = 0, medium_count = 0, low_count = 0, info_count = 0 WHERE id = ?",
        (scan_id,),
    )
    conn.commit()

    # Recalculate counts
    start = time.time()
    counts = recalculate_scan_counts(conn, scan_id)
    elapsed = time.time() - start

    # Verify performance: <50ms for 10k findings
    assert elapsed < 0.05, f"Recalculate took {elapsed:.3f}s, expected <0.05s"

    # Verify counts are correct
    assert counts["total_findings"] == 10000
    assert counts["critical_count"] == 2000
    assert counts["high_count"] == 2000
    assert counts["medium_count"] == 2000
    assert counts["low_count"] == 2000
    assert counts["info_count"] == 2000

    # Verify database was updated
    cursor = conn.execute(
        "SELECT total_findings FROM scans WHERE id = ?",
        (scan_id,),
    )
    assert cursor.fetchone()[0] == 10000

    conn.close()


@pytest.mark.benchmark
def test_batch_vs_optimized_performance_comparison(perf_db):
    """
    Compare standard batch insert vs optimized batch insert.

    This test documents the performance improvement of the optimized
    approach over the standard approach.
    """
    conn = get_connection(perf_db)

    # Generate test findings
    findings = []
    for i in range(5000):
        findings.append(
            {
                "fingerprint": f"fp_compare_{i}",
                "severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"][i % 5],
                "ruleId": f"TEST-{i % 100}",
                "tool": {"name": "test", "version": "1.0.0"},
                "location": {"path": f"file_{i}.py", "startLine": i},
                "message": f"Comparison finding {i}",
            }
        )

    # Test 1: Standard batch_insert_findings
    scan_id_std = "test-std-batch"
    conn.execute(
        """
        INSERT INTO scans (
            id, timestamp, timestamp_iso, tools, targets,
            total_findings, critical_count, high_count, medium_count, low_count, info_count,
            jmo_version
        ) VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, ?)
        """,
        (
            scan_id_std,
            int(time.time()),
            "2025-01-01T00:00:00Z",
            "[]",
            "[]",
            "1.0.0",
        ),
    )
    conn.commit()

    start_std = time.time()
    batch_insert_findings(conn, scan_id_std, findings)
    elapsed_std = time.time() - start_std

    # Test 2: Optimized batch_insert_findings_optimized
    scan_id_opt = "test-opt-batch"
    conn.execute(
        """
        INSERT INTO scans (
            id, timestamp, timestamp_iso, tools, targets,
            total_findings, critical_count, high_count, medium_count, low_count, info_count,
            jmo_version
        ) VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, ?)
        """,
        (
            scan_id_opt,
            int(time.time()),
            "2025-01-01T00:00:00Z",
            "[]",
            "[]",
            "1.0.0",
        ),
    )
    conn.commit()

    # Use new findings to avoid fingerprint conflicts
    findings_opt = []
    for i in range(5000):
        findings_opt.append(
            {
                "fingerprint": f"fp_opt_compare_{i}",
                "severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"][i % 5],
                "ruleId": f"TEST-{i % 100}",
                "tool": {"name": "test", "version": "1.0.0"},
                "location": {"path": f"file_{i}.py", "startLine": i},
                "message": f"Optimized comparison finding {i}",
            }
        )

    start_opt = time.time()
    batch_insert_findings_optimized(conn, scan_id_opt, findings_opt)
    elapsed_opt = time.time() - start_opt

    # Both should complete within reasonable time
    assert elapsed_std < 2.0, f"Standard batch took {elapsed_std:.2f}s"
    assert elapsed_opt < 1.0, f"Optimized batch took {elapsed_opt:.2f}s"

    # Log performance comparison (visible in pytest -v output)
    print("\nPerformance comparison (5000 findings):")
    print(f"  Standard batch_insert_findings: {elapsed_std:.3f}s")
    print(f"  Optimized batch_insert_findings_optimized: {elapsed_opt:.3f}s")
    print(f"  Speedup: {elapsed_std / elapsed_opt:.1f}x")

    conn.close()
