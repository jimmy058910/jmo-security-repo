"""A short scan id resolves to one scan, or is refused.

`jmo history list` prints scan ids cut to eight characters, and every command
that takes a scan id accepts such a short one. The lookup used to take the
first of several matches without a word, read `%` and `_` as wildcards and
ignore case, and three diffs then fetched the findings with the short id,
found none, and reported two different scans as equal.

Every scan here is stored by `store_scan` in a temporary history, and the
lookup is the real one.
"""

import json

import pytest

from scripts.core.diff_engine import DiffEngine
from scripts.core.history_db import (
    AmbiguousScanIdError,
    compute_diff,
    get_connection,
    get_scan_by_id,
    store_scan,
)
from tests.scan_records import ran, write_metadata

# The first two share their first eight characters, which is all that
# `jmo history list` shows of them.
TWIN_A = "a1b2c3d4-1111-4000-8000-000000000001"
TWIN_B = "a1b2c3d4-2222-4000-8000-000000000002"
OTHER = "c0ffee00-3333-4000-8000-000000000003"


def _finding(fid: str, rule: str, path: str) -> dict:
    return {
        "schemaVersion": "1.2.0",
        "id": fid,
        "ruleId": rule,
        "severity": "HIGH",
        "tool": {"name": "trivy", "version": "0.68.0"},
        "location": {"path": path, "startLine": 1},
        "message": f"{rule} in {path}",
    }


FINDING_1 = _finding("fp-one", "RULE-ONE", "src/one.py")
FINDING_2 = _finding("fp-two", "RULE-TWO", "src/two.py")
FINDING_3 = _finding("fp-three", "RULE-THREE", "src/three.py")


def _store(tmp_path, db_path, scan_id, findings):
    results_dir = tmp_path / "results" / scan_id.replace("%", "pct")
    summaries = results_dir / "summaries"
    summaries.mkdir(parents=True)
    (summaries / "findings.json").write_text(
        json.dumps({"meta": {"scan_id": scan_id}, "findings": findings}),
        encoding="utf-8",
    )
    write_metadata(results_dir, {"app": [ran("trivy")]})
    stored = store_scan(
        results_dir=results_dir,
        tools=["trivy"],
        db_path=db_path,
        scan_id=scan_id,
    )
    assert stored == scan_id


@pytest.fixture
def history(tmp_path):
    """Three scans: two whose ids share a beginning, one that differs."""
    db_path = tmp_path / "history.db"
    _store(tmp_path, db_path, TWIN_A, [FINDING_1, FINDING_2])
    _store(tmp_path, db_path, TWIN_B, [FINDING_2])
    _store(tmp_path, db_path, OTHER, [FINDING_2, FINDING_3])
    return db_path


@pytest.fixture
def one_scan(tmp_path):
    """A single scan, so that a lookup that matches too much returns it."""
    db_path = tmp_path / "history.db"
    _store(tmp_path, db_path, TWIN_A, [FINDING_1])
    return db_path


def _lookup(db_path, scan_id):
    conn = get_connection(db_path, read_only=True)
    try:
        return get_scan_by_id(conn, scan_id)
    finally:
        conn.close()


class TestShortIdLookup:
    def test_a_short_id_of_one_scan_gives_that_scan(self, history):
        assert _lookup(history, "c0ffee00")["id"] == OTHER
        assert _lookup(history, TWIN_A[:10])["id"] == TWIN_A

    def test_a_short_id_of_several_scans_is_refused_with_their_count(
        self, tmp_path, history
    ):
        _store(tmp_path, history, "a1b2c3d4-4444-4000-8000-000000000004", [])

        with pytest.raises(AmbiguousScanIdError) as refused:
            _lookup(history, "a1b2c3d4")

        # Three, not "two or more": a query that stops at two rows cannot
        # say how many scans the user must tell apart.
        assert refused.value.count == 3
        assert isinstance(refused.value, ValueError)
        assert str(refused.value).startswith("Scan ID a1b2c3d4 matches 3 scans (")
        assert "give more characters" in str(refused.value)

    def test_the_refusal_names_at_most_three_of_the_matching_ids(self, tmp_path):
        db_path = tmp_path / "history.db"
        ids = [f"f00dcafe-000{n}-4000-8000-00000000000{n}" for n in (1, 2, 3)]
        for scan_id in ids:
            _store(tmp_path, db_path, scan_id, [])

        with pytest.raises(AmbiguousScanIdError) as three:
            _lookup(db_path, "f00dcafe")
        assert str(three.value) == (
            f"Scan ID f00dcafe matches 3 scans ({ids[0]}, {ids[1]}, {ids[2]}); "
            "give more characters of the ID"
        )

        # A fourth that sorts first: the message names the first three in id
        # order, and its list ends with "..." for the one it leaves out.
        first = "f00dcafe-0000-4000-8000-000000000000"
        _store(tmp_path, db_path, first, [])

        with pytest.raises(AmbiguousScanIdError) as four:
            _lookup(db_path, "f00dcafe")
        assert four.value.count == 4
        assert str(four.value) == (
            f"Scan ID f00dcafe matches 4 scans ({first}, {ids[0]}, {ids[1]}, ...); "
            "give more characters of the ID"
        )

    def test_a_whole_id_that_begins_another_scan_id_is_not_refused(self, tmp_path):
        db_path = tmp_path / "history.db"
        _store(tmp_path, db_path, "scan1", [FINDING_1])
        _store(tmp_path, db_path, "scan10", [FINDING_2])

        assert _lookup(db_path, "scan1")["id"] == "scan1"
        assert _lookup(db_path, "scan10")["id"] == "scan10"

    def test_percent_is_a_character_not_a_wildcard(self, one_scan):
        assert _lookup(one_scan, "a1b2%") is None
        assert _lookup(one_scan, "%") is None

    def test_underscore_is_a_character_not_a_wildcard(self, one_scan):
        assert _lookup(one_scan, "a1b2c3d_") is None
        assert _lookup(one_scan, "_") is None

    def test_case_counts(self, one_scan):
        assert _lookup(one_scan, "A1B2C3D4") is None
        assert _lookup(one_scan, TWIN_A.upper()) is None

    def test_an_empty_id_matches_no_scan(self, one_scan):
        assert _lookup(one_scan, "") is None

    def test_percent_and_underscore_in_a_stored_id_match_as_typed(self, tmp_path):
        db_path = tmp_path / "history.db"
        _store(tmp_path, db_path, "50%_off-scan", [FINDING_1])
        _store(tmp_path, db_path, "50xyoff-scan", [FINDING_2])

        assert _lookup(db_path, "50%_")["id"] == "50%_off-scan"


class TestDiffsReadTheResolvedScans:
    def test_compute_diff_with_short_ids_is_the_diff_of_the_whole_ids(self, history):
        conn = get_connection(history, read_only=True)
        try:
            short = compute_diff(conn, TWIN_A[:10], "c0ffee00")
            whole = compute_diff(conn, TWIN_A, OTHER)
        finally:
            conn.close()

        def fingerprints(diff):
            return {k: sorted(f["fingerprint"] for f in v) for k, v in diff.items()}

        assert fingerprints(whole) == {
            "new": ["fp-three"],
            "resolved": ["fp-one"],
            "unchanged": ["fp-two"],
            "unchecked": [],
        }
        assert fingerprints(short) == fingerprints(whole)

    def test_compute_diff_refuses_a_short_id_of_two_scans(self, history):
        conn = get_connection(history, read_only=True)
        try:
            with pytest.raises(AmbiguousScanIdError, match="matches 2 scans"):
                compute_diff(conn, "a1b2c3d4", OTHER)
        finally:
            conn.close()

    def test_compare_scans_with_short_ids_is_the_diff_of_the_whole_ids(self, history):
        engine = DiffEngine()
        short = engine.compare_scans(TWIN_A[:10], "c0ffee00", db_path=history)
        whole = engine.compare_scans(TWIN_A, OTHER, db_path=history)

        def fingerprints(diff):
            return (
                sorted(f["id"] for f in diff.new),
                sorted(f["id"] for f in diff.resolved),
                diff.statistics["total_new"],
                diff.statistics["total_resolved"],
            )

        assert fingerprints(whole) == (["fp-three"], ["fp-one"], 1, 1)
        assert fingerprints(short) == fingerprints(whole)

    def test_compare_scans_refuses_a_short_id_of_two_scans(self, history):
        with pytest.raises(AmbiguousScanIdError, match="matches 2 scans"):
            DiffEngine().compare_scans("a1b2c3d4", OTHER, db_path=history)
