"""
Unit tests for PriorityCalculator.

Tests priority scoring formula including:
- Severity-based scoring
- EPSS integration
- KEV integration
- CVE extraction
- Bulk priority calculation
- Score component transparency
"""

import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from scripts.core import normalize_and_report
from scripts.core.epss_integration import EPSSScore
from scripts.core.kev_integration import KEVEntry
from scripts.core.priority_calculator import PriorityCalculator, PriorityScore


@pytest.fixture
def temp_cache_dir(tmp_path):
    """Create temporary cache directory for testing."""
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    return cache_dir


@pytest.fixture
def priority_calculator(temp_cache_dir):
    """Create PriorityCalculator with mocked clients."""
    with (
        patch("scripts.core.priority_calculator.EPSSClient"),
        patch("scripts.core.priority_calculator.KEVClient"),
    ):
        yield PriorityCalculator(cache_dir=str(temp_cache_dir))


class TestPriorityScore:
    """Tests for PriorityScore dataclass."""

    def test_create_priority_score(self):
        """Test creating PriorityScore object."""
        score = PriorityScore(
            finding_id="test-001",
            priority=85.5,
            severity="HIGH",
            epss=0.95,
            epss_percentile=0.999,
            is_kev=True,
            kev_due_date="2024-10-15",
            components={
                "severity_score": 7,
                "epss_multiplier": 4.8,
                "kev_multiplier": 3.0,
                "reachability_multiplier": 1.0,
            },
        )

        assert score.finding_id == "test-001"
        assert score.priority == 85.5
        assert score.severity == "HIGH"
        assert score.epss == 0.95
        assert score.epss_percentile == 0.999
        assert score.is_kev is True
        assert score.kev_due_date == "2024-10-15"
        assert score.components["severity_score"] == 7

    def test_priority_score_defaults(self):
        """Test PriorityScore with default values."""
        score = PriorityScore(finding_id="test-002", priority=50.0, severity="MEDIUM")

        assert score.epss is None
        assert score.epss_percentile is None
        assert score.is_kev is False
        assert score.kev_due_date is None
        assert score.components == {}


class TestPriorityCalculator:
    """Tests for PriorityCalculator."""

    def test_calculate_priority_severity_only(self, priority_calculator):
        """Test priority calculation with severity only (no EPSS/KEV data)."""
        finding = {
            "id": "test-001",
            "severity": "HIGH",
            "message": "Security vulnerability detected",
        }

        priority_calculator.epss_client.get_score = Mock(return_value=None)
        priority_calculator.kev_client.is_kev = Mock(return_value=False)

        priority = priority_calculator.calculate_priority(finding)

        assert priority.finding_id == "test-001"
        assert priority.severity == "HIGH"
        assert priority.epss is None
        assert priority.is_kev is False

        # Severity HIGH = 7, no multipliers = 1.0 each
        # (7 * 1.0 * 1.0 * 1.0) / 1.5 * 5.0 = 23.33
        assert 23.0 <= priority.priority <= 24.0

    def test_calculate_priority_with_epss(self, priority_calculator):
        """Test priority calculation with EPSS data."""
        finding = {"id": "test-002", "severity": "CRITICAL", "ruleId": "CVE-2024-1234"}

        epss_score = EPSSScore(
            cve="CVE-2024-1234",
            epss=0.95,  # Very high exploit probability
            percentile=0.999,
            date="2024-10-01",
        )

        priority_calculator.epss_client.get_score = Mock(return_value=epss_score)
        priority_calculator.kev_client.is_kev = Mock(return_value=False)

        priority = priority_calculator.calculate_priority(finding)

        assert priority.finding_id == "test-002"
        assert priority.severity == "CRITICAL"
        assert priority.epss == 0.95
        assert priority.epss_percentile == 0.999
        assert priority.is_kev is False

        # EPSS multiplier = 1.0 + (0.95 * 4.0) = 4.8
        # (10 * 4.8 * 1.0 * 1.0) / 1.5 * 5.0 = 160.0 (capped at 100)
        assert priority.priority == 100.0

        assert priority.components["epss_multiplier"] == 1.0 + (0.95 * 4.0)

    def test_calculate_priority_with_kev(self, priority_calculator):
        """Test priority calculation with KEV status."""
        finding = {"id": "test-003", "severity": "HIGH", "ruleId": "CVE-2024-5678"}

        kev_entry = KEVEntry(
            cve="CVE-2024-5678",
            vendor="Test Vendor",
            product="Test Product",
            vulnerability_name="Critical RCE",
            date_added="2024-09-15",
            short_description="Remote code execution",
            required_action="Apply patches",
            due_date="2024-10-15",
        )

        priority_calculator.epss_client.get_score = Mock(return_value=None)
        priority_calculator.kev_client.is_kev = Mock(return_value=True)
        priority_calculator.kev_client.get_entry = Mock(return_value=kev_entry)

        priority = priority_calculator.calculate_priority(finding)

        assert priority.finding_id == "test-003"
        assert priority.severity == "HIGH"
        assert priority.is_kev is True
        assert priority.kev_due_date == "2024-10-15"

        # KEV multiplier = 3.0
        # (7 * 1.0 * 3.0 * 1.0) / 1.5 * 5.0 = 70.0
        assert 69.0 <= priority.priority <= 71.0

        assert priority.components["kev_multiplier"] == 3.0

    def test_calculate_priority_with_epss_and_kev(self, priority_calculator):
        """Test priority calculation with both EPSS and KEV data."""
        finding = {"id": "test-004", "severity": "CRITICAL", "ruleId": "CVE-2024-9999"}

        epss_score = EPSSScore(
            cve="CVE-2024-9999", epss=0.85, percentile=0.99, date="2024-10-01"
        )

        kev_entry = KEVEntry(
            cve="CVE-2024-9999",
            vendor="Security Inc",
            product="Secure System",
            vulnerability_name="SQL Injection",
            date_added="2024-09-25",
            short_description="SQL injection",
            required_action="Migrate to fixed version",
            due_date="2024-10-25",
        )

        priority_calculator.epss_client.get_score = Mock(return_value=epss_score)
        priority_calculator.kev_client.is_kev = Mock(return_value=True)
        priority_calculator.kev_client.get_entry = Mock(return_value=kev_entry)

        priority = priority_calculator.calculate_priority(finding)

        assert priority.finding_id == "test-004"
        assert priority.severity == "CRITICAL"
        assert priority.epss == 0.85
        assert priority.is_kev is True
        assert priority.kev_due_date == "2024-10-25"

        # EPSS multiplier = 1.0 + (0.85 * 4.0) = 4.4
        # KEV multiplier = 3.0
        # (10 * 4.4 * 3.0 * 1.0) / 1.5 * 5.0 = 440.0 (capped at 100)
        assert priority.priority == 100.0

        assert priority.components["epss_multiplier"] == 1.0 + (0.85 * 4.0)
        assert priority.components["kev_multiplier"] == 3.0

    def test_calculate_priority_low_severity(self, priority_calculator):
        """Test priority calculation for LOW severity finding."""
        finding = {
            "id": "test-005",
            "severity": "LOW",
            "message": "Minor issue detected",
        }

        priority_calculator.epss_client.get_score = Mock(return_value=None)
        priority_calculator.kev_client.is_kev = Mock(return_value=False)

        priority = priority_calculator.calculate_priority(finding)

        assert priority.severity == "LOW"

        # Severity LOW = 2
        # (2 * 1.0 * 1.0 * 1.0) / 1.5 * 5.0 = 6.67
        assert 6.0 <= priority.priority <= 7.0

    def test_calculate_priority_info_severity(self, priority_calculator):
        """Test priority calculation for INFO severity finding."""
        finding = {
            "id": "test-006",
            "severity": "INFO",
            "message": "Informational note",
        }

        priority_calculator.epss_client.get_score = Mock(return_value=None)
        priority_calculator.kev_client.is_kev = Mock(return_value=False)

        priority = priority_calculator.calculate_priority(finding)

        assert priority.severity == "INFO"

        # Severity INFO = 1
        # (1 * 1.0 * 1.0 * 1.0) / 1.5 * 5.0 = 3.33
        assert 3.0 <= priority.priority <= 4.0

    def test_extract_cves_from_rule_id(self, priority_calculator):
        """Test CVE extraction from ruleId field."""
        finding = {"id": "test-007", "severity": "HIGH", "ruleId": "CVE-2024-1234"}

        cves = priority_calculator._extract_cves(finding)

        assert len(cves) == 1
        assert "CVE-2024-1234" in cves

    def test_extract_cves_from_message(self, priority_calculator):
        """Test CVE extraction from message field."""
        finding = {
            "id": "test-008",
            "severity": "HIGH",
            "message": "Vulnerability CVE-2024-1234 and CVE-2024-5678 detected",
        }

        cves = priority_calculator._extract_cves(finding)

        assert len(cves) == 2
        assert "CVE-2024-1234" in cves
        assert "CVE-2024-5678" in cves

    def test_extract_cves_from_raw_field(self, priority_calculator):
        """Test CVE extraction from raw.cve field."""
        finding = {
            "id": "test-009",
            "severity": "HIGH",
            "raw": {"cve": "CVE-2024-9999"},
        }

        cves = priority_calculator._extract_cves(finding)

        assert len(cves) == 1
        assert "CVE-2024-9999" in cves

    def test_extract_cves_from_raw_cve_id_field(self, priority_calculator):
        """Test CVE extraction from raw.cveId field."""
        finding = {
            "id": "test-010",
            "severity": "HIGH",
            "raw": {"cveId": "CVE-2024-1111"},
        }

        cves = priority_calculator._extract_cves(finding)

        assert len(cves) == 1
        assert "CVE-2024-1111" in cves

    def test_extract_cves_deduplicate(self, priority_calculator):
        """Test CVE extraction deduplicates CVEs."""
        finding = {
            "id": "test-011",
            "severity": "HIGH",
            "ruleId": "CVE-2024-1234",
            "message": "CVE-2024-1234 detected",
            "raw": {"cve": "CVE-2024-1234"},
        }

        cves = priority_calculator._extract_cves(finding)

        # Should only have one instance despite being in multiple fields
        assert len(cves) == 1
        assert "CVE-2024-1234" in cves

    # Measured on CPython 3.12: a set of these two ids iterates
    # CVE-2026-4800 first under seeds 4, 6 and 7, and CVE-2021-23337 first
    # under seed 0.
    @pytest.mark.parametrize("hash_seed", ["0", "4", "6", "7"])
    def test_extract_cves_keeps_first_seen_order_under_any_hash_seed(self, hash_seed):
        """EPSS is read from `cves[0]`, so the order is the finding's EPSS
        source. osv-scanner's message names every alias of the advisory
        (this one is NodeGoat's lodash finding from the osv-scanner golden),
        and a set-based de-duplication made `cves[0]` follow the process's
        hash seed: the same raw output could get a different EPSS and
        priority on the next `jmo report`.

        A fixed seed per subprocess makes this deterministic: set iteration
        order is a pure function of the seed, so a set-based version fails
        here on every run, not one run in two."""
        import json
        import os
        import subprocess
        import sys
        from pathlib import Path

        finding = {
            "id": "osv-lodash",
            "severity": "HIGH",
            "ruleId": "CVE-2021-23337",
            "message": (
                "Package 'lodash@4.17.20' is vulnerable to 'CVE-2021-23337' "
                "(also known as 'CVE-2026-4800', 'GHSA-35jh-r3h4-6jhm', "
                "'GHSA-r5fr-rjxr-66jc')."
            ),
        }
        probe = (
            "import json, sys\n"
            "from scripts.core.priority_calculator import PriorityCalculator\n"
            "calc = PriorityCalculator.__new__(PriorityCalculator)\n"
            "print(json.dumps(calc._extract_cves(json.loads(sys.argv[1]))))\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", probe, json.dumps(finding)],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=Path(__file__).resolve().parents[2],
            env={**os.environ, "PYTHONHASHSEED": hash_seed},
        )

        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == ["CVE-2021-23337", "CVE-2026-4800"]

    def test_extract_cves_puts_the_findings_own_id_first_not_the_lowest(
        self, priority_calculator
    ):
        """First-seen, not sorted: the finding's own id (ruleId here) wins
        over a lower-numbered alias its message mentions later."""
        finding = {
            "id": "test-order",
            "severity": "HIGH",
            "ruleId": "CVE-2024-9999",
            "message": "CVE-2024-9999 (also known as CVE-2024-0001)",
        }

        assert priority_calculator._extract_cves(finding) == [
            "CVE-2024-9999",
            "CVE-2024-0001",
        ]

    def test_extract_cves_no_cves(self, priority_calculator):
        """Test CVE extraction when no CVEs present."""
        finding = {
            "id": "test-012",
            "severity": "HIGH",
            "message": "Security issue detected",
        }

        cves = priority_calculator._extract_cves(finding)

        assert len(cves) == 0

    def test_calculate_priorities_bulk(self, priority_calculator):
        """Test bulk priority calculation for multiple findings."""
        findings = [
            {"id": "test-013", "severity": "CRITICAL", "ruleId": "CVE-2024-1234"},
            {"id": "test-014", "severity": "HIGH", "ruleId": "CVE-2024-5678"},
            {"id": "test-015", "severity": "MEDIUM", "message": "No CVE"},
        ]

        # Mock bulk EPSS fetch
        epss_scores = {
            "CVE-2024-1234": EPSSScore(
                cve="CVE-2024-1234", epss=0.95, percentile=0.999, date="2024-10-01"
            ),
            "CVE-2024-5678": EPSSScore(
                cve="CVE-2024-5678", epss=0.50, percentile=0.80, date="2024-10-01"
            ),
        }

        priority_calculator.epss_client.get_scores_bulk = Mock(return_value=epss_scores)
        priority_calculator.epss_client.get_score = Mock(
            side_effect=lambda cve: epss_scores.get(cve)
        )
        priority_calculator.kev_client.is_kev = Mock(return_value=False)

        priorities = priority_calculator.calculate_priorities_bulk(findings)

        assert len(priorities) == 3
        assert "test-013" in priorities
        assert "test-014" in priorities
        assert "test-015" in priorities

        # Verify bulk API was called
        priority_calculator.epss_client.get_scores_bulk.assert_called_once()

    def test_calculate_priority_default_severity(self, priority_calculator):
        """Test priority calculation with missing severity defaults to MEDIUM."""
        finding = {"id": "test-016", "message": "Issue detected"}

        priority_calculator.epss_client.get_score = Mock(return_value=None)
        priority_calculator.kev_client.is_kev = Mock(return_value=False)

        priority = priority_calculator.calculate_priority(finding)

        assert priority.severity == "MEDIUM"
        assert priority.components["severity_score"] == 4

    def test_calculate_priority_component_transparency(self, priority_calculator):
        """Test that priority score components are exposed for transparency."""
        finding = {"id": "test-017", "severity": "HIGH", "ruleId": "CVE-2024-1234"}

        epss_score = EPSSScore(
            cve="CVE-2024-1234", epss=0.75, percentile=0.95, date="2024-10-01"
        )

        priority_calculator.epss_client.get_score = Mock(return_value=epss_score)
        priority_calculator.kev_client.is_kev = Mock(return_value=False)

        priority = priority_calculator.calculate_priority(finding)

        assert "severity_score" in priority.components
        assert "epss_multiplier" in priority.components
        assert "kev_multiplier" in priority.components
        assert "reachability_multiplier" in priority.components

        assert priority.components["severity_score"] == 7
        assert priority.components["epss_multiplier"] == 1.0 + (0.75 * 4.0)
        assert priority.components["kev_multiplier"] == 1.0
        assert priority.components["reachability_multiplier"] == 1.0

    @pytest.mark.parametrize("cache_state", ["missing", "expired"])
    def test_non_cve_findings_skip_clients_and_network(
        self, tmp_path, monkeypatch, cache_state
    ):
        """Non-CVE scoring makes zero requests and defers EPSS/KEV client init."""
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        home_cache_dir = tmp_path / ".jmo" / "cache"
        home_cache_dir.mkdir(parents=True)

        if cache_state == "expired":
            stale_data = json.dumps({"vulnerabilities": []})
            old_time = (datetime.now() - timedelta(days=2)).timestamp()
            for directory in (cache_dir, home_cache_dir):
                cache_file = directory / "kev_catalog.json"
                cache_file.write_text(stale_data, encoding="utf-8")
                os.utime(cache_file, (old_time, old_time))

        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))

        non_cve_findings = [
            {
                "id": "non-cve-1",
                "severity": "HIGH",
                "ruleId": "hardcoded-secret",
                "message": "Hardcoded token",
            },
            {
                "id": "non-cve-2",
                "severity": "LOW",
                "ruleId": "style-check",
                "message": "Unquoted variable",
            },
        ]

        with (
            patch("requests.get") as mock_get,
            patch("scripts.core.priority_calculator.EPSSClient") as mock_epss,
            patch("scripts.core.priority_calculator.KEVClient") as mock_kev,
        ):
            calc = PriorityCalculator(cache_dir=str(cache_dir))
            single = calc.calculate_priority(non_cve_findings[0])
            bulk = calc.calculate_priorities_bulk(non_cve_findings)
            enriched = [dict(f) for f in non_cve_findings]
            normalize_and_report._enrich_with_priority(enriched)

        mock_get.assert_not_called()
        mock_epss.assert_not_called()
        mock_kev.assert_not_called()
        assert calc._epss_client is None and calc._kev_client is None
        assert single.epss is None and single.is_kev is False and single.priority > 0
        assert set(bulk) == {"non-cve-1", "non-cve-2"}
        assert all("priority" in f for f in enriched)

    def test_calculate_priorities_bulk_extracts_cves_once_per_finding(
        self, priority_calculator
    ):
        """Bulk scoring extracts CVEs once per finding and applies EPSS and KEV."""
        findings = [
            {"id": "f-kev", "severity": "HIGH", "ruleId": "CVE-2024-1234"},
            {"id": "f-epss", "severity": "MEDIUM", "ruleId": "CVE-2024-5678"},
            {"id": "f-none", "severity": "LOW", "message": "No CVE here"},
        ]

        epss_scores = {
            "CVE-2024-1234": EPSSScore(
                cve="CVE-2024-1234", epss=0.80, percentile=0.98, date="2024-10-01"
            ),
            "CVE-2024-5678": EPSSScore(
                cve="CVE-2024-5678", epss=0.50, percentile=0.85, date="2024-10-01"
            ),
        }
        kev_entry = KEVEntry(
            cve="CVE-2024-1234",
            vendor="Vendor",
            product="Product",
            vulnerability_name="Exploited Bug",
            date_added="2024-09-01",
            short_description="Actively exploited",
            required_action="Apply update",
            due_date="2024-10-15",
        )

        priority_calculator.epss_client.get_scores_bulk = Mock(return_value=epss_scores)
        priority_calculator.kev_client.is_kev = Mock(
            side_effect=lambda cve: cve == "CVE-2024-1234"
        )
        priority_calculator.kev_client.get_entry = Mock(return_value=kev_entry)

        with patch.object(
            priority_calculator,
            "_extract_cves",
            wraps=priority_calculator._extract_cves,
        ) as spy_extract:
            priorities = priority_calculator.calculate_priorities_bulk(findings)

        assert spy_extract.call_count == len(findings)
        priority_calculator.epss_client.get_scores_bulk.assert_called_once_with(
            ["CVE-2024-1234", "CVE-2024-5678"]
        )
        assert priorities["f-kev"].epss == 0.80 and priorities["f-kev"].is_kev is True
        assert priorities["f-kev"].kev_due_date == "2024-10-15"
        assert (
            priorities["f-epss"].epss == 0.50 and priorities["f-epss"].is_kev is False
        )
        assert (
            priorities["f-none"].epss is None and priorities["f-none"].is_kev is False
        )
