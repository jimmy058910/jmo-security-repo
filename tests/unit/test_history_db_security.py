#!/usr/bin/env python3
"""
Unit tests for history_db.py security features (Phase 6 Step 6.1).

Tests cover:
- Secret redaction for trufflehog findings
- Non-secret tools unchanged
- No code an opengrep finding matched is stored (#1510)
- --no-store-raw-findings flag behavior
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict

import pytest

from scripts.core.adapters.opengrep_adapter import OpengrepAdapter
from scripts.core.dedup_enhanced import FindingCluster
from scripts.core.history_db import redact_secrets, store_scan


class TestSecretRedaction:
    """Test secret redaction in findings before database storage."""

    def test_redact_secrets_trufflehog(self):
        """Test that trufflehog secrets are redacted in raw_finding."""
        # Arrange: Create a trufflehog finding with secret data
        finding = {
            "schemaVersion": "1.2.0",
            "id": "trufflehog|github|file.py|1|abc123",
            "tool": {"name": "trufflehog", "version": "3.63.0"},
            "ruleId": "github",
            "severity": "CRITICAL",
            "message": "GitHub Personal Access Token detected",
            "location": {"path": "file.py", "startLine": 1},
            "raw": {
                "SourceMetadata": {"Data": {"Github": {"link": "https://github.com"}}},
                "SourceID": 1,
                "SourceName": "trufflehog",
                "DetectorName": "github",
                "Verified": True,
                "Raw": "ghp_1234567890abcdef",  # ← SECRET VALUE
                "RawV2": "secret_value_here",  # ← SECRET VALUE
                "Redacted": "ghp_1234567890ab***",
            },
        }

        # Act: Redact secrets
        redacted = redact_secrets(finding, store_raw=True)

        # Assert: Secret values are replaced with [REDACTED]
        raw_data = json.loads(redacted["raw_finding"])
        assert raw_data["Raw"] == "[REDACTED]"
        assert raw_data["RawV2"] == "[REDACTED]"
        assert (
            raw_data["Redacted"] == "ghp_1234567890ab***"
        )  # Already redacted, unchanged
        assert raw_data["DetectorName"] == "github"  # Non-secret field unchanged
        assert raw_data["Verified"] is True  # Non-secret field unchanged

    def test_redact_secrets_non_secret_tool_unchanged(self):
        """Test that non-secret tools (trivy, semgrep) are unchanged."""
        # Arrange: Create a trivy vulnerability finding (not a secret)
        finding = {
            "schemaVersion": "1.2.0",
            "id": "trivy|CVE-2024-1234|package.json|0|xyz123",
            "tool": {"name": "trivy", "version": "0.68.0"},
            "ruleId": "CVE-2024-1234",
            "severity": "HIGH",
            "message": "Vulnerability in lodash package",
            "location": {"path": "package.json", "startLine": 0},
            "raw": {
                "VulnerabilityID": "CVE-2024-1234",
                "PkgName": "lodash",
                "InstalledVersion": "4.17.19",
                "FixedVersion": "4.17.21",
                "Severity": "HIGH",
                "Title": "Prototype pollution vulnerability",
                "Description": "Lodash versions before 4.17.21 are vulnerable...",
                "References": ["https://nvd.nist.gov/vuln/detail/CVE-2024-1234"],
            },
        }

        # Act: Redact secrets (should do nothing for non-secret tools)
        redacted = redact_secrets(finding, store_raw=True)

        # Assert: Finding is unchanged (no redaction for non-secret tools)
        raw_data = json.loads(redacted["raw_finding"])
        assert raw_data == finding["raw"]  # Exact match, no changes
        assert raw_data["VulnerabilityID"] == "CVE-2024-1234"
        assert (
            raw_data["Description"]
            == "Lodash versions before 4.17.21 are vulnerable..."
        )

    def test_no_store_raw_findings_flag(self):
        """Test that --no-store-raw-findings returns None for raw_finding."""
        # Arrange: Create any finding (trufflehog with secrets)
        finding = {
            "schemaVersion": "1.2.0",
            "id": "trufflehog|aws|file.py|1|abc123",
            "tool": {"name": "trufflehog", "version": "3.63.0"},
            "ruleId": "aws",
            "severity": "CRITICAL",
            "message": "AWS credentials detected",
            "location": {"path": "file.py", "startLine": 1},
            "raw": {
                "DetectorName": "aws",
                "Raw": "AKIAIOSFODNN7EXAMPLE",  # Secret value
                "Verified": True,
            },
        }

        # Act: Call with store_raw=False
        redacted = redact_secrets(finding, store_raw=False)

        # Assert: raw_finding is None (not stored at all)
        assert redacted["raw_finding"] is None

    def test_redact_secrets_handles_missing_raw_field(self):
        """Test that redaction handles findings with no 'raw' field gracefully."""
        # Arrange: Create finding without 'raw' field
        finding = {
            "schemaVersion": "1.2.0",
            "id": "trufflehog|github|file.py|1|abc123",
            "tool": {"name": "trufflehog", "version": "3.63.0"},
            "ruleId": "github",
            "severity": "CRITICAL",
            "message": "GitHub token detected",
            "location": {"path": "file.py", "startLine": 1},
            # No 'raw' field
        }

        # Act: Redact secrets
        redacted = redact_secrets(finding, store_raw=True)

        # Assert: Returns empty dict or minimal structure
        assert redacted["raw_finding"] == "{}"  # Empty JSON object

    def test_redact_secrets_handles_nested_structures(self):
        """Test that redaction handles deeply nested secret structures."""
        # Arrange: Create finding with nested secret data
        finding = {
            "schemaVersion": "1.2.0",
            "id": "trufflehog|nested|file.py|1|abc123",
            "tool": {"name": "trufflehog", "version": "3.63.0"},
            "ruleId": "nested",
            "severity": "HIGH",
            "message": "Nested secret detected",
            "location": {"path": "file.py", "startLine": 1},
            "raw": {
                "level1": {
                    "level2": {
                        "level3": {
                            "Raw": "secret_value_deep",  # ← DEEPLY NESTED SECRET
                            "RawV2": "another_secret",  # ← DEEPLY NESTED SECRET
                        }
                    }
                },
                "DetectorName": "nested",
            },
        }

        # Act: Redact secrets
        redacted = redact_secrets(finding, store_raw=True)

        # Assert: Deeply nested secrets are redacted
        raw_data = json.loads(redacted["raw_finding"])
        assert raw_data["level1"]["level2"]["level3"]["Raw"] == "[REDACTED]"
        assert raw_data["level1"]["level2"]["level3"]["RawV2"] == "[REDACTED]"
        assert raw_data["DetectorName"] == "nested"  # Non-secret unchanged

    def test_redact_secrets_preserves_finding_structure(self):
        """Test that redaction preserves all non-raw fields in finding."""
        # Arrange: Create complete finding with all fields
        finding = {
            "schemaVersion": "1.2.0",
            "id": "trufflehog|github|file.py|1|abc123",
            "tool": {"name": "trufflehog", "version": "3.63.0"},
            "ruleId": "github",
            "severity": "CRITICAL",
            "title": "GitHub Token",
            "message": "GitHub Personal Access Token detected",
            "location": {"path": "file.py", "startLine": 1, "endLine": 1},
            "remediation": "Rotate the token immediately",
            "references": ["https://docs.github.com/en/authentication"],
            "tags": ["secret", "github"],
            "cvss": {
                "score": 9.8,
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            },
            "risk": {"confidence": "HIGH", "likelihood": "HIGH", "impact": "HIGH"},
            "raw": {"Raw": "ghp_secret", "DetectorName": "github"},
        }

        # Act: Redact secrets
        redacted = redact_secrets(finding, store_raw=True)

        # Assert: All non-raw fields preserved exactly
        assert redacted["id"] == finding["id"]
        assert redacted["tool"] == finding["tool"]
        assert redacted["severity"] == finding["severity"]
        assert redacted["title"] == finding["title"]
        assert redacted["message"] == finding["message"]
        assert redacted["location"] == finding["location"]
        assert redacted["remediation"] == finding["remediation"]
        assert redacted["cvss"] == finding["cvss"]
        assert redacted["risk"] == finding["risk"]
        # Only raw_finding should be modified
        raw_data = json.loads(redacted["raw_finding"])
        assert raw_data["Raw"] == "[REDACTED]"


SECRET = "hunter2-SEKRET"
FIX = f"db.run(q, '{SECRET}')"


class TestOpengrepMatchedCodeIsNotStored:
    """No code an opengrep finding matched reaches history.db, whatever its
    rule (#1510, decided 2026-11-29). A secret's own rule already lost it
    (#1585); an ordinary rule's match can hold a secret on the same line. Each
    case stores one finding in a file of its own: beside a secret-class result,
    the adapter would redact it and hide the gap.
    """

    @pytest.fixture
    def opengrep(self, tmp_path):
        """A finding as the real adapter makes it, from an ordinary rule."""

        def parse(**extra):
            output = tmp_path / "opengrep.json"
            result = {
                "check_id": "python.sqli",
                "path": "app.py",
                "start": {"line": 3, "col": 1},
                "end": {"line": 3, "col": 40},
                "extra": {
                    "message": "Build the query with parameters",
                    "severity": "ERROR",
                    "metadata": {"cwe": ["CWE-89: SQL Injection"]},
                    "fingerprint": "f00d",
                    "lines": f"db.run('{SECRET}')",
                    "metavars": {"$Q": {"abstract_content": f"'{SECRET}'"}},
                    "dataflow_trace": {"taint_source": f"'{SECRET}'"},
                    "a_field_opengrep_adds_later": SECRET,
                    **extra,
                },
            }
            output.write_bytes(json.dumps({"results": [result]}).encode())
            (finding,) = OpengrepAdapter().parse(output)
            return {k: v for k, v in asdict(finding).items() if v is not None}

        return parse

    @pytest.fixture
    def stored(self, tmp_path):
        """Store one finding: its row, and every column that holds SECRET."""

        def store(finding, **kwargs):
            db = tmp_path / "history.db"
            results = tmp_path / "results"
            (results / "summaries").mkdir(parents=True)
            store_scan(
                results, tools=["opengrep"], db_path=db, findings=[finding], **kwargs
            )
            conn = sqlite3.connect(db)
            conn.row_factory = sqlite3.Row
            try:
                holding = set()
                tables = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
                for (table,) in tables:
                    for row in conn.execute(f'SELECT * FROM "{table}"'):
                        holding |= {
                            f"{table}.{c}" for c in row.keys() if SECRET in str(row[c])
                        }
                (row,) = conn.execute("SELECT * FROM findings").fetchall()
                return dict(row), holding
            finally:
                conn.close()

        return store

    @staticmethod
    def _checkov(severity, **fields):
        return {
            "id": "checkov-1",
            "ruleId": "CKV_1",
            "severity": severity,
            "tool": {"name": "checkov", "version": "3"},
            "location": {"path": "app.py", "startLine": 3},
            "message": "Build the query with parameters",
            "raw": {"check_id": "CKV_1"},
            **fields,
        }

    @staticmethod
    def _merged(lead, member):
        cluster = FindingCluster(lead)
        cluster.add(member, 0.9)
        merged = cluster.to_consensus_finding()
        assert merged["tool"] == lead["tool"]
        return merged

    def test_an_ordinary_rules_match_is_not_stored(self, opengrep, stored):
        finding = opengrep()
        assert SECRET in json.dumps(finding["raw"]), "the finding must quote it"

        row, holding = stored(finding)

        assert holding == set()
        raw = json.loads(row["raw_finding"])
        # What says where and what was found stays.
        assert raw == {
            "check_id": "python.sqli",
            "path": "app.py",
            "start": {"line": 3, "col": 1},
            "end": {"line": 3, "col": 40},
            "extra": {
                "message": "Build the query with parameters",
                "severity": "ERROR",
                "metadata": {"cwe": ["CWE-89: SQL Injection"]},
            },
        }
        assert (row["rule_id"], row["severity"], row["path"], row["start_line"]) == (
            "python.sqli",
            "HIGH",
            "app.py",
            3,
        )
        assert row["message"] == "Build the query with parameters"

    @pytest.mark.parametrize("no_store_raw", [False, True])
    def test_its_suggested_fix_is_not_stored(self, opengrep, stored, no_store_raw):
        """A fix is the matched code rewritten. `--no-store-raw-findings`
        empties `raw_finding` only, so it stored the fix too."""
        finding = opengrep(fix=FIX)
        assert finding["remediation"]["fix"] == FIX

        row, holding = stored(finding, no_store_raw=no_store_raw)

        assert holding == set()
        # What the same finding without a fix stores: no step may point at one.
        assert row["remediation"] == opengrep()["remediation"]

    @pytest.mark.parametrize(
        "remediation",
        [None, {"url": "https://example.test/CKV_1"}],
        ids=["no-remediation", "its-own-remediation"],
    )
    def test_a_fix_merged_under_another_tools_name_is_not_stored(
        self, opengrep, stored, remediation
    ):
        """A merged finding's `remediation` is every member's, where `raw` is
        its lead's alone: opengrep's fix was stored as checkov's."""
        own = {} if remediation is None else {"remediation": remediation}
        finding = self._merged(self._checkov("CRITICAL", **own), opengrep(fix=FIX))
        assert finding["remediation"]["fix"] == FIX

        row, holding = stored(finding)

        assert holding == set()
        assert json.loads(row["raw_finding"]) == {"check_id": "CKV_1"}
        if remediation is None:
            assert row["remediation"] == opengrep()["remediation"]
        else:
            assert json.loads(row["remediation"]) == remediation

    def test_a_merged_finding_opengrep_leads_is_not_stored_with_code(
        self, opengrep, stored
    ):
        finding = self._merged(opengrep(fix=FIX), self._checkov("LOW"))

        _row, holding = stored(finding)

        assert holding == set()

    def test_another_tools_fix_and_raw_are_stored_as_they_are(self, stored):
        """The control: the decision covers opengrep only."""
        finding = self._checkov(
            "HIGH", raw={"code": SECRET}, remediation={"fix": FIX, "steps": ["x"]}
        )

        row, holding = stored(finding)

        assert holding == {"findings.raw_finding", "findings.remediation"}
        assert json.loads(row["raw_finding"]) == finding["raw"]
        assert json.loads(row["remediation"]) == finding["remediation"]

    def test_the_finding_itself_keeps_its_code(self, opengrep, stored):
        """Reports are written from the same finding, so storing it must not
        change it."""
        finding = opengrep(fix=FIX)
        before = json.dumps(finding)

        stored(finding)

        assert json.dumps(finding) == before

    @pytest.mark.parametrize(
        ("raw", "kept"),
        [
            ({"check_id": "r", "extra": SECRET}, {"check_id": "r", "extra": {}}),
            ([SECRET], {}),
            (SECRET, {}),
        ],
        ids=["extra-is-text", "a-list", "text"],
    )
    def test_a_raw_record_of_another_shape_is_stored_without_code(
        self, opengrep, stored, raw, kept
    ):
        """One malformed record must not lose the scan, nor keep the code."""
        row, holding = stored({**opengrep(), "raw": raw})

        assert holding == set()
        assert json.loads(row["raw_finding"]) == kept
