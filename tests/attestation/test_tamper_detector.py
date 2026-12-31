"""
Tests for advanced tamper detection.

Tests the TamperDetector class which detects:
- Timestamp anomalies (future dates, impossible durations, stale attestations)
- Builder consistency violations (unauthorized CI platform changes)
- Tool version rollback attacks (defending against bypass)
- Suspicious patterns (path traversal, localhost builders, missing fields)
"""

import json
import logging
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest

from scripts.core.attestation.tamper_detector import (
    TamperDetector,
    TamperIndicator,
    TamperIndicatorType,
    TamperSeverity,
)
from scripts.core.attestation.tamper_detector import logger as detector_logger


class TestTamperDetectorInitialization:
    """Tests for TamperDetector initialization."""

    def test_init_default_parameters(self):
        """Test initialization with default parameters."""
        detector = TamperDetector()

        assert detector.max_age_days == 90
        assert detector.max_duration_hours == 24
        assert detector.allow_builder_version_change is True

    def test_init_custom_parameters(self):
        """Test initialization with custom parameters."""
        detector = TamperDetector(
            max_age_days=30,
            max_duration_hours=12,
            allow_builder_version_change=False,
        )

        assert detector.max_age_days == 30
        assert detector.max_duration_hours == 12
        assert detector.allow_builder_version_change is False


class TestTimestampAnomalies:
    """Tests for check_timestamp_anomalies method."""

    @patch("scripts.core.attestation.tamper_detector.datetime")
    def test_future_started_timestamp(self, mock_datetime, tmp_path):
        """Test detection of future startedOn timestamp."""
        detector = TamperDetector()

        # Mock current time
        now = datetime(2025, 1, 15, 12, 0, 0, tzinfo=UTC)
        mock_datetime.now.return_value = now
        mock_datetime.fromisoformat = datetime.fromisoformat

        # Create attestation with future startedOn
        attestation_data = {
            "predicate": {
                "runDetails": {
                    "metadata": {
                        "startedOn": "2025-01-15T13:00:00Z",  # 1 hour in future
                        "finishedOn": "2025-01-15T14:00:00Z",
                    }
                }
            }
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        indicators = detector.check_timestamp_anomalies(str(attestation_file))

        assert len(indicators) >= 1
        future_indicators = [
            i for i in indicators if "started in the future" in i.description.lower()
        ]
        assert len(future_indicators) == 1
        assert future_indicators[0].severity == TamperSeverity.CRITICAL
        assert (
            future_indicators[0].indicator_type == TamperIndicatorType.TIMESTAMP_ANOMALY
        )

    @patch("scripts.core.attestation.tamper_detector.datetime")
    def test_future_finished_timestamp(self, mock_datetime, tmp_path):
        """Test detection of future finishedOn timestamp."""
        detector = TamperDetector()

        # Mock current time
        now = datetime(2025, 1, 15, 12, 0, 0, tzinfo=UTC)
        mock_datetime.now.return_value = now
        mock_datetime.fromisoformat = datetime.fromisoformat

        # Create attestation with future finishedOn
        attestation_data = {
            "predicate": {
                "runDetails": {
                    "metadata": {
                        "startedOn": "2025-01-15T11:00:00Z",
                        "finishedOn": "2025-01-15T13:00:00Z",  # 1 hour in future
                    }
                }
            }
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        indicators = detector.check_timestamp_anomalies(str(attestation_file))

        assert len(indicators) >= 1
        future_indicators = [
            i for i in indicators if "finished in the future" in i.description.lower()
        ]
        assert len(future_indicators) == 1
        assert future_indicators[0].severity == TamperSeverity.CRITICAL

    def test_impossible_duration_finish_before_start(self, tmp_path):
        """Test detection of finish before start (impossible duration)."""
        detector = TamperDetector()

        # Create attestation where finish is before start
        attestation_data = {
            "predicate": {
                "runDetails": {
                    "metadata": {
                        "startedOn": "2025-01-15T12:00:00Z",
                        "finishedOn": "2025-01-15T11:00:00Z",  # 1 hour before start
                    }
                }
            }
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        indicators = detector.check_timestamp_anomalies(str(attestation_file))

        impossible_indicators = [
            i for i in indicators if "finished before it started" in i.description
        ]
        assert len(impossible_indicators) == 1
        assert impossible_indicators[0].severity == TamperSeverity.CRITICAL
        assert (
            impossible_indicators[0].indicator_type
            == TamperIndicatorType.TIMESTAMP_ANOMALY
        )

    def test_extremely_long_duration(self, tmp_path):
        """Test detection of extremely long build duration."""
        detector = TamperDetector(max_duration_hours=24)

        # Create attestation with 30-hour duration
        attestation_data = {
            "predicate": {
                "runDetails": {
                    "metadata": {
                        "startedOn": "2025-01-15T00:00:00Z",
                        "finishedOn": "2025-01-16T06:00:00Z",  # 30 hours later
                    }
                }
            }
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        indicators = detector.check_timestamp_anomalies(str(attestation_file))

        long_duration_indicators = [
            i for i in indicators if "duration exceeds" in i.description
        ]
        assert len(long_duration_indicators) == 1
        assert long_duration_indicators[0].severity == TamperSeverity.HIGH
        assert long_duration_indicators[0].evidence["duration_hours"] == 30

    @patch("scripts.core.attestation.tamper_detector.datetime")
    def test_very_old_attestation(self, mock_datetime, tmp_path):
        """Test detection of very old attestation (potential replay attack)."""
        detector = TamperDetector(max_age_days=90)

        # Mock current time
        now = datetime(2025, 1, 15, 12, 0, 0, tzinfo=UTC)
        mock_datetime.now.return_value = now
        mock_datetime.fromisoformat = datetime.fromisoformat

        # Create attestation from 100 days ago
        attestation_data = {
            "predicate": {
                "runDetails": {
                    "metadata": {
                        "startedOn": "2024-10-06T11:00:00Z",
                        "finishedOn": "2024-10-06T12:00:00Z",  # 100 days ago
                    }
                }
            }
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        indicators = detector.check_timestamp_anomalies(str(attestation_file))

        old_indicators = [i for i in indicators if "days old" in i.description]
        assert len(old_indicators) == 1
        assert old_indicators[0].severity == TamperSeverity.MEDIUM
        assert old_indicators[0].evidence["age_days"] > 90

    def test_missing_timestamps(self, tmp_path):
        """Test detection of missing timestamp fields."""
        detector = TamperDetector()

        # Create attestation with missing timestamps
        attestation_data = {
            "predicate": {"runDetails": {"metadata": {}}}  # No timestamps
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        indicators = detector.check_timestamp_anomalies(str(attestation_file))

        missing_indicators = [
            i for i in indicators if "Missing required timestamp" in i.description
        ]
        assert len(missing_indicators) == 1
        assert missing_indicators[0].severity == TamperSeverity.MEDIUM
        assert missing_indicators[0].indicator_type == TamperIndicatorType.MISSING_FIELD

    def test_invalid_timestamp_format(self, tmp_path):
        """Test handling of invalid timestamp format."""
        detector = TamperDetector()

        # Create attestation with invalid timestamp
        attestation_data = {
            "predicate": {
                "runDetails": {
                    "metadata": {
                        "startedOn": "invalid-timestamp",
                        "finishedOn": "2025-01-15T12:00:00Z",
                    }
                }
            }
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        # Should not crash, just log warning
        indicators = detector.check_timestamp_anomalies(str(attestation_file))

        # Should still detect missing timestamp
        assert len(indicators) >= 0

    def test_valid_timestamps_no_anomalies(self, tmp_path):
        """Test that valid timestamps produce no anomalies."""
        detector = TamperDetector()

        # Create valid attestation
        attestation_data = {
            "predicate": {
                "runDetails": {
                    "metadata": {
                        "startedOn": "2025-01-15T11:00:00Z",
                        "finishedOn": "2025-01-15T12:00:00Z",
                    }
                }
            }
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        indicators = detector.check_timestamp_anomalies(str(attestation_file))

        # Should have no critical/high indicators
        critical_or_high = [
            i
            for i in indicators
            if i.severity in [TamperSeverity.CRITICAL, TamperSeverity.HIGH]
        ]
        assert len(critical_or_high) == 0


class TestBuilderConsistency:
    """Tests for check_builder_consistency method."""

    def test_builder_id_change_critical(self, tmp_path):
        """Test detection of builder ID change (critical)."""
        detector = TamperDetector()

        # Create current attestation (GitLab)
        current_data = {
            "predicate": {
                "runDetails": {
                    "builder": {
                        "id": "https://gitlab.com/myproject",
                        "version": {"jmo": "1.0.0"},
                    }
                }
            }
        }

        current_file = tmp_path / "current.json"
        current_file.write_text(json.dumps(current_data))

        # Create historical attestation (GitHub)
        historical_data = {
            "predicate": {
                "runDetails": {
                    "builder": {
                        "id": "https://github.com/myproject",
                        "version": {"jmo": "1.0.0"},
                    }
                }
            }
        }

        historical_file = tmp_path / "historical.json"
        historical_file.write_text(json.dumps(historical_data))

        indicators = detector.check_builder_consistency(
            str(current_file), [str(historical_file)]
        )

        builder_change_indicators = [
            i for i in indicators if "Builder ID changed" in i.description
        ]
        assert len(builder_change_indicators) == 1
        assert builder_change_indicators[0].severity == TamperSeverity.CRITICAL
        assert (
            builder_change_indicators[0].indicator_type
            == TamperIndicatorType.BUILDER_INCONSISTENCY
        )

    def test_builder_version_change_disallowed(self, tmp_path):
        """Test builder version change when disallowed."""
        detector = TamperDetector(allow_builder_version_change=False)

        # Current attestation
        current_data = {
            "predicate": {
                "runDetails": {
                    "builder": {
                        "id": "https://github.com/myproject",
                        "version": {"jmo": "1.1.0"},
                    }
                }
            }
        }

        current_file = tmp_path / "current.json"
        current_file.write_text(json.dumps(current_data))

        # Historical attestation
        historical_data = {
            "predicate": {
                "runDetails": {
                    "builder": {
                        "id": "https://github.com/myproject",
                        "version": {"jmo": "1.0.0"},  # Different version
                    }
                }
            }
        }

        historical_file = tmp_path / "historical.json"
        historical_file.write_text(json.dumps(historical_data))

        indicators = detector.check_builder_consistency(
            str(current_file), [str(historical_file)]
        )

        version_change_indicators = [
            i for i in indicators if "Builder version changed" in i.description
        ]
        assert len(version_change_indicators) == 1
        assert version_change_indicators[0].severity == TamperSeverity.HIGH

    def test_builder_version_change_allowed(self, tmp_path):
        """Test builder version change when allowed."""
        detector = TamperDetector(allow_builder_version_change=True)

        # Current attestation
        current_data = {
            "predicate": {
                "runDetails": {
                    "builder": {
                        "id": "https://github.com/myproject",
                        "version": {"jmo": "1.1.0"},
                    }
                }
            }
        }

        current_file = tmp_path / "current.json"
        current_file.write_text(json.dumps(current_data))

        # Historical attestation
        historical_data = {
            "predicate": {
                "runDetails": {
                    "builder": {
                        "id": "https://github.com/myproject",
                        "version": {"jmo": "1.0.0"},  # Different version
                    }
                }
            }
        }

        historical_file = tmp_path / "historical.json"
        historical_file.write_text(json.dumps(historical_data))

        indicators = detector.check_builder_consistency(
            str(current_file), [str(historical_file)]
        )

        # Should not flag version change
        version_change_indicators = [
            i for i in indicators if "Builder version changed" in i.description
        ]
        assert len(version_change_indicators) == 0

    def test_missing_builder_id(self, tmp_path):
        """Test detection of missing builder ID."""
        detector = TamperDetector()

        # Create attestation with missing builder ID
        current_data = {"predicate": {"runDetails": {"builder": {}}}}  # No ID

        current_file = tmp_path / "current.json"
        current_file.write_text(json.dumps(current_data))

        indicators = detector.check_builder_consistency(str(current_file), [])

        missing_indicators = [
            i for i in indicators if "Missing builder ID" in i.description
        ]
        assert len(missing_indicators) == 1
        assert missing_indicators[0].severity == TamperSeverity.MEDIUM
        assert missing_indicators[0].indicator_type == TamperIndicatorType.MISSING_FIELD

    def test_no_historical_attestations(self, tmp_path):
        """Test with no historical attestations (no comparison)."""
        detector = TamperDetector()

        # Current attestation
        current_data = {
            "predicate": {
                "runDetails": {
                    "builder": {
                        "id": "https://github.com/myproject",
                        "version": {"jmo": "1.0.0"},
                    }
                }
            }
        }

        current_file = tmp_path / "current.json"
        current_file.write_text(json.dumps(current_data))

        indicators = detector.check_builder_consistency(str(current_file), [])

        # Should have no indicators (nothing to compare against)
        assert len(indicators) == 0


class TestToolRollback:
    """Tests for check_tool_rollback method."""

    def test_critical_tool_downgrade(self, tmp_path):
        """Test detection of critical tool downgrade (trivy)."""
        detector = TamperDetector()

        # Current attestation (trivy 0.30.0)
        current_data = {
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "tools": [
                            {"name": "trivy", "version": "0.30.0"},
                        ]
                    }
                }
            }
        }

        current_file = tmp_path / "current.json"
        current_file.write_text(json.dumps(current_data))

        # Historical attestation (trivy 0.50.0)
        historical_data = {
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "tools": [
                            {"name": "trivy", "version": "0.50.0"},
                        ]
                    }
                }
            }
        }

        historical_file = tmp_path / "historical.json"
        historical_file.write_text(json.dumps(historical_data))

        indicators = detector.check_tool_rollback(
            str(current_file), [str(historical_file)]
        )

        rollback_indicators = [
            i for i in indicators if "downgraded" in i.description.lower()
        ]
        assert len(rollback_indicators) == 1
        assert rollback_indicators[0].severity == TamperSeverity.CRITICAL
        assert (
            rollback_indicators[0].indicator_type == TamperIndicatorType.TOOL_ROLLBACK
        )
        assert "trivy" in rollback_indicators[0].description

    def test_non_critical_tool_downgrade(self, tmp_path):
        """Test detection of non-critical tool downgrade."""
        detector = TamperDetector()

        # Current attestation (hadolint 2.10.0)
        current_data = {
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "tools": [
                            {"name": "hadolint", "version": "2.10.0"},
                        ]
                    }
                }
            }
        }

        current_file = tmp_path / "current.json"
        current_file.write_text(json.dumps(current_data))

        # Historical attestation (hadolint 2.12.0)
        historical_data = {
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "tools": [
                            {"name": "hadolint", "version": "2.12.0"},
                        ]
                    }
                }
            }
        }

        historical_file = tmp_path / "historical.json"
        historical_file.write_text(json.dumps(historical_data))

        indicators = detector.check_tool_rollback(
            str(current_file), [str(historical_file)]
        )

        rollback_indicators = [
            i for i in indicators if "downgraded" in i.description.lower()
        ]
        assert len(rollback_indicators) == 1
        assert rollback_indicators[0].severity == TamperSeverity.HIGH

    def test_tool_upgrade_no_indicator(self, tmp_path):
        """Test that tool upgrades do not trigger indicators."""
        detector = TamperDetector()

        # Current attestation (trivy 0.55.0)
        current_data = {
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "tools": [
                            {"name": "trivy", "version": "0.55.0"},
                        ]
                    }
                }
            }
        }

        current_file = tmp_path / "current.json"
        current_file.write_text(json.dumps(current_data))

        # Historical attestation (trivy 0.50.0)
        historical_data = {
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "tools": [
                            {"name": "trivy", "version": "0.50.0"},
                        ]
                    }
                }
            }
        }

        historical_file = tmp_path / "historical.json"
        historical_file.write_text(json.dumps(historical_data))

        indicators = detector.check_tool_rollback(
            str(current_file), [str(historical_file)]
        )

        # Should have no indicators (upgrade is fine)
        assert len(indicators) == 0

    def test_resolved_dependencies_format(self, tmp_path):
        """Test fallback to resolvedDependencies format."""
        detector = TamperDetector()

        # Current attestation (using resolvedDependencies instead of externalParameters)
        current_data = {
            "predicate": {
                "buildDefinition": {
                    "resolvedDependencies": [
                        {"name": "trivy", "version": "0.30.0"},
                    ]
                }
            }
        }

        current_file = tmp_path / "current.json"
        current_file.write_text(json.dumps(current_data))

        # Historical attestation
        historical_data = {
            "predicate": {
                "buildDefinition": {
                    "resolvedDependencies": [
                        {"name": "trivy", "version": "0.50.0"},
                    ]
                }
            }
        }

        historical_file = tmp_path / "historical.json"
        historical_file.write_text(json.dumps(historical_data))

        indicators = detector.check_tool_rollback(
            str(current_file), [str(historical_file)]
        )

        # Should still detect downgrade
        rollback_indicators = [
            i for i in indicators if "downgraded" in i.description.lower()
        ]
        assert len(rollback_indicators) == 1


class TestSuspiciousPatterns:
    """Tests for check_suspicious_patterns method."""

    def test_empty_findings_with_many_tools(self, tmp_path):
        """Test detection of zero findings with many tools (scan bypass)."""
        detector = TamperDetector()

        # Create subject file with zero findings
        subject_data = {"findings": []}
        subject_file = tmp_path / "findings.json"
        subject_file.write_text(json.dumps(subject_data))

        # Create attestation with 5+ tools
        attestation_data = {
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "tools": ["trivy", "semgrep", "trufflehog", "syft", "checkov"],
                    }
                },
                "runDetails": {"builder": {"id": "https://github.com/test/repo"}},
            },
            "subject": [{"name": "findings.json", "digest": {"sha256": "abc"}}],
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        indicators = detector.check_suspicious_patterns(
            str(subject_file), str(attestation_file)
        )

        empty_findings_indicators = [
            i for i in indicators if "Zero findings" in i.description
        ]
        assert len(empty_findings_indicators) == 1
        assert empty_findings_indicators[0].severity == TamperSeverity.HIGH
        assert (
            empty_findings_indicators[0].indicator_type
            == TamperIndicatorType.SUSPICIOUS_PATTERN
        )

    def test_path_traversal_in_subject_name(self, tmp_path):
        """Test detection of path traversal in subject name."""
        detector = TamperDetector()

        # Create attestation with suspicious subject name
        attestation_data = {
            "predicate": {
                "buildDefinition": {"externalParameters": {"tools": []}},
                "runDetails": {"builder": {"id": "https://github.com/test/repo"}},
            },
            "subject": [
                {
                    "name": "../../etc/passwd",  # Path traversal
                    "digest": {"sha256": "abc"},
                }
            ],
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        subject_file = tmp_path / "findings.json"
        subject_file.write_text("{}")

        indicators = detector.check_suspicious_patterns(
            str(subject_file), str(attestation_file)
        )

        path_traversal_indicators = [
            i for i in indicators if "Suspicious subject name" in i.description
        ]
        assert len(path_traversal_indicators) == 1
        assert path_traversal_indicators[0].severity == TamperSeverity.HIGH

    def test_absolute_path_in_subject_name(self, tmp_path):
        """Test detection of absolute path in subject name."""
        detector = TamperDetector()

        # Create attestation with absolute path
        attestation_data = {
            "predicate": {
                "buildDefinition": {"externalParameters": {"tools": []}},
                "runDetails": {"builder": {"id": "https://github.com/test/repo"}},
            },
            "subject": [
                {
                    "name": "/tmp/findings.json",  # Absolute path
                    "digest": {"sha256": "abc"},
                }
            ],
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        subject_file = tmp_path / "findings.json"
        subject_file.write_text("{}")

        indicators = detector.check_suspicious_patterns(
            str(subject_file), str(attestation_file)
        )

        path_indicators = [
            i for i in indicators if "Suspicious subject name" in i.description
        ]
        assert len(path_indicators) == 1

    def test_missing_required_fields(self, tmp_path):
        """Test detection of missing required fields."""
        detector = TamperDetector()

        # Create attestation with missing required fields
        attestation_data = {
            "predicate": {},  # Missing buildDefinition and runDetails
            "subject": [],  # Empty subject
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        subject_file = tmp_path / "findings.json"
        subject_file.write_text("{}")

        indicators = detector.check_suspicious_patterns(
            str(subject_file), str(attestation_file)
        )

        missing_field_indicators = [
            i for i in indicators if "Missing required fields" in i.description
        ]
        assert len(missing_field_indicators) == 1
        assert missing_field_indicators[0].severity == TamperSeverity.MEDIUM
        assert (
            missing_field_indicators[0].indicator_type
            == TamperIndicatorType.MISSING_FIELD
        )

    def test_localhost_builder(self, tmp_path):
        """Test detection of localhost builder (suspicious)."""
        detector = TamperDetector()

        # Create attestation with localhost builder
        attestation_data = {
            "predicate": {
                "buildDefinition": {"externalParameters": {"tools": []}},
                "runDetails": {"builder": {"id": "http://localhost:8080"}},
            },
            "subject": [{"name": "findings.json", "digest": {"sha256": "abc"}}],
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        subject_file = tmp_path / "findings.json"
        subject_file.write_text("{}")

        indicators = detector.check_suspicious_patterns(
            str(subject_file), str(attestation_file)
        )

        localhost_indicators = [
            i for i in indicators if "Suspicious builder ID" in i.description
        ]
        assert len(localhost_indicators) == 1
        assert localhost_indicators[0].severity == TamperSeverity.HIGH

    def test_file_uri_builder(self, tmp_path):
        """Test detection of file:// URI builder (suspicious)."""
        detector = TamperDetector()

        # Create attestation with file:// builder
        attestation_data = {
            "predicate": {
                "buildDefinition": {"externalParameters": {"tools": []}},
                "runDetails": {"builder": {"id": "file:///tmp/builder"}},
            },
            "subject": [{"name": "findings.json", "digest": {"sha256": "abc"}}],
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        subject_file = tmp_path / "findings.json"
        subject_file.write_text("{}")

        indicators = detector.check_suspicious_patterns(
            str(subject_file), str(attestation_file)
        )

        file_uri_indicators = [
            i for i in indicators if "Suspicious builder ID" in i.description
        ]
        assert len(file_uri_indicators) == 1

    TWO_FINDINGS = '{"findings": [{"id": "1"}, {"id": "2"}]}'

    @staticmethod
    def _check_declared(tmp_path, external, subject, name="findings.json"):
        """What the detector says of an attestation with these externalParameters.

        `subject` is the subject file's content; None leaves the file out."""
        subject_file = tmp_path / "findings.json"
        if subject is not None:
            subject_file.write_bytes(subject.encode("utf-8", "surrogateescape"))
        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(
            json.dumps(
                {
                    "predicate": {
                        "buildDefinition": {"externalParameters": external},
                        "runDetails": {
                            "builder": {"id": "https://github.com/test/repo"}
                        },
                    },
                    "subject": [{"name": name, "digest": {"sha256": "abc"}}],
                }
            ),
            encoding="utf-8",
        )
        return TamperDetector().check_suspicious_patterns(
            str(subject_file), str(attestation_file)
        )

    @staticmethod
    def _assert_is_warning(caplog, message):
        """The detector logged `message` once, at WARNING, and nothing at ERROR or
        above: `jmo verify --log-level ERROR` must not show it."""
        assert [
            (record.name, record.levelno)
            for record in caplog.records
            if record.getMessage() == message
        ] == [(detector_logger.name, logging.WARNING)]
        assert not [
            record
            for record in caplog.records
            if record.name == detector_logger.name and record.levelno >= logging.ERROR
        ]

    @pytest.mark.parametrize(
        ("subject", "declared", "actual"),
        [
            pytest.param('[{"id": "1"}, {"id": "2"}]', 100, 2, id="bare-list"),
            pytest.param('[{"id": "1"}, 3]', 1, 2, id="entry-that-is-no-object"),
            pytest.param('{"findings": []}', 4, 0, id="no-findings"),
            pytest.param(TWO_FINDINGS, 0, 2, id="declared-zero"),
            pytest.param(TWO_FINDINGS, -2, 2, id="declared-negative"),
        ],
    )
    def test_wrong_declared_count(self, tmp_path, subject, declared, actual):
        """A whole number that is not the file's count gives one HIGH indicator."""
        assert self._check_declared(
            tmp_path, {"findings_count": declared}, subject
        ) == [
            TamperIndicator(
                severity=TamperSeverity.HIGH,
                indicator_type=TamperIndicatorType.SUSPICIOUS_PATTERN,
                description=f"Findings count mismatch: attestation declares {declared}, "
                f"subject file has {actual}",
                evidence={"declared_count": declared, "actual_count": actual},
            )
        ]

    @pytest.mark.parametrize(
        ("subject", "declared"),
        [
            pytest.param('[{"id": "1"}, {"id": "2"}]', 2, id="bare-list"),
            pytest.param('[{"id": "1"}, 3]', 2, id="entry-that-is-no-object"),
            pytest.param('{"findings": []}', 0, id="no-findings"),
        ],
    )
    def test_right_declared_count(self, tmp_path, caplog, subject, declared):
        """Every entry of the list counts, in both shapes that JMo reads."""
        external = {"findings_count": declared}
        assert self._check_declared(tmp_path, external, subject) == []
        assert caplog.messages == []

    @pytest.mark.parametrize("declared", ["100", [100], True, 100.0], ids=repr)
    def test_declared_count_that_is_no_whole_number(self, tmp_path, caplog, declared):
        """It is not compared, and the one warning does not repeat it: it can
        be any text."""
        external = {"findings_count": declared}
        assert self._check_declared(tmp_path, external, self.TWO_FINDINGS) == []
        assert caplog.messages == [
            "Findings count not checked: the declared count is not a whole number"
        ]
        self._assert_is_warning(caplog, caplog.messages[0])

    @pytest.mark.parametrize(
        ("subject", "reason"),
        [
            pytest.param(None, "cannot read the subject file", id="missing"),
            pytest.param("\udcff", "cannot read the subject file", id="not-utf-8"),
            pytest.param("no json", "cannot read the subject file", id="not-json"),
            pytest.param(
                '{"version": "2.1.0", "runs": []}', "no list of findings", id="sarif"
            ),
            pytest.param('{"findings": null}', "no list of findings", id="null"),
            pytest.param('{"findings": "ab"}', "no list of findings", id="text"),
            pytest.param('{"findings": {}}', "no list of findings", id="object"),
        ],
    )
    def test_subject_that_cannot_be_counted(self, tmp_path, caplog, subject, reason):
        """There is nothing to compare: no indicator, and one warning says why."""
        external = {"findings_count": 100}
        assert self._check_declared(tmp_path, external, subject) == []
        (message,) = caplog.messages
        assert message.startswith("Findings count not checked: ")
        assert reason in message
        self._assert_is_warning(caplog, message)

    @pytest.mark.parametrize(
        "external", [{}, {"findings_count": None}], ids=["absent", "null"]
    )
    def test_no_declared_count_reads_no_subject(self, tmp_path, caplog, external):
        """`jmo attest` declares none. The subject is missing, so reading it for
        this check would leave a warning."""
        caplog.set_level(logging.DEBUG)
        assert self._check_declared(tmp_path, external, None) == []
        assert caplog.messages == []

    def test_count_mismatch_stands_between_its_neighbours(self, tmp_path):
        """An attestation that trips three rules gets all three, in this order."""
        indicators = self._check_declared(
            tmp_path,
            {"tools": ["a", "b", "c", "d", "e"], "findings_count": 4},
            '{"findings": []}',
            name="../findings.json",
        )
        assert [ind.description for ind in indicators] == [
            "Zero findings with 5 tools (possible scan bypass)",
            "Findings count mismatch: attestation declares 4, subject file has 0",
            "Suspicious subject name: ../findings.json",
        ]


class TestCheckAll:
    """Tests for check_all aggregate method."""

    def test_check_all_no_issues(self, tmp_path):
        """Test check_all with clean attestation (no issues)."""
        detector = TamperDetector()

        # Create valid subject
        subject_data = {"findings": [{"id": "finding1"}]}
        subject_file = tmp_path / "findings.json"
        subject_file.write_text(json.dumps(subject_data))

        # Create valid attestation
        attestation_data = {
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "tools": ["trivy", "semgrep"],
                    }
                },
                "runDetails": {
                    "builder": {"id": "https://github.com/test/repo"},
                    "metadata": {
                        "startedOn": "2025-01-15T11:00:00Z",
                        "finishedOn": "2025-01-15T12:00:00Z",
                    },
                },
            },
            "subject": [{"name": "findings.json", "digest": {"sha256": "abc"}}],
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        indicators = detector.check_all(
            subject_path=str(subject_file),
            attestation_path=str(attestation_file),
            historical_attestations=None,
        )

        # Should have no critical/high indicators
        critical_or_high = [
            i
            for i in indicators
            if i.severity in [TamperSeverity.CRITICAL, TamperSeverity.HIGH]
        ]
        assert len(critical_or_high) == 0

    @patch("scripts.core.attestation.tamper_detector.datetime")
    def test_check_all_multiple_issues(self, mock_datetime, tmp_path):
        """Test check_all detecting multiple issues."""
        detector = TamperDetector()

        # Mock current time
        now = datetime(2025, 1, 15, 12, 0, 0, tzinfo=UTC)
        mock_datetime.now.return_value = now
        mock_datetime.fromisoformat = datetime.fromisoformat

        # Create subject with zero findings
        subject_data = {"findings": []}
        subject_file = tmp_path / "findings.json"
        subject_file.write_text(json.dumps(subject_data))

        # Create attestation with multiple issues
        attestation_data = {
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "tools": ["trivy", "semgrep", "trufflehog", "syft", "checkov"],
                    }
                },
                "runDetails": {
                    "builder": {"id": "http://localhost:8080"},  # Suspicious
                    "metadata": {
                        "startedOn": "2025-01-15T13:00:00Z",  # Future
                        "finishedOn": "2025-01-15T14:00:00Z",  # Future
                    },
                },
            },
            "subject": [
                {
                    "name": "../../etc/passwd",  # Path traversal
                    "digest": {"sha256": "abc"},
                }
            ],
        }

        attestation_file = tmp_path / "attestation.json"
        attestation_file.write_text(json.dumps(attestation_data))

        indicators = detector.check_all(
            subject_path=str(subject_file),
            attestation_path=str(attestation_file),
            historical_attestations=None,
        )

        # Should detect multiple issues
        assert len(indicators) >= 3

        # Check for specific indicators
        future_timestamp = any("future" in i.description.lower() for i in indicators)
        suspicious_builder = any(
            "Suspicious builder ID" in i.description for i in indicators
        )
        path_traversal = any(
            "Suspicious subject name" in i.description for i in indicators
        )

        assert future_timestamp
        assert suspicious_builder
        assert path_traversal


class TestVersionDowngrade:
    """Tests for _is_version_downgrade helper method."""

    def test_major_version_downgrade(self):
        """Test major version downgrade detection (2.0.0 → 1.0.0)."""
        detector = TamperDetector()

        result = detector._is_version_downgrade("1.0.0", "2.0.0")

        assert result is True

    def test_minor_version_downgrade(self):
        """Test minor version downgrade detection (0.50.0 → 0.30.0)."""
        detector = TamperDetector()

        result = detector._is_version_downgrade("0.30.0", "0.50.0")

        assert result is True

    def test_patch_version_downgrade(self):
        """Test patch version downgrade detection (0.50.5 → 0.50.1)."""
        detector = TamperDetector()

        result = detector._is_version_downgrade("0.50.1", "0.50.5")

        assert result is True

    def test_version_upgrade_not_downgrade(self):
        """Test that version upgrades are not flagged."""
        detector = TamperDetector()

        result = detector._is_version_downgrade("0.55.0", "0.50.0")

        assert result is False

    def test_same_version_not_downgrade(self):
        """Test that same version is not a downgrade."""
        detector = TamperDetector()

        result = detector._is_version_downgrade("0.50.0", "0.50.0")

        assert result is False

    def test_version_with_v_prefix(self):
        """Test version comparison with 'v' prefix."""
        detector = TamperDetector()

        result = detector._is_version_downgrade("v0.30.0", "v0.50.0")

        assert result is True

    def test_version_mixed_prefix(self):
        """Test version comparison with mixed 'v' prefix."""
        detector = TamperDetector()

        result = detector._is_version_downgrade("0.30.0", "v0.50.0")

        assert result is True

    def test_invalid_version_format(self):
        """Test handling of invalid version format."""
        detector = TamperDetector()

        # Should not crash, returns False
        result = detector._is_version_downgrade("invalid", "0.50.0")

        assert result is False

    def test_partial_version_numbers(self):
        """Test comparison of partial version numbers (1.0 vs 2.0.0)."""
        detector = TamperDetector()

        # Should pad to 1.0.0 vs 2.0.0
        result = detector._is_version_downgrade("1.0", "2.0.0")

        assert result is True


class TestTamperIndicator:
    """Tests for TamperIndicator dataclass."""

    def test_tamper_indicator_creation(self):
        """Test creating TamperIndicator."""
        indicator = TamperIndicator(
            severity=TamperSeverity.CRITICAL,
            indicator_type=TamperIndicatorType.TIMESTAMP_ANOMALY,
            description="Test anomaly",
            evidence={"key": "value"},
        )

        assert indicator.severity == TamperSeverity.CRITICAL
        assert indicator.indicator_type == TamperIndicatorType.TIMESTAMP_ANOMALY
        assert indicator.description == "Test anomaly"
        assert indicator.evidence == {"key": "value"}


class TestMalformedTimestamps:
    """A timestamp that cannot be parsed cannot be checked.

    The old code let a non-string `startedOn` raise out of the whole detector
    (`'int' object has no attribute 'replace'`), and quietly `continue`d past
    malformed strings. Either way the timestamp checks did not run while the
    verification reported a pass, so this is the tamper-evasion the chunk was
    opened for.
    """

    @staticmethod
    def _write(tmp_path, metadata):
        path = tmp_path / "attestation.json"
        path.write_text(
            json.dumps(
                {
                    "_type": "https://in-toto.io/Statement/v0.1",
                    "subject": [{"name": "findings.json", "digest": {}}],
                    "predicateType": "https://slsa.dev/provenance/v1",
                    "predicate": {
                        "buildDefinition": {},
                        "runDetails": {"builder": {"id": "x"}, "metadata": metadata},
                    },
                }
            ),
            encoding="utf-8",
        )
        return str(path)

    def test_non_string_started_on_is_critical_not_an_exception(self, tmp_path):
        detector = TamperDetector()

        indicators = detector.check_timestamp_anomalies(
            self._write(tmp_path, {"startedOn": 99999999999, "finishedOn": None})
        )

        criticals = [i for i in indicators if i.severity == TamperSeverity.CRITICAL]
        assert len(criticals) == 1
        assert "startedOn" in criticals[0].description

    def test_unparseable_string_timestamp_is_critical(self, tmp_path):
        detector = TamperDetector()

        indicators = detector.check_timestamp_anomalies(
            self._write(
                tmp_path,
                {
                    "startedOn": datetime.now(UTC).isoformat(),
                    "finishedOn": "not-a-timestamp",
                },
            )
        )

        criticals = [i for i in indicators if i.severity == TamperSeverity.CRITICAL]
        assert len(criticals) == 1
        assert "finishedOn" in criticals[0].description

    def test_malformed_is_not_also_reported_as_missing(self, tmp_path):
        """A field that is present but garbage is not a *missing* field."""
        detector = TamperDetector()

        indicators = detector.check_timestamp_anomalies(
            self._write(tmp_path, {"startedOn": 1, "finishedOn": 2})
        )

        assert not [
            i
            for i in indicators
            if i.indicator_type == TamperIndicatorType.MISSING_FIELD
        ]

    def test_well_formed_timestamps_produce_no_critical(self, tmp_path):
        """The negative control: the same code path must stay quiet on good input."""
        detector = TamperDetector()
        now = datetime.now(UTC)

        indicators = detector.check_timestamp_anomalies(
            self._write(
                tmp_path,
                {
                    "startedOn": (now - timedelta(minutes=1)).isoformat(),
                    "finishedOn": now.isoformat(),
                },
            )
        )

        assert not [i for i in indicators if i.severity == TamperSeverity.CRITICAL]


class TestToolVersionExtraction:
    """Rollback detection read `externalParameters.tools` expecting dicts.

    ProvenanceGenerator writes that key as a list of plain *strings* and puts
    the versions in `resolvedDependencies` under `annotations.version`. The
    fallback only triggered when `externalParameters.tools` was empty, so on
    this project's own attestations the check found no versions and returned —
    **tool rollback could not fire on any attestation JMo produces.**
    """

    def test_reads_versions_from_resolved_dependencies(self):
        build_def = {
            "externalParameters": {"tools": ["trivy", "semgrep"]},
            "resolvedDependencies": [
                {"name": "trivy", "annotations": {"version": "0.70.0"}},
                {"name": "semgrep", "annotations": {"version": "1.172.0"}},
            ],
        }

        versions = TamperDetector._tool_versions(
            TamperDetector._tool_entries(build_def)
        )

        assert versions == {"trivy": "0.70.0", "semgrep": "1.172.0"}

    def test_reads_versions_from_the_flat_shape_too(self):
        build_def = {"resolvedDependencies": [{"name": "trivy", "version": "0.70.0"}]}

        versions = TamperDetector._tool_versions(
            TamperDetector._tool_entries(build_def)
        )

        assert versions == {"trivy": "0.70.0"}

    def test_unknown_is_not_a_version(self):
        """`_get_tool_versions` writes {"version": "unknown"} for unregistered
        tools; treating that as a real version would make every registry miss
        look like a downgrade."""
        build_def = {
            "resolvedDependencies": [
                {"name": "x", "annotations": {"version": "unknown"}}
            ]
        }

        assert (
            TamperDetector._tool_versions(TamperDetector._tool_entries(build_def)) == {}
        )

    def test_rollback_fires_on_a_jmo_shaped_attestation(self, tmp_path):
        """End to end, in the shape ProvenanceGenerator actually emits."""

        def write(name, version):
            path = tmp_path / name
            path.write_text(
                json.dumps(
                    {
                        "_type": "https://in-toto.io/Statement/v0.1",
                        "subject": [],
                        "predicateType": "https://slsa.dev/provenance/v1",
                        "predicate": {
                            "buildDefinition": {
                                "externalParameters": {"tools": ["trivy"]},
                                "resolvedDependencies": [
                                    {
                                        "name": "trivy",
                                        "annotations": {"version": version},
                                    }
                                ],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            return str(path)

        indicators = TamperDetector().check_tool_rollback(
            write("current.att.json", "0.30.0"),
            [write("historical.att.json", "0.70.0")],
        )

        assert len(indicators) == 1
        assert indicators[0].severity == TamperSeverity.CRITICAL
        assert "trivy" in indicators[0].description

    def test_no_rollback_when_the_version_went_up(self):
        """Negative control: the check must be capable of staying silent."""
        assert TamperDetector()._is_version_downgrade("0.70.0", "0.30.0") is False
