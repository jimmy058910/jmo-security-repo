"""
Tests for SLSA provenance generation.

Tests the ProvenanceGenerator class which creates complete SLSA provenance
documents (in-toto statements) without signing.
"""

import hashlib
import importlib.metadata
import json
from unittest.mock import patch

from scripts.core.attestation.constants import (
    INTOTO_VERSION,
    JMO_BUILD_TYPE,
    SLSA_VERSION,
)
from scripts.core.attestation.provenance import ProvenanceGenerator
from scripts.core.attestation.tamper_detector import TamperDetector
from scripts.core.tool_registry import ToolRegistry


class TestProvenanceGeneratorInit:
    """Tests for ProvenanceGenerator initialization."""

    def test_initialization(self):
        """Test ProvenanceGenerator initializes correctly."""
        generator = ProvenanceGenerator()

        assert generator.jmo_version is not None
        assert generator.python_version is not None
        assert isinstance(generator.jmo_version, str)
        assert isinstance(generator.python_version, str)

    def test_jmo_version_format(self):
        """Test JMo version has expected format."""
        generator = ProvenanceGenerator()

        # Version should be semantic (X.Y.Z)
        parts = generator.jmo_version.split(".")
        assert len(parts) == 3
        for part in parts:
            assert part.isdigit()

    def test_python_version_format(self):
        """Test Python version has expected format."""
        generator = ProvenanceGenerator()

        # Version should be X.Y.Z
        parts = generator.python_version.split(".")
        assert len(parts) == 3
        for part in parts:
            assert part.isdigit()


class TestDigestCalculation:
    """Tests for digest calculation methods."""

    def test_calculate_sha256(self):
        """Test SHA-256 hash calculation."""
        generator = ProvenanceGenerator()
        data = b"test data"

        result = generator._calculate_sha256(data)

        expected = hashlib.sha256(data).hexdigest()
        assert result == expected

    def test_calculate_sha384(self):
        """Test SHA-384 hash calculation."""
        generator = ProvenanceGenerator()
        data = b"test data"

        result = generator._calculate_sha384(data)

        expected = hashlib.sha384(data).hexdigest()
        assert result == expected

    def test_calculate_sha512(self):
        """Test SHA-512 hash calculation."""
        generator = ProvenanceGenerator()
        data = b"test data"

        result = generator._calculate_sha512(data)

        expected = hashlib.sha512(data).hexdigest()
        assert result == expected

    def test_generate_digests(self, tmp_path):
        """Test generate_digests for a file."""
        generator = ProvenanceGenerator()

        # Create test file
        test_file = tmp_path / "test.json"
        test_file.write_bytes(b"test content")

        result = generator.generate_digests(test_file)

        assert "sha256" in result
        assert "sha384" in result
        assert "sha512" in result
        assert len(result["sha256"]) == 64  # SHA-256 hex length
        assert len(result["sha384"]) == 96  # SHA-384 hex length
        assert len(result["sha512"]) == 128  # SHA-512 hex length

    def test_generate_digests_empty_file(self, tmp_path):
        """Test generate_digests for empty file."""
        generator = ProvenanceGenerator()

        # Create empty file
        test_file = tmp_path / "empty.json"
        test_file.write_bytes(b"")

        result = generator.generate_digests(test_file)

        # Empty file should still have digests
        assert result["sha256"] == hashlib.sha256(b"").hexdigest()


class TestSubjectCreation:
    """Tests for _create_subject method."""

    def test_create_subject(self, tmp_path):
        """Test creating subject with multi-hash digests."""
        generator = ProvenanceGenerator()

        # Create test file
        findings_file = tmp_path / "findings.json"
        findings_file.write_bytes(b'{"findings": []}')

        subjects = generator._create_subject(findings_file)

        assert len(subjects) == 1
        subject = subjects[0]
        assert subject.name == "findings.json"
        assert subject.digest.sha256 is not None
        assert subject.digest.sha384 is not None
        assert subject.digest.sha512 is not None


class TestBuildDefinitionCreation:
    """Tests for _create_build_definition method."""

    def test_create_build_definition_minimal(self):
        """Test creating build definition with minimal parameters."""
        generator = ProvenanceGenerator()

        build_def = generator._create_build_definition(
            tools=["trivy"],
            targets=["repo1"],
        )

        assert build_def.buildType == f"{JMO_BUILD_TYPE}@slsa/v1"
        assert build_def.externalParameters["tools"] == ["trivy"]
        assert build_def.externalParameters["targets"] == ["repo1"]

    def test_create_build_definition_with_internal_params(self):
        """Test build definition includes internal parameters."""
        generator = ProvenanceGenerator()

        build_def = generator._create_build_definition(
            tools=["trivy", "semgrep"],
            targets=["repo1"],
            threads=8,
            timeout=1200,
        )

        assert build_def.internalParameters["version"] == generator.jmo_version
        assert build_def.internalParameters["threads"] == 8
        assert build_def.internalParameters["timeout"] == 1200

    def test_create_build_definition_empty_dependencies(self):
        """Test build definition has empty resolvedDependencies."""
        generator = ProvenanceGenerator()

        build_def = generator._create_build_definition(
            tools=[],
            targets=[],
        )

        # Phase 1 leaves dependencies empty (TODO for future phase)
        assert build_def.resolvedDependencies == []


class TestRunDetailsCreation:
    """Tests for _create_run_details method."""

    def test_create_run_details_minimal(self):
        """Test creating run details with defaults."""
        generator = ProvenanceGenerator()

        run_details = generator._create_run_details()

        assert run_details.builder.id is not None
        assert run_details.builder.version["jmo"] == generator.jmo_version
        assert run_details.builder.version["python"] == generator.python_version
        assert run_details.metadata.invocationId is not None
        assert run_details.metadata.startedOn is not None

    def test_create_run_details_with_custom_invocation_id(self):
        """Test run details with custom invocation ID."""
        generator = ProvenanceGenerator()

        run_details = generator._create_run_details(invocation_id="custom-id-123")

        assert run_details.metadata.invocationId == "custom-id-123"

    def test_create_run_details_with_timestamps(self):
        """Test run details with custom timestamps."""
        generator = ProvenanceGenerator()

        run_details = generator._create_run_details(
            started_on="2025-01-01T00:00:00Z",
            finished_on="2025-01-01T01:00:00Z",
        )

        assert run_details.metadata.startedOn == "2025-01-01T00:00:00Z"
        assert run_details.metadata.finishedOn == "2025-01-01T01:00:00Z"

    @patch.dict(
        "os.environ",
        {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "test/repo"},
        clear=True,
    )
    def test_detect_builder_id_github(self):
        """Test builder ID detection for GitHub Actions."""
        generator = ProvenanceGenerator()

        builder_id = generator._detect_builder_id()

        assert builder_id == "https://github.com/test/repo"

    @patch.dict(
        "os.environ",
        {"GITLAB_CI": "true", "CI_PROJECT_URL": "https://gitlab.com/test/project"},
        clear=True,
    )
    def test_detect_builder_id_gitlab(self):
        """Test builder ID detection for GitLab CI."""
        generator = ProvenanceGenerator()

        builder_id = generator._detect_builder_id()

        assert builder_id == "https://gitlab.com/test/project"

    @patch.dict("os.environ", {}, clear=True)
    def test_detect_builder_id_local(self):
        """Test builder ID defaults to JMo repo for local builds."""
        generator = ProvenanceGenerator()

        builder_id = generator._detect_builder_id()

        assert builder_id == "https://github.com/jimmy058910/jmo-security-repo"


class TestProvenanceGeneration:
    """Tests for complete provenance generation."""

    def test_generate_complete_provenance(self, tmp_path):
        """Test generating complete SLSA provenance document."""
        generator = ProvenanceGenerator()

        # Create test findings file
        findings_file = tmp_path / "findings.json"
        findings_file.write_text('{"findings": []}')

        provenance = generator.generate(
            findings_path=findings_file,
            tools=["trivy", "semgrep"],
            targets=["repo1"],
            threads=4,
            timeout=600,
        )

        # Verify in-toto statement structure
        assert provenance["_type"] == INTOTO_VERSION
        assert len(provenance["subject"]) == 1
        assert provenance["predicateType"] == SLSA_VERSION

        # Verify subject
        subject = provenance["subject"][0]
        assert subject["name"] == "findings.json"
        assert "sha256" in subject["digest"]

        # Verify predicate (SLSA provenance)
        predicate = provenance["predicate"]
        assert "buildDefinition" in predicate
        assert "runDetails" in predicate

        # Verify build definition
        build_def = predicate["buildDefinition"]
        assert build_def["buildType"] == f"{JMO_BUILD_TYPE}@slsa/v1"
        assert build_def["externalParameters"]["tools"] == ["trivy", "semgrep"]

        # Verify run details
        run_details = predicate["runDetails"]
        assert "builder" in run_details
        assert "metadata" in run_details

    def test_generate_with_custom_invocation_id(self, tmp_path):
        """Test generating provenance with custom invocation ID."""
        generator = ProvenanceGenerator()

        findings_file = tmp_path / "findings.json"
        findings_file.write_text('{"findings": []}')

        provenance = generator.generate(
            findings_path=findings_file,
            tools=["trivy"],
            targets=["repo1"],
            invocation_id="custom-id-abc",
        )

        metadata = provenance["predicate"]["runDetails"]["metadata"]
        assert metadata["invocationId"] == "custom-id-abc"

    def test_generate_with_timestamps(self, tmp_path):
        """Test generating provenance with custom timestamps."""
        generator = ProvenanceGenerator()

        findings_file = tmp_path / "findings.json"
        findings_file.write_text('{"findings": []}')

        provenance = generator.generate(
            findings_path=findings_file,
            tools=["trivy"],
            targets=["repo1"],
            started_on="2025-01-01T00:00:00Z",
            finished_on="2025-01-01T01:00:00Z",
        )

        metadata = provenance["predicate"]["runDetails"]["metadata"]
        assert metadata["startedOn"] == "2025-01-01T00:00:00Z"
        assert metadata["finishedOn"] == "2025-01-01T01:00:00Z"

    def test_generate_provenance_serializable(self, tmp_path):
        """Test generated provenance is JSON serializable."""
        generator = ProvenanceGenerator()

        findings_file = tmp_path / "findings.json"
        findings_file.write_text('{"findings": []}')

        provenance = generator.generate(
            findings_path=findings_file,
            tools=["trivy"],
            targets=["repo1"],
        )

        # Should be serializable to JSON
        json_str = json.dumps(provenance)
        assert json_str is not None

        # Should be deserializable
        parsed = json.loads(json_str)
        assert parsed["_type"] == INTOTO_VERSION

    def test_generate_with_multiple_tools(self, tmp_path):
        """Test generating provenance with multiple tools."""
        generator = ProvenanceGenerator()

        findings_file = tmp_path / "findings.json"
        findings_file.write_text('{"findings": []}')

        provenance = generator.generate(
            findings_path=findings_file,
            tools=["trivy", "semgrep", "trufflehog", "syft"],
            targets=["repo1", "repo2"],
        )

        external_params = provenance["predicate"]["buildDefinition"][
            "externalParameters"
        ]
        assert len(external_params["tools"]) == 4
        assert len(external_params["targets"]) == 2

    @patch.dict(
        "os.environ", {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "test/ci-repo"}
    )
    def test_generate_in_github_actions(self, tmp_path):
        """Test generating provenance in GitHub Actions environment."""
        generator = ProvenanceGenerator()

        findings_file = tmp_path / "findings.json"
        findings_file.write_text('{"findings": []}')

        provenance = generator.generate(
            findings_path=findings_file,
            tools=["trivy"],
            targets=["repo1"],
        )

        builder_id = provenance["predicate"]["runDetails"]["builder"]["id"]
        assert builder_id == "https://github.com/test/ci-repo"


class TestProvenanceValidation:
    """Tests for provenance document validation."""

    def test_provenance_has_required_fields(self, tmp_path):
        """Test provenance document has all required fields."""
        generator = ProvenanceGenerator()

        findings_file = tmp_path / "findings.json"
        findings_file.write_text('{"findings": []}')

        provenance = generator.generate(
            findings_path=findings_file,
            tools=["trivy"],
            targets=["repo1"],
        )

        # Required top-level fields
        assert "_type" in provenance
        assert "subject" in provenance
        assert "predicateType" in provenance
        assert "predicate" in provenance

        # Required predicate fields
        predicate = provenance["predicate"]
        assert "buildDefinition" in predicate
        assert "runDetails" in predicate

    def test_provenance_types_correct(self, tmp_path):
        """Test provenance uses correct type URIs."""
        generator = ProvenanceGenerator()

        findings_file = tmp_path / "findings.json"
        findings_file.write_text('{"findings": []}')

        provenance = generator.generate(
            findings_path=findings_file,
            tools=["trivy"],
            targets=["repo1"],
        )

        # v1, not v0.1: a SLSA Provenance v1 predicate is specified to
        # travel in an in-toto Statement v1, and external verifiers
        # (cosign, slsa-verifier) expect the pair to agree (#946).
        assert provenance["_type"] == "https://in-toto.io/Statement/v1"
        assert provenance["predicateType"] == "https://slsa.dev/provenance/v1"

        build_type = provenance["predicate"]["buildDefinition"]["buildType"]
        assert build_type.startswith("https://jmotools.com/jmo-scan/v1")
        assert "@slsa/v1" in build_type


class TestSubjectIdentifiesWhatWasAttested:
    """`_create_subject` hard-coded `name="findings.json"`.

    An attestation over `report.sarif` that names `findings.json` does not
    identify what it attests, and `jmo verify` printed that wrong name back as
    though it had been read from the file.
    """

    def test_subject_name_is_the_real_filename(self, tmp_path):
        from scripts.core.attestation.provenance import ProvenanceGenerator

        subject = tmp_path / "report.sarif"
        subject.write_text('{"runs": []}', encoding="utf-8")

        statement = ProvenanceGenerator().generate(
            findings_path=subject, tools=[], targets=[]
        )

        assert statement["subject"][0]["name"] == "report.sarif"

    def test_subject_name_stays_a_bare_filename(self, tmp_path):
        """check_suspicious_patterns flags "..' and a leading '/', so the name
        must not become a path just because the caller passed one."""
        from scripts.core.attestation.provenance import ProvenanceGenerator

        nested = tmp_path / "results" / "summaries"
        nested.mkdir(parents=True)
        subject = nested / "findings.json"
        subject.write_text('{"findings": []}', encoding="utf-8")

        statement = ProvenanceGenerator().generate(
            findings_path=subject, tools=[], targets=[]
        )

        name = statement["subject"][0]["name"]
        assert name == "findings.json"
        assert ".." not in name and not name.startswith("/")


class TestGeneratedTimestamps:
    """No caller ever passed `finished_on`, so every attestation JMo has ever
    written omitted `finishedOn` — and the tamper detector's "Missing required
    timestamp fields" therefore fired on every verification of a good document,
    where nothing displayed it."""

    def test_finished_on_is_recorded(self, tmp_path):
        from scripts.core.attestation.provenance import ProvenanceGenerator

        subject = tmp_path / "findings.json"
        subject.write_text('{"findings": []}', encoding="utf-8")

        metadata = ProvenanceGenerator().generate(
            findings_path=subject, tools=[], targets=[]
        )["predicate"]["runDetails"]["metadata"]

        assert metadata["finishedOn"]
        assert metadata["startedOn"] <= metadata["finishedOn"]

    def test_started_on_is_stamped_before_finished_on(self, tmp_path):
        """The clock must be read in the order the fields claim.

        `_create_run_details` defaults `startedOn` internally, so passing
        `finished_on=... or now()` at the call site stamped *finished* first
        and *started* second — and any clock tick falling between the two calls
        produced a document asserting it finished before it began, which
        `check_timestamp_anomalies` rightly calls CRITICAL.

        Wall-clock granularity on Windows is coarse enough that both reads
        usually land in one tick and the strings come out equal, so the
        assertion above only caught this under parallel load. Here the clock is
        forced to advance on every read, which makes the ordering observable
        every run instead of on an unlucky one.
        """
        from datetime import UTC, datetime, timedelta

        from scripts.core.attestation.provenance import ProvenanceGenerator

        subject = tmp_path / "findings.json"
        subject.write_text('{"findings": []}', encoding="utf-8")

        base = datetime(2026, 8, 21, 12, 0, 0, tzinfo=UTC)
        ticks = iter(range(1, 100))

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return base + timedelta(seconds=next(ticks))

        with patch("scripts.core.attestation.provenance.datetime", Clock):
            metadata = ProvenanceGenerator().generate(
                findings_path=subject, tools=[], targets=[]
            )["predicate"]["runDetails"]["metadata"]

        assert metadata["startedOn"] < metadata["finishedOn"], (
            f"startedOn {metadata['startedOn']} is not before "
            f"finishedOn {metadata['finishedOn']}"
        )

    def test_a_generated_attestation_raises_no_tamper_indicator(self, tmp_path):
        """The end-to-end form: JMo's own output must verify clean.

        This is the guard that would have caught the missing timestamp, and it
        is deliberately phrased over the *whole* indicator list rather than one
        field — a document this project produces should not trip its own
        detector at all.
        """
        from scripts.core.attestation.provenance import ProvenanceGenerator
        from scripts.core.attestation.tamper_detector import TamperDetector

        subject = tmp_path / "findings.json"
        subject.write_text('{"findings": []}', encoding="utf-8")

        attestation = tmp_path / "findings.json.att.json"
        attestation.write_text(
            json.dumps(
                ProvenanceGenerator().generate(
                    findings_path=subject,
                    tools=["trivy"],
                    targets=["."],
                )
            ),
            encoding="utf-8",
        )

        indicators = TamperDetector().check_all(
            subject_path=str(subject), attestation_path=str(attestation)
        )

        assert indicators == [], [i.description for i in indicators]


class TestToolVersionResolution:
    """Tests for per-tool version resolution in _get_tool_versions."""

    @staticmethod
    def _registry_versions() -> tuple[str, str]:
        registry = ToolRegistry()
        trivy, syft = registry.get_tool("trivy"), registry.get_tool("syft")
        assert trivy is not None and syft is not None
        return trivy.version, syft.version

    def test_missing_dependency_tool_preserves_remaining_versions(self):
        trivy_v, syft_v = self._registry_versions()
        with patch(
            "scripts.core.attestation.provenance.importlib.metadata.version",
            side_effect=importlib.metadata.PackageNotFoundError("yara-x"),
        ):
            deps = ProvenanceGenerator()._get_tool_versions(["trivy", "yara-x", "syft"])

        assert [d["name"] for d in deps] == ["trivy", "yara-x", "syft"]
        assert deps[0]["annotations"]["version"] == trivy_v
        assert deps[1]["uri"] == "https://pypi.org/project/yara-x/"
        assert deps[1]["annotations"]["version"] == "unknown"
        assert deps[2]["annotations"]["version"] == syft_v

    def test_generate_with_missing_dependency_tool_and_tamper_detector(self, tmp_path):
        trivy_v, syft_v = self._registry_versions()
        findings = tmp_path / "findings.json"
        findings.write_text('{"findings": []}', encoding="utf-8")
        with patch(
            "scripts.core.attestation.provenance.importlib.metadata.version",
            side_effect=importlib.metadata.PackageNotFoundError("yara-x"),
        ):
            statement = ProvenanceGenerator().generate(
                findings_path=findings, tools=["trivy", "yara-x", "syft"], targets=[]
            )

        build_def = statement["predicate"]["buildDefinition"]
        deps = build_def["resolvedDependencies"]
        assert [d["name"] for d in deps] == ["trivy", "yara-x", "syft"]
        assert deps[1]["uri"] == "https://pypi.org/project/yara-x/"
        assert deps[1]["annotations"]["version"] == "unknown"
        versions = TamperDetector._tool_versions(
            TamperDetector._tool_entries(build_def)
        )
        assert versions == {"trivy": trivy_v, "syft": syft_v}

    def test_generate_with_unreadable_dependency_metadata(self, tmp_path):
        trivy_v, syft_v = self._registry_versions()
        findings = tmp_path / "findings.json"
        findings.write_text('{"findings": []}', encoding="utf-8")
        for kwargs in (
            {"side_effect": OSError("io error")},
            {"side_effect": UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid")},
            {"side_effect": KeyError("Version")},
            {"side_effect": ValueError("bad metadata")},
            {"return_value": None},
            {"return_value": ""},
            {"return_value": "   "},
        ):
            with patch(
                "scripts.core.attestation.provenance.importlib.metadata.version",
                **kwargs,
            ):
                statement = ProvenanceGenerator().generate(
                    findings, tools=["trivy", "yara-x", "syft"], targets=[]
                )
            deps = statement["predicate"]["buildDefinition"]["resolvedDependencies"]
            assert [d["name"] for d in deps] == ["trivy", "yara-x", "syft"]
            assert deps[0]["annotations"]["version"] == trivy_v
            assert deps[1]["uri"] == "https://pypi.org/project/yara-x/"
            assert deps[1]["annotations"]["version"] == "unknown"
            assert deps[2]["annotations"]["version"] == syft_v

    def test_registry_file_not_found_preserves_builtin_and_dependency_tools(self):
        generator = ProvenanceGenerator()
        with (
            patch(
                "scripts.core.tool_registry.ToolRegistry",
                side_effect=FileNotFoundError("versions.yaml not found"),
            ) as mock_registry,
            patch(
                "scripts.core.attestation.provenance.importlib.metadata.version",
                return_value="1.2.3",
            ),
        ):
            deps = generator._get_tool_versions(["trivy", "jmo-native", "yara-x"])

        assert [d["name"] for d in deps] == ["trivy", "jmo-native", "yara-x"]
        assert deps[0] == {"name": "trivy", "annotations": {"version": "unknown"}}
        assert deps[1]["uri"] == "urn:jmo:tool:jmo-native"
        assert deps[1]["annotations"]["version"] == generator.jmo_version
        assert deps[2]["uri"] == "https://pypi.org/project/yara-x/"
        assert deps[2]["annotations"]["version"] == "1.2.3"
        mock_registry.assert_called_once()
