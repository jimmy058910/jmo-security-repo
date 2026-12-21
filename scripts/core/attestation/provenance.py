"""
SLSA Provenance generation for JMo Security scans.

This module implements the core provenance generation logic without signing.
Signing is handled separately in Phase 3 (Sigstore integration).

Usage:
    generator = ProvenanceGenerator()
    provenance = generator.generate(
        findings_path=Path("results/findings.json"),
        tools=["trivy", "opengrep"],
        targets=["repo1"]
    )
"""

import hashlib
import importlib.metadata
import logging
import os
import re
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from scripts.core.jmo_version import get_jmo_version

from .constants import INTOTO_VERSION, JMO_BUILD_TYPE, SLSA_VERSION
from .metadata_capture import MetadataCapture
from .models import (
    BuildDefinition,
    Builder,
    Digest,
    InTotoStatement,
    Metadata,
    RunDetails,
    SLSAProvenance,
    Subject,
)

if TYPE_CHECKING:
    from scripts.core.tool_registry import ToolInfo

logger = logging.getLogger(__name__)


class ProvenanceGenerator:
    """Generate SLSA provenance documents for JMo Security scans."""

    def __init__(self):
        """Initialize provenance generator."""
        self.jmo_version = self._get_jmo_version()
        self.python_version = self._get_python_version()
        self._tool_registry = None  # Lazy-loaded tool registry

    def _get_jmo_version(self) -> str:
        """Get the JMo Security version recorded as the builder's.

        Delegates to the shared resolver. Opening `pyproject.toml` beside the
        source raised FileNotFoundError in a wheel installation, which has no
        `pyproject.toml` above the package, so `jmo attest` stopped there.
        """
        return get_jmo_version()

    def _get_python_version(self) -> str:
        """Get current Python version.

        Returns:
            Version string (e.g., "3.11.5")
        """
        return f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

    def _calculate_sha256(self, data: bytes) -> str:
        """Calculate SHA-256 hash of data.

        Args:
            data: Bytes to hash

        Returns:
            Hexadecimal hash string
        """
        return hashlib.sha256(data).hexdigest()

    def _calculate_sha384(self, data: bytes) -> str:
        """Calculate SHA-384 hash of data.

        Args:
            data: Bytes to hash

        Returns:
            Hexadecimal hash string
        """
        return hashlib.sha384(data).hexdigest()

    def _calculate_sha512(self, data: bytes) -> str:
        """Calculate SHA-512 hash of data.

        Args:
            data: Bytes to hash

        Returns:
            Hexadecimal hash string
        """
        return hashlib.sha512(data).hexdigest()

    def generate_digests(self, file_path: Path) -> dict[str, str]:
        """Generate multiple hash digests for a file.

        SLSA recommends multiple hash algorithms for defense-in-depth.

        Args:
            file_path: Path to file to hash

        Returns:
            Dictionary with sha256, sha384, sha512 hashes
        """
        with open(file_path, "rb") as f:
            data = f.read()

        return {
            "sha256": self._calculate_sha256(data),
            "sha384": self._calculate_sha384(data),
            "sha512": self._calculate_sha512(data),
        }

    def _create_subject(self, findings_path: Path) -> list[Subject]:
        """Create subject list for in-toto statement.

        Args:
            findings_path: Path to findings.json file

        Returns:
            List of Subject objects
        """
        digests = self.generate_digests(findings_path)

        digest = Digest(
            sha256=digests["sha256"], sha384=digests["sha384"], sha512=digests["sha512"]
        )

        # The subject's own filename, not the literal "findings.json" — an
        # attestation over report.sarif that names findings.json does not
        # identify what it attests. `.name` keeps it a bare filename, which is
        # what check_suspicious_patterns expects (no "..", no leading "/").
        subject = Subject(name=findings_path.name, digest=digest)

        return [subject]

    def _get_tool_versions(self, tools: list[str]) -> list[dict[str, Any]]:
        """Get version information for specified tools.

        Loads tool version data from the ToolRegistry and formats it as
        SLSA ResourceDescriptor objects for the resolvedDependencies field.

        Args:
            tools: List of tool names used in the scan

        Returns:
            List of ResourceDescriptor-compatible dicts with name, uri, and annotations
        """
        if not tools:
            return []

        from scripts.core.tool_registry import (
            BUILTIN_TOOLS,
            DEPENDENCY_TOOLS,
            ToolRegistry,
        )

        resolved_deps: list[dict[str, Any]] = []
        registry_unavailable = False

        for tool_name in tools:
            if tool_name in BUILTIN_TOOLS:
                resolved_deps.append(
                    {
                        "name": tool_name,
                        "uri": f"urn:jmo:tool:{tool_name}",
                        "annotations": {"version": self.jmo_version},
                    }
                )
                continue
            if tool_name in DEPENDENCY_TOOLS:
                dist = DEPENDENCY_TOOLS[tool_name]
                try:
                    raw_version = importlib.metadata.version(dist)
                except (
                    importlib.metadata.PackageNotFoundError,
                    OSError,
                    UnicodeError,
                    KeyError,
                    ValueError,
                ) as exc:
                    logger.debug(f"Failed to read version for {dist}: {exc}")
                    version = "unknown"
                else:
                    if not isinstance(raw_version, str) or not raw_version.strip():
                        logger.debug(f"Missing or empty version metadata for {dist}")
                        version = "unknown"
                    else:
                        version = raw_version.strip()
                resolved_deps.append(
                    {
                        "name": tool_name,
                        "uri": f"https://pypi.org/project/{dist}/",
                        "annotations": {"version": version},
                    }
                )
                continue
            if self._tool_registry is None and not registry_unavailable:
                try:
                    self._tool_registry = ToolRegistry()
                except Exception as e:
                    logger.debug(f"Failed to load tool registry: {e}")
                    registry_unavailable = True
            if self._tool_registry is None:
                resolved_deps.append(
                    {"name": tool_name, "annotations": {"version": "unknown"}}
                )
                continue
            try:
                tool_info = self._tool_registry.get_tool(tool_name)
            except Exception as e:
                logger.debug(f"Failed to resolve tool version for {tool_name}: {e}")
                resolved_deps.append(
                    {"name": tool_name, "annotations": {"version": "unknown"}}
                )
                continue
            if tool_info:
                resolved_deps.append(
                    {
                        "name": tool_name,
                        "uri": self._get_tool_uri(tool_info),
                        "annotations": {
                            "version": tool_info.version,
                            "category": tool_info.category,
                            "critical": tool_info.critical,
                        },
                    }
                )
            else:
                logger.debug(f"Tool not found in registry: {tool_name}")
                resolved_deps.append(
                    {"name": tool_name, "annotations": {"version": "unknown"}}
                )

        return resolved_deps

    def _get_tool_uri(self, tool_info: "ToolInfo") -> str:
        """Generate URI for a tool based on its installation source.

        Args:
            tool_info: ToolInfo object from the registry

        Returns:
            URI string pointing to the tool's canonical location
        """
        if tool_info.github_repo:
            return f"https://github.com/{tool_info.github_repo}"
        elif tool_info.pypi_package:
            return f"https://pypi.org/project/{tool_info.pypi_package}/"
        else:
            # Fallback to tool name
            return f"urn:jmo:tool:{tool_info.name}"

    def _scanned_source(self, targets: list[str]) -> dict[str, Any]:
        """Git context for the scanned tree, or ``{}``.

        `MetadataCapture` was 183 lines with 23 tests and **no callers** -- its
        own docstring named `ProvenanceGenerator` as the caller, and this class
        did not import it. So the commit SHA it knows how to read never reached
        the attestation, and JMo's provenance could not answer "which commit was
        scanned" (#945).

        Which repo was the open question. The subject's directory is not the
        scanned tree -- `findings.json` lives in the results directory, which
        need not be a repo at all -- so the context comes from the scan's own
        targets, and **only when there is exactly one**. Two targets mean no
        single commit describes the scan, and asserting one anyway would be a
        fresh false statement in the one document whose purpose is to be
        believed. `capture_git_context` already degrades to ``{}`` outside a
        repository, so a non-repo target is silently, correctly empty.
        """
        if len(targets) != 1:
            return {}

        # Only look where a repository could be. `cmd_attest` fills `targets`
        # from `--scan-args`'s `repos`, which may hold repository *names*
        # rather than paths; shelling out to `git -C repo1` for those is a
        # pointless spawn whose failure we would then discard anyway.
        target = str(targets[0])
        if not Path(target).is_dir():
            return {}

        captured = MetadataCapture().capture_git_context(target)

        # Validate before believing. A commit is 7-40 hex characters; anything
        # else is not a measurement and has no place in a document whose whole
        # purpose is to be believed. This is not hypothetical padding -- a test
        # that patches `subprocess.run` wholesale hands this code a Mock where
        # a SHA should be, and without the check that Mock reached
        # `json.dumps`. Silent JSON corruption in an attestation is a worse
        # failure than an omitted field.
        context: dict[str, Any] = {}
        commit = captured.get("commit")
        if isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{7,40}", commit):
            context["commit"] = commit
        for key in ("branch", "tag"):
            value = captured.get(key)
            if isinstance(value, str) and value:
                context[key] = value
        return context

    def _create_build_definition(
        self,
        tools: list[str],
        targets: list[str],
        threads: int | None = None,
        timeout: int | None = None,
    ) -> BuildDefinition:
        """Create build definition with scan parameters.

        Args:
            tools: List of tools used
            targets: List of scan targets
            threads: Number of parallel threads, if the scan reported one
            timeout: Timeout in seconds, if the scan reported one

        Returns:
            BuildDefinition object
        """
        # Include SLSA version reference in buildType
        # Format: https://jmotools.com/jmo-scan/v1@slsa/v1
        build_type_with_slsa = f"{JMO_BUILD_TYPE}@slsa/v1"

        # Get tool version information for resolvedDependencies
        resolved_deps = self._get_tool_versions(tools)

        # Omit rather than invent. These defaulted to 4 and 600, so every
        # attestation asserted a thread count and a timeout that nobody had
        # measured — a false statement in the one document whose whole purpose
        # is to be believed about how the scan ran.
        internal: dict[str, Any] = {"version": self.jmo_version}
        if threads is not None:
            internal["threads"] = threads
        if timeout is not None:
            internal["timeout"] = timeout

        external: dict[str, Any] = {
            "tools": tools,
            "targets": targets,
        }

        # The commit goes in `resolvedDependencies` as a ResourceDescriptor with
        # a `gitCommit` digest -- SLSA v1's own shape for "the exact source this
        # was built from", and what an external verifier looks for. Branch and
        # tag are not digests, so they belong in externalParameters instead.
        # Both are omitted entirely when unknown; a `source` key present but
        # empty would read as a measurement that came back blank.
        git_context = self._scanned_source(targets)
        commit = git_context.get("commit")
        if commit:
            resolved_deps.append(
                {
                    "name": "scanned-source",
                    "uri": f"file://{targets[0]}",
                    "digest": {"gitCommit": commit},
                }
            )
        source = {k: v for k, v in git_context.items() if k != "commit" and v}
        if source:
            external["source"] = source

        return BuildDefinition(
            buildType=build_type_with_slsa,
            externalParameters=external,
            internalParameters=internal,
            resolvedDependencies=resolved_deps,
        )

    def _create_run_details(
        self,
        invocation_id: str | None = None,
        started_on: str | None = None,
        finished_on: str | None = None,
    ) -> RunDetails:
        """Create run details with builder and timing metadata.

        Args:
            invocation_id: Unique invocation ID (generated if None)
            started_on: ISO 8601 start timestamp (current time if None)
            finished_on: ISO 8601 finish timestamp (optional)

        Returns:
            RunDetails object
        """
        if invocation_id is None:
            invocation_id = str(uuid.uuid4())

        if started_on is None:
            started_on = datetime.now(UTC).isoformat()

        # Detect CI environment and set builder ID accordingly
        builder_id = self._detect_builder_id()

        builder = Builder(
            id=builder_id,
            version={
                "jmo": self.jmo_version,
                "python": self.python_version,
            },
        )

        metadata = Metadata(
            invocationId=invocation_id, startedOn=started_on, finishedOn=finished_on
        )

        return RunDetails(builder=builder, metadata=metadata)

    def _detect_builder_id(self) -> str:
        """Detect builder ID based on CI environment.

        Returns:
            Builder ID string (GitHub Actions URL, GitLab CI URL, or JMo repo URL)
        """
        from .ci_detector import CIDetector

        detector = CIDetector()
        ci_provider = detector.get_ci_provider()

        if ci_provider == "github":
            # GitHub Actions: Use repository URL from GITHUB_REPOSITORY
            repo = os.getenv("GITHUB_REPOSITORY", "unknown/unknown")
            return f"https://github.com/{repo}"
        elif ci_provider == "gitlab":
            # GitLab CI: Use project URL from CI_PROJECT_URL
            project_url = os.getenv(
                "CI_PROJECT_URL", "https://gitlab.com/unknown/unknown"
            )
            return project_url
        else:
            # Local or generic CI: Use JMo repository URL
            return "https://github.com/jimmy058910/jmo-security-repo"

    def generate(
        self,
        findings_path: Path,
        tools: list[str],
        targets: list[str],
        threads: int | None = None,
        timeout: int | None = None,
        invocation_id: str | None = None,
        started_on: str | None = None,
        finished_on: str | None = None,
    ) -> dict[str, Any]:
        """Generate complete SLSA provenance document.

        Args:
            findings_path: Path to findings.json file
            tools: List of tools used in scan
            targets: List of scan targets
            threads: Number of parallel threads, omitted from the document when
                the caller does not know it
            timeout: Timeout in seconds, omitted when the caller does not know it
            invocation_id: Unique scan ID (auto-generated if None)
            started_on: ISO 8601 start timestamp (current time if None)
            finished_on: ISO 8601 finish timestamp (set on completion if None)

        Returns:
            Complete in-toto statement with SLSA provenance (as dict)
        """
        # Create subject (findings.json)
        subjects = self._create_subject(findings_path)

        # Create build definition
        build_definition = self._create_build_definition(
            tools=tools,
            targets=targets,
            threads=threads,
            timeout=timeout,
        )

        # Create run details. finishedOn was never supplied by any caller, so
        # every attestation JMo has produced omitted it — and the tamper
        # detector's "Missing required timestamp fields" therefore fired on
        # every verification of a perfectly good document. Stamp the moment
        # generation completes: that is a fact this code actually knows.
        #
        # Resolve both here, started first. Leaving startedOn to be defaulted
        # inside _create_run_details stamped it *after* finishedOn, so on any
        # clock tick that fell between the two calls the document claimed to
        # have finished before it began — which `check_timestamp_anomalies`
        # correctly reports as CRITICAL. Caught by the suite under load; on an
        # idle Windows box both calls land in the same ~1ms tick and the strings
        # come out equal, which is why it looked fine when run alone.
        started_on = started_on or datetime.now(UTC).isoformat()
        finished_on = finished_on or datetime.now(UTC).isoformat()

        run_details = self._create_run_details(
            invocation_id=invocation_id,
            started_on=started_on,
            finished_on=finished_on,
        )

        # Create SLSA provenance
        slsa_provenance = SLSAProvenance(
            buildDefinition=build_definition, runDetails=run_details
        )

        # Create in-toto statement
        statement = InTotoStatement(
            _type=INTOTO_VERSION,
            subject=subjects,
            predicateType=SLSA_VERSION,
            predicate=slsa_provenance.to_dict(),
        )

        return statement.to_dict()
