#!/usr/bin/env python3
"""
TruffleHog adapter - Maps TruffleHog secrets scan JSON to CommonFinding schema.

Plugin Architecture (v0.9.0):
- Uses @adapter_plugin decorator for auto-discovery
- Inherits from AdapterPlugin base class
- Returns Finding objects (not dicts)
- Auto-loaded by plugin registry

v1.0.0 Feature #1:
- Secret scanning with live API verification
- Git history, filesystem, and cloud scanning
- 700+ detector patterns
- Verification against live APIs (reduces false positives)

Tool Version: 3.63.0+
Output Format: NDJSON (newline-delimited JSON), also supports JSON array
Exit Codes: 0 (clean), 1 (findings), 2 (error)

Supported Scan Sources:
- git: Git repository history scanning
- github: GitHub organization/repo scanning
- gitlab: GitLab organization/repo scanning
- filesystem: Local directory scanning
- s3: AWS S3 bucket scanning
- gcs: Google Cloud Storage scanning
- circleci: CircleCI builds scanning
- docker: Docker image layer scanning

Detector Categories (700+ patterns):
- Cloud providers: AWS, GCP, Azure, DigitalOcean
- Code hosting: GitHub, GitLab, Bitbucket tokens
- Communication: Slack, Discord, Telegram tokens
- Payment: Stripe, Square, Plaid API keys
- SaaS: Sendgrid, Twilio, Datadog, etc.
- Databases: MongoDB, Redis, PostgreSQL URIs

Severity Classification:
- HIGH: every secret, verified (confirmed active via API) or not; the tags
  and risk.confidence say which
- CWE-798: Use of Hard-coded Credentials

Example:
    >>> adapter = TruffleHogAdapter()
    >>> findings = adapter.parse(Path('trufflehog.json'))
    >>> # Returns verified and unverified secrets as findings

See Also:
    - https://github.com/trufflesecurity/trufflehog
    - OWASP Secrets Management Cheat Sheet
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from scripts.core.adapters.common import (
    pinned_version,
    safe_load_ndjson_file,
    wrong_form,
)
from scripts.core.common_finding import normalize_severity, secret_digest
from scripts.core.plugin_api import (
    AdapterPlugin,
    Finding,
    PluginMetadata,
    adapter_plugin,
)

# Lob test-mode API keys are `test_` followed by 35 hex-ish characters.
# TruffleHog's detector for them accepts underscores in that run, and pytest
# names every test function `test_<words_with_underscores>` - so the two
# collide by construction, and any Python project whose test names happen to be
# 35 characters long produces Lob "secrets".
#
# They come back **Verified: true**, because Lob's API accepts test-mode keys,
# so nothing downstream can tell them apart: the adapter graded them HIGH and
# `zero-secrets.rego` ("blocks all verified secrets") failed the build. That was
# #724, and it reached users as well as CI - `jmo scan` runs the same detector.
#
# The separator is the underscore. A real key has none; a Python identifier
# always does. Measured over this repository's `tests/` tree: 2318 Lob findings,
# 412 distinct, **412/412 containing an underscore and 0/412 matching
# `[0-9a-f]{35}`**. Filtering on it costs no real detection.
LOB_KEY_PREFIX = "test_"


# Every TruffleHog field that can carry the matched credential, in whole or in
# part. `raw` is serialised into findings.json and stored in the history
# database, so keeping the record verbatim leaks the secret just as surely as
# putting it in the message did.
#
# `Redacted` is on this list deliberately: measured on juice-shop, TruffleHog's
# Redacted value for the PrivateKey detector is the key's first 64 characters.
# It is a display convenience, not a guarantee.
SECRET_BEARING_FIELDS = frozenset(
    {
        "Raw",
        "RawV2",
        "Redacted",
        "SecretParts",
        "StructuredData",
        "ExtraData",
    }
)


def _scrub_secret_fields(record: dict) -> dict:
    """Return `record` without any field that can carry credential material.

    An allowlist would be safer still, but TruffleHog adds detector-specific
    keys and a denylist keeps the useful provenance (SourceMetadata,
    DetectorName, Verified, DecoderName) without needing to track them.

    `ExtraData` is dropped because it is detector-defined and has carried
    decoded JWT claims; there is no way to know in advance that a given
    detector will not put secret-derived content there.
    """
    return {k: v for k, v in record.items() if k not in SECRET_BEARING_FIELDS}


def _history_context(git: dict) -> dict[str, str]:
    """`secretContext` for a record from `trufflehog git`: the commit, its
    author (trufflehog's `email` is already `Name <address>`), and its date.

    trufflehog writes `2026-01-02 03:04:05 +0000`, which is not the ISO 8601
    date-time the schema asks for; a date that does not parse is left out
    rather than stored in a shape readers cannot use.
    """
    context = {"commit": str(git["commit"])}
    author = git.get("email")
    if isinstance(author, str) and author:
        context["author"] = author
    try:
        context["date"] = datetime.strptime(
            str(git.get("timestamp")), "%Y-%m-%d %H:%M:%S %z"
        ).isoformat()
    except ValueError:
        pass
    return context


def _is_pytest_name_matched_as_lob_key(detector: str, secret: object) -> bool:
    """True when a Lob "secret" is really a pytest function name.

    Deliberately narrow: only the Lob detector, only a `test_` prefix, and only
    when the remainder contains an underscore. Anything else - including a
    genuine Lob key, and every other detector - is left alone.
    """
    if detector != "Lob" or not isinstance(secret, str):
        return False
    if not secret.startswith(LOB_KEY_PREFIX):
        return False
    return "_" in secret[len(LOB_KEY_PREFIX) :]


@adapter_plugin(
    PluginMetadata(
        name="trufflehog",
        version="1.0.0",
        author="JMo Security",
        description="Adapter for TruffleHog secret scanner (working tree and git history)",
        tool_name="trufflehog",
        schema_version="1.2.0",
        output_format="json",
        exit_codes={0: "clean", 1: "findings", 2: "error"},
    )
)
class TruffleHogAdapter(AdapterPlugin):
    """TruffleHog secret scanner adapter (plugin architecture)."""

    @property
    def metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return self.__class__._plugin_metadata  # type: ignore[attr-defined,no-any-return]  # Dynamically attached by @adapter_plugin decorator

    def parse(self, output_path: Path) -> list[Finding]:
        """Parse TruffleHog JSON/NDJSON output and return normalized findings.

        Args:
            output_path: Path to trufflehog.json output file

        Returns:
            List of Finding objects following CommonFinding schema v1.2.0
        """
        findings: list[Finding] = []
        # A record carries no version (3.97.1's keys have none; it is only in
        # the stderr log), so every finding said "unknown" (#1333). The pinned
        # one, as the SARIF bindings take theirs.
        version = pinned_version("trufflehog") or "unknown"
        all_known = True

        for f in safe_load_ndjson_file(output_path):
            known_as = f.get("DetectorName") or f.get("Detector")
            all_known = all_known and bool(known_as)
            detector = str(known_as or "Unknown")
            verified = bool(f.get("Verified") or f.get("verified") or False)

            secret = f.get("Raw")
            if _is_pytest_name_matched_as_lob_key(detector, secret):
                continue

            # The location is SourceMetadata.Data.Filesystem for a tree record
            # and SourceMetadata.Data.Git for a history one (v2.0.0 Phase 3,
            # G1). Reading the first alone gave every history record path ""
            # and line 0, so two keys in two commits shared one id and one was
            # dropped (measured before the fix).
            file_path = ""
            fs: dict = {}
            git: dict = {}
            sm = f.get("SourceMetadata") or {}
            data = sm.get("Data") if isinstance(sm, dict) else {}
            if isinstance(data, dict):
                for key in ("Filesystem", "Git"):
                    candidate = data.get(key) or {}
                    if isinstance(candidate, dict) and candidate:
                        fs = candidate
                        git = candidate if key == "Git" else {}
                        file_path = fs.get("file") or fs.get("path") or ""
                        break
            # Some variants include Filename / Raw etc.
            file_path = file_path or f.get("Filename") or f.get("Path") or ""

            start_line = None
            if isinstance(f.get("StartLine"), int):
                start_line = f["StartLine"]
            elif isinstance(f.get("Line"), int):
                start_line = f["Line"]
            elif isinstance(fs.get("line"), int):
                # Where TruffleHog actually puts it for a filesystem scan.
                # Measured on juice-shop: `StartLine` present on 0 of 7
                # records, `SourceMetadata.Data.Filesystem.line` on 7 of 7 --
                # so every finding was reported at line 0 and the dashboard
                # rendered `lib/insecurity.ts:?`.
                start_line = fs["line"]

            # The message must describe the finding, never reproduce it.
            #
            # This used to be `f.get("Raw") or f.get("Redacted") or detector`,
            # which put the secret itself into findings.json, findings.csv,
            # findings.sarif, dashboard.html and the history database (stored
            # unencrypted unless --encrypt-findings). juice-shop's planted
            # 875-character RSA private key appeared verbatim in all of them.
            #
            # Falling back to `Redacted` is NOT sufficient, measured on the
            # same seven records:
            #
            # | detector       | len(Raw) | len(Redacted) | Redacted is... |
            # |----------------|---------:|--------------:|----------------|
            # | PrivateKey     |      875 |            64 | the key's first 64 chars |
            # | ProtocolsIO    |       64 |             0 | absent |
            # | MaxMindLicense |       16 |             2 | masked |
            # | JWT (x4)       |  696/363 |             0 | absent |
            #
            # `Redacted` is empty on 5 of 7, and on the one record the issue
            # cites it is real key material. A secret scanner's finding says
            # WHERE the secret is; the file and line are what the user needs.
            msg = f"{detector} secret detected"
            commit = str(git.get("commit") or "")
            if commit:
                msg = f"{msg} at commit {commit}"
            # HIGH either way (decided 2026-09-26). Verification is off by
            # default, and grading an unverified secret MEDIUM meant
            # `--fail-on HIGH` stopped on no leaked secret at all. Verified or
            # not is in the tags and the confidence.
            sev = "HIGH"
            severity = normalize_severity(sev)
            rule_id = detector

            # Create Finding object
            finding = Finding(
                schemaVersion="1.2.0",
                id="",  # Will be set by fingerprint
                ruleId=rule_id,
                title=f"{detector} secret",
                message=msg if isinstance(msg, str) else str(msg),
                description="Potential secret detected by TruffleHog",
                severity=severity,
                tool={
                    "name": "trufflehog",
                    "version": str(f.get("Version") or version),
                },
                location={"path": file_path, "startLine": start_line or 0},
                remediation="Rotate credentials and purge from history.",
                tags=["secrets", "verified" if verified else "unverified"],
                risk={
                    "cwe": ["CWE-798"],  # Use of Hard-coded Credentials
                    "confidence": "HIGH" if verified else "MEDIUM",
                    "likelihood": "HIGH",
                    "impact": "HIGH",
                },
                raw=_scrub_secret_fields(f),
                secretContext=_history_context(git) if commit else None,
                secretDigest=(
                    secret_digest(secret)
                    if isinstance(secret, str) and secret
                    else None
                ),
            )

            # Generate fingerprint. A history record's message names its
            # commit, within the characters an id hashes, so a key rotated in
            # place (the old one at the new one's line) keeps an id of its own.
            finding.id = self.get_fingerprint(finding)

            findings.append(finding)

        if not all_known:
            wrong_form(output_path, "records, each with a `DetectorName`")
        return findings
