#!/usr/bin/env python3
"""Every builtin policy, against a known violation and a known clean input.

This is chunk 16's acceptance criterion, executable:

    Every policy decision is exercised against BOTH a findings file known to
    contain a violation and one known not to, so a PASS proves the rule fired
    rather than that the input was empty -- and the exit code, the human output
    and the machine-readable artifact are each checked, not just whichever one
    is convenient.

The violating input is built by running **real tool records through the real
adapters** and then the **real compliance enricher**. It is deliberately never
hand-written: a hand-authored finding is written to match whatever the policy
reads, so it confirms any field name at all. That is not hypothetical --
``test_policy_evaluation_with_violations_performance`` supplied
``raw: {"verified": True}``, a shape no adapter produces, and would have passed
against a ``zero-secrets`` policy that could not fire.

Two shipped policies were structurally inert when this file was written:

* ``zero-secrets`` PASSED on a findings file whose only entry was a verified
  AWS key -- it read ``raw.verified`` where TruffleHog writes ``Verified``.
* ``hipaa-compliance`` PASSED on every possible input -- its
  ``sprintf("CWE-%d", ...)`` against an array of strings matched nothing.

These tests need a real OPA binary and are skipped without one. **No CI job
installs OPA** (measured 2026-08-20: no workflow references it), so this file is
a maintainer-machine gate, not a CI gate. The structural half that does run
everywhere is ``tests/unit/test_policy_field_contract.py``.
"""

from __future__ import annotations

import argparse
import functools
import itertools
import json
import os
import random
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import yaml

from scripts.cli import jmo
from scripts.cli.policy_commands import cmd_policy_test
from scripts.core.adapters.nuclei_adapter import NucleiAdapter
from scripts.core.adapters.opengrep_adapter import OpengrepAdapter
from scripts.core.adapters.trufflehog_adapter import TruffleHogAdapter
from scripts.core.common_finding import map_tool_severity
from scripts.core.compliance_mapper import (
    enrich_findings_with_compliance,
    normalise_cwe_ids,
)
from scripts.core.epss_integration import EPSSClient, EPSSScore
from scripts.core.kev_integration import KEVClient
from scripts.core.policy_engine import PolicyEngine, _opa_env
from scripts.core.reporters.policy_reporter import (
    evaluate_policies,
    write_policy_report,
)
from scripts.core.tool_utils import find_tool
from tests.conftest import needs_permissions, path_mode
from tests.policy_docs import (
    DOC_SQL,
    DOC_TEMPLATE,
    OTHER_POLICIES,
    README,
    README_CONTAINER,
    README_CWE,
    README_TEMPLATE,
    fenced,
    other_policy,
)

BUILTIN_DIR = Path(__file__).parent.parent.parent / "policies" / "builtin"
USER_DIR = Path.home() / ".jmo" / "policies"

POLICIES = [
    "hipaa-compliance",
    "owasp-top-10",
    "pci-dss",
    "production-hardening",
    "zero-secrets",
]

# `requires_tools` alongside the skipif, not instead of it. These tests shell
# out to a real `opa eval` against real .rego policies -- running the real
# binary is the point -- and the marker is what declares that. The skipif alone
# left the dependency undeclared: the tests ran here and skipped on CI, which is
# machine-dependent behaviour with nothing saying so. Invisible until the spawn
# recorder stopped watching only opengrep (#994). The marker also means the
# tool-contract job, which installs the tools, now runs them instead of
# skipping them.
pytestmark = [
    pytest.mark.requires_tools,
    pytest.mark.skipif(
        find_tool("opa") is None,
        reason="OPA binary not found (PATH or ~/.jmo/bin)",
    ),
]


def _adapter_findings(records: dict[str, Any]) -> list[dict[str, Any]]:
    """Run real tool records through their real adapters, then enrich."""
    out: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        if "trufflehog" in records:
            p = tmp / "trufflehog.json"
            p.write_bytes(
                ("\n".join(json.dumps(r) for r in records["trufflehog"]) + "\n").encode(
                    "utf-8"
                )
            )
            out += [f.to_dict() for f in TruffleHogAdapter().parse(p)]
        if "opengrep" in records:
            p = tmp / "opengrep.json"
            p.write_bytes(
                json.dumps({"results": records["opengrep"], "errors": []}).encode(
                    "utf-8"
                )
            )
            out += [f.to_dict() for f in OpengrepAdapter().parse(p)]
        if "nuclei" in records:
            p = tmp / "nuclei.json"
            p.write_bytes(
                ("\n".join(json.dumps(r) for r in records["nuclei"]) + "\n").encode(
                    "utf-8"
                )
            )
            out += [f.to_dict() for f in NucleiAdapter().parse(p)]
    return enrich_findings_with_compliance(out)


@pytest.fixture(scope="module")
def violating_findings() -> list[dict[str, Any]]:
    """Findings that every one of the five policies must reject.

    One verified AWS secret (HIGH) and one XSS (HIGH, CWE-79). Between them
    they carry every signal the five policies gate on: the ``verified`` tag and
    ``raw.Verified`` for zero-secrets, HIGH severity for production-hardening,
    an OWASP mapping for owasp-top-10, PCI requirement 6.2.4 -- which is in
    ``critical_requirements`` -- for pci-dss, and CWE-79 for hipaa-compliance.
    """
    findings = _adapter_findings(
        {
            "trufflehog": [
                {
                    "SourceMetadata": {
                        "Data": {"Filesystem": {"file": "config/prod.env"}}
                    },
                    "DetectorName": "AWS",
                    "Verified": True,
                    "Raw": "AKIAIOSFODNN7EXAMPLE",
                    "StartLine": 3,
                }
            ],
            "opengrep": [
                {
                    "check_id": "javascript.browser.security.insecure-document-method",
                    "path": "web/app.js",
                    "start": {"line": 12},
                    "end": {"line": 12},
                    "extra": {
                        "message": "User controlled data in innerHTML",
                        "severity": "ERROR",
                        "metadata": {
                            "cwe": [
                                "CWE-79: Improper Neutralization of Input During "
                                "Web Page Generation"
                            ],
                            "owasp": ["A03:2021 - Injection"],
                        },
                    },
                }
            ],
        }
    )
    # Guard the fixture, not just the assertions built on it. An asymmetric,
    # verified fixture is load-bearing here: if the adapter stops setting the
    # verified tag, every "policy correctly FAILED" below would still pass for
    # the wrong reason.
    assert len(findings) == 2, f"fixture built {len(findings)} findings, expected 2"
    th = next(f for f in findings if f["tool"]["name"] == "trufflehog")
    assert "verified" in th["tags"], th["tags"]
    assert th["raw"]["Verified"] is True
    assert th["severity"] == "HIGH"
    sg = next(f for f in findings if f["tool"]["name"] == "opengrep")
    assert "CWE-79" in str(sg["risk"]["cwe"])
    assert "A03:2021" in sg["compliance"]["owaspTop10_2021"]
    assert any(r["requirement"] == "6.2.4" for r in sg["compliance"]["pciDss4_0"]), sg[
        "compliance"
    ]["pciDss4_0"]
    return findings


@pytest.fixture(scope="module")
def clean_findings() -> list[dict[str, Any]]:
    """Findings that every one of the five policies must accept.

    Low-severity, no CWE, no secret tool -- so each policy's rule is given a
    real population to run against and finds nothing, which is a different
    thing from being handed an empty list.
    """
    findings = _adapter_findings(
        {
            "opengrep": [
                {
                    "check_id": "python.lang.best-practice.unused-import",
                    "path": "app.py",
                    "start": {"line": 1},
                    "end": {"line": 1},
                    "extra": {
                        "message": "Unused import",
                        "severity": "INFO",
                        "metadata": {},
                    },
                }
            ]
        }
    )
    assert findings, "clean fixture is empty -- a policy cannot 'find nothing' in it"
    assert all(f["severity"] in ("INFO", "LOW") for f in findings), [
        f["severity"] for f in findings
    ]
    return findings


def _write(tmp_path: Path, name: str, findings: list[dict[str, Any]]) -> Path:
    p = tmp_path / name
    p.write_bytes(
        json.dumps({"meta": {}, "findings": findings}, indent=1).encode("utf-8")
    )
    return p


# ---------------------------------------------------------------- exit code +
# ------------------------------------------------------------- human output --


@pytest.mark.parametrize("policy", POLICIES)
def test_policy_fails_on_a_known_violation(
    policy, violating_findings, tmp_path, capsys
):
    """Output 1 and 2: the exit code and what the user reads."""
    findings_file = _write(tmp_path, "violating.json", violating_findings)
    rc = cmd_policy_test(
        argparse.Namespace(policy=policy, findings_file=str(findings_file))
    )
    out = capsys.readouterr().out

    assert rc == 1, f"{policy} returned {rc} on a findings file with a known violation"
    assert "FAILED" in out, out
    assert "PASSED" not in out, out

    # A FAIL with zero violations is the under-reporting shape: `allow` keys on
    # one population and the violation objects on another, so a missing
    # optional field can empty the list while the gate still fails.
    count = int(
        next(line for line in out.splitlines() if line.startswith("Violations:"))
        .split(":")[1]
        .strip()
    )
    assert count > 0, f"{policy} FAILED but listed 0 violations"


@pytest.mark.parametrize("policy", POLICIES)
def test_policy_passes_on_a_known_clean_input(policy, clean_findings, tmp_path, capsys):
    """The negative control. Without it, 'always FAIL' would pass the test above."""
    findings_file = _write(tmp_path, "clean.json", clean_findings)
    rc = cmd_policy_test(
        argparse.Namespace(policy=policy, findings_file=str(findings_file))
    )
    out = capsys.readouterr().out

    assert rc == 0, f"{policy} returned {rc} on a findings file with no violation"
    assert "PASSED" in out, out
    assert "Violations: 0" in out, out


# ------------------------------------------------------- machine-readable ----


def test_policy_report_artifact_agrees_with_the_verdict(
    violating_findings, clean_findings, tmp_path
):
    """Output 3: POLICY_REPORT.md, written by the engine's *other* consumer.

    ``jmo report --policy`` goes through ``policy_reporter.evaluate_policies``,
    which builds its own ``PolicyEngine``. Before this chunk that path wrote
    "zero-secrets | PASSED | 0 | 0 | No verified secrets detected" into the
    shipped artifact for a scan whose only finding was a verified AWS key.
    """
    for label, findings, want_pass in (
        ("violating", violating_findings, False),
        ("clean", clean_findings, True),
    ):
        results = evaluate_policies(findings, POLICIES, BUILTIN_DIR, USER_DIR)
        assert set(results) == set(POLICIES), f"{label}: evaluated {sorted(results)}"

        for name, result in results.items():
            assert result.passed is want_pass, (
                f"{label}: {name} passed={result.passed}, expected {want_pass}"
            )
            if not want_pass:
                assert result.violations, f"{label}: {name} failed with no violations"

        out = tmp_path / f"POLICY_REPORT-{label}.md"
        write_policy_report(results, out)
        text = out.read_text(encoding="utf-8")
        for name in POLICIES:
            assert name in text, f"{label}: {name} missing from the report"
        assert ("FAILED" in text) is not want_pass, text[:400]


# ------------------------------------------------------------------ shape ----


def test_one_finding_yields_one_violation_per_policy(violating_findings, tmp_path):
    """A finding matching several of a policy's sub-rules is still one issue.

    ``production-hardening`` builds violations from three overlapping
    populations. A verified TruffleHog secret is in two of them, and Rego keeps
    set members differing in any field -- so before the ``not`` guards the gate
    reported "2 blocking issues" for one finding.
    """
    results = evaluate_policies(
        violating_findings, ["production-hardening"], BUILTIN_DIR, USER_DIR
    )
    violations = results["production-hardening"].violations
    fingerprints = [v["fingerprint"] for v in violations]
    assert len(fingerprints) == len(set(fingerprints)), (
        f"the same finding appears more than once: {sorted(fingerprints)}"
    )
    assert len(violations) == len(violating_findings), (
        f"{len(violations)} violations for {len(violating_findings)} findings"
    )


def test_metadata_matches_opa_reading_of_the_policys_own_package():
    """Output 4: what ``policy list`` / ``policy show`` print.

    ``get_metadata`` queried the literal ``data.jmo.policy.metadata`` while
    every builtin declares its own sub-package, so OPA returned ``{}`` every
    time and a textual fallback ran instead -- one that split on "," and cut
    through list values. ``jmo policy show hipaa-compliance`` printed
    ``tags: ["hipaa``. All 5 builtins were affected.
    """
    import re
    import subprocess

    from scripts.core.policy_engine import PolicyEngine

    opa = find_tool("opa")
    engine = PolicyEngine()
    checked = 0
    for policy_path in sorted(BUILTIN_DIR.glob("*.rego")):
        text = policy_path.read_text(encoding="utf-8")
        package = re.search(r"^\s*package\s+([\w.]+)", text, re.MULTILINE).group(1)
        proc = subprocess.run(
            [
                opa,
                "eval",
                "-d",
                str(policy_path),
                "--format",
                "json",
                f"data.{package}.metadata",
            ],
            env=_opa_env(),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        truth = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
        assert engine.get_metadata(policy_path) == truth, policy_path.name
        # Lists must survive whole; this is the exact shape that was truncated.
        assert isinstance(truth["tags"], list) and len(truth["tags"]) >= 2
        checked += 1
    assert checked == 5, f"checked {checked} policies, expected 5"


def test_each_verification_signal_blocks_on_its_own(violating_findings):
    """Both of zero-secrets' signals must be load-bearing, separately.

    Every real verified secret carries both -- the normalised ``verified``
    tag AND TruffleHog's ``raw.Verified`` -- so a fixture built from adapter
    output cannot tell which arm is doing the work. Mutation testing proved
    it: flipping the tag arm to ``unverified`` changed no test result,
    because the raw arm still matched.

    Both inputs below are schema-valid: ``tags`` and ``raw`` are optional in
    common_finding.v1.json, so a finding carrying one and not the other is a
    degenerate input the policy must still handle, not an invented one.
    """
    secret = next(f for f in violating_findings if f["tool"]["name"] == "trufflehog")

    tag_only = {k: v for k, v in secret.items() if k != "raw"}
    assert "verified" in tag_only["tags"]

    raw_only = dict(secret)
    raw_only["tags"] = ["secrets"]
    assert raw_only["raw"]["Verified"] is True

    for label, finding in (("tag only", tag_only), ("raw only", raw_only)):
        results = evaluate_policies([finding], ["zero-secrets"], BUILTIN_DIR, USER_DIR)
        result = results["zero-secrets"]
        assert not result.passed, (
            f"zero-secrets PASSED on a verified secret carrying the {label} signal"
        )
        assert len(result.violations) == 1, result.violations


def test_hipaa_detects_a_cwe_carrying_its_description(violating_findings):
    """The descriptive `risk.cwe` spelling must be decisive on its own.

    Adapters write two shapes: the bare id (``CWE-798``, semgrep-secrets and
    trufflehog) and the id with its description appended (``CWE-79:
    Improper Neutralization ...``, most others). Only the second needs
    canonicalising, and only the second was broken.

    In a mixed fixture the bare-id finding rescues the policy, so removing
    the canonicalisation changed no test result. Measured by mutation:
    ``id := canonical_cwe(raw)`` -> ``id := raw`` survived the whole suite.
    """
    descriptive = [f for f in violating_findings if f["tool"]["name"] == "opengrep"]
    assert len(descriptive) == 1
    cwe = descriptive[0]["risk"]["cwe"]
    assert cwe == [
        "CWE-79: Improper Neutralization of Input During Web Page Generation"
    ], cwe

    results = evaluate_policies(
        descriptive, ["hipaa-compliance"], BUILTIN_DIR, USER_DIR
    )
    result = results["hipaa-compliance"]
    assert not result.passed, (
        "hipaa-compliance PASSED on a HIGH finding whose risk.cwe is CWE-79, "
        "a CWE it lists as blocking -- the description suffix defeated it"
    )
    assert result.violations[0]["cwe"] == "CWE-79", result.violations
    assert "164.312" in result.violations[0]["safeguard"], result.violations


def test_zero_secrets_counts_no_verified_secret_as_unverified(violating_findings):
    """The negative control for the hint: a verified secret is blocked, not
    counted among the ones passed, on either verification signal."""
    results = evaluate_policies(
        violating_findings, ["zero-secrets"], BUILTIN_DIR, USER_DIR
    )
    result = results["zero-secrets"]

    assert not result.passed
    assert result.warnings == [], result.warnings
    assert "not verified" not in result.message, result.message


def test_zero_secrets_says_what_it_does_not_block(tmp_path, monkeypatch, capsys):
    """#1327 item 4: zero-secrets blocks verified secrets only. TruffleHog
    verifies only with `per_tool.trufflehog.verify: true` (off by default since
    v2.0.0) and gitleaks never does, so it passed every secret and said "No
    verified secrets detected", with no hint why at run time or in the report.

    Through `jmo report`, with a real TruffleHog record through the real
    adapter and the real OPA. The verdict stays PASS: an unverified secret is
    not what this policy blocks, and `--fail-on HIGH` is what stops on it."""
    target = tmp_path / "results" / "individual-repos" / "proj"
    target.mkdir(parents=True)
    record = {
        "SourceMetadata": {"Data": {"Filesystem": {"file": "config/prod.env"}}},
        "DetectorName": "AWS",
        "Verified": False,
        "Raw": "AKIAIOSFODNN7EXAMPLE",
        "StartLine": 3,
    }
    (target / "trufflehog.json").write_bytes((json.dumps(record) + "\n").encode())
    monkeypatch.chdir(tmp_path)
    argv = ["jmo", "report", str(tmp_path / "results"), "--policy", "zero-secrets"]
    with patch.object(sys, "argv", argv):
        args = jmo.parse_args()

    assert jmo.cmd_report(args) == 0

    report = (tmp_path / "results" / "summaries" / "POLICY_REPORT.md").read_text(
        encoding="utf-8"
    )
    assert "`zero-secrets` | ✅ PASSED" in report, report
    # In the summary's message, and as the policy's one warning.
    assert "; 1 secret(s) are not verified, so not blocked" in report, report
    assert "### Warnings (1)" in report, report
    assert "per_tool.trufflehog.verify" in report, report
    said = [
        line
        for line in capsys.readouterr().err.splitlines()
        if "zero-secrets" in line and "not verified" in line
    ]
    assert len(said) == 1, said


# ------------------------------------------------ consensus findings (#1355) --
#
# Cross-tool clustering merges one secret's reports into one consensus finding
# whose `tool` is its lead's. On a severity tie the lead is the first tool by
# name, so gitleaks leads a gitleaks + TruffleHog pair -- and gitleaks is not a
# tool these policies select secrets by. A policy reading `tool.name` alone
# passed a verified TruffleHog secret whenever another scanner also reported it.
# juice-shop `1618a611`'s `terraform/networking.tf:171` shape; no key material.
#
# opengrep is not a member: semgrep's `generic.secrets.*` rules once reported
# this key and clustered with TruffleHog's, but opengrep's bundle excludes
# `generic/secrets/` (secrets are gitleaks' and TruffleHog's class) and
# `rule_equivalence.py` pairs no opengrep rule with a private key, so an
# opengrep finding here would be a separate finding, not a consensus member.

_KEY_PATH, _KEY_LINE = "terraform/networking.tf", 171

# The policies' secret rules, and how each marks a finding it flags: every
# zero-secrets violation, and production-hardening's `secrets` category.
_SECRET_RULES = {
    "zero-secrets": lambda v: True,
    "production-hardening": lambda v: v.get("category") == "secrets",
}


def _one_key_from(tools: tuple[str, ...], verified: bool) -> list[dict[str, Any]]:
    """The key's record from each of `tools`, through the real adapters."""
    from scripts.core.adapters.gitleaks_adapter import GitleaksAdapter

    records: dict[str, tuple[Any, str, str]] = {
        "gitleaks": (
            GitleaksAdapter,
            "gitleaks.json",
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "gitleaks"}},
                            "results": [
                                {
                                    "message": {
                                        "text": "private-key has detected secret "
                                        f"for file {_KEY_PATH}."
                                    },
                                    "ruleId": "private-key",
                                    "locations": [
                                        {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": _KEY_PATH},
                                                "region": {
                                                    "startLine": _KEY_LINE,
                                                    "endLine": _KEY_LINE,
                                                },
                                            }
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ),
        ),
        "trufflehog": (
            TruffleHogAdapter,
            "trufflehog.json",
            json.dumps(
                {
                    "SourceMetadata": {
                        "Data": {"Filesystem": {"file": _KEY_PATH, "line": _KEY_LINE}}
                    },
                    "DetectorName": "PrivateKey",
                    "Verified": verified,
                }
            )
            + "\n",
        ),
    }
    out: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as td:
        for tool in tools:
            adapter, name, text = records[tool]
            p = Path(td) / name
            p.write_bytes(text.encode("utf-8"))
            parsed = [f.to_dict() for f in adapter().parse(p)]
            assert len(parsed) == 1, (tool, parsed)
            out += parsed
    return out


def _report_phase(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The report phase's order: CWE backfill, compliance, then clustering."""
    import copy

    from scripts.core.cwe_extraction import backfill_risk_cwe
    from scripts.core.normalize_and_report import _cluster_cross_tool_duplicates

    findings = copy.deepcopy(findings)
    backfill_risk_cwe(findings)
    findings = enrich_findings_with_compliance(findings)
    return _cluster_cross_tool_duplicates(findings, similarity_threshold=0.65)


def _flagged(policy: str, findings: list[dict[str, Any]]) -> set[str]:
    """The ids of `findings` that `policy`'s secret rule flags, via real OPA."""
    result = evaluate_policies(findings, [policy], BUILTIN_DIR, USER_DIR)[policy]
    return {v["fingerprint"] for v in result.violations if _SECRET_RULES[policy](v)}


@pytest.mark.parametrize(
    "order", [("gitleaks", "trufflehog"), ("trufflehog", "gitleaks")], ids="-".join
)
def test_a_verified_trufflehog_secret_gitleaks_also_reports_is_blocked(order):
    """Both load orders: zero-secrets FAILS with one violation.

    Measured at 705f5317 (copy-of-the-lead consensus, load order picks the
    lead): gitleaks-first passed, trufflehog-first failed. With #1355's
    tie-break alone, gitleaks leads in both orders and both passed.
    """
    members = {f["tool"]["name"]: f for f in _one_key_from(order, verified=True)}
    (consensus,) = _report_phase([members[tool] for tool in order])

    # Meta-guards: one cluster, led by the tool the policies do not list.
    assert {r["name"] for r in consensus["detected_by"]} == {"gitleaks", "trufflehog"}
    assert consensus["tool"]["name"] == "gitleaks"

    zero = evaluate_policies([consensus], ["zero-secrets"], BUILTIN_DIR, USER_DIR)
    result = zero["zero-secrets"]
    assert result.passed is False, result.message
    assert len(result.violations) == 1, result.violations
    assert result.violations[0]["fingerprint"] == consensus["id"]

    assert _flagged("production-hardening", [consensus]) == {consensus["id"]}


@pytest.mark.parametrize(
    "hadolint_first", [True, False], ids=["hadolint-first", "trivy-first"]
)
def test_a_hadolint_dockerfile_issue_trivy_leads_keeps_its_category(hadolint_first):
    """production-hardening's `dockerfile` category reads every reporter too.

    hadolint's DL3024 ("FROM aliases must be unique", level error: HIGH) and
    trivy's DS-0012 (CRITICAL) are one rule-equivalence class, so they
    cluster, and trivy leads on severity -- in any order, before #1355 and
    after. Reading `tool.name` alone moved the finding from `dockerfile` to
    the generic `security` category. The verdict fails either way.
    """
    from scripts.core.adapters.hadolint_adapter import HadolintAdapter
    from scripts.core.adapters.trivy_adapter import TrivyAdapter

    records = {
        "hadolint": (
            HadolintAdapter,
            [
                {
                    "code": "DL3024",
                    "level": "error",
                    "line": 9,
                    "file": "Dockerfile",
                    "message": "FROM aliases (stage names) must be unique",
                }
            ],
        ),
        "trivy": (
            TrivyAdapter,
            {
                "Trivy": {"Version": "0.74.0"},
                "Results": [
                    {
                        "Target": "Dockerfile",
                        "Misconfigurations": [
                            {
                                "ID": "DS-0012",
                                "Title": "Duplicate aliases defined in different FROMs",
                                "Severity": "CRITICAL",
                                "CauseMetadata": {"StartLine": 9, "EndLine": 9},
                            }
                        ],
                    }
                ],
            },
        ),
    }
    members = []
    with tempfile.TemporaryDirectory() as td:
        for tool in ("hadolint", "trivy") if hadolint_first else ("trivy", "hadolint"):
            adapter, record = records[tool]
            if tool == "trivy":
                # The scanned root: trivy's adapter reads a code snippet under
                # it, and there is no Dockerfile here to read.
                record = {**record, "ArtifactName": td}
            p = Path(td) / f"{tool}.json"
            p.write_bytes(json.dumps(record).encode("utf-8"))
            members += [f.to_dict() for f in adapter().parse(p)]
    assert len(members) == 2, members

    (consensus,) = _report_phase(members)
    assert consensus["tool"]["name"] == "trivy", "the case under test: not led"
    assert {r["name"] for r in consensus["detected_by"]} == {"hadolint", "trivy"}

    result = evaluate_policies(
        [consensus], ["production-hardening"], BUILTIN_DIR, USER_DIR
    )["production-hardening"]
    assert result.passed is False
    assert [v["category"] for v in result.violations] == ["dockerfile"], (
        result.violations
    )


def test_a_consensus_is_flagged_whenever_a_member_alone_would_be():
    """The general guard for the secret rules, over every load order.

    Members: gitleaks and TruffleHog reporting one key, in four TruffleHog
    shapes -- verified (both signals), the tag alone, `raw.Verified` alone (the
    degenerate inputs `test_each_verification_signal_blocks_on_its_own` requires
    the policy to handle) and unverified. Every subset holding the TruffleHog
    record, in every order, through the real report phase; each output finding
    must be flagged if any member it stands for is flagged when evaluated alone.
    """
    base = {f["tool"]["name"]: f for f in _one_key_from(("gitleaks",), True)}
    verified = _one_key_from(("trufflehog",), verified=True)[0]
    shapes = {
        "verified": verified,
        "tag-only": {k: v for k, v in verified.items() if k != "raw"},
        "raw-only": {**verified, "tags": ["secrets"]},
        "unverified": _one_key_from(("trufflehog",), verified=False)[0],
    }
    assert shapes["raw-only"]["raw"]["Verified"] is True
    for shape, finding in shapes.items():
        # One id per shape, so a batch evaluation can tell them apart.
        shapes[shape] = {**finding, "id": f"{finding['id']}-{shape}"}
    members = [*base.values(), *shapes.values()]

    alone = {policy: _flagged(policy, members) for policy in _SECRET_RULES}
    # Meta-guard: what each rule flags alone, so the property is not vacuous:
    # zero-secrets every verified shape, production-hardening every TruffleHog
    # secret; not gitleaks, which is the point.
    ids = {shape: f["id"] for shape, f in shapes.items()}
    assert alone["zero-secrets"] == {
        ids["verified"],
        ids["tag-only"],
        ids["raw-only"],
    }
    assert alone["production-hardening"] == set(ids.values())

    outputs: list[dict[str, Any]] = []
    covers: dict[str, list[str]] = {}
    for shape, trufflehog in shapes.items():
        for others in ((), ("gitleaks",)):
            group = [trufflehog, *(base[t] for t in others)]
            for n, order in enumerate(itertools.permutations(group)):
                for f in _report_phase(list(order)):
                    run_id = f"{f['id']}#{shape}/{'+'.join(others)}/{n}"
                    duplicates = (f.get("context") or {}).get("duplicates") or []
                    covers[run_id] = [
                        f["id"].removeprefix("cluster-"),
                        *(d["id"] for d in duplicates),
                    ]
                    outputs.append({**f, "id": run_id})

    for policy in _SECRET_RULES:
        flagged = _flagged(policy, outputs)
        missed = [
            (run_id, member)
            for run_id, member_ids in covers.items()
            for member in member_ids
            if member in alone[policy] and run_id not in flagged
        ]
        assert not missed, f"{policy}: {len(missed)} finding(s) missed, {missed[:3]}"
        # Meta-guard: the case that regressed -- another tool leads a
        # consensus holding a flagged TruffleHog member -- is exercised: every
        # order of every group with a second tool. One such group remains,
        # (gitleaks, trufflehog), in 2! = 2 orders, and gitleaks leads each, so
        # 2 outputs per shape. (With opengrep the groups were gitleaks 2! +
        # opengrep 2! + both 3! = 10.) A shape counts if `alone` flags it.
        led_by_another = [
            f["id"]
            for f in outputs
            if f["tool"]["name"] != "trufflehog"
            and any(m in alone[policy] for m in covers[f["id"]])
        ]
        assert len(led_by_another) == 2 * len(alone[policy]), (
            policy,
            len(led_by_another),
        )


# --- A user's policy that overrides a built-in one ---------------------------
#
# Every state a user's policy can be in is in tests/unit/test_user_policies.py,
# with a stand-in for OPA. These run the real one, which alone shows whose
# rules decided, and they are in this file because it is one of the two that
# CI's policy-gate job runs.


@pytest.fixture
def user_policy(tmp_path, monkeypatch) -> Path:
    """Where the user's zero-secrets goes, in a home of its own, and a results
    folder the built-in zero-secrets passes."""
    opa_dir = str(Path(find_tool("opa") or "").parent)
    monkeypatch.setenv("PATH", os.pathsep.join([opa_dir, os.environ["PATH"]]))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "results" / "individual-repos" / "proj"
    target.mkdir(parents=True)
    (tmp_path / "findings.json").write_text('{"findings": []}', encoding="utf-8")

    path = tmp_path / "home" / ".jmo" / "policies" / "zero-secrets.rego"
    path.parent.mkdir(parents=True)
    return path


ALWAYS_FAILS = """package jmo.policy.secrets

default allow := false

violations := []

message := "the user's own rules"
"""


def _gates(
    tmp_path: Path, enforce: bool, name: str = "zero-secrets"
) -> tuple[int, int, str | None]:
    """`jmo report`'s exit code, `jmo policy test`'s, and the words of the
    policy that decided the report, if one did."""
    (tmp_path / "jmo.yml").write_text(
        f"policy:\n  fail_on_violation: {str(enforce).lower()}\noutputs:\n  - json\n",
        encoding="utf-8",
    )
    argv = ["jmo", "report", "results", "--policy", name]
    with patch.object(sys, "argv", argv):
        report = jmo.cmd_report(jmo.parse_args())
    argv = ["jmo", "policy", "test", name, "--findings-file"]
    with patch.object(sys, "argv", [*argv, "findings.json"]):
        test = jmo.cmd_policy(jmo.parse_args())

    written = tmp_path / "results" / "summaries" / "policy_results.json"
    if not written.exists():
        return report, test, None
    (result,) = json.loads(written.read_text(encoding="utf-8"))["policies"]
    return report, test, result["message"]


@pytest.mark.parametrize(("enforce", "failed"), [(True, 1), (False, 0)])
def test_a_readable_user_policy_decides(tmp_path, user_policy, enforce, failed):
    """The controls: the built-in policy passes these findings, the user's
    fails them, so the exit code says which of the two decided."""
    report, test, message = _gates(tmp_path, enforce)
    assert (report, test) == (0, 0)
    assert message is not None and "No verified secrets" in message

    user_policy.write_text(ALWAYS_FAILS, encoding="utf-8")
    assert _gates(tmp_path, enforce) == (failed, 1, "the user's own rules")


@needs_permissions
@pytest.mark.parametrize(("enforce", "code"), [(True, 2), (False, 0)])
@pytest.mark.parametrize(
    ("locked", "mode"),
    [
        (".jmo", 0o000),
        ("policies", 0o000),
        ("policies", 0o400),
        ("zero-secrets.rego", 0o000),
    ],
)
def test_an_unreadable_user_policy_is_not_replaced_by_the_builtin(
    tmp_path, user_policy, locked, mode, enforce, code
):
    """With `policies` at 0o000 both gates exited 0 on the built-in policy.
    At the other two `jmo policy test` exited 1, the code of a policy that
    failed, for one that was not evaluated (decided 2026-11-18)."""
    user_policy.write_text(ALWAYS_FAILS, encoding="utf-8")
    path = next(p for p in (user_policy, *user_policy.parents) if p.name == locked)

    with path_mode(path, mode):
        assert _gates(tmp_path, enforce) == (code, 2, None)


@needs_permissions
def test_a_user_policy_found_by_name_alone_decides(tmp_path, user_policy):
    """A directory that can be searched and not listed, which read as empty."""
    user_policy.write_text(ALWAYS_FAILS, encoding="utf-8")

    with path_mode(user_policy.parent, 0o100):
        assert _gates(tmp_path, enforce=True) == (1, 1, "the user's own rules")


# --- A setting that used to turn the gate off --------------------------------
#
# Every spelling is in tests/unit/test_policy_settings.py. These run the real
# OPA, because a setting that is read correctly and not enforced still exits 0.


def _report_with(
    tmp_path: Path, monkeypatch, policy: str, *flags: str, **variables: str
) -> tuple[int, bool]:
    """`jmo report`'s exit code under `policy:` settings and `JMO_POLICY_*`
    variables, and whether any policy was evaluated."""
    for name, value in variables.items():
        monkeypatch.setenv(f"JMO_POLICY_{name}", value)
    (tmp_path / "jmo.yml").write_text(
        f"outputs: [json]\npolicy:\n{policy}", encoding="utf-8"
    )
    with patch.object(sys, "argv", ["jmo", "report", "results", *flags]):
        code = jmo.cmd_report(jmo.parse_args())
    written = tmp_path / "results" / "summaries" / "policy_results.json"
    return code, written.exists()


ENFORCED = "  fail_on_violation: true\n"
LISTED = "  default_policies: [zero-secrets]\n"
ASKED = ("--policy", "zero-secrets")


@pytest.mark.parametrize(
    ("policy", "flags", "variables"),
    [
        pytest.param(ENFORCED, ASKED, {}, id="control-flag"),
        pytest.param(ENFORCED + LISTED, (), {}, id="control-list"),
        pytest.param(ENFORCED, ASKED, {"FAIL_ON_VIOLATION": "1"}, id="env-1"),
        pytest.param(ENFORCED, ASKED, {"FAIL_ON_VIOLATION": "yes"}, id="env-yes"),
        pytest.param(ENFORCED + LISTED, (), {"ENABLED": "1"}, id="env-enabled"),
        pytest.param(ENFORCED + LISTED, (), {"AUTO_EVALUATE": "on"}, id="env-auto"),
        pytest.param(
            ENFORCED + "  default_policies: zero-secrets\n", (), {}, id="one-name"
        ),
        pytest.param(ENFORCED + LISTED + "  enabled:\n", (), {}, id="blank-enabled"),
        pytest.param(
            ENFORCED + LISTED + '  opa: {timeout: "30"}\n', (), {}, id="opa-timeout"
        ),
    ],
)
def test_a_failing_policy_fails_the_report_however_it_was_turned_on(
    tmp_path, user_policy, monkeypatch, policy, flags, variables
):
    """Every one but the two controls exited 0 (#1757)."""
    user_policy.write_text(ALWAYS_FAILS, encoding="utf-8")

    assert _report_with(tmp_path, monkeypatch, policy, *flags, **variables) == (1, True)


@pytest.mark.parametrize("value", ["false", "0", "no", "off"])
def test_enforcement_turned_off_on_purpose_is_off(
    tmp_path, user_policy, monkeypatch, value
):
    user_policy.write_text(ALWAYS_FAILS, encoding="utf-8")

    assert _report_with(
        tmp_path, monkeypatch, ENFORCED, *ASKED, FAIL_ON_VIOLATION=value
    ) == (0, True)


@pytest.mark.parametrize(
    ("policy", "variables"),
    [
        pytest.param(ENFORCED, {"FAIL_ON_VIOLATION": "ture"}, id="env"),
        pytest.param("  fail_on_violation: ture\n", {}, id="file"),
        pytest.param("  - fail_on_violation: true\n", {}, id="list"),
        pytest.param(ENFORCED + "  default_policies: 5\n", {}, id="names"),
        # PyYAML keeps the last one, so these exited 0 (#1771).
        pytest.param(ENFORCED + "  fail_on_violation: false\n", {}, id="written-twice"),
        pytest.param(
            ENFORCED + LISTED + "policy:\n  opa: {timeout: 30}\n",
            {},
            id="second-section",
        ),
        pytest.param(
            ENFORCED + "  !!value fail_on_violation: false\n", {}, id="value-tag"
        ),
    ],
)
def test_a_setting_jmo_cannot_read_is_refused_not_passed(
    tmp_path, user_policy, monkeypatch, policy, variables
):
    """Exit 2 with no verdict, as for any policy that was not evaluated."""
    user_policy.write_text(ALWAYS_FAILS, encoding="utf-8")

    assert _report_with(tmp_path, monkeypatch, policy, *ASKED, **variables) == (
        2,
        False,
    )


# --- A colon in a policy's path ----------------------------------------------
#
# OPA takes `a:b` as the file `b`, to load under `a`. With a colon in the home
# path or in the policy's name it loaded `b` from the current folder, so a
# repository scanned from its own folder could supply the policy (#1758).
# tests/unit/test_policy_engine.py checks on every system that OPA is given no
# path at all. Windows allows no colon in a file name, so these do not run there.

DECOY = ALWAYS_FAILS.replace(":= false", ":= true").replace("the user's own", "decoy")
BROKEN = "package jmo.policy.secrets this does not parse\n"


class Colon:
    """A user's policy with a colon in its path, and the file that OPA loads
    in its place when it is given that path."""

    def __init__(self, name: str, policy: Path, decoy: Path) -> None:
        self.name, self.policy, self.decoy = name, policy, decoy

    def write(self, policy: str, decoy: str) -> None:
        for path, text in ((self.policy, policy), (self.decoy, decoy)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")


@pytest.fixture(
    params=["home", "name"],
    ids=["colon-in-home", "colon-in-name"],
)
def colon(request, tmp_path, user_policy, monkeypatch) -> Colon:
    if os.name == "nt":
        pytest.skip("Windows allows no colon in a file name")
    if request.param == "name":
        return Colon("a:b", user_policy.with_name("a:b.rego"), tmp_path / "b.rego")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "ho:me"))
    below_home = Path(".jmo") / "policies" / "zero-secrets.rego"
    return Colon(
        "zero-secrets",
        tmp_path / "ho:me" / below_home,
        tmp_path / "me" / below_home,
    )


@pytest.mark.parametrize(("enforce", "failed"), [(True, 1), (False, 0)])
def test_a_colon_does_not_let_another_file_decide(tmp_path, colon, enforce, failed):
    """Both gates exited 0 on the decoy, which the current folder supplied."""
    colon.write(ALWAYS_FAILS, DECOY)
    assert _gates(tmp_path, enforce, colon.name) == (
        failed,
        1,
        "the user's own rules",
    )

    # The control: swapped, the user's policy passes and the decoy would fail.
    colon.write(DECOY, ALWAYS_FAILS)
    assert _gates(tmp_path, enforce, colon.name) == (0, 0, "decoy rules")


@pytest.mark.parametrize(
    ("policy", "decoy", "valid"),
    [(ALWAYS_FAILS, BROKEN, True), (BROKEN, ALWAYS_FAILS, False)],
    ids=["broken-decoy", "broken-policy"],
)
def test_a_colon_does_not_let_another_file_be_validated(colon, policy, decoy, valid):
    """A broken policy was called valid, because the decoy parsed."""
    colon.write(policy, decoy)

    said_valid, error = PolicyEngine().validate_policy(colon.policy)

    assert said_valid is valid
    assert valid or f"{colon.policy}:1: rego_parse_error" in error


def test_a_colon_does_not_let_another_file_describe_the_policy(colon):
    """Only OPA can work these names out. Plain ones are also read by the
    parser get_metadata falls back on, which hid an OPA given the real path."""
    text = 'package jmo.policy.secrets\n\nmetadata := {{"name": {name}}}\n'
    colon.write(
        text.format(name='concat("", ["mi", "ne"])'),
        text.format(name='concat("", ["dec", "oy"])'),
    )

    assert PolicyEngine().get_metadata(colon.policy) == {"name": "mine"}


def test_a_colon_in_the_install_path_is_safe_too(tmp_path, user_policy):
    """Where JMo is installed decides a built-in policy's path."""
    if os.name == "nt":
        pytest.skip("Windows allows no colon in a file name")
    below = Path("policies") / "builtin" / "zero-secrets.rego"
    builtin = Colon("zero-secrets", tmp_path / "in:st" / below, tmp_path / "st" / below)
    builtin.write(ALWAYS_FAILS, DECOY)

    result = PolicyEngine().evaluate([], builtin.policy)

    assert (result.passed, result.message) == (False, "the user's own rules")


@pytest.mark.skipif(os.name != "nt", reason="only Windows has network paths")
def test_a_policy_on_a_network_path_decides(user_policy):
    """OPA refuses to load a network path, so a home folder on a share had no
    verdict. A `file://` URL would be worse: OPA drops its host, and loads
    another local file. This is the drive's own administrative share. CI's
    windows-opengrep job fails if this skips."""
    user_policy.write_text(ALWAYS_FAILS, encoding="utf-8")
    drive, below = os.path.splitdrive(os.path.abspath(user_policy))
    shared = Path(f"\\\\localhost\\{drive[0]}${below}")
    try:
        shared.read_bytes()
    except OSError as e:
        pytest.skip(f"this account cannot open {shared}: {e}")

    result = PolicyEngine().evaluate([], shared)

    assert (result.passed, result.message) == (False, "the user's own rules")


# --- OPA_* environment variables ---------------------------------------------
#
# OPA takes `OPA_<COMMAND>_<FLAG>` as that flag of that command. One set for
# another use of OPA decided JMo's policy results too (#1779).
# tests/unit/test_policy_engine.py checks that no such variable reaches OPA,
# whatever its name. These are ones that changed a result.


def _set(monkeypatch, tmp_path: Path, variable: str) -> None:
    """Set `NAME=value`, with the test's folder in place of `{here}`."""
    if variable:
        name, value = variable.split("=")
        monkeypatch.setenv(name, value.format(here=tmp_path))


@pytest.mark.parametrize(
    "variable",
    [
        pytest.param("", id="control"),
        "OPA_EVAL_BUNDLE={here}/bundle",  # a failing policy passed
        "OPA_EVAL_FAIL_DEFINED=true",  # the others left no verdict
        "OPA_EVAL_PARTIAL=true",
        "OPA_VERSION_CHECK=neither",
    ],
)
@pytest.mark.parametrize(
    ("policy", "failed", "message"),
    [(ALWAYS_FAILS, 1, "the user's own rules"), (DECOY, 0, "decoy rules")],
    ids=["fails", "passes"],
)
def test_no_opa_variable_changes_a_verdict(
    tmp_path, user_policy, monkeypatch, variable, policy, failed, message
):
    user_policy.write_text(policy, encoding="utf-8")
    # OPA merges this with the policy, where only a default says `false`.
    (tmp_path / "bundle").mkdir()
    (tmp_path / "bundle" / "other.rego").write_text(
        "package jmo.policy.secrets\n\nallow := true\n", encoding="utf-8"
    )
    _set(monkeypatch, tmp_path, variable)

    assert _gates(tmp_path, True) == (failed, failed, message)


# Rego before OPA 1.0, which needs `if` here.
OLD_SYNTAX = "package jmo.policy.secrets\n\nallow { input.findings }\n"


@pytest.mark.parametrize(
    "variable",
    [
        pytest.param("", id="control"),
        "OPA_CHECK_SCHEMA={here}/no-such-folder",  # a valid policy was invalid
        "OPA_CHECK_BUNDLE=true",
        "OPA_CHECK_V0_COMPATIBLE=true",  # an invalid one was valid
        "OPA_VERSION_CHECK=neither",
    ],
)
@pytest.mark.parametrize(
    ("policy", "code"),
    [(ALWAYS_FAILS, 0), (OLD_SYNTAX, 1)],
    ids=["valid", "invalid"],
)
def test_no_opa_variable_changes_what_is_valid(
    tmp_path, user_policy, monkeypatch, capsys, variable, policy, code
):
    user_policy.write_text(policy, encoding="utf-8")
    _set(monkeypatch, tmp_path, variable)

    with patch.object(sys, "argv", ["jmo", "policy", "validate", "zero-secrets"]):
        assert jmo.cmd_policy(jmo.parse_args()) == code

    # Why it is invalid, too: OPA_CHECK_SCHEMA gave exit 1 for its own reason.
    assert ("rego_parse_error" in capsys.readouterr().out) is (code == 1)


# --- The example policies in docs/examples/custom-policy-examples.md ---------
#
# Users copy these four, and nothing ran them: one did not compile, and the
# container gate allowed every image (#1825). The policies here are the guide's
# own text, and the findings are raw scanner output through `jmo report`, so a
# field that JMo writes elsewhere, or in another shape, fails a test. They are in
# this file because CI's policy-gate job runs it, after a step that fails the job
# when there is no OPA for these to run.
#
# Two templates and three more examples stand in docs/POLICY_AS_CODE.md and
# policies/README.md (#1996). `OTHER_POLICIES` lists them, and the same findings judge
# them. tests/unit/test_policy_doc_blocks.py fails when a document prints another one.

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs" / "examples" / "custom-policy-examples.md"

SQL = "sql-injection-blocker"
CONTAINER = "container-vulnerability-gate"
CWE_25 = "cwe-top-25"
CLOUD = "cloud-misconfiguration-blocker"
EXAMPLES = (SQL, CONTAINER, CWE_25, CLOUD)
PRINTED = (*EXAMPLES, *OTHER_POLICIES)

#: What each of the others says, word for word: when it blocks, and when it passes.
SAYS = {
    DOC_TEMPLATE: ("Found {} violations", "All checks passed"),
    DOC_SQL: (
        "🚨 BLOCKED: {} findings mapped to CWE-89 (SQL injection)",
        "✅ No findings mapped to CWE-89 (SQL injection)",
    ),
    README_TEMPLATE: (
        "Policy FAILED: {} violations found",
        "Policy PASSED: No violations found",
    ),
    README_CONTAINER: (
        "🚨 BLOCKED: {} HIGH/CRITICAL container vulnerabilities reported by Trivy or Syft",
        "✅ No HIGH/CRITICAL container vulnerabilities reported by Trivy or Syft",
    ),
    README_CWE: (
        "❌ FAILED: {} HIGH/CRITICAL CWE Top 25 2024 violations",
        "✅ PASSED: No HIGH/CRITICAL CWE Top 25 2024 violations",
    ),
}

# Rules of JMo's own OpenGrep bundle. The Apex ones are about SOQL, and their
# message says that other languages know the flaw as SQL injection.
_NCINO = "apex.lang.security.ncino.injection"
SOQL_PARAM = f"{_NCINO}.ApexSOQLInjectionUnescapedParam.soql-injection-unescaped-param"
SOQL_URL = (
    f"{_NCINO}.ApexSOQLInjectionFromUnescapedURLParam"
    ".soql-injection-unescaped-url-param"
)
IAM_ADMIN = "terraform.aws.security.aws-iam-admin-policy.aws-iam-admin-policy"
# All that JMo has for AWS CDK code. The first two report HIGH, the others MEDIUM.
_CDK = "typescript.aws-cdk.security"
CDK_HIGH = (
    f"{_CDK}.audit.awscdk-bucket-encryption.awscdk-bucket-encryption",
    f"{_CDK}.audit.awscdk-bucket-enforcessl.aws-cdk-bucket-enforcessl",
)
CDK_MEDIUM = (
    f"{_CDK}.audit.awscdk-sqs-unencryptedqueue.awscdk-sqs-unencryptedqueue",
    f"{_CDK}.awscdk-bucket-grantpublicaccessmethod.awscdk-bucket-grantpublicaccessmethod",
    f"{_CDK}.awscdk-codebuild-project-public.awscdk-codebuild-project-public",
)
# Command injection, HIGH: in a Lambda handler, and in a script of an Argo workflow.
LAMBDA = "python.aws-lambda.security.dangerous-system-call.dangerous-system-call"
_ARGO = "argo-workflow-parameter-command-injection"
ARGO = f"yaml.argo.security.{_ARGO}.{_ARGO}"
# SQL injection under another CWE (915, 704 and 915), so only their id tells.
_TAINTED = "security.injection.tainted-sql-string.tainted-sql-string"
DJANGO_SQL = f"python.django.{_TAINTED}"
FLASK_SQL = f"python.flask.{_TAINTED}"
_SQLI = "javascript.lang.security.audit.sqli"
POSTGRES_SQL = f"{_SQLI}.node-postgres-sqli.node-postgres-sqli"
OTHER_CWE = {DJANGO_SQL, FLASK_SQL, POSTGRES_SQL}


def _guide_blocks() -> dict[str, tuple[str, str]]:
    """Each example's policy and its usage block, by the policy's name."""
    blocks = {}
    text = GUIDE.read_text(encoding="utf-8")
    for section in re.split(r"(?m)^## (?=\d+\. )", text)[1:]:
        policy = re.search(
            r"(?ms)^### Policy \(`([\w-]+)\.rego`\)\n+```rego\n(.*?)^```$", section
        )
        usage = re.search(r"(?ms)^### Usage\n+```bash\n(.*?)^```$", section)
        assert policy and usage, f"no policy or no usage block in: {section[:60]}"
        blocks[policy[1]] = (policy[2], usage[1])
    return blocks


@functools.lru_cache
def _bundle() -> dict[str, dict[str, Any]]:
    """Every rule of JMo's OpenGrep bundle, by id."""
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)  # 9 times as fast
    return {
        rule["id"]: rule
        for path in sorted((ROOT / "scripts" / "jmo_rules").glob("*.yaml"))
        for rule in yaml.load(path.read_bytes(), loader)["rules"]
    }


def _cwes(rule: dict[str, Any]) -> list[str]:
    cwe = rule["metadata"].get("cwe") or []
    return [cwe] if isinstance(cwe, str) else cwe


def _sast(
    rule: str,
    severity: str,
    message: str,
    *cwe: Any,
    path: str = "app.py",
    line: int = 7,
) -> dict[str, Any]:
    """An opengrep result. ERROR becomes HIGH, WARNING MEDIUM and INFO LOW."""
    return {
        "check_id": rule,
        "path": path,
        "start": {"line": line},
        "end": {"line": line},
        "extra": {
            "message": message,
            "severity": severity,
            "metadata": {"cwe": list(cwe)} if cwe else {},
        },
    }


def _bundled(rule_id: str, path: str) -> dict[str, Any]:
    """The opengrep result of a rule of the bundle, with its own metadata."""
    rule = _bundle()[rule_id]
    message = rule["message"]
    return _sast(rule_id, rule["severity"], message, *_cwes(rule), path=path)


def _opengrep(*results: dict[str, Any]) -> dict[str, Any]:
    return {"errors": [], "results": list(results)}


def _cve(number: int, severity: str) -> dict[str, Any]:
    return {
        "VulnerabilityID": f"CVE-2099-{number:04d}",
        "PkgName": f"package-{number}",
        "InstalledVersion": "1.0",
        "Severity": severity,
        "Title": f"package-{number}: remote code execution",
    }


def _secret(rule: str) -> dict[str, Any]:
    lines = {"StartLine": 7, "EndLine": 7}
    return {"RuleID": rule, "Title": "Token", "Severity": "CRITICAL", **lines}


def _trivy(target: str, kind: str, *items: dict[str, Any]) -> dict[str, Any]:
    return {
        "Trivy": {"Version": "0.74.0"},
        "ArtifactName": target,
        "Results": [{"Target": target, kind: list(items)}],
    }


def _checkov(framework: str, rule: str, path: str) -> dict[str, Any]:
    failed = {
        "check_id": rule,
        "check_name": f"Ensure that {rule} holds",
        "file_path": path,
        "file_line_range": [7, 7],
        "severity": "HIGH",
    }
    return {"check_type": framework, "results": {"failed_checks": [failed]}}


def _osv(rule: str, package: str) -> dict[str, Any]:
    """An osv-scanner result (SARIF), HIGH by its rule's score. JMo reads the
    package out of the message, which is worded as osv-scanner words it."""
    path = {"artifactLocation": {"uri": "requirements.txt"}}
    result = {
        "ruleId": rule,
        "message": {"text": f"Package '{package}' is vulnerable to '{rule}'."},
        "locations": [{"physicalLocation": path}],
    }
    rules = [{"id": rule, "properties": {"security-severity": "7.5"}}]
    driver = {"name": "osv-scanner", "version": "2.0.0", "rules": rules}
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": [result]}],
    }


def _raw_results() -> dict[str, Any]:
    """Scanner output, by its place in a results folder."""
    images = _trivy(
        "app.jar",
        "Vulnerabilities",
        _cve(1, "CRITICAL"),
        _cve(2, "HIGH"),
        _cve(3, "HIGH"),
        _cve(4, "HIGH"),
        _cve(5, "MEDIUM"),
    )
    pod = {
        "Namespace": "default",
        "Kind": "Pod",
        "Name": "web",
        "Metadata": [{"RepoTags": ["web:1"]}],
        "Results": [{"Target": "app.jar", "Vulnerabilities": [_cve(7, "HIGH")]}],
    }
    # Trivy lists a manifest apart from its images, with metadata that names none.
    privileged = {"ID": "KSV-0017", "Title": "Privileged", "Severity": "HIGH"}
    manifest = {
        **pod,
        "Metadata": [{}],
        "Results": [{"Target": "Pod/web", "Misconfigurations": [privileged]}],
    }
    return {
        "individual-repos/app/opengrep.json": _opengrep(
            _sast(
                "r.query",
                "ERROR",
                "User input reaches a query",
                "CWE-89: Improper Neutralization of Special Elements in an SQL Command",
            ),
            _sast("r.query-underscore", "ERROR", "Query built from input", "CWE_89"),
            _sast("r.query-medium", "WARNING", "Formatted query", "CWE-89"),
            _sast("r.query-low", "INFO", "Query in a test helper", "CWE-89"),
            _sast("r.hibernate", "ERROR", "User input reaches HQL", "CWE-564"),
            # A no-break space, which JMo's mapping reads as a space.
            _sast("r.hibernate-space", "ERROR", "HQL", "CWE\u00a0564: Hibernate"),
            _sast("r.hibernate-number", "ERROR", "User input reaches HQL", 564),
            # A digit that OPA knows, and Python only from 3.14 on.
            _sast("r.hibernate-digit", "ERROR", "HQL", "CWE-564\U00010d40"),
            _sast("r.soql", "ERROR", "Related flaw: SQL injection", "CWE\u00a0943"),
            # `- CWE-564: SQL Injection, Hibernate` without quotes is a mapping.
            _sast("r.map", "ERROR", "HQL", {"CWE-564": "SQL Injection, Hibernate"}),
            _sast("r.map-id", "ERROR", "HQL", {"id": "CWE-564"}),
            _sast("r.list", "ERROR", "HQL", ["CWE-564"]),
            _sast("r.soql-id", "ERROR", "Unlike SQL injection", {"id": "CWE-943"}),
            _sast("r.named", "ERROR", "SQL injection (CWE-89)"),
            _sast("r.phrase", "ERROR", "Possible SQL injection in a search form"),
            _sast("r.short", "ERROR", "Possible SQLi in a search form"),
            _sast("r.line-break", "ERROR", "Possible SQL\ninjection in a form"),
            _sast("r.number", "ERROR", "Unsafe query, see CWE-89"),
            _sast("r.number-hibernate", "ERROR", "Unsafe query (CWE-564)"),
            _sast("r.sql-injection", "ERROR", "Unsafe query"),
            _sast("r.comment-sqli", "ERROR", "Input in a comment", "CWE-79"),
            _sast("app.sql.injection", "ERROR", "Unsafe query", "CWE-915"),
            # A fraction is no decimal digit, so it ends a word.
            _sast("app.sqli½", "ERROR", "Unsafe query", "CWE-915"),
            _sast("app.sql⅓injection", "ERROR", "Unsafe query", "CWE-915"),
            _sast("app.sql-injection½", "ERROR", "Unsafe query", "CWE-915"),
            _sast("r.passing", "ERROR", "Unlike SQL injection (CWE-89)", "CWE-79"),
            _sast("r.nosql", "ERROR", "NoSQL injection in a filter"),
            # U+0345 is no letter, but case folding once made it one in the policy.
            _sast("r.sign-1", "ERROR", "SQL injection\u0345nosql"),
            _sast("r.sign-2", "ERROR", "nosql\u0345sql injection"),
            _sast("r.sign-3", "ERROR", "no\u0345sql injection"),
            _sast("r.sign-4", "ERROR", "\u0345no-sql injection"),
            _sast("r.nul", "ERROR", "NoS\u0000QL injection in MongoDB"),
            _sast("r.sqlite", "ERROR", "SQLite database is not encrypted"),
            _sast("r.xss", "ERROR", "User input in innerHTML", "CWE-79: XSS"),
            _sast("r.xss-medium", "WARNING", "Unescaped template", "CWE-79: XSS"),
            _sast("r.command", "ERROR", "User input in a command", "CWE-78"),
            _bundled(SOQL_PARAM, "query.cls"),
            _bundled(SOQL_URL, "query.cls"),
            _bundled(DJANGO_SQL, "views.py"),
            _bundled(FLASK_SQL, "views.py"),
            _bundled(POSTGRES_SQL, "db.js"),
            _bundled(IAM_ADMIN, "iam.tf"),
            *(_bundled(rule, f"{rule}.ts") for rule in CDK_HIGH + CDK_MEDIUM),
            _bundled(LAMBDA, "handler.py"),
            _bundled(ARGO, "workflow.yaml"),
        ),
        "individual-repos/lib/trivy.json": _trivy(
            "package-lock.json", "Vulnerabilities", _cve(6, "CRITICAL")
        ),
        # Two tools at one place, eight times. The report merges each pair, and
        # the finding's own tool, rule id and message are the first tool's.
        "individual-repos/merged-1/hadolint.json": [
            {
                "code": "DL4000",
                "level": "error",
                "line": 7,
                "file": "Dockerfile",
                "message": "MAINTAINER is deprecated",
            }
        ],
        "individual-repos/merged-1/trivy.json": _trivy(
            "Dockerfile",
            "Misconfigurations",
            {
                "ID": "DS-0022",
                "Title": "Deprecated MAINTAINER used",
                "Severity": "HIGH",
                "CauseMetadata": {"StartLine": 7, "EndLine": 7},
            },
        ),
        "individual-repos/merged-2/trivy.json": _trivy(
            "disk.tf", "Secrets", _secret("token-beside-checkov")
        ),
        "individual-repos/merged-2/checkov.json": _checkov(
            "terraform", "CKV_AWS_3", "disk.tf"
        ),
        "individual-repos/merged-3/trivy.json": _trivy(
            "iam.tf", "Secrets", _secret("token-beside-opengrep")
        ),
        "individual-repos/merged-3/opengrep.json": _opengrep(
            _bundled(IAM_ADMIN, "iam.tf")
        ),
        "individual-repos/merged-4/trivy.json": _trivy(
            "views.py", "Secrets", _secret("token-beside-sql")
        ),
        "individual-repos/merged-4/opengrep.json": _opengrep(
            _bundled(DJANGO_SQL, "views.py")
        ),
        # A vulnerability with no CWE, whose kind only trivy's title gives.
        "individual-repos/merged-5/osv-scanner.json": _osv(
            "CVE-2099-0009", "package-9@1.0"
        ),
        "individual-repos/merged-5/trivy.json": _trivy(
            "requirements.txt",
            "Vulnerabilities",
            {**_cve(9, "HIGH"), "Title": "package-9: SQL injection in order_by"},
        ),
        # A vulnerability of another kind, in a package whose name says "sqli".
        "individual-repos/merged-6/osv-scanner.json": _osv(
            "CVE-2099-0010", "protego-sqli@1.0.1"
        ),
        "individual-repos/merged-6/trivy.json": _trivy(
            "requirements.txt",
            "Vulnerabilities",
            {
                **_cve(10, "CRITICAL"),
                "PkgName": "protego-sqli",
                "InstalledVersion": "1.0.1",
                "Title": "Resource exhaustion in parser",
            },
        ),
        "individual-repos/merged-7/trivy.json": _trivy(
            "query.py", "Secrets", _secret("token-beside-sql.injection")
        ),
        "individual-repos/merged-7/opengrep.json": _opengrep(
            _sast(
                "app.sql.injection", "ERROR", "Unsafe query", "CWE-915", path="query.py"
            )
        ),
        "individual-repos/merged-8/trivy.json": _trivy(
            "orders.py", "Secrets", _secret("token-beside-cwe-89")
        ),
        "individual-repos/merged-8/opengrep.json": _opengrep(
            _sast("r.orders", "ERROR", "Unsafe query", "CWE-89", path="orders.py")
        ),
        # Alone, and with no source line: osv-scanner gives none for a package.
        "individual-repos/no-line/osv-scanner.json": _osv(
            "CVE-2099-0012", "package-12@1.0"
        ),
        # A package whose name holds "nosql" and ends in "sql".
        "individual-repos/nosql/trivy.json": _trivy(
            "yarn.lock",
            "Vulnerabilities",
            {**_cve(11, "HIGH"), "Title": "nosql2sql injection of HTML into logs"},
        ),
        "individual-repos/pipeline/checkov.json": _checkov(
            "github_actions", "CKV_GHA_7", "ci.yml"
        ),
        "individual-images/nginx/trivy.json": images,
        "individual-images/keys/trivy.json": _trivy(
            "/app/.env", "Secrets", _secret("token-in-image")
        ),
        "individual-images/root/trivy.json": _trivy(
            "Dockerfile",
            "Misconfigurations",
            {"ID": "DS-0002", "Title": "Image user is root", "Severity": "CRITICAL"},
        ),
        # Packages that syft only lists. The first has a real name from PyPI.
        "individual-images/syft/syft.json": {
            "artifacts": [
                {"name": "sqlinjection", "version": "0.0.6"},
                {"name": "nosql2sql", "version": "injection-1"},
            ],
            "vulnerabilities": [{"id": "CVE-2099-0008", "severity": "High"}],
        },
        "individual-k8s/cluster/trivy.json": {"Resources": [pod, manifest]},
        "individual-iac/main/trivy.json": _trivy(
            "main.tf",
            "Misconfigurations",
            {"ID": "AWS-0107", "Title": "Open security group", "Severity": "CRITICAL"},
            {"ID": "AWS-0104", "Title": "Open egress", "Severity": "MEDIUM"},
        ),
        "individual-iac/disk/checkov.json": _checkov(
            "terraform", "CKV_AWS_3", "disk.tf"
        ),
        "individual-iac/key/checkov.json": _checkov(
            "secrets", "CKV_SECRET_6", "key.tf"
        ),
        "individual-web/site/nuclei.json": {
            "template-id": "exposed-panel",
            "info": {
                "name": "Exposed admin panel",
                "severity": "high",
                "tags": ["misconfig"],
            },
            "matched-at": "https://example.com/admin",
        },
        # INFO, with a CWE. The lowest that an opengrep rule states becomes LOW.
        "individual-web/shop/nuclei.json": {
            "template-id": "query-error",
            "info": {
                "name": "Database error in a page",
                "severity": "info",
                "classification": {"cwe-id": ["cwe-89"]},
            },
            "matched-at": "https://example.com/search",
        },
    }


# CVE-2099-0004 has none, as when EPSS does not list it or cannot be reached.
# 0.5 is a whole percentage, which the gate's message once printed as `%!f(...)`.
EPSS = {
    "CVE-2099-0001": 0.5,
    "CVE-2099-0002": 0.1,
    "CVE-2099-0003": 0.0999,
    "CVE-2099-0005": 0.9,
    "CVE-2099-0006": 0.9,
    "CVE-2099-0007": 0.9,
    "CVE-2099-0008": 0.9,
}

#: Each finding of `_raw_results`, and the examples meant to block it. The packages that
#: syft lists share one rule id, so they are here by their messages.
BLOCKED_BY: dict[str, set[str]] = {
    "r.query": {SQL, CWE_25},
    "r.query-underscore": {SQL, CWE_25},
    "r.query-medium": {SQL},
    "r.query-low": {SQL},
    "query-error": {SQL},  # INFO
    "r.hibernate": {SQL},
    "r.hibernate-space": {SQL},
    "r.hibernate-number": {SQL},
    "r.hibernate-digit": {SQL},
    "r.soql": set(),
    "r.map": {SQL},
    "r.map-id": {SQL},
    "r.list": {SQL},
    "r.soql-id": set(),
    # Another CWE: the rule id decides, and the message does not.
    DJANGO_SQL: {SQL},
    FLASK_SQL: {SQL},
    POSTGRES_SQL: {SQL},
    "r.comment-sqli": {SQL, CWE_25},
    "app.sql.injection": {SQL},
    "app.sqli½": {SQL},
    "app.sql⅓injection": {SQL},
    "app.sql-injection½": {SQL},
    "r.passing": {CWE_25},
    # No CWE: the message says it in words or by the CWE's number, or the rule id.
    "r.named": {SQL},
    "r.phrase": {SQL},
    "r.short": set(),  # one word, which could be a package's name
    "r.line-break": {SQL},
    "r.number": {SQL},
    "r.number-hibernate": {SQL},
    "r.sql-injection": {SQL},
    "r.nosql": set(),
    "r.sign-1": {SQL},
    "r.sign-2": {SQL},
    "r.sign-3": set(),
    "r.sign-4": set(),
    "r.nul": set(),
    "r.sqlite": set(),
    "r.xss": {CWE_25},
    "r.xss-medium": set(),
    "r.command": {CWE_25},
    SOQL_PARAM: set(),
    SOQL_URL: set(),
    IAM_ADMIN: {CLOUD},
    **{rule: {CLOUD} for rule in CDK_HIGH},
    **{rule: set() for rule in CDK_MEDIUM},
    # A flaw of the program, whatever file holds it, and not of the cloud's setup.
    LAMBDA: {CWE_25},
    ARGO: {CWE_25},
    "CVE-2099-0001": {CONTAINER},
    "CVE-2099-0002": {CONTAINER},  # EPSS exactly 0.1
    "CVE-2099-0003": set(),  # just below
    "CVE-2099-0004": set(),  # no EPSS score
    "CVE-2099-0005": set(),  # MEDIUM
    "CVE-2099-0006": set(),  # in a repository
    "CVE-2099-0007": {CONTAINER},  # in a Kubernetes cluster
    "CVE-2099-0008": {CONTAINER},  # from syft
    "token-in-image": {CWE_25},
    "token-beside-checkov": {CWE_25, CLOUD},
    "token-beside-opengrep": {CWE_25, CLOUD},
    "token-beside-sql": {CWE_25, SQL},
    "token-beside-sql.injection": {CWE_25, SQL},
    "token-beside-cwe-89": {CWE_25, SQL},
    "CVE-2099-0009": {SQL},
    "CVE-2099-0010": set(),  # only its package's name says "sqli"
    "CVE-2099-0011": set(),
    "CVE-2099-0012": set(),  # not from trivy or syft, and no CWE
    "Package discovered: sqlinjection 0.0.6": set(),
    "Package discovered: nosql2sql injection-1": set(),
    "DL4000": {CLOUD},
    "AWS-0107": {CLOUD},
    "AWS-0104": set(),  # MEDIUM
    "DS-0002": {CLOUD},  # in an image
    "KSV-0017": {CLOUD},  # in a Kubernetes cluster
    "CKV_AWS_3": {CLOUD},
    "CKV_SECRET_6": {CLOUD},  # JMo tags it `iac`; the guide says so
    "CKV_GHA_7": set(),  # a CI/CD pipeline
    "exposed-panel": set(),  # `misconfig` too, but of a web site
}
MERGED = {
    "DL4000": ["hadolint", "trivy"],
    "token-beside-checkov": ["trivy", "checkov"],
    "token-beside-opengrep": ["trivy", "opengrep"],
    "token-beside-sql": ["trivy", "opengrep"],
    "token-beside-sql.injection": ["trivy", "opengrep"],
    "token-beside-cwe-89": ["trivy", "opengrep"],
    "CVE-2099-0009": ["osv-scanner", "trivy"],
    "CVE-2099-0010": ["trivy", "osv-scanner"],
}


@pytest.fixture(scope="module")
def reported(tmp_path_factory) -> dict[str, dict[str, Any]]:
    """What `jmo report` writes to findings.json for `_raw_results`, by rule id, or by
    message for a package."""
    root = tmp_path_factory.mktemp("guide")
    for name, output in _raw_results().items():
        path = root / "results" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(output), encoding="utf-8")
    (root / "jmo.yml").write_text("outputs: [json]\n", encoding="utf-8")

    with pytest.MonkeyPatch.context() as patched:
        patched.chdir(root)
        patched.setattr(Path, "home", staticmethod(lambda: root / "home"))
        patched.setattr(sys, "argv", ["jmo", "report", "results"])
        # The lowest JMo accepts, so that every pair of `MERGED` merges whatever
        # this machine sets: the place alone is enough.
        patched.setenv("JMO_DEDUP_THRESHOLD", "0.5")
        # The two lookups that would go to the network.
        patched.setattr(KEVClient, "_load_catalog", lambda self: None)
        patched.setattr(
            EPSSClient,
            "get_scores_bulk",
            lambda self, cves: {
                cve: EPSSScore(cve, EPSS[cve], 0.5, "2026-01-01")
                for cve in cves
                if cve in EPSS
            },
        )
        assert jmo.cmd_report(jmo.parse_args()) == 0

    written = root / "results" / "summaries" / "findings.json"
    findings = json.loads(written.read_text(encoding="utf-8"))["findings"]
    by_rule = {
        f["message" if f["ruleId"] == "SBOM.PACKAGE" else "ruleId"]: f for f in findings
    }
    # Meta-guards: nothing was lost, and what should merge did, and nothing else.
    assert len(findings) == len(by_rule)
    assert set(by_rule) == set(BLOCKED_BY)
    assert {
        rule: [tool["name"] for tool in finding["detected_by"]]
        for rule, finding in by_rule.items()
        if "detected_by" in finding
    } == MERGED
    return by_rule


def _meant(name: str, reported: dict[str, dict[str, Any]]) -> set[str]:
    """The findings that a policy is meant to block, as the keys of `reported`."""
    if name in (DOC_TEMPLATE, README_TEMPLATE):
        severe = ("CRITICAL", "HIGH")
        return {rule for rule, f in reported.items() if f["severity"] in severe}
    if name == DOC_SQL:
        return {
            "r.query",
            "r.query-underscore",
            "r.query-medium",
            "r.query-low",
            "query-error",
            "token-beside-cwe-89",
        }
    if name == README_CONTAINER:
        return {f"CVE-2099-{number:04d}" for number in (1, 2, 3, 4, 7, 8)}
    same = CWE_25 if name == README_CWE else name
    return {rule for rule, names in BLOCKED_BY.items() if same in names}


def _policy(name: str) -> str:
    """The text of one of `PRINTED`, as its document prints it."""
    return other_policy(name) if name in OTHER_POLICIES else _guide_blocks()[name][0]


def _judge(name: str, findings: list[dict[str, Any]], folder: Path) -> dict[str, Any]:
    """The violations a printed policy lists, by finding id, once its verdict and its
    message have been checked against them, and each of them against its finding."""
    policy = folder / f"{name}.rego"
    policy.write_text(_policy(name), encoding="utf-8")
    result = PolicyEngine().evaluate(findings, policy)

    listed = {violation["fingerprint"]: violation for violation in result.violations}
    assert len(listed) == len(result.violations), result.violations
    said = (result.passed, len(listed), result.message)
    assert result.passed is (not listed), said
    for finding in findings:
        if violation := listed.get(finding["id"]):
            line = finding["location"].get("startLine", 0)
            given = (violation["severity"], violation["line"])
            assert given == (finding["severity"], line), violation
    if name in SAYS:
        blocks, passes = SAYS[name]
        assert result.message == (blocks.format(len(listed)) if listed else passes)
    elif listed:
        assert re.match(rf"(🚨 BLOCKED|❌ FAILED): {len(listed)} ", result.message), (
            said
        )
    else:
        assert result.message.startswith("✅ "), said
    return listed


def test_the_guide_has_the_four_examples():
    """The meta-guard: these tests read every policy the guide prints."""
    assert tuple(_guide_blocks()) == EXAMPLES
    assert GUIDE.read_text(encoding="utf-8").count("```rego\n") == len(EXAMPLES)


def test_the_findings_for_the_templates_are_what_they_should_be(reported):
    """`_meant` reads severities for them, so pin the ones that matter. The first is a
    finding with no source line, which both templates once let pass."""
    assert "startLine" not in reported["CVE-2099-0012"]["location"]
    for name in (DOC_TEMPLATE, README_TEMPLATE):
        meant = _meant(name, reported)
        assert {"CVE-2099-0012", "exposed-panel"} <= meant
        assert "AWS-0104" not in meant


@pytest.mark.parametrize("name", PRINTED)
def test_a_guide_policy_is_valid_and_allows_an_empty_scan(name, tmp_path):
    policy = tmp_path / f"{name}.rego"
    policy.write_text(_policy(name), encoding="utf-8")
    assert PolicyEngine().validate_policy(policy) == (True, "")

    assert _judge(name, [], tmp_path) == {}


@pytest.mark.parametrize("rule", BLOCKED_BY)
@pytest.mark.parametrize("name", PRINTED)
def test_a_guide_policy_blocks_what_the_guide_says(name, rule, reported, tmp_path):
    finding = reported[rule]
    expected = {finding["id"]} if rule in _meant(name, reported) else set()

    assert set(_judge(name, [finding], tmp_path)) == expected


@pytest.mark.parametrize("name", PRINTED)
def test_a_guide_policy_lists_every_finding_it_blocks(name, reported, tmp_path):
    """All of them at once: one that is dropped must not hide behind another."""
    listed = _judge(name, list(reported.values()), tmp_path)

    blocked = {rule for rule, finding in reported.items() if finding["id"] in listed}
    assert blocked == _meant(name, reported)


#: The ten digits of two other scripts: fullwidth, and Arabic-Indic.
OTHER_DIGITS = [
    str.maketrans("0123456789", "".join(chr(zero + i) for i in range(10)))
    for zero in (0xFF10, 0x0660)
]


@pytest.mark.parametrize(
    ("message", "cwes", "mapped", "blocked"),
    [
        ("A query", ["CWE-89: Improper Neutralization (CWE-707)"], [], True),
        ("A query", ["CWE-707: Improper Neutralization (CWE-89)"], [], True),
        ("A query", ["CWE-79", "CWE-564"], [], True),
        ("A query", ["CWE-79", 564], [], True),
        ("A query", ["CWE-089"], [], True),
        ("A query", ["CWE: 89"], [], True),
        ("A query", [], ["CWE-89"], True),  # JMo's mapping alone
        ("SQL injection", ["CWE-890"], [], False),
        ("SQL injection", [890], [], False),
        ("SQL injection", [], ["CWE-79"], False),
        ("SQL injection", [], [None], False),  # mapped, so it has a CWE
        ("SQL injection", ["NVD-CWE-noinfo"], [], True),  # that is no CWE
        # A digit of another script before the ASCII digits makes it another CWE. One
        # after them does not: JMo's Python and OPA may not both take it for a digit.
        ("Unlike SQL injection", ["CWE-\uff19\uff14\uff13"], [], False),
        ("SQL injection", ["CWE-\uff1989"], [], False),
        ("SQL injection", ["CWE-\uff1089"], [], False),
        ("SQL injection", ["CWE-\uff17\uff19: 89 rows"], [], False),
        ("A query", ["CWE-89\uff19"], [], True),
        ("A query", ["CWE-564\uff19"], [], True),
        # A fraction is no digit: it can stand before the number, and is none itself.
        ("A query", ["CWE\u00bd89"], [], True),
        ("SQL injection", ["CWE-\u00bd"], [], True),
        # The same where only one of the policy's two readings finds the CWE: the one in
        # ASCII digits, and the one in the digits of any script.
        ("HQL", ["CWE\u00bd89\uff19"], [], True),
        ("SQL injection", ["CWE\u00bd\uff19\uff14\uff13"], [], False),
        # Two letters that case folding takes for "k" and "s".
        ("A query", ["CWE\u212a564"], [], True),
        ("A query", ["CWE\u017f564"], [], True),
        # Inside an entry, every text is read, and nothing that is not a text.
        ("A query", [{"CWE\u2028564": "Hibernate"}], [], True),
        ("A query", [{"a": [{"b": "CWE-79"}, "CWE-564"]}], [], True),
        ("SQL injection", [{"id": 943}, [943], True, None], [], True),
        ("A query", [{"id": 89}, [89]], [], False),
        # A fraction is no CWE, neither the one it is near to nor any other.
        ("A query", [89.5, 564.99], [], False),
        ("SQL injection", [0.1], [], True),
    ],
)
def test_the_guide_sql_blocker_goes_by_the_cwe(
    message, cwes, mapped, blocked, reported, tmp_path
):
    """In each of the two places alone: the mapping would hide a spelling that the
    policy does not know."""
    finding = {
        **reported["r.xss"],
        "message": message,
        "risk": {"cwe": cwes},
        "compliance": {"cweTop25_2024": [{"id": cwe} for cwe in mapped]},
    }

    assert bool(_judge(SQL, [finding], tmp_path)) is blocked


def _nested(text: str) -> list[Any]:
    """Entries of `risk.cwe` that hold the text at some depth. The mapper reads an
    entry of any shape, through `str`."""
    return [
        {text: "a description"},
        {"id": text},
        [text],
        [[text]],
        [{"a": {"id": text}}],
    ]


def test_the_guide_sql_blocker_knows_a_cwe_before_a_digit_that_python_may_not(
    reported, tmp_path
):
    """U+10D40 is a digit for OPA and from Python 3.14 on. On an older Python, JMo's
    mapper reads CWE-564 here, and the policy once let it pass. The mapper is not
    asked, because its answer depends on the Python that runs it."""
    text = "CWE-564\U00010d40"
    given = {**reported["r.xss"], "message": "User input reaches HQL", "compliance": {}}
    findings = [
        {**given, "id": repr(entry), "risk": {"cwe": [entry]}}
        for entry in (text, *_nested(text))
    ]

    listed = _judge(SQL, findings, tmp_path)

    assert set(listed) == {finding["id"] for finding in findings}


@functools.lru_cache
def _separators() -> list[str]:
    """What JMo's compliance mapper takes between "CWE" and the number: the mapper
    itself is asked, about nothing and about every character there is."""
    every = map(chr, range(sys.maxunicode + 1))
    return [c for c in ("", *every) if normalise_cwe_ids(f"CWE{c}89") == ["CWE-89"]]


@pytest.mark.parametrize(
    ("number", "message", "blocked"),
    [
        ("89", "A finding", True),
        ("564", "A finding", True),
        ("943", "SQL injection", False),
        # Not the CWE that JMo's tables know, but a CWE, so the message does not decide.
        *(
            (number.translate(digits), "SQL injection", False)
            for digits in OTHER_DIGITS
            for number in ("89", "564", "943")
        ),
    ],
)
def test_the_guide_sql_blocker_reads_each_cwe_that_jmo_reads(
    number, message, blocked, reported, tmp_path
):
    """The policy and the mapper each parse a CWE. One that only the mapper read
    was lost: the policy let CWE-564 pass, and went by the message of CWE-943.

    This covers texts that begin with the letters CWE, each as an entry itself and
    in five entries that hold it. The next test is about a CWE that no text holds."""
    assert {"", "-", "_", " ", "\u00a0"} <= set(_separators())
    texts = [
        f"{cwe}{separator}{number}{description}"
        for cwe in ("CWE", "cwe", "Cwe")
        for separator in _separators()
        for description in ("", ": a description")
    ]
    inside = [entry for text in texts for entry in _nested(text)]
    # It misses one that `str` writes as an escape; the policy may read that.
    known = [entry for entry in inside if normalise_cwe_ids([entry])]
    assert len(known) >= len(inside) / 8
    whole = [int(number)] if number.isascii() else []
    findings = []
    for entry in [*whole, *texts, *known]:
        assert normalise_cwe_ids([entry]) == [f"CWE-{number}"]
        finding = {**reported["r.xss"], "id": repr(entry), "message": message}
        findings.append({**finding, "risk": {"cwe": [entry]}, "compliance": {}})

    listed = _judge(SQL, findings, tmp_path)

    assert set(listed) == ({f["id"] for f in findings} if blocked else set())


@pytest.mark.parametrize(
    ("cwes", "blocked"),
    [
        ([{"id": "\u200cWE-564"}], False),
        ([["\fwe-564"]], False),
        ([{"\u001cWE_564": "x"}], False),
        ([["CWE-564"]], True),
    ],
    ids=["zero-width", "form-feed", "separator", "plain"],
)
def test_the_guide_sql_blocker_reads_texts_and_not_how_python_writes_them(
    cwes, blocked, reported, tmp_path
):
    """JMo's mapper reads a list or a mapping as `str` writes it. There a character
    that is not printable is an escape, and one that ends in "c" can stand where the
    "C" is. No text holds that CWE, so the policy, which reads the texts, has none."""
    assert normalise_cwe_ids(cwes) == ["CWE-564"]
    finding = {
        **reported["r.xss"],
        "message": "User input reaches HQL",
        "risk": {"cwe": cwes},
        "compliance": {},
    }

    assert bool(_judge(SQL, [finding], tmp_path)) is blocked


def _blocked(field: str, texts: Any, finding: dict[str, Any], folder: Path) -> set[str]:
    """Those of the texts that the SQL blocker blocks, each as the finding's field."""
    findings = [{**finding, "id": text, field: text} for text in texts]
    return set(_judge(SQL, findings, folder))


def test_the_guide_sql_blocker_goes_by_the_words_of_a_message(reported, tmp_path):
    names_it = {
        "Possible SQL injections in a form",
        "MySQL injection",
        "T-SQL Injection",
        "NoSQL injection, or sql injection",
        "Say no. SQL injection is possible",
        "SQl injection",
        "SQL injection",
        "sQL InJeCtIoN",
        # It is cut before each capital, so no word of it holds "nosql".
        "nOsQl injection",
        # The long s does not spell "nosql".
        "no\u017fqlsql injection",
        "no-\u017fqlsql injection",
        # The Kelvin sign is a letter, so "no" and "sql" are not joined over it.
        "no\u212asql injection",
        # A combining mark ends a word.
        "SQL injection\u0345nosql",
        "nosql\u0345sql injection",
        # What stands after a word that holds "nosql" is read on its own.
        "NoSQL and SQL injection",
        "NoSQL/SQL injection",
        "nosql sql injection",
        "nosql-sql injection",
        "nosql2Sql injection",
        "NoSqlSql injection",
        # So it is after a fraction, which is no digit and ends a word.
        "nosql½sql injection",
        "mongonosql½sql injection",
        "SQL injection½nosql",
        # The "no" is the end of another word.
        "Mono SQL injection",
        "v2no-sql injection",
        # "no" and "SQL" are two words of plain English here.
        "No SQL injection found",
        "no SQL injection protection on this query",
        "no\tSQL injection",
        "no\u00a0SQL injection",
        "CWE-89: unsafe query",
        "Unsafe query, cwe 89",
    }
    does_not = {
        "Unsafe query (CWE-890)",
        "SQL, or an injection",
        "NoSQL injection",
        "no-sql injection",
        "no_sql injection",
        "MongoNoSql injection",
        "MongoNOSql injection in a document filter",
        "NO-SQL injection",
        "NOSQL injection",
        "\u017fql injection",
        "no\u0345sql injection",
        "\u0345no-sql injection",
        # A U+0000 of the message is a separator like a hyphen, and not white space.
        "NoS\u0000QL injection",
        "no\u0000sql injection",
        "S\u0000QL injection",
        "SQL\u0000injection",
        "SQL\u0000 injection",
        "SQL \u0000injection",
        "SQL inj\u0000ection",
        "AWSNoSQL injection",
        "MONGONOSQL injection",
        "no½sql injection",
        "no½SQL injection",
        "½no-sql injection",
        # One word that holds "nosql" goes whole, with its end and its start.
        "nosql2sql injection of HTML into logs",
        "mongonosql2sql injection",
        "SQL injection4nosql",
        # Cut before the last capital: without the NoSQL word, "injectio" is left.
        "SQL INJECTIONnosql",
        "SQL injectioNoSQL",
        # The words beside a NoSQL word do not close up when it goes.
        "SQL NoSQL injection",
        "no-sql2sql injection",
        "NoSQLSQL injection",
        "NoSQLmysql injection",
        "NoSQL注入和SQL injection",
        # Written as one word, each can be a package, a file or a rule.
        "Package discovered: sqli 1.0",
        "Package discovered: sql-injection 1.0",
        "Package discovered: sql_injection 1.0",
        "Package discovered: sqlinjection 0.0.6",
    }
    texts = names_it | does_not

    assert _blocked("message", texts, reported["r.phrase"], tmp_path) == names_it


def test_the_guide_sql_blocker_knows_nosql_in_a_message_and_in_an_id(
    reported, tmp_path
):
    """NoSQL injection is another flaw. The "no" at the end of another word is not
    part of it: Mono is a framework, and its SQL injection must not pass. With a
    space, "no SQL" is plain English in a message. An id is only a list of words, so
    what stands between them does not matter there."""
    sql = {"SQL", "MySQL", "mono-sql", "Mono SQL", "MonoSql", "CASINO-SQL", "v2no-sql"}
    nosql = {"NoSQL", "nosql", "NOSQL", "no-sql", "NO_SQL", "MongoNoSql"}
    nosql |= {"NOSql", "MongoNOSql", "MongoNO-SQL", "v2NO-SQL"}
    nosql_in_an_id = {"No SQL", "no--sql"}

    for field, given, words, names_it in (
        ("message", reported["r.phrase"], "{} injection", sql | nosql_in_an_id),
        ("ruleId", reported["r.xss"], "app.{}.injection", sql),
    ):
        texts = {words.format(name) for name in sql | nosql | nosql_in_an_id}
        blocked = _blocked(field, texts, given, tmp_path)
        assert blocked == {words.format(name) for name in names_it}


def test_the_guide_sql_blocker_takes_any_white_space_between_the_words(
    reported, tmp_path
):
    """OPA's `\\s` is ASCII only, and a scanner's message can break the line. After
    "no", too: white space there does not make it NoSQL."""
    spaces = [*filter(str.isspace, map(chr, range(sys.maxunicode + 1))), "\r\n", " \t"]
    texts = {f"SQL{space}injection" for space in spaces}
    texts |= {f"no{space}SQL injection" for space in spaces}

    assert _blocked("message", texts, reported["r.phrase"], tmp_path) == texts


def _ask(query: str, given: Any, folder: Path) -> Any:
    """What OPA answers when a query uses the SQL blocker's own rules."""
    (folder / "sql.rego").write_text(_guide_blocks()[SQL][0], encoding="utf-8")
    opa = find_tool("opa")
    assert opa
    done = subprocess.run(
        [opa, "eval", "--data", "sql.rego", "--stdin-input", query],
        input=json.dumps(given),
        cwd=folder,
        # Without the `OPA_*` variables, as JMo runs it
        env=_opa_env(),
        capture_output=True,
        encoding="utf-8",
        timeout=60,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)["result"][0]["expressions"][0]["value"]


def test_the_guide_sql_blocker_reads_an_id_as_words(tmp_path):
    words = {
        "-app..tainted/sql_string x-": "app tainted sql string x",
        "TaintedSqlURL": "tainted sql url",
        "TaintedSQLUrl": "tainted sql url",
        "SQLInjection": "sql injection",
        "SQLIInjection": "sqli injection",
        "app.mysql2Injection": "app mysql2 injection",
        "ÄnderungSqlÖffnen.Éingabe": "änderung sql öffnen éingabe",
        "注入SQL-注入": "注入sql 注入",
        # Of the numeric characters, only a decimal digit belongs to a word.
        "app.sql٣.sqli½": "app sql٣ sqli",
        "a½SQL⅓Injection²ⅣQuery": "a sql injection query",
        "v²no-sql": "v no",
        # OPA's `lower` makes an ASCII "i" of U+0130, after its capital has cut.
        "app.SQL\u0130.sql\u0130": "app sqli sql i",
        "app.sql\u0130njection": "app sql injection",
        "a\u0000sqli\u0001b": "a sqli b",
        # One name each, although its capitals look like the start of a word.
        "BlindSQLi": "blind sqli",
        "SQLiteInjection": "sqlite injection",
        "SQLinjection": "sqlinjection",
        # One name each, although it is cut.
        "php.MySQLiQuery": "php mysqli query",
        "php.my-sqli": "php mysqli",
        "php.checkSQLiMySQLiQuery": "php check sqli mysqli query",
        "MySQLiMySQLi": "mysqli mysqli",
        "app.TaintedMySqlString": "app tainted mysql string",
        "PostgreSQL.postgre-sql": "postgresql postgresql",
        "MsSql.PgSQL": "ms sql pg sql",
        # NoSQL, and names in which "no" is the end of another word.
        "MongodbNoSQLi.x": "mongodb no x",
        "TaintedNoSqlQuery": "tainted no query",
        "app.no-sql.injection": "app no injection",
        "app.no--sql": "app no",
        "app.MongoNO-SQL.NOSql": "app mongo no no",
        "ensure-no-sql-injection": "ensure no injection",
        "app.v2no-sql": "app v2no sql",
        "app.MonoSql.mono-sql": "app mono sql mono sql",
    }
    query = "[data.jmo.policy.sql_injection.words(id) | some id in input]"

    assert dict(zip(words, _ask(query, list(words), tmp_path), strict=True)) == words


#: Rule ids by whether they name SQL injection.
NAMES_IT = [
    "app.sqli",
    "app.session_sqli.read",
    "audit.sqli.node-postgres-sqli",
    "app.SQLi",
    "app.BlindSQLi",
    "app.sql-injection",
    "app.sql_injection",
    "app.sql.injection",
    "app.sql/injection",
    "app.SqlInjection",
    "app.SQLInjection",
    "app.SQLinjection",
    "app.sqlinjection",
    "app.mysql-injection",
    "app.mysql_injection",
    "app.psql.injection",
    "app.sqlite-injection",
    "app.injection.sql",
    "app.injection-sql",
    "app.injection-mysql",
    "app.injection.mysql.query",
    "app.InjectionSqlString",
    "app.injectionsql",
    "app.tainted_sql",
    "app.tainted-sql-string",
    "app.tainted-postgresql",
    "app.tainted-user-sql",
    "app.tainted-user-mysql",
    "app.TaintedSqlString",
    "app.TaintedMySqlString",
    "app.TaintedSqlURL",
    "app.formatted.sql",
    "app.formatted.mysql",
    "app.raw-sql",
    "app.raw-mssql",
    "app.rawsql",
    "app.rawmysql",
    "app.sql-formatted",
    "app.SQL_FORMATTED",
    "app.mysqlformatted",
    "app.mono-sql-injection",
    "app.v2no-sql-injection",
    "app.NoSQL.SQLInjection",
    "app.sql-injections",
    "app.sqlformatted",
    "app.mysqli-injection",
    "app.MySQLiInjection",
    "app.sqliMySQLi",
    "php.checkSQLiMySQLiQuery",
    "php.TaintedSqlMySQLi",
    "app.injection-MySQL",
    "app.injection.PostgreSQL",
    "app.RawImageMySql",
    "app.sqli½",
    "app.sql⅓injection",
    "app.sql-injection½",
    "app.SQL\u0130",
    "app.sql\u0130njection",
    # The forms written as one word, in their full width.
    "app.mysqlinjections",
    "app.mysqliinjection",
    "app.sqliteinjection",
    "app.injectionmysql",
    "app.taintedusersql",
    "app.formattedmysql",
    "app.rawpostgresql",
    "app.postgresqlformatted",
]
DOES_NOT = [
    "app.nosql-injection",
    "app.nosql.injection",
    "app.no-sql.injection",
    "app.no-sql-injection",
    "app.no--sql-injection",
    "app.ensure-no-sql-injection",
    "app.v2NO-SQL-injection",
    "app.MongoNO-SQL-Injection",
    "app.tainted-no-sql",
    "app.no-sqli",
    "app.injection.nosql",
    "app.nosqli",
    "app.NoSQLi",
    "app.nosql-formatted",
    "MongoNoSqlInjection",
    "TaintedNoSqlQuery",
    "app.soql-injection",
    "php.mysqli-query",
    "php.MySQLiQuery",
    "app.MySQLiMySQLi",
    "app.my-sqli-rule",
    "app.tainted-mysqli",
    "app.postgre-sqli",
    "app.POSTGRESQLi",
    # "no" is a word of its own here, or more words stand between.
    "app.no½sql-injection",
    "v²no-sql-injection",
    "app.injection½a½sql",
    "app.raw½a½b½sql",
    "app.sql\u0130",
    "app.\u017fql-injection",
    "app.sql-injectionless",
    "app.sql-injection2",
    "app.sqlinjectionless",
    "app.injections.sql",
    "app.sqlite-version",
    "app.raw-sqlite-version",
    "RAW_SQLITE_VERSION",
    "injection.sqlite-version",
    "app.draw-sql",
    "app.drawsql",
    "app.untainted-sql",
    "app.noinjection-sql",
    "app.sql-formatter",
    "app.sql-formattedtext",
    "app.tainted-by-user-sql",
    "app.sql-database-ssl",
    "gcp.cloud-sql.public-ip",
    "B608",
]


def test_the_guide_sql_blocker_goes_by_the_rule_id(reported, tmp_path):
    """Under CWE-79, with a message that does not say it."""
    # ZAP's, for an alert with no CWE number, has a space in it.
    names_it = {*NAMES_IT, "ZAP-SQL Injection"}
    texts = names_it | set(DOES_NOT)

    assert _blocked("ruleId", texts, reported["r.xss"], tmp_path) == names_it


#: Words for generated ids, each with the spellings that must be read as that word.
SPELLINGS = {
    "sql": ["sql", "Sql", "SQL"],
    "sqli": ["sqli", "Sqli", "SQLi", "SQLI"],
    "sqlite": ["sqlite", "Sqlite", "SQLite", "SQLITE"],
    "mysql": ["mysql", "Mysql", "MySql", "MySQL", "MYSQL", "my-sql"],
    "mysqli": ["mysqli", "Mysqli", "MySqli", "MySQLi", "MYSQLI", "my_sqli"],
    "postgresql": ["postgresql", "Postgresql", "PostgreSql", "PostgreSQL"]
    + ["POSTGRESQL"],
    "nosql": ["nosql", "Nosql", "NoSql", "NoSQL", "NOSQL", "NOSql"]
    + ["no-sql", "No_Sql", "NO-SQL", "no--sql"],
    "v2no": ["v2no"],  # "v2No" is two words
    **{
        word: [word, word.capitalize(), word.upper()]
        for word in ("no", "my", "postgre", "injection", "injections")
        + ("injectionless", "injection2", "tainted", "formatted", "raw", "draw")
        + ("mono", "string", "query")
    },
}
JOINTS = ["", ".", "-", "_", "/", "--", "._", "½"]


def _is_cut(left: str, right: str) -> bool:
    """Whether mixed case shows where one word ends and the next begins. The two
    capitals after the S of `SQLi` and `SQLite` count as lower case."""
    right = re.sub("^SQL(?=[a-z])", "Sql", right)
    before, first, second = map(unicodedata.category, left[-1] + right[:2])
    return first == "Lu" and (before != "Lu" or second == "Ll")


def _generated_ids() -> dict[str, list[str]]:
    """Ids by the words they are built from: every two words in every spelling with
    every joint, and 40,000 of the many millions of three words.

    With nothing between them, only where mixed case shows the joint: nobody can
    tell the words of `SQLNOSQL` or `RAWformatted`."""
    every = [(word, text) for word, texts in SPELLINGS.items() for text in texts]
    ids = {
        f"{one}{joint}{two}": [first, second]
        for (first, one), joint, (second, two) in itertools.product(
            every, JOINTS, every
        )
        if joint or _is_cut(one, two)
    }
    draw = random.Random(1825)
    wanted = len(ids) + 40_000
    while len(ids) < wanted:
        words, texts = zip(*draw.choices(every, k=3), strict=True)
        joints = draw.choices(JOINTS, k=2)
        if all(j or _is_cut(*texts[i : i + 2]) for i, j in enumerate(joints)):
            ids[f"{texts[0]}{joints[0]}{texts[1]}{joints[1]}{texts[2]}"] = [*words]
    return ids


def _read(words: list[str]) -> list[str]:
    """The guide's rule on names that are joined again, and on NoSQL."""
    read: list[str] = []
    for word in words:
        if read and read[-1] in ("no", "my", "postgre") and word.startswith("sql"):
            read[-1] += word
        else:
            read.append(word)
    return ["no" if "nosql" in word else word for word in read]


def _has_a_form(words: list[str]) -> bool:
    """The guide's five forms, each part a word of its own."""
    return any(
        word == "sqli"
        or (
            word.endswith(("sql", "sqli", "sqlite"))
            and after in ("injection", "injections")
        )
        or (word == "injection" and after.endswith("sql"))
        or (
            word in ("tainted", "formatted", "raw")
            and (after.endswith("sql") or later.endswith("sql"))
        )
        or (word.endswith("sql") and after == "formatted")
        for word, after, later in zip(words, [*words[1:], ""], [*words[2:], "", ""])
    )


def test_the_guide_sql_blocker_agrees_with_the_rule_in_words(tmp_path):
    """Each review found one more spelling that a pattern did not know. Here every
    spelling meets every other, and the test knows the words without cutting an id."""
    ids = _generated_ids()
    expected = {rule: _read(words) for rule, words in ids.items()}
    policy = "data.jmo.policy.sql_injection"
    query = f"""{{
        "words": {{f.ruleId: {policy}.words(f.ruleId) | some f in input.findings}},
        "blocked": [f.ruleId | some f in {policy}.sql_injection_findings],
    }}"""
    other = {"message": "A finding", "risk": {"cwe": ["CWE-79"]}}

    said = _ask(query, {"findings": [{"ruleId": i, **other} for i in ids]}, tmp_path)

    given = {rule: said["words"].get(rule) for rule in ids}
    wrong = [(i, w) for i, w in given.items() if w != " ".join(expected[i])]
    assert wrong[:20] == []
    named = {rule for rule, words in expected.items() if _has_a_form(words)}
    assert len(ids) > 70_000
    assert len(named) > 10_000
    assert sorted(named ^ set(said["blocked"]))[:20] == []


def test_the_guide_names_each_form_of_a_rule_id(tmp_path):
    """The guide promises which ids count, so its text and the policy must agree:
    each form in the policy has one point in the text, whose example has it."""
    section = GUIDE.read_text(encoding="utf-8").split("\n## 1. ")[1]
    prose = section.split("### Policy")[0].replace("\n  ", " ")
    points = re.findall(r"(?m)^- (.*), as in `([^`]+)`\.$", prose)
    query = """[forms |
        some id in input
        words := data.jmo.policy.sql_injection.words(id)
        forms := [form |
            some form in data.jmo.policy.sql_injection.sql_injection_ids
            regex.match(form, words)
        ]
    ]"""

    forms = _ask(query, [example for _, example in points], tmp_path)

    assert [len(form) for form in forms] == [1] * 5, points
    assert len({form[0] for form in forms}) == 5
    for (text, _), named in zip(
        points,
        (
            ["`sqli`"],
            ["`sql`", "`sqli`", "`sqlite`", "`injection`", "`injections`"],
            ["`injection`", "`sql`"],
            ["`tainted`", "`formatted`", "`raw`", "`sql`", "one word between"],
            ["`sql`", "`formatted`"],
        ),
        strict=True,
    ):
        assert all(name in text for name in named), text
    for promise in (
        "cover every SQL injection rule of JMo's own rule bundle that does not carry",
        "An id in any other form is not read as SQL injection",
        "CWE-89 or CWE-564 in its metadata, which always decides",
        'both read as "mysqli", the name of a PHP extension, and `PostgreSQL` as',
        'other name that mixed case cuts stays two words: `MsSql` is read as "ms sql"',
        "`ensure-no-sql-injection`, is read as NoSQL as well. Such an id alone does not",
        "the finding's CWE decides, and for a finding with no CWE its message does.",
        "ends in `sql` counts whatever stands between, such as `rawmysql`",
        "neither a letter nor a decimal digit, so also at a sign such as `½`",
        "a capital that follows a lower-case letter or a decimal digit",
        'a word that holds "nosql" is left out as a whole, as in "NoSQL injection" and',
        'can stand between "no" and "sql", as in "no-sql injection", but not white',
        '"NoSQL and SQL injection" counts too, because its second "SQL" is a word',
    ):
        assert promise in " ".join(prose.split())


def _bundle_findings(folder: Path, **replaced: Any) -> list[dict[str, Any]]:
    """One HIGH finding for each rule of the bundle, through the real adapter."""
    results = []
    for line, (rule_id, rule) in enumerate(_bundle().items(), start=1):
        cwes = replaced.get("cwes", _cwes(rule))
        message = replaced.get("message", rule["message"])
        results.append(_sast(rule_id, "ERROR", message, *cwes, line=line))
    output = folder / "opengrep.json"
    output.write_text(json.dumps(_opengrep(*results)), encoding="utf-8")
    findings = [finding.to_dict() for finding in OpengrepAdapter().parse(output)]
    assert len(findings) == len(_bundle())
    return findings


def _is_sql_injection(rule: dict[str, Any]) -> bool:
    by_cwe = any(re.match(r"CWE-(89|564)\b", cwe) for cwe in _cwes(rule))
    return by_cwe or rule["id"] in OTHER_CWE


def test_the_rules_with_another_cwe_are_all_known():
    """`OTHER_CWE` is written by hand, and the guide's promise rests on it. A new
    rule of the bundle that says "SQL injection" under another CWE belongs there,
    unless it is about another language, as the two about SOQL are."""
    says_it = {
        rule_id
        for rule_id, rule in _bundle().items()
        if re.search(r"(?i)(?<!no)sql\s+injection", rule["message"])
        and not any(re.match(r"CWE-(89|564)\b", cwe) for cwe in _cwes(rule))
    }

    assert says_it == OTHER_CWE | {SOQL_PARAM, SOQL_URL}


def test_the_guide_sql_blocker_knows_the_ids_of_jmos_own_rules(tmp_path):
    """The id alone: every rule under CWE-79, with a message that says nothing.

    No other rule may match. Fifteen of the CWE-89 rules do not, because their id
    does not name SQL injection (`laravel-unsafe-validator`); their CWE does."""
    findings = _bundle_findings(tmp_path, cwes=["CWE-79"], message="A finding")

    listed = _judge(SQL, findings, tmp_path)

    known = {f["ruleId"] for f in findings if f["id"] in listed}
    assert not {rule for rule in known if not _is_sql_injection(_bundle()[rule])}
    assert len(known) >= 71


def _is_cloud(rule: dict[str, Any]) -> bool:
    """Whether the rule reads a description of infrastructure: Terraform, Kubernetes,
    Dockerfiles, AWS JSON files or AWS CDK code. By its language and its technology,
    and not by its id, which is what the policy uses.

    Left out, as the guide says:
    - docker-compose and Bicep. They describe infrastructure too, but their rules
      report MEDIUM, which the gate lets pass
      (`test_a_family_the_guide_cloud_blocker_leaves_out_reports_medium`).
    - web server configuration, such as nginx: it is no setting of the cloud.
    - program code and scripts, whatever file holds them: Lambda handlers, code that
      calls Docker, and scripts in CI and workflow definitions (GitHub Actions, Argo
      Workflows). What those rules find is a flaw of the program.
    """
    languages = set(rule["languages"])
    technology = set(rule["metadata"].get("technology") or ())
    return bool(
        languages & {"hcl", "terraform", "dockerfile"}
        or (languages & {"yaml", "json"} and technology & {"kubernetes", "aws"})
        or "AWS-CDK" in technology
    )


@pytest.mark.parametrize(
    ("name", "is_meant", "at_least"),
    [(SQL, _is_sql_injection, 80), (CLOUD, _is_cloud, 280)],
    ids=[SQL, CLOUD],
)
def test_a_guide_policy_knows_jmos_own_rules(name, is_meant, at_least, tmp_path):
    """A rule that a policy should know and does not would pass the gate, and
    nothing would say so."""
    findings = _bundle_findings(tmp_path)

    listed = _judge(name, findings, tmp_path)

    meant = {rule_id for rule_id, rule in _bundle().items() if is_meant(rule)}
    assert len(meant) >= at_least
    assert {f["ruleId"] for f in findings if f["id"] in listed} == meant


def test_the_sql_example_blocks_jmos_own_rules_that_carry_cwe_89(tmp_path):
    findings = enrich_findings_with_compliance(_bundle_findings(tmp_path))

    listed = _judge(DOC_SQL, findings, tmp_path)

    carry = {
        rule_id
        for rule_id, rule in _bundle().items()
        if any(re.match(r"CWE-89\b", cwe) for cwe in _cwes(rule))
    }
    assert carry
    assert {f["ruleId"] for f in findings if f["id"] in listed} == carry


@pytest.mark.parametrize("described_in", ["docker-compose", "bicep"])
def test_a_family_the_guide_cloud_blocker_leaves_out_reports_medium(described_in):
    """These rules describe infrastructure too. The guide leaves them out only because
    they report MEDIUM, so one that reports more belongs in the policy."""
    severities = {
        rule_id: map_tool_severity("opengrep", rule["severity"])
        for rule_id, rule in _bundle().items()
        if described_in in json.dumps(rule).lower()
    }

    assert severities  # the guide names the family, so there is one
    assert not {r: s for r, s in severities.items() if s in ("CRITICAL", "HIGH")}


@pytest.mark.parametrize(
    ("name", "rule", "reads"),
    [
        (SQL, "r.phrase", ()),
        (SQL, "r.query", ("risk",)),
        (CONTAINER, "CVE-2099-0001", ("priority",)),
        (CWE_25, "r.xss", ("compliance",)),
        (CLOUD, "AWS-0107", ("tags",)),
        (CLOUD, IAM_ADMIN, ()),
        (DOC_TEMPLATE, "CVE-2099-0012", ()),
        (DOC_SQL, "r.query", ("compliance",)),
        (README_TEMPLATE, "CVE-2099-0012", ()),
        (README_CONTAINER, "CVE-2099-0001", ("tags",)),
        (README_CWE, "r.xss", ("compliance",)),
    ],
)
def test_a_guide_policy_needs_no_optional_field(name, rule, reads, reported, tmp_path):
    """Only what the schema requires, and the one field that makes it a match:
    no source line, no remediation, and no mapping the policy only quotes."""
    schema = json.loads(
        (ROOT / "docs" / "schemas" / "common_finding.v1.json").read_text(
            encoding="utf-8"
        )
    )
    full = reported[rule]
    bare = {field: full[field] for field in (*schema["required"], *reads)}
    bare["location"] = {"path": full["location"]["path"]}

    assert set(_judge(name, [bare], tmp_path)) == {full["id"]}


@pytest.mark.parametrize(
    ("name", "rule"),
    [
        (SQL, "r.query"),
        (CONTAINER, "CVE-2099-0001"),
        (CWE_25, "r.xss"),
        (CLOUD, "AWS-0107"),
        (DOC_TEMPLATE, "CVE-2099-0012"),
        (DOC_SQL, "r.query"),
        (README_TEMPLATE, "CVE-2099-0012"),
        (README_CONTAINER, "CVE-2099-0001"),
        (README_CWE, "r.xss"),
    ],
)
def test_no_policy_fails_a_scan_and_lists_nothing(name, rule, reported, tmp_path):
    """The verdict counts the list and nothing else. JMo always writes a message, so
    a finding without one is made here: it matches, and no violation can hold it."""
    finding = {k: v for k, v in reported[rule].items() if k != "message"}

    assert _judge(name, [finding], tmp_path) == {}


@pytest.mark.parametrize("name", [CONTAINER, README_CONTAINER])
def test_the_guide_container_gate_reads_every_reporter(name, reported, tmp_path):
    """The merged finding is made here: only trivy and syft read an image today.
    One more tool that leads by name, as osv-scanner would, must not open the
    gate (#1355 did that to two built-in policies)."""
    finding = reported["CVE-2099-0001"]
    leads = {"name": "osv-scanner", "version": "2.0.0"}
    merged = {**finding, "tool": leads, "detected_by": [leads, finding["tool"]]}

    assert set(_judge(name, [merged], tmp_path)) == {finding["id"]}
    assert _judge(name, [{**finding, "tool": leads}], tmp_path) == {}


@pytest.mark.parametrize(
    ("name", "rule", "words"),
    [
        (CONTAINER, "CVE-2099-0001", "(EPSS 0.5): package-1"),
        (CWE_25, "r.xss", "(Mapped to: CWE-79)"),
        (CLOUD, "AWS-0107", "Open security group (CIS Controls: 4.1, 4.2, "),
        (README_CWE, "r.xss", "(Mapped to: CWE-79)"),
    ],
)
def test_a_guide_policy_says_why(name, rule, words, reported, tmp_path):
    (violation,) = _judge(name, [reported[rule]], tmp_path).values()

    assert words in violation["message"]


@pytest.mark.parametrize(
    ("rule", "severity"),
    [("r.query-medium", "MEDIUM"), ("r.query-low", "LOW"), ("query-error", "INFO")],
)
def test_the_sql_example_lists_a_finding_below_high(rule, severity, reported, tmp_path):
    (violation,) = _judge(DOC_SQL, [reported[rule]], tmp_path).values()

    assert violation["severity"] == severity


@pytest.mark.parametrize("name", [CWE_25, README_CWE])
def test_a_cwe_policy_names_every_mapped_cwe(name, reported, tmp_path):
    (violation,) = _judge(name, [reported["token-beside-cwe-89"]], tmp_path).values()

    assert violation["message"] == (
        "CWE Top 25 violation: Token (Mapped to: CWE-798, CWE-89)"
    )


@pytest.mark.parametrize("name", [DOC_SQL, README_CWE])
def test_a_finding_with_no_compliance_field_passes(name, reported, tmp_path):
    """HIGH, and blocked with the field. `jmo report` always writes it, and a findings
    file made by hand need not: the policy must answer, and not fail to evaluate."""
    finding = dict(reported["r.query"])
    assert finding.pop("compliance")

    assert _judge(name, [finding], tmp_path) == {}


@pytest.mark.parametrize("half", ["SLOW", "FAST"])
def test_each_half_of_the_fragment_that_filters_early_compiles(half, tmp_path):
    """Users copy fragments too. Neither half bound the `violation` it adds (#1996)."""
    (text,) = (b.text for b in fenced(README, "rego") if "# Filter early" in b.text)
    (rule,) = (r for r in re.split(r"(?m)^(?=# \S+ (?:SLOW|FAST):)", text) if half in r)
    assert rule.count("violations contains violation if {") == 1
    imports = "import future.keywords.if\nimport future.keywords.in\n"
    (tmp_path / "half.rego").write_text(
        f"package jmo.policy.half\n\n{imports}\n{rule}", encoding="utf-8"
    )
    opa = find_tool("opa")
    assert opa

    done = subprocess.run(
        [opa, "check", "--strict", "half.rego"],
        cwd=tmp_path,
        env=_opa_env(),
        capture_output=True,
        encoding="utf-8",
        timeout=60,
    )

    assert done.returncode == 0, done.stdout + done.stderr


def _inside(home: Path, written: str) -> Path:
    """The path the guide writes, which must lead into the test's own home."""
    path = Path(os.path.normpath(written.replace("~", str(home), 1)))
    assert path.is_relative_to(home), f"{written} is outside the home folder"
    return path


@pytest.mark.parametrize("written", ["/etc", "policies", "~/../elsewhere"])
def test_a_guide_path_outside_the_home_is_refused(written, tmp_path):
    with pytest.raises(AssertionError, match="outside the home folder"):
        _inside(tmp_path / "home", written)


#: What each usage block scans, and the command that fails the build on it.
ENFORCES = {
    SQL: ["jmo ci --repo ."],
    CONTAINER: ["jmo scan --image nginx:latest", "jmo report results/"],
    CWE_25: ["jmo ci --repo ."],
    CLOUD: [
        "jmo scan --terraform-state main.tf",
        "jmo report results/",
        "jmo scan --k8s-manifest deployment.yaml",
        "jmo report results/",
    ],
}


@pytest.mark.parametrize("name", EXAMPLES)
def test_a_guide_usage_block_works_in_a_new_home(name, reported, tmp_path, monkeypatch):
    """The block's own steps, in order. A scan judges nothing. Each `jmo` command
    after it finds the policy installed and fails the build on a violation."""
    policy, usage = _guide_blocks()[name]
    (tmp_path / f"{name}.rego").write_text(policy, encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    opa_dir = str(Path(find_tool("opa") or "").parent)
    monkeypatch.setenv("PATH", os.pathsep.join([opa_dir, os.environ["PATH"]]))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    installed = home / ".jmo" / "policies" / f"{name}.rego"

    validated = 0
    enforces = []
    for line in usage.splitlines():
        words = shlex.split(line, comments=True)
        match words:
            case []:
                continue
            case ["mkdir", "-p", folder]:
                _inside(home, folder).mkdir(parents=True, exist_ok=True)
            case ["cp", source, folder]:
                assert source == f"{name}.rego"
                target = _inside(home, folder)
                assert target.is_dir(), f"{line}: there is no such folder yet"
                shutil.copy(tmp_path / source, target)
            case ["jmo", command, *_]:
                monkeypatch.setattr(sys, "argv", words)
                args = jmo.parse_args()
                if words[1:3] == ["policy", "validate"]:
                    assert args.policy == name
                    assert jmo.cmd_policy(args) == 0
                    validated += 1
                    continue
                if command != "scan":
                    assert args.policies == [name], line
                    assert args.fail_on_policy_violation is True, line
                    assert installed.is_file(), f"not installed yet: {line}"
                enforces.append(line.split(" --policy ")[0])
            case _:
                pytest.fail(f"a step this test does not know: {line}")
    assert validated == 1
    assert enforces == ENFORCES[name]

    results = evaluate_policies(
        list(reported.values()), [name], BUILTIN_DIR, installed.parent
    )
    assert results[name].passed is False
