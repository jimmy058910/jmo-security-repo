"""The outputs tested here show JMo's compliance framework tags and say what they are.

JMo tags findings with OWASP, CWE, CIS, NIST, PCI DSS and MITRE ATT&CK entries
by rule and CWE. Those tags help a reader find related requirements; they are
not an assessment of whether anyone meets a framework. A report that shows them
without saying so reads like a compliance verdict, so each of these outputs says
it in the two sentences of `FRAMEWORK_TAGS_NOTICE`, and the passages that read like an
assessment (the dashboard's old legend, the PCI report's advice to submit a
scan report to an assessor) are gone.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from scripts.cli.policy_commands import cmd_policy_list, cmd_policy_show
from scripts.core.compliance_mapper import enrich_findings_with_compliance
from scripts.core.policy_engine import PolicyResult
from scripts.core.reporters.basic_reporter import write_json
from scripts.core.reporters.compliance_reporter import (
    FRAMEWORK_TAGS_NOTICE,
    write_attack_navigator_json,
    write_compliance_summary,
    write_pci_dss_report,
)
from scripts.core.reporters.html_reporter import write_html
from scripts.core.reporters.policy_reporter import (
    write_policy_json,
    write_policy_report,
)
from scripts.core.reporters.yaml_reporter import write_yaml

# The words of the notice, as a user reads them.
NOTICE = (
    "Framework tags are a reference to help you find related requirements. "
    "They are not an official compliance assessment or certification."
)


@pytest.fixture
def tagged() -> list[dict]:
    """A hardcoded AWS key, tagged by JMo's own enrichment."""
    finding = {
        "schemaVersion": "1.2.0",
        "id": "aws-key",
        "ruleId": "AWS",
        "severity": "HIGH",
        "tool": {"name": "trufflehog", "version": "3"},
        "location": {"path": "app.py", "startLine": 1},
        "message": "AWS secret detected",
        "tags": ["secrets"],
    }
    findings = enrich_findings_with_compliance([finding])
    # Otherwise no output below shows a tag, and the test proves nothing.
    assert findings[0]["compliance"].get("pciDss4_0")
    assert findings[0]["compliance"].get("mitreAttack")
    return findings


def test_the_notice_is_the_sentence_users_read():
    assert FRAMEWORK_TAGS_NOTICE == NOTICE


def test_compliance_summary_says_it(tmp_path: Path, tagged):
    out = tmp_path / "COMPLIANCE_SUMMARY.md"
    write_compliance_summary(tagged, out)
    assert NOTICE in out.read_text(encoding="utf-8")


def test_pci_report_says_it_and_no_longer_sends_it_to_an_assessor(
    tmp_path: Path, tagged
):
    out = tmp_path / "PCI_DSS_COMPLIANCE.md"
    write_pci_dss_report(tagged, out)
    text = out.read_text(encoding="utf-8")
    assert NOTICE in text
    assert "Requirement 8.3.2" in text, "the report still shows the tags"
    assert not re.search(r"Qualified Security Assessor|\bQSA\b|ASV scan report", text)


def test_attack_navigator_layer_says_it_in_its_description(tmp_path: Path, tagged):
    out = tmp_path / "attack-navigator.json"
    write_attack_navigator_json(tagged, out)
    layer = json.loads(out.read_text(encoding="utf-8"))
    # ATT&CK Navigator shows a layer's description; it shows no other field.
    assert NOTICE in layer["description"]
    assert layer["techniques"], "the layer still shows the tags"


def test_findings_json_and_yaml_say_it_in_meta(tmp_path: Path, tagged):
    write_json(tagged, tmp_path / "findings.json")
    write_yaml(tagged, tmp_path / "findings.yaml")
    as_json = json.loads((tmp_path / "findings.json").read_text(encoding="utf-8"))
    as_yaml = yaml.safe_load((tmp_path / "findings.yaml").read_text(encoding="utf-8"))
    for document in (as_json, as_yaml):
        assert document["meta"]["compliance_notice"] == NOTICE
        assert document["findings"][0]["compliance"], "the tags are still there"


def test_policy_outputs_say_it(tmp_path: Path):
    results = {
        "pci-dss": PolicyResult(
            policy_name="pci-dss",
            passed=False,
            violations=[{"requirement": "8.3.2", "message": "AWS secret detected"}],
            message="1 PCI DSS violation",
            metadata={"frameworks": ["PCI DSS 4.0"]},
        )
    }
    write_policy_report(results, tmp_path / "POLICY_REPORT.md")
    write_policy_json(results, tmp_path / "policy_results.json")
    assert NOTICE in (tmp_path / "POLICY_REPORT.md").read_text(encoding="utf-8")
    data = json.loads((tmp_path / "policy_results.json").read_text(encoding="utf-8"))
    # Beside `policies`, where a reader of the file meets it first.
    assert data["complianceNotice"] == NOTICE
    assert [p["name"] for p in data["policies"]] == ["pci-dss"]


def test_dashboard_says_it_and_drops_the_regulatory_legend(tmp_path: Path, tagged):
    """The tracked bundle, as `jmo report` writes it. The notice must be in the
    page itself, not in the findings it carries as data."""
    out = tmp_path / "dashboard.html"
    write_html(tagged, out)
    page = out.read_text(encoding="utf-8")
    assert 'content="react-build"' in page, "rendered from the real dashboard"
    page = re.sub(r"<script>[^<]*window\.__FINDINGS__\s*=[^<]*</script>", "", page)
    assert NOTICE in page
    assert "regulatory alignment" not in page
    assert "better compliance mapping" not in page


def test_policy_list_says_it(tmp_path: Path, capsys):
    builtin = tmp_path / "builtin"
    builtin.mkdir()
    (builtin / "pci-dss.rego").write_bytes(b"package jmo.policy.pci\n")
    engine = MagicMock()
    engine.get_metadata.return_value = {"version": "1.0.0", "description": "PCI"}
    with (
        patch(
            "scripts.cli.policy_commands.get_builtin_policies_dir",
            return_value=builtin,
        ),
        patch(
            "scripts.cli.policy_commands.get_user_policies_dir",
            return_value=tmp_path / "user",
        ),
        patch("scripts.cli.policy_commands.PolicyEngine", return_value=engine),
    ):
        assert cmd_policy_list(argparse.Namespace()) == 0
    out = capsys.readouterr().out
    assert "pci-dss" in out
    assert NOTICE in out


def test_policy_show_says_it(tmp_path: Path, capsys):
    policy = tmp_path / "pci-dss.rego"
    policy.write_bytes(b"package jmo.policy.pci\n")
    engine = MagicMock()
    engine.get_metadata.return_value = {"frameworks": ["PCI DSS 4.0"]}
    with (
        patch(
            "scripts.cli.policy_commands.discover_policies",
            return_value={"pci-dss": policy},
        ),
        patch(
            "scripts.cli.policy_commands.get_builtin_policies_dir",
            return_value=tmp_path / "builtin",
        ),
        patch("scripts.cli.policy_commands.PolicyEngine", return_value=engine),
    ):
        assert cmd_policy_show(argparse.Namespace(policy="pci-dss")) == 0
    out = capsys.readouterr().out
    assert "frameworks: PCI DSS 4.0" in out
    assert NOTICE in out
