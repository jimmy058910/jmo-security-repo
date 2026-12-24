"""A finding that names a known malicious package is CRITICAL (#1984).

OSV marks an advisory about malware by an id that starts with `MAL-`. osv-scanner
writes such a result as a `warning` with no score, so it was MEDIUM, and
`jmo ci --fail-on HIGH` passed on a lockfile that names known malware. The tests go
through `gather_results` on a results folder: the steps before it make the id, and the
steps after it read the severity.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from scripts.core import normalize_and_report, priority_calculator
from scripts.core.adapters.osv_scanner_adapter import OsvScannerAdapter
from scripts.core.common_finding import fingerprint, target_id
from scripts.core.normalize_and_report import gather_results
from tests.unit.test_dependency_identity import (
    detected_by,
    osv_doc,
    repo_dir,
    trivy_doc,
    trivy_vuln,
)

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures/golden/osv_scanner/v2.5.1"
LOCKFILE = "package-lock.json"
HELP = "Update evil past 1.0.0."
DO = (
    "Remove the package, and replace every secret held on any machine where it was "
    "installed."
)
ADVICE = (
    "This package is known malware. Remove it from the project and from every machine "
    "where it was installed. An upgrade alone is not enough. Replace every secret those "
    "machines held (passwords, tokens, API keys, SSH keys), because the malware may have "
    "read them. If you still need the package, use only a version that no advisory names "
    "as malware."
)


@pytest.fixture(autouse=True)
def asked(monkeypatch) -> list[str]:
    """Stand-ins for the two clients that ask for exploit data over the network;
    the CVE ids they are asked for."""
    ids: list[str] = []

    class Client:
        def __init__(self, **_: Any):
            pass

        def get_scores_bulk(self, cves: list[str]) -> dict[str, Any]:
            ids.extend(cves)
            return {}

        def is_kev(self, _cve: str) -> bool:
            return False

    monkeypatch.setattr(priority_calculator, "EPSSClient", Client)
    monkeypatch.setattr(priority_calculator, "KEVClient", Client)
    return ids


def recorded() -> tuple[dict[str, Any], dict[str, Any]]:
    """The recorded osv-scanner output with its one malicious package alone, and
    that result's rule."""
    doc = json.loads((GOLDEN / "raw-output.json").read_bytes())
    [run] = doc["runs"]
    run["results"] = [r for r in run["results"] if r["ruleId"].startswith("MAL-")]
    [result] = run["results"]
    rules = run["tool"]["driver"]["rules"]
    return doc, next(rule for rule in rules if rule["id"] == result["ruleId"])


def osv(
    tmp_path: Path, *ids: str, score: str | None = None, message: str | None = None
) -> dict[str, Any]:
    """osv-scanner's document for evil@1.0.0: a rule of the first id that lists them
    all, at the level `warning`."""
    entry = (LOCKFILE, "evil@1.0.0", ids[0], list(ids))
    doc = osv_doc(repo_dir(tmp_path), [entry])
    [run] = doc["runs"]
    [rule] = run["tool"]["driver"]["rules"]
    rule["properties"] = {} if score is None else {"security-severity": score}
    rule["help"] = {"text": HELP}
    if message is not None:
        run["results"][0]["message"]["text"] = message
    return doc


def trivy(tmp_path: Path, vid: str, vendor_ids=(), severity="HIGH") -> dict[str, Any]:
    vuln = trivy_vuln(vid, "evil", "1.0.0", vendor_ids, severity)
    return trivy_doc(repo_dir(tmp_path), {LOCKFILE: [vuln]})


def gather(tmp_path: Path, docs: dict[str, Any]) -> dict[str, Any]:
    """The one finding of the report phase over these raw outputs."""
    results = tmp_path / "results"
    target = results / "individual-repos" / "app"
    target.mkdir(parents=True)
    (results / ".scan_metadata.json").write_bytes(
        json.dumps({"repo_paths": [str(repo_dir(tmp_path))]}).encode()
    )
    for tool, doc in docs.items():
        (target / f"{tool}.json").write_bytes(json.dumps(doc).encode())
    [finding] = gather_results(results)
    return finding


def test_the_recorded_malicious_package_is_critical_and_says_what_it_is(tmp_path):
    doc, rule = recorded()
    finding = gather(tmp_path, {"osv-scanner": doc})

    assert finding["severity"] == "CRITICAL"
    message = finding["message"]
    assert message.startswith("Package 'fsevents@1.2.9' is known malware: 'MAL-")
    assert len(rule["deprecatedIds"]) == 2
    assert all(f"'{i}'" in message for i in rule["deprecatedIds"])
    assert "is vulnerable to" not in message
    said = rule["help"]["text"]
    assert said
    assert finding["remediation"] == f"{ADVICE}\n\nWhat the scanner says:\n\n{said}"


def test_what_the_scanner_gave_stays(tmp_path):
    """Of the recorded result: every field but the severity and the two texts."""
    doc, _ = recorded()
    finding = gather(tmp_path, {"osv-scanner": doc})
    output = tmp_path / "results/individual-repos/app/osv-scanner.json"
    [given] = [f.to_dict() for f in OsvScannerAdapter().parse(output)]

    assert (given["severity"], finding["severity"]) == ("MEDIUM", "CRITICAL")
    for key in ("ruleId", "title", "description", "tags", "dependency", "cvss", "raw"):
        assert finding.get(key) == given.get(key), key


def test_an_alias_is_enough_and_the_low_score_stays(tmp_path, asked):
    doc = osv(tmp_path, "CVE-2024-1111", "MAL-2024-1", score="3.1")
    finding = gather(tmp_path, {"osv-scanner": doc})
    assert finding["severity"] == "CRITICAL"
    assert finding["cvss"] == {"score": 3.1}
    assert asked == ["CVE-2024-1111"]


def test_the_exploit_data_of_a_cve_alias_is_still_asked_for(tmp_path, asked):
    """The priority step finds such an id in the message and nowhere else."""
    doc = osv(tmp_path, "MAL-2024-1", "CVE-2024-1111")
    finding = gather(tmp_path, {"osv-scanner": doc})
    assert finding["severity"] == "CRITICAL"
    assert asked == ["CVE-2024-1111"]


@pytest.mark.parametrize(
    "vid,vendor_ids,severity",
    [("MAL-2024-1", (), "UNKNOWN"), ("CVE-2024-1111", ("MAL-2024-1",), "LOW")],
    ids=["main id", "vendor id"],
)
def test_it_holds_for_trivy_too(tmp_path, vid, vendor_ids, severity):
    finding = gather(tmp_path, {"trivy": trivy(tmp_path, vid, vendor_ids, severity)})
    assert finding["severity"] == "CRITICAL"
    assert finding["message"].startswith("Package 'evil@1.0.0' is known malware: ")


@pytest.mark.parametrize("other_id", ["RUSTSEC-2024-0001", "mal-9"])
def test_jmo_does_not_guess(tmp_path, other_id):
    """Not from a text that speaks of malware, nor from an id in small letters,
    which OSV does not write."""
    doc = osv(tmp_path, other_id)
    [rule] = doc["runs"][0]["tool"]["driver"]["rules"]
    rule["name"] = "evil was removed for malicious code"
    finding = gather(tmp_path, {"osv-scanner": doc})
    assert finding["title"] == rule["name"]
    assert finding["severity"] == "MEDIUM"
    assert finding["message"] == f"Package 'evil@1.0.0' is vulnerable to '{other_id}'."
    assert finding["remediation"] == HELP


def test_the_id_is_the_one_of_the_scanners_message(tmp_path):
    """Else a suppression by id stops matching, and `jmo diff` shows one resolved
    and one new finding instead of one changed finding."""
    doc = osv(tmp_path, "MAL-2024-1", "RUSTSEC-2024-0001")
    said = doc["runs"][0]["results"][0]["message"]["text"]
    finding = gather(tmp_path, {"osv-scanner": doc})
    own = fingerprint(
        "osv-scanner", "MAL-2024-1", LOCKFILE, None, said, package="evil@1.0.0"
    )
    assert finding["id"] == target_id(own, "repo", "app")


def test_the_priority_is_that_of_a_critical_finding(tmp_path):
    finding = gather(tmp_path, {"osv-scanner": osv(tmp_path, "MAL-2024-1")})
    calculator = priority_calculator.PriorityCalculator()
    critical = calculator.calculate_priority({"id": "x", "severity": "CRITICAL"})
    assert finding["priority"]["priority"] == critical.priority
    assert finding["priority"]["components"] == critical.components


def test_two_scanners_on_one_package_give_one_critical_finding(tmp_path):
    docs = {
        "osv-scanner": osv(tmp_path, "MAL-2024-1", "CVE-2024-1111"),
        "trivy": trivy(tmp_path, "CVE-2024-1111"),
    }
    finding = gather(tmp_path, docs)
    assert detected_by(finding) == ("osv-scanner", "trivy")
    assert (finding["severity"], finding["ruleId"]) == ("CRITICAL", "MAL-2024-1")
    assert finding["message"] == (
        "Package 'evil@1.0.0' is known malware: 'MAL-2024-1' (also known as "
        f"'CVE-2024-1111'). {DO}"
    )


@pytest.mark.parametrize(
    "ids,message,expected",
    [
        (
            ["MAL-2024-1"],
            None,
            f"Package 'evil@1.0.0' is known malware: 'MAL-2024-1'. {DO}",
        ),
        (
            ["RUSTSEC-2024-0001", "CVE-2024-1111", "MAL-2024-1", "MAL-2024-2"],
            None,
            "Package 'evil@1.0.0' is known malware: 'MAL-2024-1' (also known as "
            f"'RUSTSEC-2024-0001', 'CVE-2024-1111', 'MAL-2024-2'). {DO}",
        ),
        (
            ["MAL-2024-1"],
            "evil 1.0.0 steals keys",
            f"A package is known malware: 'MAL-2024-1'. {DO} The scanner says: evil "
            "1.0.0 steals keys",
        ),
    ],
    ids=["no other id", "second alias", "no package"],
)
def test_the_message(tmp_path, ids, message, expected):
    doc = osv(tmp_path, *ids, message=message)
    finding = gather(tmp_path, {"osv-scanner": doc})
    assert finding["message"] == expected
    assert ("dependency" in finding) is (message is None)


def test_findings_of_an_odd_shape():
    """No adapter lets these through; a results folder of another tool might."""
    from scripts.core.normalize_and_report import _rate_malicious_packages

    same: list[dict[str, Any]] = [
        {"id": "a", "severity": "LOW", "message": "m"},
        {"id": "b", "severity": "LOW", "ruleId": 5},
        {"id": "c", "severity": "LOW", "dependency": {"aliases": "MAL-1"}},
        {"id": "d", "severity": "LOW", "dependency": {"aliases": 5}},
    ]
    before = copy.deepcopy(same)
    _rate_malicious_packages(same)
    assert same == before

    by_alias = {"ruleId": 5, "dependency": {"aliases": [7, None, "MAL-1"]}}
    by_rule = {"ruleId": "MAL-2", "dependency": None, "remediation": {"fix": "x"}}
    _rate_malicious_packages([by_alias, by_rule])
    assert by_alias["severity"] == by_rule["severity"] == "CRITICAL"
    assert by_alias["message"] == f"A package is known malware: 'MAL-1'. {DO}"
    assert by_alias["remediation"] == by_rule["remediation"] == ADVICE


def test_a_failure_is_not_hidden(tmp_path, monkeypatch):
    """The steps after this one may fail with a warning. Here that would leave
    malware at MEDIUM without a word."""

    def fail(_findings):
        raise RuntimeError("no rating")

    monkeypatch.setattr(normalize_and_report, "_rate_malicious_packages", fail)
    with pytest.raises(RuntimeError, match="no rating"):
        gather(tmp_path, {"osv-scanner": osv(tmp_path, "MAL-2024-1")})
