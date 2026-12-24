"""`jmo ci --fail-on`, run as a user runs it: the real CLI in a subprocess.

A CI pipeline reads only the exit code, so this is the contract a user's build
depends on: 1 when a finding reaches the threshold, 0 when none does, 2 when
nothing was scanned. Every other `--fail-on` test calls `cmd_ci` or
`cmd_report` in-process with arguments built by hand; the e2e U12 case runs
the CLI but asserts behind an `if` and needs scanners, so it runs only in the
scheduled job.

jmo-native is built in (it runs as `python -m scripts.core.native_checks`),
so these scan for real on every PR shard with no scanner installed. Its sample
is the one its golden fixture records: 7 HIGH and 1 LOW, no CRITICAL
(tests/fixtures/golden/jmo_native/).
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections import Counter
from pathlib import Path

import pytest

from tests.conftest import scanner_states
from tests.unit.test_malicious_packages import recorded

SAMPLE = Path(__file__).resolve().parents[1] / "fixtures" / "samples" / "native"
EXPECTED = {"HIGH": 7, "LOW": 1}


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """The report downloads the CISA KEV catalogue even when no finding names
    a CVE; a proxy on a closed port makes that fail at once, so the test needs
    no network and the report is written all the same (measured)."""
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def ci(jmo_runner, tmp_path):
    """Run `jmo ci` with jmo-native on a copy of its sample; return the exit
    code and the severities the scan found."""

    def _run(*extra: str) -> tuple[int, Counter, str]:
        repo = tmp_path / "app"
        shutil.copytree(SAMPLE, repo)
        results = tmp_path / "results"
        done = jmo_runner(
            [
                "ci",
                "--repo",
                str(repo),
                "--tools",
                "jmo-native",
                "--results-dir",
                str(results),
                "--history-db",
                str(tmp_path / "history.db"),
                *extra,
            ],
            timeout=120,
        )
        # The exit code means something only if the scanner ran and found
        # what its sample holds: a scan of nothing also exits 0.
        assert scanner_states(results) == {"jmo-native": "ran"}, done.stderr[-2000:]
        findings = json.loads((results / "summaries" / "findings.json").read_bytes())
        found = Counter(f["severity"] for f in findings["findings"])
        assert found == EXPECTED, done.stderr[-2000:]
        return done.returncode, found, done.stderr

    return _run


@pytest.mark.parametrize(
    "threshold,expected_rc",
    [
        ("HIGH", 1),  # 7 HIGH reach it
        ("LOW", 1),  # every finding reaches it
        ("CRITICAL", 0),  # none reaches it
    ],
)
def test_the_exit_code_says_whether_a_finding_reached_the_threshold(
    ci, threshold: str, expected_rc: int
):
    rc, _found, stderr = ci("--fail-on", threshold)
    assert rc == expected_rc, stderr[-2000:]


def test_without_fail_on_findings_do_not_fail_the_build(ci):
    rc, found, stderr = ci()
    assert found["HIGH"] > 0
    assert rc == 0, stderr[-2000:]


def test_a_repository_that_does_not_exist_exits_2(jmo_runner, tmp_path):
    """Nothing was scanned, so neither 0 ("clean") nor 1 ("findings") is true.

    Measured: 2 before #1708 (22fa69c2), 1 after it, and 2 again with the fix
    for #1718.
    """
    done = jmo_runner(
        [
            "ci",
            "--repo",
            str(tmp_path / "missing"),
            "--tools",
            "jmo-native",
            "--fail-on",
            "HIGH",
            "--results-dir",
            str(tmp_path / "results"),
            "--history-db",
            str(tmp_path / "history.db"),
        ],
        timeout=120,
    )
    assert done.returncode == 2, done.stderr[-2000:]
    assert "path does not exist" in done.stderr


def test_report_on_a_directory_with_no_scan_in_it_exits_2(jmo_runner, tmp_path):
    """Decided 2026-11-18 (#1670): an empty results directory is refused."""
    empty = tmp_path / "empty"
    empty.mkdir()
    done = jmo_runner(["report", str(empty), "--fail-on", "HIGH"], timeout=120)
    assert done.returncode == 2, done.stderr[-2000:]
    assert list(empty.iterdir()) == [], "a refused report wrote into the directory"


# --- a known malicious package (#1984) ------------------------------------------


@pytest.fixture
def malware(jmo_runner, tmp_path):
    """A results folder that holds osv-scanner's recorded result of a malicious
    package, a `jmo report` of it that returns the exit code, and its finding."""
    results = tmp_path / "results"
    target = results / "individual-repos" / "app"
    target.mkdir(parents=True)
    (target / "osv-scanner.json").write_bytes(json.dumps(recorded()[0]).encode())

    def report(threshold: str = "HIGH") -> int:
        done = jmo_runner(["report", str(results), "--fail-on", threshold])
        assert done.returncode in (0, 1), done.stderr[-2000:]
        return done.returncode

    def finding() -> dict:
        written = json.loads((results / "summaries" / "findings.json").read_bytes())
        [only] = written["findings"]
        return only

    return results, report, finding


@pytest.mark.parametrize("threshold", ["HIGH", "CRITICAL"])
def test_a_known_malicious_package_fails_the_gate(malware, threshold: str):
    results, report, finding = malware
    assert report(threshold) == 1
    assert finding()["severity"] == "CRITICAL"
    sarif = json.loads((results / "summaries" / "findings.sarif").read_bytes())
    assert [r["level"] for r in sarif["runs"][0]["results"]] == ["error"]


@pytest.mark.parametrize("selector", ["id", "ruleId"])
def test_a_suppressed_malicious_package_passes_the_gate(malware, selector: str):
    results, report, finding = malware
    assert report() == 1
    entry = {selector: finding()["id"] if selector == "id" else "MAL-*"}
    (results / "jmo.suppress.yml").write_bytes(
        json.dumps({"suppressions": [entry | {"reason": "accepted"}]}).encode()
    )
    assert report() == 0


def test_the_history_counts_a_malicious_package_as_critical(
    malware, jmo_runner, tmp_path
):
    results, report, _ = malware
    report()
    db = tmp_path / "stored.db"
    store = ["history", "store", "--results-dir", str(results), "--history-db", str(db)]
    done = jmo_runner(store)
    assert done.returncode == 0, done.stderr[-2000:]
    connection = sqlite3.connect(db)
    counts = connection.execute("SELECT critical_count, total_findings FROM scans")
    assert counts.fetchall() == [(1, 1)]
    connection.close()


def test_a_diff_with_an_earlier_scan_shows_one_changed_finding(
    malware, jmo_runner, tmp_path
):
    """An earlier version wrote the scanner's message at MEDIUM, with the same id."""
    results, report, finding = malware
    report()
    now = finding()
    earlier = now | {"severity": "MEDIUM", "message": now["raw"]["message"]["text"]}
    old = tmp_path / "old" / "summaries"
    old.mkdir(parents=True)
    (old / "findings.json").write_bytes(json.dumps({"findings": [earlier]}).encode())

    out = tmp_path / "diff.json"
    compare = ["diff", str(old.parent), str(results), "--format", "json"]
    done = jmo_runner([*compare, "--output", str(out)])
    assert done.returncode == 0, done.stderr[-2000:]
    diff = json.loads(out.read_bytes())
    assert (diff["new_findings"], diff["resolved_findings"]) == ([], [])
    [changed] = diff["modified_findings"]
    assert changed["changes"]["severity"] == ["MEDIUM", "CRITICAL"]
    assert changed["risk_delta"] == "worsened"
