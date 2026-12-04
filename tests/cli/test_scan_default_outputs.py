"""With no jmo.yml, `jmo scan` writes findings.json, findings.sarif and the dashboard.

README.md (Output Formats) and docs/USER_GUIDE.md list SARIF among the formats
a scan writes by default, and the CI examples there upload
`results/summaries/findings.sarif`. With no jmo.yml the report phase has only
the built-in default of `outputs`, so this runs the real CLI from a folder that
has none. jmo-native is built in, so it scans for real with no scanner
installed.
"""

from __future__ import annotations

import json
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from jsonschema.validators import validator_for

from tests.conftest import scanner_states

TESTS = Path(__file__).resolve().parents[1]
SAMPLE = TESTS / "fixtures" / "samples" / "native"
SARIF_SCHEMA = TESTS / "fixtures" / "schemas" / "sarif-2.1.0.json"

Site = tuple[str, str, int]  # (rule, file, line), with 0 for no line


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """The report downloads the CISA KEV catalogue; a proxy on a closed port
    makes that fail at once, so the test needs no network and the report is
    written all the same."""
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)


def _json_site(finding: dict[str, Any]) -> Site:
    place = finding["location"]
    return (finding["ruleId"], place["path"], int(place.get("startLine") or 0))


def _sarif_site(result: dict[str, Any]) -> Site:
    place = result["locations"][0]["physicalLocation"]
    line = place.get("region", {}).get("startLine") or 0
    return (result["ruleId"], place["artifactLocation"]["uri"], int(line))


def test_a_scan_with_no_jmo_yml_writes_json_sarif_and_the_dashboard(
    jmo_runner, tmp_path
):
    # jmo_runner runs the CLI in tmp_path, so the default `--config jmo.yml`
    # names a file that does not exist and the built-in defaults apply.
    assert not (tmp_path / "jmo.yml").exists()
    repo = tmp_path / "app"
    shutil.copytree(SAMPLE, repo)
    results = tmp_path / "results"
    done = jmo_runner(
        [
            "scan",
            "--repo",
            str(repo),
            "--tools",
            "jmo-native",
            "--results-dir",
            str(results),
            "--no-store-history",
        ],
        timeout=120,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    assert scanner_states(results) == {"jmo-native": "ran"}, done.stderr[-2000:]

    summaries = results / "summaries"
    assert (summaries / "dashboard.html").read_bytes().strip()
    findings = json.loads((summaries / "findings.json").read_bytes())["findings"]
    assert findings  # so the comparison below has something to compare

    sarif = summaries / "findings.sarif"
    assert sarif.is_file(), sorted(p.name for p in summaries.iterdir())
    log = json.loads(sarif.read_bytes())
    schema = json.loads(SARIF_SCHEMA.read_bytes())
    errors = [e.message for e in validator_for(schema)(schema).iter_errors(log)]
    assert errors == []

    # The SARIF is another format of the same findings: the rule, file and
    # line of each one in findings.json, and no other result.
    in_sarif = Counter(_sarif_site(r) for run in log["runs"] for r in run["results"])
    assert in_sarif == Counter(map(_json_site, findings))
