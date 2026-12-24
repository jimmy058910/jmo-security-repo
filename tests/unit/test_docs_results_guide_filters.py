"""The `jq` calls of the results guides run on the `findings.json` that JMo writes.

`findings.json` is an object with `meta` and `findings`, and 26 calls of
`docs/RESULTS_GUIDE.md` and `docs/RESULTS_QUICK_REFERENCE.md` read it as a bare list
(#2039). 24 of them ended with an error. The two that look for exploitable CVEs ended
with exit code 0 and an empty list, which reads as "there are none". So an exit code is
not enough here: each call must find something, and not everything.

Every word `jq` in the two guides has to be a call that `calls_of` reads, so a new call
is either judged here or fails here. The filter of `docs/FAQ.md` for new findings reads
what `jmo diff` writes, and is run on that.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from scripts.cli.jmo import main
from scripts.core.compliance_mapper import enrich_finding_with_compliance
from scripts.core.reporters.basic_reporter import write_json
from tests.scan_records import ran, write_scan

DOCS = Path(__file__).resolve().parents[2] / "docs"
GUIDE, QUICK_REFERENCE = "RESULTS_GUIDE.md", "RESULTS_QUICK_REFERENCE.md"

# How often the word `jq` stands in each guide, and how many of those calls read
# `findings.json`.
WORDS = {GUIDE: 25, QUICK_REFERENCE: 10}
READ_FINDINGS = {GUIDE: 19, QUICK_REFERENCE: 7}

# The one call that is not run: it reads an answer of the GitHub API.
READS_GITHUB = '.artifacts[] | select(.name == "weekly-scan-results") | .id'

# A `jq` call: its filter in single or double quotes, perhaps over several lines, the
# file it reads, perhaps after a `\` at the end of a line, and the file it writes.
_NEXT = r"(?:[ \t]|\\\n)+"
_CALL = re.compile(
    rf"""\bjq(?P<slurp>[ ]-s)?[ ]
    (?:'(?P<single>[^']*)'|"(?P<double>(?:\\.|[^"\\])*)")
    (?:{_NEXT}(?P<reads>[\w./-]+\.json))?
    (?:{_NEXT}>[ ](?P<writes>[\w./-]+\.json))?
    (?=[ \t]*(?:$|\)|\|))""",
    re.VERBOSE | re.MULTILINE,
)


class Call(NamedTuple):
    guide: str
    line: int
    filter: str
    reads: str | None  # None: what the command before it in the pipe writes
    writes: str | None
    slurp: bool

    def __str__(self) -> str:
        return f"{self.guide}:{self.line}"

    @property
    def reads_findings(self) -> bool:
        return self.reads is not None and self.reads.endswith("findings.json")


def text_of(name: str) -> str:
    raw = (DOCS / name).read_bytes()
    return raw.decode("utf-8").replace("\r\n", "\n")


def calls_of(name: str) -> list[Call]:
    text = text_of(name)
    calls = []
    for match in _CALL.finditer(text):
        jq_filter = match["single"]
        if jq_filter is None:  # in double quotes, a shell reads `\"` as `"`
            jq_filter = re.sub(r'\\(["\\$`])', r"\1", match["double"])
        line = text.count("\n", 0, match.start()) + 1
        slurp = match["slurp"] is not None
        calls.append(
            Call(name, line, jq_filter, match["reads"], match["writes"], slurp)
        )
    return calls


CALLS = {name: calls_of(name) for name in WORDS}
ON_FINDINGS = [
    call for calls in CALLS.values() for call in calls if call.reads_findings
]


def finding(
    name: str, tool: str, rule: str, severity: str, path: str, **more: Any
) -> dict[str, Any]:
    return enrich_finding_with_compliance(
        {
            "schemaVersion": "1.2.0",
            "id": name,
            "ruleId": rule,
            "severity": severity,
            "message": f"{rule} in {path}",
            "tool": {"name": tool, "version": "1.0.0"},
            "location": {"path": path, "startLine": 1},
            **more,
        }
    )


CHMOD = "python.lang.security.audit.insecure-file-permissions"
FINDINGS = [
    # TruffleHog and Gitleaks tag a secret `secrets`, Trivy tags it `secret`. None of
    # these three rules says "secret", so only the tags can find them. OpenGrep tags
    # every finding `sast`, so its hard-coded secret is found by its rule's id alone.
    finding(
        "trufflehog-secret", "trufflehog", "AWS", "MEDIUM", "app.py", tags=["secrets"]
    ),
    finding(
        "trivy-secret", "trivy", "aws-key-id", "CRITICAL", "deploy.sh", tags=["secret"]
    ),
    finding(
        "gitleaks-secret",
        "gitleaks",
        "generic-api-key",
        "HIGH",
        "settings.py",
        tags=["secrets", "sarif"],
    ),
    finding("secret-by-rule", "opengrep", "hardcoded-secret", "LOW", "login.py"),
    finding(
        "cve-high",
        "trivy",
        "CVE-2023-12345",
        "HIGH",
        "package-lock.json",
        tags=["vulnerability"],
        cvss={"score": 9.8, "version": "3.1"},
    ),
    finding(
        "cve-low",
        "trivy",
        "CVE-2024-0001",
        "LOW",
        "package-lock.json",
        tags=["vulnerability"],
        cvss={"score": 3.1, "version": "3.1"},
    ),
    finding(
        "sql-by-rule",
        "opengrep",
        "tainted-sql-string",
        "HIGH",
        "db.py",
        risk={"cwe": ["CWE-89"]},
    ),
    finding(
        "sql-by-message",
        "opengrep",
        "string-format",
        "MEDIUM",
        "query.py",
        message="Possible SQL injection",
    ),
    finding("test-code", "opengrep", CHMOD, "HIGH", "tests/test_app.py"),
    finding("dependency", "opengrep", CHMOD, "HIGH", ".venv/lib/site.py"),
]


def run_jq(call: Call, reads: Path | None, stdin: str | None = None) -> str:
    jq = shutil.which("jq")
    if jq is None:
        # A runner of CI's Linux jobs has jq. Without this, the calls could go
        # unproved everywhere under a green check.
        if sys.platform == "linux" and os.environ.get("CI"):
            pytest.fail("jq is missing, so no call of the guides was run")
        pytest.skip("needs jq")
    result = subprocess.run(
        [jq, *(["-s"] if call.slurp else []), call.filter, *([reads] if reads else [])],
        input=stdin,
        capture_output=True,
        encoding="utf-8",
        timeout=60,
    )
    assert result.returncode == 0, f"{call} exits {result.returncode}: {result.stderr}"
    return result.stdout


def size(answer: Any) -> int:
    """The number a call prints, or the length of the list it prints."""
    return answer if isinstance(answer, int) else len(answer)


def ids(answer: list[dict[str, Any]]) -> set[str]:
    return {found["id"] for found in answer}


@pytest.fixture
def findings_json(tmp_path: Path) -> Path:
    write_json(FINDINGS, tmp_path / "findings.json")
    return tmp_path / "findings.json"


# --- the calls themselves: no jq needed, so these run on every system ----------------


@pytest.mark.parametrize("name", WORDS)
def test_every_jq_of_the_guide_is_read(name: str) -> None:
    text = text_of(name)
    words = [text.count("\n", 0, m.start()) + 1 for m in re.finditer(r"\bjq\b", text)]
    assert [call.line for call in CALLS[name]] == words, (
        f"docs/{name}: on one of these lines stands a `jq` that this test cannot read. "
        "Write the call more plainly, or teach `_CALL` to read it"
    )
    assert len(words) == WORDS[name]


def test_every_call_reads_a_known_file() -> None:
    """A call of another kind would be run by no test, except the one that is named."""
    for name, calls in CALLS.items():
        assert sum(call.reads_findings for call in calls) == READ_FINDINGS[name]
    others = [c for calls in CALLS.values() for c in calls if not c.reads_findings]
    no_file = [c.filter for c in others if c.reads is None and not c.slurp]
    assert no_file == [READS_GITHUB]
    files = {call.reads for call in others if call.reads}
    assert files == {"critical-high.json", "priority.json"}


@pytest.mark.parametrize("call", ON_FINDINGS, ids=str)
def test_the_filter_starts_at_the_findings(call: Call) -> None:
    assert call.filter.startswith(("[.findings[] |", ".findings | group_by(")), (
        f"{call} does not read `.findings`: findings.json is an object, not a list"
    )


# --- the calls run -------------------------------------------------------------------


@pytest.mark.parametrize("call", ON_FINDINGS, ids=str)
def test_the_call_finds_some_and_not_all(call: Call, findings_json: Path) -> None:
    """More than none, as a filter that reads a key nobody writes finds. Less than all,
    as one finds that lost its `select`. A group holds more than one finding."""
    answer = json.loads(run_jq(call, findings_json))
    assert 0 < size(answer) < len(FINDINGS), f"{call} gives {answer}"


@pytest.mark.parametrize("call", ON_FINDINGS, ids=str)
def test_the_call_finds_nothing_in_an_empty_scan(call: Call, tmp_path: Path) -> None:
    write_json([], tmp_path / "findings.json")
    answer = json.loads(run_jq(call, tmp_path / "findings.json"))
    assert answer in ([], 0), f"{call} gives {answer}"


def test_the_calls_for_secrets_find_those_of_the_three_secret_scanners(
    findings_json: Path,
) -> None:
    """The first call of the guide goes by the rule's id as well, so it finds one of
    OpenGrep's too. The guides say what the calls leave out."""
    tagged = {"trufflehog-secret", "gitleaks-secret", "trivy-secret"}
    calls = [call for call in ON_FINDINGS if ".tags[]" in call.filter]
    found = [ids(json.loads(run_jq(call, findings_json))) for call in calls]
    assert found == [tagged | {"secret-by-rule"}, tagged, tagged], calls


def test_the_calls_for_sql_injection_go_by_rule_and_by_message(
    findings_json: Path,
) -> None:
    calls = [call for call in ON_FINDINGS if "sql injection" in call.filter]
    assert len(calls) == 2
    for call in calls:
        found = ids(json.loads(run_jq(call, findings_json)))
        assert found == {"sql-by-rule", "sql-by-message"}, str(call)


@pytest.mark.parametrize("name", WORDS)
def test_the_calls_on_a_written_file_run(name: str, findings_json: Path) -> None:
    """`critical-high.json` and `priority.json` are what the guide's own first call on
    `findings.json` writes. The calls on them may print 0."""
    first = next(call for call in CALLS[name] if call.reads_findings)
    assert first.writes is not None
    written = findings_json.with_name(first.writes)
    written.write_text(run_jq(first, findings_json), encoding="utf-8")

    ran_on_it, before = 0, ""
    for call in CALLS[name]:
        if call.reads == first.writes:
            before = run_jq(call, written)
            ran_on_it += 1
        elif call.slurp:  # the second half of a pipe: it reads what the first prints
            counted = json.loads(run_jq(call, None, stdin=before))
            assert counted == 1, "only one finding of the fixture is of that kind"
    assert ran_on_it == {GUIDE: 4, QUICK_REFERENCE: 3}[name]


def test_the_faq_counts_the_new_critical_and_high_findings(tmp_path: Path) -> None:
    """The gate of the FAQ, on the file that the FAQ's own `jmo diff` writes."""
    (call,) = calls_of("FAQ.md")
    assert call.reads == "diff.json"
    old = finding("old", "trivy", "CVE-1", "HIGH", "a.txt")
    new = [
        finding("new-critical", "trivy", "CVE-2", "CRITICAL", "b.txt"),
        finding("new-high", "trivy", "CVE-3", "HIGH", "c.txt"),
        finding("new-low", "trivy", "CVE-4", "LOW", "d.txt"),
    ]
    write_scan(tmp_path / "baseline", [old], {"app": [ran("trivy")]})
    write_scan(tmp_path / "current", [old, *new], {"app": [ran("trivy")]})
    written = tmp_path / "diff.json"
    with pytest.MonkeyPatch.context() as patch:
        folders = [str(tmp_path / "baseline"), str(tmp_path / "current")]
        options = ["--format", "json", "--output", str(written)]
        patch.setattr(sys, "argv", ["jmo", "diff", *folders, *options])
        assert main() == 0, "`jmo diff` exits 0 whatever it finds, as the FAQ says"
    assert json.loads(run_jq(call, written)) == 2
