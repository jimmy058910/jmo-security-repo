"""J10.notice: each place that shows JMo's compliance tags says what they are.

Issue #1814, and its decision of 2026-12-01: the framework tags stay as a
reference, they are not an official compliance assessment or certification, and
JMo must say so. Every place that shows them says it in the same sentence,
`SENTENCE`, and the places that read like an assessment are reworded. It holds
the v2.0.0 tag.

The places are those the issue's "Done when" names. A file must say it where a
reader sees it:

  README.md            each section that names two of the frameworks. They are
                       found by the frameworks' names, so a new heading does not
                       hide one
  the Markdown reports  COMPLIANCE_SUMMARY.md, PCI_DSS_COMPLIANCE.md,
                       POLICY_REPORT.md, and any other one that names a framework
  dashboard.html       the page, without the findings it carries as data
  attack-navigator.json  the layer's `description`, where ATT&CK Navigator's layer
                       format puts the text that it shows
  findings.json and findings.yaml  a value in `meta`, as the issue suggests
  policy_results.json  a value beside `policies`
  jmo policy list and jmo policy show

The reports come from `jmo report` with the three framework policies, on one
secret, which JMo tags with all six frameworks. SARIF carries only the scanners'
own CWE ids, and the MCP server cannot be run here, so neither is judged.

The three passages that read like an assessment are named in the decision. Each
is a problem while it stands.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from jmo_gate.guides import decode, guides
from jmo_gate.policies import Bench
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

SENTENCE = (
    "Framework tags are a reference to help you find related requirements. "
    "They are not an official compliance assessment or certification."
)
FRAMEWORKS = re.compile(r"\b(OWASP|CWE|NIST|PCI DSS|CIS|MITRE|HIPAA)\b")
POLICIES = ("pci-dss", "owasp-top-10", "hipaa-compliance")
# Each must be written. The other reports are judged if they name a framework.
OUTPUTS = (
    "COMPLIANCE_SUMMARY.md",
    "PCI_DSS_COMPLIANCE.md",
    "POLICY_REPORT.md",
    "dashboard.html",
    "attack-navigator.json",
    "findings.json",
    "findings.yaml",
    "policy_results.json",
)
# The data files that carry the tags, and are judged where their readers look.
DATA_FILES = (
    "attack-navigator.json",
    "findings.json",
    "findings.yaml",
    "policy_results.json",
)
# The passages of the decision: where each is, and how it reads today.
PASSAGES = {
    "dashboard-legend": (
        "dashboard.html",
        r"regulatory alignment|better compliance mapping",
    ),
    "pci-report-qsa": (
        "PCI_DSS_COMPLIANCE.md",
        r"Qualified Security Assessor|\bQSA\b|ASV scan report",
    ),
}
CHECKLIST = re.compile(
    r"Compliance Audit Checklist|Preparing for an? [\w ]+ Audit"
    r"|attached PCI DSS compliance report"
)
# The findings, which the dashboard carries as data in a <script> of their own. JMo
# escapes each < in them, so that element is the one with no < before its end.
DATA = re.compile(r"<script>[^<]*window\.__FINDINGS__\s*=[^<]*</script>")


def plain(text: str) -> str:
    """Text as it reads: with a blockquote's marks gone, and lines joined."""
    return " ".join(re.sub(r"(?m)^\s*>\s?", "", text).split())


def says(text: str) -> bool:
    return SENTENCE in plain(text)


def headings(text: str) -> list[int]:
    """Where each Markdown heading starts. A `#` line inside a fenced block is a
    shell comment, and not a heading."""
    found, fence, at = [], "", 0
    for line in text.splitlines(keepends=True):
        mark = re.match(r"\s*(```|~~~)", line)
        if mark:
            fence = "" if fence == mark.group(1) else fence or mark.group(1)
        elif not fence and re.match(r"#{1,6} ", line):
            found.append(at)
        at += len(line)
    return found


def readme_sections(readme: str) -> list[str]:
    """The headings of README.md's sections that name two frameworks or more,
    and do not have the sentence."""
    starts = [*headings(readme), len(readme)]
    sections = [readme[a:b] for a, b in zip([0, *starts], starts, strict=False)]
    return [
        (section.splitlines() or [""])[0].strip()
        for section in sections
        if len(set(FRAMEWORKS.findall(section))) >= 2 and not says(section)
    ]


def mapping(node: Any) -> dict[str, Any]:
    """A JSON or YAML object, or an empty one if it is something else."""
    return node if isinstance(node, dict) else {}


def strings(node: Any) -> list[str]:
    """The text values of a mapping, not those inside its lists or mappings."""
    if not isinstance(node, dict):
        return []
    return [value for value in node.values() if isinstance(value, str)]


@pytest.mark.row("J10.notice")
def test_each_place_that_shows_the_tags_says_what_they_are(
    run: Run, row: RowRecord, folder: Path, bench: Bench
) -> None:
    def lacks(place: str) -> None:
        row.problem(
            f"{place}-no-notice",
            f"{place} shows compliance tags, and does not say: {SENTENCE}",
        )

    source = run.source_copy(folder / "source")
    readme, valid = decode((source / "README.md").read_bytes())
    if not valid:
        row.problem("readme-not-utf8", "README.md is not valid UTF-8")
    missing = readme_sections(readme)
    if missing:
        row.problem(
            "readme-no-notice",
            "README.md names the frameworks, and these sections do not say "
            f"what the tags are: {', '.join(missing)}",
            detail=missing,
        )
    for name in guides(source):
        text, _ = decode((source / name).read_bytes())
        found = CHECKLIST.search(text)
        if found:
            row.problem(
                "audit-checklist",
                f"{name} still has the audit checklist, which reads like an "
                f"assessment: {found.group()}",
                detail=name,
            )

    bench.own_policy("allow := true")
    done = bench.report("report", *(f"--policy={name}" for name in POLICIES))
    row.expect_no_crash(done, "report-crash")
    summaries = folder / "report" / "results" / "summaries"
    written = sorted(p.name for p in summaries.iterdir()) if summaries.is_dir() else []
    for name in OUTPUTS:
        if name not in written:
            row.problem(f"{name}-missing", f"`jmo report` did not write {name}")
    for name in written:
        path = summaries / name
        if not path.is_file():
            continue
        text, _ = decode(path.read_bytes())
        if name in OUTPUTS or (
            path.suffix in (".md", ".html") and FRAMEWORKS.search(text)
        ):
            row.keep(name, path)
        if name == "dashboard.html":
            text = DATA.sub("", text)
        for key, (where, pattern) in PASSAGES.items():
            if name == where and re.search(pattern, text):
                row.problem(key, f"{name} still reads like an assessment ({key})")
        if path.suffix in (".md", ".html"):
            if (name in OUTPUTS or FRAMEWORKS.search(text)) and not says(text):
                lacks(name)
            continue
        if name not in DATA_FILES:
            continue
        with row.reading(name):
            loaded = (
                yaml.safe_load(text) if path.suffix == ".yaml" else json.loads(text)
            )
        loaded = mapping(loaded)
        if name == "findings.json":
            listed = loaded.get("findings")
            tagged = [
                one
                for one in (listed if isinstance(listed, list) else [])
                if isinstance(one, dict) and one.get("compliance")
            ]
            if not tagged:
                row.problem(
                    "no-tags",
                    "the planted secret has no compliance tags, so no place shows "
                    "them as this row expects",
                )
        if name == "attack-navigator.json":
            values = [str(loaded.get("description", ""))]
        elif name in ("findings.json", "findings.yaml"):
            values = strings(loaded.get("meta"))
        elif name == "policy_results.json":
            values = strings(loaded)
        else:
            continue
        if not any(SENTENCE in " ".join(value.split()) for value in values):
            lacks(name)

    for name, args in (
        ("policy-list", ("list",)),
        ("policy-show", ("show", "pci-dss")),
    ):
        said: Command = bench.run("policy", *args, place=bench.step(name))
        if not row.expect_exit(said, 0, f"{name}-exit"):
            continue
        if not says(said.stdout):
            lacks(name)
