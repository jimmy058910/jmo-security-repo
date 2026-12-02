"""J10.notice: what carries JMo's compliance tags says that they are a reference.

JMo tags each finding with six frameworks, and README.md lists them. It was
decided on 2026-12-01 that each place that shows those tags says in plain words
that they are a reference, and not an official assessment or certification. In
the decision's words: "it just needs to be known that it's not official, or is a
reference, helper". No issue is filed yet.

The places are README.md's sections that name compliance frameworks, and each
report a scan writes for people (Markdown or HTML) that names a framework: on
dev, the compliance summary, the PCI DSS report and the dashboard. JSON, YAML
and SARIF are data, and are not judged. The scan is of Vibeproof's vulnerable
project, so the reports have findings in them.

A notice is a phrase in `NOTICE`. The dashboard is one file with all its views in
it, so a notice anywhere in it counts.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

FRAMEWORK = re.compile(
    r"OWASP Top 10|CWE Top 25|NIST CSF|PCI DSS|CIS Controls|MITRE ATT&CK", re.IGNORECASE
)
NOTICE = re.compile(
    r"\bnot\s+(?:an?\s+)?(?:official|formal|certified)\b"
    r"|\bnot\s+(?:an?\s+)?(?:certification|attestation|audit|assessment)\b"
    r"|\bdoes\s+not\s+(?:certify|constitute|replace)\b|\bnot\s+a\s+substitute\b"
    r"|\b(?:for\s+)?reference\s+only\b|\b(?:is|are)\s+(?:only\s+)?a\s+reference\b"
    r"|\binformational\s+(?:only|purposes)\b",
    re.IGNORECASE,
)
SECTION = re.compile(r"^#{1,6} ", re.MULTILINE)


def says_so(text: str) -> bool:
    return NOTICE.search(" ".join(text.split())) is not None


def readme_sections(readme: str) -> list[str]:
    """The headings of README.md's sections that name compliance frameworks, and
    do not say that they are a reference."""
    starts = [match.start() for match in SECTION.finditer(readme)] + [len(readme)]
    sections = [readme[a:b] for a, b in zip([0, *starts], starts, strict=False)]
    return [
        (section.splitlines() or [""])[0].strip()
        for section in sections
        if re.search(r"compliance frameworks?", section, re.IGNORECASE)
        and not says_so(section)
    ]


@pytest.mark.row("J10.notice")
def test_compliance_tags_are_shown_as_a_reference(
    run: Run,
    row: RowRecord,
    folder: Path,
    jmo: Callable[..., Command],
    project: Callable[[str], Path],
) -> None:
    source = run.source_copy(folder / "source")
    missing = readme_sections((source / "README.md").read_text(encoding="utf-8"))
    if missing:
        row.problem(
            "readme-no-notice",
            "README.md names the compliance frameworks, and does not say that "
            f"they are a reference: {', '.join(missing)}",
            detail=missing,
        )
    project("vulnerable")
    scan = jmo(
        *("scan", "--repo", "vulnerable", "--tools", "jmo-native"),
        *("--results-dir", "results", "--no-store-history"),
    )
    if not row.expect_exit(scan, 0, "scan-exit"):
        return
    shown = []
    for path in sorted((folder / "results" / "summaries").iterdir()):
        if path.suffix not in (".md", ".html"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if not FRAMEWORK.search(text):
            continue
        shown.append(path.name)
        if not says_so(text):
            row.keep(path.name, path)
            row.problem(
                f"{path.name}-no-notice",
                f"{path.name} shows compliance tags, and does not say that they "
                "are a reference and not an official assessment",
                command=scan,
            )
    if not shown:
        row.problem(
            "no-tags",
            "no report names a framework, so the notice cannot be judged",
            command=scan,
        )
