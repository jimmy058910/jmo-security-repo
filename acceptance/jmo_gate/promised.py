"""What README.md promises to install and run, and what a finished scan is.

J03 checks an install against this, and J13 and J14 check a scan.

README.md, Security Tools, lists 14 scanners and says when each one runs. It
says OPA is installed too. docs/TOOLS.md, When each tool runs, gives the files
each one looks for.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .process import Command
from .record import RowRecord

# Each program, and how it is asked for its own version. The other three are not
# programs of their own: ZAP is a folder, YARA-X is a Python package with a
# folder of rules, and JMo's own checks are part of JMo.
PROGRAMS = {
    "trufflehog": "--version",
    "gitleaks": "version",
    "opengrep": "--version",
    "syft": "version",
    "trivy": "--version",
    "osv-scanner": "--version",
    "checkov": "--version",
    "nuclei": "-version",
    "hadolint": "--version",
    "shellcheck": "--version",
    "zizmor": "--version",
    "opa": "version",
}
# The names these tools can have on a host. `jmo` must not see any of them.
HOST_TOOLS = {*PROGRAMS, "zap", "zap.sh", "zaproxy", "yr"}

# The project `finished` judges a scan of. It has something for each scanner to
# read, except the three in `NOTHING_TO_READ`.
PROJECT = {
    "src/app.ts": "export const answer = 42;\n",
    "Dockerfile": "FROM scratch\nCOPY src /src\n",
    "build.sh": "#!/bin/sh\necho built\n",
    "main.tf": 'resource "aws_s3_bucket" "logs" {\n  bucket = "logs"\n}\n',
    ".github/workflows/build.yml": (
        "on: push\npermissions: {}\njobs:\n  build:\n"
        "    runs-on: ubuntu-24.04\n    steps:\n      - run: echo built\n"
    ),
}
# ZAP and Nuclei run only on --url targets. OSV-Scanner reads only lockfiles, and
# the project has none: docs/DOCKER_README.md says the image has no databases
# for it, so it would fail there.
NOTHING_TO_READ = ("osv-scanner", "zap", "nuclei")
SCANNERS = (*(p for p in PROGRAMS if p != "opa"), "zap", "yara-x", "jmo-native")
MUST_RUN = tuple(name for name in SCANNERS if name not in NOTHING_TO_READ)


def lay_out(place: Path) -> Path:
    for name, text in PROJECT.items():
        path = place / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
    return place


def expect_pinned(
    row: RowRecord, pins: Mapping[str, str | None], versions: Mapping[str, str]
) -> None:
    """Each tool must be there, at the version it is pinned to."""
    for tool, pin in pins.items():
        got = versions.get(tool)
        detail = {"tool": tool, "expected": pin, "got": got}
        if pin is None:
            row.problem("no-pin", f"versions.yaml does not pin {tool}", detail=detail)
        elif got is None:
            row.problem("not-installed", f"{tool} was not installed", detail=detail)
        elif got != pin:
            row.problem(
                "wrong-version",
                f"{tool} is {got}, and versions.yaml pins {pin}",
                detail=detail,
            )


def unfinished(tool_runs: Iterable[Mapping[str, Any]]) -> list[list[str | None]]:
    """[scanner, state, reason] of each promised scanner that did not do its
    part. A scanner that failed is one, whatever it had to read. So is one that
    had something to read and did not run."""
    got = {run["tool"]: (run["state"], run["reason"]) for run in tool_runs}
    wrong: list[list[str | None]] = []
    for name in SCANNERS:
        state, reason = got.get(name, ("not listed", None))
        if state != "ran" and (name in MUST_RUN or state != "skipped"):
            wrong.append([name, state, reason])
    return wrong


def expect_finished(row: RowRecord, scan: Command, results: Path) -> None:
    """The scan exited 0, every promised scanner did its part, and the two files
    README.md says to open are there. The exit code alone is not enough: a scan
    with no scanner installed exits 0 where JMo's own checks ran."""
    row.expect_exit(scan, 0, "scan-exit")
    metadata = results / ".scan_metadata.json"
    row.keep("scan-metadata.json", metadata)
    with row.reading("the scan's .scan_metadata.json"):
        runs = json.loads(metadata.read_text(encoding="utf-8"))["tool_runs"]
        wrong = unfinished(runs)
    if wrong:
        told = ", ".join(
            f"{name} {state}" + (f" ({reason})" if reason else "")
            for name, state, reason in wrong
        )
        row.problem(
            "scanners-missing",
            f"{len(wrong)} of the {len(SCANNERS)} scanners did not do their part: "
            f"{told}",
            detail=wrong,
            command=scan,
        )
    for name in ("SUMMARY.md", "dashboard.html"):
        path = results / "summaries" / name
        if not path.is_file() or not path.read_bytes().strip():
            row.problem(
                f"no-{name}", f"{name} was not written, or is empty", command=scan
            )
