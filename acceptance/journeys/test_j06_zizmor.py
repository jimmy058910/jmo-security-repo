"""J06: zizmor, run by JMo, reports what zizmor's own snapshots say.

zizmor's integration tests hold snapshots of its text output, beside the inputs
they ran on. A test is comparable when it runs zizmor as JMo does: one input,
and no argument, config, environment variable or network mode of its own. The
key is each finding's (audit, line, column) at its primary location. A snapshot
with no finding says the input must produce none.

Every comparable input goes where a repository keeps such a file, and one scan
reads them all. The journey reads zizmor.json, zizmor's own output, and never
JMo's reading of it. The snapshot parser follows the one in
tests/integration/test_zizmor_answer_key.py.
"""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter
from collections.abc import Callable
from pathlib import Path, PurePosixPath

import pytest
from jmo_gate import GateFault
from jmo_gate.keys import pins
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import Blocked, Finding, RowRecord

INTEGRATION = "crates/zizmor/tests/integration"
# What the pinned key holds. The key cannot change without its pins, so any
# other count means the parser below misread it.
INPUTS, FINDINGS = 76, 207

Site = tuple[str, int, int]  # (audit, line, column)

_CALL = "insta::assert_snapshot!("
_SNAPSHOT = re.compile(r'@(?:r#"(.*?)"#|r?"((?:[^"\\]|\\.)*)")', re.DOTALL)
_HEADER = re.compile(r"^\s*(?:error|warning|help|info|note)\[([a-z0-9-]+)\]:")
_LOCATION = re.compile(r"-->\s*@@INPUT@@(?:[\\/][^\s:]*)?:(\d+):(\d+)")
_INPUT = re.compile(r'input_under_test\("([^"]+)"\)')
_BUILDER_CALL = re.compile(r"\.([a-z_]+)\(")
_PLAIN = {"cargo_bin", "input", "run"}


def snapshot_calls(text: str) -> list[str]:
    """The argument text of each `insta::assert_snapshot!(...)`, leaving alone
    the brackets inside its string literals."""
    calls = []
    start = text.find(_CALL)
    while start != -1:
        at = start + len(_CALL)
        depth = 1
        while depth and at < len(text):
            literal = _SNAPSHOT.match(text, at)
            if literal:
                at = literal.end()
                continue
            depth += {"(": 1, ")": -1}.get(text[at], 0)
            at += 1
        calls.append(text[start + len(_CALL) : at - 1])
        start = text.find(_CALL, at)
    return calls


def sites_in(snapshot: str) -> Counter[Site]:
    """Each finding's audit, at the location on the lines below its header."""
    lines = snapshot.splitlines()
    found: Counter[Site] = Counter()
    for number, line in enumerate(lines):
        header = _HEADER.match(line)
        if not header:
            continue
        for below in lines[number + 1 : number + 4]:
            where = _LOCATION.search(below)
            if where:
                found[header.group(1), int(where.group(1)), int(where.group(2))] += 1
                break
    return found


def comparable(text: str) -> list[tuple[str, Counter[Site]]]:
    """(input, its findings) for each test that runs zizmor as JMo does."""
    cases = []
    for call in snapshot_calls(text):
        snapshot = _SNAPSHOT.search(call)
        if not snapshot:
            continue
        chain = call[: snapshot.start()]
        inputs = _INPUT.findall(chain)
        if (
            "Zizmor::cargo_bin()" in chain
            and not set(_BUILDER_CALL.findall(chain)) - _PLAIN
            and len(inputs) == 1
        ):
            raw, escaped = snapshot.groups()
            cases.append((inputs[0], sites_in(escaped if raw is None else raw)))
    return cases


def placement(name: str) -> str:
    """Where a repository keeps this input, so that JMo hands it to zizmor."""
    path = PurePosixPath(name)
    flat = "__".join(path.parts)
    if path.name in ("action.yml", "action.yaml"):
        return f"{flat.rsplit('.', 1)[0]}/{path.name}"
    if path.name in ("dependabot.yml", "dependabot.yaml"):
        return f".github/{path.name}"
    if path.name.startswith(".pre-commit-config."):
        return f"{flat}/{path.name}"
    return f".github/workflows/{flat}"


def lay_out(key: Path, repo: Path) -> dict[str, Counter[Site]]:
    """Put every comparable input in `repo`, and say what each must report."""
    files = sorted(path for path in pins("zizmor")["files"])
    expected: dict[str, Counter[Site]] = {}
    for source in (f for f in files if f.startswith(f"{INTEGRATION}/audit/")):
        text = (key / source).read_bytes().decode("utf-8")
        for name, sites in comparable(text):
            base = f"{INTEGRATION}/test-data/{name}".rstrip("/")
            # Only pinned files. A folder is one input, and holds one file.
            held = [f for f in files if f == base or f.startswith(f"{base}/")]
            if len(held) != 1:
                raise GateFault(f"zizmor input {name} is {len(held)} pinned files")
            where = placement(held[0].removeprefix(f"{INTEGRATION}/test-data/"))
            if where in expected:
                raise GateFault(f"two zizmor inputs belong at {where}")
            (repo / where).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(key / held[0], repo / where)
            expected[where] = sites
    total = sum(sum(sites.values()) for sites in expected.values())
    if (len(expected), total) != (INPUTS, FINDINGS):
        raise GateFault(
            f"zizmor's key reads as {len(expected)} inputs and {total} findings, "
            f"not {INPUTS} and {FINDINGS}"
        )
    return expected


def reported(sarif: Path) -> dict[str, Counter[Site]]:
    """zizmor's own results, by file. It gives each one location, the primary
    one a snapshot shows, and any other shape is refused."""
    got: dict[str, Counter[Site]] = {}
    (only_run,) = json.loads(sarif.read_text(encoding="utf-8"))["runs"]
    for result in only_run["results"]:
        (location,) = result["locations"]
        place = location["physicalLocation"]
        region = place["region"]
        site = (
            str(result["ruleId"]).removeprefix("zizmor/"),
            int(region["startLine"]),
            int(region["startColumn"]),
        )
        got.setdefault(str(place["artifactLocation"]["uri"]), Counter())[site] += 1
    return got


@pytest.mark.row("J06")
def test_zizmor_reports_its_own_snapshots(
    run: Run,
    row: RowRecord,
    folder: Path,
    jmo: Callable[..., Command],
    findings: Callable[[str, str], set[Finding]],
) -> None:
    version = run.tools.versions.get("zizmor")
    if version is None:
        raise Blocked(
            "scanner-missing",
            "zizmor is not installed",
            detail="zizmor",
            commands=[run.tools.install],
        )
    graded = pins("zizmor")["version"]
    if version != graded:
        raise Blocked(
            "answer-key-version",
            f"the answer key is for zizmor {graded}, and {version} is installed: "
            "pin the key again in acceptance/answer_keys.json",
            detail={"key": graded, "installed": version},
            commands=[run.tools.install],
        )
    expected = lay_out(run.key("zizmor"), folder / "repo")

    scan = jmo(
        *("scan", "--repo", "repo", "--tools", "zizmor"),
        *("--results-dir", "results", "--no-store-history"),
        home=run.tools.home,
    )
    if not row.expect_exit(scan, 0, "scan-exit"):
        return
    findings("results", "zizmor")  # stops the row unless zizmor ran
    sarif = folder / "results" / "individual-repos" / "repo" / "zizmor.json"
    row.keep("zizmor.json", sarif)
    with row.reading("zizmor.json"):
        got = reported(sarif)

    differing = {
        where: {
            "expected_only": sorted(map(list, (want - have).elements())),
            "reported_only": sorted(map(list, (have - want).elements())),
        }
        for where in sorted({*expected, *got})
        if (want := expected.get(where, Counter()))
        != (have := got.get(where, Counter()))
    }
    if differing:
        first = ", ".join(list(differing)[:3])
        more = f" and {len(differing) - 3} more" if len(differing) > 3 else ""
        row.problem(
            "snapshot-differs",
            f"{len(differing)} files differ from zizmor {graded}'s snapshots, "
            f"out of {len(expected)}: {first}{more}",
            detail=differing,
        )
