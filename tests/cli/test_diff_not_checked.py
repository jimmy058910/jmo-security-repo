"""`jmo diff` does not call a finding resolved when its scanner did not run (#1979).

Everything here goes through the command, from two results folders and from the
history database, and reads what it prints. The scans are the issue's own: a
folder with a two-line `Dockerfile` and a one-line shell script, scanned again
with the same files while hadolint failed, was not installed or was not asked
for. Each comparison said "3 resolved, Improving", and SARIF closed the alerts.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from contextlib import closing
from io import StringIO
from pathlib import Path

import jsonschema
import pytest

import scripts.cli.diff_commands as diff_commands
from scripts.cli.diff_commands import VALID_SEVERITIES, cmd_diff
from scripts.cli.jmo import main, parse_args
from scripts.cli.scan_session import SESSION_FILE
from scripts.core.diff_engine import DiffEngine
from scripts.core.history_db import store_scan
from scripts.core.scan_timings import Reason
from tests.scan_records import (
    failed,
    leave_unfinished,
    ran,
    skipped,
    write_scan,
    write_target,
)

FIXTURES = Path(__file__).parents[1] / "fixtures"
GOLDEN = FIXTURES / "golden"
# What a row says of a failure beyond its reason: it can hold a path or a tool's
# own error text, and stays in the results directory.
DETAIL = "/home/someone/private: hadolint said something of its own"


def finding(fid, tool, severity="MEDIUM", target="app", **extra):
    return {
        "schemaVersion": "1.2.0",
        "id": fid,
        "ruleId": f"RULE-{fid}",
        "severity": severity,
        "message": f"message of {fid}",
        "tool": {"name": tool, "version": "1.0"},
        "location": {"path": "Dockerfile", "startLine": 1},
        "target": {"type": "repo", "name": target},
        "raw": {"code": fid},
        **extra,
    }


HADOLINT = [
    finding("h1", "hadolint", "HIGH"),
    finding("h2", "hadolint"),
    finding("h3", "hadolint", "LOW"),
]
SHELLCHECK = [finding("s1", "shellcheck", "LOW")]
BOTH_RAN = [ran("hadolint"), ran("shellcheck")]
FAILED = failed("hadolint", Reason.EXIT_CODE, detail=DETAIL)

# The issue's scans 2, 3 and 4: the second scan's rows, and what the first's
# three hadolint findings are then.
SECOND_SCANS = {
    "failed": (
        [FAILED, ran("shellcheck")],
        {"tool": "hadolint", "state": "failed", "reason": "unaccepted exit code"},
    ),
    "not-installed": (
        [
            skipped("hadolint", Reason.NOT_INSTALLED, detail=DETAIL),
            ran("shellcheck"),
        ],
        {"tool": "hadolint", "state": "skipped", "reason": "not installed"},
    ),
    "not-requested": (
        [ran("shellcheck")],
        {"tool": "hadolint", "state": None, "reason": "not requested"},
    ),
}


class Scans:
    """Two scans, compared from their folders or from the history database."""

    def __init__(self, tmp_path: Path, mode: str) -> None:
        self.tmp_path = tmp_path
        self.mode = mode
        self.sources: list[str] = []

    def add(self, findings, targets, *, stopped=None) -> None:
        """`stopped` holds the rows of a later scan into the same directory that
        did not finish: it wrote its timing files, and left its checkpoint
        beside the metadata of the scan before it."""
        folder = self.tmp_path / f"scan{len(self.sources) + 1}"
        write_scan(folder, findings, targets)
        if stopped is not None:
            for name, rows in stopped.items():
                write_target(folder, rows, name=name)
            leave_unfinished(folder)
        if self.mode == "folders":
            self.sources.append(str(folder))
            return
        tools = sorted({row.tool for rows in targets.values() for row in rows})
        self.sources.append(store_scan(folder, tools, db_path=self.database))

    @property
    def database(self) -> Path:
        return self.tmp_path / "history.db"

    def diff(self, *flags: str) -> int:
        if self.mode == "folders":
            chosen = self.sources
        else:
            first, second = self.sources
            chosen = ["--scan", first, "--scan", second]
            chosen += ["--history-db", str(self.database)]
        saved, sys.argv = sys.argv, ["jmo", "diff", *chosen, *flags]
        try:
            args = parse_args()
        finally:
            sys.argv = saved
        return cmd_diff(args)

    def json(self, capsys, *flags: str) -> dict:
        capsys.readouterr()
        assert self.diff("--format", "json", *flags) == 0
        return json.loads(capsys.readouterr().out)


@pytest.fixture(params=["folders", "history"])
def scans(tmp_path, request):
    return Scans(tmp_path, request.param)


@pytest.fixture
def folders(tmp_path):
    return Scans(tmp_path, "folders")


@pytest.fixture
def history(tmp_path):
    return Scans(tmp_path, "history")


def the_issues_scans(scans: Scans, second="failed") -> Scans:
    scans.add(HADOLINT + SHELLCHECK, {"app": BOTH_RAN})
    scans.add(SHELLCHECK, {"app": SECOND_SCANS[second][0]})
    return scans


def counts(document: dict) -> tuple:
    stats = document["statistics"]
    return tuple(
        stats.get(f"total_{kind}")
        for kind in ("new", "resolved", "unchecked", "unchanged")
    )


# --- the issue's comparisons ---------------------------------------------------


@pytest.mark.parametrize("second", SECOND_SCANS)
def test_a_scanner_that_did_not_check_resolves_nothing(scans, second, capsys):
    document = the_issues_scans(scans, second).json(capsys)

    assert counts(document) == (0, 0, 3, 1)
    assert document["statistics"]["net_change"] == 0
    assert document["statistics"]["trend"] == "stable"
    assert document["resolved_findings"] == []
    reason = SECOND_SCANS[second][1]
    listed = document["unchecked_findings"]
    assert {f["id"]: f["not_checked"] for f in listed} == {
        "h1": [reason],
        "h2": [reason],
        "h3": [reason],
    }
    by_severity = document["statistics"]["unchecked_by_severity"]
    assert by_severity == dict.fromkeys(VALID_SEVERITIES, 0) | {
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 1,
    }


def test_deleting_the_only_dockerfile_does_resolve_its_findings(scans, capsys):
    scans.add(HADOLINT + SHELLCHECK, {"app": BOTH_RAN})
    scans.add(
        SHELLCHECK,
        {"app": [skipped("hadolint", Reason.NO_DOCKERFILES), ran("shellcheck")]},
    )
    document = scans.json(capsys)
    assert counts(document) == (0, 3, 0, 1)
    assert document["statistics"]["trend"] == "improving"


def test_no_iac_files_does_not_resolve_what_checkov_found(scans, capsys):
    """Unlike `no Dockerfiles`: the file can still be there, unread (#2002)."""
    scans.add([finding("c1", "checkov")], {"app": [ran("checkov"), ran("trivy")]})
    scans.add([], {"app": [skipped("checkov", Reason.NO_IAC), ran("trivy")]})
    document = scans.json(capsys)
    assert counts(document) == (0, 0, 1, 0)
    (listed,) = document["unchecked_findings"]
    assert listed["not_checked"] == [
        {"tool": "checkov", "state": "skipped", "reason": "no IaC files"}
    ]


def test_two_scanners_that_both_ran_do_resolve(scans, capsys):
    scans.add(HADOLINT + SHELLCHECK, {"app": BOTH_RAN})
    scans.add(SHELLCHECK, {"app": BOTH_RAN})
    assert counts(scans.json(capsys)) == (0, 3, 0, 1)


# --- a scan that did not finish -------------------------------------------------

# In a database the scan is stored without rows, which reads as no record.
UNFINISHED = {
    ("folders", "second"): "the second scan did not finish",
    ("folders", "first"): "the first scan did not finish",
    ("history", "second"): "the second scan has no record of which scanners ran",
    ("history", "first"): "the first scan has no record of the targets it checked",
}
STOPPED = [failed("hadolint", Reason.INTERRUPTED), ran("shellcheck")]


def reasons(document: dict) -> set[str]:
    listed = document["unchecked_findings"]
    return {n["reason"] for f in listed for n in f["not_checked"]}


@pytest.mark.parametrize("rows", [STOPPED, BOTH_RAN], ids=["interrupted", "all-ran"])
@pytest.mark.parametrize("which", ["first", "second", "both"])
def test_an_unfinished_scan_resolves_nothing(scans, which, rows, capsys, caplog):
    """The metadata there says `ran`, and it is the scan before's."""
    left = {"stopped": {"app": rows}}
    scans.add(
        HADOLINT + SHELLCHECK, {"app": BOTH_RAN}, **(left if which != "second" else {})
    )
    scans.add(SHELLCHECK, {"app": BOTH_RAN}, **(left if which != "first" else {}))
    document = scans.json(capsys)
    assert counts(document) == (0, 0, 3, 1)
    assert document["statistics"]["net_change"] == 0
    assert document["statistics"]["trend"] == "stable"
    side = "first" if which == "first" else "second"
    assert reasons(document) == {UNFINISHED[scans.mode, side]}
    said = [r for r in caplog.records if "did not finish" in r.getMessage()]
    # A comparison says it once. The history says it as each scan is stored.
    assert len(said) == (2 if scans.mode == "history" and which == "both" else 1)

    for result in json.loads(output(scans, "sarif"))["runs"][0]["results"]:
        assert result["baselineState"] == "unchanged"
        assert "suppressions" not in result


def test_the_same_scans_resolve_once_the_checkpoint_is_gone(tmp_path, capsys):
    """So the rule is not simply always on."""
    for mode in ("folders", "history"):
        scans = Scans(tmp_path / mode, mode)
        scans.add(HADOLINT + SHELLCHECK, {"app": BOTH_RAN})
        scans.add(SHELLCHECK, {"app": BOTH_RAN}, stopped={"app": BOTH_RAN})
        assert counts(scans.json(capsys)) == (0, 0, 3, 1)
        second = tmp_path / mode / "scan2"
        (second / SESSION_FILE).unlink()
        if mode == "history":
            scans.sources[1] = store_scan(second, ["hadolint"], db_path=scans.database)
        assert counts(scans.json(capsys)) == (0, 3, 0, 1)


@pytest.mark.parametrize("kind", ["md", "json", "sarif", "html"])
def test_every_output_says_that_the_scan_did_not_finish(folders, kind):
    folders.add(HADOLINT, {"app": BOTH_RAN})
    folders.add([], {"app": BOTH_RAN}, stopped={"app": STOPPED})
    text = output(folders, kind)
    assert "the second scan did not finish" in text
    if kind == "md":
        assert "### hadolint: the second scan did not finish (3)" in text


def test_history_stores_an_unfinished_scan_without_its_scanners(history, capsys):
    """By the command people use for it: a stopped scan writes no report, and
    `jmo report` alone stores nothing. The findings are stored all the same."""
    folder = history.tmp_path / "scan"
    write_scan(folder, HADOLINT, {"app": BOTH_RAN})
    write_target(folder, STOPPED)
    leave_unfinished(folder)
    where = ["--history-db", str(history.database)]
    saved = sys.argv
    try:
        sys.argv = ["jmo", "history", "store", "--results-dir", str(folder), *where]
        assert main() == 0
        said = capsys.readouterr().err
        assert said.count("which scanners ran is not stored") == 1
        conn = sqlite3.connect(history.database)
        (scan_id, targets) = conn.execute("SELECT id, targets FROM scans").fetchone()
        stored = conn.execute("SELECT count(*) FROM findings").fetchone()
        rows = conn.execute("SELECT count(*) FROM scan_tool_runs").fetchone()
        conn.close()
        assert (json.loads(targets), stored, rows) == ([], (3,), (0,))
        sys.argv = ["jmo", "history", "show", scan_id, *where]
        assert main() == 0
    finally:
        sys.argv = saved
    assert "Tool Runs" not in capsys.readouterr().out


def test_history_store_survives_whatever_the_question_raises(
    history, monkeypatch, capsys
):
    folder = history.tmp_path / "scan"
    write_scan(folder, HADOLINT, {"app": BOTH_RAN})
    lstat = os.lstat

    def ask(path, *args, **kwargs):
        if os.fspath(path) == str(folder / SESSION_FILE):
            raise RuntimeError("anything")
        return lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", ask)
    where = ["--history-db", str(history.database)]
    argv = ["jmo", "history", "store", "--results-dir", str(folder), *where]
    monkeypatch.setattr(sys, "argv", argv)
    assert main() == 0
    said = capsys.readouterr().err
    assert "which scanners ran is not stored" in said
    assert "Traceback" not in said
    with closing(sqlite3.connect(history.database)) as conn:
        assert conn.execute("SELECT count(*) FROM findings").fetchone() == (3,)
        assert conn.execute("SELECT count(*) FROM scan_tool_runs").fetchone() == (0,)


@pytest.mark.parametrize("metadata", [True, False])
@pytest.mark.parametrize("error", [PermissionError(13, "no"), RuntimeError("anything")])
def test_a_listing_that_fails_never_ends_the_comparison(
    folders, metadata, error, monkeypatch, capsys
):
    """Usable metadata does without the folders; without it nothing is known."""
    folders.add(HADOLINT, {"app": BOTH_RAN})
    folders.add([], {"app": BOTH_RAN})
    second = Path(folders.sources[1])
    if not metadata:
        (second / ".scan_metadata.json").unlink()
    iterdir = Path.iterdir

    def listing(self):
        if self == second / "individual-repos":
            raise error
        return iterdir(self)

    monkeypatch.setattr(Path, "iterdir", listing)
    document = folders.json(capsys)
    assert counts(document) == ((0, 3, 0, 0) if metadata else (0, 0, 3, 0))
    if not metadata:
        assert reasons(document) == {UNFINISHED["history", "second"]}


# --- a target, in a results folder and in the database -------------------------


def two_targets(scans: Scans) -> Scans:
    """hadolint checks one of the two again and fails on the other."""
    both = [finding("a1", "hadolint"), finding("b1", "hadolint", target="other")]
    scans.add(both, {"app": [ran("hadolint")], "other": [ran("hadolint")]})
    scans.add([], {"app": [ran("hadolint")], "other": [FAILED]})
    return scans


def test_folders_judge_each_finding_by_its_own_target(folders, capsys):
    document = two_targets(folders).json(capsys)
    assert [f["id"] for f in document["resolved_findings"]] == ["a1"]
    assert [f["id"] for f in document["unchecked_findings"]] == ["b1"]


def test_history_cannot_tell_two_targets_apart(history, capsys):
    """The database does not store a finding's target, so the scanner must have
    checked both: `a1` stays open too, rather than `b1` read as fixed."""
    document = two_targets(history).json(capsys)
    assert counts(document) == (0, 0, 2, 0)


def test_folders_two_scanners_of_one_finding(folders, capsys):
    """One ran again and no longer reports it; the other failed."""
    several = [{"name": "trivy", "version": "1"}, {"name": "hadolint", "version": "1"}]
    one = finding("cluster-m1", "trivy", detected_by=several)
    folders.add([one], {"app": [ran("trivy"), ran("hadolint")]})
    folders.add([], {"app": [ran("trivy"), FAILED]})
    (listed,) = folders.json(capsys)["unchecked_findings"]
    assert listed["not_checked"] == [SECOND_SCANS["failed"][1]]


# --- the history database ------------------------------------------------------


def forget_tool_runs(scans: Scans, which: int) -> None:
    """A scan stored before the database had the rows."""
    conn = sqlite3.connect(scans.database)
    with conn:
        conn.execute(
            "DELETE FROM scan_tool_runs WHERE scan_id = ?", (scans.sources[which],)
        )
    conn.close()


@pytest.mark.parametrize(
    ("which", "reason"),
    [
        (1, "the second scan has no record of which scanners ran"),
        (0, "the first scan has no record of the targets it checked"),
    ],
)
def test_history_a_scan_stored_without_rows(history, which, reason, capsys):
    history.add(HADOLINT + SHELLCHECK, {"app": BOTH_RAN})
    history.add(SHELLCHECK, {"app": BOTH_RAN})
    forget_tool_runs(history, which)
    document = history.json(capsys)
    assert counts(document) == (0, 0, 3, 1)
    assert {
        n["reason"] for f in document["unchecked_findings"] for n in f["not_checked"]
    } == {reason}


def test_history_a_merged_finding_without_a_second_record_names_every_scanner(
    history, capsys
):
    rows = [ran("trivy"), ran("hadolint")]
    history.add([finding("cluster-m1", "trivy")], {"app": rows})
    history.add([], {"app": rows})
    forget_tool_runs(history, 1)
    (listed,) = history.json(capsys)["unchecked_findings"]
    assert [n["tool"] for n in listed["not_checked"]] == ["trivy", "hadolint"]
    assert {n["reason"] for n in listed["not_checked"]} == {
        "the second scan has no record of which scanners ran"
    }


def test_history_a_merged_finding_whose_other_scanner_failed(history, capsys):
    """The id's `cluster-` is all the database keeps of the second scanner."""
    history.add(
        [finding("cluster-m1", "trivy"), finding("t1", "trivy")],
        {"app": [ran("trivy"), ran("hadolint")]},
    )
    history.add([], {"app": [ran("trivy"), FAILED]})
    document = history.json(capsys)
    assert [f["id"] for f in document["resolved_findings"]] == ["t1"]
    assert [f["id"] for f in document["unchecked_findings"]] == ["cluster-m1"]


def test_history_a_tool_missing_from_both_scans_blocks_nothing(history, capsys):
    rows = [
        ran("trivy"),
        ran("hadolint"),
        failed("shellcheck", Reason.NOT_INSTALLED),
    ]
    history.add([finding("cluster-m1", "trivy")], {"app": rows})
    history.add([], {"app": rows})
    assert counts(history.json(capsys)) == (0, 1, 0, 0)


def golden_findings(tool: str) -> list[dict]:
    """What the adapter makes of the tool's real output, `raw` included. A field
    the adapter left empty is not in a report's findings."""
    (path,) = (GOLDEN / tool).glob("*/expected-findings.json")
    findings = json.loads(path.read_text(encoding="utf-8"))
    return [{k: v for k, v in f.items() if v is not None} for f in findings]


# The payload key of each that used to replace the stored column.
OVERWROTE = {
    "syft": "id",
    "checkov": "severity",
    "gitleaks": "message",
    "zizmor": "message",
    "osv_scanner": "message",
    "jmo_native": "message",
}


@pytest.mark.parametrize("golden", OVERWROTE)
def test_history_reads_a_finding_back_as_it_was_stored(history, golden):
    findings = golden_findings(golden)
    key = OVERWROTE[golden]
    assert any(key in f["raw"] and f["raw"][key] != f[key] for f in findings)
    tool = findings[0]["tool"]["name"]
    for _ in range(2):
        history.add(findings, {"app": [ran(tool)]})

    diff = DiffEngine().compare_scans(*history.sources, history.database)

    wanted = {f["id"]: f for f in findings}
    assert {f["id"] for f in diff.unchanged} == set(wanted)
    for read in diff.unchanged:
        first = wanted[read["id"]]
        for field in ("severity", "ruleId", "message"):
            assert read[field] == first[field], field
        assert read["tool"] == first["tool"]
        for field in ("path", "endLine"):
            assert read["location"].get(field) == first["location"].get(field), field


def test_history_compares_two_scans_that_hold_the_same_zap_finding(history, capsys):
    """zap's own `risk` is a word, and reading it as a finding's ended the whole
    comparison: "'str' object has no attribute 'get'"."""
    findings = golden_findings("zap")
    assert any(isinstance(f["raw"].get("risk"), str) for f in findings)
    for _ in range(2):
        history.add(findings, {"app": [ran("zap")]})
    assert counts(history.json(capsys)) == (0, 0, 0, len(findings))


def test_history_writes_markdown_for_a_scanner_whose_message_is_a_mapping(
    history, capsys
):
    """`message[:80]` of gitleaks' SARIF payload raised, and no report came."""
    findings = golden_findings("gitleaks")
    history.add([], {"app": [ran("gitleaks")]})
    history.add(findings, {"app": [ran("gitleaks")]})
    capsys.readouterr()
    assert history.diff("--format", "md") == 0
    assert findings[0]["message"][:80] in capsys.readouterr().out


# --- the outputs ----------------------------------------------------------------


def output(scans: Scans, kind: str) -> str:
    path = scans.tmp_path / f"report.{kind}"
    assert scans.diff("--format", kind, "--output", str(path)) == 0
    return path.read_text(encoding="utf-8")


@pytest.mark.parametrize("kind", ["md", "json", "sarif", "html"])
def test_no_output_holds_a_rows_detail(folders, kind):
    text = output(the_issues_scans(folders), kind)
    assert "unaccepted exit code" in text
    assert "something of its own" not in text
    assert "/home/someone" not in text


def test_the_plain_summary_names_the_count(scans, capsys):
    the_issues_scans(scans).diff("--format", "json")
    assert "0 new, 0 resolved, 3 not checked, 0 modified (trend: stable)" in (
        capsys.readouterr().err
    )


def test_the_plain_summary_says_nothing_of_a_zero(folders, capsys):
    folders.add(HADOLINT, {"app": BOTH_RAN})
    folders.add([], {"app": BOTH_RAN})
    folders.diff("--format", "json")
    err = capsys.readouterr().err
    assert "0 new, 3 resolved, 0 modified" in err
    assert "not checked" not in err


def test_the_panel_names_the_count_and_each_severity(folders, monkeypatch):
    from rich.console import Console

    the_issues_scans(folders)
    diff = DiffEngine().compare_directories(*map(Path, folders.sources))
    printed = StringIO()
    monkeypatch.setattr(diff_commands, "console", Console(file=printed, width=120))
    diff_commands.print_diff_summary_rich(diff)
    text = printed.getvalue()
    assert "0 resolved  |  3 not checked  |  0 modified" in text
    assert "Trend: STABLE" in text
    assert "Not checked" in text
    (high,) = (line for line in text.splitlines() if "HIGH" in line)
    assert [cell.strip() for cell in high.replace("│", "|").split("|")[1:-1]] == [
        "HIGH",
        "0",
        "0",
        "1",
        "+0",
    ]


def test_markdown_lists_them_before_the_resolved_with_the_reason_once(folders):
    fixed = finding("gone", "shellcheck")
    folders.add([*HADOLINT, fixed], {"app": BOTH_RAN})
    folders.add([], {"app": [FAILED, ran("shellcheck")]})
    text = output(folders, "md")

    assert "| **Resolved Findings** | 1 |" in text
    assert "| **Not Checked Findings** | 3 |" in text
    assert "| **Net Change** | -1 |" in text
    section = text[text.index("## ❔ Not Checked Findings (3)") :]
    section, resolved = section.split("## ✅ Resolved Findings (1)")
    assert "are not counted as resolved" in section
    assert section.count("hadolint: unaccepted exit code") == 1
    for f in HADOLINT:
        assert f["message"] in section and f["message"] not in resolved
        assert f"{f['severity']} **{f['message']}**" in section
    assert section.index("message of h1") < section.index("message of h2")
    assert "message of gone" in resolved


def test_markdown_groups_by_reason(folders):
    other = finding("o1", "hadolint", target="other")
    folders.add([*HADOLINT, other], {"app": BOTH_RAN, "other": BOTH_RAN})
    folders.add([], {"app": [FAILED, ran("shellcheck")]})
    text = output(folders, "md")
    assert "### hadolint: unaccepted exit code (3)" in text
    assert "### hadolint: target not in the second scan (1)" in text


@pytest.mark.parametrize("severity", ["BLOCKER", None])
def test_markdown_keeps_a_finding_whose_severity_it_does_not_know(folders, severity):
    odd = finding("odd", "hadolint", severity)
    folders.add([odd, HADOLINT[0]], {"app": BOTH_RAN})
    folders.add([], {"app": [FAILED, ran("shellcheck")]})
    text = output(folders, "md")
    assert "message of odd" in text
    assert text.index("message of h1") < text.index("message of odd")


def test_json_is_one_document_on_stdout_and_in_a_file(scans, capsys):
    printed = the_issues_scans(scans).json(capsys)
    written = json.loads(output(scans, "json"))
    for document in (printed, written):
        del document["meta"]["timestamp"]
    assert printed == written
    (h1,) = (f for f in printed["unchecked_findings"] if f["id"] == "h1")
    assert h1["message"] == "message of h1"
    assert h1["location"]["path"] == "Dockerfile"


def test_sarif_leaves_the_alerts_open(scans):
    """A consumer closes an `absent` alert, and a suppressed one is dismissed."""
    (run,) = json.loads(output(the_issues_scans(scans), "sarif"))["runs"]
    results = run["results"]
    assert len(results) == 3
    for result in results:
        assert result["baselineState"] == "unchanged"
        assert "suppressions" not in result
        assert result["properties"]["diff_category"] == "unchecked"
        assert result["message"]["text"].endswith(
            " (NOT CHECKED in current scan: hadolint: unaccepted exit code)"
        )
    assert run["properties"]["statistics"]["total_unchecked"] == 3


def test_sarif_joins_the_reasons_of_two_scanners(folders):
    several = [{"name": "trivy"}, {"name": "hadolint"}]
    one = finding("cluster-m1", "trivy", detected_by=several)
    folders.add([one], {"app": [ran("trivy"), ran("hadolint")]})
    folders.add([], {"app": [FAILED]})
    (run,) = json.loads(output(folders, "sarif"))["runs"]
    assert run["results"][0]["message"]["text"].endswith(
        "(NOT CHECKED in current scan: trivy: not requested; "
        "hadolint: unaccepted exit code)"
    )


@pytest.fixture(scope="module")
def sarif_schema():
    schema = json.loads(
        (FIXTURES / "schemas" / "sarif-2.1.0.json").read_text(encoding="utf-8")
    )
    return jsonschema.validators.validator_for(schema)(schema)


@pytest.mark.parametrize(
    "golden", sorted(p.name for p in GOLDEN.iterdir() if p.is_dir())
)
@pytest.mark.parametrize("second", ["ran", "failed"])
def test_sarif_of_every_scanner_is_valid(scans, golden, second, sarif_schema):
    """A package, an image or a URL has no line: the adapters say 0 and the
    database null, and one such region made the whole document invalid."""
    every = golden_findings(golden)
    without = [f for f in every if not f["location"].get("startLine")]
    found = {f["id"]: f for f in every[:4] + without[:4]}.values()
    tool = every[0]["tool"]["name"]
    was, now = [], []
    for f in found:
        f["target"] = {"type": "repo", "name": "app"}
        other = "LOW" if f["severity"] != "LOW" else "HIGH"
        was += [f, f | {"id": f"{f['id']}-modified"}]
        now += [
            f | {"id": f"{f['id']}-new"},
            f | {"id": f"{f['id']}-modified", "severity": other},
        ]
    scans.add(was, {"app": [ran(tool)]})
    row = ran(tool) if second == "ran" else failed(tool, Reason.TIMED_OUT)
    scans.add(now, {"app": [row]})

    document = json.loads(output(scans, "sarif"))

    assert [e.message for e in sarif_schema.iter_errors(document)] == []
    gone = "absent" if second == "ran" else "unchanged"
    results = document["runs"][0]["results"]
    for state in ("new", "updated", gone):
        states = [r["baselineState"] for r in results]
        assert states.count(state) == len(found), state
    for result in results:
        region = result["locations"][0]["physicalLocation"].get("region", {})
        assert region.get("startLine", 1) >= 1


def html_data(text: str) -> dict:
    start = text.index("window.DIFF_DATA = ") + len("window.DIFF_DATA = ")
    return json.JSONDecoder().raw_decode(text[start:])[0]


def test_html_has_a_card_and_a_section(folders):
    text = output(the_issues_scans(folders), "html")
    data = html_data(text)
    assert [f["id"] for f in data["unchecked"]] == ["h1", "h2", "h3"]
    assert data["unchecked"][0]["not_checked"] == [SECOND_SCANS["failed"][1]]
    assert data["resolved"] == []
    assert data["statistics"]["total_unchecked"] == 3
    assert '<div class="summary-card unchecked">' in text
    assert '<div id="unchecked-findings" class="findings-section">' in text
    assert "renderUncheckedFindings(data.unchecked);" in text


def test_html_counts_them_when_it_decides_what_goes_inline(folders):
    many = [finding(f"n{i}", "hadolint") for i in range(1001)]
    folders.add(many, {"app": [ran("hadolint")]})
    folders.add([], {"app": [FAILED]})
    text = output(folders, "html")
    assert "window.DIFF_DATA = {" not in text
    beside = json.loads((folders.tmp_path / "diff-data.json").read_text("utf-8"))
    assert len(beside["unchecked"]) == 1001


# --- the filters -----------------------------------------------------------------


def no_change(document: dict) -> bool:
    """A finding nobody looked for moves neither, after a filter as before."""
    stats = document["statistics"]
    return (stats["net_change"], stats["trend"]) == (0, "stable")


def test_the_tool_filter_finds_a_scanner_that_only_has_unchecked_findings(
    scans, capsys
):
    the_issues_scans(scans)
    capsys.readouterr()
    assert scans.diff("--format", "json", "--tool", "hadolint") == 0
    printed = capsys.readouterr()
    assert "no findings from" not in printed.err
    document = json.loads(printed.out)
    assert counts(document) == (0, 0, 3, 0)
    assert document["statistics"]["unchecked_by_severity"]["HIGH"] == 1
    assert sorted(f["id"] for f in document["unchecked_findings"]) == ["h1", "h2", "h3"]
    assert no_change(document)


def test_the_tool_filter_leaves_another_scanners_out(scans, capsys):
    document = the_issues_scans(scans).json(capsys, "--tool", "shellcheck")
    assert counts(document) == (0, 0, 0, 1)
    assert document["unchecked_findings"] == []
    assert no_change(document)


def test_the_severity_filter(scans, capsys):
    document = the_issues_scans(scans).json(capsys, "--severity", "HIGH")
    assert counts(document) == (0, 0, 1, 0)
    assert [f["id"] for f in document["unchecked_findings"]] == ["h1"]
    assert no_change(document)
    by_severity = document["statistics"]["unchecked_by_severity"]
    assert by_severity == dict.fromkeys(VALID_SEVERITIES, 0) | {"HIGH": 1}


@pytest.mark.parametrize("category", ["new", "resolved", "modified"])
def test_only_drops_them_as_it_drops_the_other_categories(folders, category, capsys):
    folders.add([*HADOLINT, finding("gone", "shellcheck")], {"app": BOTH_RAN})
    folders.add([finding("came", "shellcheck")], {"app": [FAILED, ran("shellcheck")]})
    document = folders.json(capsys, "--only", category)
    expected = {"new": (1, 0, 0, 0), "resolved": (0, 1, 0, 0), "modified": (0,) * 4}
    assert counts(document) == expected[category]
    assert document["unchecked_findings"] == []
    net = {"new": 1, "resolved": -1, "modified": 0}[category]
    trend = {1: "worsening", -1: "improving", 0: "stable"}[net]
    assert document["statistics"]["net_change"] == net
    assert document["statistics"]["trend"] == trend
    listed = document["new_findings"] + document["resolved_findings"]
    ids = {"new": ["came"], "resolved": ["gone"], "modified": []}
    assert [f["id"] for f in listed] == ids[category]
    assert not any(document["statistics"]["unchecked_by_severity"].values())
