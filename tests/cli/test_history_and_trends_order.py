"""The worst findings come first, and a range of trends is what its name says (#2037).

A list of ten findings began with MEDIUM and left the CRITICAL ones out, because a
severity is stored as text and was sorted as text. "Last 30 days" in the wizard was the
last 30 scans, and "All time" the last 30 days. Scans of one second had no order.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

import pytest

from scripts.cli.trend_commands import _context_window
from scripts.cli.wizard_flows.trend_flow import (
    _export_trends_interactive,
    explore_trends_interactive,
)
from scripts.core import history_db, trend_analyzer
from scripts.core.history_integrity import recover_database
from scripts.core.scan_timings import Reason
from scripts.core.trend_analyzer import TrendAnalyzer
from tests.scan_records import Scans, failed, finding, ran, skipped

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
RAN = {"app": [ran("hadolint"), ran("shellcheck")]}


@pytest.fixture
def scans(tmp_path) -> Scans:
    return Scans(tmp_path, "history")


def change(db: Path, *statements) -> None:
    """Each is an SQL statement, or one with its values."""
    with closing(sqlite3.connect(db)) as conn, conn:
        for statement in statements:
            sql, *values = [statement] if isinstance(statement, str) else statement
            conn.execute(sql, values)


def set_times(scans: Scans, *times: int) -> None:
    """The time of each scan, in the order in which they were stored."""
    sql = "UPDATE scans SET timestamp = ?, timestamp_iso = ? WHERE id = ?"
    pairs = zip(times, scans.sources, strict=True)
    rows = [
        (sql, t, datetime.fromtimestamp(t, tz=UTC).isoformat(), s) for t, s in pairs
    ]
    change(scans.database, *rows)


def said(scans: Scans, capsys, *argv: str) -> str:
    capsys.readouterr()
    code = scans.jmo(*argv, "--history-db", str(scans.database))
    printed = capsys.readouterr()
    assert code == 0, printed.err
    return printed.out


# --- the lists of ten -----------------------------------------------------------------


def at(path: str) -> dict:
    return {"location": {"path": path, "startLine": 1}}


THIRTEEN = [
    *(finding(f"m{i:02}", "hadolint", "MEDIUM", **at(f"a/{i:02}")) for i in range(11)),
    finding("high", "hadolint", "HIGH", **at("y")),
    finding("critical", "hadolint", "CRITICAL", **at("z")),
]


@pytest.mark.parametrize(
    "command",
    ["history diff 0 1", "trends compare 0 1 --verbose", "history show 1 --findings"],
)
def test_a_list_begins_with_the_worst_findings(scans, tmp_path, command):
    scans.add([], RAN)
    scans.add(THIRTEEN, RAN)
    argv = [scans.sources[int(x)] if x.isdigit() else x for x in command.split()]
    home = str(tmp_path / "home")
    done = subprocess.run(
        [sys.executable, "-m", "scripts.cli.jmo", *argv]
        + ["--history-db", str(scans.database)],
        env=os.environ
        | {"HOME": home, "USERPROFILE": home, "PYTHONIOENCODING": "utf-8"},
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    listed = [i for i, line in enumerate(lines) if "RULE-" in line]
    severities = [re.findall("|".join(SEVERITIES), lines[i])[0] for i in listed]
    assert severities == ["CRITICAL", "HIGH"] + ["MEDIUM"] * 8
    assert lines[listed[-1] + 1] == "  ... and 3 more"


@pytest.mark.parametrize("sizes", [(13, 12, 11), (10, 10, 10)])
def test_each_list_of_trends_compare_says_how_many_it_leaves_out(scans, capsys, sizes):
    new, resolved, unchecked = (
        [finding(f"{tool}-{i}", tool) for i in range(size)]
        for tool, size in zip(("trivy", "shellcheck", "hadolint"), sizes, strict=True)
    )
    scans.add(resolved + unchecked, RAN)
    rows = [ran("trivy"), ran("shellcheck"), failed("hadolint", Reason.TIMED_OUT)]
    scans.add(new, {"app": rows})
    text = said(scans, capsys, "trends", "compare", *scans.sources, "--verbose")
    parts = text.split(" Findings (top 10):\n")[1:]
    # Below the heading is a rule, and under a finding not checked its reason.
    lists = [part.split("\n\n")[0].splitlines()[1:] for part in parts]
    assert [sum("RULE-" in line for line in lines) for lines in lists] == [10] * 3
    ends = [[f"  ... and {n - 10} more"] if n > 10 else [] for n in sizes]
    assert [lists[0][10:], lists[1][10:], lists[2][20:]] == ends


# --- one order for every query ----------------------------------------------------------


@pytest.mark.parametrize(
    "then,more", [("DROP INDEX idx_findings_scan_id", 0), ("ANALYZE", 1000)]
)
def test_findings_that_tie_keep_their_order(scans, then, more):
    """Whatever index SQLite takes. `ANALYZE` changes that in a large scan alone."""
    rest = [finding(f"n{i}", "hadolint", SEVERITIES[i % 5]) for i in range(more)]
    scans.add([*(finding(x, "hadolint", "HIGH") for x in "cadb"), *rest], RAN)

    def order() -> str:
        with closing(history_db.get_connection(scans.database)) as conn:
            rows = history_db.get_findings_for_scan(conn, scans.sources[0])
        return "".join(r["fingerprint"] for r in rows if r["fingerprint"] in "abcd")

    before = order()
    change(scans.database, then)
    assert (before, order()) == ("abcd", "abcd")


BY_PATH = ["path", "fingerprint"]
BY_LINE = ["path", "start_line", "fingerprint", "scan_id"]
STORED = [
    # A severity that the table refuses, an identity, a path and a line.
    *(("ODD", "f", "a", 1), ("INFO", "k", "a", 1), ("HIGH", "e", "b", 1)),
    *(("HIGH", "d", "a", 2), ("HIGH", "c", "a", 2), ("HIGH", "b", "a", 3)),
    *(("HIGH", "g", "a", 1), ("LOW", "h", "a", 1), ("MEDIUM", "i", "a", 1)),
    ("CRITICAL", "j", "z", 9),
]
IDS = [row[1] for row in STORED]
QUERIES = {
    "a scan": (lambda c: history_db.get_findings_for_scan(c, "2"), 10, BY_PATH),
    "one severity": (
        lambda c: history_db.get_findings_for_scan(c, "2", "high"),
        5,
        BY_PATH,
    ),
    "by fingerprint": (
        lambda c: history_db.get_finding_details_batch(c, IDS),
        20,
        [*BY_PATH, "scan_id"],
    ),
    "recurring": (
        lambda c: history_db.get_recurring_findings(c, "main", 2),
        10,
        BY_PATH,
    ),
    "search": (lambda c: history_db.search_findings(c, ""), 20, BY_LINE),
    "search a branch": (
        lambda c: history_db.search_findings(c, "", {"branch": "main"}),
        20,
        BY_LINE,
    ),
    "counts": (
        lambda c: history_db.get_database_stats(c)["findings_by_severity"],
        6,
        [],
    ),
}


@pytest.mark.parametrize("name", QUERIES)
def test_every_query_gives_the_worst_first_and_an_unknown_severity_last(scans, name):
    ask, count, then_by = QUERIES[name]
    found = [
        finding(x, "hadolint", location={"path": path, "startLine": line})
        for _, x, path, line in STORED
    ]
    for scan in "21":  # the ids, so that they are not in the order of storing
        scans.add(found, RAN)
        change(
            scans.database,
            (
                "UPDATE scans SET id = ?, branch = 'main' WHERE id = ?",
                scan,
                scans.sources[-1],
            ),
            (
                "UPDATE findings SET scan_id = ? WHERE scan_id = ?",
                scan,
                scans.sources[-1],
            ),
        )
    named = "UPDATE findings SET severity = ? WHERE fingerprint = ?"
    change(
        scans.database,
        "PRAGMA ignore_check_constraints = ON",
        # With these SQLite groups by the ids from the last to the first.
        "DROP INDEX idx_scans_branch",
        "CREATE INDEX turned ON findings (fingerprint DESC)",
        *((named, severity, x) for severity, x, *_ in STORED),
    )
    with closing(history_db.get_connection(scans.database, read_only=True)) as conn:
        rows = ask(conn)

    def place(row: dict) -> tuple:
        return ([*SEVERITIES, "ODD"].index(row["severity"]), *(row[k] for k in then_by))

    assert len(rows) == count
    assert list(map(place, rows)) == sorted(map(place, rows))


# --- scans of one second ----------------------------------------------------------------


def vacuum(db: Path) -> None:
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("VACUUM")


@pytest.fixture(params=[None, recover_database, vacuum])
def instant(scans, request) -> Scans:
    """Three scans of one second, with 1, 2 and 4 HIGH findings. `h0` is in the first
    two. One stored before them is gone, so a copy gives them other rowids."""
    for ids in ("", "0", "01", "2345"):
        scans.add([finding(f"h{i}", "hadolint", "HIGH") for i in ids], RAN)
    gone = ("DELETE FROM scans WHERE id = ?", scans.sources.pop(0))
    change(scans.database, "PRAGMA foreign_keys = ON", gone)
    set_times(scans, *[int(time.time()) - 60] * 3)
    change(scans.database, "UPDATE scans SET branch = 'main'")
    if request.param:
        request.param(scans.database)
    return scans


def test_scans_of_one_second_are_in_the_order_they_were_stored_in(instant, capsys):
    def ids(*argv: str) -> list[str]:
        document = json.loads(said(instant, capsys, *argv))
        rows = document["scans"] if isinstance(document, dict) else document
        assert not any("rowid" in row for row in rows)
        return [row["id"] for row in rows]

    one, two, three = instant.sources
    assert ids("history", "list", "--json") == [three, two, one]
    assert ids("history", "list", "--json", "--limit", "1") == [three]
    analyze = ["trends", "analyze", "--format", "json"]
    assert ids(*analyze) == [one, two, three]
    assert ids(*analyze, "--last", "2") == [two, three]
    for pair in ([one, two], [two, one]):
        assert ids(*analyze, "--scan-ids", *pair) == [one, two]
    assert "rowid" not in said(instant, capsys, "history", "show", one, "--json")

    for argv in (["history", "trends", "--json"], analyze):
        report = json.loads(said(instant, capsys, *argv))
        assert report["improvement_metrics"]["total_change"] == 3

    with closing(history_db.get_connection(instant.database, read_only=True)) as conn:
        windows = [
            [s["id"] for s in _context_window(conn, scan, branch, 1)]
            for branch in (None, "main")
            for scan in (history_db.get_scan_by_id(conn, x) for x in instant.sources)
        ]
    assert windows == [[one, two], [one, two, three], [two, three]] * 2


def test_the_other_queries_of_scans_break_a_tie_the_same_way(instant, monkeypatch):
    one, two, three = instant.sources
    # Without it SQLite takes the index on the time, which gives a tie the other way.
    change(instant.database, "DROP INDEX idx_scans_branch")
    with closing(history_db.get_connection(instant.database)) as conn:
        (day,) = history_db.get_timeline_data(conn, "main")
        last = history_db.get_scan_by_id(conn, three)
        context = history_db.get_finding_context(conn, "h0")
        trend = history_db.get_compliance_trend(conn, "main", "owasp")
        conn.execute(history_db.CREATE_ATTESTATIONS_TABLE)
        monkeypatch.setattr(history_db, "get_connection", lambda: conn)
        missing = history_db.get_attestation_coverage()["missing_scan_ids"]
    assert day["total"] == last["total_findings"]  # of the last scan of the day
    assert [scan["scan_id"] for scan in context["history"]] == [two, one]
    fixed = [scan["resolved_in_scan"] for scan in context["remediation_history"]]
    assert fixed == [three]
    assert [point["scan_id"] for point in trend["data_points"]] == [one, two, three]
    assert missing == [three, two, one]


# --- ranges -------------------------------------------------------------------------------


@pytest.fixture
def aged(scans) -> Scans:
    """Scans 400, 40, 10 and 1 days old."""
    for _ in range(4):
        scans.add([finding("a", "hadolint")], RAN)
    now = int(time.time())
    set_times(scans, *(now - days * 86400 for days in (400, 40, 10, 1)))
    return scans


def add_a_busy_day(scans: Scans) -> None:
    """31 more scans, of today."""
    now = int(time.time())
    names = "(id, timestamp, timestamp_iso, tools, targets, jmo_version)"
    sql = f"INSERT INTO scans {names} VALUES (?, ?, ?, '[]', '[]', '2')"
    iso = datetime.fromtimestamp(now, tz=UTC).isoformat()
    change(scans.database, *((sql, f"today-{i}", now - 60 + i, iso) for i in range(31)))


@pytest.mark.parametrize("choice,count", [("1", 1), ("2", 2), ("3", 3), ("4", 4)])
@pytest.mark.parametrize("busy", [0, 31])
def test_the_export_takes_the_days_that_its_menu_names(
    aged, tmp_path, choice, count, busy
):
    if busy:
        add_a_busy_day(aged)
    with mock.patch("builtins.input", side_effect=["json", choice, ""]):
        _export_trends_interactive(aged.database, str(tmp_path / "out"))
    path = tmp_path / "out" / "summaries" / "trend_report.json"
    report = json.loads(path.read_text(encoding="utf-8"))
    listed = [scan["id"] for scan in report["scans"]]
    assert listed[: len(listed) - busy] == aged.sources[-count:]
    assert report["metadata"]["scan_count"] == count + busy


@pytest.mark.parametrize("busy", [0, 31])
def test_the_menus_first_entry_takes_30_days(aged, capsys, busy):
    if busy:
        add_a_busy_day(aged)
    with mock.patch("builtins.input", side_effect=["1", "", "7"]):
        explore_trends_interactive(aged.database)
    assert f"Scans analyzed: {2 + busy}\n" in capsys.readouterr().out


def test_all_time_is_asked_for_and_stands_alone(aged, monkeypatch, caplog):
    monkeypatch.setattr(trend_analyzer, "LARGE_RESULT_WARN_THRESHOLD", 1)
    change(
        aged.database,
        ("UPDATE scans SET branch = 'dev' WHERE id = ?", aged.sources[0]),
    )
    with TrendAnalyzer(aged.database) as analyzer:
        assert len(analyzer.analyze_trends()["scans"]) == 2
        assert len(analyzer.analyze_trends(all_time=True)["scans"]) == 4
        (old,) = analyzer.analyze_trends(branch="dev", all_time=True)["scans"]
        none, by_default = (
            analyzer.analyze_trends(branch="none", **flags)["metadata"]
            for flags in ({"all_time": True}, {})
        )
        others = {"days": (7, 0), "last_n": (7, 0), "scan_ids": (aged.sources, [])}
        for name, value in ((name, v) for name, both in others.items() for v in both):
            with pytest.raises(ValueError, match="all_time cannot be combined"):
                analyzer.analyze_trends(all_time=True, **{name: value})
    assert old["id"] == aged.sources[0]
    assert none["message"].endswith("(branch='none', all time)")
    assert by_default["message"].endswith("(branch='none', last 30 days)")
    assert none["filters"] == by_default["filters"]
    warned = [r.getMessage().split(";")[0] for r in caplog.records]
    assert warned == [
        "Analysing 2 scans over 30 days",
        "Analysing 4 scans over all time",
    ]


# --- one reason for two targets -------------------------------------------------------------


def test_a_reason_that_two_targets_share_stands_once(scans, tmp_path, capsys):
    """Its two entries stay in the JSON, where their `state` tells them apart."""
    found = [finding("a", "trivy"), finding("b", "trivy", target="other")]
    scans.add(found, {"app": [ran("trivy")], "other": [ran("trivy")]})
    rows = [
        skipped("trivy", Reason.NOT_INSTALLED),
        failed("trivy", Reason.NOT_INSTALLED),
    ]
    scans.add([], {"app": rows[:1], "other": rows[1:]})

    texts = [
        said(scans, capsys, "history", "diff", *scans.sources),
        said(scans, capsys, "trends", "compare", *scans.sources, "--verbose"),
    ]
    for name in ("md", "sarif"):
        path = tmp_path / f"diff.{name}"
        assert scans.diff("--format", name, "--output", str(path)) == 0
        texts.append(path.read_text(encoding="utf-8"))
    # Markdown names it once for both findings.
    assert [text.count("trivy: not installed") for text in texts] == [2, 2, 1, 2]

    diff = json.loads(said(scans, capsys, "history", "diff", *scans.sources, "--json"))
    states = [[n["state"] for n in f["not_checked"]] for f in diff["unchecked"]]
    assert list(map(sorted, states)) == [["failed", "skipped"]] * 2
