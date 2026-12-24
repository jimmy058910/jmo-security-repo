"""`jmo history diff` and `jmo trends` leave an unchecked finding open (#1979).

The second half of the issue. A scanner that failed, was not installed or was
not asked for in the later scan had everything it once found counted as
resolved: by `jmo history diff` and `jmo trends compare`, and by the trends as an
improvement. These tests run the commands as a user types them, on scans stored
with the rows a scan stores, and read what they print and write.

The comparison is one: `DiffEngine.compare_stored_scans`. What it decides is
tested in `test_diff_not_checked.py`; here, that every command shows it.
"""

from __future__ import annotations

import csv
import json
import logging
import os
import re
import sqlite3
import subprocess
import sys
import traceback
from contextlib import closing
from pathlib import Path
from unittest import mock

import pytest

import scripts.cli.history_commands as history_commands
import scripts.cli.trend_commands as trend_commands
import scripts.core.history_db as history_db
from scripts.cli.diff_commands import VALID_SEVERITIES as SEVERITIES
from scripts.cli.wizard_flows.trend_flow import _export_trends_interactive
from scripts.core.diff_engine import DiffEngine
from scripts.core.history_db import (
    compute_diff,
    encrypt_raw_finding,
    get_connection,
    get_findings_for_scan,
    get_scan_diff_for_ai,
)
from scripts.core.scan_record import NO_FIRST_RECORD
from scripts.core.scan_record import NO_RECORD as NO_SECOND_RECORD
from scripts.core.scan_timings import Reason
from scripts.core.trend_analyzer import TrendAnalyzer, format_trend_summary
from tests.scan_records import (
    BOTH_RAN,
    DETAIL,
    FAILED,
    HADOLINT,
    SECOND_SCANS,
    SHELLCHECK,
    Scans,
    failed,
    finding,
    forget_tool_runs,
    ran,
    skipped,
    write_scan,
)

NO_DOCKERFILE = [skipped("hadolint", Reason.NO_DOCKERFILES), ran("shellcheck")]
CHANGES = [f"{severity.lower()}_change" for severity in SEVERITIES]


@pytest.fixture
def history(tmp_path):
    return Scans(tmp_path, "history")


@pytest.fixture
def four(history):
    """The issue's four scans, in the order it made them."""
    history.add(HADOLINT + SHELLCHECK, {"app": BOTH_RAN})
    for rows, _reason in SECOND_SCANS.values():
        history.add(SHELLCHECK, {"app": rows})
    return history


def two(history, first, last, last_rows, first_rows=BOTH_RAN) -> Scans:
    history.add(first, {"app": first_rows})
    history.add(last, {"app": last_rows})
    return history


def said(scans: Scans, capsys, *argv: str) -> str:
    """What a command prints on stdout; it ends with 0 and no traceback."""
    capsys.readouterr()
    code = scans.jmo(*argv, "--history-db", str(scans.database))
    printed = capsys.readouterr()
    assert code == 0, printed.err
    assert "Traceback" not in printed.out + printed.err
    return printed.out


def history_diff(scans: Scans, capsys, first=0, second=1) -> dict:
    pair = scans.sources[first], scans.sources[second]
    return json.loads(said(scans, capsys, "history", "diff", *pair, "--json"))


def sizes(diff: dict) -> tuple:
    kinds = ("new", "resolved", "unchecked", "unchanged")
    return tuple(len(diff[k]) if k in diff else None for k in kinds)


def analysis(scans: Scans, capsys) -> dict:
    return json.loads(said(scans, capsys, "trends", "analyze", "--format", "json"))


def metrics(scans: Scans, capsys) -> dict:
    return analysis(scans, capsys)["improvement_metrics"]


def history_trends(scans: Scans, capsys) -> dict:
    document = json.loads(said(scans, capsys, "history", "trends", "--json"))
    return document["improvement_metrics"]


def trend_and_change(scans: Scans, capsys) -> list[tuple]:
    """What the two commands that follow a window say of it."""
    both = metrics(scans, capsys), history_trends(scans, capsys)
    return [(found["trend"], found["total_change"]) for found in both]


def section(text: str, heading: str) -> str:
    """One part of the terminal report, without its heading."""
    rest = text[text.index(heading) :].split("\n", 2)[2]
    return rest.split("━━")[0]


def after(text: str, label: str) -> str:
    """What the one line that begins with a label says after it."""
    lines = [line.strip(" ✅⚠️❔➕➡🔧\t") for line in text.splitlines()]
    values = [x[len(label) :].strip() for x in lines if x.startswith(label)]
    assert len(values) == 1, f"{len(values)} lines begin with {label!r}:\n{text}"
    return values[0]


# --- jmo history diff and jmo trends compare ---------------------------------------


@pytest.mark.parametrize("number,second", list(enumerate(SECOND_SCANS, start=1)))
def test_history_diff_lists_them_apart(four, number, second, capsys):
    reason = SECOND_SCANS[second][1]
    diff = history_diff(four, capsys, 0, number)
    assert sizes(diff) == (0, 0, 3, 1)
    assert {f["fingerprint"]: f["not_checked"] for f in diff["unchecked"]} == {
        "h1": [reason],
        "h2": [reason],
        "h3": [reason],
    }

    pair = four.sources[0], four.sources[number]
    text = said(four, capsys, "history", "diff", *pair)
    labels = ["New findings:", "Resolved findings:", "Not checked:"]
    assert [after(text, label) for label in labels] == ["0", "0", "3"]
    assert after(text, "Unchanged findings:") == "1"
    order = [text.index(x) for x in (*labels, "Unchanged findings:")]
    assert order == sorted(order)
    listed = text[text.index("Not Checked (top 10):") :]
    for f in HADOLINT:
        line = f"  - {f['severity']:8s} {f['ruleId']:30s} Dockerfile"
        assert f"{line}\n      hadolint: {reason['reason']}\n" in listed
    assert "not looked for again in the second scan" in listed
    assert "not counted as resolved" in listed


@pytest.mark.parametrize("number,second", list(enumerate(SECOND_SCANS, start=1)))
def test_trends_compare_counts_them_apart(four, number, second, capsys):
    pair = four.sources[0], four.sources[number]
    text = said(four, capsys, "trends", "compare", *pair, "--verbose")
    summary = text[text.index("Change Summary:") :]
    labels = ["New findings:", "Resolved:", "Not checked:", "Unchanged:"]
    assert [after(summary, label) for label in labels] == ["0", "0", "3", "1"]
    order = [summary.index(label) for label in labels]
    assert order == sorted(order)

    table = text[: text.index("Change Summary:")]
    # The table is each scan's own counts, and says what that hides.
    assert re.search(r"HIGH +1 +0 +-1 ", table)
    assert re.search(r"TOTAL +4 +1 +-3\n", table)
    assert "3 finding(s) of scan 1 were not checked in scan 2" in table
    assert "the Change column counts them as gone" in table

    listed = text[text.index("Not Checked Findings (top 10):") :]
    for f in HADOLINT:
        assert f"{f['severity']:8s} {f['ruleId']:30s} Dockerfile\n" in listed
    assert listed.count(f"hadolint: {SECOND_SCANS[second][1]['reason']}\n") == 3


def test_only_verbose_lists_the_findings(history, capsys):
    fixed, new = finding("fixed", "shellcheck"), finding("new", "shellcheck")
    two(history, [*HADOLINT, fixed], [new], [FAILED, ran("shellcheck")])
    pair = history.sources
    lists = ["New", "Resolved", "Not Checked"]
    text = said(history, capsys, "trends", "compare", *pair, "--verbose")
    assert [f"{x} Findings (top 10):" in text for x in lists] == [True] * 3
    text = said(history, capsys, "trends", "compare", *pair)
    assert "top 10" not in text and "RULE-" not in text


def test_deleting_the_dockerfile_still_resolves(four, capsys):
    """The control: it says the same before this change and after it."""
    four.add(SHELLCHECK, {"app": NO_DOCKERFILE})
    diff = history_diff(four, capsys, 0, 4)
    assert len(diff["resolved"]) == 3 and not diff.get("unchecked")
    found = metrics(four, capsys)
    assert (found["resolved"], found["net_change"]) == (3, -3)
    assert (found["high_change"], found.get("unchecked", 0)) == (-1, 0)
    assert found["trend"] == "improving"


def test_the_count_is_there_when_it_is_zero(history, capsys):
    two(history, HADOLINT, [], NO_DOCKERFILE)
    diff = said(history, capsys, "history", "diff", *history.sources)
    assert after(diff, "Not checked:") == "0"
    assert "Not Checked" not in diff
    assert "looked for again" not in diff
    compared = said(history, capsys, "trends", "compare", *history.sources, "--verbose")
    assert after(compared, "Not checked:") == "0"
    assert "Not Checked" not in compared
    assert "counts them as gone" not in compared
    report = said(history, capsys, "trends", "analyze")
    assert after(report, "Not checked:") == "0"
    assert "still open" not in report
    assert "not checked in the last" not in report
    assert after(said(history, capsys, "history", "trends"), "Not checked:") == "0"


def test_a_long_list_is_cut_at_ten(history, capsys):
    many = [finding(f"m{i:02}", "hadolint") for i in range(12)]
    two(history, many, [], [FAILED, ran("shellcheck")])
    text = said(history, capsys, "history", "diff", *history.sources)
    assert after(text, "Not checked:") == "12"
    assert text.count("hadolint: unaccepted exit code") == 10
    assert "  ... and 2 more\n" in text
    pair = history.sources
    text = said(history, capsys, "trends", "compare", *pair, "--verbose")
    assert text.count("hadolint: unaccepted exit code") == 10
    assert "  ... and 2 more\n" in text


def test_the_lists_come_after_the_resolved_ones(history, capsys):
    fixed = finding("fixed", "shellcheck")
    two(history, [*HADOLINT, fixed], [], [FAILED, ran("shellcheck")])
    text = said(history, capsys, "history", "diff", *history.sources)
    resolved, unchecked = text.split("Not Checked (top 10):")
    assert "RULE-fixed" in resolved and "RULE-h1" not in resolved
    assert "RULE-h1" in unchecked and "RULE-fixed" not in unchecked
    pair = history.sources
    text = said(history, capsys, "trends", "compare", *pair, "--verbose")
    resolved, unchecked = text.split("Not Checked Findings (top 10):")
    assert "RULE-fixed" in resolved and "RULE-h1" not in resolved
    assert "RULE-h1" in unchecked and "RULE-fixed" not in unchecked


def test_no_output_holds_a_rows_detail(four, tmp_path, capsys):
    pair = four.sources[:2]
    files = [tmp_path / name for name in ("a.json", "a.html", "a.prom", "a.csv")]
    flags = ["--export-json", "--export-html", "--export-prometheus", "--export-csv"]
    exports = [str(x) for both in zip(flags, files, strict=True) for x in both]
    shown = [
        said(four, capsys, "history", "diff", *pair),
        said(four, capsys, "history", "diff", *pair, "--json"),
        said(four, capsys, "trends", "compare", *pair, "--verbose"),
        said(four, capsys, "trends", "analyze", "--scan-ids", *pair, *exports),
        *(path.read_text(encoding="utf-8") for path in files),
    ]
    assert all("unaccepted exit code" in text for text in shown[:5])
    for text in shown:
        assert "something of its own" not in text
        assert DETAIL.split(":")[0] not in text


# --- one classification for every command ------------------------------------------

MERGED_ROWS = [ran("trivy"), ran("hadolint")]
TRIVY_FAILED = [failed("trivy", Reason.TIMED_OUT), ran("hadolint")]


def _issue(second):
    return lambda s: two(s, HADOLINT + SHELLCHECK, SHELLCHECK, SECOND_SCANS[second][0])


def _no_dockerfile(s):
    two(s, HADOLINT + SHELLCHECK, SHELLCHECK, NO_DOCKERFILE)


def _without_rows(which):
    def build(s):
        two(s, HADOLINT + SHELLCHECK, SHELLCHECK, BOTH_RAN)
        forget_tool_runs(s, which)

    return build


def _two_targets(s):
    both = [finding("a1", "hadolint"), finding("b1", "hadolint", target="other")]
    s.add(both, {"app": [ran("hadolint")], "other": [ran("hadolint")]})
    s.add([], {"app": [ran("hadolint")], "other": [FAILED]})


def _merged_other_failed(s):
    """The lead reports the finding alone, under its own id."""
    rows = [ran("trivy"), FAILED]
    first, last = finding("cluster-m1", "trivy"), finding("m1", "trivy")
    two(s, [first], [last], rows, first_rows=MERGED_ROWS)


def _merged_lead_failed(s):
    """The database does not keep the other scanner's id."""
    first, last = finding("cluster-m1", "trivy"), finding("o1", "hadolint")
    two(s, [first], [last], TRIVY_FAILED, first_rows=MERGED_ROWS)


def _modified(s):
    was, now = finding("h1", "hadolint", "LOW"), finding("h1", "hadolint", "HIGH")
    two(s, [was], [now], BOTH_RAN)


# What each pair of scans is: new, resolved, not checked, unchanged.
PAIRS = {
    **{second: (_issue(second), (0, 0, 3, 1)) for second in SECOND_SCANS},
    "no-dockerfile": (_no_dockerfile, (0, 3, 0, 1)),
    "second-without-rows": (_without_rows(1), (0, 0, 3, 1)),
    "first-without-rows": (_without_rows(0), (0, 0, 3, 1)),
    "two-targets": (_two_targets, (0, 0, 2, 0)),
    "merged-other-failed": (_merged_other_failed, (0, 0, 0, 1)),
    "merged-lead-failed": (_merged_lead_failed, (1, 0, 1, 0)),
    "modified": (_modified, (0, 0, 0, 1)),
}


@pytest.mark.parametrize("pair", PAIRS)
def test_history_diff_agrees_with_jmo_diff(history, pair, capsys):
    build, expected = PAIRS[pair]
    build(history)
    of_history = history_diff(history, capsys)
    of_diff = history.json(capsys)

    assert sizes(of_history) == expected
    for kind in ("new", "resolved"):
        ids = [f["id"] for f in of_diff[f"{kind}_findings"]]
        assert [f["fingerprint"] for f in of_history[kind]] == ids
    assert [(f["fingerprint"], f["not_checked"]) for f in of_history["unchecked"]] == [
        (f["id"], f["not_checked"]) for f in of_diff["unchecked_findings"]
    ]
    stats = of_diff["statistics"]
    both = stats["total_unchanged"] + stats["total_modified"]
    assert len(of_history["unchanged"]) == both
    assert stats["total_modified"] == (1 if pair == "modified" else 0)


def test_a_severity_that_changed_moves_both_counts(history, capsys):
    """The finding matches, so nothing is new and nothing is resolved."""
    _modified(history)
    found = metrics(history, capsys)
    changes = {key: found[key] for key in CHANGES if found[key]}
    assert changes == {"high_change": 1, "low_change": -1}
    assert (found["total_change"], found["introduced"], found["resolved"]) == (0, 0, 0)
    assert history_trends(history, capsys)["high_change"] == 1


@pytest.mark.parametrize("pair", PAIRS)
def test_the_trends_count_what_history_diff_lists(history, pair, capsys):
    build, (new, resolved, unchecked, _unchanged) = PAIRS[pair]
    build(history)
    found = metrics(history, capsys)
    assert found["introduced"] == new
    assert found["resolved"] == resolved
    assert found.get("unchecked") == unchecked
    in_history = history_trends(history, capsys)
    assert in_history.get("unchecked") == unchecked
    # Only a missing record keeps one of these pairs from being compared.
    unrecorded = pair.endswith("without-rows")
    assert ("message" in found, "message" in in_history) == (unrecorded, unrecorded)


def test_compute_diff_gives_the_stored_rows_in_their_order(history):
    """Not the order of a set, and `unchanged` holds the second scan's row."""
    gone = [finding(f"g{i:02}", "hadolint") for i in range(12)]
    kept = [finding(f"k{i:02}", "shellcheck", "LOW") for i in range(12)]
    came = [finding(f"n{i:02}", "shellcheck") for i in range(12)]
    left = [finding(f"r{i:02}", "shellcheck") for i in range(12)]
    changed = [f | {"severity": "HIGH"} for f in kept]
    two(history, gone + kept + left, came + changed, [FAILED, ran("shellcheck")])
    with closing(get_connection(history.database, read_only=True)) as conn:
        first, second = (get_findings_for_scan(conn, x) for x in history.sources)
        diff = compute_diff(conn, *history.sources)

    def stored(rows, letter):
        return [row for row in rows if row["fingerprint"][0] == letter]

    assert diff["new"] == stored(second, "n")
    assert diff["resolved"] == stored(first, "r")
    assert diff["unchanged"] == stored(second, "k")
    assert {f["severity"] for f in diff["unchanged"]} == {"HIGH"}
    reason = SECOND_SCANS["failed"][1]
    wanted = [row | {"not_checked": [reason]} for row in stored(first, "g")]
    assert diff.get("unchecked") == wanted


def test_the_diff_for_an_assistant_lists_them_apart(four):
    with closing(get_connection(four.database, read_only=True)) as conn:
        diff = get_scan_diff_for_ai(conn, *four.sources[:2])
    assert diff["resolved_findings"] == []
    assert diff["new_findings"] == []
    keys = ("fingerprint", "rule_id", "path", "start_line", "severity")
    wanted = [
        {
            **dict(zip(keys, (f["id"], f["ruleId"], "Dockerfile", 1), strict=False)),
            "severity": f["severity"],
            "not_checked": [SECOND_SCANS["failed"][1]],
        }
        for f in HADOLINT
    ]
    listed = sorted(diff["unchecked_findings"], key=lambda f: f["fingerprint"])
    assert listed == wanted


def test_the_diff_for_an_assistant_needs_no_column_for_the_line(history):
    """An older table can be without it, and the three lists say None then."""
    two(history, SIX, [], [FAILED, ran("shellcheck")])
    _damage("ALTER TABLE findings RENAME COLUMN start_line TO was")(history)
    with closing(get_connection(history.database, read_only=True)) as conn:
        found = get_scan_diff_for_ai(conn, *history.sources)["unchecked_findings"]
    assert {f["fingerprint"] for f in found} == {f["id"] for f in SIX}
    assert [f["start_line"] for f in found] == [None] * 6
    assert all(f["path"] and f["not_checked"] for f in found)


def test_jmo_diff_still_names_the_scans_as_they_were_typed(four, capsys):
    """The control for the split of the engine: a short id stays short."""
    short = [scan_id[:13] for scan_id in four.sources[:2]]
    flags = ["--scan", short[0], "--scan", short[1], "--format", "json"]
    meta = json.loads(said(four, capsys, "diff", *flags))["meta"]
    assert [meta[side]["path"] for side in ("baseline", "current")] == short
    assert [meta[side]["total_findings"] for side in ("baseline", "current")] == [4, 1]


def test_jmo_diff_logs_what_it_logged(four, caplog):
    """The control for the same split: every record of the engine, in order."""
    first, second = four.sources[:2]
    with caplog.at_level(logging.DEBUG, logger="scripts.core.diff_engine"):
        DiffEngine().compare_scans(first, second, db_path=four.database)
    engine = [r for r in caplog.records if r.name == "scripts.core.diff_engine"]
    assert [(r.levelname, r.getMessage()) for r in engine] == [
        ("INFO", f"Loading baseline scan {first} from database"),
        ("DEBUG", f"Loaded 4 findings for scan {first}"),
        ("INFO", f"Loading current scan {second} from database"),
        ("DEBUG", f"Loaded 1 findings for scan {second}"),
        ("INFO", "Loaded 4 baseline, 1 current findings"),
        ("INFO", "Building fingerprint indexes"),
        ("INFO", "Classification: 0 new, 0 resolved, 3 not checked, 1 unchanged"),
        ("INFO", "Detecting modifications"),
        ("INFO", "Found 0 modified findings"),
    ]


@pytest.mark.parametrize("which", ["first", "second"])
def test_jmo_diff_fails_where_it_failed(four, which, caplog):
    """The control for the order: a payload that cannot be rebuilt ends the
    comparison before it is called loaded, and before the tool rows are read."""
    first, second = four.sources[:2]
    damaged = first if which == "first" else second
    _damage("UPDATE findings SET raw_finding = ? WHERE scan_id = ?", TOO_DEEP, damaged)(
        four
    )
    _damage_a_row(four)
    with caplog.at_level(logging.DEBUG, logger="scripts.core.diff_engine"):
        with pytest.raises(RecursionError):
            DiffEngine().compare_scans(first, second, db_path=four.database)
    engine = [r for r in caplog.records if r.name == "scripts.core.diff_engine"]
    messages = [f"Loading baseline scan {first} from database"]
    if which == "second":
        messages.append(f"Loaded 4 findings for scan {first}")
        messages.append(f"Loading current scan {second} from database")
    assert [r.getMessage() for r in engine] == messages


# --- jmo trends analyze -------------------------------------------------------------


def test_the_issues_window_is_stable(four, capsys):
    found = metrics(four, capsys)
    assert (found["resolved"], found["introduced"]) == (0, 0)
    assert (found["net_change"], found["total_change"]) == (0, 0)
    assert [found[change] for change in CHANGES] == [0, 0, 0, 0, 0]
    assert (found["trend"], found["percentage_change"]) == ("stable", 0.0)
    assert found["unchecked"] == 3
    wanted = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 1, "LOW": 1, "INFO": 0}
    assert found["unchecked_by_severity"] == wanted
    assert found["unchecked_reasons"] == [
        {"tool": "hadolint", "reason": "not requested", "findings": 3}
    ]
    assert "message" not in found
    assert found.get("scan_count") == 4


def test_the_report_says_so(four, capsys):
    text = said(four, capsys, "trends", "analyze")
    improvement = section(text, "IMPROVEMENT METRICS")
    assert after(improvement, "Net Change:") == "+0 findings (+0.0%) - STABLE"
    assert after(improvement, "Resolved:") == "0"
    assert after(improvement, "Not checked:") == "3"
    assert improvement.index("Introduced:") < improvement.index("Not checked:")
    assert after(improvement, "hadolint:") == "not requested (3)"
    assert "counted as still open" in improvement
    assert "IMPROVED" not in improvement

    insights = section(text, "INSIGHTS")
    first, second = insights.strip().splitlines()[:2]
    assert first.endswith("STABLE: +0 findings change")
    expected = "3 finding(s) of the first scan not checked in the last: hadolint"
    assert second.endswith(expected)
    assert "IMPROVING" not in insights
    assert expected in said(four, capsys, "trends", "insights")


def test_one_fixed_one_new_and_three_not_checked(history, capsys):
    fixed, new = finding("fixed", "shellcheck", "HIGH"), finding("new", "shellcheck")
    first, last = [*HADOLINT, *SHELLCHECK, fixed], [*SHELLCHECK, new]
    found = metrics(two(history, first, last, [FAILED, ran("shellcheck")]), capsys)
    counts = [found.get(k) for k in ("resolved", "introduced", "unchecked")]
    assert counts == [1, 1, 3]
    # Five findings became two; the three nobody looked for are still open.
    assert (found["total_change"], found["net_change"]) == (0, 0)
    assert [found[change] for change in CHANGES] == [0, -1, 1, 0, 0]
    assert (found["percentage_change"], found["trend"]) == (0.0, "stable")


def test_the_percentage_counts_them_too(history, capsys):
    fixed = finding("fixed", "shellcheck")
    two(history, [*HADOLINT, fixed], [], [FAILED, ran("shellcheck")])
    found = metrics(history, capsys)
    assert (found["net_change"], found["percentage_change"]) == (-1, -25.0)


def test_the_percentage_is_not_rounded_to_a_whole_one(history, capsys):
    two(history, HADOLINT, HADOLINT[:2], BOTH_RAN)
    found = metrics(history, capsys)
    assert (found["net_change"], found["percentage_change"]) == (-1, -33.33)
    text = said(history, capsys, "trends", "analyze")
    assert "(-33.3%)" in after(section(text, "IMPROVEMENT METRICS"), "Net Change:")


def test_a_first_scan_without_findings_has_no_percentage(history, capsys):
    """As docs/TRENDS_GUIDE.md says of the insight."""
    two(history, [], HADOLINT, BOTH_RAN)
    found = metrics(history, capsys)
    assert (found["net_change"], found["percentage_change"]) == (3, 0.0)
    text = said(history, capsys, "trends", "insights")
    assert "3 more findings (0.0% increase)" in text


def test_an_info_finding_moves_its_own_count(history, capsys):
    """Every scanner ran, so nothing is adjusted."""
    info = [finding(f"i{n}", "hadolint", "INFO") for n in range(3)]
    two(history, info[:1], info[1:], BOTH_RAN)
    found = metrics(history, capsys)
    assert (found["introduced"], found["resolved"], found["info_change"]) == (2, 1, 1)
    history.add([], {"app": BOTH_RAN})
    found = metrics(history, capsys)
    assert (found["introduced"], found["resolved"], found["info_change"]) == (0, 1, -1)


@pytest.mark.parametrize("severity", SEVERITIES)
def test_a_severitys_change_counts_its_own(history, severity, capsys):
    one = finding("h1", "hadolint", severity)
    found = metrics(two(history, [one], [], [FAILED, ran("shellcheck")]), capsys)
    assert [found[change] for change in CHANGES] == [0, 0, 0, 0, 0]
    wanted = dict.fromkeys(SEVERITIES, 0) | {severity: 1}
    assert found.get("unchecked_by_severity") == wanted


def test_each_scanner_and_reason_is_one_entry(history, capsys):
    """Most findings first, then by name. A merged finding is in two entries,
    and a reason that a scanner gives for two targets counts a finding once."""
    first = [
        finding("cluster-m1", "trivy"),
        finding("t1", "trivy"),
        finding("t2", "trivy"),
        finding("s1", "shellcheck"),
        finding("h1", "hadolint"),
    ]
    rows = [ran("trivy"), ran("shellcheck"), ran("hadolint")]
    history.add(first, {"app": rows, "other": rows})
    absent = Reason.NOT_INSTALLED
    history.add(
        [],
        {
            "app": [skipped("trivy", absent), FAILED, ran("shellcheck")],
            "other": [failed("trivy", absent), FAILED],
        },
    )
    found = metrics(history, capsys)
    assert found.get("unchecked") == 5
    assert found["unchecked_reasons"] == [
        {"tool": "trivy", "reason": "not installed", "findings": 3},
        {"tool": "hadolint", "reason": "unaccepted exit code", "findings": 2},
        {"tool": "shellcheck", "reason": "not requested", "findings": 2},
    ]


def test_a_scanner_that_failed_for_two_reasons_has_two_entries(history, capsys):
    """On two targets; the database does not say which one a finding is in."""
    history.add(HADOLINT, {"app": BOTH_RAN, "other": BOTH_RAN})
    timed_out = failed("hadolint", Reason.TIMED_OUT)
    history.add([], {"app": [FAILED], "other": [timed_out]})
    found = metrics(history, capsys)
    assert found["unchecked_reasons"] == [
        {"tool": "hadolint", "reason": "timed out", "findings": 3},
        {"tool": "hadolint", "reason": "unaccepted exit code", "findings": 3},
    ]
    improvement = section(
        said(history, capsys, "trends", "analyze"), "IMPROVEMENT METRICS"
    )
    for reason in ("timed out", "unaccepted exit code"):
        assert f"hadolint: {reason} (3)" in improvement


def test_the_report_shows_five_reasons_and_the_insight_every_scanner(history, capsys):
    tools = ["gitleaks", "hadolint", "shellcheck", "syft", "trivy", "yara-x", "zizmor"]
    first = [finding(tool, tool) for tool in tools]
    two(history, first, [], [ran("checkov")], first_rows=[ran(t) for t in tools])
    text = said(history, capsys, "trends", "analyze")
    improvement = section(text, "IMPROVEMENT METRICS")
    assert improvement.count(": not requested (1)\n") == 5
    assert "... and 2 more" in improvement
    assert f"in the last: {', '.join(tools)}" in section(text, "INSIGHTS")


def test_a_merged_finding_whose_lead_failed_reads_as_a_rise(history, capsys):
    """The limit in docs/KNOWN_LIMITATIONS.md: the other scanner still reports
    all three, and the database cannot tell that they are the same ones."""
    first = [finding(f"cluster-m{i}", "trivy", "HIGH") for i in range(3)]
    last = [finding(f"o{i}", "hadolint", "HIGH") for i in range(3)]
    two(history, first, last, TRIVY_FAILED, first_rows=MERGED_ROWS)
    found = metrics(history, capsys)
    counts = [found.get(k) for k in ("resolved", "introduced", "unchecked")]
    assert counts == [0, 3, 3]
    assert (found["net_change"], found["trend"]) == (3, "degrading")
    text = said(history, capsys, "trends", "analyze")
    assert after(section(text, "IMPROVEMENT METRICS"), "trivy:") == "timed out (3)"


def test_what_the_first_scan_missed_reads_as_a_rise(history, capsys):
    """The mirror case in docs/KNOWN_LIMITATIONS.md: hadolint failed in the first
    scan and ran in the last."""
    first_rows = [FAILED, ran("shellcheck")]
    two(history, SHELLCHECK, HADOLINT + SHELLCHECK, BOTH_RAN, first_rows=first_rows)
    found = metrics(history, capsys)
    assert (found["introduced"], found["unchecked"]) == (3, 0)
    assert (found["percentage_change"], found["trend"]) == (300.0, "degrading")
    text = said(history, capsys, "trends", "analyze")
    assert after(text, "Net Change:") == "+3 findings (+300.0%) - DEGRADED"


# The first scan's severities, the last's, and what the first insight says. No id is
# in both, and every scanner ran: the first scan's are resolved, the last's are new.
SENTENCES = {
    "fell": (
        ["MEDIUM"] * 8,
        ["MEDIUM"] * 2,
        "IMPROVING: 6 fewer findings (75.0% reduction)",
    ),
    "severity-fell-total-rose": (
        ["CRITICAL"],
        ["LOW", "LOW"],
        "IMPROVING by severity: CRITICAL or HIGH findings went down, while the total "
        "changed by +1 (+100.0%)",
    ),
    "severity-fell-total-stayed": (
        ["CRITICAL"],
        ["LOW"],
        "IMPROVING by severity: CRITICAL or HIGH findings went down, while the total "
        "changed by +0 (+0.0%)",
    ),
    "rose": (
        ["MEDIUM"] * 2,
        ["MEDIUM"] * 8,
        "DEGRADING: 6 more findings (300.0% increase)",
    ),
    "severity-rose-total-fell": (
        ["LOW", "LOW"],
        ["CRITICAL"],
        "DEGRADING by severity: CRITICAL or HIGH findings went up, while the total "
        "changed by -1 (-50.0%)",
    ),
    "severity-rose-total-stayed": (
        ["LOW"],
        ["CRITICAL"],
        "DEGRADING by severity: CRITICAL or HIGH findings went up, while the total "
        "changed by +0 (+0.0%)",
    ),
    "stable-less": (["LOW", "LOW"], ["LOW"], "STABLE: -1 findings change"),
    "stable-more": (["LOW"], ["LOW", "LOW"], "STABLE: +1 findings change"),
}


@pytest.mark.parametrize("name", SENTENCES)
def test_the_first_insight_says_what_the_numbers_say(history, name, capsys):
    was, now, sentence = SENTENCES[name]
    first = [finding(f"was{i}", "shellcheck", s) for i, s in enumerate(was)]
    last = [finding(f"now{i}", "shellcheck", s) for i, s in enumerate(now)]
    two(history, first, last, BOTH_RAN)
    insight = analysis(history, capsys)["insights"][0]
    assert insight.split("Security posture is ")[1] == sentence


def test_no_output_calls_a_rise_a_fall(history, tmp_path, capsys):
    """One CRITICAL fixed, two LOW new, three not checked: four became five."""
    fixed = finding("fixed", "shellcheck", "CRITICAL")
    new = [finding(f"new{i}", "shellcheck", "LOW") for i in range(2)]
    two(history, [*HADOLINT, fixed], new, [FAILED, ran("shellcheck")])
    kinds = ("json", "html", "dashboard")
    files = [tmp_path / f"export.{kind}" for kind in kinds]
    flags = [f"--export-{kind}" for kind in kinds]
    exports = [str(x) for both in zip(flags, files, strict=True) for x in both]
    shown = [
        said(history, capsys, "trends", "analyze", *exports),
        said(history, capsys, "trends", "insights"),
    ]
    results = tmp_path / "results"
    for answers in (["html", "2", "n", ""], ["json", "2", ""]):
        with mock.patch("builtins.input", side_effect=answers):
            _export_trends_interactive(history.database, str(results))
    files += [results / "summaries" / f"trend_report.{kind}" for kind in kinds[:2]]
    shown += [path.read_text(encoding="utf-8") for path in files]
    assert len(shown) == 7
    for text in shown:
        assert "IMPROVING by severity" in text
        assert "the total changed by +1 (+25.0%)" in text
        assert "fewer" not in text and "reduction" not in text


@pytest.mark.parametrize(
    "change,trend",
    [(-6, "improving"), (-5, "stable"), (5, "stable"), (6, "degrading")],
)
def test_a_change_of_five_is_still_stable(history, change, trend, capsys):
    """Of MEDIUM findings, so that the weighted change is the total change."""
    many = [finding(f"m{i}", "shellcheck") for i in range(abs(change))]
    kept = finding("kept", "shellcheck")
    two(history, [kept, *many][: None if change < 0 else 1], [kept], BOTH_RAN)
    if change > 0:
        history.add([kept, *many], {"app": BOTH_RAN})
    assert trend_and_change(history, capsys) == [(trend, change)] * 2


# --- every finding has its place in the comparison -------------------------------------


def naming(fid, *ids):
    """A shellcheck finding whose own payload has a key that JMo uses for the
    members of a merged finding, and names others there."""
    raw = {"context": {"duplicates": [{"id": other} for other in ids]}}
    return finding(fid, "shellcheck", "LOW", raw=raw)


SIX = [finding(f"six{i}", "hadolint", "HIGH") for i in range(6)]
NO_ID = finding("lost", "hadolint", "CRITICAL")
CRITICAL = finding("c1", "hadolint", "CRITICAL")
KEPT = finding("kept", "shellcheck", "LOW")


def two_without_id(history, first, last, rows) -> None:
    """Two scans, whose `lost` findings have the id `cluster-` in the database: a scan
    that is stored with one gets no record of its scanners."""
    two(history, first, last, rows)
    lose = "UPDATE findings SET fingerprint = 'cluster-' WHERE fingerprint = 'lost'"
    _damage(lose)(history)


# The first scan's findings, the last's, and how many of each have no place. The last
# two balance as sums: as many findings are unchanged as are left in each scan.
UNACCOUNTED = {
    "an-id-that-is-only-a-prefix": ([NO_ID], [], (1, 0)),
    # What a payload names is no id of the finding.
    "only-a-prefix-and-a-payload": ([naming("lost", "a")], [], (1, 0)),
    "six-named-by-a-payload": (
        [*SIX, KEPT],
        [naming("kept", *(f["id"] for f in SIX))],
        (6, 0),
    ),
    "one-named-by-a-new-finding": ([CRITICAL], [naming("new", "c1")], (1, 1)),
    # Two findings without an identity are not one finding.
    "only-a-prefix-on-both-sides": (
        [NO_ID, KEPT],
        [KEPT, naming("lost", "kept")],
        (1, 1),
    ),
    "only-a-prefix-and-the-same-payload": (
        [naming("lost", "a")],
        [naming("lost", "a")],
        (1, 1),
    ),
}


@pytest.mark.parametrize("name", UNACCOUNTED)
def test_no_trend_when_a_finding_has_no_place(history, name, capsys):
    first, last, counts = UNACCOUNTED[name]
    fixed, new = finding("fixed", "shellcheck"), finding("came", "shellcheck")
    first, last = [*first, *HADOLINT, fixed], [*last, new]
    two_without_id(history, first, last, [FAILED, ran("shellcheck")])
    places = zip(counts, ("first", "last"), history.sources, strict=True)
    missing = [f"{n} finding(s) of the {x} scan ({i[:8]})" for n, x, i in places if n]
    message = (
        f"The comparison could not account for {' and '.join(missing)}, "
        "so the first and the last scan cannot be compared"
    )

    found = metrics(history, capsys)
    assert (found["trend"], found["confidence"]) == ("insufficient_data", "low")
    zero = ["total_change", "net_change", "percentage_change", *CHANGES]
    assert [found[k] for k in zero] == [0] * len(zero)
    assert found["message"] == message
    assert [found[k] for k in ("resolved", "introduced", "unchecked")] == [0, 0, 3]
    assert found["counted"] is False
    by_severity = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 1, "LOW": 1, "INFO": 0}
    assert found["unchecked_by_severity"] == by_severity
    assert found["unchecked_reasons"][0]["findings"] == 3
    text = said(history, capsys, "trends", "analyze")
    improvement = section(text, "IMPROVEMENT METRICS")
    assert message in improvement and "IMPROVED" not in improvement
    assert "IMPROVING" not in section(text, "INSIGHTS")

    in_history = history_trends(history, capsys)
    assert in_history["trend"] == "insufficient_data"
    changes = [in_history[f"{k}_change"] for k in ("total", "critical", "high")]
    assert (changes, in_history["unchecked"]) == ([0, 0, 0], 3)
    text = said(history, capsys, "history", "trends")
    assert message in text and "IMPROVING" not in text


def test_one_left_out_and_one_matched_twice(history, capsys):
    """They balance as sums. But `cluster-kept` beside `kept` is one id twice, which
    ends the comparison before anything is left out."""
    last = [KEPT, finding("again", "shellcheck", "LOW")]
    two_without_id(history, [NO_ID, KEPT], last, BOTH_RAN)
    again = "UPDATE findings SET fingerprint = 'cluster-kept' WHERE fingerprint = ?"
    _damage(again, "again")(history)
    message = "The first and the last scan could not be compared (ValueError)"
    for found in (metrics(history, capsys), history_trends(history, capsys)):
        assert (found["trend"], found["message"]) == ("insufficient_data", message)


def test_a_lost_critical_is_not_hidden_by_another_id_without_a_name(
    history, export, capsys
):
    """The CRITICAL one is gone and its scanner failed. A LOW one has the same id,
    `cluster-`, and names in its payload the finding that stayed."""
    last = [KEPT, naming("lost", "kept")]
    two_without_id(history, [NO_ID, KEPT], last, [FAILED, ran("shellcheck")])
    found, in_history = metrics(history, capsys), history_trends(history, capsys)
    for metric in (found, in_history):
        assert metric["trend"] == "insufficient_data"
        changes = {k: v for k, v in metric.items() if k.endswith("_change")}
        assert len(changes) >= 3 and not any(changes.values()), changes
    # The score has a trend of its own, from the scans' counts.
    text = said(history, capsys, "trends", "analyze")
    assert "IMPROVING" not in section(text, "INSIGHTS")
    assert "IMPROVED" not in section(text, "IMPROVEMENT METRICS")
    assert "IMPROVING" not in said(history, capsys, "trends", "insights")
    assert "IMPROVING" not in said(history, capsys, "history", "trends")
    assert gauge(export(history, "prometheus"), "jmo_trend_comparable") == "0"


@pytest.mark.parametrize("before,after", [("cluster-m1", "m1"), ("m1", "cluster-m1")])
def test_a_merged_finding_has_its_place_on_either_side(history, before, after, capsys):
    """Six others were fixed, and the window keeps its trend."""
    first = [finding(before, "trivy"), *(f | {"tool": KEPT["tool"]} for f in SIX)]
    rows = [ran("trivy"), ran("hadolint"), ran("shellcheck")]
    two(history, first, [finding(after, "trivy")], rows, first_rows=rows)
    assert trend_and_change(history, capsys) == [("improving", -6)] * 2
    assert "message" not in metrics(history, capsys)


def test_the_changes_are_those_of_the_findings_not_of_the_counts(history, capsys):
    fixed = finding("fixed", "shellcheck", "HIGH")
    two(history, [*HADOLINT, fixed], [], [FAILED, ran("shellcheck")])
    before = metrics(history, capsys), history_trends(history, capsys)
    assert (before[0]["net_change"], before[0]["percentage_change"]) == (-1, -25.0)
    counts = [f"{severity.lower()}_count = 50" for severity in SEVERITIES]
    with closing(sqlite3.connect(history.database)) as conn, conn:
        conn.execute(
            f"UPDATE scans SET total_findings = 250, {', '.join(counts)} WHERE id = ?",
            (history.sources[0],),
        )
    assert analysis(history, capsys)["scans"][0]["total_findings"] == 250
    assert (metrics(history, capsys), history_trends(history, capsys)) == before


# --- the exports ---------------------------------------------------------------------


@pytest.fixture
def export(tmp_path, capsys):
    def write(scans: Scans, kind: str) -> str:
        path = tmp_path / f"export.{kind}"
        said(scans, capsys, "trends", "analyze", f"--export-{kind}", str(path))
        return path.read_text(encoding="utf-8")

    return write


def gauge(text: str, name: str) -> str:
    assert f"# TYPE {name} gauge" in text.splitlines()
    assert [x for x in text.splitlines() if x.startswith(f"# HELP {name} ")]
    return after(text, f"{name} ")


def test_the_json_and_dashboard_files_hold_the_new_keys(four, export):
    reasons = [{"tool": "hadolint", "reason": "not requested", "findings": 3}]
    for kind in ("json", "dashboard"):
        found = json.loads(export(four, kind))["improvement_metrics"]
        assert (found["resolved"], found["net_change"]) == (0, 0)
        assert (found["unchecked"], found["unchecked_reasons"]) == (3, reasons)
        assert found.get("trend") == "stable" and "message" not in found
    found = json.loads(export(four, "json"))["improvement_metrics"]
    assert found["unchecked_by_severity"]["HIGH"] == 1


def test_prometheus_has_a_gauge_of_its_own(four, export):
    text = export(four, "prometheus")
    assert gauge(text, "jmo_remediation_rate") == "0.00"
    assert gauge(text, "jmo_net_remediation") == "0"
    assert gauge(text, "jmo_findings_unchecked") == "3"
    assert gauge(text, "jmo_trend_comparable") == "1"


def test_the_rates_are_by_the_scans_after_the_first(history, export):
    fixed, new = finding("fixed", "shellcheck"), finding("new", "shellcheck")
    for findings in ([fixed], [fixed], [new]):
        history.add(findings, {"app": BOTH_RAN})
    text = export(history, "prometheus")
    assert gauge(text, "jmo_remediation_rate") == "0.50"
    assert gauge(text, "jmo_introduction_rate") == "0.50"
    *_, row = csv.DictReader(export(history, "csv").splitlines())
    assert row["Remediation Rate"] == "0.50"
    # They are not per day: these scans are an hour apart.
    helped = [x for x in text.splitlines() if x.startswith("# HELP") and "_rate " in x]
    assert len(helped) == 2 and all("per step from one scan" in x for x in helped)
    assert "day" not in "".join(helped) + export(history, "grafana").split("panels")[1]


# The panels on what `jmo_trend_comparable` is about, with their colours. A rate and a
# count are never below 0, so their first step is for "no value" alone; the net number
# can be, and has none.
COMPARED_PANELS = {
    "Remediation Rate": (
        "jmo_remediation_rate",
        [(None, "blue"), (0, "red"), (1, "yellow"), (5, "green")],
    ),
    # The gauge is below 0 when findings fell.
    "Net Remediation": (
        "(-jmo_net_remediation)",
        [(-20, "red"), (0, "yellow"), (20, "green")],
    ),
    "Not Checked": (
        "jmo_findings_unchecked",
        [(None, "blue"), (0, "green"), (1, "yellow")],
    ),
}


def test_grafana_shows_no_number_for_scans_it_cannot_compare(four, export):
    panels = json.loads(export(four, "grafana"))["dashboard"]["panels"]
    seen = set()
    for panel in panels:
        queries = [target["expr"] for target in panel["targets"]]
        if panel["title"] not in COMPARED_PANELS:
            # What each scan found has nothing to do with it.
            assert not any("comparable" in query for query in queries)
            assert not any("instant" in target for target in panel["targets"])
            continue
        seen.add(panel["title"])
        metric, colours = COMPARED_PANELS[panel["title"]]
        # Also not an older one of the time range.
        assert queries == [f"{metric} and (jmo_trend_comparable == 1)"]
        assert panel["targets"][0].get("instant") is True
        defaults = panel["fieldConfig"]["defaults"]
        assert defaults.get("noValue") == "cannot compare"
        steps = [(s["value"], s["color"]) for s in defaults["thresholds"]["steps"]]
        assert steps == colours
    assert seen == set(COMPARED_PANELS) and len(panels) == 6
    boxes = [p["gridPos"] for p in panels]
    cells = [
        (x, y)
        for b in boxes
        for x in range(b["x"], b["x"] + b["w"])
        for y in range(b["y"], b["y"] + b["h"])
    ]
    assert len(cells) == len(set(cells)), "two panels overlap"


def test_net_remediation_is_below_zero_when_findings_fell(history, export):
    """Twenty that nobody looked for and twenty new ones are no remediation:
    the number is above 0, and the panel, which shows its negative, is red."""
    lost = [finding(f"lost{i}", "hadolint", "HIGH") for i in range(20)]
    new = [finding(f"new{i}", "shellcheck", "HIGH") for i in range(20)]
    two(history, lost, new, [FAILED, ran("shellcheck")])
    text = export(history, "prometheus")
    assert gauge(text, "jmo_net_remediation") == "20"
    assert gauge(text, "jmo_trend_comparable") == "1"
    (about,) = [x for x in text.splitlines() if x.startswith("# HELP jmo_net_rem")]
    assert "below 0 when findings fell" in about and "resolved -" not in about
    # And now they are fixed.
    history.add([], {"app": BOTH_RAN})
    history.sources[:] = history.sources[1:]
    path = history.tmp_path / "fixed.prom"
    where = ["--history-db", str(history.database), "--export-prometheus", str(path)]
    assert history.jmo("trends", "analyze", "--last", "2", *where) == 0
    assert gauge(path.read_text(encoding="utf-8"), "jmo_net_remediation") == "-20"


def test_the_html_report_shows_the_insight(four, export):
    text = export(four, "html")
    assert "3 finding(s) of the first scan not checked in the last: hadolint" in text
    assert "is IMPROVING" not in text


@pytest.mark.parametrize("new", [2, 3])
def test_the_csv_rate_is_that_of_the_resolved(history, new, export):
    """With two new ones the net change happens to have the same size."""
    fixed = finding("fixed", "shellcheck")
    last = [finding(f"n{i}", "shellcheck") for i in range(new)]
    two(history, [*HADOLINT, fixed], last, [FAILED, ran("shellcheck")])
    *_, row = csv.DictReader(export(history, "csv").splitlines())
    assert row["Remediation Rate"] == "1.00"


def test_the_csv_has_no_rate_for_scans_it_cannot_compare(history, export):
    """Seven were resolved, and one finding has no place in the comparison."""
    fixed = [finding(f"fixed{i}", "shellcheck") for i in range(7)]
    two_without_id(history, [NO_ID, *fixed], [], [FAILED, ran("shellcheck")])
    *_, row = csv.DictReader(export(history, "csv").splitlines())
    assert row["Remediation Rate"] == ""
    # The same window without it.
    history.add(fixed, {"app": BOTH_RAN})
    history.add([], {"app": BOTH_RAN})
    path = history.tmp_path / "two.csv"
    where = ["--history-db", str(history.database), "--export-csv", str(path)]
    assert history.jmo("trends", "analyze", "--last", "2", *where) == 0
    *_, row = csv.DictReader(path.read_text(encoding="utf-8").splitlines())
    assert row["Remediation Rate"] == "7.00"


@pytest.mark.parametrize("count,line", [(3, ["3"]), (0, [])])
def test_the_plain_summary_has_a_line_when_there_are_any(history, count, line):
    two(history, HADOLINT[:count], [], [FAILED, ran("shellcheck")])
    with TrendAnalyzer(history.database) as analyzer:
        text = format_trend_summary(analyzer.analyze_trends())
    assert re.findall(r"^Not checked: +(\d+)$", text, re.MULTILINE) == line


def test_the_plain_summary_claims_no_change_it_cannot_know(history):
    two(history, HADOLINT, [], NO_DOCKERFILE)
    forget_tool_runs(history, 1)
    with TrendAnalyzer(history.database) as analyzer:
        found = analyzer.analyze_trends()
    text = format_trend_summary(found)
    assert "INSUFFICIENT_DATA" in text
    assert text.count(found["improvement_metrics"]["message"]) == 2  # and the insight
    assert "change:" not in text and "+0" not in text


# --- jmo history trends ----------------------------------------------------------------


def test_history_trends_counts_them_as_open(history, capsys):
    severities = ["CRITICAL", "CRITICAL", "HIGH", "HIGH", "HIGH", "LOW"]
    six = [finding(f"h{i}", "hadolint", s) for i, s in enumerate(severities)]
    two(history, six, [], [FAILED, ran("shellcheck")])
    found = history_trends(history, capsys)
    assert found["trend"] == "stable"
    changes = [found[f"{k}_change"] for k in ("total", "critical", "high")]
    assert (changes, found["unchecked"]) == ([0, 0, 0], 6)

    text = said(history, capsys, "history", "trends")
    assert "[-] STABLE" in text
    labels = ["Total change:", "CRITICAL change:", "HIGH change:", "Not checked:"]
    assert [after(text, x) for x in labels] == ["+0 findings", "+0", "+0", "6"]
    order = [text.index(label) for label in labels]
    assert order == sorted(order)


# --- one of the two scans has no record -------------------------------------------------

WITHOUT = {
    "first": ([0], ["the first scan"], NO_FIRST_RECORD),
    "last": ([1], ["the last scan"], NO_SECOND_RECORD),
    "both": ([0, 1], ["the first scan", "the last scan"], NO_SECOND_RECORD),
}


@pytest.fixture(params=WITHOUT)
def upgraded(history, request):
    """Every id is another one in the last scan, as after an upgrade from v1."""
    which, named, reason = WITHOUT[request.param]
    last = [finding(f"v2-{i}", "hadolint", "HIGH") for i in range(8)]
    two(history, HADOLINT, last, BOTH_RAN)
    for scan in which:
        forget_tool_runs(history, scan)
    named = [f"{x} ({history.sources[i][:8]})" for i, x in zip(which, named)]
    return history, named, reason


def test_history_diff_resolves_nothing_without_a_record(upgraded, capsys):
    scans, _named, reason = upgraded
    diff = history_diff(scans, capsys)
    assert sizes(diff) == (8, 0, 3, 0)
    for f in diff["unchecked"]:
        assert [n["reason"] for n in f["not_checked"]] == [reason]


def test_no_trend_without_a_record(upgraded, capsys):
    scans, named, reason = upgraded
    found = metrics(scans, capsys)
    assert found["trend"] == "insufficient_data"
    assert (found["total_change"], found["net_change"]) == (0, 0)
    assert [found[change] for change in CHANGES] == [0, 0, 0, 0, 0]
    assert (found["percentage_change"], found["confidence"]) == (0.0, "low")
    counts = [found[k] for k in ("resolved", "introduced", "unchecked")]
    assert counts == [0, 8, 3] and "counted" not in found
    assert found["unchecked_by_severity"]["HIGH"] == 1
    assert found["unchecked_reasons"] == [
        {"tool": "hadolint", "reason": reason, "findings": 3}
    ]
    for scan in named:
        assert scan in found["message"]
    assert found["message"].count(" scan (") == len(named)
    assert "cannot be compared" in found["message"]


def test_the_reports_say_which_scan_has_no_record(upgraded, capsys):
    scans, named, reason = upgraded
    message = metrics(scans, capsys).get("message", "no message")
    text = said(scans, capsys, "trends", "analyze")
    improvement = section(text, "IMPROVEMENT METRICS")
    assert message in improvement
    for claim in ("Net Change", "STABLE", "IMPROVED", "DEGRADED", "By Severity"):
        assert claim not in improvement
    assert after(improvement, "Introduced:") == "8"
    assert after(improvement, "Not checked:") == "3"
    assert after(improvement, "hadolint:") == f"{reason} (3)"

    first, second = section(text, "INSIGHTS").strip().splitlines()[:2]
    assert first.endswith(f"No trend: {message}")
    assert "3 finding(s) of the first scan not checked in the last" in second
    assert "findings change" not in text
    assert "DEGRADING:" not in text


def test_history_trends_says_which_scan_has_no_record(upgraded, capsys):
    scans, named, _reason = upgraded
    found = history_trends(scans, capsys)
    assert found["trend"] == "insufficient_data"
    changes = [found[f"{k}_change"] for k in ("total", "critical", "high")]
    assert (changes, found["unchecked"]) == ([0, 0, 0], 3)
    text = said(scans, capsys, "history", "trends")
    assert "[?] INSUFFICIENT DATA" in text
    assert found["message"] in text
    assert all(scan in text for scan in named)
    assert after(text, "Total change:") == "+0 findings"
    assert after(text, "Not checked:") == "3"


def test_monitoring_can_tell_that_nothing_was_compared(upgraded, export):
    """The rate and the count are what was kept; the gauge says what they are worth."""
    scans, _named, _reason = upgraded
    text = export(scans, "prometheus")
    assert gauge(text, "jmo_introduction_rate") == "8.00"
    assert gauge(text, "jmo_findings_unchecked") == "3"
    assert gauge(text, "jmo_trend_comparable") == "0"
    found = json.loads(export(scans, "dashboard"))["improvement_metrics"]
    assert found["trend"] == "insufficient_data"
    assert "cannot be compared" in found["message"]


@pytest.mark.parametrize("which", [0, 1])
def test_a_missing_record_counts_also_when_every_finding_is_there(
    history, which, capsys
):
    two(history, HADOLINT, HADOLINT, BOTH_RAN)
    forget_tool_runs(history, which)
    assert metrics(history, capsys)["unchecked"] == 0
    assert trend_and_change(history, capsys) == [("insufficient_data", 0)] * 2


def test_many_scans_give_no_confidence_in_two_that_cannot_be_compared(history, capsys):
    for _ in range(10):
        history.add(HADOLINT, {"app": BOTH_RAN})
    found = metrics(history, capsys)
    assert (found["trend"], found["confidence"]) == ("stable", "high")
    forget_tool_runs(history, 9)
    found = metrics(history, capsys)
    assert (found["trend"], found["confidence"]) == ("insufficient_data", "low")


# --- the two scans cannot be read ---------------------------------------------------------

SECRET = "what the error says"


def _findings_fail(scans, monkeypatch):
    def fail(*args, **kwargs):
        raise sqlite3.OperationalError(SECRET)

    monkeypatch.setattr(history_db, "get_findings_for_scan", fail)


def _damage(sql, *values):
    """Change the database itself, as nothing of JMo's does."""

    def damage(scans, monkeypatch=None):
        with closing(sqlite3.connect(scans.database)) as conn, conn:
            conn.execute("PRAGMA ignore_check_constraints = ON")
            conn.execute(sql, values)

    return damage


NOT_UTF8 = SECRET.encode() + b"\xff"
TOO_DEEP = '{"a":' * 100_000 + "1" + "}" * 100_000
_damage_a_row = _damage("UPDATE scan_tool_runs SET own_config = ?", SECRET)

# What is wrong with the database, the error it gives, and whether the top rules, which
# have a query of their own, can still be read.
BROKEN = {
    "read-fails": (_findings_fail, "OperationalError", True),
    "tool-row-not-json": (_damage_a_row, "ValueError", True),
    "rule-id-not-utf8": (
        _damage("UPDATE findings SET rule_id = CAST(? AS TEXT)", NOT_UTF8),
        "OperationalError",
        False,
    ),
    "no-findings-table": (_damage("DROP TABLE findings"), "OperationalError", False),
    "payload-too-deep": (
        _damage("UPDATE findings SET raw_finding = ?", TOO_DEEP),
        "RecursionError",
        True,
    ),
    "no-message-column": (
        _damage("ALTER TABLE findings RENAME COLUMN message TO was"),
        "KeyError",
        True,
    ),
}


@pytest.fixture(params=BROKEN)
def broken(history, monkeypatch, request):
    first = [finding(f"h{i}", "hadolint", "CRITICAL") for i in range(8)]
    two(history, first, [], NO_DOCKERFILE)
    damage, error, rules_are_there = BROKEN[request.param]
    damage(history, monkeypatch)
    return history, error, rules_are_there


def test_nothing_is_claimed_when_the_scans_cannot_be_read(broken, capsys):
    scans, error, _rules = broken
    found = metrics(scans, capsys)
    assert found["trend"] == "insufficient_data"
    zero = ["total_change", "net_change", "percentage_change", *CHANGES]
    zero += ["resolved", "introduced", "unchecked"]
    assert [found[k] for k in zero] == [0] * len(zero)
    assert found["unchecked_by_severity"] == dict.fromkeys(SEVERITIES, 0)
    assert found["unchecked_reasons"] == [] and found["counted"] is False
    assert error in found["message"] and SECRET not in found["message"]

    text = said(scans, capsys, "trends", "analyze")
    improvement = section(text, "IMPROVEMENT METRICS")
    assert found["message"] in improvement
    for label in ("Resolved:", "Introduced:"):
        assert after(improvement, label) == "not counted"
    for claim in ("Net Change", "STABLE", "IMPROVED", "DEGRADED"):
        assert claim not in improvement
    insights = section(text, "INSIGHTS")
    assert f"No trend: {found['message']}" in insights
    assert "findings change" not in insights and "reduced" not in insights


def test_a_warning_names_the_kind_of_error(broken, capsys):
    """One for the comparison, and one for the top rules when they cannot be read."""
    scans, error, rules_are_there = broken
    for command in (["trends", "analyze"], ["history", "trends"]):
        where = ["--history-db", str(scans.database), "--log-level", "DEBUG"]
        assert scans.jmo(*command, *where) == 0
        log = capsys.readouterr().err
        lines = [json.loads(line) for line in log.splitlines()]
        warnings = [x["msg"] for x in lines if x["level"] not in ("DEBUG", "INFO")]
        assert len(warnings) == (1 if rules_are_there else 2)
        assert all(f"({error})" in warning for warning in warnings)
        assert SECRET not in log


def test_the_top_rules_are_there_when_they_can_be_read(broken, capsys):
    scans, _error, rules_are_there = broken
    in_history = json.loads(said(scans, capsys, "history", "trends", "--json"))
    for document in (analysis(scans, capsys), in_history):
        assert len(document["top_rules"]) == (8 if rules_are_there else 0)


def test_a_rule_id_stored_as_bytes_ends_neither_command(history, capsys):
    """SQLite gives such a value back without an error, so the comparison works."""
    two(history, HADOLINT, [], NO_DOCKERFILE)
    _damage("UPDATE findings SET rule_id = ?", NOT_UTF8)(history)
    assert trend_and_change(history, capsys) == [("improving", -3), ("stable", -3)]
    assert analysis(history, capsys)["top_rules"] == []
    assert "Top Rules" not in said(history, capsys, "history", "trends")
    # Bytes that are text are read as that.
    _damage("UPDATE findings SET rule_id = ?", b"RULE-x")(history)
    assert [r["rule_id"] for r in analysis(history, capsys)["top_rules"]] == [
        "RULE-x"
    ] * 3
    assert "RULE-x " in said(history, capsys, "history", "trends")


@pytest.mark.parametrize(
    "name,error",
    [("payload-too-deep", RecursionError), ("no-message-column", KeyError)],
)
def test_a_comparison_of_two_scans_still_raises(history, name, error):
    """Only a trend may go without: a comparison has nothing else to say."""
    two(history, HADOLINT, [], NO_DOCKERFILE)
    BROKEN[name][0](history)
    with closing(get_connection(history.database, read_only=True)) as conn:
        with pytest.raises(error):
            compute_diff(conn, *history.sources)
    with pytest.raises(error):
        DiffEngine().compare_scans(*history.sources, db_path=history.database)


def test_no_export_claims_anything_then(broken, export):
    scans, error, _rules = broken
    text = export(scans, "prometheus")
    assert gauge(text, "jmo_remediation_rate") == "0.00"
    assert gauge(text, "jmo_introduction_rate") == "0.00"
    assert gauge(text, "jmo_net_remediation") == "0"
    assert gauge(text, "jmo_findings_unchecked") == "0"
    assert gauge(text, "jmo_trend_comparable") == "0"
    for kind in ("json", "dashboard"):
        found = json.loads(export(scans, kind))["improvement_metrics"]
        keys = ("net_change", "resolved", "introduced", "unchecked")
        assert [found[k] for k in keys] == [0, 0, 0, 0] and found["counted"] is False
        assert found["trend"] == "insufficient_data" and error in found["message"]
    *_, row = csv.DictReader(export(scans, "csv").splitlines())
    assert row["Remediation Rate"] == ""
    assert "is IMPROVING" not in export(scans, "html")


def test_history_trends_ends_well_then(broken, capsys):
    scans, error, _rules = broken
    found = history_trends(scans, capsys)
    assert found["trend"] == "insufficient_data"
    keys = ("total_change", "critical_change", "high_change", "unchecked")
    assert [found[k] for k in keys] == [0, 0, 0, 0]
    text = said(scans, capsys, "history", "trends")
    assert "[?] INSUFFICIENT DATA" in text
    assert found["message"] in text and error in text and SECRET not in text


COMPARISONS = ["history diff", "trends compare --verbose", "trends compare", "diff"]


def compare(scans: Scans, capsys, command: str, *flags: str):
    """A command that compares two named scans: its exit code, stdout and stderr."""
    capsys.readouterr()
    first, second = scans.sources
    by_flag = ["--scan", first, "--scan", second]
    named = by_flag if command.startswith("diff") else scans.sources
    where = ["--history-db", str(scans.database), *flags]
    code = scans.jmo(*command.split(), *named, *where)
    printed = capsys.readouterr()
    assert "Traceback" not in printed.out + printed.err or "--log-level" in flags
    return code, printed.out, printed.err


def unread(scan_id: str, kind: str) -> str:
    """The one line for a scan whose rows on its scanners cannot be read."""
    about = f"Scan {scan_id[:8]}: the stored rows on its scanners cannot be read"
    return f"Error: {about} ({kind})"


@pytest.mark.parametrize("command", COMPARISONS)
@pytest.mark.parametrize(
    "value,kind", [(SECRET, "JSONDecodeError"), (TOO_DEEP, "RecursionError")]
)
def test_a_comparison_of_a_damaged_row_ends_in_one_line(
    history, command, value, kind, capsys
):
    """It cannot say what was resolved, and must not guess."""
    two(history, HADOLINT, [], NO_DOCKERFILE)
    _damage("UPDATE scan_tool_runs SET own_config = ?", value)(history)
    code, out, err = compare(history, capsys, command)
    assert (code, err.splitlines()) == (1, [unread(history.sources[0], kind)])
    assert "resolved" not in out.lower()


@pytest.mark.parametrize("command", ["trends compare", "trends compare --verbose"])
@pytest.mark.parametrize(
    "sql,value,kind",
    [
        ("UPDATE findings SET raw_finding = ?", TOO_DEEP, "RecursionError"),
        # `--verbose` alone prints a rule id.
        ("UPDATE findings SET rule_id = ?", NOT_UTF8, "TypeError"),
    ],
)
def test_trends_compare_ends_in_one_line_for_a_finding_too(
    history, command, sql, value, kind, capsys
):
    two(history, HADOLINT, [], [FAILED, ran("shellcheck")])
    _damage(sql, value)(history)
    code, _out, err = compare(history, capsys, command)
    if kind == "TypeError" and "--verbose" not in command:
        assert (code, err) == (0, "")
        return
    (line,) = err.splitlines()
    assert code == 1 and line.startswith(f"Error comparing scans: {kind}: ")
    # The traceback is there for who asks for it.
    _code, _out, err = compare(history, capsys, command, "--log-level", "DEBUG")
    assert "trends compare failed" in err


# --- values that are not text ---------------------------------------------------------------

# SQLite keeps a BLOB in a TEXT column and gives it back without an error. The rows on
# the scanners allow one in all of these columns but `state`, which has a constraint
# that the damage switches off.
NOT_TEXT = {
    "tool": "tool = 'shellcheck'",
    "target": "tool = 'shellcheck'",
    "target_type": "tool = 'shellcheck'",
    "state": "tool = 'shellcheck'",
    "reason": "state = 'failed'",
}


@pytest.fixture(params=[(c, i) for c in NOT_TEXT for i in (0, 1)], ids=str)
def not_text(history, request):
    """A merged finding is gone, and every scanner of the first scan is asked for
    it. One value of one scan's rows is not text."""
    column, which = request.param
    rows = [ran("hadolint"), ran("shellcheck"), failed("trivy", Reason.TIMED_OUT)]
    first = [finding("cluster-m1", "hadolint", "HIGH"), *SHELLCHECK]
    two(history, first, SHELLCHECK, rows, first_rows=rows)
    with closing(sqlite3.connect(history.database)) as conn, conn:
        conn.execute("PRAGMA ignore_check_constraints = 1")
        conn.execute(
            f"UPDATE scan_tool_runs SET {column} = CAST({column} AS BLOB) "
            f"WHERE scan_id = ? AND {NOT_TEXT[column]}",
            (history.sources[which],),
        )
        kinds = conn.execute(f"SELECT typeof({column}) FROM scan_tool_runs").fetchall()
    assert kinds.count(("blob",)) == 1
    return history, history.sources[which]


def test_no_trend_when_a_scanners_row_is_not_text(not_text, capsys):
    scans, _damaged = not_text
    message = "The first and the last scan could not be compared (ValueError)"
    for command in (
        ["trends", "analyze"],
        ["trends", "analyze", "--format", "json"],
        ["trends", "insights"],
        ["history", "trends"],
        ["history", "trends", "--json"],
    ):
        text = said(scans, capsys, *command)
        assert message in text and "b'" not in text
    assert trend_and_change(scans, capsys) == [("insufficient_data", 0)] * 2
    for command in ("score", "regressions"):
        assert "b'" not in said(scans, capsys, "trends", command)


@pytest.mark.parametrize("command", [*COMPARISONS, "history diff --json"])
def test_a_comparison_says_that_a_scanners_row_is_not_text(not_text, command, capsys):
    scans, damaged = not_text
    code, out, err = compare(scans, capsys, command)
    assert (code, err.splitlines()) == (1, [unread(damaged, "not text")])
    assert "b'" not in out and "not checked" not in out.lower()


# SQLite's error for a value that is not UTF-8 quotes it. A target can be a URL with a
# query string, and `own_config` names files.
MARKER = "PRIVATE-MARKER"
QUOTED = f"https://example.com/?token={MARKER}\nsecond line".encode() + b"\xff"


@pytest.fixture(params=[(c, i) for c in ("target", "own_config") for i in (0, 1)])
def not_utf8(history, request):
    column, which = request.param
    two(history, HADOLINT, [], NO_DOCKERFILE)
    _damage(
        f"UPDATE scan_tool_runs SET {column} = CAST(? AS TEXT) "
        "WHERE scan_id = ? AND tool = 'shellcheck'",
        QUOTED,
        history.sources[which],
    )(history)
    return history, history.sources[which]


@pytest.mark.parametrize("command", COMPARISONS)
def test_no_error_line_quotes_a_scanners_row(not_utf8, command, capsys, caplog):
    scans, damaged = not_utf8
    code, out, err = compare(scans, capsys, command)
    assert (code, err.splitlines()) == (1, [unread(damaged, "OperationalError")])
    assert MARKER not in out

    with caplog.at_level(logging.DEBUG):
        code, out, err = compare(scans, capsys, command, "--log-level", "DEBUG")
    assert code == 1 and unread(damaged, "OperationalError") in err.splitlines()
    # `caplog.text` has the tracebacks of the records too.
    assert MARKER not in out + err + caplog.text


def test_the_error_does_not_carry_what_it_replaces(not_utf8):
    """Whoever logs it with its traceback would log SQLite's error too."""
    scans, _damaged = not_utf8
    with pytest.raises(ValueError) as raised:
        DiffEngine().compare_scans(*scans.sources, db_path=scans.database)
    text = "".join(traceback.format_exception(raised.value))
    assert "(OperationalError)" in text and MARKER not in text


def test_no_trend_quotes_a_scanners_row(not_utf8, capsys, caplog):
    scans, _damaged = not_utf8
    assert trend_and_change(scans, capsys) == [("insufficient_data", 0)] * 2
    for level in ([], ["--log-level", "DEBUG"]):
        for command in (["trends", "analyze"], ["history", "trends"]):
            where = ["--history-db", str(scans.database), *level]
            with caplog.at_level(logging.DEBUG):
                assert scans.jmo(*command, *where) == 0
            printed = capsys.readouterr()
            assert "could not be compared (ValueError)" in printed.out
            assert MARKER not in printed.out + printed.err + caplog.text


# --- a record that is not whole ---------------------------------------------------------

SIX_IN_APP = [finding(f"six{i}", "hadolint", "HIGH") for i in range(6)]


def _store(
    scans: Scans,
    name: str,
    findings,
    targets,
    capsys,
    change=None,
    where="app",
    document=None,
) -> str:
    """`jmo history store` on a results directory, whose row on hadolint in `app`,
    or in `where`, takes a change before. Or the file's text takes one, from an old
    part to a new one. `document` is the text of another `findings.json`. What the
    command warns of."""
    folder = write_scan(scans.tmp_path / name, findings, targets)
    if document is not None:
        path = folder / "summaries" / "findings.json"
        path.write_text(document, encoding="utf-8")
    path = folder / ".scan_metadata.json"
    if isinstance(change, tuple):
        text = path.read_text(encoding="utf-8")
        assert change[0] in text
        path.write_text(text.replace(*change, 1), encoding="utf-8")
    elif change:
        document = json.loads(path.read_text(encoding="utf-8"))
        (row,) = [
            run
            for run in document["tool_runs"]
            if (run["target"], run["tool"]) == (where, "hadolint")
        ]
        row.update(change)
        path.write_text(json.dumps(document), encoding="utf-8")
    where = ["--results-dir", str(folder), "--history-db", str(scans.database)]
    capsys.readouterr()
    assert scans.jmo("history", "store", *where) == 0
    printed = capsys.readouterr()
    with closing(sqlite3.connect(scans.database)) as conn:
        ids = [row[0] for row in conn.execute("SELECT id FROM scans ORDER BY rowid")]
    scans.sources[:] = ids
    scans._set_time(len(ids))
    return printed.err


def _two_repositories(scans: Scans, capsys, change=None) -> str:
    """Six findings in `app`, where hadolint fails in the second scan."""
    both = {"app": BOTH_RAN, "other": BOTH_RAN}
    warning = _store(scans, "one", SIX_IN_APP, both, capsys, change)
    then = {"app": [FAILED, ran("shellcheck")], "other": BOTH_RAN}
    assert _store(scans, "two", [], then, capsys) == ""
    return warning


def _record(scans: Scans, which: int) -> tuple[int, list[str]]:
    """How many scanner rows a scan has, and its targets."""
    scan_id = (scans.sources[which],)
    with closing(sqlite3.connect(scans.database)) as conn:
        (rows,) = conn.execute(
            "SELECT COUNT(*) FROM scan_tool_runs WHERE scan_id = ?", scan_id
        ).fetchone()
        (targets,) = conn.execute(
            "SELECT targets FROM scans WHERE id = ?", scan_id
        ).fetchone()
    return rows, json.loads(targets)


def _none_of_the_six_is_resolved(
    scans: Scans, place: str, capsys, export, new=0, unchecked=6
) -> None:
    """By no command, when one of the two scans has no record."""
    found = sizes(history_diff(scans, capsys))
    assert found[:3] == (new, 0, unchecked)
    assert found[3] == 0 or found[3] + new + unchecked == 6
    statistics = scans.json(capsys)["statistics"]
    kinds = ("new", "resolved", "unchecked")
    assert [statistics[f"total_{kind}"] for kind in kinds] == [new, 0, unchecked]
    text = said(scans, capsys, "trends", "compare", *scans.sources)
    assert after(text, "Resolved:") == "0"
    assert f"Not checked: {unchecked}" in " ".join(text.split()) or not unchecked
    assert trend_and_change(scans, capsys) == [("insufficient_data", 0)] * 2
    why = f"There is no record of which scanners ran in the {place} scan"
    for found in (metrics(scans, capsys), history_trends(scans, capsys)):
        assert why in found["message"]
    assert gauge(export(scans, "prometheus"), "jmo_trend_comparable") == "0"


def test_a_whole_record_of_two_repositories(history, capsys, export):
    """The control for the next one."""
    assert _two_repositories(history, capsys) == ""
    assert _record(history, 0) == (4, ["app", "other"])
    assert sizes(history_diff(history, capsys)) == (0, 0, 6, 0)
    assert trend_and_change(history, capsys) == [("stable", 0)] * 2
    assert gauge(export(history, "prometheus"), "jmo_trend_comparable") == "1"


@pytest.mark.parametrize(
    "change,kind",
    [
        ({"seconds": "soon"}, "ValueError"),
        ({"attempts": float("inf")}, "OverflowError"),
        ({"exit_code": {"code": 1}}, "TypeError"),
    ],
    ids=["seconds", "attempts", "exit-code"],
)
def test_a_record_with_a_lost_row_is_no_record(history, change, kind, capsys, export):
    """The other rows were stored. Hadolint was then judged by `other` alone,
    where it ran again, and the six in `app` read as resolved."""
    warning = _two_repositories(history, capsys, change)
    assert f"Unreadable tool_runs row 1 ({kind})" in warning
    assert "a comparison lists its unmatched findings as not checked" in warning
    assert _record(history, 0) == (0, ["app", "other"])
    _none_of_the_six_is_resolved(history, "first", capsys, export)


# A repository can have the name that a value would get as text: each target of the
# first scan, the damage to it, each target of the second, and the damage to that.
APP_FAILED = [FAILED, ran("shellcheck")]
LOOKS_LIKE_A_NAME = {
    "null-first": (["app"], {"target": None}, {"app": APP_FAILED, "None": BOTH_RAN}),
    "number-first": (["app"], {"target": 7}, {"app": APP_FAILED, "7": BOTH_RAN}),
    "true-first": (["app"], {"target": True}, {"app": APP_FAILED, "True": BOTH_RAN}),
    # Its rows on hadolint would be one.
    "null-beside-that-name": (
        ["app", "None"],
        {"target": None},
        {"app": APP_FAILED, "None": BOTH_RAN},
    ),
    # Hadolint did not look at `None`, where the six were, but at `app`.
    "null-last": (["None"], {"target": None}, {"app": BOTH_RAN}),
}


@pytest.mark.parametrize("name", LOOKS_LIKE_A_NAME)
def test_a_target_that_is_no_text_is_not_a_repository(history, name, capsys, export):
    targets, change, then = LOOKS_LIKE_A_NAME[name]
    first = dict.fromkeys(targets, BOTH_RAN)
    last = name.endswith("last")
    warnings = [
        _store(history, "one", SIX_IN_APP, first, capsys, None if last else change),
        _store(history, "two", [], then, capsys, change if last else None),
    ]
    assert "Unreadable tool_runs row 1 (ValueError)" in warnings[last]
    assert warnings[not last] == ""
    kept = list(then) if last else targets
    assert _record(history, int(last)) == (0, kept)
    _none_of_the_six_is_resolved(history, "last" if last else "first", capsys, export)


# What `json.dumps` cannot write: the text of the file, and the same with a key twice.
# Each was read with the last value, and the six resolved by it but for the two that say
# nothing of a scanner. Then what the warning names, and the targets that are left.
APP = '{"target": "app", '
ROW_1 = "Unreadable tool_runs row 1 (ValueError)"
THE_FILE = "A key written twice in .scan_metadata.json"
TWICE = {
    "target": ((APP, APP + '"target": "other", '), ROW_1, ["app"]),
    "escaped": ((APP, APP + '"t\\u0061rget": "other", '), ROW_1, ["app"]),
    "tool": (('"tool": "hadolint"', '"tool": "hadolint", "tool": "x"'), ROW_1, ["app"]),
    "nested": (
        (
            '"own_config": null',
            '"own_config": [{"file": "a", "file": "b", "detail": ""}]',
        ),
        ROW_1,
        ["app"],
    ),
    "tool_runs": (('"tool_runs"', '"tool_runs": [], "tool_runs"'), THE_FILE, []),
    "another": (
        ('"target_count"', '"target_count": 7, "target_count"'),
        THE_FILE,
        None,
    ),
    "inside-another": (
        ('"target_count"', '"later": [{"a": 1, "a": 2}], "target_count"'),
        THE_FILE,
        None,
    ),
}


@pytest.mark.parametrize("name", TWICE)
def test_a_key_that_stands_twice_leaves_no_record(history, name, capsys, export):
    change, said_of_it, targets = TWICE[name]
    then = {"app": APP_FAILED, "other": BOTH_RAN}
    warning = _store(history, "one", SIX_IN_APP, {"app": BOTH_RAN}, capsys, change)
    assert _store(history, "two", [], then, capsys) == ""
    assert f'"{said_of_it}: which scanners ran is not stored' in warning
    assert _record(history, 0) == (0, ["app"] if targets is None else targets)
    _none_of_the_six_is_resolved(history, "first", capsys, export)


OTHER = '{"target": "other", '
TWICE_LAST = {
    # Hadolint looked at `other`, and shellcheck alone at `app`.
    "target": ({"other": BOTH_RAN}, (OTHER, OTHER + '"target": "app", '), ["other"]),
    "tool": (
        {"app": [ran("shellcheck")]},
        ('"tool": "shellcheck"', '"tool": "shellcheck", "tool": "hadolint"'),
        [],
    ),
    "tool_runs": (
        {"app": APP_FAILED},
        (
            '"tool_runs": [',
            '"tool_runs": [{"target": "app"}], "tool_runs": '
            + json.dumps(
                [{"target": "app", "target_type": "repo"} | BOTH_RAN[0].to_dict()]
            )
            + ', "was": [',
        ),
        [],
    ),
}


@pytest.mark.parametrize("name", TWICE_LAST)
def test_a_key_that_stands_twice_checks_nothing(history, name, capsys, export):
    """In the second scan. With the last value, hadolint ran in `app`."""
    then, change, targets = TWICE_LAST[name]
    first = {"app": BOTH_RAN}
    assert _store(history, "one", SIX_IN_APP, first, capsys) == ""
    assert "is not stored for this scan" in _store(
        history, "two", [], then, capsys, change
    )
    assert _record(history, 1) == (0, targets)
    _none_of_the_six_is_resolved(history, "last", capsys, export)


BLANK = {"blank": " ", "tab": "\t", "blanks": "   "}


@pytest.mark.parametrize("blank", BLANK.values(), ids=BLANK)
@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("field", ["tool", "target", "target_type"])
def test_a_name_of_white_space_is_no_name(history, field, which, blank, capsys, export):
    """The other scan has the same name where a target is concerned, and hadolint
    ran there. Such a row says as little in the one scan as in the other."""
    change = {field: blank}
    # A row of another repository, turned into one of the same blank target.
    same = {} if field == "tool" else {"target": "app"} | change
    if which == 0:
        first = {"app": BOTH_RAN, "other": BOTH_RAN}
        then = {"app": APP_FAILED, "other": BOTH_RAN}
        warnings = [
            _store(history, "one", SIX_IN_APP, first, capsys, change),
            _store(history, "two", [], then, capsys, same, "other"),
        ]
    else:
        first = {"app" if field == "tool" else "other": BOTH_RAN}
        warnings = [
            _store(history, "one", SIX_IN_APP, first, capsys, same, "other"),
            _store(history, "two", [], {"app": BOTH_RAN}, capsys, change),
        ]
    refused = [warning.count("Unreadable tool_runs row") for warning in warnings]
    assert refused[which] == 1 and refused[1 - which] == (1 if same else 0)
    assert _record(history, which)[0] == 0
    place = "last" if which and not same else "first"
    _none_of_the_six_is_resolved(history, place, capsys, export)


@pytest.mark.parametrize("value", ["", *BLANK.values()], ids=["empty", *BLANK])
@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize(
    "column,kind",
    [
        ("tool", "no scanner name"),
        ("target", "no target"),
        ("target_type", "no target type"),
    ],
)
def test_an_empty_name_makes_a_record_unreadable(
    history, which, column, kind, value, capsys
):
    """Changed in the database afterwards: hadolint has one target fewer."""
    _two_repositories(history, capsys)
    _damage(
        f"UPDATE scan_tool_runs SET {column} = ? "
        "WHERE scan_id = ? AND target = 'app' AND tool = 'hadolint'",
        value,
        history.sources[which],
    )(history)
    for command in COMPARISONS:
        code, _out, err = compare(history, capsys, command)
        wanted = unread(history.sources[which], kind)
        assert (code, err.splitlines()) == (1, [wanted])
    assert trend_and_change(history, capsys) == [("insufficient_data", 0)] * 2


@pytest.mark.parametrize("state", ["RAN", "done", ""])
@pytest.mark.parametrize("which", [0, 1])
def test_a_state_that_is_none_makes_a_record_unreadable(history, which, state, capsys):
    """The table refuses it. In the first scan the row was dropped without a word, and
    hadolint judged by `other` alone."""
    _two_repositories(history, capsys)
    _damage(
        "UPDATE scan_tool_runs SET state = ? "
        "WHERE scan_id = ? AND target = 'app' AND tool = 'hadolint'",
        state,
        history.sources[which],
    )(history)
    for command in COMPARISONS:
        code, _out, err = compare(history, capsys, command)
        wanted = unread(history.sources[which], "not a state")
        assert (code, err.splitlines()) == (1, [wanted])
    assert trend_and_change(history, capsys) == [("insufficient_data", 0)] * 2


@pytest.mark.parametrize("column", ["seconds", "reason"])
def test_a_first_row_may_hold_what_no_reader_takes(history, column, capsys):
    """Neither says which targets the scanner had."""
    timed_out = [failed("hadolint", Reason.TIMED_OUT, kept=6), ran("shellcheck")]
    second = {"app": [FAILED, ran("shellcheck")], "other": BOTH_RAN}
    history.add(SIX_IN_APP, {"app": timed_out, "other": BOTH_RAN})
    history.add([], second)
    before = history_diff(history, capsys), metrics(history, capsys)
    assert sizes(before[0]) == (0, 0, 6, 0) and "message" not in before[1]
    _damage(
        f"UPDATE scan_tool_runs SET {column} = 'of a later version' "
        "WHERE scan_id = ? AND state = 'failed'",
        history.sources[0],
    )(history)
    assert (history_diff(history, capsys), metrics(history, capsys)) == before


# A finding's own row. The table refuses the last two values, so the damage first copies
# it into a table without constraints, which `CREATE TABLE ... AS` makes.
WITHOUT_CONSTRAINTS = """
CREATE TABLE copied AS SELECT * FROM findings;
DROP TABLE findings;
CREATE TABLE findings AS SELECT * FROM copied;
DROP TABLE copied;
"""
BAD_RULES = {
    "tool": "UPDATE findings SET tool = CAST(tool AS BLOB)",
    "severity": "UPDATE findings SET severity = CAST(severity AS BLOB)",
    "rule-id": "UPDATE findings SET rule_id = NULL",
}


@pytest.mark.parametrize("name", BAD_RULES)
def test_no_top_rules_when_a_value_of_theirs_is_not_text(
    history, name, tmp_path, capsys
):
    two(history, HADOLINT, HADOLINT, BOTH_RAN)
    with closing(sqlite3.connect(history.database)) as conn:
        if name != "tool":
            conn.executescript(WITHOUT_CONSTRAINTS)
        conn.execute(f"{BAD_RULES[name]} WHERE fingerprint = 'h1'")
        conn.commit()

    prom = tmp_path / "rules.prom"
    shown = [
        said(history, capsys, "trends", "analyze", "--verbose"),
        said(history, capsys, "trends", "analyze", "--format", "json"),
        said(history, capsys, "history", "trends"),
        said(history, capsys, "history", "trends", "--json"),
    ]
    said(history, capsys, "trends", "analyze", "--export-prometheus", str(prom))
    shown.append(prom.read_text(encoding="utf-8"))
    assert all("b'" not in text for text in shown)
    assert "jmo_rule_findings" not in shown[4] and "RULE-" not in shown[0]
    assert json.loads(shown[1])["top_rules"] == []
    # `jmo history trends` does not read the scanner of a rule.
    rules = json.loads(shown[3])["top_rules"]
    assert len(rules) == (3 if name == "tool" else 0)
    assert ("RULE-" in shown[2]) == (name == "tool")

    where = ["--history-db", str(history.database)]
    assert history.jmo("trends", "analyze", *where) == 0
    (line,) = capsys.readouterr().err.splitlines()
    warning = (
        "The top rules could not be read (a value is not text), so none are listed"
    )
    assert json.loads(line)["msg"] == warning


def _rate(value, scan_id) -> None:
    return _damage("UPDATE findings SET severity = ? WHERE scan_id = ?", value, scan_id)


@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("value", [b"CRITICAL", "UNRATED", "critical"], ids=str)
def test_no_trend_by_a_severity_of_no_name(history, value, which, capsys, export):
    """The same finding in two healthy scans read as one CRITICAL fewer, or more."""
    two(history, [CRITICAL], [CRITICAL], BOTH_RAN)
    _rate(value, history.sources[which])(history)
    name = f"the {['first', 'last'][which]} scan ({history.sources[which][:8]})"
    for found in (metrics(history, capsys), history_trends(history, capsys)):
        assert (found["trend"], found["critical_change"]) == ("insufficient_data", 0)
        assert found["message"] == (
            f"JMo does not know the severity of 1 finding(s) of {name}, so the first "
            "and the last scan cannot be compared"
        )
    assert gauge(export(history, "prometheus"), "jmo_trend_comparable") == "0"
    assert "reduced" not in said(history, capsys, "trends", "insights")
    # The comparison of two named scans follows the ids, and is as before.
    with closing(get_connection(history.database)) as conn:
        assert sizes(compute_diff(conn, *history.sources)) == (0, 0, 0, 1)


def test_which_reason_for_no_trend_comes_first(history, capsys):
    two_without_id(history, [NO_ID], [CRITICAL], BOTH_RAN)
    assert "could not account for" in metrics(history, capsys)["message"]
    _rate("UNRATED", history.sources[1])(history)
    assert "does not know the severity" in metrics(history, capsys)["message"]
    _damage("DELETE FROM scan_tool_runs")(history)
    assert "There is no record of which" in metrics(history, capsys)["message"]


# --- what was left out leaves nothing to count ------------------------------------------

COUNT = re.compile(r"(?i)(resolved|introduced|(remediation|introduction)_rate)\W+[1-9]")
# The six ids as bytes, byte for byte the same; and one of them as a bare prefix.
LOST_IDS = {
    "six": "UPDATE findings SET fingerprint = CAST(fingerprint AS BLOB) "
    "WHERE scan_id = ? AND severity = 'HIGH'",
    "one": "UPDATE findings SET fingerprint = 'cluster-' "
    "WHERE scan_id = ? AND fingerprint = 'six0'",
}


@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("name", LOST_IDS)
def test_no_output_counts_the_counterpart_of_what_was_left_out(
    history, name, which, capsys, export
):
    """The same six in both scans. One scan loses ids, and what the other still has
    read as resolved, or as introduced."""
    two(history, SIX, SIX, BOTH_RAN)
    assert trend_and_change(history, capsys) == [("stable", 0)] * 2
    _damage(LOST_IDS[name], history.sources[which])(history)

    text = said(history, capsys, "trends", "analyze")
    improvement = section(text, "IMPROVEMENT METRICS")
    assert "The comparison could not account for" in improvement
    for label in ("Resolved:", "Introduced:"):
        assert after(improvement, label) == "not counted"
    files = {
        kind: export(history, kind)
        for kind in ("json", "dashboard", "prometheus", "csv", "html", "grafana")
    }
    for found in (
        metrics(history, capsys),
        json.loads(files["json"])["improvement_metrics"],
        json.loads(files["dashboard"])["improvement_metrics"],
    ):
        counts = [found[k] for k in ("resolved", "introduced", "counted")]
        assert counts == [0, 0, False] and found["trend"] == "insufficient_data"
    for rate in ("jmo_remediation_rate", "jmo_introduction_rate"):
        assert gauge(files["prometheus"], rate) == "0.00"
    assert gauge(files["prometheus"], "jmo_trend_comparable") == "0"
    *_, row = csv.DictReader(files["csv"].splitlines())
    assert row["Remediation Rate"] == ""

    # `jmo history trends` has neither of the two.
    in_history = history_trends(history, capsys)
    assert not {"resolved", "introduced", "counted"} & set(in_history)
    for shown in (
        text,
        *files.values(),
        said(history, capsys, "trends", "insights"),
        said(history, capsys, "history", "trends"),
        said(history, capsys, "history", "trends", "--json"),
    ):
        assert COUNT.search(shown) is None, COUNT.search(shown)


def _engine_lines(scans: Scans, capsys, *command: str) -> list[tuple[str, str]]:
    """The level and the text of each line of the log that counts resolved findings."""
    capsys.readouterr()
    assert scans.jmo(*command, "--history-db", str(scans.database)) == 0
    # `jmo diff` prints its summary there too.
    log = [x for x in capsys.readouterr().err.splitlines() if x.startswith("{")]
    lines = [(x["level"], x["msg"]) for x in map(json.loads, log)]
    assert ("INFO", "Building fingerprint indexes") in lines
    return [line for line in lines if re.search(r"\d resolved", line[1])]


@pytest.mark.parametrize("command", [("trends", "analyze"), ("history", "trends")])
def test_no_log_line_of_a_trend_counts_what_it_does_not(history, command, capsys):
    """The engine logged "6 resolved" above "Resolved: not counted"."""
    two(history, SIX, SIX, BOTH_RAN)
    _damage(LOST_IDS["six"], history.sources[1])(history)
    assert _engine_lines(history, capsys, *command, "--log-level", "INFO") == []
    # It is there for who looks for it.
    line = "Classification: 0 new, 6 resolved, 0 not checked, 0 unchanged"
    debug = _engine_lines(history, capsys, *command, "--log-level", "DEBUG")
    assert debug == [("DEBUG", line)]


@pytest.mark.parametrize("command", COMPARISONS)
def test_a_comparison_of_two_scans_still_logs_its_counts(history, command, capsys):
    two(history, [*SIX, KEPT], [KEPT], BOTH_RAN)
    first, second = history.sources
    ids = ["--scan", first, "--scan", second] if command == "diff" else [first, second]
    logged = _engine_lines(
        history, capsys, *command.split(), *ids, "--log-level", "INFO"
    )
    line = "Classification: 0 new, 6 resolved, 0 not checked, 1 unchanged"
    assert logged == [("INFO", line)]


UNRATED = (
    "UPDATE findings SET severity = 'UNRATED' WHERE scan_id = ? AND severity = 'LOW'"
)
UNRECORDED = "DELETE FROM scan_tool_runs WHERE scan_id = ?"
OTHER_REASONS = {
    "severity": (UNRATED, "JMo does not know the severity of"),
    "record": (UNRECORDED, "There is no record of which scanners ran in"),
}


@pytest.mark.parametrize("beside", [0, 1])
@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("name", OTHER_REASONS)
def test_nothing_is_counted_whichever_reason_is_given(
    history, name, which, beside, capsys
):
    """The message names another reason, and the ids are lost all the same."""
    two(history, [*SIX, KEPT], [*SIX, KEPT], BOTH_RAN)
    change, message = OTHER_REASONS[name]
    _damage(LOST_IDS["six"], history.sources[which])(history)
    _damage(change, history.sources[beside])(history)
    found = metrics(history, capsys)
    assert found["message"].startswith(message)
    counts = [found[k] for k in ("resolved", "introduced", "counted")]
    assert counts == [0, 0, False]
    # Still told: without a record of either scan, the first scan's six are not checked.
    assert found["unchecked"] == (6 if name == "record" and which == 1 else 0)


@pytest.mark.parametrize(
    "change,which,counts",
    [
        (None, 0, [1, 2, 0]),
        (UNRATED, 0, [1, 2, 0]),
        (UNRATED, 1, [1, 2, 0]),
        (UNRECORDED, 0, [0, 2, 1]),
        (UNRECORDED, 1, [0, 2, 1]),
    ],
    ids=["comparable", "severity-0", "severity-1", "record-0", "record-1"],
)
def test_the_counts_stand_when_every_finding_has_its_place(
    history, change, which, counts, capsys, export
):
    """The controls. A window that cannot be compared can still have counted."""
    fixed, *new = (finding(f, "shellcheck", "HIGH") for f in ("fixed", "n1", "n2"))
    two(history, [fixed, KEPT], [KEPT, *new], BOTH_RAN)
    if change:
        _damage(change, history.sources[which])(history)
    for found in (
        metrics(history, capsys),
        json.loads(export(history, "dashboard"))["improvement_metrics"],
    ):
        keys = ("resolved", "introduced", "unchecked")
        assert [found[k] for k in keys] == counts and "counted" not in found
        assert ("message" in found) == bool(change)
    text = said(history, capsys, "trends", "analyze")
    improvement = section(text, "IMPROVEMENT METRICS")
    labels = ("Resolved:", "Introduced:", "Not checked:")
    assert [after(improvement, x) for x in labels] == [str(n) for n in counts]


def untyped(column: str) -> str:
    """The table with no type for a column. With one, a number is kept as text."""
    return f"""
    ALTER TABLE findings RENAME COLUMN {column} TO was;
    ALTER TABLE findings ADD COLUMN {column};
    UPDATE findings SET {column} = was;
    """


# An id that matches nothing, as the engine counts it. The table refuses the first.
NO_USABLE_ID = {
    "null": "NULL",
    "blob": "x'6331'",
    "empty": "''",
    "prefix": "'cluster-'",
    # Another number for each finding, so that only their type is wrong.
    "integer": "rowid",
    "real": "rowid + 0.5",
}


@pytest.fixture(params=[(n, i) for n in NO_USABLE_ID for i in (0, 1)], ids=str)
def without_id(history, request):
    """Both scans hold the same findings, and one has lost the ids of two."""
    name, which = request.param
    raw = {"context": {"duplicates": [{"id": "named"}]}}
    lost = [finding(f"lost{i}", "hadolint", "HIGH", raw=raw) for i in range(2)]
    two(history, [*lost, KEPT], [*lost, KEPT], BOTH_RAN)
    with closing(sqlite3.connect(history.database)) as conn:
        conn.executescript(WITHOUT_CONSTRAINTS)
        if name in ("integer", "real"):
            conn.executescript(untyped("fingerprint"))
        rows, scan_id = "scan_id = ? AND severity = 'HIGH'", (history.sources[which],)
        change = f"UPDATE findings SET fingerprint = {NO_USABLE_ID[name]} WHERE {rows}"
        conn.execute(change, scan_id)
        conn.commit()
        kinds = conn.execute(
            f"SELECT typeof(fingerprint) FROM findings WHERE {rows}", scan_id
        ).fetchall()
    assert kinds == [("text" if name in ("empty", "prefix") else name,)] * 2
    return history, which


REPORTS = [f"diff --format {kind}" for kind in ("json", "md", "html", "sarif")]


# --- the checks of a stored scan ----------------------------------------------------------

HADOLINT_IN_APP = "scan_id = ? AND target = 'app' AND tool = 'hadolint'"
FREE_ROWS = WITHOUT_CONSTRAINTS.replace("findings", "scan_tool_runs")
FREE_FINDINGS = WITHOUT_CONSTRAINTS
AS_BYTES = "SET scan_id = CAST(scan_id AS BLOB) WHERE"
AGAIN = "INSERT INTO scan_tool_runs SELECT"
NOT_ONE = (
    "the stored rows on its scanners cannot be read (two for one scanner and target)"
)
NO_REASON = NOT_ONE.replace("two for one scanner and target", "a reason is missing, or is one too many")  # fmt: skip
CANNOT = "so the two scans cannot be compared"
# What is done to the table first, the change to one of the two scans, and what the
# commands say. The six are in `app`, where hadolint failed in the second scan.
BROKEN_SCANS = {
    "R1-scanner": (
        "",
        f"UPDATE scan_tool_runs {AS_BYTES} {HADOLINT_IN_APP}",
        f"a row in scan_tool_runs has its id as bytes, {CANNOT}",
    ),
    "R1-finding": (
        "",
        f"UPDATE findings {AS_BYTES} scan_id = ? AND fingerprint = 'six0'",
        f"a row in findings has its id as bytes, {CANNOT}",
    ),
    "R2-another-row": (
        FREE_ROWS,
        f"{AGAIN} scan_id, target, target_type, tool, 'ran', NULL, 1, 0, 1, NULL "
        f"FROM scan_tool_runs WHERE {HADOLINT_IN_APP}",
        NOT_ONE,
    ),
    "R2-the-same-row": (
        FREE_ROWS,
        f"{AGAIN} * FROM scan_tool_runs WHERE {HADOLINT_IN_APP}",
        NOT_ONE,
    ),
    **{
        f"R3-{state}-{reason}": (
            "",
            f"UPDATE scan_tool_runs SET state = '{state}', reason = {reason} "
            f"WHERE {HADOLINT_IN_APP}",
            NO_REASON,
        )
        for state, reason in (
            ("skipped", "NULL"),
            ("failed", "NULL"),
            ("ran", "'timed out'"),
        )
    },
    "R6-the-payload-as-bytes": (
        "",
        "UPDATE findings SET raw_finding = CAST(raw_finding AS BLOB) "
        "WHERE scan_id = ? AND fingerprint = 'six0'",
        f"the scanner output stored with 1 finding(s) is not text, {CANNOT}",
    ),
    "R4-the-same-id": (
        FREE_FINDINGS,
        "UPDATE findings SET fingerprint = 'six1' "
        "WHERE scan_id = ? AND fingerprint = 'six0'",
        f"1 finding(s) repeat the id of another, {CANNOT}",
    ),
    # `kept` beside `cluster-kept`: a merged finding takes the place of its first one.
    "R4-the-id-of-a-merged-one": (
        "",
        "UPDATE findings SET fingerprint = 'cluster-six1' "
        "WHERE scan_id = ? AND fingerprint = 'six0'",
        f"1 finding(s) repeat the id of another, {CANNOT}",
    ),
}


@pytest.mark.parametrize("name", BROKEN_SCANS)
@pytest.mark.parametrize("which", [0, 1])
def test_a_scan_that_breaks_a_check_is_not_compared(
    history, name, which, capsys, export
):
    """In the first scan and in the last: one line, no trend, and nothing resolved."""
    free, change, why = BROKEN_SCANS[name]
    both = {"app": BOTH_RAN, "other": BOTH_RAN}
    history.add(SIX_IN_APP, both)
    history.add(SIX_IN_APP, both if "R4" in name else both | {"app": APP_FAILED})
    assert metrics(history, capsys)["trend"] == "stable"
    with closing(sqlite3.connect(history.database)) as conn:
        conn.executescript(free)
        conn.execute("PRAGMA ignore_check_constraints = ON")
        assert conn.execute(change, (history.sources[which],)).rowcount == 1
        conn.commit()

    _is_not_compared(history, which, why, capsys, export)


def _is_not_compared(scans: Scans, which: int, why: str, capsys, export) -> None:
    """By no command: the three that name two scans say why, and the trends have none."""
    line = f"Error: Scan {scans.sources[which][:8]}: {why}"
    for command in (*COMPARISONS, "history diff --json", *REPORTS):
        code, out, err = compare(scans, capsys, command)
        assert (code, err.splitlines(), out) == (1, [line], ""), command
    assert trend_and_change(scans, capsys) == [("insufficient_data", 0)] * 2
    message = "The first and the last scan could not be compared (ValueError)"
    found = metrics(scans, capsys)
    for each in (found, history_trends(scans, capsys)):
        assert each["message"] == message
    counts = [found[k] for k in ("resolved", "introduced", "counted")]
    assert counts == [0, 0, False]
    assert gauge(export(scans, "prometheus"), "jmo_trend_comparable") == "0"


NO_TEXT = {
    "bytes": ("", "CAST(raw_finding AS BLOB)", "blob"),
    "too-deep-as-bytes": ("", f"CAST('{TOO_DEEP}' AS BLOB)", "blob"),
    "a-number": (untyped("raw_finding"), "7", "integer"),
    "a-fraction": (untyped("raw_finding"), "1.5", "real"),
}
# More digits than Python reads as a whole number under `digit_limit`.
LONG = "7" * 5000


@pytest.fixture
def digit_limit():
    """Python's default, whatever this process was started with: 0 is no limit."""
    before = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(4300)
    yield
    sys.set_int_max_str_digits(before)


def _six_fixed_and_one_kept(history, capsys, free, value, which) -> str:
    """Six are resolved. Then the one that stayed gets another payload in one of the
    two scans: SQLite's name for its type."""
    two(history, [*SIX, KEPT], [KEPT], BOTH_RAN)
    assert trend_and_change(history, capsys) == [("improving", -6)] * 2
    where = "WHERE scan_id = ? AND fingerprint = 'kept'"
    scan_id = (history.sources[which],)
    with closing(sqlite3.connect(history.database)) as conn:
        conn.executescript(free)
        change = f"UPDATE findings SET raw_finding = {value} {where}"
        assert conn.execute(change, scan_id).rowcount == 1
        conn.commit()
        kind = f"SELECT typeof(raw_finding) FROM findings {where}"
        return conn.execute(kind, scan_id).fetchone()[0]


@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("name", NO_TEXT)
def test_a_payload_that_is_not_text_ends_a_comparison(
    history, name, which, capsys, export
):
    """It counted as empty, and the six resolved. As text, the second is too deep."""
    free, value, kind = NO_TEXT[name]
    assert _six_fixed_and_one_kept(history, capsys, free, value, which) == kind
    why = f"the scanner output stored with 1 finding(s) is not text, {CANNOT}"
    _is_not_compared(history, which, why, capsys, export)
    # And how many there are.
    _damage("UPDATE findings SET raw_finding = CAST(raw_finding AS BLOB)")(history)
    _code, _out, err = compare(history, capsys, "history diff")
    assert "stored with 7 finding(s) is not text" in err


# Python's reader comes to its depth limit before it comes to the `x`.
NESTED_TOO_DEEP = {"json": TOO_DEEP, "no-json": "[" * 100_000 + "x"}


@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("name", NESTED_TOO_DEEP)
def test_a_payload_nested_too_deep_ends_a_comparison(
    history, name, which, capsys, export
):
    """Whether or not it is JSON (R6). Nothing is resolved then."""
    value = f"'{NESTED_TOO_DEEP[name]}'"
    assert _six_fixed_and_one_kept(history, capsys, "", value, which) == "text"
    for command in (*COMPARISONS, "history diff --json", *REPORTS):
        code, out, err = compare(history, capsys, command)
        (line,) = err.splitlines()
        assert (code, out) == (1, "") and line.startswith("Error "), command
        # The rest of the message is another one in Python 3.14.
        assert "while decoding a JSON" in line, command
    assert trend_and_change(history, capsys) == [("insufficient_data", 0)] * 2
    message = "The first and the last scan could not be compared (RecursionError)"
    found = metrics(history, capsys)
    for each in (found, history_trends(history, capsys)):
        assert each["message"] == message
    counts = [found[k] for k in ("resolved", "introduced", "counted")]
    assert counts == [0, 0, False]
    assert gauge(export(history, "prometheus"), "jmo_trend_comparable") == "0"


PLAIN_PAYLOADS = {
    "null": "NULL",
    "no-json": "'{'",
    "nested-and-no-json": "'[[[[[x'",
    # The column makes a text of it.
    "a-number": "7",
    "a-long-number": f"""'{{"serial": {LONG}}}'""",
    "long-and-no-json": f"'{LONG}x'",
}


@pytest.mark.usefixtures("digit_limit")
@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("name", ["encrypted", "as-is", *PLAIN_PAYLOADS])
def test_a_payload_that_is_text_or_nothing_is_compared(
    history, name, which, monkeypatch, capsys
):
    value, kind = PLAIN_PAYLOADS.get(name, "raw_finding"), "text"
    if name == "encrypted":
        pytest.importorskip("cryptography.fernet")
        monkeypatch.setenv("JMO_ENCRYPTION_KEY", "a key for this test")
        value = f"'{encrypt_raw_finding('{}')}'"
    elif name == "null":
        kind = "null"
    assert _six_fixed_and_one_kept(history, capsys, "", value, which) == kind
    assert sizes(history_diff(history, capsys)) == (0, 6, 0, 1)
    assert trend_and_change(history, capsys) == [("improving", -6)] * 2
    for command in COMPARISONS:
        assert compare(history, capsys, command)[0] == 0
    found = metrics(history, capsys)
    assert found["resolved"] == 6 and "counted" not in found


def _with_payload(payload: str | None) -> dict:
    """The finding that a stored row with this payload is read as."""
    names = ("fingerprint", "severity", "rule_id", "tool", "path", "message")
    row = dict.fromkeys(names, "x") | {"raw_finding": payload}
    (found,) = DiffEngine._findings_from_rows([row])
    return found


@pytest.mark.parametrize("text", ["[[[[[x", "{", f"{LONG}x"])
def test_another_text_that_is_no_json_is_an_empty_payload(text, digit_limit):
    assert _with_payload(text) == _with_payload(None)


def test_a_long_number_is_read_as_its_digits(digit_limit):
    """And what stands beside it as before."""
    beside = '"small": [3, -0, 1.5, 1e3], "context": {"duplicates": [{"id": "c1"}]}'
    found = _with_payload(f'{{"long": [{LONG}, -{LONG}], {beside}}}')
    assert found["long"] == [LONG, f"-{LONG}"]
    assert found["small"] == [3, 0, 1.5, 1000.0]
    assert found["context"] == {"duplicates": [{"id": "c1"}]}


@pytest.mark.usefixtures("digit_limit")
@pytest.mark.parametrize("which", [0, 1])
def test_a_long_number_beside_the_names_of_a_payload(history, which, capsys):
    """The merged finding is still matched by what its payload names."""
    scans = [[CRITICAL], [CRITICAL]]
    scans[which] = [naming("merged", "c1")]
    two(history, *scans, BOTH_RAN)
    long = f'{{"context": {{"duplicates": [{{"id": "c1"}}]}}, "serial": {LONG}}}'
    change = "UPDATE findings SET raw_finding = ? WHERE fingerprint = 'merged'"
    _damage(change, long)(history)
    assert sizes(history_diff(history, capsys)) == (0, 0, 0, 1)
    assert history.json(capsys)["statistics"]["total_resolved"] == 0


# The commands in a process of its own, because Python reads its limit when it starts.
CHILD = """
import contextlib, io, json, sys
from tests.scan_records import Scans
said = []
for argv in json.loads(sys.argv[1]):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = Scans.jmo(*argv)
    said.append([code, out.getvalue(), err.getvalue()])
print(json.dumps(said))
"""


def with_limit(digits: int, *commands: list[str]) -> list[str]:
    """What each command prints where Python reads whole numbers up to so many digits."""
    done = subprocess.run(
        [sys.executable, "-c", CHILD, json.dumps(commands)],
        env=os.environ | {"PYTHONINTMAXSTRDIGITS": str(digits)},
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    printed = json.loads(done.stdout)
    for code, _out, err in printed:
        assert code == 0 and "Error" not in err and "not stored" not in err, err
    return [out for _code, out, _err in printed]


@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("digits,writer,reader", [(700, 4300, 640), (5000, 6000, 4300)])
def test_a_number_that_the_writer_could_read_ends_no_comparison(
    history, digits, writer, reader, which
):
    """Two healthy scans, stored where Python reads longer numbers than here."""
    where = ["--history-db", str(history.database)]
    stores = []
    for n, findings in enumerate(([*SIX, KEPT], [KEPT])):
        folder = write_scan(history.tmp_path / str(n), findings, {"app": BOTH_RAN})
        stores.append(["history", "store", "--results-dir", str(folder), *where])
        if n == which:
            path = folder / "summaries" / "findings.json"
            text = path.read_text(encoding="utf-8")
            assert text.count('"code": "kept"') == 1
            long = f'"serial": {"7" * digits}'
            path.write_text(text.replace('"code": "kept"', long), encoding="utf-8")
    with_limit(writer, *stores)
    with closing(sqlite3.connect(history.database)) as conn:
        ids = [row[0] for row in conn.execute("SELECT id FROM scans ORDER BY rowid")]
        kept = "SELECT typeof(raw_finding), length(raw_finding) > ? FROM findings"
        kept += " WHERE scan_id = ? AND fingerprint = 'kept'"
        assert conn.execute(kept, (digits, ids[which])).fetchone() == ("text", 1)
    for n, scan_id in enumerate(ids, start=1):
        history.sources.append(scan_id)
        history._set_time(n)

    by_flag = ["--scan", ids[0], "--scan", ids[1], "--format", "json"]
    in_history, compared, diff, analyzed, trends = with_limit(
        reader,
        ["history", "diff", *ids, "--json", *where],
        ["trends", "compare", *ids, *where],
        ["diff", *by_flag, *where],
        ["trends", "analyze", "--format", "json", *where],
        ["history", "trends", "--json", *where],
    )
    assert sizes(json.loads(in_history)) == (0, 6, 0, 1)
    assert after(compared, "Resolved:") == "6"
    assert json.loads(diff)["statistics"]["total_resolved"] == 6
    for document in (json.loads(analyzed), json.loads(trends)):
        found = document["improvement_metrics"]
        assert (found["trend"], found["total_change"]) == ("improving", -6)


@pytest.mark.parametrize("name", ["first", "last", "none"])
def test_a_table_without_the_payload_column_ends_a_comparison(
    history, name, capsys, export
):
    """Unless there is no finding to have one."""
    findings = {"first": ([*SIX, KEPT], [KEPT]), "last": ([], [KEPT]), "none": ([], [])}
    two(history, *findings[name], BOTH_RAN)
    _damage("ALTER TABLE findings RENAME COLUMN raw_finding TO was")(history)
    if name == "none":
        assert sizes(history_diff(history, capsys)) == (0, 0, 0, 0)
        assert trend_and_change(history, capsys) == [("stable", 0)] * 2
        return
    why = f"the findings table has no raw_finding column, {CANNOT}"
    _is_not_compared(history, int(name == "last"), why, capsys, export)


def test_a_repository_and_an_image_of_one_name_are_two_targets(history, capsys):
    """So their two rows on hadolint are no row too many."""
    image = {"target": "app", "target_type": "image"}
    first = {"app": BOTH_RAN, "other": BOTH_RAN}
    then = first | {"app": APP_FAILED}
    for name, findings, targets in (("one", SIX_IN_APP, first), ("two", [], then)):
        assert not _store(history, name, findings, targets, capsys, image, "other")
    assert sizes(history_diff(history, capsys)) == (0, 0, 6, 0)
    assert trend_and_change(history, capsys) == [("stable", 0)] * 2


def test_a_database_without_the_scanners_table_is_not_refused(history, capsys):
    """Of v1.x: JMo cannot tell, and says so as before."""
    two(history, HADOLINT, [], BOTH_RAN)
    _damage("DROP TABLE scan_tool_runs")(history)
    for command in COMPARISONS:
        assert compare(history, capsys, command)[0] == 0
    assert sizes(history_diff(history, capsys)) == (0, 0, 3, 0)
    assert "There is no record of which" in metrics(history, capsys)["message"]


# An id in a `findings.json` that was changed by hand, as JSON.
BAD_IDS = {
    "null": "null",
    "empty": '""',
    "prefix": '"cluster-"',
    "number": "7",
    "true": "true",
    "list": '["six0"]',
    "not-utf8": '"\\udcff"',
    "repeat": '"six5"',
    "merged-repeat": '"cluster-six5"',
}


@pytest.mark.parametrize("name", BAD_IDS)
@pytest.mark.parametrize("count", [1, 6])
@pytest.mark.parametrize("which", [0, 1])
def test_findings_that_are_not_stored_leave_no_record(
    history, name, count, which, capsys, export
):
    """Both scans found the six, and hadolint ran. Without the ones that a scan could
    not store, they read as resolved, or its record vouched for what was not there."""
    text = json.dumps({"meta": {}, "findings": SIX_IN_APP})
    for i in range(count):
        text = text.replace(f'"id": "six{i}"', f'"id": {BAD_IDS[name]}')
    both = {"app": BOTH_RAN}
    warnings = [
        _store(history, x, SIX_IN_APP, both, capsys, document=text if hit else None)
        for x, hit in (("one", which == 0), ("two", which == 1))
    ]
    # Of six that all have the id of the sixth, one is stored.
    lost = 5 if "repeat" in name and count == 6 else count
    assert warnings[1 - which] == ""
    assert warnings[which].count("Scan ") == 2
    assert f"{lost} of its findings were not stored, so it is stored" in warnings[which]
    cause = "repeated an id already" if "repeat" in name else "had no id and were"
    assert f"{lost} finding(s) {cause}" in warnings[which]
    assert [_record(history, i) for i in (which, 1 - which)] == [
        (0, ["app"]),
        (2, ["app"]),
    ]
    # What the first scan left behind is new in the last.
    counts = {"new": 0, "unchecked": lost} if which else {"new": lost, "unchecked": 0}
    place = ["first", "last"][which]
    _none_of_the_six_is_resolved(history, place, capsys, export, **counts)


SIX_AS_TEXT = json.dumps(SIX_IN_APP)[1:-1]
NO_LIST = [
    *("null", "false", "7", '"x"', "{}", '{"meta": {}}'),
    *(f'{{"findings": {x}}}' for x in ("{}", '""', "null", "false", "7", '"oops"')),
    '{"findings": {"a": 1}}',
]
NOT_ALL_FINDINGS = [
    f"[{SIX_AS_TEXT}, null]",
    f'["x", {SIX_AS_TEXT}]',
    f'{{"meta": {{}}, "findings": [{SIX_AS_TEXT}, []]}}',
]


@pytest.mark.parametrize(
    "document", [*NO_LIST, *NOT_ALL_FINDINGS], ids=[*NO_LIST, "null", "text", "list"]
)
@pytest.mark.parametrize("which", [0, 1])
def test_a_document_that_is_no_list_of_findings_leaves_no_record(
    history, document, which, capsys, export
):
    both = {"app": BOTH_RAN}
    warnings = [
        _store(history, x, SIX_IN_APP, both, capsys, document=document if hit else None)
        for x, hit in (("one", which == 0), ("two", which == 1))
    ]
    none = document in NO_LIST
    why = "its findings are not a list" if none else "1 of its findings were not stored"
    assert warnings[1 - which] == "" and warnings[which].count("Scan ") == 1
    assert f"{why}, so it is stored without a record of which" in warnings[which]
    assert _record(history, which) == (0, ["app"])
    counts = {("unchecked" if which else "new"): 6 if none else 0}
    place = ["first", "last"][which]
    _none_of_the_six_is_resolved(
        history, place, capsys, export, **{"new": 0, "unchecked": 0} | counts
    )


@pytest.mark.parametrize("document", ["[]", '{"meta": {}, "findings": []}', None])
def test_a_scan_that_found_nothing_has_its_record(history, document, capsys):
    """Both shapes: the six were fixed, and nothing is said of it."""
    both = {"app": BOTH_RAN}
    bare = None if document is None else f"[{SIX_AS_TEXT}]"
    assert _store(history, "one", SIX_IN_APP, both, capsys, document=bare) == ""
    assert _store(history, "two", [], both, capsys, document=document) == ""
    assert sizes(history_diff(history, capsys)) == (0, 6, 0, 0)
    assert trend_and_change(history, capsys) == [("improving", -6)] * 2


ATTEMPTS, SECONDS, EXIT = '"attempts": 0', '"seconds": 0.0', '"exit_code": null'
ROW = json.dumps({"target": "app", "target_type": "repo"} | BOTH_RAN[0].to_dict())
BIG = (f'"attempts": {2**53}', f'"attempts": {2**53 + 1}.0')
# As a scan does not write it, and as the number that it is not.
NOT_THE_NUMBER = {
    "rounds-to-one": (ATTEMPTS, '"attempts": 1.0000000000000001'),
    "below-zero": (SECONDS, '"seconds": -1e-400'),
    "too-long-to-write-out": (ATTEMPTS, '"attempts": 1e1000000'),
    "no-decimal-holds-it": (ATTEMPTS, '"attempts": 1e99999999999999999999'),
    "two-rows-one-apart": (
        ROW,
        ", ".join(ROW.replace(ATTEMPTS, attempts) for attempts in BIG),
    ),
}


@pytest.mark.parametrize("name", NOT_THE_NUMBER)
@pytest.mark.parametrize("which", [0, 1])
def test_a_number_is_read_as_it_is_written(history, name, which, capsys, export):
    changes = [None, None]
    changes[which] = NOT_THE_NUMBER[name]
    both = {"app": BOTH_RAN}
    warnings = [
        _store(history, "one", SIX_IN_APP, both, capsys, changes[0]),
        _store(history, "two", [], both, capsys, changes[1]),
    ]
    assert "Unreadable tool_runs row" in warnings[which]
    assert warnings[1 - which] == "" and _record(history, which) == (0, ["app"])
    place = ["first", "last"][which]
    _none_of_the_six_is_resolved(history, place, capsys, export)


@pytest.mark.parametrize(
    "change",
    [
        *((EXIT, f'"exit_code": {x}') for x in ("0.0", "2.0", "2e0")),
        (ATTEMPTS, '"attempts": 1.0'),
        (ROW, f"{ROW}, {ROW.replace(ATTEMPTS, ATTEMPTS + '.0')}"),
    ],
    ids=["0.0", "2.0", "2e0", "attempts", "the-same-row"],
)
def test_a_whole_number_may_be_written_as_a_decimal(history, change, capsys):
    both = {"app": BOTH_RAN}
    assert _store(history, "one", SIX_IN_APP, both, capsys) == ""
    assert _store(history, "two", [], both, capsys, change) == ""
    assert _record(history, 1) == (2, ["app"])
    assert trend_and_change(history, capsys) == [("improving", -6)] * 2


@pytest.mark.parametrize("command", [*COMPARISONS, "history diff --json", *REPORTS])
def test_a_finding_without_a_usable_id_ends_a_comparison(
    without_id, command, tmp_path, capsys
):
    """It was left out with a warning, and its counterpart read as resolved."""
    scans, which = without_id
    report = tmp_path / "report"
    flags = ["--output", str(report)] if command in REPORTS else []
    code, out, err = compare(scans, capsys, command, *flags)
    line = (
        f"Error: Scan {scans.sources[which][:8]}: 2 finding(s) have no usable id, so "
        "the two scans cannot be compared"
    )
    assert (code, err.splitlines(), out) == (1, [line], "")
    assert not report.exists()


def test_no_trend_when_a_finding_has_no_usable_id(without_id, capsys):
    scans, which = without_id
    assert trend_and_change(scans, capsys) == [("insufficient_data", 0)] * 2
    lost = f"account for 2 finding(s) of the {['first', 'last'][which]} scan"
    found = metrics(scans, capsys)
    for each in (found, history_trends(scans, capsys)):
        assert f"The comparison could not {lost}" in each["message"]
    # The two that kept their ids read as resolved, or as introduced.
    counts = [found[k] for k in ("resolved", "introduced", "counted")]
    assert counts == [0, 0, False]


@pytest.mark.parametrize(
    "module,command",
    [(history_commands, ("history", "diff")), (trend_commands, ("trends", "compare"))],
)
def test_a_comparison_that_fails_closes_the_database(
    history, module, command, monkeypatch
):
    """The wizard runs the command in its own process, which goes on."""
    two(history, HADOLINT, [], NO_DOCKERFILE)
    _damage_a_row(history)
    opened = []

    def connect(*args, **kwargs):
        opened.append(get_connection(*args, **kwargs))
        return opened[-1]

    monkeypatch.setattr(module, "get_connection", connect)
    where = ["--history-db", str(history.database)]
    assert history.jmo(*command, *history.sources, *where) == 1
    (conn,) = opened
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        conn.execute("SELECT 1")


def test_one_scan_named_twice_is_one_scan(four, capsys):
    whole = four.sources[0]
    flags = ["trends", "analyze", "--format", "json", "--scan-ids"]
    document = json.loads(said(four, capsys, *flags, whole, whole[:13]))
    assert document["metadata"]["scan_count"] == len(document["scans"]) == 1
    found = document["improvement_metrics"]
    assert (found["trend"], found["scan_count"]) == ("insufficient_data", 1)
    assert found["message"] == "Need at least 2 scans for trend analysis"
    # Beside another one it is still there once.
    ids = [whole, four.sources[1], whole[:13]]
    document = json.loads(said(four, capsys, *flags, *ids))
    assert [s["id"] for s in document["scans"]] == four.sources[:2]


def test_one_scan_has_no_rate_and_nothing_to_compare(history, export):
    history.add(HADOLINT, {"app": BOTH_RAN})
    (row,) = csv.DictReader(export(history, "csv").splitlines())
    assert (row["Total"], row["Remediation Rate"]) == ("3", "")
    assert gauge(export(history, "prometheus"), "jmo_trend_comparable") == "0"


def test_one_scan_has_no_trend(history, capsys):
    history.add(HADOLINT, {"app": BOTH_RAN})
    found = metrics(history, capsys)
    assert found["trend"] == "insufficient_data"
    assert found.get("unchecked") == 0
    assert found["unchecked_by_severity"] == dict.fromkeys(SEVERITIES, 0)
    assert found["unchecked_reasons"] == []
    text = said(history, capsys, "trends", "analyze")
    improvement = section(text, "IMPROVEMENT METRICS")
    assert "Need at least 2 scans" in improvement and "STABLE" not in improvement
    assert found["counted"] is False
    assert after(improvement, "Resolved:") == "not counted"


def test_explain_says_what_the_trend_counts(history, capsys):
    capsys.readouterr()
    assert history.jmo("trends", "explain", "trend") == 0
    text = " ".join(capsys.readouterr().out.split())
    assert "did not check again counts as still open" in text
    trends, confidence = text.split("**Confidence Levels:**")
    assert "**INSUFFICIENT DATA**, and every change is 0: <2 scans, or a" in trends
    assert "that the comparison could not account for" in trends
    assert "one with a severity that JMo does not know" in trends
    assert "Insufficient:" not in confidence
    assert "always when the trend is INSUFFICIENT DATA" in confidence
