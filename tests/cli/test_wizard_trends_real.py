"""The wizard's trend analysis against the real commands and a real history.

Each test stores two scans with the product's own `store_scan`, the first without a
branch, and runs the wizard's trend code on them with nothing of the product
mocked: the trend commands, the analyzer and the formatters are the real ones.
Only `input` (so nothing waits) and, where
`run_wizard` is driven, the scan and the tool pre-flight are stood in for.

The older tests in `test_wizard_trends.py` and `tests/unit/test_wizard_trend_flow.py`
mock exactly the parts that were broken, so they passed while the wizard's trend
analysis failed for every user:

- the menu imported `cmd_trends_velocity`, which does not exist, so entries 1 to 5
  and `--analyze-trends` printed "not available";
- compare handed `cmd_trends_compare` a `scan_ids` list it never reads, and listing
  a scan stored without a branch raised `TypeError`;
- the exports called `TrendAnalyzer.analyze_trends` outside its context manager,
  which raises, so no file was written;
- `--analyze-trends` waited for Enter, and with stdin closed the `EOFError` skipped
  the exports that follow it.
"""

from __future__ import annotations

import json
import re
import sqlite3
from contextlib import closing
from itertools import chain, repeat
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from scripts.cli import trend_commands
from scripts.cli.wizard import run_wizard
from scripts.cli.wizard_flows.config_models import WizardConfig
from scripts.cli.wizard_flows.trend_flow import (
    _compare_scans_interactive,
    _export_trends_interactive,
    _run_trend_command_interactive,
    explore_trends_interactive,
    offer_trend_analysis_after_scan,
)
from scripts.core.history_db import store_scan
from tests.scan_records import record_tool_runs

SAMPLE_FINDINGS = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "findings"
    / "sample-findings.json"
)

# Printed by the wizard, never by a trend command that worked.
FAILURE_TEXTS = (
    "not available",
    "Unknown command",
    "failed with exit code",
    "Error:",
    "Trend analysis failed",
)


def _store(results_dir: Path, findings: list[dict], db: Path, branch: str | None):
    summaries = results_dir / "summaries"
    summaries.mkdir(parents=True)
    (summaries / "findings.json").write_text(
        json.dumps({"meta": {}, "findings": findings}), encoding="utf-8"
    )
    return store_scan(results_dir, tools=["semgrep"], db_path=db, branch=branch)


@pytest.fixture
def history(tmp_path, monkeypatch):
    """Two stored scans in `<work>/.jmo/history.db`, the wizard's default place.

    The working folder holds an empty `.git`. The second scan has two findings
    fewer than the first, so there is something resolved to report.
    """
    work = tmp_path / "work"
    (work / ".git").mkdir(parents=True)
    monkeypatch.chdir(work)
    # run_wizard sets this class-level path; put it back afterwards.
    monkeypatch.setattr(WizardConfig, "_custom_db_path", None)

    findings = json.loads(SAMPLE_FINDINGS.read_text(encoding="utf-8"))
    db = work / ".jmo" / "history.db"
    no_branch = _store(tmp_path / "scan1", findings, db, branch=None)
    on_main = _store(tmp_path / "scan2", findings[1:4], db, branch="main")
    with closing(sqlite3.connect(db)) as conn:
        record_tool_runs(conn)
    return SimpleNamespace(db=db, work=work, no_branch=no_branch, on_main=on_main)


def _wizard_stand_ins():
    """The scan and the tool pre-flight of run_wizard, as test_wizard_trends.py has them."""
    tool_manager = mock.MagicMock()
    tool_manager.get_tool_summary.return_value = mock.MagicMock(
        execution_ready=10, platform_applicable=18
    )
    tool_manager.check_tool.return_value = mock.MagicMock(
        installed=True, version="1.0.0", startup_ok=True
    )
    return (
        mock.patch("scripts.cli.wizard.execute_scan", return_value=0),
        mock.patch("scripts.cli.tool_manager.ToolManager", return_value=tool_manager),
    )


def _assert_no_failure(text: str) -> None:
    for failure in FAILURE_TEXTS:
        assert failure not in text, f"{failure!r} in output:\n{text}"


# ============================================================================
# The three commands of the menu, run for real
# ============================================================================


@pytest.mark.parametrize(
    "command, heading",
    [
        ("analyze", "SECURITY TREND ANALYSIS REPORT"),
        ("regressions", "Regression Analysis"),
        ("score", "Security Posture Score"),
    ],
)
def test_trend_command_prints_its_analysis(history, capsys, command, heading):
    with mock.patch("builtins.input", return_value="") as pressed:
        _run_trend_command_interactive(history.db, command, last_n=30)

    out = capsys.readouterr()
    assert heading in out.out
    _assert_no_failure(out.out + out.err)
    # The menu still pauses once, after the analysis.
    pressed.assert_called_once()


def test_the_runner_has_no_developers_command(history, monkeypatch, capsys):
    """Asked for `developers`, the runner says it does not know it, and runs nothing.

    "Top remediators" ran `jmo trends developers`, which ranked people by findings
    they had not resolved; both were removed for 2.0.0.
    """
    ran: list[str] = []

    def spy(name):
        def command(args):
            ran.append(name)
            return 0

        return command

    for name in dir(trend_commands):
        if name.startswith("cmd_trends_"):
            monkeypatch.setattr(trend_commands, name, spy(name))

    with mock.patch("builtins.input", return_value=""):
        _run_trend_command_interactive(history.db, "developers")

    out = capsys.readouterr()
    assert "Unknown command: developers" in out.out
    assert ran == []


# ============================================================================
# Compare and export, against the real code
# ============================================================================


def test_compare_lists_a_scan_without_branch_and_compares(history, capsys):
    # Both are of one second: the list begins with the one stored last.
    with mock.patch("builtins.input", side_effect=["2", "1", ""]):
        _compare_scans_interactive(history.db)

    out = capsys.readouterr()
    _assert_no_failure(out.out + out.err)
    rows = [
        line
        for line in out.out.splitlines()
        if re.match(r"^[12]\s+[0-9a-f]{8}\s", line)
    ]
    assert len(rows) == 2, out.out
    (no_branch_row,) = [row for row in rows if history.no_branch[:8] in row]
    assert "unknown" in no_branch_row
    assert "SCAN COMPARISON" in out.out
    compared = re.findall(r"^Scan [12]: ([0-9a-f]{8})", out.out, re.MULTILINE)
    assert sorted(compared) == sorted([history.no_branch[:8], history.on_main[:8]])
    assert "Resolved: 2" in out.out


def _assert_reports(summaries: Path, html: bool = True, json_: bool = True) -> None:
    if html:
        page = (summaries / "trend_report.html").read_text(encoding="utf-8")
        assert "<title>Trend Analysis Report</title>" in page
        assert page.rstrip().endswith("</html>")
    if json_:
        report = json.loads(
            (summaries / "trend_report.json").read_text(encoding="utf-8")
        )
        assert report["metadata"]["scan_count"] == 2
        assert report["improvement_metrics"]["resolved"] == 2


@pytest.mark.parametrize(
    "answers, html",
    [(["html", "2", "n", ""], True), (["json", "2", ""], False)],
    ids=["html", "json"],
)
def test_menu_export_writes_the_report(history, tmp_path, capsys, answers, html):
    results = tmp_path / "results"
    with mock.patch("builtins.input", side_effect=answers):
        _export_trends_interactive(history.db, str(results))

    out = capsys.readouterr()
    _assert_no_failure(out.out + out.err)
    _assert_reports(results / "summaries", html=html, json_=not html)


@pytest.fixture
def old_history(history):
    """Both scans are 400 days old: of the export's ranges only "All time" holds them."""
    with closing(sqlite3.connect(history.db)) as conn, conn:
        conn.execute("UPDATE scans SET timestamp = timestamp - 400 * 86400")
    return history


@pytest.mark.parametrize("earlier", [None, "a page of an earlier export"])
@pytest.mark.parametrize("fmt", ["html", "json"])
@pytest.mark.parametrize("choice, days", [("1", 7), ("2", 30), ("3", 90)])
def test_export_of_a_range_without_scans(
    old_history, tmp_path, capsys, choice, days, fmt, earlier
):
    """The page said "0.0/100" and "Grade: F", which nobody had measured."""
    summaries = tmp_path / "results" / "summaries"
    page = summaries / "trend_report.html"
    if earlier:
        summaries.mkdir(parents=True)
        page.write_text(earlier, encoding="utf-8")
    answers = chain([fmt, choice], repeat(""))
    with (
        mock.patch("builtins.input", side_effect=answers) as asked,
        mock.patch("scripts.cli.wizard_flows.trend_flow.open_in_browser") as opened,
    ):
        _export_trends_interactive(old_history.db, str(tmp_path / "results"))

    out = capsys.readouterr().out
    report = out.split("=== Generating Trend Report ===")[1]
    found = (
        f"No scans found for the specified criteria (all branches, last {days} days)"
    )
    assert (page.read_text(encoding="utf-8") if page.exists() else None) == earlier
    assert ("No report was written." in report) == (fmt == "html")
    assert ("exported" in report) == (fmt == "json")
    assert found in report.split("exported")[0]
    # The format, the range and the pause: nobody is asked to open a page.
    assert asked.call_count == 3 and not opened.called
    if fmt == "json":
        text = (summaries / "trend_report.json").read_text(encoding="utf-8")
        assert json.loads(text)["metadata"]["status"] == "no_data"


def test_export_of_all_time_writes_the_page(old_history, tmp_path, capsys):
    with mock.patch("builtins.input", side_effect=["html", "4", "n", ""]):
        _export_trends_interactive(old_history.db, str(tmp_path / "results"))
    out = capsys.readouterr().out
    assert "HTML report exported" in out and "No report was written" not in out
    _assert_reports(tmp_path / "results" / "summaries", json_=False)


def test_export_options_write_both_reports(history, capsys):
    scan, tools = _wizard_stand_ins()
    with scan, tools, mock.patch("builtins.input", side_effect=EOFError) as pressed:
        result = run_wizard(yes=True, export_trends_html=True, export_trends_json=True)

    assert result == 0
    out = capsys.readouterr()
    _assert_no_failure(out.out + out.err)
    _assert_reports(history.work / "results" / "summaries")
    pressed.assert_not_called()


# ============================================================================
# --analyze-trends waits for no key, and leaves the exports to run
# ============================================================================


@pytest.mark.parametrize(
    "case, shown",
    [
        ("success", "SECURITY TREND ANALYSIS REPORT"),
        ("non-zero result", "Command failed with exit code 1"),
        ("command raises", "Error: boom"),
        ("import fails", "Trend analysis not available"),
    ],
)
def test_analyze_trends_never_asks_for_a_key(history, monkeypatch, capsys, case, shown):
    if case == "non-zero result":
        monkeypatch.setattr(trend_commands, "cmd_trends_analyze", lambda args: 1)
    elif case == "command raises":

        def boom(args):
            raise RuntimeError("boom")

        monkeypatch.setattr(trend_commands, "cmd_trends_analyze", boom)
    elif case == "import fails":
        # One of the names the function imports goes missing, as velocity was.
        monkeypatch.delattr(trend_commands, "cmd_trends_score")

    scan, tools = _wizard_stand_ins()
    # The wizard swallows an exception from input(), so returning proves
    # nothing: what proves it is that input() was never called.
    with scan, tools, mock.patch("builtins.input", side_effect=EOFError) as pressed:
        result = run_wizard(yes=True, analyze_trends=True)

    assert result == 0
    pressed.assert_not_called()
    out = capsys.readouterr()
    assert shown in out.out
    assert "Trend analysis failed" not in out.out


def test_analyze_trends_and_an_export_still_export(history, capsys):
    scan, tools = _wizard_stand_ins()
    with scan, tools, mock.patch("builtins.input", side_effect=EOFError) as pressed:
        result = run_wizard(yes=True, analyze_trends=True, export_trends_html=True)

    assert result == 0
    pressed.assert_not_called()
    out = capsys.readouterr()
    assert "SECURITY TREND ANALYSIS REPORT" in out.out
    _assert_no_failure(out.out + out.err)
    _assert_reports(history.work / "results" / "summaries", json_=False)


# ============================================================================
# The menu, every entry of it
# ============================================================================


class _StopAtFirstPrompt(Exception):
    pass


def _print_menu(db: Path) -> None:
    """Print the menu, and stop at its first prompt."""
    with mock.patch("builtins.input", side_effect=_StopAtFirstPrompt):
        with pytest.raises(_StopAtFirstPrompt):
            explore_trends_interactive(db, "results")


def _answers(menu_size: int, entry: int):
    """Answer each prompt by what it asks: the entry, then Back."""
    menu = [str(entry), str(menu_size)]
    calls = 0

    def answer(prompt=""):
        nonlocal calls
        calls += 1
        assert calls < 50, "the menu kept asking"
        text = str(prompt)
        if text.startswith(f"Choice (1-{menu_size}) [1]"):
            return menu.pop(0)
        if "baseline scan number" in text:
            return "1"
        if "current scan number" in text:
            return "2"
        if "Open report in browser" in text:
            return "n"
        return ""  # Enter to continue, or the default of an export choice

    return answer


def test_every_menu_entry_runs_and_the_menu_has_no_gap(history, tmp_path, capsys):
    _print_menu(history.db)
    menu_text = capsys.readouterr().out
    menu_lines = re.findall(r"^\s*\[(\d+)\] (.+)$", menu_text, re.MULTILINE)
    entries = [(int(number), label) for number, label in menu_lines]
    choices = re.findall(
        r"^\s+(\d+)\. (\S+)\s+- (.+?)(?: \(default\))?$", menu_text, re.MULTILINE
    )

    assert "velocity" not in menu_text.lower()
    # Top remediators ranked people by findings they had not resolved, and went
    # with `jmo trends developers` for 2.0.0.
    assert len(entries) == 7, menu_text
    assert "remediator" not in menu_text.lower()
    assert "developer" not in menu_text.lower()
    numbers = [number for number, _ in entries]
    assert numbers == list(range(1, len(entries) + 1)), menu_text
    assert "Back" in entries[-1][1]
    assert [key for _, key, _ in choices] == [str(n) for n in numbers]
    assert choices[-1][2] == "Back"

    results = tmp_path / "results"
    outputs = {}
    for number, label in entries[:-1]:
        with (
            mock.patch("builtins.input", side_effect=_answers(len(entries), number)),
            mock.patch(
                "scripts.cli.wizard_flows.trend_flow.open_in_browser"
            ) as browser,
        ):
            explore_trends_interactive(history.db, str(results))
        browser.assert_not_called()
        out = capsys.readouterr()
        outputs[label] = out.out
        _assert_no_failure(out.out + out.err)
        assert "velocity" not in out.out.lower(), label

    assert any("SECURITY TREND ANALYSIS REPORT" in text for text in outputs.values())
    assert any("SCAN COMPARISON" in text for text in outputs.values())
    _assert_reports(results / "summaries", json_=False)


def test_offer_after_a_scan_names_no_velocity(history, capsys):
    with mock.patch("builtins.input", return_value="n"):
        offer_trend_analysis_after_scan("results")

    out = capsys.readouterr().out
    assert "Trend Analysis Available" in out
    assert "velocity" not in out.lower()
    assert "remediator" not in out.lower()
