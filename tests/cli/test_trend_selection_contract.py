"""`jmo trends` must select the scans it says it selected.

Every defect chunk 15 found lives in the *selection* layer -- which rows a
subcommand chooses -- or in how the answer is framed. None was in the
statistics: `score` agreed with an independent SQL computation to the point
throughout. So this file asserts selection and framing, and leaves Mann-Kendall
to `test_trend_analyzer.py`.

Measured on the maintainer's 2214-scan history database before the fix:

* ``--branch`` defaulted to ``main``, which **0** of 2214 scans carry (1852 are
  NULL, 134 are ``dev``, across 29 distinct values). Six of the seven data
  subcommands returned "No scans found" on their default invocation (#781).
* ``--days 365`` and ``--days 3650`` returned byte-identical 1000-scan results,
  and reported the truncation point as the window's start date (#911).
* ``--last -5`` returned all 2214 scans, because SQLite defines a negative
  ``LIMIT`` as no limit (#914).
* ``--format json`` emitted an English sentence on the empty path -- which was
  the default path (#913).
* ``--branch`` was accepted and discarded by ``show`` and ``compare`` (#912).

`tests/cli/test_trend_commands.py` held 52 tests through all of it. Two
structural reasons, both avoided here (#916):

1. **Every one of its fixtures writes ``branch = "main"``**, the single value
   production never contains, so the broken default was the only default it
   exercised. The corpus below mirrors the real distribution instead: mostly
   NULL, some named branches, no ``main``.
2. **All 52 build a hand-written ``class Args``**, so no test could notice a
   flag argparse sets to ``None``, one argparse never creates, or one the
   command ignores. Everything here goes through ``_add_trends_args``.
"""

from __future__ import annotations

import argparse
import ast
import csv
import io
import json
import os
import re
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest

from scripts.cli.jmo import _add_trends_args
from scripts.cli.trend_commands import (
    _context_window,
    cmd_trends_analyze,
    cmd_trends_insights,
    cmd_trends_score,
)
from scripts.core.history_db import get_trend_summary, list_scans
from scripts.core.trend_analyzer import TrendAnalyzer, normalize_insight

# The real branch distribution, scaled down. `main` is deliberately absent: a
# fixture that contains it cannot reproduce the defect this file exists for.
BRANCH_MIX = [None] * 12 + ["dev"] * 5 + ["feature/x"] * 3


def _parser() -> argparse.ArgumentParser:
    """The real `jmo trends` parser, not a stand-in for it."""
    ap = argparse.ArgumentParser(prog="jmo")
    sub = ap.add_subparsers(dest="cmd")
    _add_trends_args(sub)
    return ap


def _parse(*argv: str) -> argparse.Namespace:
    return _parser().parse_args(["trends", *argv])


def _make_db(path: Path, branches: list[str | None], *, spread_days: int = 5) -> None:
    """Build a history database whose branch column mirrors production."""
    conn = sqlite3.connect(path)
    conn.execute("""
        CREATE TABLE scans (
            id TEXT PRIMARY KEY,
            timestamp INTEGER NOT NULL,
            timestamp_iso TEXT NOT NULL,
            branch TEXT,
            commit_hash TEXT,
            profile TEXT,
            tools TEXT,
            total_findings INTEGER DEFAULT 0,
            critical_count INTEGER DEFAULT 0,
            high_count INTEGER DEFAULT 0,
            medium_count INTEGER DEFAULT 0,
            low_count INTEGER DEFAULT 0,
            info_count INTEGER DEFAULT 0,
            duration_seconds REAL DEFAULT 0
        )
        """)
    conn.execute("""
        CREATE TABLE findings (
            scan_id TEXT,
            fingerprint TEXT,
            severity TEXT,
            tool TEXT,
            rule_id TEXT,
            path TEXT,
            start_line INTEGER,
            end_line INTEGER,
            message TEXT,
            raw_finding TEXT
        )
        """)
    now = int(time.time())
    for i, branch in enumerate(branches):
        # Newest last, all comfortably inside a 30-day window.
        ts = now - (spread_days * 86400) + (i * 3600)
        conn.execute(
            "INSERT INTO scans (id, timestamp, timestamp_iso, branch, profile, tools,"
            " total_findings, critical_count, high_count, medium_count, low_count,"
            " info_count) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                f"scan-{i:04d}",
                ts,
                time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(ts)),
                branch,
                "balanced",
                json.dumps(["semgrep"]),
                10 - (i % 3),
                1,
                2,
                3,
                1,
                3 - (i % 3),
            ),
        )
    conn.commit()
    conn.close()


@pytest.fixture
def mixed_db(tmp_path: Path) -> Path:
    """A corpus shaped like production: mostly NULL branch, and no `main`."""
    db = tmp_path / "history.db"
    _make_db(db, BRANCH_MIX)
    return db


def _oracle(db: Path, sql: str, params: tuple = ()) -> int:
    """Count rows through a second, read-only connection.

    Read-only so a probe cannot alter what it is measuring, and a separate
    query so the expectation is not computed by the code under test.
    """
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        return conn.execute(sql, params).fetchone()[0]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# The default invocation -- #781
# ---------------------------------------------------------------------------


def test_branch_defaults_to_no_filter_in_the_parser() -> None:
    """`--branch` is opt-in. It used to default to the string "main"."""
    assert _parse("analyze").branch is None
    assert _parse("score").branch is None
    assert _parse("insights").branch is None
    assert _parse("regressions").branch is None


def test_default_invocation_sees_every_branch(mixed_db: Path) -> None:
    """The default analyses all 20 scans, not the 0 that carry `main`.

    The oracle asserts the fixture really does contain no `main`, so a corpus
    that quietly grew one could not make this pass for the wrong reason.
    """
    assert _oracle(mixed_db, "SELECT COUNT(*) FROM scans WHERE branch = 'main'") == 0
    expected = _oracle(mixed_db, "SELECT COUNT(*) FROM scans")

    with TrendAnalyzer(mixed_db) as analyzer:
        result = analyzer.analyze_trends()

    assert result["metadata"].get("status") != "no_data"
    assert result["metadata"]["scan_count"] == expected == 20


def test_explicit_branch_still_narrows(mixed_db: Path) -> None:
    """Defaulting to everything must not break filtering to something."""
    expected = _oracle(mixed_db, "SELECT COUNT(*) FROM scans WHERE branch = 'dev'")

    with TrendAnalyzer(mixed_db) as analyzer:
        result = analyzer.analyze_trends(branch="dev")

    assert result["metadata"]["scan_count"] == expected == 5


def test_null_branch_scans_are_reachable_only_without_a_filter(
    mixed_db: Path,
) -> None:
    """A `branch = ?` comparison can never match NULL, whatever is passed.

    This is why the fix is "no filter" rather than "a better branch name":
    12 of the 20 scans are unreachable through any value of --branch.
    """
    nulls = _oracle(mixed_db, "SELECT COUNT(*) FROM scans WHERE branch IS NULL")
    assert nulls == 12

    with TrendAnalyzer(mixed_db) as analyzer:
        for candidate in ("main", "dev", "feature/x", "NULL", ""):
            narrowed = analyzer.analyze_trends(branch=candidate or None)
            if candidate:
                assert narrowed["metadata"].get("scan_count", 0) < nulls
        unfiltered = analyzer.analyze_trends()

    assert unfiltered["metadata"]["scan_count"] == 20


# ---------------------------------------------------------------------------
# The silent 1000-row cap -- #911
# ---------------------------------------------------------------------------


def test_window_is_not_capped_at_a_thousand_scans(tmp_path: Path) -> None:
    """`--days N` returns every scan in N days.

    A hardcoded ``limit=1000`` made ``--days 365`` and ``--days 3650`` return
    identical results on a 2214-scan database. 1200 rows is the smallest corpus
    that can tell a removed cap from a raised one.
    """
    db = tmp_path / "big.db"
    _make_db(db, [None] * 1200, spread_days=20)
    total = _oracle(db, "SELECT COUNT(*) FROM scans")
    assert total == 1200

    with TrendAnalyzer(db) as analyzer:
        wide = analyzer.analyze_trends(days=365)
        wider = analyzer.analyze_trends(days=3650)

    assert wide["metadata"]["scan_count"] == total
    assert wider["metadata"]["scan_count"] == total


def test_reported_date_range_starts_at_the_oldest_scan(tmp_path: Path) -> None:
    """The truncation point must not be reported as the window's start.

    Under the cap, `date_range.start` was the timestamp of the 1000th-newest
    scan -- a real date, plausibly formatted, and not the start of anything the
    user asked for.
    """
    db = tmp_path / "big.db"
    _make_db(db, [None] * 1200, spread_days=20)
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    oldest = conn.execute("SELECT MIN(timestamp_iso) FROM scans").fetchone()[0]
    conn.close()

    with TrendAnalyzer(db) as analyzer:
        result = analyzer.analyze_trends(days=365)

    assert result["metadata"]["date_range"]["start"] == oldest


def test_list_scans_accepts_no_limit_and_rejects_a_negative_one(
    mixed_db: Path,
) -> None:
    """SQLite reads a negative LIMIT as *no* limit; the boundary rejects it."""
    conn = sqlite3.connect(mixed_db)
    conn.row_factory = sqlite3.Row
    try:
        assert len(list_scans(conn, limit=None)) == 20
        assert len(list_scans(conn, limit=3)) == 3
        with pytest.raises(ValueError, match="limit must be >= 1"):
            list_scans(conn, limit=-5)
        with pytest.raises(ValueError, match="limit must be >= 1"):
            list_scans(conn, limit=0)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Degenerate numeric input -- #914
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("subcommand", "flag", "value"),
    [
        ("analyze", "--last", "-5"),
        ("analyze", "--last", "0"),
        ("analyze", "--days", "-5"),
        ("analyze", "--days", "0"),
        ("score", "--last", "0"),
        ("score", "--days", "-1"),
        ("insights", "--last", "-1"),
        ("regressions", "--last", "0"),
        ("show", "--context", "-1"),
    ],
)
def test_out_of_range_counts_are_rejected_by_the_parser(
    subcommand: str, flag: str, value: str
) -> None:
    """Rejected before the value can reach SQL.

    ``--last -5`` used to be the only way to ask for the whole table, and
    ``--last 0`` was indistinguishable from omitting the flag because
    `_get_scans` dispatched on truthiness.
    """
    argv = ["trends", subcommand, flag, value]
    if subcommand == "show":
        argv.append("scan-0001")
    with pytest.raises(SystemExit) as exc:
        _parser().parse_args(argv)
    assert exc.value.code == 2


@pytest.mark.parametrize("extra", [[], ["--top", "10"]])
def test_developers_is_an_invalid_choice(extra: list[str], capsys) -> None:
    """`trends developers` is refused by argparse itself, with or without options.

    It ranked people by findings they had not resolved, and was removed for
    2.0.0: exit 2 and argparse's own invalid-choice error, nothing else.
    """
    with pytest.raises(SystemExit) as exc:
        _parser().parse_args(["trends", "developers", *extra])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "invalid choice" in err
    assert "'developers'" in err


def test_zero_is_rejected_by_the_analyzer_too(mixed_db: Path) -> None:
    """The analyzer is a public API, so it does not rely on the parser."""
    with TrendAnalyzer(mixed_db) as analyzer:
        with pytest.raises(ValueError, match="--last must be >= 1"):
            analyzer.analyze_trends(last_n=0)
        with pytest.raises(ValueError, match="--days must be >= 1"):
            analyzer.analyze_trends(days=-5)


# ---------------------------------------------------------------------------
# The empty result -- #913, and the exit code
# ---------------------------------------------------------------------------


def test_empty_json_is_still_json(mixed_db: Path, capsys) -> None:
    """A caller that asked for JSON gets JSON, empty or not.

    The `no_data` return sat above the format dispatch, so the machine-readable
    path emitted "No scans found for the specified criteria" -- on what was
    then the default invocation.
    """
    args = _parse(
        "analyze", "--branch", "nope", "--format", "json", "--history-db", str(mixed_db)
    )
    rc = cmd_trends_analyze(args)

    payload = json.loads(capsys.readouterr().out)
    assert payload["metadata"]["scan_count"] == 0
    assert payload["metadata"]["status"] == "no_data"
    assert rc == 0


@pytest.mark.parametrize(
    ("command", "subcommand"),
    [
        (cmd_trends_analyze, "analyze"),
        (cmd_trends_score, "score"),
        (cmd_trends_insights, "insights"),
    ],
)
def test_empty_result_is_not_an_error(command, subcommand: str, mixed_db: Path) -> None:
    """rc 0, matching `jmo history list` for the same empty query."""
    args = _parse(subcommand, "--branch", "nope", "--history-db", str(mixed_db))
    assert command(args) == 0


def test_empty_message_names_the_filters_that_excluded_everything(
    mixed_db: Path, capsys
) -> None:
    """ "No scans found" is unactionable when the user set none of the filters.

    The default invocation applied an implicit branch and an implicit window,
    then reported neither.
    """
    args = _parse(
        "analyze", "--branch", "nope", "--days", "7", "--history-db", str(mixed_db)
    )
    cmd_trends_analyze(args)

    out = capsys.readouterr().out
    assert "nope" in out
    assert "7 days" in out


# ---------------------------------------------------------------------------
# Flags the command must actually use -- #912
# ---------------------------------------------------------------------------


def test_show_and_compare_do_not_accept_a_branch_they_would_discard() -> None:
    """Both are addressed by scan ID; neither ever read `--branch`.

    Accepting a filter and ignoring it is worse than rejecting it: a user who
    passes one believes it took effect.
    """
    for argv in (
        ["trends", "show", "scan-0001", "--branch", "dev"],
        ["trends", "compare", "scan-0001", "scan-0002", "--branch", "dev"],
    ):
        with pytest.raises(SystemExit) as exc:
            _parser().parse_args(argv)
        assert exc.value.code == 2

    # ...and still work without it.
    assert _parse("show", "scan-0001").scan_id == "scan-0001"
    assert _parse("compare", "scan-0001", "scan-0002").scan_id_2 == "scan-0002"


def test_show_context_window_surrounds_the_target(mixed_db: Path) -> None:
    """The window is drawn around the target scan, not from a prefix.

    `cmd_trends_show` used to materialise `list_scans(..., limit=1000)` and
    search it for the target, so any scan outside the newest 1000 reported
    "Could not locate scan in timeline" -- about a row it had already
    loaded three lines earlier.
    """
    conn = sqlite3.connect(mixed_db)
    conn.row_factory = sqlite3.Row
    try:
        target = dict(
            conn.execute("SELECT * FROM scans WHERE id = ?", ("scan-0010",)).fetchone()
        )
        window = _context_window(conn, target, None, 3)
        ids = [s["id"] for s in window]
    finally:
        conn.close()

    # 3 before + target + 3 after, oldest first, target in the middle.
    assert ids == [f"scan-{i:04d}" for i in range(7, 14)]
    assert ids[3] == "scan-0010"


def test_show_context_window_clamps_at_the_ends(mixed_db: Path) -> None:
    """Fewer neighbours near either end, and never a duplicate target."""
    conn = sqlite3.connect(mixed_db)
    conn.row_factory = sqlite3.Row
    try:
        oldest = dict(
            conn.execute("SELECT * FROM scans WHERE id = ?", ("scan-0000",)).fetchone()
        )
        newest = dict(
            conn.execute("SELECT * FROM scans WHERE id = ?", ("scan-0019",)).fetchone()
        )
        first = [s["id"] for s in _context_window(conn, oldest, None, 3)]
        last = [s["id"] for s in _context_window(conn, newest, None, 3)]
    finally:
        conn.close()

    assert first == ["scan-0000", "scan-0001", "scan-0002", "scan-0003"]
    assert last == ["scan-0016", "scan-0017", "scan-0018", "scan-0019"]
    assert len(set(first)) == len(first)


def test_show_context_window_respects_an_explicit_branch(mixed_db: Path) -> None:
    """A target on a named branch draws its context from that branch."""
    conn = sqlite3.connect(mixed_db)
    conn.row_factory = sqlite3.Row
    try:
        target = dict(
            conn.execute(
                "SELECT * FROM scans WHERE branch = ? ORDER BY timestamp LIMIT 1",
                ("dev",),
            ).fetchone()
        )
        window = _context_window(conn, target, "dev", 5)
        branches = {s["branch"] for s in window}
    finally:
        conn.close()

    assert branches == {"dev"}


# ---------------------------------------------------------------------------
# Metadata must describe the data, not echo the request -- #911's sibling
# ---------------------------------------------------------------------------


def test_scan_ids_report_the_branch_of_the_scans_not_of_the_flag(
    mixed_db: Path,
) -> None:
    """`--scan-ids` bypasses the branch filter, so echoing it back is a lie."""
    with TrendAnalyzer(mixed_db) as analyzer:
        result = analyzer.analyze_trends(
            branch="nope", scan_ids=["scan-0012", "scan-0013"]
        )

    assert result["metadata"]["scan_count"] == 2
    assert result["metadata"]["branch"] != "nope"


# ---------------------------------------------------------------------------
# `jmo history trends` shares the default and a different backend
# ---------------------------------------------------------------------------


def test_history_trends_backend_also_defaults_to_every_branch(
    mixed_db: Path,
) -> None:
    """`get_trend_summary` used a strict `branch = ?` with no falsy escape.

    It backs `jmo history trends`, which is the ninth entry point on this
    surface and carried the same `main` default.
    """
    conn = sqlite3.connect(mixed_db)
    conn.row_factory = sqlite3.Row
    try:
        every = get_trend_summary(conn, None, days=30)
        just_dev = get_trend_summary(conn, "dev", days=30)
        assert every is not None and every["scan_count"] == 20
        assert just_dev is not None and just_dev["scan_count"] == 5
        assert get_trend_summary(conn, "main", days=30) is None
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Naming scans vs selecting scans -- the unified rule
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        ["--branch", "dev"],
        ["--days", "365"],
        ["--last", "10"],
        ["--branch", "dev", "--last", "10"],
    ],
)
def test_scan_ids_cannot_be_combined_with_a_selector(
    extra: list[str], mixed_db: Path, capsys
) -> None:
    """Naming scans and selecting scans are mutually exclusive.

    `_get_scans` gives --scan-ids priority over everything else, so
    `--scan-ids A B --last 10 --branch dev` returned the two named scans
    with all three selectors silently discarded -- the same
    accepted-and-ignored defect as --branch on `show` and `compare`, which
    this file already covers. Removing those two flags while leaving this
    combination was the incomplete half of the fix.
    """
    args = _parse(
        "analyze",
        "--scan-ids",
        "scan-0001",
        "scan-0002",
        *extra,
        "--history-db",
        str(mixed_db),
    )

    rc = cmd_trends_analyze(args)

    err = capsys.readouterr().err
    assert rc == 2
    assert "--scan-ids cannot be combined with" in err
    # the message names the flags actually passed, not a fixed list
    for flag in extra[::2]:
        assert flag in err


def test_scan_ids_alone_is_still_accepted(mixed_db: Path) -> None:
    """The rule must not break the legitimate invocation."""
    args = _parse(
        "analyze",
        "--scan-ids",
        "scan-0001",
        "scan-0002",
        "--format",
        "json",
        "--history-db",
        str(mixed_db),
    )
    assert cmd_trends_analyze(args) == 0


# ---------------------------------------------------------------------------
# Export flags -- #915
# ---------------------------------------------------------------------------


EXPORT_FLAGS = {
    "--export-json": "export_json",
    "--export-html": "export_html",
    "--export-csv": "export_csv",
    "--export-prometheus": "export_prometheus",
    "--export-grafana": "export_grafana",
    "--export-dashboard": "export_dashboard",
}


def test_every_export_dest_the_command_reads_is_declared() -> None:
    """The command read six export dests; the parser declared two.

    So four `getattr(args, "export_csv", None)` calls returned None for
    every possible invocation and `scripts/core/trend_exporters.py` -- 466
    lines, four exporters, a documented semver-stable API -- was
    unreachable from the CLI. Its own tests call the exporters directly,
    which is why they passed throughout. Derived from the source rather
    than restated, so a seventh exporter cannot be added and forgotten.
    """
    source = Path("scripts/cli/trend_commands.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    read_dests = {
        node.args[1].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and len(node.args) >= 2
        and isinstance(node.args[1], ast.Constant)
        and isinstance(node.args[1].value, str)
        and node.args[1].value.startswith("export_")
    }
    assert read_dests, "extractor found no export_* reads -- it is broken"

    declared = {a.dest for a in _parser()._actions}
    parsed = _parse("analyze")
    declared |= set(vars(parsed))

    missing = sorted(read_dests - declared)
    assert not missing, (
        f"cmd_trends_analyze reads {missing} but no parser declares them; "
        "every getattr() returns None for every invocation"
    )


@pytest.mark.parametrize("flag", sorted(EXPORT_FLAGS))
def test_each_export_flag_writes_a_non_empty_file(
    flag: str, mixed_db: Path, tmp_path: Path
) -> None:
    """Declared, reachable, and it produces something.

    `--export-html` was declared and crashed on every invocation that
    reached it, leaving a 0-byte file (#910), so existence of the flag is
    not evidence that it works.
    """
    out = tmp_path / f"out{flag}"
    args = _parse("analyze", flag, str(out), "--history-db", str(mixed_db))

    rc = cmd_trends_analyze(args)

    assert rc == 0
    assert out.exists(), f"{flag} produced no file"
    assert out.stat().st_size > 0, f"{flag} produced an empty file"


def _output_options() -> list[str]:
    """The switches and the export options of `analyze`, from the real parser."""
    parser = _parser()
    for command in ("trends", "analyze"):
        (subcommands,) = (
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = subcommands.choices[command]
    return [
        a.option_strings[0]
        for a in parser._actions
        if isinstance(a, argparse._StoreTrueAction) or a.dest.startswith("export_")
    ]


OUTPUT_OPTIONS = _output_options()
VALIDATING = "\nRunning statistical validation (Mann-Kendall test)...\n"
EXPORTED = {
    "--export-json": "JSON",
    "--export-html": "HTML",
    "--export-csv": "CSV",
    "--export-prometheus": "Prometheus metrics",
    "--export-grafana": "Grafana dashboard",
    "--export-dashboard": "dashboard data",
}
OPTION_SETS = {
    **{option: [option] for option in OUTPUT_OPTIONS},
    "validate and export": ["--validate-statistics", "--export-json"],
    "all": OUTPUT_OPTIONS,
}
each_option_set = pytest.mark.parametrize(
    "options", OPTION_SETS.values(), ids=OPTION_SETS.keys()
)
CLOSED = io.StringIO()
CLOSED.close()
# A whole second, and just before midnight: before every scan of `mixed_db`, and
# after every one.
MOMENTS = [
    "2020-02-29T12:00:00",
    "2020-12-31T23:59:59.995000",
    "2099-02-28T12:00:00",
    "2099-12-31T23:59:59.995000",
]
# What holds the time of the analysis.
DATED = {"stdout", "--export-json", "--export-html", "--export-dashboard"}


def _analyze(output_format: str, options: list[str], db: Path) -> dict[str, Path]:
    """Run `analyze` with these options; return the file of each export option."""
    files = {o: db.parent / f"out{o}" for o in options if o.startswith("--export-")}
    argv = []
    for option in options:
        argv += [option, str(files[option])] if option in files else [option]
    args = _parse("analyze", "--format", output_format, *argv, "--history-db", str(db))
    assert cmd_trends_analyze(args) == 0
    return files


def _announced(files: dict[str, Path]) -> str:
    """The line of each exported file, whole and in the order they are written."""
    return "".join(f"\n✅ Exported {EXPORTED[o]} to: {p}\n" for o, p in files.items())


def test_the_output_options_are_read_from_the_parser() -> None:
    """The tests below cover no option that this list misses."""
    assert {*EXPORT_FLAGS, "--validate-statistics", "--verbose"} <= set(OUTPUT_OPTIONS)


@each_option_set
def test_json_is_alone_on_stdout(options: list[str], mixed_db: Path, capsys) -> None:
    """A caller parses stdout, so what else the command says goes to stderr."""
    files = _analyze("json", options, mixed_db)

    out, err = capsys.readouterr()
    assert json.loads(out)["metadata"]["scan_count"] == len(BRANCH_MIX)
    validating = VALIDATING if "--validate-statistics" in options else ""
    assert err == validating + _announced(files)


def _hold_the_clock(monkeypatch, moment: str) -> list[str]:
    """Make every analysis at this moment, so that two runs can be compared whole.

    Returns the readings so far. The clock always answers: an error of its own could
    be caught by the program and hide what the program does with the time.
    """
    readings: list[str] = []

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            readings.append(moment)
            return cls.fromisoformat(moment).replace(tzinfo=tz)

    monkeypatch.setattr("scripts.core.trend_analyzer.datetime", Clock)
    return readings


@pytest.mark.parametrize("stderr", [None, CLOSED], ids=["none", "unwritable"])
@each_option_set
def test_json_and_exports_need_no_stderr(
    options: list[str], stderr, mixed_db: Path, capsys, monkeypatch
) -> None:
    """`2>&-` closes stderr, and then sys.stderr is None.

    The lines that go to stderr are dropped. They stop no export, and they do
    not land on stdout, which is where safe_write() puts a line for None.
    """

    def run() -> dict[str, bytes]:
        """What one run writes: stdout, and the file of each export option."""
        files = _analyze("json", options, mixed_db)
        written = {"stdout": capsys.readouterr().out.encode("utf-8")}
        for option, path in files.items():
            written[option] = path.read_bytes()
            path.unlink()
        # Two files with the same wrong bytes are equal, so each is read too.
        texts = {name: data.decode("utf-8") for name, data in written.items()}
        assert all(texts.values()), "an export is empty"
        if "--export-json" in texts:
            # The file holds what stdout holds, without the newline at the end.
            exported = texts["--export-json"].replace(os.linesep, "\n")
            assert exported + "\n" == texts["stdout"]
        return written

    timeless = []
    for moment in MOMENTS:
        readings = _hold_the_clock(monkeypatch, moment)
        with_stderr = run()
        # One in each run: a held clock hides the time between two readings.
        assert len(readings) == 1
        with monkeypatch.context() as patched:
            patched.setattr(sys, "stderr", stderr)
            without = run()
        assert len(readings) == 2
        assert without == with_stderr

        stamp = f"{moment}+00:00"
        # Text, because json.loads() skips a byte-order mark in bytes.
        metadata = json.loads(without["stdout"].decode("utf-8"))["metadata"]
        assert metadata["scan_count"] == len(BRANCH_MIX)
        assert metadata["analysis_timestamp"] == stamp
        dated = {name for name, data in without.items() if stamp.encode() in data}
        assert dated == DATED & without.keys()
        timeless.append({n: d.replace(stamp.encode(), b"") for n, d in without.items()})
    # A file holds the time of its run in this form or not at all.
    assert timeless == [timeless[0]] * len(MOMENTS)


def test_the_terminal_format_says_everything_on_stdout(mixed_db: Path, capsys) -> None:
    files = _analyze("terminal", OUTPUT_OPTIONS, mixed_db)

    out, err = capsys.readouterr()
    assert out.startswith(VALIDATING)
    assert out.count("Exported ") == len(files) >= len(EXPORT_FLAGS)
    assert out.endswith(_announced(files))
    assert err == ""


def test_the_csv_holds_the_scores_that_the_score_command_shows(
    mixed_db: Path, capsys
) -> None:
    """The CSV had a formula of its own, from 0 to 10, beside the score of 0 to 100."""
    conn = sqlite3.connect(mixed_db)
    conn.executemany(
        "UPDATE scans SET critical_count = ?, high_count = ?, medium_count = ?"
        " WHERE id = ?",
        [(12, 0, 0, "scan-0000"), (0, 6, 0, "scan-0001"), (0, 0, 3, "scan-0002")],
    )
    conn.commit()
    conn.close()

    assert cmd_trends_score(_parse("score", "--history-db", str(mixed_db))) == 0
    shown = re.findall(r"(?m)^[\d-]{10} +(\d+)/100 \[", capsys.readouterr().out)
    path = _analyze("terminal", ["--export-csv"], mixed_db)["--export-csv"]
    with open(path, newline="", encoding="utf-8") as f:
        column = [row["Security Score"] for row in csv.DictReader(f)]

    assert column == shown
    assert len(column) == len(BRANCH_MIX)
    assert column[:4] == ["0", "82", "97", "81"]


# ---------------------------------------------------------------------------
# The insights contract -- #910
# ---------------------------------------------------------------------------


def test_insights_are_strings_and_consumers_must_cope(mixed_db: Path) -> None:
    """`_generate_insights` is annotated `-> list[str]` and always was.

    Two consumers read `insight.get(...)`, so `--export-html` crashed on every
    invocation that reached it. The test fixture in
    `tests/unit/test_trend_exporters.py` declared seven-key dicts instead, which
    is what let the mismatch ship: a shape declared in a fixture is not the
    shape.
    """
    with TrendAnalyzer(mixed_db) as analyzer:
        result = analyzer.analyze_trends()

    assert result["insights"], "fixture must produce at least one insight"
    assert all(isinstance(i, str) for i in result["insights"])

    normalized = [normalize_insight(i) for i in result["insights"]]
    assert all(isinstance(n, dict) and "message" in n for n in normalized)

    # A caller that does supply structured insights keeps its fields.
    structured = {"message": "m", "priority": "HIGH", "icon": "x"}
    assert normalize_insight(structured) is structured
