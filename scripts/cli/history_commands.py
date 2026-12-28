#!/usr/bin/env python3
"""
CLI commands for historical scan management (jmo history).

Commands:
- store: Manually store a scan
- list: List all scans
- show: Show detailed scan info
- query: Execute custom SQL queries
- prune: Delete old scans
- export: Export to JSON/CSV/SARIF
- stats: Show database statistics
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from scripts.cli.terminal import ask
from scripts.core.history_db import (
    DEFAULT_DB_PATH,
    AmbiguousScanIdError,
    compute_diff,
    findings_in,
    get_connection,
    get_database_stats,
    get_findings_for_scan,
    get_scan_by_id,
    get_scan_tool_runs,
    get_trend_summary,
    list_scans,
    optimize_database,
    prune_old_scans,
    read_only_uri,
)
from scripts.core.history_db import (
    store_scan as db_store_scan,
)
from scripts.core.history_integrity import recover_database, verify_database_integrity
from scripts.core.history_migrations import get_current_version, run_migrations
from scripts.core.scan_record import NotChecked, reasons_text
from scripts.core.scan_timings import OFF_TARGET_REASONS
from scripts.core.unicode_utils import safe_write

logger = logging.getLogger(__name__)

# Width used when stdout is not a terminal (a pipe, a file, a CI log, pytest's
# capture). Rich falls back to 80 columns there, which is narrower than this
# table's eight columns need -- values would wrap mid-token and the aligned
# output would be worse than the unaligned line it replaced. A terminal keeps
# its real width.
_NON_TTY_TABLE_WIDTH = 120


def _table_console() -> Console:
    """A Console for table output on stdout.

    stdout, not stderr: this *is* the command's output, unlike
    `diff_commands.py`'s summary panel, which is commentary alongside a
    machine-readable payload and therefore goes to stderr. The `--json` and
    `--csv` branches never construct a Console at all, so nothing can land in
    the middle of a parseable payload.
    """
    if sys.stdout.isatty():
        return Console()
    return Console(width=_NON_TTY_TABLE_WIDTH)


MAX_TIME_DELTA_SECONDS = 1000 * 365 * 86400
_TIME_DELTA_RE = re.compile(r"^([0-9]+)([dhms]?)$")
_TIME_DELTA_MULTIPLIERS = {
    "": 86400,
    "d": 86400,
    "h": 3600,
    "m": 60,
    "s": 1,
}


def parse_time_delta(delta_str: str) -> int:
    """
    Parse time delta string to seconds.

    Args:
        delta_str: Positive time delta like "7d", "30d", "90d", "24h", "60m", "30s"

    Returns:
        Number of seconds

    Raises:
        ValueError: If delta_str is not a whole number >= 1 with an optional
            d/h/m/s suffix, or exceeds MAX_TIME_DELTA_SECONDS.

    Examples:
        "7d" → 604800
        "30d" → 2592000
        "1h" → 3600
    """
    normalized = delta_str.strip().lower()
    match = _TIME_DELTA_RE.fullmatch(normalized)
    if not match:
        raise ValueError(
            f"Invalid time delta {delta_str!r}: expected a positive integer with "
            "optional unit (d, h, m, s), e.g. '30d'"
        )
    amount = int(match.group(1))
    if amount < 1:
        raise ValueError(f"Invalid time delta {delta_str!r}: value must be at least 1")
    seconds = amount * _TIME_DELTA_MULTIPLIERS[match.group(2)]
    if seconds > MAX_TIME_DELTA_SECONDS:
        raise ValueError(
            f"Time delta {delta_str!r} is too large "
            f"(maximum {MAX_TIME_DELTA_SECONDS // 86400}d)"
        )
    return seconds


def _unstored_report_id(findings_doc, db_path: Path) -> str | None:
    """The report's `meta.scan_id`, unless a row already has that id.

    Storing a report under its own id lets `jmo history show <meta.scan_id>`
    find it. A report the scan already stored, or one stored before, keeps
    its row; storing it again gets a fresh id rather than a key collision.
    """
    meta = findings_doc.get("meta") if isinstance(findings_doc, dict) else None
    report_id = meta.get("scan_id") if isinstance(meta, dict) else None
    if not isinstance(report_id, str) or not report_id:
        return None
    if not db_path.exists():
        return report_id
    conn = get_connection(db_path, read_only=True)
    try:
        taken = conn.execute(
            "SELECT 1 FROM scans WHERE id = ?", (report_id,)
        ).fetchone()
    except sqlite3.Error:
        # No scans table yet: nothing can hold the id.
        return report_id
    finally:
        conn.close()
    return None if taken else report_id


def cmd_history_store(args) -> int:
    """Manually store a scan in history database."""
    results_dir = Path(args.results_dir)
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not results_dir.exists():
        sys.stderr.write(f"Error: Results directory not found: {results_dir}\n")
        return 1

    try:
        findings_json = results_dir / "summaries" / "findings.json"
        data = None
        if findings_json.exists():
            with open(findings_json, encoding="utf-8") as f:
                data = json.load(f)

        # Get tools from args or detect them from the findings. Both artifact
        # shapes are accepted, as store_scan() does: `summaries/findings.json`
        # is a dict of {"meta": ..., "findings": [...]}, but the bare-list
        # form is also supported downstream -- and this used to be an
        # unguarded `data.get(...)`, so a list crashed the command with an
        # AttributeError and a traceback instead of storing the scan.
        tools = getattr(args, "tools", None)
        if not tools:
            tool_set = set()
            for finding in findings_in(data)[0]:
                tool_info = finding.get("tool", {})
                if isinstance(tool_info, dict):
                    tool_set.add(tool_info.get("name", "unknown"))
                else:
                    tool_set.add(str(tool_info))
            tools = sorted(tool_set)

        # Store scan
        scan_id = db_store_scan(
            results_dir=results_dir,
            tools=tools,
            db_path=db_path,
            commit_hash=getattr(args, "commit", None),
            branch=getattr(args, "branch", None),
            tag=getattr(args, "tag", None),
            scan_id=_unstored_report_id(data, db_path),
        )

        safe_write(f"✅ Stored scan: {scan_id}\n")
        safe_write(f"   Database: {db_path}\n")
        return 0

    except FileNotFoundError as e:
        sys.stderr.write(f"Error: {e}\n")
        return 1
    except ValueError as e:
        # Invalid input (e.g. encryption requested with no key) is a user
        # mistake, not a crash; store_scan()'s message says which.
        sys.stderr.write(f"Error: {e}\n")
        return 1
    except Exception as e:
        sys.stderr.write(f"Error storing scan: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_history_list(args) -> int:
    """List all scans."""
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: History database not found: {db_path}\n")
        sys.stderr.write(
            # `jmo scan` has no --store-history: storage is on by default and
            # the flag that exists is --no-store-history. Naming a flag the
            # parser rejects sends the reader to `unrecognized arguments`
            # (#1137).
            "Run 'jmo scan' first (history is stored by default), "
            "or use 'jmo history store'\n"
        )
        return 1

    try:
        conn = get_connection(db_path, read_only=True)

        # Parse filters
        branch = getattr(args, "branch", None)
        since = None
        if getattr(args, "since", None):
            since_seconds = parse_time_delta(args.since)
            since = int(time.time()) - since_seconds

        # Get scans
        scans = list_scans(
            conn,
            branch=branch,
            since=since,
            limit=getattr(args, "limit", 50),
        )

        conn.close()

        if not scans:
            # --json has to hold on the empty path too. This used to return
            # before the format branch below, so `--json` emitted the prose
            # "No scans found." and every consumer doing json.loads() got
            # "Expecting value: line 1 column 1". `history export` already
            # returns [] here; this makes `list` agree with it.
            if getattr(args, "json", False):
                sys.stdout.write("[]\n")
            else:
                sys.stdout.write("No scans found.\n")
            return 0

        # Format output
        if getattr(args, "json", False):
            sys.stdout.write(json.dumps(scans, indent=2) + "\n")
        else:
            # Table output. One rendering path, via `rich`.
            #
            # There used to be two, and the `tabulate` one was unreachable for
            # every user and every developer: `tabulate` is not a runtime
            # dependency -- only `types-tabulate`, a *type stub*, and only in
            # the dev group -- so the import always raised and the ImportError
            # fallback was the live path on every normal install (#1011).
            #
            # That is worse than a cosmetic loss. The dead branch was the only
            # place rendering Duration, so populating `scans.duration_seconds`
            # (#981) still showed a user nothing, and no test could have caught
            # it: nothing can exercise a branch whose import always fails.
            #
            # `rich` rather than adding `tabulate` to the runtime dependencies:
            # it is already a runtime dependency and already renders tables in
            # this CLI (`diff_commands.py`).
            table = Table(show_header=True, header_style="bold magenta")
            table.add_column("Scan ID", style="cyan", no_wrap=True)
            table.add_column("Timestamp", no_wrap=True)
            table.add_column("Branch")
            table.add_column("Findings", justify="right", no_wrap=True)
            table.add_column("Critical", justify="right", style="red", no_wrap=True)
            table.add_column("High", justify="right", style="yellow", no_wrap=True)
            table.add_column("Duration (s)", justify="right", no_wrap=True)

            for scan in scans:
                table.add_row(
                    scan["id"][:8] + "...",
                    scan["timestamp_iso"][:19].replace("T", " "),
                    scan["branch"] or "N/A",
                    str(scan["total_findings"]),
                    str(scan["critical_count"]),
                    str(scan["high_count"]),
                    (
                        f"{scan['duration_seconds']:.1f}"
                        if scan["duration_seconds"]
                        else "N/A"
                    ),
                )

            _table_console().print(table)

        return 0

    except Exception as e:
        sys.stderr.write(f"Error listing scans: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_history_show(args) -> int:
    """Show detailed scan information."""
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: History database not found: {db_path}\n")
        return 1

    try:
        conn = get_connection(db_path, read_only=True)

        # Resolve scan ID
        scan_id = getattr(args, "scan_id", None)
        if not scan_id:
            sys.stderr.write("Error: Provide --scan-id\n")
            return 1

        scan = get_scan_by_id(conn, scan_id)
        if not scan:
            sys.stderr.write(f"Error: Scan not found: {scan_id}\n")
            return 1

        # Get findings if requested
        if getattr(args, "findings", False):
            findings = get_findings_for_scan(conn, scan["id"])
        else:
            findings = []
        # What each tool did and how long it took (#722): "why is my scan
        # slow" was unanswerable from JMo's own data before these rows.
        tool_runs = get_scan_tool_runs(conn, scan["id"])

        conn.close()

        # Format output
        if getattr(args, "json", False):
            output = dict(scan)
            output["tool_runs"] = tool_runs
            if findings:
                output["findings"] = [dict(f) for f in findings]
            sys.stdout.write(json.dumps(output, indent=2) + "\n")
        else:
            # Human-readable output
            safe_write(f"\nScan: {scan['id']}\n")
            safe_write("─" * 70 + "\n")
            sys.stdout.write(f"Timestamp:       {scan['timestamp_iso']}\n")
            if scan["branch"]:
                sys.stdout.write(f"Branch:          {scan['branch']}\n")
            if scan["commit_hash"]:
                dirty = " (dirty)" if scan["is_dirty"] else " (clean)"
                sys.stdout.write(f"Commit:          {scan['commit_short']}{dirty}\n")
            if scan["tag"]:
                sys.stdout.write(f"Tag:             {scan['tag']}\n")
            tools = json.loads(scan["tools"])
            sys.stdout.write(
                f"Tools:           {len(tools)} ({', '.join(tools[:5])}{', ...' if len(tools) > 5 else ''})\n"
            )
            if scan["duration_seconds"]:
                sys.stdout.write(
                    f"Duration:        {scan['duration_seconds']:.1f} seconds\n"
                )
            sys.stdout.write(f"JMo Version:     {scan['jmo_version']}\n")
            sys.stdout.write("\nFindings Summary:\n")
            sys.stdout.write(f"  CRITICAL:      {scan['critical_count']}\n")
            sys.stdout.write(f"  HIGH:          {scan['high_count']}\n")
            sys.stdout.write(f"  MEDIUM:        {scan['medium_count']}\n")
            sys.stdout.write(f"  LOW:           {scan['low_count']}\n")
            sys.stdout.write(f"  INFO:          {scan['info_count']}\n")
            safe_write("  " + "─" * 14 + "\n")
            sys.stdout.write(f"  TOTAL:         {scan['total_findings']}\n")
            sys.stdout.write("\n")

            # A tool that does not read a target still has a row there: an
            # image showed ten such lines of twelve. They are counted here and
            # listed in --json (#1316).
            on_target = [
                run for run in tool_runs if run["reason"] not in OFF_TARGET_REASONS
            ]
            if tool_runs:
                sys.stdout.write("Tool Runs:\n")
                for run in on_target:
                    state = run["state"] + (
                        f":{run['reason']}" if run["reason"] else ""
                    )
                    seconds = (
                        f"{run['seconds']:8.1f}s"
                        if run["state"] != "skipped"
                        else " " * 9
                    )
                    sys.stdout.write(
                        f"  {run['target']:<24} {run['tool']:<11} {seconds}  {state}\n"
                    )
                    # The target's own config shaped this row's findings (#1430).
                    for config in run["own_config"] or ():
                        safe_write(
                            f"    reads its {config['file']} ({config['detail']})\n"
                        )
                hidden = len(tool_runs) - len(on_target)
                if hidden:
                    sys.stdout.write(
                        f"  ({hidden} row(s) for tools that do not read their "
                        "target; --json lists them)\n"
                    )
                sys.stdout.write("\n")

            if findings:
                sys.stdout.write(f"\nTop Findings ({len(findings)} total):\n")
                for i, finding in enumerate(findings[:10], 1):
                    sys.stdout.write(
                        f"  {i}. [{finding['severity']}] {finding['rule_id']} "
                        f"in {finding['path']}:{finding['start_line'] or '?'}\n"
                    )
                if len(findings) > 10:
                    sys.stdout.write(f"  ... and {len(findings) - 10} more\n")
                sys.stdout.write("\n")

        return 0

    except AmbiguousScanIdError as e:
        sys.stderr.write(f"Error: {e}\n")
        return 1
    except Exception as e:
        sys.stderr.write(f"Error showing scan: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_history_query(args) -> int:
    """Execute custom SQL query."""
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: History database not found: {db_path}\n")
        return 1

    try:
        # `query` executes whatever the user typed, so open the database
        # READ-ONLY and let SQLite be the guard. A statement-type allowlist
        # would have to parse SQL correctly to be safe, and a
        # startswith("SELECT") test is not that.
        #
        # What this closes: previously DDL ran in autocommit and PERSISTED --
        # `jmo history query "DROP TABLE findings"` really dropped the table --
        # while DML opened an implicit transaction that conn.close() discarded.
        # Both reported the identical "SQL Error: 'NoneType' object is not
        # iterable", so the same message meant "destroyed your data" and
        # "silently did nothing" depending on the statement. On the default
        # 1 GB history database that is unrecoverable.
        conn = sqlite3.connect(read_only_uri(db_path), uri=True)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        query = args.query
        cursor.execute(query)

        # Non-SELECT statements leave cursor.description as None. Rendering it
        # raised "'NoneType' object is not iterable", which read as a SQL
        # error from the database rather than a TypeError from this function.
        if cursor.description is None:
            conn.close()
            sys.stderr.write(
                "Error: query returned no result set. "
                "'jmo history query' is read-only -- use a SELECT.\n"
            )
            return 1

        rows = cursor.fetchall()

        # Format output
        if getattr(args, "format", "table") == "json":
            sys.stdout.write(json.dumps([dict(row) for row in rows], indent=2) + "\n")
        elif getattr(args, "format", "table") == "csv":
            import csv

            writer = csv.writer(sys.stdout)
            writer.writerow([desc[0] for desc in cursor.description])
            writer.writerows(rows)
        else:
            # Table format. Same single-path rendering as `history list` --
            # this was the second of the two unreachable tabulate sites (#1011).
            table = Table(show_header=True, header_style="bold magenta")
            for desc in cursor.description:
                table.add_column(str(desc[0]))
            for row in rows:
                table.add_row(*("" if v is None else str(v) for v in row))
            _table_console().print(table)

        conn.close()
        return 0

    except Exception as e:
        sys.stderr.write(f"SQL Error: {e}\n")
        return 1


def cmd_history_prune(args) -> int:
    """Delete old scans."""
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: History database not found: {db_path}\n")
        return 1

    try:
        conn = get_connection(db_path)
        cursor = conn.cursor()

        if getattr(args, "older_than", None):
            seconds = parse_time_delta(args.older_than)
            cutoff = int(time.time()) - seconds

            cursor.execute("SELECT COUNT(*) FROM scans WHERE timestamp < ?", (cutoff,))
            count = cursor.fetchone()[0]

            if count == 0:
                sys.stdout.write("No scans to prune.\n")
                conn.close()
                return 0

            sys.stdout.write(
                f"Will delete {count} scans older than {args.older_than}\n"
            )

            dry_run = getattr(args, "dry_run", False)
            force = getattr(args, "force", False)

            if not force and not dry_run:
                try:
                    confirm = ask("Proceed? (y/N): ")
                except KeyboardInterrupt:
                    confirm = None
                # None: stdin closed or ended, or Ctrl-C, so nobody agreed
                # (#1553); end the prompt's line first.
                if confirm is None or confirm.lower() != "y":
                    sys.stdout.write(
                        "\nAborted.\n" if confirm is None else "Aborted.\n"
                    )
                    conn.close()
                    return 0

            if not dry_run:
                deleted = prune_old_scans(conn, seconds)
                conn.commit()
                safe_write(f"✅ Deleted {deleted} scans\n")
            else:
                sys.stdout.write(f"[DRY RUN] Would delete {count} scans\n")

        else:
            sys.stderr.write("Error: Provide --older-than\n")
            conn.close()
            return 1

        conn.close()
        return 0

    except Exception as e:
        sys.stderr.write(f"Error pruning scans: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_history_export(args) -> int:
    """Export scans to JSON/CSV/SARIF."""
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: History database not found: {db_path}\n")
        return 1

    try:
        conn = get_connection(db_path, read_only=True)

        # Get scans
        scan_id = getattr(args, "scan_id", None)
        if scan_id:
            scan = get_scan_by_id(conn, scan_id)
            if not scan:
                sys.stderr.write(f"Error: Scan not found: {scan_id}\n")
                return 1
            scans = [scan]
        else:
            # Export all scans
            since = None
            if getattr(args, "since", None):
                since_seconds = parse_time_delta(args.since)
                since = int(time.time()) - since_seconds

            scans = list_scans(conn, since=since, limit=10000)

        # Get findings for each scan
        export_data = []
        for scan in scans:
            findings = get_findings_for_scan(conn, scan["id"])
            scan_dict = dict(scan)
            scan_dict["findings"] = [dict(f) for f in findings]
            export_data.append(scan_dict)

        conn.close()

        # Format output
        format_type = getattr(args, "format", "json")
        if format_type == "json":
            sys.stdout.write(json.dumps(export_data, indent=2) + "\n")
        elif format_type == "csv":
            # Export as CSV (flattened format)
            import csv

            writer = csv.writer(sys.stdout)
            writer.writerow(
                [
                    "scan_id",
                    "timestamp",
                    "branch",
                    "fingerprint",
                    "severity",
                    "tool",
                    "rule_id",
                    "path",
                    "start_line",
                    "message",
                ]
            )
            for scan in export_data:
                for finding in scan["findings"]:
                    writer.writerow(
                        [
                            scan["id"],
                            scan["timestamp_iso"],
                            scan["branch"],
                            finding["fingerprint"],
                            finding["severity"],
                            finding["tool"],
                            finding["rule_id"],
                            finding["path"],
                            finding["start_line"],
                            finding["message"][:100],
                        ]
                    )
        else:
            sys.stderr.write(f"Error: Unknown format: {format_type}\n")
            return 1

        return 0

    except AmbiguousScanIdError as e:
        sys.stderr.write(f"Error: {e}\n")
        return 1
    except Exception as e:
        sys.stderr.write(f"Error exporting scans: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_history_stats(args) -> int:
    """Show database statistics."""
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: History database not found: {db_path}\n")
        sys.stderr.write(
            # `jmo scan` has no --store-history: storage is on by default and
            # the flag that exists is --no-store-history. Naming a flag the
            # parser rejects sends the reader to `unrecognized arguments`
            # (#1137).
            "Run 'jmo scan' first (history is stored by default), "
            "or use 'jmo history store'\n"
        )
        return 1

    try:
        conn = get_connection(db_path, read_only=True)
        stats = get_database_stats(conn)
        conn.close()

        # Format output
        if getattr(args, "json", False):
            sys.stdout.write(json.dumps(stats, indent=2) + "\n")
        else:
            safe_write(f"\nDatabase: {db_path}\n")
            safe_write(f"Size:     {stats['db_size_mb']} MB\n")
            safe_write("─" * 60 + "\n")
            sys.stdout.write(f"Scans:            {stats['total_scans']}\n")
            sys.stdout.write(f"Findings:         {stats['total_findings']:,}\n")
            if stats["min_date"] and stats["max_date"]:
                sys.stdout.write(
                    f"Date Range:       {stats['min_date'][:10]} to {stats['max_date'][:10]}\n"
                )
            sys.stdout.write("\n")

            # Say what these rows do NOT cover. They are capped at 10 and carry
            # only scans with a branch recorded, so on a real database they can
            # sum to a small fraction of `total_scans` -- 279 of 2170 on the
            # one this was found on -- and printing them bare invited reading
            # the column as a full breakdown.
            shown_branches = len(stats["scans_by_branch"])
            distinct_branches = stats["distinct_branches"]
            scans_without_branch = stats["scans_without_branch"]
            if stats["scans_by_branch"] or scans_without_branch:
                header = "Scans by Branch"
                if distinct_branches > shown_branches:
                    header += f" (top {shown_branches} of {distinct_branches})"
                sys.stdout.write(header + ":\n")
                for item in stats["scans_by_branch"]:
                    sys.stdout.write(f"  {item['branch']:20} {item['count']:4} scans\n")
                if scans_without_branch:
                    sys.stdout.write(
                        f"  {'(no branch recorded)':20} {scans_without_branch:4} scans\n"
                    )
                sys.stdout.write("\n")

            if stats["findings_by_severity"]:
                sys.stdout.write("Findings by Severity:\n")
                total = sum(item["count"] for item in stats["findings_by_severity"])
                for item in stats["findings_by_severity"]:
                    pct = (item["count"] / total * 100) if total > 0 else 0
                    sys.stdout.write(
                        f"  {item['severity']:10} {item['count']:6,}  ({pct:5.1f}%)\n"
                    )
                sys.stdout.write("\n")

            if stats["top_tools"]:
                # Same cap, same duty to name it. The [:10] slice that used to
                # sit on the loop below duplicated the SQL LIMIT, so raising
                # one would have been silently undone by the other.
                shown_tools = len(stats["top_tools"])
                tools_header = "Top Tools"
                if stats["distinct_tools"] > shown_tools:
                    tools_header += f" ({shown_tools} of {stats['distinct_tools']})"
                sys.stdout.write(tools_header + ":\n")
                for item in stats["top_tools"]:
                    sys.stdout.write(
                        f"  {item['tool']:20} {item['count']:6,} findings\n"
                    )
                sys.stdout.write("\n")

        return 0

    except Exception as e:
        sys.stderr.write(f"Error getting stats: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_history_diff(args) -> int:
    """
    Compare two scans and show differences.

    Usage:
        jmo history diff <scan-id-1> <scan-id-2>
        jmo history diff abc123 def456 --output json
    """
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: History database not found: {db_path}\n")
        return 1

    scan_id_1 = getattr(args, "scan_id_1", None)
    scan_id_2 = getattr(args, "scan_id_2", None)

    if not scan_id_1 or not scan_id_2:
        sys.stderr.write("Error: Provide two scan IDs to compare\n")
        sys.stderr.write("Usage: jmo history diff <scan-id-1> <scan-id-2>\n")
        return 1

    try:
        with closing(get_connection(db_path, read_only=True)) as conn:
            diff = compute_diff(conn, scan_id_1, scan_id_2)

        # Output formatting
        if getattr(args, "json", False):
            # JSON output
            sys.stdout.write(json.dumps(diff, indent=2) + "\n")
        else:
            # Human-readable summary
            safe_write(f"\n🔍 Diff: {scan_id_1[:8]}... → {scan_id_2[:8]}...\n\n")
            # New findings are the bad direction; both counts used to carry the
            # same green check, so a run that introduced 17 vulnerabilities
            # read as "✅ New findings: 17".
            safe_write(f"⚠️ New findings:       {len(diff['new'])}\n")
            safe_write(f"✅ Resolved findings:  {len(diff['resolved'])}\n")
            safe_write(f"❔ Not checked:        {len(diff['unchecked'])}\n")
            sys.stdout.write(f"   Unchanged findings: {len(diff['unchanged'])}\n")

            if diff["new"]:
                safe_write("\n⚠️ New Findings (top 10):\n")
                for f in diff["new"][:10]:
                    severity = f["severity"]
                    rule_id = f["rule_id"]
                    path = f["path"]
                    sys.stdout.write(f"  - {severity:8s} {rule_id:30s} {path}\n")
                if len(diff["new"]) > 10:
                    sys.stdout.write(f"  ... and {len(diff['new']) - 10} more\n")

            if diff["resolved"]:
                safe_write("\n✅ Resolved Findings (top 10):\n")
                for f in diff["resolved"][:10]:
                    severity = f["severity"]
                    rule_id = f["rule_id"]
                    path = f["path"]
                    sys.stdout.write(f"  - {severity:8s} {rule_id:30s} {path}\n")
                if len(diff["resolved"]) > 10:
                    sys.stdout.write(f"  ... and {len(diff['resolved']) - 10} more\n")

            if diff["unchecked"]:
                safe_write("\n❔ Not Checked (top 10):\n")
                for f in diff["unchecked"][:10]:
                    severity = f["severity"]
                    rule_id = f["rule_id"]
                    path = f["path"]
                    reasons = reasons_text(NotChecked(**n) for n in f["not_checked"])
                    sys.stdout.write(f"  - {severity:8s} {rule_id:30s} {path}\n")
                    sys.stdout.write(f"      {reasons}\n")
                if len(diff["unchecked"]) > 10:
                    sys.stdout.write(f"  ... and {len(diff['unchecked']) - 10} more\n")
                sys.stdout.write(
                    "  These were not looked for again in the second scan, and are "
                    "not counted as resolved.\n"
                )

            sys.stdout.write("\n")

        return 0

    except ValueError as e:
        sys.stderr.write(f"Error: {e}\n")
        return 1
    except Exception as e:
        # No raw traceback: it is not actionable for a user and it buries the
        # message. The detail stays available at DEBUG.
        sys.stderr.write(f"Error computing diff: {type(e).__name__}: {e}\n")
        logger.debug("history diff failed", exc_info=True)
        return 1


def cmd_history_trends(args) -> int:
    """
    Show security trends over time for a branch.

    Usage:
        jmo history trends
        jmo history trends --branch dev --days 90 --json
    """
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: History database not found: {db_path}\n")
        return 1

    branch = getattr(args, "branch", None)
    days = getattr(args, "days", None) or 30
    branch_label = f"branch {branch!r}" if branch else "all branches"

    try:
        conn = get_connection(db_path, read_only=True)
        trend = get_trend_summary(conn, branch, days)
        conn.close()

        # An empty result is not an error, and a caller that asked for JSON
        # still gets JSON -- `jmo history list` exits 0 for the same empty
        # query on the same database.
        if not trend:
            if getattr(args, "json", False):
                sys.stdout.write(
                    json.dumps(
                        {
                            "scan_count": 0,
                            "branch": branch,
                            "days": days,
                            "message": (
                                f"No scans found for {branch_label} in last {days} days"
                            ),
                        },
                        indent=2,
                    )
                    + "\n"
                )
            else:
                safe_write(f"No scans found for {branch_label} in last {days} days\n")
            return 0

        # Output formatting
        if getattr(args, "json", False):
            # JSON output
            sys.stdout.write(json.dumps(trend, indent=2) + "\n")
        else:
            # Human-readable summary
            safe_write(f"\n📊 Security Trends: {branch_label} (last {days} days)\n")
            sys.stdout.write("=" * 70 + "\n\n")

            # Scan count and date range
            sys.stdout.write(f"Scans analyzed:   {trend['scan_count']}\n")
            sys.stdout.write(
                f"Date range:       {trend['date_range']['start'][:10]} to {trend['date_range']['end'][:10]}\n"
            )
            sys.stdout.write("\n")

            # Improvement metrics
            metrics = trend["improvement_metrics"]
            # Use ASCII-safe trend indicators
            trend_icon = {
                "improving": "[^] IMPROVING",
                "degrading": "[v] DEGRADING",
                "stable": "[-] STABLE",
                "insufficient_data": "[?] INSUFFICIENT DATA",
            }.get(metrics["trend"], "[?]")

            sys.stdout.write(f"Trend:            {trend_icon}\n")
            if "message" in metrics:
                sys.stdout.write(f"                  {metrics['message']}\n")
            sys.stdout.write(
                f"Total change:     {metrics['total_change']:+d} findings\n"
            )
            sys.stdout.write(f"CRITICAL change:  {metrics['critical_change']:+d}\n")
            sys.stdout.write(f"HIGH change:      {metrics['high_change']:+d}\n")
            sys.stdout.write(f"Not checked:      {metrics['unchecked']}\n")
            sys.stdout.write("\n")

            # Top rules
            if trend["top_rules"]:
                sys.stdout.write("Top Rules:\n")
                for i, rule in enumerate(trend["top_rules"][:10], 1):
                    sys.stdout.write(
                        f"  {i:2d}. {rule['rule_id']:30s} {rule['severity']:8s} (x{rule['count']})\n"
                    )
                sys.stdout.write("\n")

        return 0

    except Exception as e:
        sys.stderr.write(f"Error getting trends: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_history_optimize(args) -> int:
    """Optimize database performance (VACUUM, ANALYZE)."""
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: Database not found: {db_path}\n")
        sys.stderr.write("Initialize with: jmo history store --results-dir <path>\n")
        return 1

    progress = sys.stderr if getattr(args, "json", False) else sys.stdout
    # With stderr closed, sys.stderr is None. --json then writes the JSON alone.
    silent = getattr(args, "json", False) and sys.stderr is None

    try:
        if not silent:
            progress.write(f"Optimizing database: {db_path}\n")
        result = optimize_database(db_path)
        # A step that fails is logged and flagged in the result, not raised.
        failed = [
            step
            for step, succeeded in (
                ("VACUUM", result["vacuum_success"]),
                ("ANALYZE", result["analyze_success"]),
            )
            if not succeeded
        ]

        if getattr(args, "json", False):
            sys.stdout.write(json.dumps(result, indent=2) + "\n")
        elif not failed:
            safe_write("\n✅ Optimization complete\n\n")
            sys.stdout.write(f"Size before:       {result['size_before_mb']:.2f} MB\n")
            sys.stdout.write(f"Size after:        {result['size_after_mb']:.2f} MB\n")
            sys.stdout.write(
                f"Space reclaimed:   {result['space_reclaimed_mb']:.2f} MB\n"
            )
            sys.stdout.write(f"Indices optimized: {result['indices_count']}\n")

        if failed and not silent:
            safe_write(f"\n❌ Optimization failed: {', '.join(failed)}\n", sys.stderr)
        return 1 if failed else 0

    except Exception as e:
        sys.stderr.write(f"Error optimizing database: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_history_migrate(args) -> int:
    """Apply pending database schema migrations."""
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: Database not found: {db_path}\n")
        sys.stderr.write("Initialize with: jmo history store --results-dir <path>\n")
        return 1

    progress = sys.stderr if getattr(args, "json", False) else sys.stdout

    try:
        current_version = get_current_version(db_path)
        progress.write(f"Current schema version: {current_version}\n")

        if args.target_version:
            progress.write(f"Target version: {args.target_version}\n")
        else:
            progress.write("Target version: latest (apply all pending)\n")

        progress.write("\nApplying migrations...\n")
        result = run_migrations(db_path, args.target_version)

        if getattr(args, "json", False):
            sys.stdout.write(json.dumps(result, indent=2) + "\n")
        else:
            if len(result["applied"]) == 0:
                safe_write("\n✅ No pending migrations (already up-to-date)\n")
            else:
                safe_write(f"\n✅ Applied {len(result['applied'])} migration(s):\n")
                for version in result["applied"]:
                    sys.stdout.write(f"  - {version}\n")
                sys.stdout.write(f"\nFinal version: {result['final_version']}\n")

            if result["errors"]:
                safe_write("\n❌ Errors during migration:\n", sys.stderr)
                for err in result["errors"]:
                    sys.stderr.write(f"  - {err['version']}: {err['error']}\n")

        # Outside the format branch on purpose. This `return 1` used to sit
        # inside the `else`, so `--json` -- the mode automation uses --
        # reported a FAILED migration as success. `cmd_history_verify` had
        # this right; migrate and repair did not.
        return 1 if result["errors"] else 0

    except Exception as e:
        sys.stderr.write(f"Error running migrations: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_history_verify(args) -> int:
    """Verify database integrity (PRAGMA checks)."""
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: Database not found: {db_path}\n")
        sys.stderr.write("Initialize with: jmo history store --results-dir <path>\n")
        return 1

    progress = sys.stderr if getattr(args, "json", False) else sys.stdout

    try:
        progress.write(f"Verifying database integrity: {db_path}\n")
        result = verify_database_integrity(db_path)

        if getattr(args, "json", False):
            sys.stdout.write(json.dumps(result, indent=2) + "\n")
        else:
            if result["is_valid"]:
                safe_write("\n✅ Database integrity verification PASSED\n\n")
            else:
                safe_write("\n❌ Database integrity verification FAILED\n\n")
                sys.stdout.write(f"Errors found: {len(result['errors'])}\n")
                for err in result["errors"]:
                    sys.stdout.write(f"  - {err}\n")
                sys.stdout.write("\nConsider running: jmo history repair\n")

            # Show stats
            stats = result.get("stats", {})
            if stats:
                sys.stdout.write("\nDatabase Statistics:\n")
                sys.stdout.write(f"  Scans:          {stats.get('scans_count', 0)}\n")
                sys.stdout.write(
                    f"  Findings:       {stats.get('findings_count', 0)}\n"
                )
                sys.stdout.write(f"  Indices:        {stats.get('indices_count', 0)}\n")
                sys.stdout.write(
                    f"  Size:           {stats.get('size_mb', 0):.2f} MB\n"
                )

        return 0 if result["is_valid"] else 1

    except Exception as e:
        sys.stderr.write(f"Error verifying database: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def _write_backup_files(result: dict[str, Any]) -> None:
    """The files of this repair's backup, one on a line."""
    for path in result["backup_files"]:
        sys.stdout.write(f"  {path}\n")


def _write_state_after_failed_repair(db_path: Path, result: dict[str, Any]) -> None:
    """What a repair that failed did to the database, and what its backup is good for."""
    if not result["backup_files"]:
        sys.stdout.write("\nNo backup was made, and the database was not replaced.\n")
        return

    held = "The backup holds the database's files as they were before the repair:\n"
    if not result["database_replaced"]:
        sys.stdout.write(f"\nThe database was not replaced.\n{held}")
        _write_backup_files(result)
        return

    # Only a repair that put the scans and the findings back has counted them.
    if result["rows_recovered"]:
        sys.stdout.write(
            "\nThe scans and their findings were put back. Only the check of the new\n"
            f"database afterwards found problems.\n{held}"
        )
        _write_backup_files(result)
        sys.stdout.write(
            "\nOnly if you want to go back to the state before the repair:\n"
        )
    else:
        sys.stdout.write(f"\nThe database is now empty or incomplete.\n{held}")
        _write_backup_files(result)
        sys.stdout.write("\nTo put the backup back:\n")
    _write_steps_back(db_path, result)


def _write_steps_back(db_path: Path, result: dict[str, Any]) -> None:
    """How to put a backup back, in words that hold on every system."""
    database = db_path.absolute()
    main, *side_files = [Path(path).absolute() for path in result["backup_files"]]
    steps = [
        f'Remove "{database}", "{database}-wal", "{database}-shm" and '
        f'"{database}-journal", each if it is there.',
        f'Copy "{main}" to "{database}".',
    ]
    for path in side_files:
        added = path.name.removeprefix(main.name)
        steps.append(f'Copy "{path}" to "{database}{added}".')
    for number, step in enumerate(steps, 1):
        sys.stdout.write(f"  {number}. {step}\n")
    sys.stdout.write(
        "After that, a new `jmo history repair` will not touch this backup, but it "
        "stops at\nthe same error until its cause is gone.\n"
    )


def cmd_history_repair(args) -> int:
    """Repair corrupted database (dump/reimport)."""
    db_path = Path(args.db or DEFAULT_DB_PATH)

    if not db_path.exists():
        sys.stderr.write(f"Error: Database not found: {db_path}\n")
        return 1

    progress = sys.stderr if getattr(args, "json", False) else sys.stdout

    # Confirm before proceeding (unless --force)
    if not args.force:
        safe_write("\n⚠️  Database Repair\n", progress)
        progress.write("=" * 70 + "\n\n")
        progress.write("This will:\n")
        progress.write(
            "  1. Create a backup beside the database, under the first free\n"
        )
        progress.write(f"     name of {db_path}.backup, {db_path}.backup.2, ...\n")
        progress.write("     No earlier backup is replaced\n")
        progress.write("  2. Read the scans, their findings, the record of the\n")
        progress.write("     scanners, the metadata and the schema versions\n")
        progress.write("  3. Create a fresh database with the latest schema\n")
        progress.write("  4. Insert what was read. What cannot be carried over of\n")
        progress.write("     the record and the metadata, and any other table but\n")
        progress.write("     SQLite's own, is left out and reported. The record of\n")
        progress.write("     a scan's scanners is carried over whole or not at all\n\n")
        progress.write("Continue? [y/N]: ")
        progress.flush()

        response = sys.stdin.readline().strip().lower()
        if response not in ("y", "yes"):
            progress.write("Repair cancelled\n")
            return 0

    try:
        progress.write(f"\nRepairing database: {db_path}\n")
        result = recover_database(db_path)

        if getattr(args, "json", False):
            sys.stdout.write(json.dumps(result, indent=2) + "\n")
        else:
            if result["success"]:
                safe_write("\n✅ Database repair SUCCESSFUL\n\n")
                sys.stdout.write("Backup created:\n")
                _write_backup_files(result)
                sys.stdout.write(
                    "You can delete the backup once you have checked the repaired "
                    "history. It is as large as the database.\n\n"
                )
                sys.stdout.write(
                    f"Recovery time:     {result['recovery_time_sec']:.2f}s\n\n"
                )
                sys.stdout.write("Data recovered:\n")
                for table, count in result["rows_recovered"].items():
                    sys.stdout.write(f"  {table:20s}: {count}\n")
                if left_out := result.get("left_out"):
                    sys.stdout.write("\nLeft out:\n")
                    for entry in left_out:
                        rows = entry["rows"]
                        count = "" if rows is None else f" ({rows} row(s))"
                        sys.stdout.write(f"  - {entry['reason']}{count}\n")
            else:
                safe_write("\n❌ Database repair FAILED\n\n")
                sys.stdout.write("Errors:\n")
                for err in result["errors"]:
                    sys.stdout.write(f"  - {err}\n")
                _write_state_after_failed_repair(db_path, result)

        # Outside the format branch on purpose -- see cmd_history_migrate.
        # `--json` reported a FAILED repair as success, on the most
        # destructive command in this module.
        return 1 if not result["success"] else 0

    except Exception as e:
        sys.stderr.write(f"Error repairing database: {e}\n")
        import traceback

        traceback.print_exc()
        return 1


def cmd_history(args) -> int:
    """Main history command router."""
    subcommand = getattr(args, "history_command", None)

    if subcommand == "store":
        return cmd_history_store(args)
    elif subcommand == "list":
        return cmd_history_list(args)
    elif subcommand == "show":
        return cmd_history_show(args)
    elif subcommand == "query":
        return cmd_history_query(args)
    elif subcommand == "prune":
        return cmd_history_prune(args)
    elif subcommand == "export":
        return cmd_history_export(args)
    elif subcommand == "stats":
        return cmd_history_stats(args)
    elif subcommand == "diff":
        return cmd_history_diff(args)
    elif subcommand == "trends":
        return cmd_history_trends(args)
    elif subcommand == "optimize":
        return cmd_history_optimize(args)
    elif subcommand == "migrate":
        return cmd_history_migrate(args)
    elif subcommand == "verify":
        return cmd_history_verify(args)
    elif subcommand == "repair":
        return cmd_history_repair(args)
    else:
        sys.stderr.write("Error: Unknown history subcommand\n")
        sys.stderr.write(
            "Usage: jmo history {store|list|show|query|prune|export|stats|diff|trends|optimize|migrate|verify|repair}\n"
        )
        # Printing a usage line and then exiting 1 says "ran, found a problem".
        # Nothing ran. `jmo policy`, `adapters` and `schedule` already exit 2
        # here; see "Exit Codes" in docs/CLI_REFERENCE.md.
        return 2
