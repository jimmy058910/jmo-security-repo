#!/usr/bin/env python3
"""Report orchestration logic for JMo Security."""

from __future__ import annotations

import json
import logging
import os
import time
import traceback
from collections import Counter
from collections.abc import Collection
from operator import itemgetter
from pathlib import Path
from typing import Any

from scripts.cli.scan_orchestrator import TARGET_FAILED, classify_target_outcome
from scripts.core import wizard_outcome
from scripts.core.config import (
    Config,
    config_file_problem,
    load_config_with_env_overrides,
)
from scripts.core.exceptions import OPANotFoundException
from scripts.core.normalize_and_report import (
    TARGET_FOLDERS,
    as_one_line,
    as_utf8,
    collect_tool_diagnostics,
    folders_of_earlier_scans,
    gather_results,
    scan_roots,
)
from scripts.core.reporters.basic_reporter import write_json, write_markdown
from scripts.core.reporters.compliance_reporter import (
    write_attack_navigator_json,
    write_compliance_summary,
    write_pci_dss_report,
)
from scripts.core.reporters.csv_reporter import write_csv
from scripts.core.reporters.html_reporter import write_html
from scripts.core.reporters.sarif_reporter import write_sarif
from scripts.core.reporters.simple_html_reporter import write_simple_html
from scripts.core.reporters.suppression_reporter import write_suppression_report
from scripts.core.reporters.yaml_reporter import write_yaml
from scripts.core.scan_timings import read_scan_timings, scan_unfinished
from scripts.core.stat_probe import probe_is_dir
from scripts.core.suppress import (
    SuppressionSummary,
    filter_suppressed_with_summary,
    load_suppressions,
)
from scripts.core.tool_diagnostics import summarize

logger = logging.getLogger(__name__)

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# The most target folders that one warning names.
MAX_FOLDERS_NAMED = 10

# What the warning says for each `reason` in the `unread` list of `gather_results`.
UNREAD_WARNINGS = {
    "no adapter": (
        "what {count} tool output(s) hold, because JMo has no adapter that reads them: "
        "{named}. v2.0.0 removed some tools (docs/TOOLS.md); scan again into a new "
        "results directory for a report of the scanners JMo has now"
    ),
    "could not be read": (
        "some or all of what {count} tool output(s) hold, because JMo could not read "
        "them: {named}. Each file has a line of its own in the log at the default log "
        "level. Scan again; if it happens again, check that scanner's version and its "
        "flags in jmo.yml"
    ),
}

# Every value `outputs:` accepts. Each one gates exactly one writer below.
#
# A name outside this set used to be discarded in silence: `outputs: [sarrif]`
# or `outputs: [SARIF]` produced no SARIF file and no log record at any level,
# so a typo in jmo.yml looked identical to a working config that happened to
# emit fewer artifacts.
KNOWN_OUTPUTS = (
    "json",
    "md",
    "yaml",
    "html",
    "simple-html",
    "sarif",
    "csv",
    # Added under #867. These artifacts were written unconditionally, outside
    # any gate, so `outputs: []` -- an explicit request for no output formats --
    # still produced four files. Both default to ON, so a config that does not
    # mention them is unchanged.
    "compliance",
    "suppressions",
)


def fail_code(threshold: str | None, counts: dict) -> int:
    """Determine exit code based on severity threshold.

    Args:
        threshold: Minimum severity level to fail on (CRITICAL/HIGH/MEDIUM/LOW/INFO),
            in upper or lower case. None or "" is no threshold.
        counts: Dictionary mapping severity levels to finding counts

    Returns:
        1 if any findings at or above threshold severity, 0 otherwise

    Raises:
        ValueError: The threshold is not a severity. A 0 would look like a gate
            that passed.
    """
    if not threshold:
        return 0
    thr = threshold.upper()
    if thr not in SEV_ORDER:
        raise ValueError(
            f"{threshold!r} is not a severity threshold. "
            f"Use one of {', '.join(SEV_ORDER)}"
        )
    idx = SEV_ORDER.index(thr)
    severities = SEV_ORDER[: idx + 1]
    return 1 if any(counts.get(s, 0) > 0 for s in severities) else 0


def _warn_unknown_outputs(cfg, args, _log_fn) -> list[str]:
    """Report any `outputs:` value that gates no writer.

    Returns the unknown names, in config order, so callers can assert on them.
    """
    outputs = getattr(cfg, "outputs", None) or []
    unknown = [str(o) for o in outputs if str(o) not in KNOWN_OUTPUTS]
    for name in unknown:
        _log_fn(
            args,
            "WARN",
            f"Unknown output format {name!r} in config 'outputs'; "
            f"no such report will be written. Valid formats: "
            f"{', '.join(KNOWN_OUTPUTS)}",
        )
        # `_log_fn` writes straight to stderr and `logger` is separately wired
        # to it, so a WARNING on both paths prints the same line twice. The
        # user-facing record is `_log_fn`; keep the module logger at DEBUG.
        logger.debug("Unknown output format %r in config 'outputs'", name)
    return unknown


def _nothing_to_report(results_dir: Path) -> str | None:
    """Why `results_dir` holds no scan output to report, or None when it does.

    A report of zero findings is the signal a CI gate reads as "scanned,
    nothing found", so it must come from a scan. `jmo report <typo>` used to
    create the path, write seven clean reports and exit 0.

    Every `jmo scan` leaves `.scan_metadata.json` and a folder per target under
    `individual-<type>/` - measured with a scan that found nothing and one
    whose only tool failed. Results from before the metadata file existed have
    the target folders. A directory with neither, including an empty one or
    one holding only an earlier report's `summaries/`, has nothing to report.
    """
    if not results_dir.exists():
        return f"Results directory not found: {results_dir}. Nothing was reported."
    if not results_dir.is_dir():
        return f"Results path is not a directory: {results_dir}. Nothing was reported."
    if (results_dir / ".scan_metadata.json").is_file():
        return None
    for folder in TARGET_FOLDERS.values():
        target_dir = results_dir / folder
        if target_dir.is_dir() and any(p.is_dir() for p in target_dir.iterdir()):
            return None
    return (
        f"No scan results in {results_dir}: it has no .scan_metadata.json and no "
        f"target folder under {', '.join(sorted(TARGET_FOLDERS.values()))}. "
        f"Run `jmo scan --results-dir {results_dir}` first. Nothing was reported."
    )


def settings_refused(cfg: Config, args, _log_fn) -> bool:
    """Log each setting JMo refuses: a `fail_on` that is repeated or is not a
    severity, each policy setting JMo could not understand or that `jmo.yml`
    repeats, and the keys of `policy:` it does not read. True if there is one.

    The caller then exits 2. A policy setting might be what turns a gate on, and a
    gate left off looks like one that passed (#1757, #1771, #1772). So does a
    `fail_on` that names no severity, and a second one could loosen the severity
    gate (#1803).
    """
    problems = [*cfg.invalid, *cfg.policy.invalid, *cfg.policy.unread]
    for problem in problems:
        _log_fn(args, "ERROR", problem)
    return bool(problems)


def config_file_refused(args, _log_fn) -> bool:
    """Log why the config file cannot be used, if it cannot. True if so.

    Called before the file is loaded, and the caller then exits 2. Loading
    gives the defaults for a named file that is not there, or a link to
    nothing, and raises on one it cannot read. The defaults could leave a gate
    off (#1774). `config_named` is set by `--config` itself; `args` is read and
    never written.
    """
    problem = config_file_problem(
        getattr(args, "config", None), getattr(args, "config_named", False) is True
    )
    if problem:
        _log_fn(args, "ERROR", problem)
    return problem is not None


def _failed_targets(
    results_dir: Path, leave_out: Collection[str]
) -> list[dict[str, str]]:
    """The targets that count as failed, sorted by type and folder name: the rule is
    that of the scan (`classify_target_outcome`), asked of each folder's own record.

    `leave_out` names folders to pass over, as for `gather_results`. A folder
    without rows to go by is not among them, because the report reads its outputs.
    One whose record has no row, or none that can be read, is: the report takes
    nothing from it.
    """
    failed = []
    for target_type, folder in TARGET_FOLDERS.items():
        target_dir = results_dir / folder
        if not probe_is_dir(target_dir):
            continue
        for target in target_dir.iterdir():
            if f"{folder}/{target.name}" in leave_out:
                continue
            # Silently: `gather_results` reads the same folders and says what is
            # wrong with a record, and an entry that is no folder has none.
            timings = read_scan_timings(target, lambda *_: None)
            if timings is None or timings.rows is None:
                continue
            rows = {row.tool: row for row in timings.rows}
            if classify_target_outcome(rows) == TARGET_FAILED:
                failed.append(
                    {"target": as_utf8(target.name), "target_type": target_type}
                )
    return sorted(failed, key=itemgetter("target_type", "target"))


def cmd_report(args, _log_fn, *, scan_ended: bool = False) -> int:
    """Run report command: aggregate findings and generate outputs.

    Args:
        args: Parsed CLI arguments with results_dir, config, fail_on, etc.
        _log_fn: Logging function (args, level, message, always=False) -> None
        scan_ended: The caller ran the scan, and it has ended. By default the
            report asks (`scan_unfinished`), and then a scan that ended but
            could not remove its session file counts as unfinished. A scan's own
            report also leaves out the target folders that this scan did not
            write. One made by itself reads them all, because several scans into
            one directory can be reported together.

    Returns:
        Exit code. 0 for success. 1 if a finding is at or above the severity
        threshold, if an enforced policy fails, or if a history write fails
        under `--fail-on-store-error`. 2 if a check that was asked for could
        not be made, or a setting is refused. When the scan counts as
        unfinished, a tool output is there that no adapter reads or that
        could not be read, or a target counts as failed (`_failed_targets`), a
        threshold, or policies that are named and enforced, turn a 0 into a 1;
        every other code stays as it is.
    """
    if config_file_refused(args, _log_fn):
        return 2
    cfg = load_config_with_env_overrides(args.config)
    if settings_refused(cfg, args, _log_fn):
        return 2

    # Normalize results_dir from positional or optional
    rd = (
        getattr(args, "results_dir_opt", None)
        or getattr(args, "results_dir_pos", None)
        or getattr(args, "results_dir", None)
    )
    if not rd:
        _log_fn(
            args,
            "ERROR",
            "results_dir not provided. Use positional 'results_dir' or --results-dir <path>.",
        )
        return 2

    results_dir = Path(rd)
    refusal = _nothing_to_report(results_dir)
    if refusal:
        _log_fn(args, "ERROR", refusal)
        return 2
    # Asked once, after the directory has been accepted as a results directory and
    # before anything of a scan is read from it (#1998). The report is still
    # written. `always`: with `outputs: [html]` this line can be the only thing
    # that says so, and `--log-level ERROR` would hide it.
    unfinished = not scan_ended and scan_unfinished(results_dir)
    if unfinished:
        _log_fn(
            args,
            "WARN",
            f"{results_dir}: the scan in this directory did not finish, so this "
            "report holds only what is in the directory (scanners and targets that "
            "the scan had not reached are missing, or are there from an earlier "
            "scan); finish it with `jmo scan --resume`, or scan again",
            always=True,
        )
    out_dir = Path(args.out) if args.out else results_dir / "summaries"
    out_dir.mkdir(parents=True, exist_ok=True)

    _warn_unknown_outputs(cfg, args, _log_fn)

    # Set profiling environment
    prev_profile = os.getenv("JMO_PROFILE")
    if args.profile:
        os.environ["JMO_PROFILE"] = "1"

    prev_threads = os.getenv("JMO_THREADS")
    if args.threads is not None:
        os.environ["JMO_THREADS"] = str(max(1, args.threads))
    elif prev_threads is None and isinstance(cfg.threads, int):
        # cfg.threads is `int | str | None` — the str case is the literal
        # "auto", which means auto-detect. Leaving JMO_THREADS unset is
        # exactly that, and avoids int("auto") raising ValueError.
        os.environ["JMO_THREADS"] = str(max(1, cfg.threads))

    # Not asked of an unfinished scan: the record there is an earlier scan's.
    earlier = [] if unfinished else folders_of_earlier_scans(results_dir)
    leave_out = earlier if scan_ended else []
    left_out_folders = [as_utf8(name) for name in leave_out]
    if earlier and not scan_ended:
        named = ", ".join(as_one_line(name) for name in earlier[:MAX_FOLDERS_NAMED])
        if len(earlier) > MAX_FOLDERS_NAMED:
            named += f" and {len(earlier) - MAX_FOLDERS_NAMED} more"
        logger.warning(
            "%s: the last scan did not write %d of the target folders here (%s), and "
            "this report holds their findings too; delete a folder that should not "
            "be reported",
            results_dir,
            len(earlier),
            named,
        )

    # Gather and process findings
    start = time.perf_counter()
    unread: list[dict[str, str]] = []
    findings = gather_results(
        results_dir,
        similarity_threshold=cfg.deduplication.similarity_threshold,
        leave_out=leave_out,
        unread=unread,
    )
    elapsed = time.perf_counter() - start

    # `always`, as for an unfinished scan: with `outputs: [html]` this line can be
    # the only thing that says that findings are missing.
    for reason, warning in UNREAD_WARNINGS.items():
        files_of = Counter(out["tool"] for out in unread if out["reason"] == reason)
        if not files_of:
            continue
        named = ", ".join(
            f"{as_one_line(tool)} ({n})" for tool, n in sorted(files_of.items())
        )
        lacks = warning.format(count=files_of.total(), named=named)
        _log_fn(
            args,
            "WARN",
            f"{as_one_line(str(results_dir))}: this report lacks {lacks}",
            always=True,
        )

    # Asked in every report, also in the one that a scan makes, which has named its
    # failed targets in its log: SUMMARY.md and findings.json have to say it too.
    failed_targets = _failed_targets(results_dir, leave_out)
    if failed_targets:
        named = ", ".join(
            as_one_line(f"{TARGET_FOLDERS[failed['target_type']]}/{failed['target']}")
            for failed in failed_targets[:MAX_FOLDERS_NAMED]
        )
        if len(failed_targets) > MAX_FOLDERS_NAMED:
            named += f" and {len(failed_targets) - MAX_FOLDERS_NAMED} more"
        _log_fn(
            args,
            "WARN",
            f"{as_one_line(str(results_dir))}: this report has no results for "
            f"{len(failed_targets)} target(s) that count as failed: {named}. Look in "
            "the scan-timings.json of each folder for the reason, and scan again",
            always=True,
        )

    # Files the tools said they could not analyse (#837). WARNING, not INFO:
    # `configure_scan_logging` sets the `scripts` logger to WARNING for a normal
    # run, so anything quieter is invisible exactly when it matters. It cannot
    # become the always-fires warning #784 removed, because a healthy scan
    # produces no diagnostics and this stays silent.
    #
    # One short line for a reader, the detail as fields for a log consumer
    # (#1082): it was one JSON line carrying ten files' reasons, each up to 400
    # characters. SUMMARY.md's table lists every file; without one, the sample
    # stays in the line, so the files are still named somewhere.
    diagnostics = collect_tool_diagnostics(results_dir, leave_out=leave_out)
    if diagnostics:
        sample = sorted({d.render() for d in diagnostics})[:10]
        summary_md = out_dir / "SUMMARY.md" if "md" in cfg.outputs else None
        logger.warning(
            "%s - they are NOT clean results, and any finding they contain is "
            "absent from this report%s",
            summarize(diagnostics),
            f"; each is listed in {summary_md}"
            if summary_md
            else ": " + "; ".join(sample),
            extra={
                "jmo_fields": {
                    "tools": sorted({d.tool for d in diagnostics}),
                    "unanalysed_count": len({d.path for d in diagnostics if d.path})
                    or len(diagnostics),
                    "sample": sample,
                    **({"detail_file": str(summary_md)} if summary_md else {}),
                }
            },
        )

    # Apply suppressions
    sup_file = (
        (results_dir / "jmo.suppress.yml")
        if (results_dir / "jmo.suppress.yml").exists()
        else (Path.cwd() / "jmo.suppress.yml")
    )
    suppressions = load_suppressions(str(sup_file) if sup_file.exists() else None)
    suppressed_ids: list[str] = []
    suppression_summary: SuppressionSummary | None = None
    if suppressions:
        findings, suppression_summary = filter_suppressed_with_summary(
            findings, suppressions
        )
        suppressed_ids = suppression_summary.suppressed_ids
        if suppression_summary.total_suppressed > 0:
            _log_fn(args, "INFO", suppression_summary.debt_label)

    # Generate metadata for v1.0.0 output format
    import uuid

    from scripts.core.reporters.basic_reporter import _generate_metadata

    # Collect scan metadata
    scan_id = str(uuid.uuid4())

    # Read the tools the scan ran from its metadata, if available. A scan writes
    # it at its end, so when the scan counts as unfinished it can be an earlier
    # scan's, and nothing here is taken from it (#1998).
    scan_metadata_path = results_dir / ".scan_metadata.json"
    tools_from_scan: list[str] = []
    # True when the scan's rows say no tool ran on any target. Such a run is
    # not stored in history: the severity trends and the score of `jmo trends`
    # count what each scan found, and it would count as one that found nothing.
    nothing_ran = False
    # Which of a target's own config files each tool read, per target (#1430):
    # the report then says why it may hold fewer findings.
    own_config: list[dict[str, Any]] = []
    if not unfinished and scan_metadata_path.exists():
        try:
            scan_meta = json.loads(scan_metadata_path.read_text(encoding="utf-8"))
            tools_from_scan = scan_meta.get("tools", [])
            # The tools that ran on at least one target (#787). `tools` is the
            # request, which since v2.0.0 keeps a tool that is not installed
            # (its row says `failed:not installed`); the rows say what ran.
            # A failed row with a run that worked counts too, whatever that
            # run found (`kept_findings` is a count, 0 included): it is in this
            # report, so the scan is not the empty one history refuses, and
            # its row, stored as failed, says the rest is missing (#1369).
            runs = scan_meta.get("tool_runs")
            if isinstance(runs, list):
                tools_from_scan = list(
                    dict.fromkeys(
                        r["tool"]
                        for r in runs
                        if isinstance(r, dict)
                        and (
                            r.get("state") == "ran"
                            or r.get("kept_findings") is not None
                        )
                        and "tool" in r
                    )
                )
                nothing_ran = bool(runs) and not tools_from_scan
                own_config = [
                    {
                        "target": r.get("target"),
                        "target_type": r.get("target_type"),
                        "tool": r["tool"],
                        "file": c.get("file"),
                        "detail": c.get("detail"),
                    }
                    for r in runs
                    if isinstance(r, dict)
                    and "tool" in r
                    and isinstance(r.get("own_config"), list)
                    for c in r["own_config"]
                    if isinstance(c, dict)
                ]
        except (json.JSONDecodeError, OSError):
            pass

    # Use tools from scan metadata if available, else infer from findings (Bug #5 fix)
    tools_used: list[str] = tools_from_scan.copy() if tools_from_scan else []
    if not tools_used:
        # Fallback: infer tools from findings. A merged finding counts for every
        # scanner that reported it. Both uses of the list sort it by name.
        for f in findings:
            for tool in (f.get("tool"), *(f.get("detected_by") or [])):
                tool_name = tool.get("name", "") if isinstance(tool, dict) else ""
                if tool_name and tool_name not in tools_used:
                    tools_used.append(tool_name)

    # Count targets scanned, without the folders that this report leaves out
    target_count = 0
    for target_dir_name in [
        "individual-repos",
        "individual-images",
        "individual-iac",
        "individual-web",
        "individual-gitlab",
        "individual-k8s",
    ]:
        target_dir = results_dir / target_dir_name
        if target_dir.exists():
            target_count += sum(
                1
                for p in target_dir.iterdir()
                if p.is_dir() and f"{target_dir_name}/{p.name}" not in leave_out
            )

    metadata = _generate_metadata(
        findings,
        scan_id=scan_id,
        tools=sorted(tools_used),
        target_count=target_count,
        own_config=own_config,
        scan_unfinished=unfinished,
        left_out_folders=left_out_folders,
        unread_outputs=unread,
        failed_targets=failed_targets,
    )

    # For the wizard that started this run (#1760): the report reaches its
    # writers. Without this fact, the run wrote no report file.
    wizard_outcome.note(reporting=True)

    # Write reports (v1.0.0: with metadata wrapper)
    if "json" in cfg.outputs:
        write_json(findings, out_dir / "findings.json", metadata=metadata)
    if "md" in cfg.outputs:
        write_markdown(
            findings,
            out_dir / "SUMMARY.md",
            unanalysed=[(d.tool, d.path, d.reason) for d in diagnostics],
            scan_unfinished=unfinished,
            left_out_folders=left_out_folders,
            unread_outputs=unread,
            failed_targets=failed_targets,
        )
    if "yaml" in cfg.outputs:
        try:
            write_yaml(findings, out_dir / "findings.yaml", metadata=metadata)
        except RuntimeError as e:
            # The config asked for this artifact and it will not exist. At
            # DEBUG that was invisible in a normal run, so findings.yaml simply
            # went missing from a report the user had configured.
            _log_fn(
                args,
                "WARN",
                f"findings.yaml was requested in 'outputs' but was not written: {e}",
            )
            logger.debug("YAML reporter unavailable: %s", e)
    if "html" in cfg.outputs:
        # The dashboard is the artifact people publish, so it drops the scan
        # root from what it embeds, `raw` included (#1007).
        write_html(findings, out_dir / "dashboard.html", scan_roots(results_dir))
    if "simple-html" in cfg.outputs:
        write_simple_html(findings, out_dir / "simple-report.html")
    if "sarif" in cfg.outputs:
        write_sarif(findings, out_dir / "findings.sarif")
    if "csv" in cfg.outputs:
        # Get CSV configuration from config
        csv_config = getattr(cfg, "csv", None)
        csv_columns = None
        if csv_config and isinstance(csv_config, dict):
            csv_columns = csv_config.get("columns")
        # Pass suppressions for triage status column (Feature #3)
        write_csv(
            findings,
            out_dir / "findings.csv",
            columns=csv_columns,
            suppressions=suppressions,
        )
    # Gated on `outputs` as well as on there being suppression rules at all.
    # Before chunk 8 `load_suppressions()` returned {} for the shipped
    # jmo.suppress.yml (#538), so this never fired; now that the shipped config
    # loads 11 usable rules, every user of it gets a SUPPRESSIONS.md -- often
    # one that says "No suppressions matched any findings." That was a new
    # artifact appearing as a side effect of an unrelated fix, with no key that
    # could turn it off (#867).
    if "suppressions" in cfg.outputs and suppressions:
        write_suppression_report(
            [str(x) for x in suppressed_ids],
            suppressions,
            out_dir / "SUPPRESSIONS.md",
            summary=suppression_summary,
        )

    # Write compliance framework reports (v1.2.0)
    try:
        if "compliance" in cfg.outputs:
            write_compliance_summary(findings, out_dir / "COMPLIANCE_SUMMARY.md")
            write_pci_dss_report(findings, out_dir / "PCI_DSS_COMPLIANCE.md")
            write_attack_navigator_json(findings, out_dir / "attack-navigator.json")
    except (OSError, PermissionError) as e:
        # DEBUG hid this entirely: all three compliance artifacts could vanish
        # from a report with no record at any level a normal run displays.
        _log_fn(args, "WARN", f"Failed to write compliance reports: {e}")
        logger.debug("Compliance report write failed: %s", e)
    except (KeyError, ValueError, TypeError) as e:
        _log_fn(args, "WARN", f"Failed to write compliance reports: {e}")
        logger.debug("Compliance data formatting error: %s", e)

    # Evaluate and write policy reports (v1.0.0 Feature #5: Policy-as-Code)
    # Determine policies to evaluate using configuration precedence:
    # 1. CLI arguments (highest priority)
    # 2. Environment variables (already loaded via load_config_with_env_overrides)
    # 3. Config file (jmo.yml)
    # 4. Skip if disabled
    policy_names = []
    policy_exit_code = 0
    enforce = False  # with no policy named, nothing is enforced

    # 1. CLI arguments (highest priority)
    if hasattr(args, "policies") and args.policies:
        policy_names = args.policies
        _log_fn(args, "INFO", f"Using policies from CLI: {', '.join(policy_names)}")
    # 2. Config (includes env vars via load_config_with_env_overrides)
    elif (
        cfg.policy.enabled and cfg.policy.auto_evaluate and cfg.policy.default_policies
    ):
        policy_names = cfg.policy.default_policies
        _log_fn(args, "INFO", f"Using policies from config: {', '.join(policy_names)}")
    # 3. Skip if disabled
    elif not cfg.policy.enabled:
        _log_fn(args, "DEBUG", "Policy evaluation disabled via config")

    flag_enforce = bool(getattr(args, "fail_on_policy_violation", False))
    # With no policy, a gate has nothing to fail, and exiting 0 read as a gate
    # that passed (#1773). The flag asks for a gate, so it exits 2.
    # `fail_on_violation` only warns: a project with no policy may share a
    # jmo.yml that has it on (decided 2026-12-01).
    if not policy_names and flag_enforce:
        _log_fn(
            args,
            "ERROR",
            "--fail-on-policy-violation was given, but there is no policy to "
            "evaluate. Exiting 2: a policy gate cannot pass without a policy",
        )
        policy_exit_code = 2
    elif not policy_names and cfg.policy.fail_on_violation:
        _log_fn(
            args,
            "WARN",
            "fail_on_violation is on, but there is no policy to evaluate, so no "
            "policy gate ran",
        )

    if policy_names:
        enforce = flag_enforce or cfg.policy.fail_on_violation
        policy_results: dict[str, Any] = {}
        # Policy name -> why it has no verdict, as evaluate_policies saw it.
        unevaluated: dict[str, str] = {}
        # Why nothing at all was evaluated, when the whole evaluation failed.
        block_reason = ""
        try:
            from scripts.core.reporters.policy_reporter import (
                evaluate_policies,
                write_policy_json,
                write_policy_report,
                write_policy_summary_md,
            )

            _log_fn(
                args,
                "INFO",
                f"Evaluating {len(policy_names)} policies: {', '.join(policy_names)}",
            )

            # The built-in and user directories come from policy_engine's one
            # resolver, which also works from an installed wheel.
            policy_results = evaluate_policies(
                findings,
                policy_names,
                failures=unevaluated,
                timeout=cfg.policy.opa["timeout"],
            )

            if policy_results:
                passed = sum(1 for r in policy_results.values() if r.passed)
                failed = len(policy_results) - passed

                # Each policy's own words, at run time: zero-secrets' says how
                # many secrets it passes unverified, which only the report
                # file said before (#1327).
                for name, result in sorted(policy_results.items()):
                    verdict = "PASSED" if result.passed else "FAILED"
                    _log_fn(args, "INFO", f"{name}: {verdict} - {result.message}")

                _log_fn(
                    args,
                    "INFO",
                    f"Policy evaluation complete: {passed}/{len(policy_results)} passed, {failed} failed",
                )

                # Fail if violations and fail_on_violation=True (check both CLI and config)
                if failed > 0 and enforce:
                    _log_fn(
                        args,
                        "ERROR",
                        f"❌ {failed} policies FAILED. Exiting due to fail_on_violation=True",
                    )
                    policy_exit_code = 1

                # Written after the verdict: a report that cannot be written
                # used to skip the verdict above and exit 0 on a FAILED policy.
                write_policy_report(policy_results, out_dir / "POLICY_REPORT.md")
                write_policy_json(policy_results, out_dir / "policy_results.json")
                write_policy_summary_md(policy_results, out_dir / "POLICY_SUMMARY.md")

        except ImportError as e:
            block_reason = f"the policy reporter could not be imported ({e})"
            _log_fn(args, "DEBUG", f"Policy reporter unavailable: {e}")
            logger.debug(f"Policy reporter import error: {e}")
        except OPANotFoundException as e:
            block_reason = str(e)
            if not enforce:
                # OPA not installed - graceful degradation with warning (not error)
                _log_fn(args, "WARN", f"Policy evaluation skipped: {e}")
                logger.warning("Policy evaluation skipped: OPA not installed")
        except OSError as e:
            # Either the evaluation (OPA could not be started) or a report
            # write; a write failure leaves every verdict in policy_results.
            block_reason = f"an OS error ({e})"
            _log_fn(args, "WARN", f"Policy evaluation or report write failed: {e}")
            logger.debug(f"Policy evaluation or report write failed: {e}")
        except Exception as e:
            block_reason = f"evaluation failed ({e})"
            _log_fn(args, "ERROR", f"Policy evaluation failed: {e}")
            logger.error(f"Policy evaluation error: {e}", exc_info=True)

        # Fail closed. With enforcement on, a requested policy that produced no
        # verdict -- OPA missing, a name that matches no policy, an evaluation
        # error -- is not a pass. Each of these used to log a warning and exit
        # 0, so a gate that never ran read as a gate that passed. 2, not 1: the
        # policy did not fail, it was not evaluated, as `jmo policy` reports an
        # unknown name (#925). Without enforcement the warnings above stand.
        missing = {
            name: unevaluated.get(name) or block_reason or "it produced no result"
            for name in policy_names
            if name not in policy_results
        }
        if missing and enforce:
            for name, reason in missing.items():
                _log_fn(
                    args, "ERROR", f"Policy '{name}' could not be evaluated: {reason}"
                )
            _log_fn(
                args,
                "ERROR",
                f"{len(missing)} requested policies were not evaluated. Exiting 2 "
                "due to fail_on_violation=True: an unevaluated policy cannot pass",
            )
            policy_exit_code = max(policy_exit_code, 2)

    # Write profiling data
    if args.profile:
        try:
            cpu = os.cpu_count() or cfg.profiling_default_threads
            rec_threads = max(
                cfg.profiling_min_threads, min(cfg.profiling_max_threads, cpu)
            )
        except (OSError, RuntimeError, AttributeError) as e:
            _log_fn(
                args,
                "DEBUG",
                f"Failed to determine CPU count, using default threads: {e}",
            )
            logger.debug(f"CPU count detection error: {e}")
            rec_threads = cfg.profiling_default_threads

        job_timings = []
        meta = {}
        try:
            from scripts.core.normalize_and_report import PROFILE_TIMINGS

            job_timings = PROFILE_TIMINGS.get("jobs", [])
            meta = PROFILE_TIMINGS.get("meta", {})
        except (ImportError, AttributeError, KeyError) as e:
            _log_fn(args, "DEBUG", f"Profiling data unavailable: {e}")
            logger.debug(f"Profiling data access error: {e}")

        timings = {
            "aggregate_seconds": round(elapsed, 3),
            "recommended_threads": rec_threads,
            "jobs": job_timings,
            "meta": meta,
        }
        (out_dir / "timings.json").write_text(
            json.dumps(timings, indent=2), encoding="utf-8"
        )

    # Restore environment
    if prev_profile is not None:
        os.environ["JMO_PROFILE"] = prev_profile
    elif "JMO_PROFILE" in os.environ:
        del os.environ["JMO_PROFILE"]

    if prev_threads is not None:
        os.environ["JMO_THREADS"] = prev_threads
    elif "JMO_THREADS" in os.environ and args.threads is not None:
        del os.environ["JMO_THREADS"]

    # Calculate severity counts
    counts = dict.fromkeys(SEV_ORDER, 0)
    for f in findings:
        s = f.get("severity")
        if s in counts:
            counts[s] += 1

    # Determine exit code
    threshold = args.fail_on if args.fail_on is not None else cfg.fail_on
    code = fail_code(threshold, counts)

    # The one-line summary is emitted AFTER the storage hook, at the bottom of
    # this function, so it can name the storage outcome and the exit code the
    # run actually returns. It used to be emitted here, which put it *above* the
    # store attempt: the only trace of a failed write was a single ERROR line in
    # a wall of scan output, and the line a user reads to find out how the run
    # went could not mention it (#801).

    # Auto-storage hook: Store scan in history database if requested.
    #
    # `history_db_path` and `store_error` are bound OUTSIDE the try so the
    # handler can name the database even when the failure happened before the
    # assignment, and so the exit-code check below is reachable on the path
    # where no store was attempted at all.
    store_error: Exception | None = None
    stored_ok = False
    _configured_db = getattr(args, "history_db", None)
    history_db_path = (
        Path(_configured_db) if _configured_db else Path(".jmo/history.db")
    )
    if getattr(args, "store_history", False) and nothing_ran:
        _log_fn(
            args,
            "WARN",
            "No tool ran on any target, so this scan was not stored in the "
            "history database: `jmo trends` would count it as a scan that found "
            "nothing.",
        )
    elif getattr(args, "store_history", False):
        try:
            from scripts.core.history_db import store_scan as db_store_scan

            # Record what the scan actually did, not what the config asks for.
            # `tools_used` was resolved above from .scan_metadata.json (written
            # by the scan) with a findings-derived fallback, and is what
            # findings.json's metadata already reports. Reading cfg.tools here
            # instead made every stored row claim jmo.yml's top-level `tools:`
            # list -- 1790 of 1833 rows named the same 8 tools, including one
            # that was not installed and so cannot have run (#787).
            tools = sorted(tools_used)

            # Get security flags (Phase 6 Step 6.1, 6.2, 6.3)
            no_store_raw = getattr(args, "no_store_raw_findings", False)
            encrypt_findings = getattr(args, "encrypt_findings", False)
            collect_metadata = getattr(args, "collect_metadata", False)

            # Store scan in history database: the findings this run reported,
            # not whatever findings.json is on disk, which this run may not
            # have written, under the id its reports carry.
            db_store_scan(
                results_dir=results_dir,
                findings=findings,
                scan_id=scan_id,
                tools=tools,
                db_path=history_db_path,
                no_store_raw=no_store_raw,
                encrypt_findings=encrypt_findings,
                collect_metadata=collect_metadata,
            )

            stored_ok = True
            _log_fn(args, "INFO", f"Stored scan in history: {scan_id}")
            _log_fn(args, "INFO", f"Database: {history_db_path}")

        except Exception as e:
            # Reported at ERROR, naming the consequence rather than the call
            # that failed. History storage is on unless `--no-store-history`,
            # so this used to be a WARN that scrolled past mid-run followed by
            # a raw traceback -- and the exit code never saw it, so a scan
            # could report success having stored nothing (#903).
            store_error = e
            # `jmo history store` reads <results>/summaries/findings.json,
            # which this run wrote only with `json` in outputs and no --out.
            rerecord = f"`jmo history store --results-dir {results_dir}`"
            if not ("json" in cfg.outputs and out_dir == results_dir / "summaries"):
                rerecord += (
                    f" after `jmo report {results_dir}` with `json` in outputs "
                    f"(it reads summaries/findings.json, which this run did "
                    f"not write there)"
                )
            _log_fn(
                args,
                "ERROR",
                f"Scan results were NOT recorded in the history database "
                f"({history_db_path}): {e}. The scan completed and its reports "
                f"are valid, but `jmo history` will not show this run. "
                f"Re-record it with {rerecord}, or pass --fail-on-store-error "
                f"to make a failed history write exit non-zero.",
            )
            # The traceback is a debugging detail, not a user-facing one: this
            # is a recoverable condition, and printing a stack trace into
            # normal scan output makes it read as a crash.
            _log_fn(args, "DEBUG", f"store_scan traceback: {traceback.format_exc()}")

    # Return non-zero if the severity threshold, a policy violation, or -- only
    # when explicitly asked -- a failed history write says so. Storage is on by
    # default, so failing without the flag would redden scans for users who
    # never asked for history and ran the scan for its findings (#903).
    store_exit_code = (
        1
        if store_error is not None and getattr(args, "fail_on_store_error", False)
        else 0
    )
    final_code = max(code, policy_exit_code, store_exit_code)

    # A gate that nothing failed says that the scan is clean, and nobody can say
    # that of a scan that counts as unfinished (#1998), of a report that lacks what
    # a tool output holds, or of one with a target that counts as failed. 1, not 2:
    # the check was made, and its answer is not yes; 2 is for a check that was asked
    # for and could not be made.
    gates = []
    if threshold:
        gates.append(f"the severity threshold {threshold}")
    if enforce:
        gates.append(f"the enforced policies ({', '.join(policy_names)})")
    if gates and final_code == 0:
        gate = " and ".join(gates)
        in_doubt = []
        if unfinished:
            in_doubt.append(f"The scan counts as unfinished, so {gate}")
        if unread:
            in_doubt.append(
                f"The report lacks what {len(unread)} tool output(s) hold, so "
                f"{as_one_line(gate)}"
            )
        if failed_targets:
            in_doubt.append(
                f"The report has no results for {len(failed_targets)} target(s), so "
                f"{as_one_line(gate)}"
            )
        for reason in in_doubt:
            final_code = 1
            _log_fn(
                args,
                "ERROR",
                f"{reason} cannot be said to hold for it. Exiting 1 instead of 0",
            )

    # One line carrying every verdict the run produced. `history=` is here
    # because an ERROR scrolls past mid-scan while this line is what a user
    # actually goes looking for, and "the row was not written" is exactly the
    # kind of failure that otherwise reads as success (#801). `exit=` reports
    # what the process returns rather than the severity verdict alone -- with
    # --fail-on-store-error the two differ, and the old line printed the
    # severity code while the function returned something else.
    if not getattr(args, "store_history", False):
        history_state = "off"
    elif nothing_ran:
        history_state = "not stored, no tool ran"
    elif stored_ok:
        history_state = "stored"
    else:
        history_state = "NOT STORED"
    _log_fn(
        args,
        "INFO",
        f"Wrote reports to {out_dir} (threshold={threshold or 'none'}, "
        f"exit={final_code}, history={history_state})",
    )

    return final_code
