"""When a scanner counts as having checked a finding's target again (#1979).

The rule `jmo diff` calls a finding resolved by. A wrong "checked" says a
vulnerability was fixed when nobody looked, so every row a scan can leave has
its answer here, and a record that cannot be read never answers "checked".
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from scripts.core import scan_record
from scripts.core.scan_record import (
    HISTORY_UNREAD,
    NO_FIRST_RECORD,
    NO_RECORD,
    NO_SCANNER,
    NO_TARGET,
    NOT_REQUESTED,
    ROW_UNREADABLE,
    SKIP_MEANS_CHECKED,
    TARGET_ABSENT,
    HistoryRecord,
    NotChecked,
    ResultsRecord,
    reasons_text,
)
from scripts.core.scan_timings import (
    FAIL_REASONS,
    SCAN_TIMINGS_FILENAME,
    SKIP_REASONS,
    Reason,
    State,
    ToolRun,
)
from scripts.core.tool_descriptors import DESCRIPTORS
from tests.conftest import needs_permissions, path_mode
from tests.scan_records import (
    TARGET,
    failed,
    ran,
    skipped,
    write_metadata,
    write_target,
)


def finding(tool="hadolint", *, target=TARGET, **extra):
    return {"id": "f1", "tool": {"name": tool}, "target": target, **extra}


def merged(*tools, **extra):
    several = [{"name": tool, "version": "1"} for tool in tools]
    return finding(tools[0], detected_by=several, **extra)


def record(results_dir: Path) -> ResultsRecord:
    """The second scan in `results_dir`. The first scan's folder is only read
    for a target that is not a repository, so here there is none."""
    return ResultsRecord(results_dir / "no-first-scan", results_dir)


def answer(results_dir: Path, asked) -> list[tuple]:
    return [tuple(n) for n in record(results_dir).not_checked(asked)]


# --- which scanners reported it (R2) ------------------------------------------


def test_every_scanner_of_a_merged_finding_must_have_checked(tmp_path):
    """One of two scanners running again and no longer reporting it does not
    withdraw the other's report; the reason names only the one that did not."""
    write_target(tmp_path, [ran("trivy"), failed("checkov", Reason.TIMED_OUT)])
    assert answer(tmp_path, merged("trivy", "checkov")) == [
        ("checkov", "failed", "timed out")
    ]


def test_a_merged_finding_is_checked_when_all_its_scanners_ran(tmp_path):
    write_target(tmp_path, [ran("trivy"), ran("checkov")])
    assert answer(tmp_path, merged("trivy", "checkov")) == []


def test_a_scanner_nobody_named_is_not_one_that_checked(tmp_path):
    write_target(tmp_path, [ran("trivy")])
    nameless = finding() | {"tool": {}}
    assert answer(tmp_path, nameless) == [("unknown", None, NO_SCANNER)]
    half_named = merged("trivy") | {"detected_by": [{"name": "trivy"}, {}]}
    assert answer(tmp_path, half_named) == [("unknown", None, NOT_REQUESTED)]


# --- what a row says (R3) -----------------------------------------------------

CHECKED_SKIPS = {
    Reason.NO_DOCKERFILES,
    Reason.NO_SHELL_SCRIPTS,
    Reason.NO_WORKFLOWS,
    Reason.NO_LOCKFILE,
    Reason.NO_WEB_APP_FILES,
}


def test_every_skip_reason_has_a_decision():
    """A reason added later must not fall into either answer by default."""
    assert set(SKIP_MEANS_CHECKED) == SKIP_REASONS


def test_a_skip_reason_with_no_decision_is_not_checked(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_record, "SKIP_MEANS_CHECKED", {})
    write_target(tmp_path, [skipped("hadolint", Reason.NO_DOCKERFILES)])
    assert answer(tmp_path, finding()) == [("hadolint", "skipped", "no Dockerfiles")]


@pytest.mark.parametrize("reason", sorted(SKIP_REASONS))
def test_a_skip_resolves_only_when_nothing_is_left_to_read(tmp_path, reason):
    write_target(tmp_path, [skipped("hadolint", reason)])
    expected = [] if reason in CHECKED_SKIPS else [("hadolint", "skipped", str(reason))]
    assert answer(tmp_path, finding()) == expected


@pytest.mark.parametrize("reason", sorted(FAIL_REASONS))
def test_a_failed_row_never_checks(tmp_path, reason):
    """Also when a run of it worked and kept findings: the rest was not read."""
    write_target(tmp_path, [failed("hadolint", reason, kept=2)])
    assert answer(tmp_path, finding()) == [("hadolint", "failed", str(reason))]


def test_opengrep_skipped_for_want_of_a_language_did_not_check(tmp_path):
    """Its bundle has rules that read any file, and the skip means those did not
    run: the finding's file can still be there, a README with a reverse shell."""
    write_target(tmp_path, [skipped("opengrep", Reason.NO_RULE_LANGUAGES)])
    assert answer(tmp_path, finding("opengrep")) == [
        ("opengrep", "skipped", "no files in a language the rule bundle reads")
    ]


def test_checkov_skipped_for_want_of_iac_did_not_check(tmp_path):
    """The skip looks for what JMo asks checkov to read (#2002), and still is not
    "checked". A `--framework` of the user's own can make checkov read more than
    that, and a YAML, JSON or `.template` file that JMo could not open or read is
    not counted as CloudFormation. The finding's file can still be there either
    way."""
    assert SKIP_MEANS_CHECKED[Reason.NO_IAC] is False
    write_target(tmp_path, [skipped("checkov", Reason.NO_IAC)])
    assert answer(tmp_path, finding("checkov")) == [
        ("checkov", "skipped", "no IaC files")
    ]


# --- the order a finding is judged in, a results directory --------------------


@pytest.mark.parametrize(
    "target",
    [
        None,
        "app",
        {},
        {"type": "repo"},
        {"type": "repo", "name": ""},
        {"type": "repo", "name": 7},
        {"type": "repo", "name": "."},
        {"type": "repo", "name": ".."},
        {"type": "repo", "name": "../individual-repos/app"},
        {"type": "repo", "name": "x/../app"},
        {"type": "repo", "name": "..\\app"},
        {"type": "repo", "name": "app\0"},
        {"type": "folder", "name": "app"},
        {"type": ["repo"], "name": "app"},
    ],
)
def test_1_a_finding_that_names_no_target(tmp_path, target):
    """The name comes from a file, so it is never joined to a path unchecked:
    `../individual-repos/app` would lead to a folder that vouches for it."""
    write_target(tmp_path, [ran("hadolint")])
    assert answer(tmp_path, finding(target=target)) == [("hadolint", None, NO_TARGET)]


def test_1_an_absolute_target_name_is_not_followed(tmp_path):
    folder = write_target(tmp_path, [ran("hadolint")])
    target = {"type": "repo", "name": str(folder)}
    assert answer(tmp_path, finding(target=target)) == [("hadolint", None, NO_TARGET)]


def test_2_a_folder_with_summaries_only_has_no_record(tmp_path):
    """What CI uploads. Not "the target is gone": nothing says that."""
    (tmp_path / "summaries").mkdir()
    assert answer(tmp_path, finding()) == [("hadolint", None, NO_RECORD)]


def test_3_a_target_the_second_scan_does_not_have(tmp_path):
    write_target(tmp_path, [ran("hadolint")], name="other")
    assert answer(tmp_path, finding()) == [("hadolint", None, TARGET_ABSENT)]


def test_3_the_same_name_under_another_type_is_another_target(tmp_path):
    write_target(tmp_path, [ran("trivy")], kind="image")
    assert answer(tmp_path, finding("trivy")) == [("trivy", None, TARGET_ABSENT)]


def test_4_a_reused_folder_the_second_scan_did_not_visit(tmp_path):
    """An earlier scan's folder stays, with its old rows that say `ran`."""
    write_target(tmp_path, [ran("hadolint")])
    write_target(tmp_path, [ran("hadolint")], name="other")
    write_metadata(tmp_path, {"other": [ran("hadolint")]})
    other = {"type": "repo", "name": "other"}
    assert answer(tmp_path, finding()) == [("hadolint", None, TARGET_ABSENT)]
    assert answer(tmp_path, finding(target=other)) == []


def test_4_metadata_that_cannot_be_read_vouches_for_nothing(tmp_path, caplog):
    write_target(tmp_path, [ran("hadolint")])
    (tmp_path / ".scan_metadata.json").write_text('{"tool_runs": [', encoding="utf-8")
    assert answer(tmp_path, finding()) == [("hadolint", None, NO_RECORD)]
    assert "listed as not checked" in caplog.text


V1_DOCUMENT = {
    "schema_version": 2,
    "target": "app",
    "target_type": "repo",
    "tools": [{"tool": "hadolint", "status": "success", "duration": 1.0}],
}


@pytest.mark.parametrize(
    "content",
    [None, "{not json", "[]", '{"tools": "hadolint"}', json.dumps(V1_DOCUMENT)],
    ids=["missing", "not-json", "not-an-object", "no-rows-list", "v1"],
)
def test_5_a_target_without_a_record_to_go_by(tmp_path, content, caplog):
    folder = write_target(tmp_path, [ran("hadolint")])
    timings = folder / SCAN_TIMINGS_FILENAME
    timings.unlink()
    if content is not None:
        timings.write_text(content, encoding="utf-8")
    assert answer(tmp_path, finding()) == [("hadolint", None, NO_RECORD)]
    # The reader's own words are a report's, and untrue of a comparison.
    assert "is reported" not in caplog.text
    assert ("listed as not checked" in caplog.text) == (content is not None)


@needs_permissions
def test_5_a_folder_that_cannot_be_searched(tmp_path):
    """Python 3.14 answers False for a path it may not check, which would read
    as a target the second scan does not have."""
    folder = write_target(tmp_path, [ran("hadolint")])
    with path_mode(folder.parent, 0o400):
        assert answer(tmp_path, finding()) == [("hadolint", None, NO_RECORD)]


def test_6_a_record_with_no_rows_at_all(tmp_path):
    write_target(tmp_path, [])
    assert answer(tmp_path, finding()) == [("hadolint", None, "target not scanned")]


def test_7_a_scanner_that_was_not_asked_for(tmp_path):
    write_target(tmp_path, [ran("shellcheck")])
    assert answer(tmp_path, finding()) == [("hadolint", None, NOT_REQUESTED)]


@pytest.mark.parametrize("names_its_tool", [True, False])
def test_7_a_row_that_does_not_parse_is_not_one_that_was_not_requested(
    tmp_path, names_its_tool
):
    folder = write_target(tmp_path, [ran("shellcheck"), ran("hadolint")])
    path = folder / SCAN_TIMINGS_FILENAME
    document = json.loads(path.read_text(encoding="utf-8"))
    document["tools"][1]["state"] = "exploded"
    if not names_its_tool:
        del document["tools"][1]["tool"]
    path.write_text(json.dumps(document), encoding="utf-8")
    assert answer(tmp_path, finding()) == [("hadolint", None, ROW_UNREADABLE)]
    assert answer(tmp_path, finding("shellcheck")) == []


def test_two_targets_are_judged_each_by_its_own_rows(tmp_path):
    write_target(tmp_path, [ran("hadolint")])
    write_target(tmp_path, [failed("hadolint", Reason.EXIT_CODE)], name="other")
    second = record(tmp_path)
    other = {"type": "repo", "name": "other"}
    assert second.not_checked(finding()) == []
    assert reasons_text(second.not_checked(finding(target=other))) == (
        "hadolint: unaccepted exit code"
    )


def test_a_reason_that_two_rows_give_is_said_once():
    """One scanner, skipped on one target and failed on another, both for the same
    reason. The parts stay in the order in which they came, and one that differs
    in its scanner or in its reason is another part."""
    rows = [
        NotChecked("trivy", "skipped", "not installed"),
        NotChecked("hadolint", "failed", "not installed"),
        NotChecked("trivy", "failed", "not installed"),
        NotChecked("trivy", "failed", "timed out"),
    ]
    parts = ["trivy: not installed", "hadolint: not installed", "trivy: timed out"]
    assert reasons_text(rows) == "; ".join(parts)


def test_a_targets_record_is_read_once_and_warned_of_once(tmp_path, caplog):
    folder = write_target(tmp_path, [ran("hadolint")])
    (folder / SCAN_TIMINGS_FILENAME).write_text("{", encoding="utf-8")
    second = record(tmp_path)
    for _ in range(3):
        assert second.not_checked(finding())
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1


# --- a finding from git history (R4) ------------------------------------------

IN_HISTORY = {"secretContext": {"commit": "abc123"}}


@pytest.mark.parametrize("tool", ["gitleaks", "trufflehog"])
@pytest.mark.parametrize(
    ("invocations", "read"), [(0, False), (1, False), (2, True), (3, True)]
)
def test_a_history_finding_needs_the_history_run(tmp_path, tool, invocations, read):
    """A shallow clone leaves the row `ran`, with the tree's run alone."""
    write_target(tmp_path, [ran(tool, invocations=invocations)])
    expected = [] if read else [(tool, "ran", HISTORY_UNREAD)]
    assert answer(tmp_path, finding(tool, **IN_HISTORY)) == expected
    # One the tree holds needs only the tree's run.
    assert answer(tmp_path, finding(tool)) == []


def test_a_history_finding_is_not_checked_by_a_row_without_a_count(tmp_path):
    folder = write_target(tmp_path, [ran("gitleaks", invocations=2)])
    path = folder / SCAN_TIMINGS_FILENAME
    document = json.loads(path.read_text(encoding="utf-8"))
    del document["tools"][0]["invocations"]
    path.write_text(json.dumps(document), encoding="utf-8")
    assert answer(tmp_path, finding("gitleaks", **IN_HISTORY)) == [
        ("gitleaks", "ran", HISTORY_UNREAD)
    ]


@pytest.mark.parametrize("history_first", [True, False])
def test_one_record_judges_a_tree_and_a_history_finding_apart(tmp_path, history_first):
    """The answer for one must not be kept for the other."""
    write_target(tmp_path, [ran("gitleaks", invocations=1)])
    second = record(tmp_path)
    tree, past = finding("gitleaks"), finding("gitleaks", **IN_HISTORY)
    asked = [past, tree] if history_first else [tree, past]
    said = {id(f): second.not_checked(f) for f in asked}
    assert said[id(tree)] == []
    assert said[id(past)] == [("gitleaks", "ran", HISTORY_UNREAD)]


@pytest.mark.parametrize("reason", sorted(CHECKED_SKIPS))
def test_a_skip_never_checks_a_history_finding(tmp_path, reason):
    """That the tree holds no such file today says nothing of its past. No scan
    writes this row for a secret scanner; a damaged record can hold it."""
    write_target(tmp_path, [skipped("gitleaks", reason)])
    assert answer(tmp_path, finding("gitleaks", **IN_HISTORY)) == [
        ("gitleaks", "skipped", HISTORY_UNREAD)
    ]
    assert answer(tmp_path, finding("gitleaks")) == []


def test_a_skip_that_does_not_count_keeps_its_reason_for_a_history_finding(tmp_path):
    write_target(tmp_path, [skipped("gitleaks", Reason.NOT_INSTALLED)])
    assert answer(tmp_path, finding("gitleaks", **IN_HISTORY)) == [
        ("gitleaks", "skipped", "not installed")
    ]


def test_a_failed_history_run_says_how_it_failed(tmp_path):
    write_target(tmp_path, [failed("gitleaks", Reason.TIMED_OUT, kept=0)])
    assert answer(tmp_path, finding("gitleaks", **IN_HISTORY)) == [
        ("gitleaks", "failed", "timed out")
    ]


def test_a_scanner_that_never_reads_history_has_no_such_run_to_miss(tmp_path):
    """opengrep beside gitleaks in one merged finding: it always makes one run,
    and asking it for two would keep the finding open for good."""
    write_target(tmp_path, [ran("gitleaks", invocations=2), ran("opengrep")])
    assert answer(tmp_path, merged("gitleaks", "opengrep", **IN_HISTORY)) == []


def test_the_scanners_that_read_history_are_the_two_tested_here():
    readers = {name for name, d in DESCRIPTORS.items() if d.reads_history}
    assert readers == {"gitleaks", "trufflehog"}


# --- the history database's rows (R5) -----------------------------------------


def rows(targets: dict[str, list[ToolRun]]) -> list[dict]:
    """`get_scan_tool_runs`' answer for these repositories."""
    return [
        {
            "target": label,
            "target_type": "repo",
            "tool": row.tool,
            "state": row.state.value,
            "reason": None if row.reason is None else row.reason.value,
            "seconds": 1.0,
            "exit_code": 0,
            "attempts": 1,
            "own_config": None,
        }
        for label, runs in targets.items()
        for row in runs
    ]


def judged(first, second, asked) -> list[tuple]:
    record = HistoryRecord(rows(first), rows(second))
    return [tuple(n) for n in record.not_checked(asked)]


def stored(tool="hadolint", fid="f1"):
    return {"id": fid, "tool": {"name": tool}}


def test_history_needs_every_target_the_scanner_had(tmp_path):
    first = {"a": [ran("hadolint")], "b": [ran("hadolint")]}
    second = {"a": [ran("hadolint")], "b": [failed("hadolint", Reason.EXIT_CODE)]}
    assert judged(first, first, stored()) == []
    assert judged(first, second, stored()) == [
        ("hadolint", "failed", "unaccepted exit code")
    ]
    assert judged(first, {"a": [ran("hadolint")]}, stored()) == [
        ("hadolint", None, TARGET_ABSENT)
    ]


def test_history_says_one_reason_once_and_two_reasons_both():
    first = {name: [ran("hadolint")] for name in "abc"}
    second = {
        "a": [failed("hadolint", Reason.TIMED_OUT)],
        "b": [failed("hadolint", Reason.TIMED_OUT)],
        "c": [ran("shellcheck")],
    }
    assert judged(first, second, stored()) == [
        ("hadolint", "failed", "timed out"),
        ("hadolint", None, NOT_REQUESTED),
    ]


def test_history_targets_of_two_types_are_two_targets():
    first = rows({"app": [ran("trivy")]})
    image = [row | {"target_type": "image"} for row in first]
    assert HistoryRecord(first, image).not_checked(stored("trivy")) == [
        ("trivy", None, TARGET_ABSENT)
    ]


def test_history_without_rows_cannot_say():
    app = {"app": [ran("hadolint")]}
    assert judged(app, {}, stored()) == [("hadolint", None, NO_RECORD)]
    assert judged({}, app, stored()) == [("hadolint", None, NO_FIRST_RECORD)]


@pytest.mark.parametrize("reason", sorted(FAIL_REASONS))
def test_history_a_failed_first_row_may_have_found_something(reason):
    """A failed row can keep findings (#1369), and the database does not say
    whether it did. Three reasons mean that nothing ran, so no finding came from
    there: a scanner missing from both scans would otherwise keep every merged
    finding from ever being resolved."""
    nothing_ran = {
        Reason.NOT_INSTALLED,
        Reason.NO_FILES_TO_SCAN,
        Reason.BEFORE_TOOLS,
    }
    both = {"app": [ran("trivy"), failed("checkov", reason)]}
    expected = [] if reason in nothing_ran else [("checkov", "failed", str(reason))]
    assert judged(both, both, stored("trivy", "cluster-f1")) == expected


def test_history_a_merged_finding_needs_every_scanner_of_the_first_scan():
    """The database does not say which scanners reported it."""
    first = {"app": [ran("trivy"), ran("checkov")]}
    second = {"app": [ran("trivy"), failed("checkov", Reason.TIMED_OUT)]}
    assert judged(first, second, stored("trivy")) == []
    assert judged(first, second, stored("trivy", "cluster-f1")) == [
        ("checkov", "failed", "timed out")
    ]


@pytest.mark.parametrize(
    "damage",
    [
        {"state": State.SKIPPED.value, "reason": "a later version's"},
        {"attempts": float("inf")},
        {"own_config": [1]},
    ],
    ids=["unknown-reason", "infinite-count", "config-of-another-shape"],
)
def test_history_a_row_that_cannot_be_read_is_not_checked(damage):
    app = {"app": [ran("hadolint")]}
    second = rows(app)
    second[0] |= damage
    assert HistoryRecord(rows(app), second).not_checked(stored()) == [
        ("hadolint", None, ROW_UNREADABLE)
    ]


def test_history_a_finding_that_names_no_scanner():
    app = {"app": [ran("hadolint")]}
    assert judged(app, app, {"id": "f1", "tool": {"name": ""}}) == [
        ("unknown", None, NO_SCANNER)
    ]


# --- the cost of a comparison --------------------------------------------------


def test_a_scanner_is_judged_once_however_many_findings_it_had(tmp_path, monkeypatch):
    """1,000 findings over 100 targets read 100,000 rows, one by one."""
    read, judged_parts = [], []
    from_dict, judge_part = ToolRun.from_dict, scan_record._judge_part
    monkeypatch.setattr(
        scan_record.ToolRun, "from_dict", lambda run: read.append(1) or from_dict(run)
    )
    monkeypatch.setattr(
        scan_record,
        "_judge_part",
        lambda *args: judged_parts.append(1) or judge_part(*args),
    )
    targets = {f"app{i}": [failed("hadolint", Reason.TIMED_OUT)] for i in range(100)}
    history = HistoryRecord(rows(targets), rows(targets))
    for i in range(1000):
        assert history.not_checked(stored(fid=f"f{i}"))
    assert len(read) == 100

    for name, own in targets.items():
        write_target(tmp_path, own, name=name)
    second = record(tmp_path)
    for i in range(1000):
        target = {"type": "repo", "name": f"app{i % 100}"}
        assert second.not_checked(finding(target=target))
    assert len(judged_parts) == 100
