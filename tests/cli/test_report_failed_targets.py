"""A report on a target that the scan itself calls failed.

`jmo scan` and `jmo ci` exit 1 when one of their targets counts as failed. A report
made as a step of its own read the same results folder, said nothing of the target, and
its gate passed. The tests write the records with the scan's own writer, or by hand
where no scan writes such a record, and no scanner runs. The command and the report
writers are the real ones, and a stand-in takes the place of the policy engine.
"""

from __future__ import annotations

import argparse
import json
import logging
from contextlib import suppress
from pathlib import Path

import pytest

from scripts.cli import jmo, report_orchestrator
from scripts.cli.scan_orchestrator import TARGET_FAILED, classify_target_outcome
from scripts.core.policy_engine import PolicyResult
from scripts.core.reporters.basic_reporter import UNFINISHED_NOTICE, write_json
from scripts.core.scan_timings import (
    OUTCOME_FAILED_BEFORE_TOOLS,
    Reason,
    write_scan_timings,
)
from tests.cli import test_report_unread_outputs as no_adapter
from tests.cli import test_report_unreadable_outputs as not_read
from tests.cli.test_report_unread_outputs import GATES, INFO, SEVERITY_GATE
from tests.scan_records import (
    failed,
    leave_unfinished,
    ran,
    skipped,
    write_metadata,
    write_target,
)

# The fixtures.
results, report = no_adapter.results, no_adapter.report

NO_RESULTS = (
    "{}: this report has no results for {} target(s) that count as failed: {}. Look in "
    "the scan-timings.json of each folder for the reason, and scan again"
)
NOTICE = (
    "> **Some targets count as failed**, so this summary has no results for them: {}. "
    "Look in the `scan-timings.json` of each folder for the reason, and scan again."
)
GATE = (
    "The report has no results for {} target(s), so {} cannot be said to hold for it. "
    "Exiting 1 instead of 0"
)
HIGH = ("--fail-on", "HIGH")
TIMED_OUT = failed("hadolint", Reason.TIMED_OUT)
# One finding, which is MEDIUM.
HADOLINT = no_adapter.HADOLINT
FORGED = "x\nERROR 00:00:00 forged"
FORGED_IN_ONE_LINE = r"x\nERROR 00:00:00 forged"
# Of an entry that is no folder. Its second line looks like one of the log.
EXTRA = "notes\nERROR 00:00:00 extra\nend"


def _entry(name: str = "app", kind: str = "repo") -> dict[str, str]:
    return {"target": name, "target_type": kind}


def _names_app(got, results: Path) -> None:
    """Wherever the report names a failed target."""
    for meta in (got.meta, got.yaml_meta):
        assert meta.get("failed_targets") == [_entry()]
    named = [line for line in got.warned if "count as failed" in line]
    assert named == [NO_RESULTS.format(results, 1, "individual-repos/app")]
    assert NOTICE.format("`individual-repos/app`") in got.summary


def _names_none(got) -> None:
    for meta in (got.meta, got.yaml_meta):
        assert "failed_targets" not in meta
    assert [line for line in got.warned if "count as failed" in line] == []
    assert "count as failed" not in got.summary


# The rows of one repository, the files beside them, and whether it counts as failed.
OUTCOMES = {
    "every-tool-failed": ([TIMED_OUT, failed("trivy", Reason.EXIT_CODE)], {}, True),
    "beside-an-old-output": ([TIMED_OUT], {"hadolint.json": HADOLINT}, True),
    "failed-beside-not-installed": (
        [TIMED_OUT, skipped("trivy", Reason.NOT_INSTALLED)],
        {},
        True,
    ),
    "no-rows": ([], {}, True),
    "needs-a-url": ([skipped("nuclei", Reason.NEEDS_URL)], {}, True),
    "all-not-installed": (
        [skipped(tool, Reason.NOT_INSTALLED) for tool in ("hadolint", "trivy")],
        {},
        False,
    ),
    "nothing-to-read": ([skipped("hadolint", Reason.NO_DOCKERFILES)], {}, False),
    "one-ran-beside-one-failed": (
        [ran("shellcheck"), TIMED_OUT],
        {"shellcheck.json": "[]"},
        False,
    ),
    "kept-0": ([failed("trufflehog", Reason.EXIT_CODE, kept=0)], {}, False),
    # An empty file is how TruffleHog says that it found nothing.
    "kept-1": (
        [failed("trufflehog", Reason.EXIT_CODE, kept=1)],
        {"trufflehog.json": ""},
        False,
    ),
}


@pytest.mark.parametrize("of_its_scan", [False, True], ids=["by-itself", "its-scan"])
@pytest.mark.parametrize(
    ("rows", "files", "is_failed"), OUTCOMES.values(), ids=OUTCOMES
)
def test_the_gate_goes_by_the_rule_of_the_scan(
    results, report, rows, files, is_failed, of_its_scan
):
    folder = write_target(results, rows)
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8")

    got = report(*INFO, of_its_scan=of_its_scan)

    of_the_scan = classify_target_outcome({row.tool: row for row in rows})
    assert (of_the_scan == TARGET_FAILED) is is_failed
    assert got.found == []
    if is_failed:
        assert (got.code, got.errors) == (1, [GATE.format(1, SEVERITY_GATE)])
        _names_app(got, results)
    else:
        assert (got.code, got.errors) == (0, [])
        _names_none(got)


@pytest.mark.parametrize(
    "rows", [{}, {"trivy": failed("trivy", Reason.BEFORE_TOOLS)}], ids=["none", "one"]
)
def test_a_target_that_failed_before_its_tools(results, report, rows):
    """Such as a GitLab project that could not be cloned."""
    folder = results / "individual-repos" / "app"
    folder.mkdir(parents=True)
    write_scan_timings(
        folder,
        rows,
        target="app",
        target_type="repo",
        wall_seconds=1.0,
        outcome=OUTCOME_FAILED_BEFORE_TOOLS,
        error="e",
    )

    got = report(*INFO)

    assert (got.code, got.errors) == (1, [GATE.format(1, SEVERITY_GATE)])
    _names_app(got, results)


def _record(version: object, *rows: dict) -> str:
    return json.dumps({"schema_version": version, "tools": [*rows]})


_OLD_ROW = {"tool": "hadolint", "status": "error"}


@pytest.mark.parametrize(
    "text",
    [None, "{", "null", "[]", "{}", _record(2, _OLD_ROW), _record(None, _OLD_ROW)],
    ids=["no-file", "cut", "null", "list", "object", "version-2", "no-version"],
)
def test_a_folder_without_rows_to_go_by_passes_as_before(results, report, text):
    """Its outputs are read."""
    folder = results / "individual-repos" / "app"
    folder.mkdir(parents=True)
    (folder / "hadolint.json").write_text(HADOLINT, encoding="utf-8")
    if text is not None:
        (folder / "scan-timings.json").write_text(text, encoding="utf-8")

    got = report(*HIGH)

    assert (got.code, got.errors) == (0, [])
    assert got.found == [("hadolint", "DL3006")]
    _names_none(got)


@pytest.mark.parametrize(
    "text",
    [_record(2), _record(None), _record("6", TIMED_OUT.to_dict())],
    ids=["version-2-without-rows", "no-version-without-rows", "version-in-a-string"],
)
def test_another_record_from_which_nothing_is_read(results, report, text):
    folder = write_target(results, [])
    (folder / "scan-timings.json").write_text(text, encoding="utf-8")

    got = report(*INFO)

    assert (got.code, got.errors) == (1, [GATE.format(1, SEVERITY_GATE)])
    _names_app(got, results)


@pytest.mark.parametrize(
    ("flags", "config", "passes", "code", "named"), GATES.values(), ids=GATES
)
def test_each_kind_of_gate(
    results, report, monkeypatch, flags, config, passes, code, named
):
    def evaluate(findings, names, **_):
        if passes is None:
            return {}
        return {name: PolicyResult(name, passes, message="m") for name in names}

    monkeypatch.setattr(
        "scripts.core.reporters.policy_reporter.evaluate_policies", evaluate
    )
    write_target(results, [TIMED_OUT])

    got = report(*flags, **config)

    assert got.code == code
    _names_app(got, results)
    why = [error for error in got.errors if "Exiting 1 instead of 0" in error]
    assert why == ([GATE.format(1, named)] if named else [])


def _with_a_finding(results: Path) -> None:
    folder = write_target(results, [ran("hadolint")], name="good")
    (folder / "hadolint.json").write_text(HADOLINT, encoding="utf-8")


@pytest.mark.parametrize("backwards", [True, False])
def test_failed_targets_beside_a_good_one(results, report, monkeypatch, backwards):
    _with_a_finding(results)
    for kind, name in (("repo", "b"), ("image", "z"), ("repo", "a")):
        write_target(results, [failed("trivy", Reason.TIMED_OUT)], kind=kind, name=name)
    (results / "individual-repos" / "notes.txt").write_text("n", encoding="utf-8")
    real = Path.iterdir
    monkeypatch.setattr(
        Path, "iterdir", lambda self: iter(sorted(real(self), reverse=backwards))
    )

    got = report(*HIGH)

    assert (got.code, got.found) == (1, [("hadolint", "DL3006")])
    assert got.errors == [GATE.format(3, "the severity threshold HIGH")]
    # By type, then by name.
    entries = [_entry("z", "image"), _entry("a"), _entry("b")]
    assert got.meta["failed_targets"] == got.yaml_meta["failed_targets"] == entries
    folders = ["individual-images/z", "individual-repos/a", "individual-repos/b"]
    assert got.warned == [NO_RESULTS.format(results, 3, ", ".join(folders))]
    notice = NOTICE.format(", ".join(f"`{folder}`" for folder in folders))
    title = f"# Security Summary\n\n{notice}\n\nTotal findings: 1 | "
    assert got.summary.startswith(title)


@pytest.mark.parametrize(
    ("count", "more"), [(10, ""), (12, " and 2 more")], ids=["ten", "twelve"]
)
def test_the_warning_names_ten_at_every_log_level(results, report, count, more):
    names = [f"t{number:02}" for number in range(count)]
    for name in names:
        write_target(results, [TIMED_OUT], name=name)

    got = report("--log-level", "ERROR")

    assert (got.code, got.errors) == (0, [])
    folders = [f"individual-repos/{name}" for name in names]
    named = ", ".join(folders[:10]) + more
    assert got.warned == [NO_RESULTS.format(results, count, named)]
    assert got.meta["failed_targets"] == [_entry(name) for name in names]
    assert NOTICE.format(", ".join(f"`{f}`" for f in folders)) in got.summary


def test_a_writer_that_is_handed_no_list_writes_no_key(tmp_path):
    """Such as `normalize_and_report.py` run by itself, which does not ask."""
    write_json([], tmp_path / "findings.json")

    document = json.loads((tmp_path / "findings.json").read_bytes())
    assert "failed_targets" not in document["meta"]


class TestTheFolderOfAnEarlierScan:
    @pytest.fixture(autouse=True)
    def used_again(self, results):
        """The last scan wrote `good`, and an earlier one failed on `app`."""
        _with_a_finding(results)
        write_metadata(results, {"good": [ran("hadolint")]})
        write_target(results, [TIMED_OUT])

    def test_does_not_count_for_the_report_of_the_scan(self, results, report):
        got = report(*HIGH, of_its_scan=True)

        assert (got.code, got.errors) == (0, [])
        assert got.meta["left_out_folders"] == ["individual-repos/app"]
        _names_none(got)

    def test_counts_for_a_report_by_itself(self, results, report):
        got = report(*HIGH)

        assert (got.code, len(got.errors)) == (1, 1)
        _names_app(got, results)

    def test_counts_when_the_scan_recorded_no_folders(self, results, report):
        """Its report cannot tell the folder from one of its own."""
        metadata = results / ".scan_metadata.json"
        document = json.loads(metadata.read_bytes())
        del document["target_folders"]
        metadata.write_text(json.dumps(document), encoding="utf-8")

        got = report(*HIGH, of_its_scan=True)

        assert (got.code, len(got.errors)) == (1, 1)
        _names_app(got, results)


def test_beside_every_other_reason(results, report):
    """And before the line about the files that a tool could not analyse."""
    rows = [ran(tool) for tool in ("semgrep", "hadolint", "opengrep")]
    folder = write_target(results, rows, name="good")
    (folder / "semgrep.json").write_text(no_adapter.SEMGREP, encoding="utf-8")
    (folder / "hadolint.json").write_bytes(b"")
    (folder / "opengrep.json").write_bytes(b'{"results": [], "errors": ["e"]}')
    write_target(results, [TIMED_OUT])
    leave_unfinished(results)

    got = report(*INFO)

    unfinished = (
        f"The scan counts as unfinished, so {SEVERITY_GATE} cannot be said to hold for "
        "it. Exiting 1 instead of 0"
    )
    lacks = not_read.GATE.format(2, SEVERITY_GATE)
    assert got.code == 1
    assert got.errors == [unfinished, lacks, GATE.format(1, SEVERITY_GATE)]
    assert got.warned[-4:-1] == [
        no_adapter.LACKS.format(results, 1, "semgrep (1)"),
        not_read.LACKS.format(results, 1, "hadolint (1)"),
        NO_RESULTS.format(results, 1, "individual-repos/app"),
    ]
    assert "could not be analysed, reported by opengrep" in got.warned[-1]
    notices = [
        UNFINISHED_NOTICE,
        no_adapter.NOTICE.format("`semgrep` (1 file)"),
        not_read.NOTICE.format("`hadolint` (1 file)"),
        NOTICE.format("`individual-repos/app`"),
    ]
    top = "\n\n".join(["# Security Summary", *notices, "Total findings: 0"])
    assert got.summary.startswith(top)


def test_a_finding_over_the_threshold_fails_the_gate_alone(results, report):
    _with_a_finding(results)
    write_target(results, [TIMED_OUT])

    got = report("--fail-on", "MEDIUM")

    assert (got.code, got.errors) == (1, [])
    _names_app(got, results)


@pytest.mark.parametrize(
    ("row", "is_failed"),
    [
        (None, True),
        (TIMED_OUT, True),
        (ran("hadolint"), False),
        (skipped("hadolint", Reason.NO_DOCKERFILES), False),
    ],
    ids=["alone", "beside-failed", "beside-ran", "beside-skipped"],
)
def test_a_row_that_cannot_be_read_is_warned_of_once(results, report, row, is_failed):
    """And the other rows say whether the target counts as failed."""
    folder = write_target(results, [row] if row else [])
    path = folder / "scan-timings.json"
    document = json.loads(path.read_bytes())
    document["tools"].append({"tool": "trivy", "state": "no such state"})
    path.write_text(json.dumps(document), encoding="utf-8")

    got = report(*INFO)

    said = "app/scan-timings.json: a tool row cannot be read and is ignored: "
    assert len([line for line in got.warned if line.startswith(said)]) == 1
    assert got.code == (1 if is_failed else 0)
    if is_failed:
        _names_app(got, results)
    else:
        _names_none(got)


def test_the_question_logs_nothing_of_its_own(results, caplog):
    """At any level: what is wrong with a record is said where the outputs are read."""
    write_target(results, [TIMED_OUT], name="failed")
    repos = results / "individual-repos"
    records = {
        "cut": "{",
        "no-list": json.dumps({"schema_version": 6}),
        "unreadable-row": _record(6, {"tool": "trivy", "state": "no such state"}),
    }
    for name, text in records.items():
        (repos / name).mkdir()
        (repos / name / "scan-timings.json").write_text(text, encoding="utf-8")
    plain = repos / "notes.txt"
    plain.touch()
    # Each where the system lets the test make it.
    with suppress(OSError):
        (repos / EXTRA).touch()
    with suppress(OSError):
        (repos / f"link-{EXTRA}").symlink_to(plain)
    with suppress(OSError):
        (repos / f"dead-{EXTRA}").symlink_to(repos / "nothing")

    with caplog.at_level(logging.DEBUG):
        found = report_orchestrator._failed_targets(results, ())

    assert found == [
        {"target": "failed", "target_type": "repo"},
        {"target": "unreadable-row", "target_type": "repo"},
    ]
    assert caplog.records == []


@pytest.mark.parametrize("of_its_scan", [False, True], ids=["by-itself", "its-scan"])
def test_a_plain_file_beside_a_target_is_not_spoken_of(results, report, of_its_scan):
    """It has no record, so there is nothing to say of one."""
    write_target(results, [ran("hadolint")])
    try:
        (results / "individual-repos" / EXTRA).touch()
    except OSError:
        pytest.skip("this system does not let a file's name hold a line break")

    got = report(*INFO, "--human-logs", "--log-level", "DEBUG", of_its_scan=of_its_scan)

    assert got.code == 0
    forged = "ERROR 00:00:00 extra"
    assert [line for line in got.lines if line.startswith(forged)] == []
    assert "scan-timings.json cannot be read" not in "\n".join(got.lines)


class TestANameFromTheDisk:
    @staticmethod
    def _failed(results: Path, name: str) -> None:
        try:
            write_target(results, [TIMED_OUT], name=name)
        except (OSError, UnicodeError):
            pytest.skip("this system does not let the test make such a name")

    def test_with_a_line_break_begins_no_line(self, results, report):
        """Of the log. In `SUMMARY.md` it is one span, in which a line break is a
        space."""
        self._failed(results, FORGED)

        got = report("--human-logs")

        assert [line for line in got.lines if line.startswith("ERROR")] == []
        (line,) = (line for line in got.lines if "forged" in line)
        assert f"count as failed: individual-repos/{FORGED_IN_ONE_LINE}. Look" in line
        shown = "`individual-repos/x ERROR 00:00:00 forged`"
        assert NOTICE.format(shown) in got.summary
        assert got.meta["failed_targets"] == [_entry(FORGED)]

    def test_that_is_not_utf_8(self, results, report):
        """As it is, it would end the report."""
        self._failed(results, "old\udcff")

        got = report(*INFO)

        assert (got.code, got.errors) == (1, [GATE.format(1, SEVERITY_GATE)])
        assert got.meta["failed_targets"] == [_entry(r"old\udcff")]
        assert NOTICE.format(r"`individual-repos/old\udcff`") in got.summary

    def test_with_markup_is_shown_as_it_is(self, results, report):
        self._failed(results, "a`<b>")

        got = report()

        assert NOTICE.format("`` individual-repos/a`<b> ``") in got.summary


class TestALineBreakInTheNameOfTheResultsDirectory:
    @pytest.fixture
    def results(self, tmp_path) -> Path:
        folder = tmp_path / FORGED
        try:
            folder.mkdir()
        except OSError:
            pytest.skip("this system does not let a folder's name hold a line break")
        return folder

    def test_begins_no_line_of_the_log(self, results, report, monkeypatch):
        """`--out` keeps the name out of the line that says where the report is."""
        write_target(results, [TIMED_OUT])
        monkeypatch.chdir(results)

        got = report("--human-logs", "--out", "summaries")

        assert [line for line in got.lines if line.startswith("ERROR")] == []
        (line,) = (line for line in got.lines if "count as failed" in line)
        assert f"{FORGED_IN_ONE_LINE}: this report has no results for 1 target" in line


def test_a_line_break_in_the_name_of_a_policy_begins_no_line(
    results, report, monkeypatch
):
    monkeypatch.setattr(
        "scripts.core.reporters.policy_reporter.evaluate_policies",
        lambda findings, names, **_: {n: PolicyResult(n, True) for n in names},
    )
    write_target(results, [TIMED_OUT])
    enforced = ("--policy", FORGED, "--fail-on-policy-violation")

    got = report(*enforced, "--human-logs", "--log-level", "ERROR")

    (line,) = (line for line in got.lines if "forged" in line)
    assert f"so the enforced policies ({FORGED_IN_ONE_LINE}) cannot be said" in line


@pytest.mark.parametrize("option", ["--fail-on", "--fail-on-policy-violation"])
@pytest.mark.parametrize(("command", "says_it"), [("report", True), ("ci", False)])
def test_the_help_of_a_gate_names_the_reason(command, says_it, option):
    """That of `jmo ci` does not: it exits 1 for such a target without a gate too."""
    (commands,) = (
        action
        for action in jmo.build_parser()._actions
        if isinstance(action, argparse._SubParsersAction)
    )
    gates = commands.choices[command]._actions
    (gate,) = (action for action in gates if option in action.option_strings)

    assert ("a target counts as failed" in gate.help) is says_it
