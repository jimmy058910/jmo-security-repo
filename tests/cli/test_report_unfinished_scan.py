"""`jmo report` on a scan that counts as unfinished (#1998).

A stopped scan leaves `.scan_session.json` in its results directory. The report
there holds a part of the scan, and it was written, and exited, as one of a whole
scan. The tests build the directories by hand and write the scanner output in
them themselves. The command and the report writers are the real ones. Stand-ins
take the place of the policy engine, of an error of the file system, and, where a
test says so, of what a report must not read. The reports of scans that ran are
in `test_scan_target_names.py`.
"""

from __future__ import annotations

import argparse
import json
import sys
import types
from pathlib import Path

import pytest
import yaml

from scripts.cli import jmo
from scripts.cli.scan_session import SESSION_FILE
from scripts.core import scan_timings
from scripts.core.policy_engine import PolicyResult
from scripts.core.reporters.basic_reporter import write_json
from scripts.core.reporters.yaml_reporter import write_yaml
from scripts.core.scan_timings import OwnConfig, Reason, State, ToolRun
from tests.scan_records import (
    Scans,
    finding,
    leave_unfinished,
    ran,
    skipped,
    write_metadata,
    write_target,
)

TITLE = "# Security Summary\n"
NOTICE = "**The scan did not finish**"
WARNING = (
    "{}: the scan in this directory did not finish, so this report holds only what is "
    "in the directory (scanners and targets that the scan had not reached are missing, "
    "or are there from an earlier scan); finish it with `jmo scan --resume`, or scan "
    "again"
)


def _scanned(results: Path, name: str, *codes: str) -> None:
    """A repository that hadolint ran on, and what it found there, each thing of
    MEDIUM severity."""
    found = [
        {"code": code, "level": "warning", "message": "m", "file": "Dockerfile"}
        | {"line": 1, "column": 1}
        for code in codes
    ]
    folder = write_target(results, [ran("hadolint")], name=name)
    (folder / "hadolint.json").write_text(json.dumps(found), encoding="utf-8")


@pytest.fixture
def results(tmp_path) -> Path:
    """A finished scan of one repository, with one finding."""
    _scanned(tmp_path / "results", "app", "DL3006")
    write_metadata(tmp_path / "results", {"app": [ran("hadolint")]})
    return tmp_path / "results"


@pytest.fixture
def report(results, tmp_path, monkeypatch, capsys):
    """Return `report(*flags, **config)`: `jmo report` as a user types it, its
    exit code, its files, and the lines it logged. `store` asks for the history
    database, which only the report of a scan can."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    config_file = tmp_path / "jmo.yml"
    written = results / "summaries"

    def run(*flags: str, store: bool = False, **config):
        config = {"outputs": ["json", "md", "yaml"], **config}
        config_file.write_bytes(yaml.safe_dump(config).encode())
        argv = ["report", str(results), "--config", str(config_file), *flags]
        capsys.readouterr()
        if store:
            monkeypatch.setattr(sys, "argv", ["jmo", *argv])
            args = jmo.parse_args()
            args.store_history, args.history_db = True, str(tmp_path / "history.db")
            code = jmo.cmd_report(args)
        else:
            code = Scans.jmo(*argv)
        lines = capsys.readouterr().err.splitlines()
        logged = [json.loads(line) for line in lines if line.startswith("{")]
        document = json.loads((written / "findings.json").read_bytes())
        return types.SimpleNamespace(
            code=code,
            logged=[(record["level"], record["msg"]) for record in logged],
            unfinished=[r["msg"] for r in logged if "did not finish" in r["msg"]],
            meta=document["meta"],
            found=[(f["target"]["name"], f["ruleId"]) for f in document["findings"]],
            yaml_meta=yaml.safe_load((written / "findings.yaml").read_bytes())["meta"],
            summary=(written / "SUMMARY.md").read_text(encoding="utf-8"),
        )

    return run


def _last_line(got) -> str:
    """What the report says last, and once: where it wrote, and its exit code."""
    wrote = [line for _, line in got.logged if line.startswith("Wrote reports to")]
    assert wrote == [got.logged[-1][1]]
    assert f"exit={got.code}," in wrote[0]
    return wrote[0]


class TestTheReportSaysIt:
    def test_in_one_warning_in_the_summary_and_in_the_meta(self, results, report):
        leave_unfinished(results)

        got = report()

        assert got.code == 0
        assert got.unfinished == [WARNING.format(results)]
        assert got.logged[0] == ("WARN", got.unfinished[0])
        assert _last_line(got)
        assert got.meta["scan_unfinished"] is True
        assert got.yaml_meta["scan_unfinished"] is True
        assert got.summary.startswith(f"{TITLE}\n> {NOTICE}, so ")
        notice = got.summary.splitlines()[2]
        assert notice.endswith("; finish it with `jmo scan --resume`, or scan again.")
        assert got.found == [("app", "DL3006")], "the report is still written"

    def test_and_nothing_of_a_scan_that_finished(self, results, report):
        got = report()

        assert (got.code, got.unfinished) == (0, [])
        assert got.meta["scan_unfinished"] is False
        assert got.yaml_meta["scan_unfinished"] is False
        assert got.summary.startswith(f"{TITLE}\nTotal findings: 1")
        assert "did not finish" not in got.summary

    @pytest.mark.parametrize(
        "gate", [(), ("--fail-on", "HIGH")], ids=["no-gate", "gate"]
    )
    @pytest.mark.parametrize(
        ("flags", "config"),
        [(("--log-level", "ERROR"), {}), ((), {"log_level": "ERROR"})],
        ids=["flag", "config"],
    )
    def test_no_log_level_hides_the_warning(self, results, report, flags, config, gate):
        """With the dashboard as the only output, it can be the only thing that
        says so. With a gate the line on the exit code says it too: an ERROR,
        which no level hides."""
        leave_unfinished(results)

        got = report(*flags, *gate, **config)

        assert got.logged[0] == ("WARN", WARNING.format(results))
        assert [level for level, _ in got.logged[1:]] == ["ERROR"] * bool(gate)
        assert got.code == bool(gate)

    @pytest.mark.parametrize("stopped", [True, False])
    def test_the_question_is_asked_once(self, results, report, monkeypatch, stopped):
        if stopped:
            leave_unfinished(results)
        asked = []
        is_there = scan_timings.is_there

        def count(path):
            asked.append(path)
            return is_there(path)

        monkeypatch.setattr(scan_timings, "is_there", count)

        assert report("--fail-on", "HIGH").meta["scan_unfinished"] is stopped
        assert asked == [results / SESSION_FILE]

    @pytest.mark.parametrize("sign", ["a directory", "nobody can say"])
    def test_whatever_has_the_name_is_the_sign(
        self, results, report, monkeypatch, sign
    ):
        """And when the system does not say whether it is there, the scan counts
        as unfinished, as for `jmo diff`."""
        if sign == "a directory":
            (results / SESSION_FILE).mkdir()
        else:

            def refuse(path):
                raise PermissionError(13, "Permission denied", str(path))

            monkeypatch.setattr(scan_timings, "is_there", refuse)

        got = report("--fail-on", "HIGH")

        assert (got.code, len(got.unfinished)) == (1, 1)
        assert got.meta["scan_unfinished"] is True
        assert NOTICE in got.summary

    def test_a_writer_that_was_told_nothing_does_not_answer(self, tmp_path):
        """`normalize_and_report.py` run by itself gives the writers no meta. A
        `false` there would be an answer to a question nobody asked."""
        write_json([], tmp_path / "f.json")
        write_yaml([], tmp_path / "f.yaml")

        for name in ("f.json", "f.yaml"):
            meta = yaml.safe_load((tmp_path / name).read_bytes())["meta"]
            assert meta["finding_count"] == 0
            assert "scan_unfinished" not in meta


class TestAnEarlierScansRecord:
    """A scan writes `.scan_metadata.json` at its end, so beside the session file
    it can be the record of the scan before."""

    def test_is_not_presented_as_this_scans(self, results, report):
        own = (OwnConfig(".trivyignore", "1 ignored vulnerability"),)
        earlier = [ToolRun("trivy", State.RAN, own_config=own), ran("gitleaks")]
        write_metadata(results, {"app": earlier})
        leave_unfinished(results)

        got = report()

        assert got.meta["tools"] == ["hadolint"]
        assert "own_config" not in got.meta

        (results / SESSION_FILE).unlink()
        got = report()

        assert got.meta["tools"] == ["gitleaks", "trivy"]
        assert [(c["tool"], c["file"]) for c in got.meta["own_config"]] == [
            ("trivy", ".trivyignore")
        ]

    def test_is_not_even_read(self, results, report, monkeypatch):
        """The roots of the scanned repositories are read from the same file, by
        another reader, which is taken out here."""
        monkeypatch.setattr(
            "scripts.core.normalize_and_report.scan_roots", lambda results_dir: ()
        )
        for call in ("open", "read_text", "read_bytes"):
            _refuse_metadata(monkeypatch, call)
        leave_unfinished(results)

        assert report().meta["tools"] == ["hadolint"]

        (results / SESSION_FILE).unlink()
        with pytest.raises(pytest.fail.Exception, match="was read"):
            report()

    @pytest.mark.parametrize("stopped", [True, False])
    def test_without_it_a_merged_finding_counts_for_every_scanner(
        self, results, report, monkeypatch, stopped
    ):
        """Every scanner that reported the finding is in the list, and the list is
        sorted by name: trivy, which leads the finding, comes last."""
        both = [{"name": name, "version": "1"} for name in ("trivy", "hadolint")]
        merged = finding("m", "trivy", detected_by=both)
        monkeypatch.setattr(
            "scripts.cli.report_orchestrator.gather_results",
            lambda results_dir, similarity_threshold=None: [merged],
        )
        (results / ".scan_metadata.json").unlink()
        if stopped:
            leave_unfinished(results)

        got = report()

        assert got.meta["tools"] == got.yaml_meta["tools"] == ["hadolint", "trivy"]

    def test_that_no_scanner_ran_is_not_said_of_this_scan(self, results, report):
        write_metadata(results, {"app": [skipped("hadolint", Reason.NOT_INSTALLED)]})
        leave_unfinished(results)

        assert "history=stored)" in _last_line(report(store=True))

        (results / SESSION_FILE).unlink()

        assert "history=not stored, no tool ran)" in _last_line(report(store=True))

    def test_leaves_its_results_for_a_target_not_reached(self, results, report):
        """How it is, not how it must stay (docs/KNOWN_LIMITATIONS.md). The scan
        before found something in `app` and in `web`. This one found `app` clean
        and was stopped before `web`, whose folder is as it was: its finding is in
        the report, and nothing marks it as older."""
        _scanned(results, "web", "DL3007")
        rows = [ran("hadolint")]
        write_metadata(results, {"app": rows, "web": rows})
        _scanned(results, "app")
        leave_unfinished(results)

        got = report()

        assert (len(got.unfinished), got.found) == (1, [("web", "DL3007")])


def _refuse_metadata(monkeypatch, call: str) -> None:
    """A read of `.scan_metadata.json` through `Path.<call>` fails the test."""
    real = getattr(Path, call)

    def refuse(self, *args, **kwargs):
        if self.name == ".scan_metadata.json":
            pytest.fail(f"{self} was read")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, call, refuse)


POLICY = ("--policy", "zero-secrets")
ENFORCED = (*POLICY, "--fail-on-policy-violation")
SEVERITY_GATE = "the severity threshold HIGH"
POLICY_GATE = "the enforced policies (zero-secrets)"
# The flags, the configuration, whether the policy passes (None: no verdict),
# the exit code when the scan finished, the one when it did not, and what the
# line that says why names. That line is there only when it made the code 1.
GATES = {
    "threshold": (("--fail-on", "HIGH"), {}, True, 0, 1, SEVERITY_GATE),
    "threshold-of-the-config": ((), {"fail_on": "high"}, True, 0, 1, SEVERITY_GATE),
    "threshold-with-profile": (
        ("--fail-on", "HIGH", "--profile"),
        {},
        True,
        0,
        1,
        SEVERITY_GATE,
    ),
    "policy": (ENFORCED, {}, True, 0, 1, POLICY_GATE),
    "policy-of-the-config": (
        (),
        {"policy": {"default_policies": ["zero-secrets"], "fail_on_violation": True}},
        True,
        0,
        1,
        POLICY_GATE,
    ),
    "both": (
        ("--fail-on", "HIGH", *ENFORCED),
        {},
        True,
        0,
        1,
        f"{SEVERITY_GATE} and {POLICY_GATE}",
    ),
    "no-gate": ((), {}, True, 0, 0, None),
    "empty-threshold": (("--fail-on", ""), {}, True, 0, 0, None),
    "threshold-nobody-knows": (("--fail-on", "HIGHH"), {}, True, 0, 0, None),
    "enforced-without-a-policy": (
        (),
        {"policy": {"fail_on_violation": True}},
        True,
        0,
        0,
        None,
    ),
    "policy-that-is-not-enforced": (POLICY, {}, False, 0, 0, None),
    "finding-over-the-threshold": (("--fail-on", "MEDIUM"), {}, True, 1, 1, None),
    "policy-that-fails": (ENFORCED, {}, False, 1, 1, None),
    "policy-without-a-verdict": (ENFORCED, {}, None, 2, 2, None),
    "policy-without-a-verdict-and-a-threshold": (
        ("--fail-on", "HIGH", *ENFORCED),
        {},
        None,
        2,
        2,
        None,
    ),
    "flag-without-a-policy": (("--fail-on-policy-violation",), {}, True, 2, 2, None),
}


@pytest.mark.parametrize(
    ("flags", "config", "passes", "finished", "unfinished", "named"),
    GATES.values(),
    ids=GATES,
)
def test_a_gate_does_not_pass_on_a_scan_that_did_not_finish(
    results, report, monkeypatch, flags, config, passes, finished, unfinished, named
):
    """A gate that nothing failed reads as a clean scan. 1, because the check was
    made and its answer is not yes; 2 stays what says that a check that was asked
    for could not be made."""

    def evaluate(findings, names, **_):
        if passes is None:
            return {}
        return {name: PolicyResult(name, passes, message="m") for name in names}

    monkeypatch.setattr(
        "scripts.core.reporters.policy_reporter.evaluate_policies", evaluate
    )
    leave_unfinished(results)

    got = report(*flags, **config)

    assert got.code == unfinished
    _last_line(got)
    why = [
        line for level, line in got.logged if level == "ERROR" and "Exiting 1" in line
    ]
    assert why == (
        [
            f"The scan counts as unfinished, so {named} cannot be said to hold for "
            "it. Exiting 1 instead of 0"
        ]
        if named
        else []
    )
    no_gate = [line for _, line in got.logged if "cannot fail on findings" in line]
    assert len(no_gate) == ("HIGHH" in flags)

    (results / SESSION_FILE).unlink()
    got = report(*flags, **config)

    assert (got.code, got.unfinished) == (finished, [])


@pytest.mark.parametrize("metadata", [True, False])
def test_the_lowest_threshold_is_a_gate_too(results, report, metadata):
    """INFO, on a scan that found nothing, so that no finding makes the code 1.
    And a first scan that was stopped has no metadata at all."""
    _scanned(results, "app")
    leave_unfinished(results)
    if not metadata:
        (results / ".scan_metadata.json").unlink()

    got = report("--fail-on", "INFO")

    assert (got.code, got.found) == (1, [])
    assert "the severity threshold INFO cannot be said to hold" in got.logged[-2][1]


@pytest.mark.parametrize("option", ["--fail-on", "--fail-on-policy-violation"])
@pytest.mark.parametrize(("command", "says_it"), [("report", True), ("ci", False)])
def test_the_help_of_a_gate_names_the_unfinished_scan(command, says_it, option):
    """Without it, the 1 of a gate that nothing failed has no reason in `--help`.
    `jmo ci` reports only on a scan of its own that has ended, so there it would be
    untrue."""
    (commands,) = (
        action
        for action in jmo.build_parser()._actions
        if isinstance(action, argparse._SubParsersAction)
    )
    (gate,) = (
        action
        for action in commands.choices[command]._actions
        if option in action.option_strings
    )

    assert ("scan counts as unfinished" in gate.help) is says_it
