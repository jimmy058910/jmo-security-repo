"""A report on a tool output that no adapter reads.

v1.x ran scanners that this version does not have, and its results directories hold
their outputs. A report on one left out what they hold, and its gate passed. The tests
build the directories by hand. The command, the adapters and the report writers are
the real ones, and stand-ins take the place of the policy engine and, where a test
says so, of the registry of the adapters.
"""

from __future__ import annotations

import argparse
import json
import types
from functools import partial
from pathlib import Path

import pytest
import yaml

from scripts.cli import jmo, report_orchestrator
from scripts.core import normalize_and_report
from scripts.core.plugin_loader import get_plugin_registry
from scripts.core.policy_engine import PolicyResult
from scripts.core.reporters.basic_reporter import UNFINISHED_NOTICE
from scripts.core.scan_timings import TARGET_FOLDERS, Reason, read_scan_timings
from tests.scan_records import (
    Scans,
    failed,
    leave_unfinished,
    ran,
    write_metadata,
    write_target,
)

LACKS = (
    "{}: this report lacks what {} tool output(s) hold, because JMo has no adapter "
    "that reads them: {}. v2.0.0 removed some tools (docs/TOOLS.md); scan again into "
    "a new results directory for a report of the scanners JMo has now"
)
NOTICE = (
    "> **Not every tool output could be read**, so this summary lacks what these hold: "
    "{}. JMo has no adapter that reads them; scan again into a new results directory "
    "for a report of the scanners it has now."
)
_FOUND = {"check_id": "r", "path": "a.py", "start": {"line": 1}}
# opengrep's format is semgrep's.
SEMGREP = json.dumps(
    {"results": [_FOUND | {"extra": {"message": "m", "severity": "ERROR"}}]}
)
NOTHING = json.dumps({"results": []})
_DL3006 = {"code": "DL3006", "level": "warning", "message": "m", "file": "Dockerfile"}
HADOLINT = json.dumps([_DL3006 | {"line": 1, "column": 1}])


def _of_v1(
    results: Path,
    outputs: dict[str, str],
    *,
    kind: str = "repo",
    name: str = "unknown",
    timings: bool = True,
) -> Path:
    """A target's folder as v1.1.1 left it: its rows name a `status` and no `state`.
    They are written out here, because the product writes only today's shape."""
    folder = results / TARGET_FOLDERS[kind] / name
    folder.mkdir(parents=True)
    for tool, text in outputs.items():
        (folder / f"{tool}.json").write_text(text, encoding="utf-8")
    if timings:
        rows = [{"tool": t, "status": "success", "returncode": 0} for t in outputs]
        document = {"schema_version": 2, "target": name, "tools": rows}
        (folder / "scan-timings.json").write_text(
            json.dumps(document), encoding="utf-8"
        )
    return folder


def _entry(tool: str, target: str = "unknown", kind: str = "repo") -> dict[str, str]:
    entry = {"target": target, "target_type": kind, "tool": tool}
    return entry | {"file": f"{tool}.json", "reason": "no adapter"}


@pytest.fixture
def results(tmp_path) -> Path:
    return tmp_path / "results"


@pytest.fixture
def report(results, tmp_path, monkeypatch, capsys):
    """Return `report(*flags, of_its_scan=False, **config)`: `jmo report` as a user
    types it, or the report that a scan makes at its end; its exit code, the lines it
    logged, and what its files hold."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    config_file = tmp_path / "jmo.yml"

    def run(*flags: str, of_its_scan: bool = False, **config):
        config = {"outputs": ["json", "md", "yaml"], **config}
        config_file.write_bytes(yaml.safe_dump(config).encode())
        capsys.readouterr()
        with monkeypatch.context() as patched:
            if of_its_scan:
                its_own = partial(report_orchestrator.cmd_report, scan_ended=True)
                patched.setattr(jmo, "_cmd_report_impl", its_own)
            code = Scans.jmo(
                "report", str(results), "--config", str(config_file), *flags
            )
        lines = capsys.readouterr().err.splitlines()
        logged = [json.loads(line) for line in lines if line.startswith("{")]
        summaries = results / "summaries"
        document = json.loads((summaries / "findings.json").read_bytes())
        in_yaml = yaml.safe_load((summaries / "findings.yaml").read_bytes())["meta"]
        meta = document["meta"]
        assert in_yaml.get("unread_outputs") == meta.get("unread_outputs")
        return types.SimpleNamespace(
            code=code,
            lines=lines,
            warned=[r["msg"] for r in logged if r["level"] == "WARN"],
            errors=[r["msg"] for r in logged if r["level"] == "ERROR"],
            meta=meta,
            yaml_meta=in_yaml,
            found=[(f["tool"]["name"], f["ruleId"]) for f in document["findings"]],
            summary=(summaries / "SUMMARY.md").read_text(encoding="utf-8"),
        )

    return run


def _adapters(monkeypatch, name_of) -> None:
    """A registry that looks an adapter up under `name_of(name)`, None for none."""
    real = get_plugin_registry()

    def get(name):
        name = name_of(name)
        return real.get(name) if name else None

    stand_in = types.SimpleNamespace(get=get)
    monkeypatch.setattr(normalize_and_report, "get_plugin_registry", lambda: stand_in)


def test_the_report_names_each_and_holds_the_rest(results, report):
    old = {"semgrep": SEMGREP, "hadolint": HADOLINT, "bandit": NOTHING}
    folder = _of_v1(results, old)
    _of_v1(results, {"semgrep": SEMGREP}, name="app")
    _of_v1(results, {"trivy-rbac": "{}"}, kind="image", name="nginx")

    got = report()

    assert (got.code, got.found) == (0, [("hadolint", "DL3006")])
    # By type, then target, then file.
    assert got.meta["tools"] == ["hadolint"]
    assert got.meta["unread_outputs"] == [
        _entry("trivy-rbac", "nginx", "image"),
        _entry("semgrep", "app"),
        _entry("bandit"),
        _entry("semgrep"),
    ]
    named = "bandit (1), semgrep (2), trivy-rbac (1)"
    assert LACKS.format(results, 4, named) in got.warned
    each = [line for line in got.warned if line.startswith("No adapter plugin")]
    assert len(each) == 4
    assert (
        f"No adapter plugin found for: semgrep ({folder / 'semgrep.json'}), so what it "
        "holds is MISSING from this report" in each
    )
    in_code = "`bandit` (1 file), `semgrep` (2 files), `trivy-rbac` (1 file)"
    title = f"# Security Summary\n\n{NOTICE.format(in_code)}\n\nTotal findings: 1"
    assert got.summary.startswith(title)


@pytest.mark.parametrize("backwards", [True, False])
def test_the_order_is_not_that_of_the_disk(results, report, monkeypatch, backwards):
    chosen = normalize_and_report._outputs_of_this_scan

    def in_order(*given):
        return sorted(chosen(*given), reverse=backwards)

    monkeypatch.setattr(normalize_and_report, "_outputs_of_this_scan", in_order)
    _of_v1(results, dict.fromkeys(("grype", "semgrep", "bandit"), NOTHING))

    got = report()

    names = ("bandit", "grype", "semgrep")
    assert got.meta["unread_outputs"] == [_entry(name) for name in names]


def test_the_file_is_named_as_on_the_disk(results, report, monkeypatch):
    """A scan writes what trufflehog finds in git history to `trufflehog.git.json`
    (`history_output` in `tool_descriptors.py`)."""
    folder = write_target(results, [ran("trufflehog", invocations=2)])
    for name in ("trufflehog.json", "trufflehog.git.json"):
        (folder / name).write_text("", encoding="utf-8")
    _adapters(monkeypatch, lambda name: None if name == "trufflehog" else name)

    got = report()

    entry = _entry("trufflehog", "app")
    history = entry | {"file": "trufflehog.git.json"}
    assert got.meta["unread_outputs"] == [history, entry]
    assert got.warned[-1] == LACKS.format(results, 2, "trufflehog (2)")


@pytest.mark.parametrize("timings", [True, False], ids=["v1.1", "no-timings"])
@pytest.mark.parametrize("text", [NOTHING, "", SEMGREP], ids=["none", "empty", "one"])
def test_what_the_file_holds_does_not_matter(results, report, text, timings):
    """Without an adapter JMo cannot tell whether it holds a finding."""
    _of_v1(results, {"semgrep": text}, timings=timings)

    got = report("--fail-on", "INFO")

    assert (got.code, got.found) == (1, [])
    assert got.meta["unread_outputs"] == [_entry("semgrep")]


POLICY = ("--policy", "zero-secrets")
ENFORCED = (*POLICY, "--fail-on-policy-violation")
INFO = ("--fail-on", "INFO")
BY_CONFIG = {"default_policies": ["zero-secrets"], "fail_on_violation": True}
SEVERITY_GATE = "the severity threshold INFO"
POLICY_GATE = "the enforced policies (zero-secrets)"
BOTH = f"{SEVERITY_GATE} and {POLICY_GATE}"
# The flags, the configuration, whether the policy passes (None: no verdict), the
# exit code, and what the line that says why names. It is there only when it made
# the code 1.
GATES = {
    "threshold": (INFO, {}, True, 1, SEVERITY_GATE),
    "threshold-of-the-config": ((), {"fail_on": "info"}, True, 1, SEVERITY_GATE),
    "policy": (ENFORCED, {}, True, 1, POLICY_GATE),
    "policy-of-the-config": ((), {"policy": BY_CONFIG}, True, 1, POLICY_GATE),
    "both": ((*INFO, *ENFORCED), {}, True, 1, BOTH),
    "no-gate": ((), {}, True, 0, None),
    "policy-that-is-not-enforced": (POLICY, {}, False, 0, None),
    "policy-that-fails": (ENFORCED, {}, False, 1, None),
    "policy-without-a-verdict": ((*INFO, *ENFORCED), {}, None, 2, None),
}


@pytest.mark.parametrize(
    ("flags", "config", "passes", "code", "named"), GATES.values(), ids=GATES
)
def test_no_gate_passes(
    results, report, monkeypatch, flags, config, passes, code, named
):
    def evaluate(findings, names, **_):
        if passes is None:
            return {}
        return {name: PolicyResult(name, passes, message="m") for name in names}

    monkeypatch.setattr(
        "scripts.core.reporters.policy_reporter.evaluate_policies", evaluate
    )
    _of_v1(results, {"semgrep": SEMGREP, "bandit": NOTHING})

    got = report(*flags, **config)

    assert (got.code, got.found) == (code, [])
    line = (
        f"The report lacks what 2 tool output(s) hold, so {named} cannot be said to "
        "hold for it. Exiting 1 instead of 0"
    )
    why = [error for error in got.errors if "Exiting 1 instead of 0" in error]
    assert why == ([line] if named else [])


def test_a_finding_over_the_threshold_fails_it_alone(results, report):
    _of_v1(results, {"semgrep": SEMGREP, "hadolint": HADOLINT})

    got = report("--fail-on", "MEDIUM")

    assert (got.code, got.errors) == (1, [])
    assert got.meta["unread_outputs"] == [_entry("semgrep")]


@pytest.mark.parametrize("rows", ["none", "failed"])
def test_a_file_that_the_report_leaves_out_is_none(results, report, rows):
    """It is an earlier scan's, or it is partial, and the report says so."""
    others = [failed("semgrep", Reason.EXIT_CODE)] if rows == "failed" else []
    folder = write_target(results, [ran("hadolint"), *others])
    (folder / "hadolint.json").write_text("[]", encoding="utf-8")
    (folder / "semgrep.json").write_text(SEMGREP, encoding="utf-8")

    got = report("--fail-on", "INFO")

    assert (got.code, len(got.warned)) == (0, 1)
    assert "app/semgrep.json is not reported: " in got.warned[0]
    assert "unread_outputs" not in got.meta
    assert "Not every tool output" not in got.summary


class TestADirectory:
    """Such as one named `backup.json`. It is no tool output, and what is logged for it
    is as it was."""

    @pytest.mark.parametrize("rows", [True, False])
    def test_does_not_count(self, results, report, rows):
        if rows:
            folder = write_target(results, [ran("hadolint")])
        else:
            folder = _of_v1(results, {}, name="app", timings=False)
        (folder / "hadolint.json").write_text("[]", encoding="utf-8")
        (folder / "backup.json").mkdir()

        got = report("--fail-on", "HIGH")

        assert (got.code, got.errors) == (0, [])
        assert "unread_outputs" not in got.meta
        assert "Not every tool output" not in got.summary
        (line,) = got.warned
        assert "MISSING" not in line
        if rows:
            assert line.startswith("app/backup.json is not reported: this scan did not")
        else:
            path = folder / "backup.json"
            assert line == f"No adapter plugin found for: backup ({path})"

    def test_beside_an_output_is_not_counted_with_it(self, results, report):
        (_of_v1(results, {"semgrep": SEMGREP}) / "backup.json").mkdir()

        got = report(*INFO)

        assert (got.code, got.meta["unread_outputs"]) == (1, [_entry("semgrep")])
        assert got.warned[-1] == LACKS.format(results, 1, "semgrep (1)")
        assert NOTICE.format("`semgrep` (1 file)") in got.summary

    def test_a_link_to_a_file_is_a_file(self, results, report, tmp_path):
        folder = _of_v1(results, {}, timings=False)
        (tmp_path / "elsewhere").write_text(SEMGREP, encoding="utf-8")
        try:
            (folder / "semgrep.json").symlink_to(tmp_path / "elsewhere")
        except (OSError, NotImplementedError):
            pytest.skip("this system does not let the test make a symbolic link")

        got = report(*INFO)

        assert (got.code, got.meta["unread_outputs"]) == (1, [_entry("semgrep")])


class TestTheFolderOfAnEarlierScan:
    @pytest.fixture(autouse=True)
    def used_again(self, results):
        """The last scan wrote `app`, and v1.1.1 left `unknown`."""
        folder = write_target(results, [ran("hadolint")])
        (folder / "hadolint.json").write_text("[]", encoding="utf-8")
        write_metadata(results, {"app": [ran("hadolint")]})
        _of_v1(results, {"semgrep": SEMGREP})

    def test_does_not_count_for_the_report_of_the_scan(self, results, report):
        got = report(*INFO, of_its_scan=True)

        assert (got.code, got.errors) == (0, [])
        assert got.meta["left_out_folders"] == ["individual-repos/unknown"]
        assert "unread_outputs" not in got.meta
        assert "Not every tool output" not in got.summary

    def test_counts_for_a_report_by_itself(self, results, report):
        got = report(*INFO)

        assert got.code == 1
        assert "left_out_folders" not in got.meta
        assert got.meta["tools"] == ["hadolint"]
        assert got.meta["unread_outputs"] == [_entry("semgrep")]
        assert "the last scan did not write 1 of the target folders" in got.warned[0]
        assert got.warned[-1] == LACKS.format(results, 1, "semgrep (1)")

    def test_is_named_beside_an_output_that_counts(self, results, report, monkeypatch):
        """The scan's own report leaves the folder out, and has no reader for what the
        scan wrote itself."""
        _adapters(monkeypatch, lambda name: None if name == "hadolint" else name)

        got = report(*INFO, of_its_scan=True)

        assert got.code == 1
        for meta in (got.meta, got.yaml_meta):
            assert meta["left_out_folders"] == ["individual-repos/unknown"]
            assert meta["unread_outputs"] == [_entry("hadolint", "app")]

    def test_counts_when_the_scan_recorded_no_folders(self, results, report):
        (results / ".scan_metadata.json").unlink()

        got = report(*INFO, of_its_scan=True)

        assert (got.code, got.meta["unread_outputs"]) == (1, [_entry("semgrep")])

    def test_is_said_after_that_the_scan_did_not_finish(self, results, report):
        leave_unfinished(results)

        got = report(*INFO)

        assert got.code == 1
        notice = NOTICE.format("`semgrep` (1 file)")
        both = f"# Security Summary\n\n{UNFINISHED_NOTICE}\n\n{notice}\n\nTotal"
        assert got.summary.startswith(both)
        assert got.summary.splitlines()[2] == (
            "> **The scan did not finish**, so this summary holds only what is in the "
            "results directory (scanners and targets that the scan had not reached are "
            "missing, or are there from an earlier scan); finish it with `jmo scan "
            "--resume`, or scan again."
        )
        reasons = (
            "The scan counts as unfinished",
            "The report lacks what 1 tool output(s) hold",
        )
        assert got.errors == [
            f"{reason}, so {SEVERITY_GATE} cannot be said to hold for it. Exiting 1 "
            "instead of 0"
            for reason in reasons
        ]


class TestAHiddenFile:
    """Such as the one that macOS can leave beside a copied file. It is no tool output,
    and nothing is said of it."""

    @staticmethod
    def _beside(folder: Path) -> None:
        (folder / "._hadolint.json").write_bytes(b"\x00\x05\x16\x07")

    @pytest.mark.parametrize(("threshold", "code"), [("HIGH", 0), ("MEDIUM", 1)])
    def test_leaves_the_gate_to_the_findings(self, results, report, threshold, code):
        self._beside(_of_v1(results, {"hadolint": HADOLINT}))

        got = report("--fail-on", threshold)

        assert (got.code, got.found) == (code, [("hadolint", "DL3006")])
        assert (got.errors, len(got.warned)) == ([], 1)
        assert "was written by JMo v1.x" in got.warned[0]
        assert "unread_outputs" not in got.meta

    def test_alone_names_no_tool(self, results, report):
        self._beside(_of_v1(results, {}, timings=False))

        got = report("--fail-on", "HIGH")

        assert (got.code, got.found, got.warned, got.errors) == (0, [], [], [])
        assert got.meta["tools"] == []
        assert "unread_outputs" not in got.meta
        assert "Not every tool output" not in got.summary

    def test_changes_nothing_in_a_folder_with_rows(self, results, report):
        folder = write_target(results, [ran("hadolint")])
        (folder / "hadolint.json").write_text(HADOLINT, encoding="utf-8")
        before = report("--fail-on", "HIGH")
        self._beside(folder)

        got = report("--fail-on", "HIGH")

        assert (got.code, got.found) == (0, [("hadolint", "DL3006")])
        assert (got.warned, got.errors) == (before.warned, before.errors) == ([], [])
        assert (got.found, got.summary) == (before.found, before.summary)
        assert got.meta.keys() == before.meta.keys()

    @pytest.mark.parametrize("rows", [True, False])
    def test_may_have_any_name_that_begins_with_a_dot(self, results, report, rows):
        if rows:
            folder = write_target(results, [ran("hadolint")])
        else:
            folder = _of_v1(results, {}, timings=False)
        (folder / ".semgrep.json").write_text(SEMGREP, encoding="utf-8")

        got = report("--fail-on", "HIGH")

        assert (got.code, got.found, got.warned, got.errors) == (0, [], [], [])
        assert "unread_outputs" not in got.meta

    def test_is_not_asked_what_its_tool_could_not_read(self, results, monkeypatch):
        """`collect_tool_diagnostics` reads the same files as the report."""
        folder = _of_v1(results, {"hadolint": HADOLINT})
        self._beside(folder)
        asked: list[Path] = []
        monkeypatch.setattr(
            normalize_and_report,
            "extract_tool_diagnostics",
            lambda tool, path, roots: asked.append(path) or [],
        )

        normalize_and_report.collect_tool_diagnostics(results)

        assert asked == [folder / "hadolint.json"]


def test_no_log_level_hides_the_warning(results, report):
    _of_v1(results, {"semgrep": SEMGREP})

    got = report("--log-level", "ERROR")

    assert got.warned == [LACKS.format(results, 1, "semgrep (1)")]


def test_an_adapter_that_does_not_load_reads_nothing(results, report, monkeypatch):
    """Such as a broken one in `~/.jmo/adapters`. The row says that the tool ran."""
    folder = write_target(results, [ran("hadolint")])
    (folder / "hadolint.json").write_text(HADOLINT, encoding="utf-8")
    _adapters(monkeypatch, lambda name: None if name == "hadolint" else name)

    got = report("--fail-on", "HIGH")

    assert (got.code, got.found) == (1, [])
    assert got.meta["unread_outputs"] == [_entry("hadolint", "app")]


def test_an_adapter_of_the_users_own_reads_it(results, report, monkeypatch):
    _of_v1(results, {"semgrep": SEMGREP})
    _adapters(monkeypatch, lambda name: "opengrep" if name == "semgrep" else name)

    got = report()

    assert (got.code, len(got.found)) == (0, 1)
    assert "unread_outputs" not in got.meta


def test_names_that_are_not_utf_8(results, report):
    """Of the folder and of the file. As they are, they would end the report."""
    try:
        _of_v1(results, {"x\udcff": SEMGREP}, name="old\udcff", timings=False)
    except (OSError, UnicodeError):
        pytest.skip("this system does not let the test make such a name")

    got = report(*INFO)

    assert got.code == 1
    assert got.meta["unread_outputs"] == [_entry("x\\udcff", "old\\udcff")]
    assert NOTICE.format("`x\\udcff` (1 file)") in got.summary


def test_a_line_break_in_a_file_name_begins_no_line_of_the_log(results, report):
    """Under `--human-logs`, where a line is written as it is."""
    try:
        _of_v1(results, {"x\nERROR 00:00:00 forged": SEMGREP}, timings=False)
    except OSError:
        pytest.skip("this system does not let a file's name hold a line break")

    got = report("--human-logs")

    assert [line for line in got.lines if line.startswith("ERROR")] == []
    each, one = (line for line in got.lines if "forged" in line)
    name = r"x\nERROR 00:00:00 forged"
    assert f"found for: {name} (" in each
    assert f"{name}.json), so what it holds is MISSING" in each
    assert f"reads them: {name} (1). " in one


class TestALineBreakInTheNameOfTheResultsDirectory:
    """Which a glob such as `jmo report incoming/*` can hand over unseen."""

    @pytest.fixture
    def results(self, tmp_path) -> Path:
        folder = tmp_path / "in\nERROR 00:00:00 forged"
        try:
            folder.mkdir()
        except OSError:
            pytest.skip("this system does not let a folder's name hold a line break")
        return folder

    @pytest.mark.parametrize("level", [(), ("--log-level", "ERROR")])
    def test_begins_no_line_of_the_log(self, results, report, monkeypatch, level):
        """`--out` keeps the name out of the line that says where the report is. That
        line is older, and writes the name as it is."""
        _of_v1(results, {"semgrep": SEMGREP}, timings=False)
        monkeypatch.chdir(results)

        got = report("--human-logs", "--out", "summaries", *level)

        assert [line for line in got.lines if line.startswith("ERROR")] == []
        (line,) = (line for line in got.lines if "this report lacks" in line)
        assert r"in\nERROR 00:00:00 forged: this report lacks what 1 tool" in line
        assert line.endswith("a report of the scanners JMo has now")


def test_a_line_break_in_the_name_of_a_policy_begins_no_line(
    results, report, monkeypatch
):
    """In the line that says why the gate did not pass."""
    monkeypatch.setattr(
        "scripts.core.reporters.policy_reporter.evaluate_policies",
        lambda findings, names, **_: {n: PolicyResult(n, True) for n in names},
    )
    _of_v1(results, {"semgrep": SEMGREP}, timings=False)
    enforced = ("--policy", "p\nERROR 00:00:00 forged", "--fail-on-policy-violation")

    got = report(*enforced, "--human-logs", "--log-level", "ERROR")

    (line,) = (line for line in got.lines if "forged" in line)
    assert r"so the enforced policies (p\nERROR 00:00:00 forged) cannot be said" in line


@pytest.mark.parametrize("text", ["{", "{}", '{"tools": [{"tool": "semgrep"}]}'])
def test_what_is_said_of_a_folder_without_rows_is_true(tmp_path, text):
    """Not that every output is reported: some have no adapter."""
    (tmp_path / "scan-timings.json").write_text(text, encoding="utf-8")
    said: list[str] = []

    read_scan_timings(tmp_path, lambda line, *values: said.append(line % values))

    (line,) = said
    assert "so every tool output that JMo can read is reported" in line


@pytest.mark.parametrize("option", ["--fail-on", "--fail-on-policy-violation"])
@pytest.mark.parametrize(("command", "says_it"), [("report", True), ("ci", False)])
def test_the_help_of_a_gate_names_the_reason(command, says_it, option):
    """That of `jmo ci` does not: its own scan meets such an output only in rare
    cases."""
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

    said = "the report lacks a tool output that JMo has no adapter for"
    assert (said in gate.help) is says_it
