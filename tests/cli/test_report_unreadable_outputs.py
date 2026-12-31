"""A report on a tool output that has an adapter and could not be read: it could not be
loaded, or it is JSON of a form that the adapter does not know.

The adapter then hands back what it could read, often nothing, and the report went on
as if the tool had found nothing: every gate passed. The tests put the files into the
folder of a finished scan by hand, and no scanner runs. The command, the adapters and
the report writers are the real ones, but for the stand-ins that a test names.
"""

from __future__ import annotations

import argparse
import json
import types
from pathlib import Path

import pytest

from scripts.cli import jmo
from scripts.cli.scan_utils import write_stub
from scripts.core import normalize_and_report
from scripts.core.adapters.syft_adapter import SyftAdapter
from scripts.core.adapters.trivy_adapter import TrivyAdapter
from scripts.core.policy_engine import PolicyResult
from scripts.core.reporters.basic_reporter import UNFINISHED_NOTICE
from scripts.core.scan_timings import Reason
from scripts.core.tool_descriptors import DESCRIPTORS
from tests.cli import test_report_unread_outputs as no_adapter
from tests.cli.test_report_unread_outputs import GATES, INFO, SEVERITY_GATE
from tests.scan_records import failed, leave_unfinished, ran, write_target

# The fixtures.
results, report = no_adapter.results, no_adapter.report

LACKS = (
    "{}: this report lacks some or all of what {} tool output(s) hold, because JMo "
    "could not read them: {}. Each file has a line of its own in the log at the "
    "default log level. Scan again; if it happens again, check that scanner's version "
    "and its flags in jmo.yml"
)
NOTICE = (
    "> **Not every tool output could be read**, so this summary lacks some or all of "
    "what these hold: {}. Each could not be opened, or is empty, damaged or not what "
    "JMo expects from that scanner. Scan again; if it happens again, check that "
    "scanner's version and its flags in jmo.yml."
)
GATE = (
    "The report lacks what {} tool output(s) hold, so {} cannot be said to hold for "
    "it. Exiting 1 instead of 0"
)
CRITICAL = ("--fail-on", "CRITICAL")
CRITICAL_GATE = "the severity threshold CRITICAL"
GOLDEN = Path(__file__).parents[1] / "fixtures" / "golden"
CUT = b'[{"code": "DL30'


def _recorded(tool: str) -> bytes:
    (path,) = (GOLDEN / tool.replace("-", "_")).glob("*/raw-output.json")
    return path.read_bytes()


def _scanned(results: Path, outputs: dict[str, bytes], *rows, name="app") -> Path:
    """The folder of a scan in which each of these tools ran and left these bytes."""
    folder = write_target(results, [*map(ran, outputs), *rows], name=name)
    for tool, held in outputs.items():
        (folder / f"{tool}.json").write_bytes(held)
    return folder


def _entry(tool: str, target: str = "app", **other: str) -> dict[str, str]:
    entry = {"target": target, "target_type": "repo", "tool": tool}
    return entry | {"file": f"{tool}.json", "reason": "could not be read"} | other


def _findings(results: Path) -> list[dict]:
    """The findings of the last report, whole. `found` has only their tool and rule."""
    held = (results / "summaries" / "findings.json").read_bytes()
    return json.loads(held)["findings"]


def _ids(results: Path) -> list[str]:
    return sorted(finding["id"] for finding in _findings(results))


def _says_nothing(got) -> None:
    assert "unread_outputs" not in got.meta
    assert "Not every tool output" not in got.summary
    assert [line for line in got.warned if "this report lacks" in line] == []


@pytest.mark.parametrize("damage", ["text", "cut", "empty", "null", "number"])
@pytest.mark.parametrize("tool", DESCRIPTORS)
def test_no_gate_passes_on_a_damaged_output(results, report, tool, damage):
    whole = _recorded(tool)
    held = {
        "text": b"Report Summary\n+----+\n",
        "cut": whole[: len(whole) // 2],
        "empty": b"",
        "null": b"null",
        "number": b"5",
    }[damage]
    path = _scanned(results, {tool: held}) / f"{tool}.json"

    got = report(*INFO)

    if damage == "empty" and tool in ("trufflehog", "nuclei"):
        # They write one object for each finding, so this is a clean result.
        assert (got.code, got.errors) == (0, [])
        _says_nothing(got)
        return
    assert (got.code, got.found) == (1, [])
    assert got.meta.get("unread_outputs") == [_entry(tool)]
    assert [li for li in got.warned if str(path) in li and "MISSING" in li] != []
    assert got.warned[-1] == LACKS.format(results, 1, f"{tool} (1)")
    assert NOTICE.format(f"`{tool}` (1 file)") in got.summary
    assert got.errors == [GATE.format(1, SEVERITY_GATE)]


@pytest.mark.parametrize("tool", DESCRIPTORS)
def test_an_output_that_was_read_has_no_entry(results, report, tool):
    path = _scanned(results, {tool: _recorded(tool)}) / f"{tool}.json"
    recorded = report()
    write_stub(tool, path)
    stub = report(*INFO)

    assert recorded.found != []
    assert (stub.code, stub.found) == (0, [])
    _says_nothing(recorded)
    _says_nothing(stub)


class TestLineByLine:
    KEY = _recorded("trufflehog").strip()

    @pytest.mark.parametrize(
        "held",
        [
            KEY + b"\n" + KEY[:99] + b"\n",
            KEY + b"\n\nnull\n",
            b"[" + KEY + b", 5]",
            b"[[" + KEY + b", [null]]]\n",
        ],
        ids=["cut", "null", "array", "array-in-an-array"],
    )
    def test_one_lost_line_leaves_the_other_findings(self, results, report, held):
        path = _scanned(results, {"trufflehog": held}) / "trufflehog.json"

        # The first report takes the secret out of the file, and so rewrites it.
        for got in (report(*CRITICAL), report(*CRITICAL)):
            assert path.read_bytes() != held
            assert [tool for tool, _ in got.found] == ["trufflehog"]
            assert (got.code, got.errors) == (1, [GATE.format(1, CRITICAL_GATE)])
            assert got.meta.get("unread_outputs") == [_entry("trufflehog")]
            lost = f"Could not parse 1 line(s) of {path} - any findings they contained"
            assert [li for li in got.warned if lost in li and "(1 parsed" in li] != []

    @pytest.mark.parametrize(
        "held",
        [b"[]", KEY, b"[[], [" + KEY + b"]]"],
        ids=["array", "object", "arrays-in-an-array"],
    )
    def test_no_line_is_lost(self, results, report, held):
        _scanned(results, {"trufflehog": held})

        got = report(*CRITICAL)

        assert (got.code, got.errors) == (0, [])
        _says_nothing(got)


# JSON that is not of the form an adapter reads (`wrong_form` in `common.py`): without
# the list or the key that it reads, and of another type at the top. For TruffleHog and
# Nuclei an object, an array and lines of objects are all records.
SARIF_TOOLS = ("gitleaks", "jmo-native", "osv-scanner", "zizmor")
RECORD_TOOLS = ("trufflehog", "nuclei")
NO_LIST = b'{"foo": []}'
WITHOUT_ITS_KEY = {
    **dict.fromkeys(("trivy", "checkov", "opengrep", "syft", "zap"), NO_LIST),
    **dict.fromkeys(SARIF_TOOLS, b'{"version": "2.1.0", "runs": [{"tool": {}}, {}]}'),
    "hadolint": b'[{"line": 1}, {"code": ""}]',
    "shellcheck": b'[{"line": 1}, {"code": null}]',
    "yara-x": b'[{"file": "a"}, {"rule": ""}]',
    "trufflehog": b'{"Verified": false}\n{"DetectorName": ""}\n',
    "nuclei": b'{"info": {}}\n{"template-id": ""}\n',
}
OF_ANOTHER_TYPE = {
    **dict.fromkeys(("trivy", "opengrep", "syft", "zap", *SARIF_TOOLS), b"[]"),
    **dict.fromkeys(("checkov", "yara-x"), b"[[]]"),
    **dict.fromkeys(("hadolint", "shellcheck"), b'{"code": "1"}'),
}


FORMS = {"without-its-key": WITHOUT_ITS_KEY, "of-another-type": OF_ANOTHER_TYPE}


@pytest.mark.parametrize(
    ("form", "tool"),
    [
        (form, tool)
        for form in FORMS
        for tool in DESCRIPTORS
        if form == "without-its-key" or tool not in RECORD_TOOLS
    ],
)
def test_no_gate_passes_on_another_form(results, report, form, tool):
    path = _scanned(results, {tool: FORMS[form][tool]}) / f"{tool}.json"

    got = report(*CRITICAL)

    assert (got.code, got.errors) == (1, [GATE.format(1, CRITICAL_GATE)])
    assert got.meta.get("unread_outputs") == [_entry(tool)]
    named = [li for li in got.warned if str(path) in li and "MISSING" in li]
    assert len(named) == 1, "one warning, however many entries are wrong"


# Its only fault is a key that is there and empty.
EMPTY_KEY = {
    "hadolint": b'[{"code": ""}]',
    "shellcheck": b'[{"code": ""}]',
    "yara-x": b'[{"rule": ""}]',
    "trufflehog": b'{"DetectorName": ""}\n',
    "nuclei": b'{"template-id": ""}\n',
}


@pytest.mark.parametrize("tool", EMPTY_KEY)
def test_a_key_that_is_there_and_empty(results, report, tool):
    _scanned(results, {tool: EMPTY_KEY[tool]})

    got = report(*CRITICAL)

    assert (got.code, got.errors) == (1, [GATE.format(1, CRITICAL_GATE)])
    assert got.meta.get("unread_outputs") == [_entry(tool)]


# A list that is there, or an entry in it, of another form.
WRONG_WITHIN = {
    "trivy-null-alone": ("trivy", b'{"Results": null}'),
    "trivy-results": ("trivy", b'{"SchemaVersion": 2, "Results": {}}'),
    "trivy-resource": ("trivy", b'{"ClusterName": "c", "Resources": [5]}'),
    "trivy-resources": ("trivy", b'{"Results": [], "Resources": 5}'),
    "checkov-null": ("checkov", b'{"results": null, "resource_count": 0}'),
    "checkov-no-list": ("checkov", b'{"results": {}, "resource_count": 0}'),
    "checkov-check": ("checkov", b'{"results": {"failed_checks": [5]}}'),
    "opengrep-result": ("opengrep", b'{"results": [5]}'),
    "syft-artifact": ("syft", b'{"artifacts": [5]}'),
    "zap-site": ("zap", b'{"site": [5]}'),
    "sarif-run": ("zizmor", b'{"runs": [5]}'),
    "sarif-result": ("zizmor", b'{"runs": [{"results": [5]}]}'),
    "hadolint-entry": ("hadolint", b"[5]"),
    "shellcheck-entry": ("shellcheck", b"[{}]"),
    "yara-x-entry": ("yara-x", b"[{}]"),
}


@pytest.mark.parametrize(("tool", "held"), WRONG_WITHIN.values(), ids=WRONG_WITHIN)
def test_a_list_or_an_entry_of_another_form(results, report, tool, held):
    path = _scanned(results, {tool: held}) / f"{tool}.json"

    got = report(*CRITICAL)

    assert (got.code, got.meta.get("unread_outputs")) == (1, [_entry(tool)])
    said = f"{path} is JSON, but not of the form JMo reads (expected "
    assert len([line for line in got.warned if line.startswith(said)]) == 1


@pytest.mark.parametrize("tool", DESCRIPTORS)
def test_the_form_of_a_file_that_was_not_loaded_is_not_judged(results, report, tool):
    """The loader has said what is wrong with it. A second line would name a form."""
    for name, held in {"empty": b"", "null": b"null", "text": b"+--+"}.items():
        _scanned(results, {tool: held}, name=name)

    got = report()

    assert [line for line in got.warned if "not of the form" in line] == []


def test_a_bare_value_that_is_not_null_has_one_line(results, report):
    """The loader hands it on, so an adapter that looks only for None judges its form."""
    path = _scanned(results, {"opengrep": b"5"}) / "opengrep.json"

    got = report(*CRITICAL)

    assert (got.code, got.meta.get("unread_outputs")) == (1, [_entry("opengrep")])
    assert len([line for line in got.warned if str(path) in line]) == 1


OSV_CLEAN = GOLDEN.parent / "osv_scanner_git" / "a" / "osv-scanner.json"
COUNTS = b'{"passed": 0, "failed": 0, "resource_count": 0, "checkov_version": "3.2.0"}'
ACCEPTED = {
    "osv-scanner-clean": ("osv-scanner", OSV_CLEAN.read_bytes()),
    "trivy-no-results": ("trivy", b'{"SchemaVersion": 2, "ArtifactName": "app"}'),
    "trivy-nulls": (
        "trivy",
        b'{"SchemaVersion": 2, "Results": null, "Resources": null}',
    ),
    "trivy-cluster": ("trivy", b'{"ClusterName": "prod"}'),
    "checkov-counts": ("checkov", COUNTS),
    "checkov-list-of-counts": ("checkov", b"[" + COUNTS + b"]"),
    "checkov-empty-list": ("checkov", b"[]"),
    "yara-x-one-object": ("yara-x", b'{"rule": "r", "meta": {"severity": "low"}}'),
    "trufflehog-second-key": ("trufflehog", b'{"Detector": "Generic"}'),
    "nuclei-second-key": ("nuclei", b'{"templateID": "t", "info": {}}'),
}


@pytest.mark.parametrize(("tool", "held"), ACCEPTED.values(), ids=ACCEPTED)
def test_another_form_that_the_adapter_reads(results, report, tool, held):
    """Trivy and Checkov are taken to write the ones without a list when they find
    nothing. `test_tool_contracts.py` runs both on repositories with nothing to find."""
    _scanned(results, {tool: held})

    got = report(*CRITICAL)

    assert (got.code, got.errors) == (0, [])
    _says_nothing(got)


@pytest.mark.parametrize("tool", DESCRIPTORS)
def test_an_empty_object(results, report, tool):
    """JMo itself writes it for a ShellCheck or a YARA-X that did not run."""
    _scanned(results, {tool: b"{}"})

    got = report(*CRITICAL)

    entries = [] if tool in ("shellcheck", "yara-x") else [_entry(tool)]
    assert got.meta.get("unread_outputs", []) == entries
    assert got.code == len(entries)


def test_a_cluster_report_whose_results_are_null(results, report):
    found = {"VulnerabilityID": "CVE-2026-1", "Severity": "LOW", "Title": "t"}
    pod = {"Kind": "Pod", "Name": "p", "Results": [{"Vulnerabilities": [found]}]}
    held = {"ClusterName": "prod", "Results": None, "Resources": [pod]}
    _scanned(results, {"trivy": json.dumps(held).encode()})

    got = report(*CRITICAL)

    assert (got.code, got.found) == (0, [("trivy", "CVE-2026-1")])
    _says_nothing(got)


def _with_an_unknown_part(tool: str) -> bytes:
    """The recorded output, with a second part that is not of the tool's form."""
    if tool in RECORD_TOOLS:
        return b"{}\n" + _recorded(tool).strip() + b"\n"
    held = json.loads(_recorded(tool))
    if tool == "checkov":
        held = [held, {"foo": []}]
    elif tool == "zizmor":
        held["runs"].append({"tool": {}})
    else:
        held.append({"line": 1})
    return json.dumps(held).encode()


# What `_with_an_unknown_part` adds, alone.
UNKNOWN_PART = {
    "checkov": b'[{"foo": []}]',
    "zizmor": b'{"version": "2.1.0", "runs": [{"tool": {}}]}',
    "hadolint": b'[{"line": 1}]',
    "yara-x": b'[{"line": 1}]',
    "trufflehog": b"{}\n",
    "nuclei": b"{}\n",
}


@pytest.mark.parametrize(
    "tool", ["checkov", "zizmor", "hadolint", "yara-x", "trufflehog", "nuclei"]
)
def test_what_could_be_read_of_it_stays(results, report, tool):
    """Finding for finding: the report holds those of the good part and those of the
    unknown part, and no other. For Hadolint, TruffleHog and Nuclei the unknown part has
    one of its own, because their adapters make a finding of defaults from an entry
    without its key. The other three make none of what they do not know."""
    path = _scanned(results, {tool: _recorded(tool)}) / f"{tool}.json"
    whole = report()
    of_the_good_part = _ids(results)
    path.write_bytes(UNKNOWN_PART[tool])
    report()
    of_the_unknown_part = _ids(results)
    path.write_bytes(_with_an_unknown_part(tool))

    got = report(*CRITICAL)

    assert whole.found != []
    assert [found for found in whole.found if found not in got.found] == []
    assert (got.code, got.meta.get("unread_outputs")) == (1, [_entry(tool)])
    assert _ids(results) == sorted(of_the_good_part + of_the_unknown_part)
    if tool in ("checkov", "zizmor", "yara-x"):
        assert of_the_unknown_part == []


def test_two_findings_of_one_rule_stay(results, report):
    """The recorded Checkov output has each rule once, so the test above does not see
    an adapter that keeps one finding for each rule."""
    check = {"check_id": "CKV_1", "check_name": "n", "file_path": "/main.tf"}
    checks = [check | {"file_line_range": [line, line + 1]} for line in (1, 9)]
    good = {"check_type": "terraform", "results": {"failed_checks": checks}}
    path = _scanned(results, {"checkov": json.dumps(good).encode()}) / "checkov.json"
    report()
    of_the_good_part = _ids(results)
    path.write_bytes(json.dumps([good, {"foo": []}]).encode())

    got = report(*CRITICAL)

    assert len({*of_the_good_part}) == 2
    assert _ids(results) == of_the_good_part
    assert (got.code, got.meta.get("unread_outputs")) == (1, [_entry("checkov")])


def test_a_finding_made_of_defaults_does_not_hide_it(results, report):
    """Hadolint's adapter makes a MEDIUM finding of an entry without a `code`, so a
    HIGH gate passed on it."""
    _scanned(results, {"hadolint": b'[{"rule": "DL3020", "severity": "error"}]'})

    got = report("--fail-on", "HIGH")

    assert (got.code, got.found) == (1, [("hadolint", "HADOLINT")])
    assert got.meta.get("unread_outputs") == [_entry("hadolint")]
    # The finding is under the threshold, so what fails the gate is the output.
    assert [finding["severity"] for finding in _findings(results)] == ["MEDIUM"]
    assert (
        "The report lacks what 1 tool output(s) hold, so the severity threshold HIGH "
        "cannot be said to hold for it. Exiting 1 instead of 0"
    ) in got.errors


@pytest.mark.parametrize("rows", [True, False])
@pytest.mark.parametrize("tool", ["hadolint", "trufflehog"])
def test_a_directory_is_no_output(results, report, tool, rows):
    folder = results / "individual-repos" / "app"
    if rows:
        write_target(results, [ran(tool)])
    (folder / f"{tool}.json").mkdir(parents=True)

    got = report(*INFO)

    assert (got.code, got.errors) == (0, [])
    _says_nothing(got)


NO_RUNS = b'{"version": "2.1.0"}'


@pytest.mark.parametrize(
    ("tool", "held"),
    [
        ("trivy", b"[" * 100_000 + b"]" * 100_000),
        ("trivy", b'{"Results": [5]}'),
        ("gitleaks", NO_RUNS),
        ("jmo-native", NO_RUNS),
        ("osv-scanner", NO_RUNS),
        ("zizmor", NO_RUNS),
    ],
    ids=["too-deep", "no-object", "gitleaks", "jmo-native", "osv-scanner", "zizmor"],
)
def test_an_output_on_which_the_adapter_raises(results, report, tool, held):
    path = _scanned(results, {tool: held}) / f"{tool}.json"

    got = report(*INFO)

    assert (got.code, got.meta.get("unread_outputs")) == (1, [_entry(tool)])
    assert [li for li in got.warned + got.errors if str(path) in li] != []


@pytest.mark.parametrize(
    ("tool", "adapter", "held"),
    [
        ("trivy", TrivyAdapter, b'{"Results": [5]}'),
        ("syft", SyftAdapter, b'{"artifacts": [5]}'),
    ],
    ids=["trivy", "syft"],
)
def test_an_entry_that_is_no_object_still_raises(results, report, tool, adapter, held):
    """Beside the line that names the form. To skip the entry would hide the error."""
    path = _scanned(results, {tool: held}) / f"{tool}.json"

    got = report(*CRITICAL)

    assert (got.code, got.meta.get("unread_outputs")) == (1, [_entry(tool)])
    raised = f"Unexpected error loading {path}: "
    assert len([line for line in got.errors if line.startswith(raised)]) == 1
    with pytest.raises(AttributeError):
        adapter().parse(path)


@pytest.mark.parametrize("tool", ["hadolint", "trufflehog"])
def test_a_file_that_cannot_be_opened(results, report, monkeypatch, tool):
    path = _scanned(results, {tool: _recorded(tool)}) / f"{tool}.json"
    real = Path.read_text

    def read_text(self, *args, **kwargs):
        if self == path:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)

    got = report(*INFO)

    assert (got.code, got.found) == (1, [])
    assert got.meta.get("unread_outputs") == [_entry(tool)]
    assert [li for li in got.warned if f"JSON file {path}: " in li] != []


@pytest.mark.parametrize(
    ("flags", "config", "passes", "code", "named"), GATES.values(), ids=GATES
)
def test_the_gates(results, report, monkeypatch, flags, config, passes, code, named):
    def evaluate(findings, names, **_):
        if passes is None:
            return {}
        return {name: PolicyResult(name, passes, message="m") for name in names}

    monkeypatch.setattr(
        "scripts.core.reporters.policy_reporter.evaluate_policies", evaluate
    )
    _scanned(results, {"hadolint": CUT, "trivy": b""})

    got = report(*flags, **config)

    assert (got.code, len(got.meta.get("unread_outputs", []))) == (code, 2)
    why = [error for error in got.errors if "Exiting 1 instead of 0" in error]
    assert why == ([GATE.format(2, named)] if named else [])


def test_a_finding_over_the_threshold_fails_it_alone(results, report):
    _scanned(results, {"hadolint": no_adapter.HADOLINT.encode(), "trivy": b""})

    got = report("--fail-on", "MEDIUM")

    assert (got.code, got.errors) == (1, [])
    assert got.meta.get("unread_outputs") == [_entry("trivy")]


@pytest.mark.parametrize("finished", [True, False])
def test_beside_an_output_without_an_adapter(results, report, finished):
    _scanned(results, {"semgrep": no_adapter.SEMGREP.encode(), "hadolint": CUT})
    _scanned(results, {"trivy": b"", "hadolint": CUT}, name="web")
    if not finished:
        leave_unfinished(results)

    got = report(*INFO)

    assert got.meta.get("unread_outputs") == [
        _entry("hadolint"),
        _entry("semgrep", reason="no adapter"),
        _entry("hadolint", "web"),
        _entry("trivy", "web"),
    ]
    assert got.warned[-2:] == [
        no_adapter.LACKS.format(results, 1, "semgrep (1)"),
        LACKS.format(results, 3, "hadolint (2), trivy (1)"),
    ]
    notices = [
        no_adapter.NOTICE.format("`semgrep` (1 file)"),
        NOTICE.format("`hadolint` (2 files), `trivy` (1 file)"),
    ]
    if not finished:
        notices.insert(0, UNFINISHED_NOTICE)
    top = "\n\n".join(["# Security Summary", *notices, "Total findings: 0"])
    assert got.summary.startswith(top)
    assert (got.code, got.errors[-1]) == (1, GATE.format(4, SEVERITY_GATE))
    assert len(got.errors) == (1 if finished else 2)


def test_no_log_level_hides_the_warning(results, report):
    _scanned(results, {"hadolint": CUT})

    got = report("--log-level", "ERROR")

    assert (got.code, got.warned) == (0, [LACKS.format(results, 1, "hadolint (1)")])


def test_the_file_of_a_failed_row_is_left_out(results, report):
    row = failed("hadolint", Reason.EXIT_CODE)
    folder = _scanned(results, {"trivy": b'{"Results": []}'}, row)
    (folder / "hadolint.json").write_bytes(CUT)

    got = report(*INFO)

    assert (got.code, got.errors) == (0, [])
    _says_nothing(got)


def test_the_file_of_a_failed_row_with_a_run_that_worked_counts(results, report):
    row = failed("trufflehog", Reason.EXIT_CODE, kept=1)
    folder = write_target(results, [row])
    (folder / "trufflehog.json").write_bytes(TestLineByLine.KEY)
    (folder / "trufflehog.git.json").write_bytes(TestLineByLine.KEY[:99])

    got = report(*CRITICAL)

    assert (got.code, len(got.found)) == (1, 1)
    entry = _entry("trufflehog", file="trufflehog.git.json")
    assert got.meta.get("unread_outputs") == [entry]


def _own_adapter(monkeypatch, error: Exception | None) -> None:
    """One of the user's own for every tool, which opens the file itself and raises.
    Without an error, the job that runs it fails."""

    class Own:
        metadata = types.SimpleNamespace(name="own")

        def parse(self, path):
            raise error

    registry = types.SimpleNamespace(get=lambda name: Own)
    monkeypatch.setattr(normalize_and_report, "get_plugin_registry", lambda: registry)

    def load(plugin_class, path, profiling=False):
        raise RuntimeError("e")

    if error is None:
        monkeypatch.setattr(normalize_and_report, "_safe_load_plugin", load)


@pytest.mark.parametrize(
    ("error", "line"),
    [
        (FileNotFoundError("e"), "Tool output not found: {}"),
        (PermissionError("e"), "Failed to read tool output {}: e"),
        (ValueError("e"), "Unexpected error loading {}: e"),
        (None, "Unexpected error loading findings from {}: e"),
    ],
    ids=["not-found", "not-opened", "other", "the-job"],
)
def test_what_raises_names_the_file(results, report, monkeypatch, error, line):
    _own_adapter(monkeypatch, error)
    path = _scanned(results, {"own": b"[]"}) / "own.json"

    got = report(*INFO)

    assert (got.code, got.meta.get("unread_outputs")) == (1, [_entry("own")])
    assert line.format(path) in got.warned + got.errors


@pytest.mark.parametrize("error", [FileNotFoundError("e"), PermissionError("e"), None])
def test_a_line_break_in_a_name_begins_no_line(results, report, monkeypatch, error):
    """In the lines that name the file, under `--human-logs`."""
    _own_adapter(monkeypatch, error)
    try:
        _scanned(results, {"own": b"[]"}, name="a\nforged")
    except OSError:
        pytest.skip("this system does not let a folder's name hold a line break")

    got = report("--human-logs")

    assert [line for line in got.lines if line.startswith("forged")] == []
    assert [line for line in got.lines if r"a\nforged/own.json" in line] != []


def test_one_thread_keeps_the_files_apart(results, report, monkeypatch):
    monkeypatch.setenv("JMO_THREADS", "1")
    good = {tool: _recorded(tool) for tool in ("hadolint", "shellcheck")}
    _scanned(results, {**good, "trivy": b""})

    got = report()

    assert {tool for tool, _ in got.found} == {*good}
    assert got.meta.get("unread_outputs") == [_entry("trivy")]


@pytest.mark.parametrize("option", ["--fail-on", "--fail-on-policy-violation"])
@pytest.mark.parametrize(
    ("command", "said"),
    [
        ("report", "a tool output that JMo has no adapter for or could not read"),
        ("ci", "a tool output that JMo could not read"),
    ],
)
def test_the_help_of_a_gate_names_the_reason(command, said, option):
    (commands,) = (
        action
        for action in jmo.build_parser()._actions
        if isinstance(action, argparse._SubParsersAction)
    )
    gates = commands.choices[command]._actions
    (gate,) = (action for action in gates if option in action.option_strings)

    assert said in gate.help
