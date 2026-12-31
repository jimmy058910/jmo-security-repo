"""`deduplication.similarity_threshold` changes the report, and a setting that
does nothing is named (#2003).

jmo.yml's threshold was read into the configuration and used by nothing, a bad
one was passed over without a warning, and `cross_tool_clustering`, which two
guides offered, was read by no version. So each test here changes a setting and looks
at what the report does with it, or at the line the user gets.

The findings are one GitHub token that trivy, gitleaks and trufflehog each
report on one line, through their real adapters. Trivy's is 0.79 like gitleaks'
and 0.55 like trufflehog's, so the number of findings in the report says which
threshold it used: 1 at 0.5, 2 at 0.65 and 3 at 0.95.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

import pytest

from scripts.cli import jmo
from scripts.core.config import (
    DeduplicationConfig,
    load_config,
    load_config_with_env_overrides,
)
from scripts.core.kev_integration import KEVClient
from scripts.core.normalize_and_report import gather_results
from tests.integration.test_cross_tool_dedup_integration import (
    _GITLEAKS_SECRET,
    _TRIVY_SECRET,
    _TRUFFLEHOG_SECRET,
)

VARIABLE = "JMO_DEDUP_THRESHOLD"


@pytest.fixture(autouse=True)
def folder(tmp_path, monkeypatch, caplog) -> Path:
    """A folder and a home of the test's own, with no threshold set."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
    monkeypatch.delenv(VARIABLE, raising=False)
    caplog.set_level(logging.WARNING, logger="scripts.core.config")
    return tmp_path


def _config(section: str) -> str:
    """Write jmo.yml with this `deduplication:` section, and return its name."""
    Path("jmo.yml").write_bytes(f"outputs: [json]\n{section}".encode())
    return "jmo.yml"


def _threshold(value: str | None) -> str:
    return "" if value is None else f"deduplication:\n  similarity_threshold: {value}\n"


def _set(monkeypatch, variable: str | None) -> None:
    if variable is not None:
        monkeypatch.setenv(VARIABLE, variable)


def _named(caplog) -> list[str]:
    """What the user is told about the configuration."""
    return [r.getMessage() for r in caplog.records if r.name == "scripts.core.config"]


@pytest.fixture
def results(folder, monkeypatch) -> Path:
    repo = folder / "results" / "individual-repos" / "app"
    repo.mkdir(parents=True)
    for tool, output in (
        ("trivy", _TRIVY_SECRET),
        ("gitleaks", _GITLEAKS_SECRET),
        ("trufflehog", _TRUFFLEHOG_SECRET),
    ):
        (repo / f"{tool}.json").write_bytes(json.dumps(output).encode())
    # The catalogue would come from the network.
    monkeypatch.setattr(KEVClient, "_load_catalog", lambda self: None)
    return folder / "results"


@pytest.fixture
def report(results, monkeypatch):
    """Run `jmo report` on a jmo.yml with this `deduplication:` section."""

    def run(section: str, *options: str) -> tuple[int, list[dict]]:
        _config(section)
        monkeypatch.setattr(sys, "argv", ["jmo", "report", "results", *options])
        code = jmo.cmd_report(jmo.parse_args())
        written = (results / "summaries" / "findings.json").read_bytes()
        return code, json.loads(written)["findings"]

    return run


# --------------------------------------------------------------------------
# The threshold reaches the report
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("in_file", "variable", "findings"),
    [
        (None, None, 2),
        ("0.5", None, 1),
        ("0.95", None, 3),
        (None, "0.5", 1),
        ("0.95", "0.5", 1),
        ("0.5", "0.95", 3),
        # Blank is not set, and a bad value leaves the next source standing.
        ("0.95", "", 3),
        ("0.95", "  ", 3),
        ("0.95", "abc", 3),
        ("1.5", "0.95", 3),
        ("1.5", None, 2),
        ("1.5", "abc", 2),
    ],
)
def test_the_variable_then_the_file_then_the_default_decide_what_is_merged(
    report, monkeypatch, in_file, variable, findings
):
    _set(monkeypatch, variable)

    code, written = report(_threshold(in_file))

    assert len(written) == findings
    assert code == 0


def test_the_threshold_of_a_named_config_file_reaches_the_report(report):
    Path("other.yml").write_bytes(f"outputs: [json]\n{_threshold('0.5')}".encode())

    assert len(report(_threshold("0.95"), "--config", "other.yml")[1]) == 1


@pytest.mark.parametrize(
    ("in_file", "members", "gate", "before", "after"),
    [
        ("0.5", ["gitleaks", "trivy", "trufflehog"], "HIGH", 1, 0),
        ("0.95", ["trivy"], "CRITICAL", 0, 1),
    ],
    ids=["a finding joins the merged one", "the merged one's lead is left alone"],
)
def test_an_upgrade_can_change_what_a_suppression_covers_and_so_a_gate(
    report, monkeypatch, in_file, members, gate, before, after
):
    """What the changelog and docs/KNOWN_LIMITATIONS.md tell a user who upgrades.

    Until #2003 the file's threshold did nothing, so these three findings were
    trivy's (CRITICAL) merged with gitleaks', and trufflehog's (HIGH) apart. The
    user suppressed the merged one by its id: `cluster-` and the id of its lead,
    trivy's. At 0.5 the third joins under the same id and is suppressed with it,
    so the gate passes. At 0.95 the lead has its own id again, nothing is
    suppressed, and the gate fails. The variable holds no threshold, so it does
    not hide the file's."""

    def trivys(section: str) -> tuple[str, list[str]]:
        """The id of the finding trivy leads, and the scanners that are in it."""
        (found,) = [f for f in report(section)[1] if f["tool"]["name"] == "trivy"]
        tools = found.get("detected_by", [found["tool"]])
        return found["id"], sorted(tool["name"] for tool in tools)

    monkeypatch.setenv(VARIABLE, "abc")
    merged, pair = trivys("")
    assert merged.startswith("cluster-") and pair == ["gitleaks", "trivy"]
    # Before anything is suppressed: the third is in the merged one, not lost.
    new_id = merged if len(members) > 1 else merged.removeprefix("cluster-")
    assert trivys(_threshold(in_file)) == (new_id, members)

    Path("jmo.suppress.yml").write_text(
        f"suppressions:\n- id: {merged}\n  reason: accepted\n", encoding="utf-8"
    )

    assert report("", "--fail-on", gate)[0] == before
    assert report(_threshold(in_file), "--fail-on", gate)[0] == after


@pytest.mark.parametrize("command", ["scan", "ci"])
def test_scan_and_ci_hand_the_threshold_to_their_report(
    folder, monkeypatch, caplog, command
):
    """Both load the configuration with the environment twice, and a bad
    variable is named once. No scanner runs: jmo-native needs no install, and is
    skipped on a repository that holds none of the files it reads."""
    handed = []

    def stand_in(results_dir, **options):
        handed.append(options)
        return []

    monkeypatch.setattr("scripts.cli.report_orchestrator.gather_results", stand_in)
    monkeypatch.setattr(jmo, "_check_first_run", lambda: False)
    monkeypatch.setenv(VARIABLE, "abc")
    _config(_threshold("0.8"))
    (folder / "repo").mkdir()
    (folder / "repo" / "README.md").write_bytes(b"No file that jmo-native reads.\n")
    argv = ["jmo", command, "--repo", "repo", "--tools", "jmo-native"]
    monkeypatch.setattr(sys, "argv", argv)

    assert getattr(jmo, f"cmd_{command}")(jmo.parse_args()) == 0

    assert handed == [{"similarity_threshold": 0.8, "leave_out": [], "unread": []}]
    assert len(_named(caplog)) == 1, _named(caplog)


def test_gather_results_reads_the_variable_only_without_a_threshold(
    results, monkeypatch, caplog
):
    """Without one it never reads jmo.yml, which it is not told of."""
    _config(_threshold("0.95"))
    assert len(gather_results(results)) == 2

    monkeypatch.setenv(VARIABLE, "0.5")
    assert len(gather_results(results)) == 1
    assert len(gather_results(results, similarity_threshold=0.95)) == 3

    monkeypatch.setenv(VARIABLE, "abc")
    assert len(gather_results(results, similarity_threshold=0.95)) == 3
    assert _named(caplog) == []
    assert len(gather_results(results)) == 2
    assert len(_named(caplog)) == 1


def test_a_threshold_handed_in_leaves_the_variable_unread(results, monkeypatch):
    """The reads are recorded. An error raised on one could be lost, since
    `gather_results` goes on without clustering when that raises."""
    asked = []
    environment = type(os.environ)
    read = environment.__getitem__

    def recorded(self, key):
        if key == VARIABLE:
            asked.append(key)
        return read(self, key)

    monkeypatch.setenv(VARIABLE, "0.95")
    monkeypatch.setattr(environment, "__getitem__", recorded)

    assert len(gather_results(results, similarity_threshold=0.5)) == 1
    assert asked == []

    assert len(gather_results(results)) == 3
    assert asked, "the control: without a threshold the variable is read"


@pytest.mark.parametrize(("options", "code"), [((), 0), (("--fail-on", "HIGH"), 1)])
def test_a_bad_threshold_exits_as_one_that_is_not_set(
    report, monkeypatch, options, code
):
    """It is a warning and no refusal, which would exit 2."""
    assert report("", *options)[0] == code
    monkeypatch.setenv(VARIABLE, "abc")
    assert report(_threshold("1.5"), *options)[0] == code
    assert report("deduplication: strict\n", *options)[0] == code


# --------------------------------------------------------------------------
# A value that is no threshold is named
# --------------------------------------------------------------------------


def test_the_whole_line_for_a_bad_value_in_the_file(monkeypatch, caplog):
    """It is written before the variable is read, so it cannot say that 0.65 is
    used: here the variable's 0.8 is."""
    monkeypatch.setenv(VARIABLE, "0.8")

    cfg = load_config_with_env_overrides(_config(_threshold("1.5")))

    assert cfg.deduplication.similarity_threshold == 0.8
    assert _named(caplog) == [
        "deduplication.similarity_threshold in jmo.yml is 1.5, but a threshold is a "
        "number from 0.5 to 1.0. The value is ignored, and the default 0.65 stands in "
        "its place unless JMO_DEDUP_THRESHOLD sets another"
    ]
    assert caplog.records[0].levelno == logging.WARNING


@pytest.mark.parametrize(
    ("written", "shown"),
    [
        ("0.49", "0.49"),
        (".nan", "nan"),
        ('"0.8"', "'0.8'"),
        ("true", "True"),
        ("[0.8]", "a list"),
    ],
)
def test_every_other_bad_value_in_the_file_is_named(caplog, written, shown):
    cfg = load_config(_config(_threshold(written)))

    assert cfg.deduplication.similarity_threshold == 0.65
    (line,) = _named(caplog)
    assert f"similarity_threshold in jmo.yml is {shown}, but a threshold is" in line


def test_a_section_that_is_no_mapping_is_named(caplog):
    cfg = load_config(_config("deduplication: strict\n"))

    assert cfg.deduplication.similarity_threshold == 0.65
    assert _named(caplog) == [
        "deduplication in jmo.yml is 'strict', which is not a set of `setting: value` "
        "lines. The one setting there is similarity_threshold, a number from 0.5 to "
        "1.0. The section is ignored, and the default threshold 0.65 stands in its "
        "place unless JMO_DEDUP_THRESHOLD sets another"
    ]


@pytest.mark.parametrize(("in_file", "used"), [("0.8", 0.8), (None, 0.65)])
@pytest.mark.parametrize("bad", ["abc", "nan", "1.5", "0.49"])
def test_a_bad_variable_is_named_and_what_stood_before_it_stays(
    monkeypatch, caplog, bad, in_file, used
):
    """The line names no threshold in its place. The wizard loads the host's
    configuration for its policy menu after a container made the report, and a
    line with this one could tell of a threshold that report never used."""
    monkeypatch.setenv(VARIABLE, bad)

    cfg = load_config_with_env_overrides(_config(_threshold(in_file)))

    assert cfg.deduplication.similarity_threshold == used
    assert _named(caplog) == [
        f"JMO_DEDUP_THRESHOLD is '{bad}', but a threshold is a number from 0.5 to "
        "1.0. The value is ignored"
    ]
    assert caplog.records[0].levelno == logging.WARNING


@pytest.mark.parametrize(
    ("section", "variable", "used"),
    [
        # Both ends are thresholds, and so is a whole number.
        (_threshold("0.5"), None, 0.5),
        (_threshold("1.0"), None, 1.0),
        (_threshold("1"), None, 1.0),
        ("", "0.5", 0.5),
        ("", "1.0", 1.0),
        # Not set. A user who deletes `cross_tool_clustering`, as the warning
        # advises, may be left with the bare section.
        ("deduplication:\n", None, 0.65),
        (_threshold(""), None, 0.65),
        ("deduplication:\n", "0.8", 0.8),
        (_threshold("0.8"), "", 0.8),
        (_threshold("0.8"), " \t", 0.8),
    ],
)
def test_a_good_threshold_and_one_that_is_not_set_are_silent(
    monkeypatch, caplog, section, variable, used
):
    _set(monkeypatch, variable)

    cfg = load_config_with_env_overrides(_config(section))

    assert cfg.deduplication.similarity_threshold == used
    assert _named(caplog) == []


def test_each_line_comes_once_in_a_process(results, monkeypatch, caplog):
    """`jmo scan` loads jmo.yml about ten times, and here `gather_results` is the
    third to read the variable."""
    monkeypatch.setenv(VARIABLE, "abc")
    path = _config(_threshold("1.5") + "  strict: 1\n")

    for _ in range(2):
        load_config_with_env_overrides(path)
    gather_results(results)

    named = _named(caplog)
    assert len(named) == 3, named
    assert sum(line.startswith("JMO_DEDUP_THRESHOLD is") for line in named) == 1


def test_deduplication_config_refuses_a_bool():
    with pytest.raises(ValueError, match="^similarity_threshold must be a number$"):
        DeduplicationConfig(similarity_threshold=True)


# --------------------------------------------------------------------------
# A key that is no setting is named
# --------------------------------------------------------------------------


def test_every_unknown_key_is_named_in_one_line(caplog):
    """YAML reads `on:` as True, which cannot be ordered against a text."""
    cfg = load_config(_config(_threshold("0.8") + "  threshold: 0.5\n  on: 1\n"))

    assert cfg.deduplication.similarity_threshold == 0.8
    assert _named(caplog) == [
        "jmo.yml has unrecognised key(s) True, 'threshold' under deduplication; they "
        "are no settings and are ignored. The one setting there is similarity_threshold"
    ]


def test_the_old_switch_beside_another_unknown_key_gives_one_line(caplog):
    load_config(_config("deduplication:\n  cross_tool_clustering: true\n  bands: 8\n"))

    assert _named(caplog) == [
        "jmo.yml has unrecognised key(s) 'bands', 'cross_tool_clustering' under "
        "deduplication; they are no settings and are ignored. The one setting there "
        "is similarity_threshold. Clustering cannot be turned off"
    ]


def test_cross_tool_clustering_is_told_that_clustering_cannot_be_turned_off(
    report, caplog
):
    code, without = report("")
    assert _named(caplog) == []

    assert report("deduplication:\n  cross_tool_clustering: false\n") == (code, without)

    assert _named(caplog) == [
        "jmo.yml has unrecognised key(s) 'cross_tool_clustering' under deduplication; "
        "they are no settings and are ignored. The one setting there is "
        "similarity_threshold. Clustering cannot be turned off"
    ]
