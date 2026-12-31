#!/usr/bin/env python3
"""`jmo report`'s contract with its config: requested artifacts, or a warning.

Chunk 10's acceptance criterion is that **every artifact the config requests is
present or fails loudly**. Three ways it was neither:

* an `outputs:` value that gates no writer was discarded in silence -- measured
  `outputs: [sarrif]` and `outputs: [SARIF]` each produced no SARIF file and
  **0 log records at any level, including DEBUG**;
* `findings.yaml` going missing was reported at DEBUG;
* all three compliance artifacts failing to write was reported at DEBUG.

These assert the *behaviour* (a record was emitted at a level a normal run
shows), not the wording.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from scripts.cli import report_orchestrator
from scripts.cli.report_orchestrator import KNOWN_OUTPUTS, _warn_unknown_outputs

ORCHESTRATOR_SRC = Path(report_orchestrator.__file__)


class _Recorder:
    """Stands in for `_log_fn`, capturing (level, message) pairs."""

    def __init__(self) -> None:
        self.records: list[tuple[str, str]] = []

    def __call__(self, _args, level: str, message: str) -> None:
        self.records.append((level.upper(), message))

    def at(self, *levels: str) -> list[str]:
        return [m for lvl, m in self.records if lvl in levels]


class TestUnknownOutputFormats:
    def test_unknown_format_is_reported_at_warn(self):
        log = _Recorder()
        cfg = SimpleNamespace(outputs=["json", "sarrif"])
        unknown = _warn_unknown_outputs(cfg, SimpleNamespace(), log)

        assert unknown == ["sarrif"]
        warned = log.at("WARN", "ERROR")
        assert len(warned) == 1, log.records
        assert "sarrif" in warned[0]

    def test_case_variant_is_not_silently_accepted(self):
        """`SARIF` gates nothing -- the check is exact, so it must warn."""
        log = _Recorder()
        unknown = _warn_unknown_outputs(
            SimpleNamespace(outputs=["SARIF"]), SimpleNamespace(), log
        )
        assert unknown == ["SARIF"]
        assert log.at("WARN", "ERROR")

    def test_every_known_format_is_silent(self):
        """Negative control: a healthy config must emit nothing."""
        log = _Recorder()
        unknown = _warn_unknown_outputs(
            SimpleNamespace(outputs=list(KNOWN_OUTPUTS)), SimpleNamespace(), log
        )
        assert unknown == []
        assert log.records == []

    @pytest.mark.parametrize("outputs", [None, [], ()])
    def test_absent_or_empty_outputs_is_silent(self, outputs):
        log = _Recorder()
        assert _warn_unknown_outputs(SimpleNamespace(outputs=outputs), None, log) == []
        assert log.records == []

    def test_known_outputs_matches_the_gates_in_cmd_report(self):
        """The list and the gates it describes cannot drift apart.

        `KNOWN_OUTPUTS` is only meaningful if it names exactly the strings
        `cmd_report` tests against. Asserting the property by reading the
        module's AST beats hand-syncing two lists.
        """
        tree = ast.parse(ORCHESTRATOR_SRC.read_text(encoding="utf-8"))
        gated: set[str] = set()
        for node in ast.walk(tree):
            # matches: <str> in cfg.outputs
            if not isinstance(node, ast.Compare) or len(node.ops) != 1:
                continue
            if not isinstance(node.ops[0], ast.In):
                continue
            target = node.comparators[0]
            if (
                isinstance(target, ast.Attribute)
                and target.attr == "outputs"
                and isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, str)
            ):
                gated.add(node.left.value)

        # meta-guard: an extractor that finds nothing passes every assertion
        assert len(gated) >= 5, f"AST scan found only {gated}; extractor is broken"
        assert gated == set(KNOWN_OUTPUTS), (
            f"gates {sorted(gated)} != KNOWN_OUTPUTS {sorted(KNOWN_OUTPUTS)}"
        )


def _args(tmp_path: Path, out: Path):
    # A target folder, as a scan leaves: `cmd_report` refuses a directory
    # holding no scan output, and every test here would then pass on a report
    # that never ran.
    (tmp_path / "individual-repos" / "repo").mkdir(parents=True, exist_ok=True)
    return SimpleNamespace(
        config=None,
        results_dir=str(tmp_path),
        results_dir_opt=None,
        results_dir_pos=None,
        out=str(out),
        profile=False,
        threads=None,
        fail_on=None,
        policies=None,
        store_history=False,
        log_level="DEBUG",
    )


class TestRequestedArtifactFailsLoudly:
    def test_missing_yaml_reporter_is_reported_at_warn(self, tmp_path):
        """The config asked for findings.yaml; it will not exist. Say so."""
        out = tmp_path / "summaries"
        log = _Recorder()
        with (
            patch.object(report_orchestrator, "gather_results", return_value=[]),
            patch.object(
                report_orchestrator,
                "write_yaml",
                side_effect=RuntimeError("PyYAML is not installed"),
            ),
        ):
            report_orchestrator.cmd_report(_args(tmp_path, out), log)

        warned = log.at("WARN", "ERROR")
        assert any("yaml" in m.lower() for m in warned), log.records
        assert not (out / "findings.yaml").exists()

    def test_compliance_write_failure_is_reported_at_warn(self, tmp_path):
        out = tmp_path / "summaries"
        log = _Recorder()
        with (
            patch.object(report_orchestrator, "gather_results", return_value=[]),
            patch.object(
                report_orchestrator,
                "write_compliance_summary",
                side_effect=OSError("disk full"),
            ),
        ):
            report_orchestrator.cmd_report(_args(tmp_path, out), log)

        warned = log.at("WARN", "ERROR")
        assert any("compliance" in m.lower() for m in warned), log.records

    def test_healthy_run_emits_no_artifact_warnings(self, tmp_path):
        """Negative control -- the warnings must not fire on a good run."""
        out = tmp_path / "summaries"
        log = _Recorder()
        with patch.object(report_orchestrator, "gather_results", return_value=[]):
            report_orchestrator.cmd_report(_args(tmp_path, out), log)

        noisy = [
            m
            for m in log.at("WARN", "ERROR")
            if "yaml" in m.lower() or "compliance" in m.lower() or "output" in m.lower()
        ]
        assert noisy == [], noisy


class TestUnrequestedArtifactsAreNotWritten:
    """#867: four artifacts appeared that no config had asked for.

    Chunk 10 fixed the converse -- an `outputs:` value that gates no writer was
    discarded in silence, so `outputs: [sarrif]` produced no SARIF and no log
    record. This is the other direction, and the chunk's acceptance criterion
    ("every artifact the config *requests* is present or fails loudly") did not
    reach it.

    Measured before the fix: `outputs: []`, an explicit request for no output
    formats, still wrote `attack-navigator.json`, `COMPLIANCE_SUMMARY.md`,
    `PCI_DSS_COMPLIANCE.md` and `SUPPRESSIONS.md`.

    `SUPPRESSIONS.md` was the newest of the four and the least expected. Before
    chunk 8, `load_suppressions()` returned {} for the shipped
    jmo.suppress.yml (#538), so it never appeared; once that config loaded 11
    usable rules, every user of it started getting the file -- often one saying
    "No suppressions matched any findings." A new artifact as a side effect of
    an unrelated fix, with no key that could turn it off.
    """

    COMPLIANCE_ARTIFACTS = (
        "COMPLIANCE_SUMMARY.md",
        "PCI_DSS_COMPLIANCE.md",
        "attack-navigator.json",
    )

    def _run(self, tmp_path: Path, outputs: list[str]) -> Path:
        out = tmp_path / "summaries"
        cfg = tmp_path / "jmo.yml"
        cfg.write_bytes(
            ("outputs:\n" + "".join(f"- {o}\n" for o in outputs)).encode("utf-8")
            if outputs
            else b"outputs: []\n"
        )
        args = _args(tmp_path, out)
        args.config = str(cfg)
        with patch.object(report_orchestrator, "gather_results", return_value=[]):
            report_orchestrator.cmd_report(args, _Recorder())
        return out

    def test_empty_outputs_writes_nothing(self, tmp_path):
        out = self._run(tmp_path, [])
        written = sorted(p.name for p in out.iterdir()) if out.exists() else []
        assert written == [], (
            f"`outputs: []` asked for no output formats and produced: {written}"
        )

    def test_compliance_gates_all_three_of_its_artifacts(self, tmp_path):
        """One name, three files -- so the gate must cover all three.

        Two of them being gated and the third not would be the same defect
        wearing a smaller number.
        """
        out = self._run(tmp_path, ["json"])
        for name in self.COMPLIANCE_ARTIFACTS:
            assert not (out / name).exists(), f"{name} written without `compliance`"

    def test_requesting_compliance_writes_all_three(self, tmp_path):
        """Positive control: the gate must not be a way to lose the feature."""
        out = self._run(tmp_path, ["compliance"])
        for name in self.COMPLIANCE_ARTIFACTS:
            assert (out / name).exists(), f"{name} missing despite `compliance`"

    def test_suppressions_is_gated_separately_from_compliance(self, tmp_path):
        """They are different artifacts and must not share one switch.

        SUPPRESSIONS.md reports what the run suppressed; the other three report
        framework coverage. Folding them into one name would mean a user who
        wants compliance output cannot decline the suppression report.
        """
        out = self._run(tmp_path, ["compliance"])
        assert not (out / "SUPPRESSIONS.md").exists(), (
            "SUPPRESSIONS.md is riding on the `compliance` switch"
        )

    def test_the_shipped_default_still_writes_all_four(self, tmp_path):
        """The behaviour change must be confined to configs that opt out.

        A config with no `outputs:` key at all is the common case, and it must
        produce exactly what it did before this gate existed.
        """
        out = tmp_path / "summaries"
        args = _args(tmp_path, out)
        args.config = None
        with patch.object(report_orchestrator, "gather_results", return_value=[]):
            report_orchestrator.cmd_report(args, _Recorder())
        for name in (*self.COMPLIANCE_ARTIFACTS, "SUPPRESSIONS.md"):
            assert (out / name).exists(), f"{name} lost from the default config"
