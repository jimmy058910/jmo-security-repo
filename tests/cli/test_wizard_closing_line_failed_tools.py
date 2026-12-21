"""The wizard's closing summary names a tool that failed where it says "no
findings".

A URL scan whose only scanner, zap, could not start ends with no finding
counted; when another URL tool ran, `jmo scan` exits 0, and the summary said
"Scan completed - no findings" in green, as for a clean target. The tools that
failed are in the scan's own record, `<results>/.scan_metadata.json`, whose
`tool_runs` rows each carry a `tool` and a `state` (`ran`, `skipped` or
`failed`). Now that line names the failed ones, in yellow; every other line of
the summary, and the exit code, stay as they were.

`_colorize` is replaced so that the colour is part of each printed line, and the
lines are compared whole.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from scripts.cli import wizard
from scripts.cli.wizard_flows.config_models import WizardConfig

NO_FINDINGS = "<green>  Scan completed - no findings"


@pytest.fixture
def results(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The results folder, with an empty findings list; the current directory
    is another, empty folder, so only the configured folder can be read."""
    folder = tmp_path / "results"
    (folder / "summaries").mkdir(parents=True)
    (folder / "summaries" / "findings.json").write_bytes(b'{"findings": []}')
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    return folder


@pytest.fixture
def closing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Callable[[Path, int], list[str]]:
    """Print the summary for a URL scan of `results` with `exit_code`, and
    return its lines."""
    monkeypatch.setattr(wizard, "_colorize", lambda text, color: f"<{color}>{text}")

    def run(results: Path, exit_code: int) -> list[str]:
        config = WizardConfig()
        config.target.type = "url"
        config.target.url = "http://127.0.0.1:9/"
        config.results_dir = str(results)
        wizard._print_scan_completion_summary(config, exit_code)
        return capsys.readouterr().out.splitlines()

    return run


def _completed(lines: list[str]) -> list[str]:
    """The lines that say how the scan completed."""
    return [line for line in lines if "Scan completed" in line]


def _runs(results: Path, *rows: tuple[str, str]) -> None:
    """Write the scan's record with one row per (tool, state)."""
    record = {
        "tool_runs": [
            {"tool": tool, "target": f"target-{i}", "state": state}
            for i, (tool, state) in enumerate(rows)
        ]
    }
    (results / ".scan_metadata.json").write_bytes(json.dumps(record).encode())


def test_a_failed_tool_is_named_in_yellow(results: Path, closing) -> None:
    _runs(results, ("zap", "failed"), ("nuclei", "ran"))

    assert _completed(closing(results, 0)) == [
        "<yellow>  Scan completed - no findings, but findings are missing "
        "from failed tool(s): zap"
    ]


def test_the_failed_tools_are_named_once_each_and_sorted(
    results: Path, closing
) -> None:
    _runs(results, ("zap", "failed"), ("zap", "failed"), ("trivy", "failed"))

    assert _completed(closing(results, 0)) == [
        "<yellow>  Scan completed - no findings, but findings are missing "
        "from failed tool(s): trivy, zap"
    ]


def test_skipped_and_ran_rows_name_nothing(results: Path, closing) -> None:
    _runs(results, ("zap", "skipped"), ("nuclei", "ran"))

    assert _completed(closing(results, 0)) == [NO_FINDINGS]


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(None, id="no-file"),
        pytest.param(b"{not json", id="not-json"),
        pytest.param(b'\xff\xfe{"tool_runs": []}', id="not-utf-8"),
        pytest.param(b"[" * 100_000 + b"]" * 100_000, id="nested-too-deep"),
        pytest.param(b'[{"tool": "zap", "state": "failed"}]', id="top-level-list"),
        pytest.param(
            b'{"tool_runs": {"tool": "zap", "state": "failed"}}', id="runs-not-a-list"
        ),
        pytest.param(
            b'{"tool_runs": ["zap", ["zap", "failed"]]}', id="row-not-an-object"
        ),
        pytest.param(b'{"tool_runs": [{"state": "failed"}]}', id="row-without-tool"),
        pytest.param(
            b'{"tool_runs": [{"tool": 7, "state": "failed"}]}', id="tool-not-a-string"
        ),
        pytest.param(
            b'{"tool_runs": [{"tool": "", "state": "failed"}]}', id="tool-empty"
        ),
    ],
)
def test_a_record_that_cannot_be_read_names_nothing(
    results: Path, closing, content: bytes | None
) -> None:
    if content is not None:
        (results / ".scan_metadata.json").write_bytes(content)

    assert _completed(closing(results, 0)) == [NO_FINDINGS]


def test_another_exit_code_keeps_its_line(results: Path, closing) -> None:
    _runs(results, ("zap", "failed"))

    assert _completed(closing(results, 1)) == [
        "<red>  Scan completed with errors (code: 1)"
    ]


def test_findings_found_keep_their_line(results: Path, closing) -> None:
    _runs(results, ("zap", "failed"), ("nuclei", "ran"))
    findings = [{"id": f"f{i}"} for i in range(3)]
    (results / "summaries" / "findings.json").write_bytes(
        json.dumps({"findings": findings}).encode()
    )

    lines = closing(results, 0)

    assert _completed(lines) == ["<yellow>  Scan completed - 3 findings detected"]
    assert not [line for line in lines if "failed tool(s)" in line]
