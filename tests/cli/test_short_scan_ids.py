"""The commands that take a scan id, given a short one.

`jmo history list` prints scan ids cut to eight characters, and the seven
commands below accept such a short id. Three of them then read the findings
with the text the user typed, found none, and reported two different scans as
equal with exit 0. A short id that begins several scans' ids was taken as one
of them without a word; now each command refuses it with one error line and
exit 1, and no traceback.

Each command runs through the real parser and `main()`, on scans stored by
`store_scan` in a temporary history.
"""

import json
from unittest.mock import patch

import pytest

from scripts.cli.jmo import main
from scripts.core.history_db import store_scan
from tests.scan_records import ran, write_metadata

# The first two share their first eight characters, which is all that
# `jmo history list` shows of them.
TWIN_A = "a1b2c3d4-1111-4000-8000-000000000001"
TWIN_B = "a1b2c3d4-2222-4000-8000-000000000002"
OTHER = "c0ffee00-3333-4000-8000-000000000003"
SHARED = "a1b2c3d4"

REFUSAL = (
    f"Error: Scan ID {SHARED} matches 2 scans ({TWIN_A}, {TWIN_B}); "
    "give more characters of the ID"
)


def _finding(fid: str, rule: str, path: str) -> dict:
    return {
        "schemaVersion": "1.2.0",
        "id": fid,
        "ruleId": rule,
        "severity": "HIGH",
        "tool": {"name": "trivy", "version": "0.68.0"},
        "location": {"path": path, "startLine": 1},
        "message": f"{rule} in {path}",
    }


FINDING_1 = _finding("fp-one", "RULE-ONE", "src/one.py")
FINDING_2 = _finding("fp-two", "RULE-TWO", "src/two.py")
FINDING_3 = _finding("fp-three", "RULE-THREE", "src/three.py")


def _store(tmp_path, db_path, scan_id, findings):
    results_dir = tmp_path / "results" / scan_id
    summaries = results_dir / "summaries"
    summaries.mkdir(parents=True)
    (summaries / "findings.json").write_text(
        json.dumps({"meta": {"scan_id": scan_id}, "findings": findings}),
        encoding="utf-8",
    )
    write_metadata(results_dir, {"app": [ran("trivy")]})
    assert (
        store_scan(
            results_dir=results_dir,
            tools=["trivy"],
            db_path=db_path,
            scan_id=scan_id,
        )
        == scan_id
    )


@pytest.fixture
def history(tmp_path):
    """Two scans whose ids share a beginning, and one whose id does not.

    TWIN_A and OTHER differ: one finding each side, one in both.
    """
    db_path = tmp_path / "history.db"
    _store(tmp_path, db_path, TWIN_A, [FINDING_1, FINDING_2])
    _store(tmp_path, db_path, TWIN_B, [FINDING_2])
    _store(tmp_path, db_path, OTHER, [FINDING_2, FINDING_3])
    return db_path


def _run(capsys, *argv):
    with patch("sys.argv", ["jmo", *argv]):
        code = main()
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# One row per command that resolves a scan id; `{a}` and `{b}` are the ids.
COMMANDS = {
    "history show": ["history", "show", "{a}"],
    "history export": ["history", "export", "--scan-id", "{a}"],
    "history diff": ["history", "diff", "{a}", "{b}"],
    "trends show": ["trends", "show", "{a}"],
    "trends compare": ["trends", "compare", "{a}", "{b}"],
    "trends analyze": ["trends", "analyze", "--scan-ids", "{a}", "{b}"],
    "diff": ["diff", "--scan", "{a}", "--scan", "{b}", "--format", "json"],
}


def _argv(command, db_path, a, b):
    return [
        *(arg.format(a=a, b=b) for arg in COMMANDS[command]),
        "--history-db",
        str(db_path),
    ]


class TestTheDiffsOfShortIds:
    """Short ids give the diff of the scans they name, not an empty one."""

    def test_history_diff(self, history, capsys):
        def diff(a, b):
            code, out, _ = _run(capsys, *_argv("history diff", history, a, b), "--json")
            assert code == 0
            return {
                k: sorted(f["fingerprint"] for f in v)
                for k, v in json.loads(out).items()
            }

        whole = diff(TWIN_A, OTHER)
        assert whole == {
            "new": ["fp-three"],
            "resolved": ["fp-one"],
            "unchanged": ["fp-two"],
            "unchecked": [],
        }
        assert diff(TWIN_A[:10], OTHER[:8]) == whole

    def test_trends_compare(self, history, capsys):
        def summary(a, b):
            code, out, _ = _run(capsys, *_argv("trends compare", history, a, b))
            assert code == 0
            lines = out.splitlines()
            start = lines.index("Change Summary:")
            return [line.strip() for line in lines[start + 1 : start + 5]]

        whole = summary(TWIN_A, OTHER)
        # New, resolved, not checked, unchanged.
        assert [line.split()[-1] for line in whole] == ["1", "1", "0", "1"]
        assert summary(TWIN_A[:10], OTHER[:8]) == whole

    def test_jmo_diff(self, history, capsys):
        def diff(a, b):
            code, out, _ = _run(capsys, *_argv("diff", history, a, b))
            assert code == 0
            doc = json.loads(out)
            stats = doc["statistics"]
            return (
                sorted(f["id"] for f in doc["new_findings"]),
                sorted(f["id"] for f in doc["resolved_findings"]),
                stats["total_new"],
                stats["total_resolved"],
            )

        whole = diff(TWIN_A, OTHER)
        assert whole == (["fp-three"], ["fp-one"], 1, 1)
        assert diff(TWIN_A[:10], OTHER[:8]) == whole


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_a_short_id_of_two_scans_is_refused(command, history, capsys):
    code, out, err = _run(capsys, *_argv(command, history, SHARED, OTHER))

    assert code == 1
    assert err.splitlines() == [REFUSAL]
    assert "Traceback" not in err + out


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_a_whole_id_that_begins_another_is_resolved(command, tmp_path, capsys):
    db_path = tmp_path / "history.db"
    _store(tmp_path, db_path, "scan1", [FINDING_1])
    _store(tmp_path, db_path, "scan10", [FINDING_2])

    code, out, err = _run(capsys, *_argv(command, db_path, "scan1", "scan10"))

    assert code == 0, err
    assert "Error" not in err


def test_trends_show_marks_the_scan_a_short_id_names(history, capsys):
    code, out, _ = _run(capsys, *_argv("trends show", history, TWIN_B[:10], ""))

    assert code == 0
    marked = [line for line in out.splitlines() if line.startswith("->")]
    # TWIN_B is the one scan with a single finding.
    assert len(marked) == 1
    assert "  1 total" in marked[0]
