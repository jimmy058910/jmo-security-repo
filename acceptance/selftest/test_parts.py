"""The parts whose mistakes would not show as a wrong exit code."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import ACCEPTANCE
from jmo_gate import GateFault, calibrate, keys, process, scorecard
from jmo_gate.process import Command, inherited
from jmo_gate.record import Blocked, Problem, RowRecord, error_lines, signature


def test_nothing_here_imports_the_repository() -> None:
    files = sorted(ACCEPTANCE.rglob("*.py"))
    assert len(files) > 15
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module or ""]
            tops = {name.split(".")[0] for name in names}
            assert not tops & {"scripts", "tests"}, path


# --- signatures -----------------------------------------------------------------

BUILD_FAILURE = """\
Resolved 3 packages in {ms}ms
2026-12-01T0{h}:15:00Z copying scripts/a.py -> build/lib
  File "/home/someone/{folder}/build/src/setup.py", line {line}, in run
ValueError: {what} is missing in /var/{folder}/.tmpAb{h}Cd9/src (0x7f{h}a, {ms}ms)
error: Failed to build `/home/someone/{folder}/build/src`
  cause: The build backend returned an error
"""


def failure(what: str = "versions.yaml", h: int = 1) -> str:
    folder = f"gate-work-x{h}"
    text = BUILD_FAILURE.format(what=what, h=h, ms=h * 37, line=h * 10, folder=folder)
    return signature("J01", "fail", [Problem("wheel-build", "", error_lines(text))])


def test_the_same_failure_has_the_same_signature_on_another_run() -> None:
    assert failure(h=1) == failure(h=2)


def test_another_failure_has_another_signature() -> None:
    assert failure("versions.yaml") != failure("LICENSE")


def test_a_signature_reads_the_details_and_not_the_text_or_the_order() -> None:
    one, two = Problem("a", "words", 1), Problem("b", "more words", 2)
    again = [Problem("b", "other words", 2), Problem("a", "", 1)]
    assert signature("J02", "fail", [one, two]) == signature("J02", "fail", again)
    assert signature("J02", "fail", [one]) != signature("J02", "fail", [one, two])
    changed = [one, Problem("b", "more words", 3)]
    assert signature("J02", "fail", [one, two]) != signature("J02", "fail", changed)
    assert signature("J02", "fail", []) == ""


def test_an_exit_code_problem_tells_a_crash_from_another(tmp_path: Path) -> None:
    def signed(code: int | None, raised: str = "") -> str:
        stderr = f"Traceback (most recent call last):\n{raised}\n" if raised else ""
        row = RowRecord("J08", tmp_path, tmp_path)
        command = Command(("jmo", "x"), "/w", code, "", stderr)
        assert not row.expect_exit(command, 2, "bad-repo")
        return signature("J08", "fail", row.problems)

    seen = [signed(0), signed(1), signed(None)]
    seen += [signed(1, "KeyError: 'a'"), signed(1, "KeyError: 'b'")]
    assert len(set(seen)) == len(seen)


# --- output JMo wrote -------------------------------------------------------------


def test_output_in_the_wrong_shape_is_a_problem_and_not_a_fault(
    tmp_path: Path,
) -> None:
    row = RowRecord("J04", tmp_path, tmp_path)
    for broken in ("[]", "{}", "not json", '{"findings": 3}'):
        with pytest.raises(Exception) as raised, row.reading("findings.json"):
            [f["ruleId"] for f in json.loads(broken)["findings"]]
        assert type(raised.value).__name__ == "RowFailed"
    assert [p.key for p in row.problems] == ["unreadable-output"] * 4


# --- the scorecard ------------------------------------------------------------------


def test_the_gate_refuses_a_scorecard_that_does_not_describe_its_run() -> None:
    rows = scorecard.load_rows()
    about = {"candidate": {"commit": "c", "wheel_sha256": ""}}
    passed = scorecard.Outcome("pass", ("jmo",), 0, "", "")

    def card() -> dict:
        return scorecard.compose(rows, {"J01": passed}, about)

    assert scorecard.verdict(card(), rows, ["J01"], "c") is True
    with pytest.raises(GateFault):  # for another commit
        scorecard.verdict(card(), rows, ["J01"], "d")
    with pytest.raises(GateFault):  # a selected row that did not run
        scorecard.verdict(card(), rows, ["J01", "J02"], "c")
    with pytest.raises(GateFault):  # a row is gone
        short = card()
        short["rows"].pop()
        scorecard.verdict(short, rows, ["J01"], "c")
    with pytest.raises(GateFault):  # red without a signature
        red = card()
        red["rows"][0] |= {"status": "fail", "reason": "why"}
        scorecard.verdict(red, rows, ["J01"], "c")


def test_the_markdown_has_one_line_for_each_row(tmp_path: Path) -> None:
    rows = scorecard.load_rows()
    failed = scorecard.Outcome("fail", ("jmo",), 1, "a | b\nc", "J08:fail:x:1")
    about = {
        "candidate": {"commit": "c", "wheel_sha256": ""},
        "journeys": {"commit": "j"},
        "environment": {"python": "3.12.1", "platform": "linux", "tools": {}},
        "started": "s",
        "finished": "f",
    }
    path = tmp_path / "scorecard.json"
    scorecard.write(scorecard.compose(rows, {"J08": failed}, about), path)
    command = [sys.executable, str(ACCEPTANCE / "render_scorecard.py")]
    done = subprocess.run(
        [*command, str(path)], capture_output=True, text=True, timeout=60
    )
    table = [x for x in done.stdout.splitlines() if x.startswith("| J")]
    assert len(table) == len(rows) == 14
    assert "| J08 | **fail** | Usage errors exit 2 | a \\| b c | #1743 |" in table
    path.write_text("[]")
    broken = subprocess.run([*command, str(path)], capture_output=True, timeout=60)
    assert broken.returncode == 2


# --- answer keys ----------------------------------------------------------------------


def test_a_key_file_is_used_only_when_it_matches_its_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = tmp_path / "upstream" / "c1"
    upstream.mkdir(parents=True)
    (upstream / "a.txt").write_bytes(b"right")
    pin = {
        "commit": "c1",
        "url": (tmp_path / "upstream").as_uri() + "/{commit}/{path}",
        "files": {"a.txt": hashlib.sha256(b"right").hexdigest()},
    }
    monkeypatch.setattr(keys, "pins", lambda name: pin)
    monkeypatch.setattr(keys, "time", SimpleNamespace(sleep=lambda seconds: None))
    cache = tmp_path / "cache"

    cached = keys.ensure("k", cache) / "a.txt"
    assert cached.read_bytes() == b"right"
    cached.write_bytes(b"altered")  # put right again, and never graded with
    assert (keys.ensure("k", cache) / "a.txt").read_bytes() == b"right"

    (upstream / "a.txt").write_bytes(b"wrong")
    keys.ensure("k", cache)  # what is cached still matches, so nothing is fetched
    with pytest.raises(Blocked, match="mismatch"):
        keys.ensure("k", tmp_path / "empty")
    assert not [p for p in (tmp_path / "empty").rglob("*") if p.is_file()]
    (upstream / "a.txt").unlink()
    with pytest.raises(Blocked, match="unavailable"):
        keys.ensure("k", tmp_path / "empty")


def test_one_failed_download_stops_the_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []
    monkeypatch.setattr(keys, "_download", asked.append)  # returns None: no network
    pin = {
        "commit": "c",
        "url": "u/{path}",
        "files": dict.fromkeys(map(str, range(99)), ""),
    }
    monkeypatch.setattr(keys, "pins", lambda name: pin)
    with pytest.raises(Blocked, match="unavailable"):
        keys.ensure("k", tmp_path)
    assert 1 <= len(asked) <= 16  # at most what the 8 threads had begun


def test_j06_does_not_read_what_jmo_made_of_zizmors_output() -> None:
    source = (ACCEPTANCE / "journeys" / "test_j06_zizmor.py").read_text()
    assert "findings(" not in source and "findings.json" not in source


# --- commands -------------------------------------------------------------------------


def alive(pid: int) -> bool:
    try:
        return (
            Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
        )
    except OSError:
        return False


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="needs /proc")
def test_a_time_limit_stops_what_the_command_started_too(tmp_path: Path) -> None:
    """Even a grandchild in a session of its own, which holds the output open."""
    pid_file = tmp_path / "pid"
    code = (
        "import pathlib, subprocess, sys, time\n"
        "p = subprocess.Popen(['sleep', '60'], start_new_session=True)\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid))\n"
        "time.sleep(60)\n"
    )
    started = time.monotonic()
    done = process.run(
        [sys.executable, "-c", code],
        cwd=tmp_path,
        env=inherited(("PATH",)),
        timeout=3,
        scratch=tmp_path,
    )
    assert done.timed_out and done.exit_code is None
    assert time.monotonic() - started < 20
    pid = int(pid_file.read_text())
    deadline = time.monotonic() + 5
    while alive(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not alive(pid)


def test_a_command_stays_in_the_gates_process_group(tmp_path: Path) -> None:
    """So a caller that kills the gate's group leaves nothing running."""
    done = process.run(
        [sys.executable, "-c", "import os; print(os.getpgid(0))"],
        cwd=tmp_path,
        env=inherited(("PATH",)),
        timeout=30,
        scratch=tmp_path,
    )
    assert int(done.stdout) == os.getpgid(0)


def test_a_command_gets_none_of_the_settings_that_change_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("PYTHONUTF8", "PYTEST_ADDOPTS", "OPA_X", "GIT_DIR", "GH_TOKEN"):
        monkeypatch.setenv(name, "set")
    kept = inherited(process.CALLER)
    assert {"HOME", "PATH"} <= set(kept)
    assert not [name for name in kept if os.environ[name] == "set"]


# --- calibration ------------------------------------------------------------------------


def test_every_local_row_has_a_broken_version() -> None:
    versions = calibrate.load()
    assert 5 <= len(versions) <= 10
    local = set(scorecard.local_ids(scorecard.load_rows()))
    assert {broken.row for broken in versions} == local


def test_only_a_new_problem_of_the_named_kind_counts_as_caught() -> None:
    broken = calibrate.Broken("b", "J08", "bad-repo", "", [])

    def caught(before: list[str], status: str, after: list[str]) -> bool:
        now = {"status": status, "problems": after, "reason": "why"}
        return calibrate.decide(broken, {"problems": before}, now)[0]

    assert caught([], "fail", ["bad-repo"])
    assert caught(["other"], "fail", ["bad-repo", "other"])  # red before, for another
    assert not caught(["bad-repo"], "fail", ["bad-repo"])  # red before, for this
    assert not caught([], "fail", ["other"])  # red for another reason
    assert not caught([], "blocked", ["bad-repo"])
    assert not caught([], "pass", [])


def test_a_change_that_no_longer_matches_is_refused(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.py").write_text("x = 1\nx = 1\n")
    for find in ("x = 2", "x = 1"):  # not there, and there twice
        change = [{"file": "a.py", "find": find, "replace": "y"}]
        broken = calibrate.Broken("b", "J01", "p", "", change)
        with pytest.raises(GateFault, match="not once"):
            calibrate.commit_broken(broken, source, tmp_path / find.replace(" ", ""))
