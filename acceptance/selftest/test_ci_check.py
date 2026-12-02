"""ci_check.py: when a CI job fails, and when it must not pass."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import ci_check
import pytest
from ci_check import Judged, decide, read, regressions
from conftest import ACCEPTANCE, git

HEAD, BASE = "a" * 40, "b" * 40


def card(commit: str = HEAD, **rows: str) -> dict:
    """A scorecard with these statuses. `J04="fail:x"` has the signature x."""
    made = []
    for row_id, given in rows.items():
        status, _, signature = given.partition(":")
        made.append(
            {
                "id": row_id.replace("_", "."),
                "promise": "a promise",
                "status": status,
                "reason": "",
                "signature": signature,
                "issues": [],
            }
        )
    return {
        "candidate": {"commit": commit, "wheel_sha256": ""},
        "journeys": {"commit": HEAD},
        "environment": {"python": "3.12", "platform": "linux", "tools": {}},
        "started": "s",
        "finished": "f",
        "rows": made,
    }


def judged(commit: str = HEAD, **rows: str) -> Judged:
    return Judged(commit, card(commit, **rows))


# --- whether a result can be trusted ------------------------------------------------


@pytest.mark.parametrize(
    ("code", "content", "why"),
    [
        (2, card(J04="pass"), "exit 2"),
        (3, card(J04="pass"), "exit 3"),
        (-9, card(J04="pass"), "exit -9"),
        (0, None, "cannot be read"),
        (0, "not json", "cannot be read"),
        (0, {"rows": []}, "cannot be read"),
        (0, card(commit=BASE, J04="pass"), "is for"),
        (0, card(J04="fail:x"), "says otherwise"),
        (0, card(J04="blocked:x"), "says otherwise"),
        (1, card(J04="pass"), "says otherwise"),
        (0, card(J04="not_run"), "no result"),
        (0, card(), "no result"),
    ],
)
def test_a_result_that_cannot_be_trusted_fails_both_kinds_of_job(
    code: int, content: object, why: str, tmp_path: Path
) -> None:
    path = tmp_path / "scorecard.json"
    if content is not None:
        path.write_text(content if isinstance(content, str) else json.dumps(content))
    broken = read(code, path, HEAD)
    assert broken.card is None and why in broken.fault
    good = judged(BASE, J04="pass")
    assert decide("release", broken) == (False, [f"On HEAD, {broken.fault}."])
    assert decide("pr", broken, good)[0] is False
    assert decide("pr", good, broken) == (False, [f"On the base, {broken.fault}."])


def test_a_result_that_agrees_with_its_exit_code_is_used(tmp_path: Path) -> None:
    path = tmp_path / "scorecard.json"
    for code, rows in ((0, {"J04": "pass", "J03": "not_run"}), (1, {"J04": "fail:x"})):
        path.write_text(json.dumps(card(**rows)))
        assert read(code, path, HEAD).card == card(**rows)


# --- the two rules ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("base", "head", "worse"),
    [
        ({"J04": "pass"}, {"J04": "pass"}, []),
        ({"J04": "pass"}, {"J04": "fail:x"}, ["J04"]),
        ({"J04": "pass"}, {"J04": "blocked:x"}, ["J04"]),
        ({"J04": "pass"}, {"J04": "not_run"}, ["J04"]),
        ({"J04": "pass"}, {"J05": "pass"}, ["J04"]),
        ({"J04": "fail:x"}, {"J04": "fail:x"}, []),
        ({"J04": "fail:x"}, {"J04": "fail:y"}, []),
        ({"J04": "fail:x"}, {"J04": "blocked:y"}, []),
        ({"J04": "blocked:x"}, {"J04": "fail:y"}, []),
        ({"J04": "fail:x"}, {"J04": "pass"}, []),
        ({"J04": "fail:x", "J05": "pass"}, {"J04": "pass", "J05": "fail:y"}, ["J05"]),
        (
            {"J12": "pass", "J12_1772": "pass"},
            {"J12": "pass", "J12_1772": "fail:x"},
            ["J12.1772"],
        ),
    ],
)
def test_a_pull_request_fails_only_for_a_row_that_got_worse(
    base: dict, head: dict, worse: list[str]
) -> None:
    before, now = judged(BASE, **base), judged(HEAD, **head)
    assert regressions(before, now) == worse
    passed, why = decide("pr", now, before)
    assert passed is not bool(worse)
    assert all(row_id in why[0] for row_id in worse)


def test_a_pull_request_names_the_rows_that_were_red_already() -> None:
    before = judged(BASE, J04="pass", J08="fail:x")
    passed, why = decide("pr", judged(J04="pass", J08="fail:x"), before)
    assert passed and "J08" in why[1] and "do not fail this job" in why[1]


@pytest.mark.parametrize("status", ["fail:x", "blocked:x"])
def test_a_release_fails_for_any_red_row_even_one_that_was_red_before(
    status: str,
) -> None:
    assert decide("release", judged(J04="pass", J03="not_run"))[0] is True
    passed, why = decide("release", judged(J04="pass", J08=status))
    assert not passed and "J08" in why[0]


def test_the_summary_shows_both_commits_and_a_failure_that_changed() -> None:
    base = judged(BASE, J04="pass", J08="fail:x", J10="fail:x", J03="not_run")
    head = judged(HEAD, J04="fail:z", J08="fail:x", J10="fail:y", J03="not_run")
    passed, why = decide("pr", head, base)
    text = ci_check.summary("pr", passed, why, head, base)
    assert (
        text.startswith("# Acceptance, pr: fails\n") and HEAD in text and BASE in text
    )
    assert "| J04 | pass | fail |  |" in text
    assert "| J08 | fail | fail | yes |" in text
    assert "| J10 | fail | fail | **no** |" in text
    assert "| J03 | not_run" not in text.partition("## HEAD")[0]
    broken = Judged(HEAD, None, "the gate could not run (exit 2)")
    passed, why = decide("pr", broken, base)
    assert "exit 2" in ci_check.summary("pr", passed, why, broken, base)


# --- the whole command ----------------------------------------------------------------


@pytest.fixture
def clone(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None]
) -> Callable[..., str]:
    """A JMo-like repository with its own `acceptance/`, whose rows read files
    in the candidate: a file named like a row makes it fail, and `broken-gate`
    makes the journeys themselves fail."""
    red = (
        "name = request.node.get_closest_marker('row').args[0]; "
        "source = run.build.source; "
        "row.problem('marked', 'red') if (source / name).exists() else None; "
        "assert not (source / 'broken-gate').exists()"
    )
    stub_journeys(J01=red, J04=red)
    shutil.copyfile(ACCEPTANCE / ".gitattributes", exported / ".gitattributes")
    (exported / "journeys-commit.txt").write_text("$Format:%H$\n")
    shutil.copytree(exported, fake_repo / "acceptance", dirs_exist_ok=True)
    git(fake_repo, "branch", "--move", "dev")

    def commit(*add: str, remove: tuple[str, ...] = ()) -> str:
        for name in add:
            (fake_repo / name).write_text("here\n")
        for name in remove:
            (fake_repo / name).unlink()
        git(fake_repo, "add", "--all")
        git(fake_repo, "commit", "--quiet", "--allow-empty", "--message", "more")
        return git(fake_repo, "rev-parse", "HEAD")

    return commit


def check(
    repo: Path, out: Path, *args: str, step: Path | None = None
) -> subprocess.CompletedProcess[str]:
    env = os.environ | ({"GITHUB_STEP_SUMMARY": str(step)} if step else {})
    return subprocess.run(
        [sys.executable, "acceptance/ci_check.py", *args, "--out", str(out)]
        + ["--rows", "J01,J04", "--runner", ""],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )


def test_a_pull_request_is_compared_with_where_it_left_the_base(
    clone: Callable[..., str], fake_repo: Path, tmp_path: Path
) -> None:
    """J04 is red where the branch began, and fixed on dev since. J01 passes in
    both. So the branch fails only if it breaks J01."""
    start = clone("J04")
    git(fake_repo, "switch", "--quiet", "--create", "feature")
    head = clone("a-change")
    git(fake_repo, "switch", "--quiet", "dev")
    tip = clone(remove=("J04",))
    git(fake_repo, "switch", "--quiet", "feature")

    step = tmp_path / "step.md"
    out = tmp_path / "one"
    done = check(fake_repo, out, "pr", "--base", tip, step=step)
    assert done.returncode == 0, done.stdout + done.stderr
    kept = out / "artifact"
    card = json.loads((kept / "base" / "scorecard.json").read_text())
    assert card["candidate"]["commit"] == start
    card = json.loads((kept / "head" / "scorecard.json").read_text())
    assert card["candidate"]["commit"] == card["journeys"]["commit"] == head
    for name in ("base", "head"):
        for part in ("gate.log", "scorecard.md", "evidence/J04/problems.json"):
            assert (kept / name / part).is_file()
    assert step.read_text() == (kept / "summary.md").read_text()
    assert "Acceptance, pr: passes" in step.read_text()

    clone("J01")
    done = check(fake_repo, tmp_path / "two", "pr", "--base", tip)
    assert done.returncode == 1 and "J01 (pass before, fail now)" in done.stdout


def test_a_release_and_a_gate_that_cannot_run(
    clone: Callable[..., str], fake_repo: Path, tmp_path: Path
) -> None:
    good = clone()
    assert check(fake_repo, tmp_path / "good", "release").returncode == 0
    clone("J04")
    done = check(fake_repo, tmp_path / "red", "release")
    assert done.returncode == 1 and "Red: J04" in done.stdout

    broken = clone("broken-gate", remove=("J04",))
    for name, args in (("release", ()), ("pr", ("--base", good))):
        out = tmp_path / f"broken-{name}"
        done = check(fake_repo, out, name, *args)
        assert done.returncode == 1, done.stdout + done.stderr
        assert "On HEAD, the gate could not run (exit 2)." in done.stdout
        assert "could not run" in (out / "artifact" / "summary.md").read_text()
        assert (out / "artifact" / "head" / "gate.log").is_file()
        assert not (out / "artifact" / "head" / "scorecard.json").exists()
    git(fake_repo, "switch", "--quiet", "--detach", good)
    git(fake_repo, "merge", "--quiet", "--no-ff", "--message", "m", broken)
    clone(remove=("broken-gate",))
    done = check(fake_repo, tmp_path / "broken-base", "pr", "--base", broken)
    assert done.returncode == 1
    assert "On the base, the gate could not run (exit 2)." in done.stdout


def test_the_gate_is_exported_with_its_own_line_endings(
    clone: Callable[..., str], fake_repo: Path, tmp_path: Path
) -> None:
    """Git for Windows usually has this setting, and `git archive` obeys it."""
    clone()
    git(fake_repo, "config", "core.autocrlf", "true")
    # The control: the setting does change an export. In bytes, because text
    # would turn each CRLF back into LF.
    archive = ["git", "-C", str(fake_repo), "archive", "HEAD", "acceptance/gate"]
    done = subprocess.run(archive, check=True, capture_output=True, timeout=60)
    assert b"#!/bin/sh\r\n" in done.stdout
    out = tmp_path / "out"
    done = check(fake_repo, out, "release")
    assert done.returncode == 0, done.stdout + done.stderr
    exported = out / "journeys" / "acceptance"
    for name in ("gate", "launch.sh", "schemas/sarif-2.1.0.json"):
        assert (exported / name).read_bytes() == (ACCEPTANCE / name).read_bytes()


def test_output_that_a_windows_code_page_cannot_hold_does_not_stop_it(
    clone: Callable[..., str], fake_repo: Path, tmp_path: Path
) -> None:
    """Without UTF-8, printing this would crash the gate and then this script.
    cp1252 is what Python uses on Windows when its output is not a console."""
    journey = fake_repo / "acceptance" / "journeys" / "test_stub.py"
    text = journey.read_text(encoding="utf-8")
    assert "'red'" in text
    journey.write_text(text.replace("'red'", "'red \u2717'"), encoding="utf-8")
    clone("J04")
    done = subprocess.run(
        [sys.executable, "-X", "utf8=0", "acceptance/ci_check.py", "release"]
        + ["--out", str(tmp_path / "out"), "--rows", "J04"],
        cwd=fake_repo,
        env=os.environ | {"PYTHONIOENCODING": "cp1252"},
        capture_output=True,
        timeout=300,
    )
    assert done.returncode == 1, done.stderr.decode("utf-8", "replace")
    assert "red \u2717" in done.stdout.decode("utf-8")


def test_every_python_of_the_gate_itself_prints_utf8() -> None:
    launch = (ACCEPTANCE / "launch.sh").read_text(encoding="utf-8")
    assert 'python -I -B -X utf8 "$here/launch.py"' in launch
    gate = (ACCEPTANCE / "jmo_gate" / "gate.py").read_text(encoding="utf-8")
    assert '[sys.executable, "-I", "-B", "-X", "utf8"]' in gate


def test_what_cannot_be_checked_is_2(
    clone: Callable[..., str], fake_repo: Path, tmp_path: Path
) -> None:
    clone()
    full = tmp_path / "full"
    full.mkdir()
    (full / "mine.txt").write_text("somebody's work")
    for out, args in (
        (full, ("release",)),
        (tmp_path / "a", ("pr",)),
        (tmp_path / "b", ("release", "--base", "HEAD")),
        (tmp_path / "c", ("pr", "--base", "no-such-commit")),
        (tmp_path / "d", ("nothing",)),
    ):
        done = check(fake_repo, out, *args)
        assert done.returncode == 2, (args, done.stdout, done.stderr)
    assert [p.name for p in full.iterdir()] == ["mine.txt"]
    # A branch from before the gate has no journeys to run.
    git(fake_repo, "rm", "-r", "--quiet", "--cached", "acceptance")
    git(fake_repo, "commit", "--quiet", "--message", "no gate")
    done = check(fake_repo, tmp_path / "e", "release")
    assert done.returncode == 2 and "acceptance" in done.stderr
