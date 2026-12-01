"""The contract with the caller, through the real `./gate`."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
from conftest import JOURNEYS_COMMIT, git

ROWS = [f"J{n:02d}" for n in range(1, 15)]
LOCAL = ["J01", "J02", "J04", "J05", "J06", "J07", "J08"]


def run_gate(gate: Path, *args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["./gate", *map(str, args)],
        cwd=gate,
        capture_output=True,
        text=True,
        timeout=300,
    )


def scorecard(out: Path) -> dict:
    return json.loads((out / "scorecard.json").read_text(encoding="utf-8"))


def statuses(out: Path) -> dict[str, str]:
    return {row["id"]: row["status"] for row in scorecard(out)["rows"]}


# --- 0 and 1: the gate ran ----------------------------------------------------


def test_every_row_passing_is_0_and_the_scorecard_lists_fourteen(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    stub_journeys()
    out = tmp_path / "out"
    done = run_gate(exported, "--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert done.returncode == 0, done.stderr
    card = scorecard(out)
    assert [row["id"] for row in card["rows"]] == ROWS
    assert {r for r, status in statuses(out).items() if status == "pass"} == set(LOCAL)
    assert card["candidate"]["commit"] == git(fake_repo, "rev-parse", "HEAD")
    assert len(card["candidate"]["wheel_sha256"]) == 64
    assert card["journeys"]["commit"] == JOURNEYS_COMMIT
    # Every row has its evidence folder, and nothing else is left in --out.
    assert all((out / row["evidence"]).is_dir() for row in card["rows"])
    assert sorted(p.name for p in out.iterdir()) == ["evidence", "scorecard.json"]


def test_rows_left_out_are_not_run_and_say_why(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    stub_journeys()
    out = tmp_path / "out"
    args = ("--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert run_gate(exported, *args, "--rows", "J07,J04").returncode == 0
    rows = {row["id"]: row for row in scorecard(out)["rows"]}
    ran = [row_id for row_id in ROWS if rows[row_id]["status"] != "not_run"]
    assert ran == ["J04", "J07"]
    assert rows["J01"]["reason"] == "left out by --rows"
    for row_id in ("J03", "J13", "J14"):
        assert "GitHub runner" in rows[row_id]["reason"]
    for row_id in ("J09", "J10", "J11", "J12"):
        assert "not written yet" in rows[row_id]["reason"]


def test_a_failing_row_and_a_blocked_row_are_1_and_stay_apart(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    stub_journeys(
        J04="row.problem('missing-site', 'one is\\nmissing', detail=[1])",
        J06="raise Blocked('scanner-missing', 'zizmor is not installed')",
    )
    out = tmp_path / "out"
    done = run_gate(exported, "--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert done.returncode == 1, done.stderr
    rows = {row["id"]: row for row in scorecard(out)["rows"]}
    assert rows["J04"]["status"] == "fail"
    assert rows["J04"]["reason"] == "one is missing"  # one line
    assert rows["J04"]["signature"].startswith("J04:fail:missing-site:")
    assert rows["J06"]["status"] == "blocked"
    assert rows["J06"]["signature"].startswith("J06:blocked:scanner-missing:")


def test_a_wheel_that_does_not_build_fails_j01_and_blocks_the_rest(
    exported: Path, fake_repo: Path, tmp_path: Path
) -> None:
    (fake_repo / "setup.py").write_text("raise SystemExit('the build is broken')\n")
    git(fake_repo, "add", "--all")
    git(fake_repo, "commit", "--quiet", "--message", "broken")
    outs = [tmp_path / "one", tmp_path / "two"]
    for out in outs:
        done = run_gate(exported, "--repo", fake_repo, "--commit", "HEAD", "--out", out)
        assert done.returncode == 1, done.stderr
    blocked = dict.fromkeys(LOCAL, "blocked") | {"J01": "fail"}
    assert {r: s for r, s in statuses(outs[0]).items() if s != "not_run"} == blocked
    card = scorecard(outs[0])
    assert card["candidate"]["wheel_sha256"] == ""
    assert "the build is broken" in card["rows"][0]["reason"]
    # The same failure in another folder, at another time, has one signature.
    assert [r["signature"] for r in card["rows"]] == [
        r["signature"] for r in scorecard(outs[1])["rows"]
    ]


def test_the_working_tree_and_its_acceptance_folder_are_never_read(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    (fake_repo / "acceptance" / "setup.cfg").write_text("committed\n")
    git(fake_repo, "add", "--all")
    git(fake_repo, "commit", "--quiet", "--message", "with acceptance")
    (fake_repo / "fake_jmo.py").write_text("raise SystemExit('the working tree')\n")
    (fake_repo / "setup.py").write_text("raise SystemExit('the working tree')\n")
    stub_journeys(
        J01="assert not (run.build.source / 'acceptance').exists(); "
        "assert 'working tree' not in run.build.read('fake_jmo.py')"
    )
    out = tmp_path / "out"
    # From a folder inside the repository, where a plain `git archive` would
    # export that folder alone.
    inside = fake_repo / "acceptance"
    done = run_gate(exported, "--repo", inside, "--commit", "HEAD", "--out", out)
    assert done.returncode == 0, done.stdout + done.stderr


def test_an_out_folder_in_a_checkout_keeps_the_journeys_out_of_it(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    stub_journeys(
        J01="import os, pathlib; here = pathlib.Path(os.getcwd()); "
        "assert not any((p / '.git').exists() for p in (here, *here.parents, "
        "run.work, *run.work.parents))"
    )
    out = fake_repo / "out"
    done = run_gate(exported, "--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert done.returncode == 0, done.stdout + done.stderr


def test_a_venv_where_the_gate_is_called_is_not_used(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    """uv adds the packages of a .venv it finds where it is called. In a JMo
    clone that is the checkout itself, so its `scripts` could be imported."""
    stub_journeys()
    where = tmp_path / "clone"
    command = ["uv", "venv", "--quiet", "--no-config", "--python", "3.12"]
    subprocess.run([*command, str(where / ".venv")], check=True, timeout=120)
    (site,) = (where / ".venv" / "lib").glob("python*/site-packages")
    (site / "scripts").mkdir()
    (site / "scripts" / "__init__.py").write_text("")
    done = subprocess.run(
        [str(exported / "gate"), "--repo", str(fake_repo), "--commit", "HEAD"]
        + ["--out", "out"],
        cwd=where,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stdout + done.stderr


# --- 2: the gate could not run, and leaves no scorecard -------------------------


@pytest.mark.parametrize(
    "args",
    [
        (),
        ("--repo", "REPO", "--commit", "HEAD"),
        ("--repo", "REPO", "--commit", "HEAD", "--out", "OUT", "--bogus"),
        ("--repo", "REPO", "--com", "HEAD", "--out", "OUT"),
        ("--repo", "/nowhere", "--commit", "HEAD", "--out", "OUT"),
        ("--repo", "REPO", "--commit", "no-such-commit", "--out", "OUT"),
        ("--repo", "REPO", "--commit", "--output=x", "--out", "OUT"),
        ("--repo", "REPO", "--commit", "HEAD", "--out", "OUT", "--rows", "J99"),
        ("--repo", "REPO", "--commit", "HEAD", "--out", "OUT", "--rows", ""),
        ("--repo", "REPO", "--commit", "HEAD", "--out", "OUT", "--rows", "J03"),
        ("--repo", "REPO", "--commit", "HEAD", "--out", "REPO/fake_jmo.py"),
    ],
)
def test_bad_arguments_are_2(
    args: tuple[str, ...], exported: Path, fake_repo: Path, tmp_path: Path
) -> None:
    names = {"REPO": str(fake_repo), "OUT": str(tmp_path / "out")}
    given = [a.replace("REPO", names["REPO"]) if "REPO" in a else a for a in args]
    given = [names["OUT"] if a == "OUT" else a for a in given]
    assert run_gate(exported, *given).returncode == 2
    assert not (tmp_path / "out" / "scorecard.json").exists()


@pytest.mark.parametrize("name", ["report.md", "research", "J1", "J04-notes"])
def test_an_evidence_folder_that_is_not_the_gates_is_left_alone(
    name: str, exported: Path, fake_repo: Path, tmp_path: Path
) -> None:
    out = tmp_path / "out"
    (out / "evidence" / "J01").mkdir(parents=True)
    mine = out / "evidence" / name
    mine.write_text("work") if name.endswith(".md") else mine.mkdir()
    done = run_gate(exported, "--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert done.returncode == 2
    assert "left alone" in done.stderr
    assert mine.exists() and (out / "evidence" / "J01").is_dir()


def test_a_second_run_replaces_the_first_ones_evidence(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    stub_journeys()
    out = tmp_path / "out"
    args = ("--repo", fake_repo, "--commit", "HEAD", "--out", out, "--rows", "J01")
    assert run_gate(exported, *args).returncode == 0
    (out / "evidence" / "J01" / "old.txt").write_text("from the first run")
    assert run_gate(exported, *args).returncode == 0
    assert not (out / "evidence" / "J01" / "old.txt").exists()


def test_a_tree_that_cannot_be_unpacked_fails_j01_and_is_not_a_gate_fault(
    exported: Path, fake_repo: Path, tmp_path: Path
) -> None:
    (fake_repo / "link").symlink_to("/etc/passwd")
    git(fake_repo, "add", "--all")
    git(fake_repo, "commit", "--quiet", "--message", "a link that leaves the tree")
    out = tmp_path / "out"
    done = run_gate(exported, "--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert done.returncode == 1, done.stderr
    assert statuses(out)["J01"] == "fail"
    assert statuses(out)["J04"] == "blocked"


def test_a_fault_removes_an_earlier_runs_scorecard(
    exported: Path, fake_repo: Path, tmp_path: Path
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "scorecard.json").write_text("{}")
    done = run_gate(exported, "--repo", fake_repo, "--commit", "nope", "--out", out)
    assert done.returncode == 2
    assert not (out / "scorecard.json").exists()


@pytest.mark.parametrize(
    "body",
    [
        "pytest.skip('not today')",
        "pytest.xfail('known')",
        "raise KeyError('a bug in the journey')",
        "assert False",
        "raise SystemExit(0)",
        "pytest.exit('stop', returncode=0)",
    ],
)
def test_a_journey_that_gives_no_verdict_is_2(
    body: str,
    exported: Path,
    fake_repo: Path,
    stub_journeys: Callable[..., None],
    tmp_path: Path,
) -> None:
    stub_journeys(J05=body)
    out = tmp_path / "out"
    done = run_gate(exported, "--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert done.returncode == 2, done.stdout
    assert not (out / "scorecard.json").exists()


@pytest.mark.parametrize(
    "missing",
    [
        "journeys/test_j05_clean_project.py",
        "journeys",
        "rows.toml",
        "jmo_gate",
        "launch.sh",
        "journeys-commit.txt",
        "requirements.txt",
    ],
)
def test_a_missing_part_is_2_even_when_no_row_needs_it(
    missing: str, exported: Path, fake_repo: Path, tmp_path: Path
) -> None:
    target = exported / missing
    shutil.rmtree(target) if target.is_dir() else target.unlink()
    args = ("--repo", fake_repo, "--commit", "HEAD", "--out", tmp_path / "out")
    done = run_gate(exported, *args, "--rows", "J01")
    assert done.returncode == 2, done.stdout
    assert not (tmp_path / "out" / "scorecard.json").exists()


def test_journeys_that_cannot_say_their_commit_are_2(
    exported: Path, fake_repo: Path, tmp_path: Path
) -> None:
    (exported / "journeys-commit.txt").write_text("$Format:%H$\n")
    out = tmp_path / "out"
    done = run_gate(exported, "--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert done.returncode == 2
    assert "which commit" in done.stderr
