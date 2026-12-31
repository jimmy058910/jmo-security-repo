"""The contract with the caller, through the real `./gate`."""

from __future__ import annotations

import json
import shutil
import subprocess
import tarfile
from collections.abc import Callable
from pathlib import Path

import pytest
from conftest import ACCEPTANCE, JOURNEYS_COMMIT, git
from jmo_gate.policies import stand_in

ROWS = [
    "J01",
    "J01.1147",
    "J02",
    "J02.1587",
    "J02.1863",
    "J03",
    "J03.1696",
    "J04",
    "J05",
    "J06",
    "J07",
    "J08",
    "J09",
    "J09.1730",
    "J10",
    "J10.notice",
    "J11",
    "J11.1792",
    "J12",
    "J12.1772",
    "J12.1773",
    "J12.1774",
    "J12.1778",
    "J12.1779",
    "J12.1799",
    "J12.1803",
    "J12.1776",
    "J12.1791",
    "J12.1804",
    "J13",
    "J13.1341",
    "J14",
    "J15.1697",
    "J15.1698",
    "J15.1760",
    "J15.1775",
    "J16.1050",
    "J16.1638",
    "J16.1790",
    "J16.1795",
    "J16.1920",
    "J16.1921",
    "J16.1922",
    "J16.1810",
    "J16.b",
    "J16.c",
    "J16.d",
    "J17",
    "J18",
]
RUNNER = ("J03", "J03.1696", "J13", "J13.1341", "J14", "J15.1697")
LOCAL = [row_id for row_id in ROWS if row_id not in RUNNER]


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


def test_every_row_passing_is_0_and_the_scorecard_lists_every_row(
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


@pytest.fixture
def downloaders(tmp_path: Path) -> Path:
    """A folder with a `curl` and a `wget` of the test's own, which only fail. J02.1587 and
    J02.1863 need one of the two before they ask the host anything, and it can have none."""
    folder = tmp_path / "downloaders"
    for name in ("curl", "wget"):
        stand_in(folder / name, "exit 1")
    return folder


def test_a_host_that_refuses_a_question_of_a_row_still_gets_a_scorecard(
    exported: Path,
    fake_repo: Path,
    stub_journeys: Callable[..., None],
    downloaders: Path,
    tmp_path: Path,
) -> None:
    """With the real journeys of the two rows that ask the kernel what still runs. Before
    they start JMo, the host says EPERM to that. The gate looks for the host's programs in
    HOST_FOLDERS, and not on the PATH."""
    rows, name = ("J02.1587", "J02.1863"), "test_j02_shellcheck.py"
    stub_journeys()
    stubs = exported / "journeys" / "test_stub.py"
    parts = stubs.read_text().split("@pytest.mark.row(")
    kept = [it for it in parts if not it.startswith(tuple(f"{row!r}" for row in rows))]
    assert len(kept) == len(parts) - 2
    stubs.write_text("@pytest.mark.row(".join(kept))
    (exported / "journeys" / "test_real.py").write_text(
        (ACCEPTANCE / "journeys" / name).read_text()
        + "\n\ndef refuses(*_):\n    raise PermissionError(errno.EPERM, 'refused')\n"
        "\n\nos.waitid = refuses\n"
        "from jmo_gate import product  # noqa: E402\n"
        f"product.HOST_FOLDERS = ({str(downloaders)!r}, *product.HOST_FOLDERS)\n"
    )
    pins = '{"binary_tools": {"shellcheck": {"version": "0.11.0"}}}\n'
    (fake_repo / "versions.yaml").write_text(pins)
    git(fake_repo, "add", "--all")
    git(fake_repo, "commit", "--quiet", "--message", "pins")
    out = tmp_path / "out"
    args = ("--repo", fake_repo, "--commit", "HEAD", "--out", out)
    done = run_gate(exported, *args, "--rows", ",".join(rows))
    assert done.returncode == 1, done.stderr
    found = {row["id"]: row for row in scorecard(out)["rows"]}
    for row in rows:
        assert found[row]["signature"].startswith(f"{row}:blocked:left-running:")
        assert "(EPERM)" in found[row]["reason"]


def test_a_runner_row_runs_only_on_a_host_that_says_it_is_one(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    """Each row below would fail if it ran, so a pass means it did not."""
    fails = "row.problem('it-ran', 'it ran')"
    stub_journeys(J03=fails, J13=fails, J14=fails)
    out = tmp_path / "out"
    args = ("--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert run_gate(exported, *args).returncode == 0
    assert {statuses(out)[row_id] for row_id in ("J03", "J13", "J14")} == {"not_run"}

    refused = run_gate(exported, *args, "--rows", "J03")
    assert refused.returncode == 2 and "--runner linux" in refused.stderr
    assert (
        run_gate(exported, *args, "--rows", "J03", "--runner", "docker").returncode == 2
    )
    assert not (out / "scorecard.json").exists()

    run = run_gate(exported, *args, "--rows", "J03,J13", "--runner", "linux")
    assert run.returncode == 1, run.stderr
    ran = [r for r, status in statuses(out).items() if status != "not_run"]
    assert ran == ["J03"]
    reasons = {row["id"]: row["reason"] for row in scorecard(out)["rows"]}
    assert "docker" in reasons["J13"] and reasons["J04"] == "left out by --rows"

    run = run_gate(exported, *args, "--runner", "docker,windows")
    assert run.returncode == 1, run.stderr
    red = {r for r, status in statuses(out).items() if status == "fail"}
    assert red == {"J13", "J14"} and statuses(out)["J03"] == "not_run"


def test_a_dotted_id_is_a_row_of_its_own(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    """The caller closes a row's `issues` when it passes, so J12 must not hold
    its sub-rows' issues, and choosing one must not choose the others."""
    stub_journeys(**{"J12.1774": "row.problem('absent-exit', 'it exited 0')"})
    out = tmp_path / "out"
    args = ("--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert run_gate(exported, *args, "--rows", "J12").returncode == 0
    ran = [r for r, status in statuses(out).items() if status != "not_run"]
    assert ran == ["J12"]
    assert run_gate(exported, *args, "--rows", "J12.1774").returncode == 1
    rows = {row["id"]: row for row in scorecard(out)["rows"]}
    assert rows["J12"]["status"] == "not_run" and rows["J12"]["issues"] == []
    red = rows["J12.1774"]
    assert red["status"] == "fail" and red["issues"] == [1774]
    assert red["signature"].startswith("J12.1774:fail:absent-exit:")
    assert red["evidence"] == "evidence/J12.1774/" and (out / red["evidence"]).is_dir()
    assert all(rows[f"J12.{n}"]["issues"] == [n] for n in (1772, 1799, 1803))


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


def test_an_error_at_a_step_that_reads_jmos_output_is_1(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    """Whatever kind it is, in J02.1587 and J02.1863, whose guard this is."""
    path = str(ACCEPTANCE / "journeys" / "test_j02_shellcheck.py")
    guard = f"__import__('runpy').run_path({path!r})['guard'](row, 'the step')"
    errors = ["RecursionError()", "OverflowError()", "ValueError()", "TypeError()"]
    errors += ["KeyError('x')", "UnicodeError()", "OSError()"]
    rows = dict(zip(LOCAL, errors, strict=False))
    stub_journeys(**{row: f"with {guard}: raise {it}" for row, it in rows.items()})
    out = tmp_path / "out"
    done = run_gate(exported, "--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert done.returncode == 1, done.stderr
    found = {row["id"]: row for row in scorecard(out)["rows"]}
    for row, error in rows.items():
        assert found[row]["signature"].startswith(f"{row}:fail:unreadable-output:")
        kind = error.partition("(")[0]
        assert found[row]["reason"].startswith("the step is") and kind in done.stdout
        problems = json.loads(
            (out / found[row]["evidence"] / "problems.json").read_text()
        )
        assert [it["detail"] for it in problems] == [
            {"what": "the step", "error": kind}
        ]


def test_a_missing_input_does_not_hide_a_difference_already_found(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    stub_journeys(
        J07="row.problem('vulnerable-exit', 'it exited 0'); "
        "raise Blocked('no-higher-threshold', 'no threshold is above them')"
    )
    out = tmp_path / "out"
    args = ("--repo", fake_repo, "--commit", "HEAD", "--out", out, "--rows", "J07")
    assert run_gate(exported, *args).returncode == 1
    assert statuses(out)["J07"] == "fail"


@pytest.mark.parametrize("bare", [False, True])
def test_the_build_gets_the_committed_files_whatever_the_repository_says(
    bare: bool,
    exported: Path,
    fake_repo: Path,
    stub_journeys: Callable[..., None],
    tmp_path: Path,
) -> None:
    """A replace ref, an `export-ignore` line and a filter each change what
    `git archive` exports, and leave the commit's id alone."""
    (fake_repo / "kept.txt").write_text("committed\n")
    git(fake_repo, "add", "--all")
    git(fake_repo, "commit", "--quiet", "--message", "more")
    committed = git(fake_repo, "rev-parse", "HEAD")
    repo, git_dir = fake_repo, fake_repo / ".git"
    if bare:
        repo = git_dir = tmp_path / "bare.git"
        git(tmp_path, "clone", "--quiet", "--bare", str(fake_repo), str(repo))

    other = tmp_path / "other.py"
    other.write_text("raise SystemExit('swapped in by a replace ref')\n")
    blob = git(repo, "rev-parse", "HEAD:fake_jmo.py")
    git(repo, "replace", blob, git(repo, "hash-object", "-w", str(other)))
    # The commit too: both its files and its time would be another commit's.
    first = git(repo, "rev-parse", "HEAD~1")
    git(repo, "replace", committed, first)
    (git_dir / "info").mkdir(exist_ok=True)
    (git_dir / "info" / "attributes").write_text(
        "kept.txt export-ignore\npyproject.toml filter=swap\n"
    )
    git(repo, "config", "filter.swap.smudge", "sed s/9.9.9/6.6.6/")
    # The control: `git archive` is fooled by this repository.
    archived = tmp_path / "archived.tar"
    git(repo, "archive", f"--output={archived}", committed)
    with tarfile.open(archived) as tar:
        assert "kept.txt" not in tar.getnames()
        swapped = tar.extractfile("pyproject.toml")
        assert swapped is not None and b"6.6.6" in swapped.read()

    stub_journeys(
        J01="import subprocess; source = run.build.source; "
        "assert (source / 'kept.txt').read_text() == 'committed\\n'; "
        "assert 'swapped' not in (source / 'fake_jmo.py').read_text(); "
        "assert '9.9.9' in run.build.committed['pyproject.toml']; "
        "assert run.build.problem is None"
    )
    out = tmp_path / "out"
    args = ("--repo", repo, "--commit", committed, "--out", out, "--rows", "J01")
    done = run_gate(exported, *args)
    assert done.returncode == 0, done.stdout + done.stderr
    assert scorecard(out)["candidate"]["commit"] == committed


def test_the_candidate_cannot_change_what_the_gate_expects(
    exported: Path, fake_repo: Path, stub_journeys: Callable[..., None], tmp_path: Path
) -> None:
    """Its `setup.py` runs in J01, before the other rows ask for their inputs.
    It rewrites the gate's inputs, and its own files that J01 and J02 read."""
    (fake_repo / "versions.yaml").write_text("binary_tools: {}\n")
    (fake_repo / "setup.py").write_text(
        "import pathlib, setuptools\n"
        f"gate = pathlib.Path({str(exported)!r})\n"
        "for name in ('exceptions.toml', 'answer_keys.json', 'rows.toml'):\n"
        "    (gate / name).write_text('rewritten by setup.py')\n"
        f"pathlib.Path({str(tmp_path / 'ran')!r}).write_text('yes')\n"
        "for name in ('versions.yaml',):\n"
        "    if pathlib.Path(name).exists():\n"
        "        pathlib.Path(name).write_text('rewritten by setup.py')\n"
        "setuptools.setup()\n"
    )
    git(fake_repo, "add", "--all")
    git(fake_repo, "commit", "--quiet", "--message", "a setup.py that rewrites")
    stub_journeys(
        J01="assert run.build.problem is None, run.build.problem",
        J02="assert run.build.committed['versions.yaml'] == 'binary_tools: {}\\n'",
        J05="listed = request.getfixturevalue('exceptions'); "
        "assert [e['file'] for e in listed] == ['src/lib/server.ts']",
        J06="assert len(run.inputs.pins['zizmor']['files']) == 105",
    )
    out = tmp_path / "out"
    done = run_gate(exported, "--repo", fake_repo, "--commit", "HEAD", "--out", out)
    assert (tmp_path / "ran").exists()
    assert (exported / "exceptions.toml").read_text() == "rewritten by setup.py"
    assert done.returncode == 0, done.stdout + done.stderr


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
        "assert 'working tree' not in (run.build.source / 'fake_jmo.py').read_text()"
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
        ("--repo", "REPO", "--commit", "HEAD", "--out", "OUT", "--runner", "mars"),
        ("--repo", "REPO", "--commit", "HEAD", "--out", "OUT", "--runner", ""),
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
