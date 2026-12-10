"""The parts behind J12.1776, J16 and J17 whose mistakes would not show as a wrong
exit code: what counts as a documented command, a harness that must run none of
them, and a clean-up that must outlive the gate."""

from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from conftest import ACCEPTANCE, git
from jmo_gate import cluster, documented, janitor, process
from jmo_gate.guides import Found, Unreadable, guides, read_text, simple_commands
from jmo_gate.process import Command
from jmo_gate.product import Build, shipped_opa
from jmo_gate.record import Blocked, RowRecord, normalise


def journey(name: str) -> ModuleType:
    """A journey's module, for the functions in it."""
    path = ACCEPTANCE / "journeys" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"journey_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- J16: the commands in a guide --------------------------------------------


@pytest.mark.parametrize(
    ("block", "expected"),
    [
        ("jmo scan --repo . # a comment", ["scan --repo ."]),
        ("$ jmo scan --repo 'my app'", ["scan --repo my app"]),
        ("jmo scan \\\n  --repo . \\\n  --threads 4", ["scan --repo . --threads 4"]),
        ("jmo ci --repo . || jmo report r > out.txt", ["ci --repo .", "report r"]),
        ("KEY=1 sudo jmo tools install", ["tools install"]),
        ("ID=$(jmo history list --json | head -1)", ["history list --json"]),
        ("- run: jmo ci --repo .", ["ci --repo ."]),
        ('- run: "jmo ci --repo ."', ["ci --repo ."]),
        ("bash -c 'cd app && jmo scan --repo .'", ["scan --repo ."]),
        ("sh '''\n  jmo ci \\\n    --repo .\n'''", ["ci --repo ."]),
        ("- Verify: jmo verify a b", ["verify a b"]),
        ("jmo history show <scan-id>", ["history show <scan-id>"]),
        ("jmo ci --sha ${{ github.sha }}", ["ci --sha VALUE"]),
        ('jmo scan "$@"', ["scan"]),
        ("jmo scan ... --strict-schema", ["scan --strict-schema"]),
        (
            "docker run --rm -v $PWD:/scan ghcr.io/x/jmo-security:1.0 \\\n  scan --repo /scan",
            ["scan --repo /scan"],
        ),
        # As a shell reads it: `\ ` is an argument, and the line ends there.
        ("jmo scan --repo . \\   # why\n  --threads 4", ["scan --repo .  "]),
        # None of these is a command that a reader can copy.
        ("jmo history list [OPTIONS]", []),
        ("Run 'jmo tools update' to update", []),
        ("# jmo report makes this", []),
        ("docker run --entrypoint sh ghcr.io/x/jmo-security:1.0 -c ls", []),
        ("docker pull ghcr.io/x/jmo-security:1.0", []),
        ("my-jmo scan --repo .", []),
    ],
)
def test_what_is_a_command_in_a_guide(block: str, expected: list[str]) -> None:
    text = f"jmo prose is not read\n\n```bash\n{block}\n```\n\njmo nor here\n"
    found, _ = read_text("GUIDE.md", text)
    assert [" ".join(one.argv) for one in found] == expected


def test_each_command_has_its_own_line_and_what_docker_mounts() -> None:
    text = (
        "# Guide\n\n````text\n```\njmo scan --repo a\n```\n````\n"
        'sh """\n```bash\nsh """\n    echo one\n    jmo scan --repo b\n'
        '    jmo report r\n"""\n'
        "docker run -v ~/.jmo:/root/.jmo -v .:/scan jmo-security:latest ci\n```\n"
    )
    found, _ = read_text("GUIDE.md", text)
    places = {" ".join(one.argv): (one.line, one.mounts) for one in found}
    assert places == {
        "scan --repo a": (5, ()),
        "scan --repo b": (12, ()),
        "report r": (13, ()),
        "ci": (15, ("~/.jmo:/root/.jmo", ".:/scan")),
    }


def test_what_is_not_read_as_a_command_is_listed() -> None:
    text = (
        "```\nRun 'jmo tools update' now\njmo trends show [SCAN_ID]\nit's jmo scan\n```"
    )
    found, mentions = read_text("G.md", text)
    assert not found
    assert [one.split(":")[1] for one in mentions] == ["2", "3", "4"]
    for text in ("echo 'open", 'echo "open', "echo $(open"):
        with pytest.raises(Unreadable):
            list(simple_commands(text))


def test_plans_and_internal_documents_are_not_guides(tmp_path: Path) -> None:
    names = ["README.md", "docs/a/B.md", "docs/RELEASE.md", "docs/superpowers/p.md"]
    for name in [*names, "docs/internal/i.md", "CONTRIBUTING.md"]:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("text")
    assert guides(tmp_path) == ["README.md", "docs/a/B.md"]


def test_each_issue_has_a_row_of_its_own() -> None:
    """The last group takes what no other one does, and each group is one row."""
    from jmo_gate.scorecard import load_rows

    rows = {row.id: row for row in load_rows()}
    assert documented.COVERS[-1][0] == "1810"
    for issue in documented.ISSUES:
        assert rows[f"J16.{issue}"].issues == (int(issue),)
    assert "J16.a" not in rows
    assert set(documented.KIND_ISSUE.values()) <= set(documented.ISSUES)


def test_the_rows_are_judged_only_when_every_command_was() -> None:
    good = [*documented.CANARIES.values(), "accepted", "rejected"]
    assert documented.all_judged(good, len(good))
    assert not documented.all_judged(good[:-1], len(good))
    # It stops at the first that it cannot judge, which can be the last of all.
    assert not documented.all_judged([*good[:-1], "unparsed"], len(good))
    for n in range(len(documented.CANARIES)):
        other = "accepted" if good[n] == "rejected" else "rejected"
        assert not documented.all_judged([*good[:n], other, *good[n + 1 :]], len(good))


def test_an_option_counts_only_as_a_word_of_its_help() -> None:
    """An option that a command accepts and its --help hides is one added only to
    be accepted. `--results` is not in a help that has `--results-dir`."""
    help_text = "usage: jmo scan [--results-dir RESULTS_DIR] [-q]\n  --tools T ..."
    assert documented.in_help("--results-dir", help_text)
    assert documented.in_help("--tools", help_text)
    assert not documented.in_help("--results", help_text)
    assert not documented.in_help("--tool", help_text)
    argv = ("history", "prune", "--keep-scans=3", "-q", "path/--not-an-option")
    assert documented.subcommand(argv) == ("history", "prune")
    assert documented.options(argv) == ["--keep-scans", "-q"]


def red(file: str, argv: tuple[str, ...], kind: str):
    return documented.Red(Found(file, 1, argv), kind, "")


def test_an_abbreviation_or_a_mount_belongs_to_its_issue_wherever_it_is() -> None:
    other = "docs/USER_GUIDE.md"
    assert (
        documented.owner(red(other, ("scan", "--results", "r"), "abbreviated"))
        == "1050"
    )
    assert documented.owner(red(other, ("scan",), "root-mount")) == "1638"
    assert documented.owner(red(other, ("scan", "--nope"), "rejected")) == "1810"
    history = "docs/HISTORY_GUIDE.md"
    assert documented.owner(red(history, ("history", "x"), "rejected")) == "1795"


def test_a_command_belongs_to_its_issue_by_its_guide_and_first_word() -> None:
    """#1920, #1921 and #1922 were split from #1810 on 2026-12-09, each by a guide or
    a first word, never by an option that a fix would take out. Where two could take
    a command, the order of COVERS decides, and it is pinned here."""
    history, trends = "docs/HISTORY_GUIDE.md", "docs/TRENDS_GUIDE.md"
    ci_cd, wizard = "docs/examples/ci-cd-trends.md", "docs/examples/wizard-examples.md"
    expected = {
        (history, ("history", "list")): "1795",
        (history, ("scan", "--repo", ".", "--store-history")): "1920",
        (history, ("trends", "analyze")): "1920",
        (history, ("verify", "findings.json")): "1920",
        (history, ("scan", "--repo", ".", "--attest")): "1050",
        (trends, ("scan", "--repo", ".", "--attest")): "1050",
        (trends, ("scan", "--repo", ".", "--store-history")): "1921",
        (trends, ("verify", "findings.json")): "1921",
        ("README.md", ("trends", "analyze", "--last", "10")): "1921",
        (ci_cd, ("trends", "analyze")): "1638",
        (ci_cd, ("verify", "findings.json")): "1638",
        (wizard, ("trends", "analyze")): "1638",
        ("docs/USER_GUIDE.md", ("verify", "findings.json")): "1922",
        ("docs/FAQ.md", ("attest", "findings.json", "--sign")): "1922",
        ("docs/SLSA_GUIDE.md", ("scan", "--repo", ".", "--attest")): "1050",
        ("docs/USER_GUIDE.md", ("scan", "--repo", ".")): "1810",
    }
    owners = {
        (file, argv): documented.issue_of(Found(file, 1, argv))
        for file, argv in expected
    }
    assert owners == expected


def judged_with(counts: dict[str, list[int]], not_utf8: list[str] = ()) -> object:
    return documented.Judged(counts=counts, not_utf8=list(not_utf8))


def test_a_fix_that_takes_commands_out_of_reach_is_a_problem(tmp_path: Path) -> None:
    """Pinned: a guide with 10 commands, 4 of them wrong, and no summaries. Losing
    the 4 wrong ones is a fix; losing a fifth, the guide, or writing a command as
    a summary takes it out of reach."""
    pins = {
        "docs/A.md": {"commands": 10, "summaries": 0, "red": 4, "issues": ["1795"]},
        "docs/B.md": {"commands": 5, "summaries": 0, "red": 0, "issues": ["1810"]},
    }

    def keys(counts: dict[str, list[int]], not_utf8: list[str] = ()) -> set[str]:
        row = RowRecord("J16.1795", tmp_path, tmp_path)
        documented.reach(row, "1795", judged_with(counts, not_utf8), pins)
        return {problem.key for problem in row.problems}

    assert keys({"docs/A.md": [6, 0], "docs/B.md": [5, 0]}) == set()
    assert keys({"docs/A.md": [5, 0], "docs/B.md": [5, 0]}) == {"commands-gone"}
    assert keys({"docs/B.md": [5, 0]}) == {"guide-gone"}
    assert keys({"docs/A.md": [9, 1], "docs/B.md": [5, 0]}) == {"summaries-added"}
    # Another issue's guide is that issue's row's.
    assert keys({"docs/A.md": [10, 0]}) == set()
    assert keys({"docs/A.md": [10, 0]}, ["docs/A.md"]) == {"not-utf8"}


def test_too_few_commands_is_a_problem_of_each_row(tmp_path: Path) -> None:
    """An extractor that finds almost nothing would make every row green."""
    j16 = journey("test_j16_guides")
    few = [Found("README.md", n, ("scan", "--repo", ".")) for n in range(3)]
    run = SimpleNamespace(
        documented={"result": documented.Judged(found=few, accepted=few)},
        inputs=SimpleNamespace(guides={}),
    )
    row = RowRecord("J16.1810", tmp_path / "evidence", tmp_path)
    j16.judged_for(run, row, tmp_path, "1810")
    assert [problem.key for problem in row.problems] == ["few-commands"]
    run.documented["result"].found = few * (documented.ENOUGH // 3 + 1)
    row = RowRecord("J16.1810", tmp_path / "evidence2", tmp_path)
    j16.judged_for(run, row, tmp_path, "1810")
    assert row.problems == []


def test_a_guide_that_is_not_utf8_is_still_read() -> None:
    from jmo_gate.guides import decode, read_all

    text, valid = decode(b"```bash\njmo scan --repo .\n```\n\xff\n")
    assert not valid
    found, _, summaries = read_all("README.md", text)
    assert [one.argv for one in found] == [("scan", "--repo", ".")] and summaries == 0
    assert decode("caf\u00e9".encode()) == ("caf\u00e9", True)


# --- J10.notice -----------------------------------------------------------------


def test_only_the_decisions_sentence_is_a_notice() -> None:
    j10 = journey("test_j10_notice")
    first, _, second = j10.SENTENCE.partition(" They ")
    assert j10.says(f"> {first}\n> They {second}")
    assert not j10.says("These tags are a reference only, not a certification.")
    readme = (
        "# JMo\n\n## Key Features\n\n- OWASP and CWE tags\n\n## Install\n\n"
        f"pip install\n\n## Frameworks\n\nOWASP, NIST and CIS.\n\n{j10.SENTENCE}\n"
    )
    assert j10.readme_sections(readme) == ["## Key Features"]


def test_a_shell_comment_in_a_fence_is_not_a_heading() -> None:
    j10 = journey("test_j10_notice")
    readme = (
        "## Install\n\n```bash\n# OWASP and CWE, in a comment\njmo scan\n```\n"
        "OWASP and NIST tags.\n\n## Usage\n\nrun it\n"
    )
    assert j10.readme_sections(readme) == ["## Install"]


def test_the_dashboards_data_is_not_where_a_reader_sees_the_notice() -> None:
    j10 = journey("test_j10_notice")
    page = (
        "<script>\n  // data\n  window.__FINDINGS_INLINE__ = true; "
        f'window.__FINDINGS__ = [{{"message": "{j10.SENTENCE}"}}]</script>'
        "<script type=module>if (a < b) { legend() }</script>"
    )
    left = j10.DATA.sub("", page)
    assert not j10.says(left) and "legend()" in left


# --- J12.1776, J15.1760, J16.c ---------------------------------------------------


def test_a_docker_variable_is_passed_by_name_or_with_its_value() -> None:
    j12 = journey("test_j12_other_ways")
    words = ["docker", "run", "-e", "A", "--env=B=1", "-eC", "--env", "D=2", "img"]
    assert j12.passed(words) == {"A": False, "B": True, "C": False, "D": True}


def test_only_the_wizards_summary_can_say_that_nothing_was_scanned() -> None:
    j15 = journey("test_j15_wizard")
    printed = "Nothing was scanned before\n  Scan Completion Summary\n  6 findings\n"
    assert "Nothing" not in j15.summary_of(Command(("jmo",), "", 2, printed, ""))
    assert j15.summary_of(Command(("jmo",), "", 2, "no heading", "")) == "no heading"


@pytest.mark.parametrize(
    ("sentence", "says"),
    [
        ("`jmo history export` returns findings still encrypted.", True),
        ("History queries do not decrypt findings.", True),
        ("Findings are encrypted at rest in the history database.", False),
        ("When you query them, findings come back decrypted.", False),
    ],
)
def test_a_guide_says_that_findings_stay_encrypted(sentence: str, says: bool) -> None:
    j16c = journey("test_j16_decryption")
    assert bool(j16c.STAYS.search(sentence) and j16c.ABOUT.search(sentence)) is says


# --- J17: the sweep ----------------------------------------------------------------


def test_the_sweep_takes_only_the_gates_old_clusters() -> None:
    now = janitor.created("2026-12-01T12:00:00.5Z")
    assert now is not None
    found = [
        ("jmo-gate-aaaaaaaaaaaa", "2026-12-01T01:00:00.1Z"),
        ("jmo-gate-bbbbbbbbbbbb", "2026-12-01T01:00:00Z"),
        ("jmo-gate-bbbbbbbbbbbb", "2026-12-01T11:00:00Z"),  # a newer part: kept
        ("jmo-gate-cccccccccccc", "not a time"),
        # A network's time, which is asked for in seconds.
        ("jmo-gate-dddddddddddd", str(int(now) - 7 * 3600)),
        ("jmo-gate-dddddddddddd", "2026-12-01T01:00:00Z"),
        ("kind", "2026-01-01T00:00:00Z"),  # not the gate's
    ]
    assert janitor.stale(found, now, 6 * 3600) == [
        "jmo-gate-aaaaaaaaaaaa",
        "jmo-gate-dddddddddddd",
    ]


# --- J16: the harness that runs nothing -----------------------------------------

# Each handler leaves a file behind, so the test sees whether it ran.
PROGRAM = """
import argparse, pathlib, sys

def build():
    parser = argparse.ArgumentParser(prog="jmo")
    parser.add_argument("--version", action="version", version="v1")
    commands = parser.add_subparsers(dest="cmd", required=True)
    scan = commands.add_parser("scan")
    scan.add_argument("--results-dir")
    scan.add_argument("--tools", nargs="*", choices=["trivy"])
    return parser

def ran(*_):
    pathlib.Path("RAN").write_text("a handler ran")

"""
STRICT = "def main():\n    args = build().parse_args()\n    ran(args)\n"
# A candidate that tries to carry on after the harness has stopped it.
STUBBORN = (
    "def main():\n    try:\n        args = build().parse_args()\n"
    "    except BaseException:\n        raise\n    finally:\n        ran()\n"
)
LENIENT = "def main():\n    args, rest = build().parse_known_args()\n    ran(args)\n"
OWN_PARSER = "def main():\n    ran(sys.argv)\n    return 0\n"
CRASHES = "def main():\n    raise TypeError('before parsing')\n"
HANGS = "def main():\n    import time\n    time.sleep(60)\n"


def ask(tmp_path: Path, main: str, asked: list[list[str]], *mode: str) -> list:
    site = tmp_path / "site"
    about = site / "jmo_security-1.0.dist-info"
    about.mkdir(parents=True)
    (about / "METADATA").write_text("Name: jmo-security\nVersion: 1.0\n")
    (about / "entry_points.txt").write_text("[console_scripts]\njmo = prog:main\n")
    (site / "prog.py").write_text(PROGRAM + main)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    (tmp_path / "in.json").write_text(json.dumps(asked))
    script = ACCEPTANCE / "jmo_gate" / "parse_only.py"
    patch = "import sys; sys.argv = sys.argv[1:]; import runpy; m = runpy.run_path(sys.argv[0]); m['try_one'].__globals__['SECONDS'] = 1; m['main'](*sys.argv[1:])"
    done = subprocess.run(
        [sys.executable, "-B", "-c", patch, str(script)]
        + [str(tmp_path / "in.json"), str(tmp_path / "out.json"), *mode],
        cwd=cwd,
        env={"PYTHONPATH": str(site), "PATH": str(cwd)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    results = json.loads((tmp_path / "out.json").read_text())
    return [verdict for verdict, _ in results] + sorted(p.name for p in cwd.iterdir())


GOOD = ["scan", "--results-dir", "r"]
SHORT = ["scan", "--results", "r"]
BAD = ["scan", "--no-such-option"]


def test_the_harness_judges_commands_and_runs_none(tmp_path: Path) -> None:
    asked = [GOOD, SHORT, BAD, ["scan", "--tools", "semgrep"], ["nope"], []]
    asked += [["--version"], ["scan", "--help"]]
    accepted = ["accepted", "accepted", *["rejected"] * 4, "accepted", "accepted"]
    assert ask(tmp_path, STRICT, asked) == accepted


def test_only_whole_options_are_accepted_when_asked(tmp_path: Path) -> None:
    assert ask(tmp_path, STRICT, [GOOD, SHORT], "exact") == ["accepted", "rejected"]


def test_a_candidate_cannot_carry_on_after_its_arguments(tmp_path: Path) -> None:
    """`os._exit` runs no `finally`. An exception would, and RAN would be there."""
    assert ask(tmp_path, STUBBORN, [GOOD]) == ["accepted"]


def test_a_parser_that_ignores_what_it_does_not_know_accepts_nothing_new(
    tmp_path: Path,
) -> None:
    assert ask(tmp_path, LENIENT, [GOOD, BAD]) == ["accepted", "rejected"]


def test_a_crash_before_parsing_is_a_rejection(tmp_path: Path) -> None:
    assert ask(tmp_path, CRASHES, [GOOD]) == ["rejected"]


@pytest.mark.parametrize(
    ("main", "left"), [(OWN_PARSER, ["RAN"]), (HANGS, [])], ids=["no-argparse", "hangs"]
)
def test_the_harness_stops_at_the_first_command_it_cannot_judge(
    main: str, left: list[str], tmp_path: Path
) -> None:
    """Only the first one can have run, and the journey puts a harmless one
    there. The others were not tried."""
    assert ask(tmp_path, main, [GOOD, BAD, GOOD]) == ["unparsed", *left]


# --- J17: the clean-up --------------------------------------------------------------------

# How a stand-in writes state.json. A test may read it while the janitor is still
# calling `docker`, and a file rewritten in place is empty until the write lands.
# So the new state is written beside it and renamed over it, and every read
# finds either the old state or the new one.
SAVE = """
def save(state):
    partial = state_file.with_name(state_file.name + "." + str(os.getpid()))
    partial.write_text(json.dumps(state))
    os.replace(partial, state_file)
"""
# It keeps what exists in state.json, so a test sees what is left and not only
# what was called.
DOCKER = """#!{python}
import json, os, pathlib, sys
state_file = pathlib.Path({state!r})
{save}
args, state = sys.argv[1:], json.loads(state_file.read_text())
if state.get("down"):
    sys.exit(1)
if args[0] == "ps":
    users = state.get("others", []) if "ancestor=" in args[-1] else []
    print("\\n".join([*state["containers"], *users]))
elif args[:2] == ["network", "ls"]:
    print("\\n".join(["bridge", *state["networks"]]))
elif args[0] == "images":
    print("\\n".join(state["images"]))
elif args[:2] == ["image", "inspect"]:
    sys.exit(args[2] not in state["images"])
elif args[0] == "pull":
    state["images"].append({stored!r})
elif args[0] == "rm" and "--volumes" in args:
    state["containers"].remove(args[-1])
elif args[:2] == ["network", "rm"]:
    if state["containers"]:
        sys.exit(1)  # as Docker does while one is on it
    state["networks"].remove(args[2])
elif args[:2] == ["image", "rm"]:
    if state["containers"]:
        sys.exit(1)
    state["images"].remove(args[2])
save(state)
"""
EMPTY = {"containers": [], "networks": [], "images": []}


@pytest.fixture
def docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A stand-in `docker` that comes first on the PATH. Returns its state file."""
    state = tmp_path / "state.json"
    state.write_text(json.dumps(EMPTY))
    program(
        tmp_path,
        "docker",
        DOCKER.format(
            python=sys.executable,
            state=str(state),
            save=SAVE,
            stored=cluster.NODE_STORED,
        ),
    )
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    return state


def program(tmp_path: Path, name: str, text: str) -> None:
    path = tmp_path / "bin" / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


OWNER = """
import sys, time
sys.path.insert(0, sys.argv[1])
import os
from jmo_gate.cluster import Janitor
kept = Janitor(dict(os.environ), sys.argv[2], "the-image")
print("started", flush=True)
time.sleep(120)
"""


@pytest.fixture
def owner(docker: Path, tmp_path: Path) -> list[str]:
    """The command of a process that has a cluster, whose name is its last word.
    Each test has another name: the last one's clean-up may still be there."""
    name = f"cluster-{tmp_path.name}"
    made = {"containers": ["1", "2"], "networks": [name], "images": ["the-image"]}
    docker.write_text(json.dumps(made))
    return [sys.executable, "-c", OWNER, str(ACCEPTANCE), name]


def expect_removed(docker: Path) -> None:
    until = time.monotonic() + 30
    while json.loads(docker.read_text()) != EMPTY and time.monotonic() < until:
        time.sleep(0.2)
    assert json.loads(docker.read_text()) == EMPTY


def janitors(name: str) -> list[int]:
    found = []
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            argv = path.read_bytes().decode("utf-8", "replace").split("\0")
        except OSError:
            continue
        if name in argv and any(word.endswith("janitor.py") for word in argv):
            found.append(int(path.parent.name))
    return found


@pytest.mark.parametrize(
    "signals",
    [[signal.SIGTERM, signal.SIGKILL], [signal.SIGKILL]],
    ids=["term-then-kill", "kill"],
)
def test_the_cluster_is_removed_after_the_gates_group_is_killed(
    signals: list[signal.Signals], docker: Path, owner: list[str]
) -> None:
    """This is how a controller stops a gate that is late. No `finally` runs. A
    service manager that stops everything sends SIGTERM to the clean-up too."""
    made = json.loads(docker.read_text())
    proc = subprocess.Popen(owner, stdout=subprocess.PIPE, start_new_session=True)
    assert proc.stdout is not None
    try:
        assert proc.stdout.readline() == b"started\n"
        (pid,) = janitors(owner[-1])
        os.kill(pid, signal.SIGTERM)
        time.sleep(1)
        assert json.loads(docker.read_text()) == made  # not before its owner ends
        for number in signals:
            os.killpg(proc.pid, number)
    finally:
        proc.kill()
        proc.wait(timeout=30)
        proc.stdout.close()
    expect_removed(docker)


def test_the_cluster_is_removed_after_the_gates_own_time_limit(
    docker: Path, owner: list[str], tmp_path: Path
) -> None:
    """Its time limit kills every process below the one that was late."""
    late = process.run(
        owner,
        cwd=tmp_path,
        env=os.environ,
        timeout=3,
        scratch=tmp_path,
    )
    assert late.timed_out and late.stdout == "started\n"
    expect_removed(docker)


def test_an_image_that_another_run_uses_is_kept(docker: Path, tmp_path: Path) -> None:
    """Two gates can run on one host. This one pulled the image, and the other
    one's cluster still needs it. That is not a failed clean-up."""
    docker.write_text(json.dumps(EMPTY | {"others": ["another-runs-node"]}))
    for name in ("kind", "kubectl"):
        program(tmp_path, name, "#!/bin/sh\n")
    row = RowRecord("J17", tmp_path / "evidence", tmp_path)
    with cluster.cluster(row, tmp_path, tmp_path / "home", MANIFEST):
        pass
    assert json.loads(docker.read_text())["images"] == [cluster.NODE_STORED]


def test_the_clean_up_waits_for_two_empty_looks_and_says_what_is_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(janitor, "PAUSE", 0)
    monkeypatch.setattr(janitor, "PASSES", 4)
    removed: list[tuple[str, ...]] = []

    def answer(looks: list) -> list[str]:
        """`looks` is what each look finds."""
        removed.clear()
        remaining = iter(looks)
        monkeypatch.setattr(janitor, "left", lambda *_: next(remaining))
        monkeypatch.setattr(
            janitor, "docker", lambda *args: (removed.append(args), (0, ""))[1]
        )
        return janitor.remove("the-cluster", "")

    # A container can still appear after the client that asked for it was killed.
    assert answer([[], ["container late"], [], []]) == []
    assert removed == [("rm", "--force", "--volumes", "late")]
    assert answer([["network the-cluster"]] * 4) == ["network the-cluster"]
    assert answer([None] * 4) == ["Docker did not answer"]


MANIFEST = "kind: Namespace\n"


def test_a_cluster_that_cannot_be_made_is_blocked_and_removed(
    docker: Path, tmp_path: Path
) -> None:
    """kind fails after it has made a container and a network."""
    half = (
        f"#!{sys.executable}\nimport json, os, pathlib, sys\n"
        f"state_file = pathlib.Path({str(docker)!r})\n{SAVE}"
        "state = json.loads(state_file.read_text())\n"
        "state['containers'] = ['node']\n"
        "state['networks'] = [os.environ['KIND_EXPERIMENTAL_DOCKER_NETWORK']]\n"
        "save(state)\nsys.exit('kind failed')\n"
    )
    program(tmp_path, "kind", half)
    program(tmp_path, "kubectl", "#!/bin/sh\n")
    row = RowRecord("J17", tmp_path / "evidence", tmp_path)
    with (
        pytest.raises(Blocked) as blocked,
        cluster.cluster(row, tmp_path, tmp_path / "home", MANIFEST),
    ):
        raise AssertionError("there is no cluster")
    assert blocked.value.problem.key == "cluster-failed"
    assert json.loads(docker.read_text()) == EMPTY  # its image too
    said = json.loads((tmp_path / "evidence" / "removed.json").read_text())
    assert said["left"] == []


def test_an_image_that_was_already_there_is_kept(docker: Path, tmp_path: Path) -> None:
    docker.write_text(json.dumps(EMPTY | {"images": [cluster.NODE_STORED]}))
    for name in ("kind", "kubectl"):
        program(tmp_path, name, "#!/bin/sh\n")
    row = RowRecord("J17", tmp_path / "evidence", tmp_path)
    with cluster.cluster(row, tmp_path, tmp_path / "home", MANIFEST) as made:
        assert made.context.startswith("kind-jmo-gate-")
    # The stand-in pull adds it again.
    assert set(json.loads(docker.read_text())["images"]) == {cluster.NODE_STORED}


@pytest.mark.parametrize("missing", ["docker", "kind", "kubectl"])
def test_a_host_that_cannot_make_a_cluster_is_blocked(
    missing: str, docker: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("kind", "kubectl"):
        program(tmp_path, name, "#!/bin/sh\n")
    (tmp_path / "bin" / missing).unlink()
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    row = RowRecord("J17", tmp_path / "evidence", tmp_path)
    with (
        pytest.raises(Blocked) as blocked,
        cluster.cluster(row, tmp_path, tmp_path / "home", MANIFEST),
    ):
        raise AssertionError("there is no cluster")
    assert blocked.value.problem.key == f"{missing}-missing"


def test_j17_finds_what_a_partial_fix_leaves_out() -> None:
    j17 = journey("test_j17_kubernetes")
    pod, config = j17.RESOURCES

    def resource(name: str, namespace: str = "planted", **results: list) -> dict:
        return {"Namespace": namespace, "Name": name, "Results": [results]}

    report = {
        "Resources": [
            resource(pod, Misconfigurations=[{"ID": "M1"}], Secrets=[{"RuleID": "S1"}]),
            resource(config, Secrets=[{"RuleID": "S1"}]),
            resource(pod, Vulnerabilities=[{"VulnerabilityID": "V1"}]),
            resource("coredns", "kube-system", Misconfigurations=[{"ID": "M2"}]),
            {"Namespace": "planted", "Name": "default"},
        ]
    }
    expected = j17.entries(report)
    assert expected == {
        j17.Entry("misconfigurations", "M1", pod),
        j17.Entry("misconfigurations", "M2", ""),
        j17.Entry("secrets", "S1", pod),
        j17.Entry("secrets", "S1", config),
        j17.Entry("vulnerabilities", "V1", ""),
    }

    def finding(rule: str, path: str = "", raw: str = "") -> dict:
        return {"ruleId": rule, "location": {"path": path}, "raw": raw}

    whole = [finding("M1", pod), finding("M2"), finding("V1")]
    whole += [finding("S1", pod), finding("S1", config)]
    assert j17.missing(expected, whole) == {}
    assert j17.missing(expected, []) == dict.fromkeys(j17.CLASSES, "all")
    # One secret of the two, and one that only its raw record can place.
    assert j17.missing(expected, whole[:4]) == {"secrets": "some"}
    unplaced = [*whole[:4], finding("S1", "", raw=config)]
    assert j17.missing(expected, unplaced) == {"secrets": "some"}


# --- J18: the git history ------------------------------------------------------------------


def test_j18s_history_is_the_same_each_time_and_hides_the_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The commit is the expected result, so the user's own git settings must not
    change it. Its file is not in the last commit, or in the first."""
    j18 = journey("test_j18_git_history")
    settings = tmp_path / "gitconfig"
    settings.write_text("[core]\n\tautocrlf = true\n[commit]\n\tgpgsign = true\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(settings))
    monkeypatch.setenv("GIT_AUTHOR_NAME", "Somebody else")
    added = [j18.make_history(tmp_path / name, tmp_path) for name in ("a", "b")]
    assert added[0] == added[1]
    project = tmp_path / "a"
    commits = git(project, "rev-list", "HEAD").splitlines()
    assert len(commits) == 4 and commits.index(added[0]) == 2
    assert not (project / j18.SECRET_FILE).exists()
    assert j18.token() in git(project, "show", f"{added[0]}:{j18.SECRET_FILE}")
    files = git(project, "ls-tree", "-r", "--name-only", "HEAD")
    assert files.splitlines() == ["README.md", "app.py"]


def test_j18_reads_the_commit_from_each_scanners_own_output() -> None:
    j18 = journey("test_j18_git_history")
    report = json.dumps([{"File": "f", "Commit": "c1", "Secret": "x"}])
    assert j18.in_gitleaks(report) == {("f", "c1")}
    found = {"SourceMetadata": {"Data": {"Git": {"file": "f", "commit": "c1"}}}}
    lines = [{"level": "info-0", "msg": "running"}, {"DetectorName": "Github", **found}]
    assert j18.in_trufflehog("\n".join(map(json.dumps, lines))) == {("f", "c1")}


# --- smaller parts ----------------------------------------------------------------------------


def test_a_comparison_error_has_one_signature_whatever_the_order() -> None:
    texts = {
        normalise(f"TypeError: '<' not supported between instances of {pair}")
        for pair in ("'str' and 'int'", "'int' and 'str'", "'datetime.date' and 'str'")
    }
    assert len(texts) == 1


def test_the_opa_settings_that_jmo_ships_are_read_with_their_types() -> None:
    def shipped(text: str) -> dict:
        return shipped_opa(Build(Path("/"), committed={"jmo.yml": text}))

    assert shipped("policy:\n  opa:\n    binary: opa\n    timeout: 30\n") == {
        "binary": "opa",
        "timeout": 30,
    }
    for text in ("policy:\n  enabled: true\n", "", "- a\n", "policy: [\n"):
        assert shipped(text) == {}


def test_j12_1776_reads_what_docker_run_passes() -> None:
    ways = journey("test_j12_other_ways")
    script = "set -e\ndocker run --rm \\\n  -e A --env B=1 --env=C -eD image scan\n"
    (words,) = ways.docker_runs(script)
    assert ways.passed(words) == {"A": False, "B": True, "C": False, "D": False}
    assert ways.passed(["docker", "run", "image", "--env-file", "x"]) == {}


def test_j16_b_accepts_only_jmos_own_route_or_a_pinned_tool() -> None:
    routes = journey("test_j16_install_routes")
    pins = {"checkov": "3.2.1", "trivy": "0.74.0"}
    script = (
        "#!/bin/bash\nset -e\n# Install\njmo tools install trivy\n"
        "pip install checkov==3.2.1\n"
        "curl -L https://example.invalid/trivy/v0.74.0/trivy.tar.gz\n"
    )
    assert routes.unpinned(script, pins) == []
    assert routes.unpinned("get trivy_0.74.0_Linux.tar.gz of trivy", pins) == []
    wrong = ["pip install checkov", "pip install checkov==9.9.9", "apt install trivy"]
    wrong += ["pip install checkov==3.2.10", "pip install checkov==3.2.1.4"]
    assert routes.unpinned("\n".join(wrong), pins) == wrong
