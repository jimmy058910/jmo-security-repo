"""The parts whose mistakes would not show as a wrong exit code."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import ACCEPTANCE, git
from jmo_gate import (
    GateFault,
    calibrate,
    image,
    inputs,
    keys,
    process,
    product,
    promised,
    repository,
    scorecard,
)
from jmo_gate.policies import complaints, names, said
from jmo_gate.process import Command, inherited
from jmo_gate.product import Context, Run, Tools
from jmo_gate.record import Blocked, Problem, RowRecord, error_line, signature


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

# What setuptools prints before an error, which depends on its version.
WARNINGS = """\
/usr/lib/setuptools/dist.py:759: SetuptoolsDeprecationWarning: License classifiers
!!
        ****************************************************************
        Please consider removing the following classifiers in favor of SPDX
        ****************************************************************
!!
  self._finalize_license_expression()
"""
BUILD_FAILURE = """\
Resolved 3 packages in {ms}ms
{warnings}\
2026-12-01T0{h}:15:00Z copying scripts/a.py -> build/lib
  File "/home/someone/{folder}/build/src/setup.py", line {line}, in run
ValueError: {what} is missing in /var/{folder}/.tmpAb{h}Cd9/src (0x7f{h}a, {ms}ms)
error: Failed to build `/home/someone/{folder}/build/src`
  cause: The build backend returned an error
"""


def failure(what: str = "versions.yaml", h: int = 1, warnings: str = "") -> str:
    folder = f"gate-work-x{h}"
    text = BUILD_FAILURE.format(
        what=what, h=h, ms=h * 37, line=h * 10, folder=folder, warnings=warnings
    )
    return signature("J01", "fail", [Problem("wheel-build", "", error_line(text))])


def test_the_same_failure_has_the_same_signature_on_another_run() -> None:
    assert failure(h=1) == failure(h=2)


def test_another_failure_has_another_signature() -> None:
    assert failure("versions.yaml") != failure("LICENSE")


def test_another_setuptools_version_does_not_change_a_build_failures_signature() -> (
    None
):
    assert failure() == failure(warnings=WARNINGS)
    assert failure("LICENSE", warnings=WARNINGS) != failure(warnings=WARNINGS)
    # `setup.py` can also stop without a traceback: its message is the line.
    stopped = "setup.py: versions.yaml is missing\nerror: Failed to build `/a/src`\n"
    assert error_line(WARNINGS + stopped) == "setup.py: versions.yaml is missing"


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


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_the_expected_exit_code_with_a_traceback_is_still_a_problem(
    stream: str, tmp_path: Path
) -> None:
    crashed = "Traceback (most recent call last):\nRuntimeError: it broke\n"
    shown = {"stdout": "", "stderr": "", stream: crashed}
    row = RowRecord("J07", tmp_path, tmp_path)
    command = Command(("jmo", "ci"), "/w", 1, **shown)
    assert not row.expect_exit(command, 1, "vulnerable-exit")
    assert [p.key for p in row.problems] == ["traceback"]
    clean = Command(("jmo", "ci"), "/w", 1, "", "1 finding\n")
    assert row.expect_exit(clean, 1, "vulnerable-exit")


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


def test_jmos_log_lines_are_read_before_a_name_is_looked_for() -> None:
    """An escaped character beside a name must not hide it, and a longer name
    that holds it must not stand in for it."""
    log = json.dumps({"level": "ERROR", "msg": "unknown key \u201cfail_on\u201d"})
    assert "\\u201cfail_on" in log
    lines = said(Command(("jmo",), "/w", 2, "plain text\n", f"{log}\n"))
    assert ("plain text", False) in lines
    assert ("unknown key \u201cfail_on\u201d", True) in lines
    assert any(names(line.text, "fail_on") for line in lines)
    assert not names("fail_on_violation=True", "fail_on")
    assert not names("--fail-on-violation", "fail-on")
    assert not names("default_policies", "default_policy")
    assert names("--config was given no file", "--config")


def printed(*lines: str) -> Command:
    return Command(("jmo",), "/w", 2, "", "\n".join(lines) + "\n")


@pytest.mark.parametrize(
    ("line", "complains"),
    [
        ('{"level": "ERROR", "msg": "x"}', True),
        ('{"level": "WARN", "msg": "x"}', True),
        ('{"level": "WARNING", "msg": "x"}', True),
        ('{"level": "INFO", "msg": "ERROR: an INFO line that says ERROR"}', False),
        ('{"level": "INFO", "msg": "error: the same"}', False),
        ("jmo report: error: argument --config: expected one argument", True),
        ("error: unknown tool 'x'", True),
        ("ERROR  Policy not found: x", True),
        ("PermissionError: [Errno 13] Permission denied: 'jmo.yml'", False),
        ('    _log(args, "ERROR", "jmo.yml is missing")', False),
        ("no error: all is well", False),
    ],
)
def test_only_a_warning_or_an_error_is_a_complaint(line: str, complains: bool) -> None:
    """Not a lower level that has the word, and not a traceback, whose frames
    quote the source and whose last line names the file that failed."""
    assert bool(complaints(printed(line))) is complains


def test_a_line_the_control_gave_too_is_not_a_complaint() -> None:
    """Measured: a JMo that silently honours `fail_on_violation` in the wrong
    place says this in an error, as it does when the key is in the right one."""
    routine = '{"level": "ERROR", "msg": "Exiting due to fail_on_violation=True"}'
    named = '{"level": "ERROR", "msg": "\'fail_on_violation\' is not a setting"}'
    control = printed(routine)
    assert complaints(printed(routine)) and not complaints(printed(routine), control)
    assert complaints(printed(routine, named), control) == [
        "'fail_on_violation' is not a setting"
    ]


# --- what a row needs -------------------------------------------------------------------


def make_run(tmp_path: Path) -> Run:
    work = tmp_path / "work"
    work.mkdir()
    context = Context("", "c", 0, "j", str(tmp_path), str(work), "", "", [])
    return Run(context, inputs.load())


def test_a_missing_tool_blocks_the_row_that_needs_it(tmp_path: Path) -> None:
    run = make_run(tmp_path)
    home = tmp_path / "tools-home"
    (home / ".jmo" / "bin").mkdir(parents=True)
    (home / ".jmo" / "bin" / "opa").write_text("opa")
    install = Command(("jmo", "tools", "install"), "/w", 0, "", "")
    # "none" is a tool that is there and cannot say its version.
    run.__dict__["tools"] = Tools(home, install, {"opa": "1.2.3", "zizmor": "none"})
    for tool in ("zizmor", "gitleaks"):
        with pytest.raises(Blocked) as blocked:
            run.home_with(tmp_path / tool, tool)
        assert blocked.value.problem.key == "scanner-missing"
        assert blocked.value.problem.detail == tool
    made = run.home_with(tmp_path / "row-home", "opa")
    assert (made / ".jmo" / "bin" / "opa").read_text() == "opa"


def executable(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)


def test_jmo_sees_the_hosts_programs_but_none_of_its_scanners(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GitHub's Ubuntu image has a ShellCheck, and JMo would use that one."""
    folders = [tmp_path / "usr-bin", tmp_path / "bin"]
    for folder in folders:
        for name in ("git", "shellcheck", "opa", "zap.sh", "crontab", "docker"):
            executable(folder / name)
    executable(folders[1] / "only-in-bin")
    monkeypatch.setattr(product, "HOST_FOLDERS", folders)
    run = make_run(tmp_path)
    path = run.env(tmp_path / "home")["PATH"]
    assert shutil.which("git", path=path) and shutil.which("only-in-bin", path=path)
    # Nor the user's crontab or Docker: a journey that is about one has a stand-in.
    for tool in (*promised.HOST_TOOLS, "crontab", "docker"):
        assert shutil.which(tool, path=path) is None, tool
    fewer = run.host_without("only-in-bin")
    assert shutil.which("git", path=fewer)
    assert shutil.which("only-in-bin", path=fewer) is None


def test_a_clean_profile_gets_uv_and_nothing_that_is_beside_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Measured: uv's own folder had a ShellCheck too, and a scan that should
    have had no scanner ran it."""
    executable(tmp_path / "tools" / "uv")
    executable(tmp_path / "tools" / "shellcheck")
    monkeypatch.setenv("PATH", str(tmp_path / "tools"))
    monkeypatch.setenv("UV_CACHE_DIR", "/the-callers-cache")
    home = tmp_path / "profile"
    env = make_run(tmp_path).clean_profile(home)
    assert shutil.which("uv", path=env["PATH"])
    assert shutil.which("shellcheck", path=env["PATH"]) is None
    assert env["HOME"] == env["USERPROFILE"] == str(home)
    assert env["UV_PYTHON_PREFERENCE"] == "only-managed"
    folders = [value for name, value in env.items() if name.endswith("_DIR")]
    assert len(folders) == 4 and all(value.startswith(str(home)) for value in folders)


def test_windows_gets_a_profile_and_what_its_programs_need(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a Windows host can show that it works there."""
    monkeypatch.setattr(product, "WINDOWS", True)
    monkeypatch.setenv("SYSTEMROOT", str(tmp_path / "Windows"))
    run, home = make_run(tmp_path), tmp_path / "profile"
    env = run.env(home)
    assert "System32" in env["PATH"] and "/usr/bin:/bin" not in env["PATH"]
    for name in ("APPDATA", "LOCALAPPDATA"):
        assert Path(env[name]).is_dir() and Path(env[name]).is_relative_to(home)
    assert (home / "Documents").is_dir()
    assert env["TEMP"] == env["TMP"] == str(run.tmp)


def test_a_row_for_another_kind_of_host_is_blocked(tmp_path: Path) -> None:
    run = make_run(tmp_path)
    run.need_platform(sys.platform, "this one")
    with pytest.raises(Blocked) as blocked:
        run.need_platform("win", "Windows")
    assert blocked.value.problem.key == "wrong-host"


def test_a_windows_folder_does_not_reach_a_signature() -> None:
    def signed(folder: str) -> str:
        return error_line(f"error: cannot read {folder}x.whl")

    assert signed("D:\\a\\_temp\\gate-work-1\\") == signed("C:\\other\\place\\")
    assert signed("D:/a/_temp/") == signed("C:\\x\\")
    # The `s:` of a URL is not a drive. The other rule shortens the URL, as before.
    assert error_line("error: at https://x.com/a/b") == "error: at https:/<dir>/b"


# --- what README.md promises ----------------------------------------------------------------


def ran(**changed: tuple[str, str | None] | None) -> list[dict]:
    """The rows of a scan in which everything went as promised, with changes.
    None leaves a scanner out."""
    rows: dict[str, tuple[str, str | None] | None] = dict.fromkeys(
        promised.MUST_RUN, ("ran", None)
    )
    rows |= dict.fromkeys(promised.NOTHING_TO_READ, ("skipped", "nothing to read"))
    rows |= {name.replace("_", "-"): value for name, value in changed.items()}
    return [
        {"tool": name, "state": value[0], "reason": value[1]}
        for name, value in rows.items()
        if value is not None
    ]


def test_there_are_14_scanners_and_opa_is_not_one() -> None:
    assert len(promised.SCANNERS) == len(set(promised.SCANNERS)) == 14
    assert "opa" not in promised.SCANNERS and "opa" in promised.PROGRAMS
    assert set(promised.NOTHING_TO_READ) < set(promised.SCANNERS)


def test_a_finished_scan_is_one_where_each_scanner_did_its_part() -> None:
    assert promised.unfinished(ran()) == []
    # Nothing it must read is there, but one that can still run is no problem.
    assert promised.unfinished(ran(osv_scanner=("ran", None))) == []
    for changed, wrong in (
        ({"trivy": ("failed", "not installed")}, ["trivy", "failed", "not installed"]),
        (
            {"trivy": ("skipped", "not installed")},
            ["trivy", "skipped", "not installed"],
        ),
        ({"trivy": None}, ["trivy", "not listed", None]),
        ({"zap": ("failed", "timed out")}, ["zap", "failed", "timed out"]),
        ({"zap": None}, ["zap", "not listed", None]),
    ):
        assert promised.unfinished(ran(**changed)) == [wrong]


def test_exit_0_is_not_enough_to_finish_a_scan(tmp_path: Path) -> None:
    results = tmp_path / "results"
    (results / "summaries").mkdir(parents=True)
    scan = Command(("jmo", "scan"), "/w", 0, "", "")

    def keys(rows: list[dict]) -> list[str]:
        text = json.dumps({"tool_runs": rows})
        (results / ".scan_metadata.json").write_text(text)
        row = RowRecord("J14", tmp_path / "evidence", tmp_path)
        promised.expect_finished(row, scan, results)
        return [p.key for p in row.problems]

    missing = dict.fromkeys(("trivy", "syft"), ("failed", "not installed"))
    assert keys(ran(**missing)) == [
        "scanners-missing",
        "no-SUMMARY.md",
        "no-dashboard.html",
    ]
    for name in ("SUMMARY.md", "dashboard.html"):
        (results / "summaries" / name).write_text("written")
    assert keys(ran()) == []
    assert keys(ran(**missing)) == ["scanners-missing"]


# --- J13, with a stand-in for docker -----------------------------------------------------------

FAKE_DOCKER = """
import json, pathlib, sys
here, args = pathlib.Path(__file__).parent, sys.argv[1:]
with (here / "calls.jsonl").open("a") as log:
    log.write(json.dumps(args) + "\\n")
plan = json.loads((here / "plan.json").read_text())
if args[0] in plan["fails"]:
    sys.exit("docker: " + args[0] + " failed")
if args[:2] == ["image", "inspect"]:
    # The label of the build of this image: the build argument it was given, in
    # `arg_label`, or `label` for a build without one.
    calls = [json.loads(x) for x in (here / "calls.jsonl").read_text().splitlines()]
    built = [c for c in calls if c[0] == "build" and c[2] == args[-1]]
    given = [w.partition("=")[2] for c in built for a, w in zip(c, c[1:]) if a == "--build-arg"]
    print(plan.get("arg_label", "{{}}").format(*given) if given else plan["label"])
if args[0] != "run":
    sys.exit(0)
if "--entrypoint" in args:
    tool = args[args.index("--entrypoint") + 1]
    print(plan["versions"].get(tool, "")) if tool != "chmod" else None
    sys.exit(0 if tool in plan["versions"] or tool == "chmod" else 127)
if args[-1] == "--version":
    print("JMo Security v" + plan["inside"])
    sys.exit(0)
project = pathlib.Path(args[args.index("--volume") + 1].partition(":")[0])
summaries = project / "results" / "summaries"
summaries.mkdir(parents=True)
for name in ("SUMMARY.md", "dashboard.html"):
    (summaries / name).write_text("written")
text = json.dumps({{"tool_runs": plan["tool_runs"]}})
(project / "results" / ".scan_metadata.json").write_text(text)
sys.exit(plan["scan"])
"""


def judge_with_docker(
    row_id: str,
    plan: dict,
    exported: Path,
    fake_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[dict, list[list[str]], subprocess.CompletedProcess[str]]:
    """Run the real gate on one row, with a `docker` that follows `plan`. Returns
    the row, the calls of `docker`, and the gate."""
    fake = tmp_path / "fake-docker"
    executable(fake / "docker")
    # Not with the interpreter in its `#!` line, which Linux cuts at a space.
    python = shlex.quote(sys.executable)
    (fake / "docker").write_text(f'#!/bin/sh\nexec {python} "$0.py" "$@"\n')
    (fake / "docker.py").write_text(FAKE_DOCKER.format())
    (fake / "plan.json").write_text(json.dumps(plan))
    monkeypatch.setenv("PATH", f"{fake}:{os.environ['PATH']}")
    out = tmp_path / "out"
    done = subprocess.run(
        [str(exported / "gate"), "--repo", str(fake_repo), "--commit", "HEAD"]
        + ["--out", str(out), "--rows", row_id, "--runner", "docker"],
        capture_output=True,
        text=True,
        timeout=300,
    )
    card = json.loads((out / "scorecard.json").read_text())
    row = next(one for one in card["rows"] if one["id"] == row_id)
    calls = [json.loads(x) for x in (fake / "calls.jsonl").read_text().splitlines()]
    built = [c[2] for c in calls if c[0] == "build"]
    assert built == [c[3] for c in calls if c[:3] == ["image", "rm", "--force"]]
    assert not list(out.glob("gate-work-*"))
    return row, calls, done


DOCKERFILE = (
    "FROM ubuntu:24.04 AS runtime\nARG JMO_VERSION=not-given\n"
    'LABEL org.opencontainers.image.version="${JMO_VERSION}"\nENTRYPOINT ["jmo"]\n'
)
DOCUMENTED = "docker build --build-arg JMO_VERSION=2.0.0 -t jmo-security .\n"


def commit_files(repo: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    git(repo, "add", "--all")
    git(repo, "commit", "--quiet", "--message", "docker")


@pytest.mark.parametrize(
    ("files", "plan", "keys"),
    [
        # As decided: the version as a build argument, documented.
        ({}, {}, []),
        # A build without the argument carries a number, or nothing.
        ({}, {"label": "9.9.9"}, ["plain-build-label"]),
        ({}, {"label": ""}, ["plain-build-label"]),
        # The argument is ignored, and a literal is the label.
        ({}, {"arg_label": "1.0.2"}, ["version-label"]),
        # Not documented where the row says.
        ({"docs/DOCKER_README.md": "docker build .\n"}, {}, ["build-arg-undocumented"]),
        # Still the literal: no argument to give, and one build.
        (
            {"Dockerfile": 'FROM x\nLABEL org.opencontainers.image.version="1.0.2"\n'},
            {"label": "1.0.2"},
            ["label-not-from-build-arg", "version-label"],
        ),
    ],
)
def test_j13_1341_builds_with_the_version_argument_and_without_it(
    files: dict[str, str],
    plan: dict,
    keys: list[str],
    exported: Path,
    fake_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The decision of 2026-12-01: the label comes from a build argument that the
    Docker guide documents. pyproject.toml's version is 9.9.9 here."""
    commit_files(
        fake_repo,
        {"Dockerfile": DOCKERFILE, "docs/DOCKER_README.md": DOCUMENTED} | files,
    )
    plan = {"fails": [], "label": "not-given", "inside": "9.9.9"} | plan
    row, calls, done = judge_with_docker(
        "J13.1341", plan, exported, fake_repo, tmp_path, monkeypatch
    )
    assert row["status"] == ("fail" if keys else "pass"), (row["reason"], done.stderr)
    assert row["signature"].split(":")[2:3] == (
        ["+".join(sorted(keys))] if keys else []
    )
    builds = [c for c in calls if c[0] == "build"]
    if "label-not-from-build-arg" in keys:
        assert len(builds) == 1 and "--build-arg" not in builds[0]
    else:
        assert builds[0][3:5] == ["--build-arg", "JMO_VERSION=9.9.9"]
        assert len(builds) == 2 and "--build-arg" not in builds[1]


def test_j13_1341_with_its_setting_off_builds_once_and_plainly(
    exported: Path, fake_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The setting's other value: one plain build, whose label must be the jmo in
    it. It needs no Dockerfile here, because the build is a stand-in."""
    rows = exported / "rows.toml"
    text = rows.read_text(encoding="utf-8")
    assert text.count('build_arg = "from-dockerfile"') == 1
    rows.write_text(text.replace('build_arg = "from-dockerfile"', 'build_arg = ""'))
    for label, status in (("9.9.9", "pass"), ("1.0.2", "fail")):
        plan = {"fails": [], "label": label, "inside": "9.9.9"}
        row, calls, done = judge_with_docker(
            "J13.1341", plan, exported, fake_repo, tmp_path / label, monkeypatch
        )
        assert row["status"] == status, (row["reason"], done.stderr)
        (build,) = [c for c in calls if c[0] == "build"]
        assert "--build-arg" not in build


@pytest.mark.parametrize(
    ("change", "status", "key"),
    [
        ({}, "pass", ""),
        ({"fails": ["version"]}, "blocked", "docker-not-running"),
        ({"fails": ["build"]}, "fail", "image-build"),
        ({"versions": {"hadolint": "0.0.1"}}, "fail", "wrong-version"),
        ({"drop": "hadolint"}, "fail", "wrong-version"),
        ({"versions": {"zap": "Found Java 17.0.1\n0.0.1"}}, "fail", "wrong-version"),
        ({"versions": {"python3": "0.0.1"}}, "fail", "yara-engine"),
        ({"tool_runs": ran(trivy=("failed", "x"))}, "fail", "scanners-missing"),
        ({"scan": 1}, "fail", "scan-exit"),
    ],
)
def test_j13_judges_the_image_and_always_removes_what_it_made(
    change: dict,
    status: str,
    key: str,
    exported: Path,
    fake_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pins = {name: f"1.2.{n}" for n, name in enumerate((*promised.PROGRAMS, "zap"))}
    entries = "".join(f"  {name}:\n    version: {v}\n" for name, v in pins.items())
    (fake_repo / "versions.yaml").write_text(
        f"binary_tools:\n{entries}special_tools: {{}}\npython_tools: {{}}\n"
    )
    project = fake_repo / "pyproject.toml"
    text = project.read_text()
    assert "yara = []" in text
    project.write_text(text.replace("yara = []", 'yara = ["yara-x==7.8.9"]'))
    git(fake_repo, "add", "--all")
    git(fake_repo, "commit", "--quiet", "--message", "with pins")

    plan = {"fails": [], "scan": 0, "tool_runs": ran()} | change
    said = pins | {"zap": f"Found Java 17.0.1\n{pins['zap']}", "python3": "7.8.9"}
    plan["versions"] = said | change.get("versions", {})
    plan["versions"].pop(change.get("drop"), None)
    row, calls, done = judge_with_docker(
        "J13", plan, exported, fake_repo, tmp_path, monkeypatch
    )
    # The fake wheel cannot install its pinned extra, and J13 does not need it.
    assert row["status"] == status, (row["reason"], done.stderr)
    assert key in row["signature"]
    assert done.returncode == (0 if status == "pass" else 1)

    started = [c[c.index("--name") + 1] for c in calls if c[0] == "run"]
    removed = [c[2] for c in calls if c[:2] == ["rm", "--force"]]
    assert sorted(started) == sorted(removed)
    assert all("--pull=never" in c for c in calls if c[0] == "run")


def test_j13_without_docker_is_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    with pytest.raises(Blocked) as blocked:
        image.Docker(RowRecord("J13", tmp_path / "evidence", tmp_path), tmp_path)
    assert blocked.value.problem.key == "docker-missing"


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
    assert len(table) == len(rows) == 49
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
    monkeypatch.setattr(keys, "time", SimpleNamespace(sleep=lambda seconds: None))
    cache = tmp_path / "cache"

    key = keys.ensure("k", pin, cache)
    assert key.read("a.txt") == b"right"
    # Changed after it was fetched and checked: refused when it is used.
    (key.folder / "a.txt").write_bytes(b"altered")
    with pytest.raises(GateFault, match="changed during this run"):
        key.read("a.txt")
    # The next run puts it right again.
    assert keys.ensure("k", pin, cache).read("a.txt") == b"right"
    (key.folder / "a.txt").unlink()
    with pytest.raises(GateFault, match="went missing"):
        key.read("a.txt")
    keys.ensure("k", pin, cache)

    (upstream / "a.txt").write_bytes(b"wrong")
    keys.ensure("k", pin, cache)  # the cache still matches, so nothing is fetched
    with pytest.raises(Blocked, match="mismatch"):
        keys.ensure("k", pin, tmp_path / "empty")
    assert not [p for p in (tmp_path / "empty").rglob("*") if p.is_file()]
    (upstream / "a.txt").unlink()
    with pytest.raises(Blocked, match="unavailable"):
        keys.ensure("k", pin, tmp_path / "empty")


def test_a_vibeproof_project_is_made_only_of_checked_bytes(tmp_path: Path) -> None:
    files = {
        "test/fixtures/clean/a.ts": b"let a = 1;",
        "test/fixtures/clean/env.example.fixture": b"KEY=__ANON_JWT__",
    }
    pins = {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}
    for path, data in files.items():
        (tmp_path / "key" / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "key" / path).write_bytes(data)
    key = keys.Key("vibeproof", tmp_path / "key", pins)
    made = keys.vibeproof_project(key, "clean", tmp_path / "one")
    assert (made / "a.ts").read_bytes() == b"let a = 1;"
    assert b"__ANON_JWT__" not in (made / ".env.example").read_bytes()
    (tmp_path / "key" / "test/fixtures/clean/a.ts").write_bytes(b"let a = 2;")
    with pytest.raises(GateFault, match="changed during this run"):
        keys.vibeproof_project(key, "clean", tmp_path / "two")


def test_the_gates_inputs_load_and_a_broken_one_is_a_fault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    given = inputs.load()
    assert len(given.rows) == 49 and given.exceptions
    assert {"vibeproof", "zizmor"} <= set(given.pins)
    assert given.sarif_schema["title"].endswith("Version 2.1.0 JSON Schema")
    (tmp_path / "schemas").mkdir()
    files = ("exceptions.toml", "answer_keys.json", inputs.SARIF_SCHEMA, "guides.toml")
    for name in files:
        (tmp_path / name).write_bytes((ACCEPTANCE / name).read_bytes())
    monkeypatch.setattr(inputs, "ACCEPTANCE", tmp_path)
    inputs.load()
    # A schema that accepts everything is a fault, and so are an empty key list
    # and an empty pin of the guides.
    for name, empty in (
        (inputs.SARIF_SCHEMA, "{}"),
        ("answer_keys.json", "{}"),
        ("guides.toml", "# nothing\n"),
    ):
        kept = (tmp_path / name).read_bytes()
        (tmp_path / name).write_text(empty)
        with pytest.raises(GateFault):
            inputs.load()
        (tmp_path / name).write_bytes(kept)
    inputs.load()


# --- the commit's files -----------------------------------------------------------------


def commit_tree(repo: Path, entries: list[tuple[str, str, bytes]]) -> str:
    """Commit a tree whose names git itself would refuse. Each entry is
    (mode, name, content). The tree object is written by hand."""
    body = b""
    for mode, name, content in entries:
        source = repo.parent / "content"
        source.write_bytes(content)
        oid = git(repo, "hash-object", "-w", str(source))
        body += f"{mode} {name}".encode() + b"\0" + bytes.fromhex(oid)
    raw = b"tree %d\0" % len(body) + body
    tree = hashlib.sha1(raw, usedforsecurity=False).hexdigest()
    path = repo / ".git" / "objects" / tree[:2] / tree[2:]
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(zlib.compress(raw))
    return git(repo, "commit-tree", "-m", "by hand", tree)


def test_the_export_keeps_modes_and_times_and_inside_links_whatever_the_umask(
    fake_repo: Path, tmp_path: Path
) -> None:
    (fake_repo / "run.sh").write_text("#!/bin/sh\n")
    (fake_repo / "run.sh").chmod(0o755)
    (fake_repo / "inside").symlink_to("run.sh")
    (fake_repo / "acceptance" / "gate").write_text("the candidate's own gate")
    git(fake_repo, "add", "--all")
    git(fake_repo, "commit", "--quiet", "--message", "more")
    commit = repository.resolve(fake_repo, "HEAD", tmp_path)
    target = tmp_path / "exported-files"
    before = os.umask(0o077)
    try:
        repository.export(commit, target, tmp_path)
    finally:
        os.umask(before)
    assert (target / "run.sh").stat().st_mode & 0o777 == 0o755
    assert (target / "fake_jmo.py").stat().st_mode & 0o777 == 0o644
    assert (target / "fake_jmo.py").stat().st_mtime == commit.time
    assert (target / "inside").read_text() == "#!/bin/sh\n"
    assert not (target / "acceptance").exists()


@pytest.mark.parametrize(
    "entries",
    [
        [("100644", "..", b"x")],
        [("100644", ".git", b"x")],
        [("120000", "link", b"/etc/passwd")],
        [("120000", "link", b"../outside")],
        [("120000", "link", b"")],
        [("120000", "link", b"a\0b")],
        # Inside by its text alone, and outside once the first link is followed.
        [("120000", "here", b"."), ("120000", "out", b"here/../../outside")],
        [("100644", "n" * 300, b"x")],
    ],
)
def test_a_tree_that_would_write_or_point_outside_is_refused(
    entries: list[tuple[str, str, bytes]], fake_repo: Path, tmp_path: Path
) -> None:
    sha = commit_tree(fake_repo, entries)
    commit = repository.resolve(fake_repo, sha, tmp_path)
    (tmp_path / "in").mkdir()
    with pytest.raises(repository.UnsafeTree):
        repository.export(commit, tmp_path / "in" / "files", tmp_path)
    assert sorted(p.name for p in (tmp_path / "in").iterdir()) in ([], ["files"])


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
    with pytest.raises(Blocked, match="unavailable"):
        keys.ensure("k", pin, tmp_path)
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


def test_git_ignores_none_of_the_gates_files() -> None:
    """The repository ignores any path with `secret` in it. A broken version of
    that name ran from a working copy and never reached a commit."""
    names = [
        str(path.relative_to(ACCEPTANCE))
        for pattern in (
            "*.toml",
            "calibration/*.toml",
            "jmo_gate/*.py",
            "journeys/*.py",
        )
        for path in sorted(ACCEPTANCE.glob(pattern))
    ]
    done = subprocess.run(
        ["git", "check-ignore", "--no-index", "--stdin"],
        cwd=ACCEPTANCE,
        input="\n".join(names),
        capture_output=True,
        text=True,
    )
    assert done.returncode in (0, 1), done.stderr
    assert done.stdout.split() == []
    assert len(names) > 100


def test_every_row_has_a_broken_version() -> None:
    versions = calibrate.load()
    assert len(versions) >= 5
    rows = {row.id for row in scorecard.load_rows()}
    assert {broken.row for broken in versions} == rows


def test_a_version_that_needs_a_runner_is_listed_and_not_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Not as caught, because nothing has judged it. Its change is checked."""
    change = [{"file": "a.py", "find": "x = 1", "replace": "x = 2"}]
    stale = [{"file": "a.py", "find": "no such text", "replace": ""}]
    local = calibrate.Broken("local", "J08", "p", "", change)
    runner = calibrate.Broken("runner", "J13", "q", "", change)
    asked: list[tuple[set[str], list[str]]] = []

    def judge(repo, commit, out, rows, runners):  # type: ignore[no-untyped-def]
        asked.append((rows, runners))
        keys = ["p", "q"] if commit == "HEAD" else []
        about = {"status": "fail", "problems": keys, "reason": "", "signature": "s"}
        return {row_id: {"id": row_id, **about} for row_id in rows}

    def export(commit, target, work):  # type: ignore[no-untyped-def]
        target.mkdir()
        (target / "a.py").write_text("x = 1\n")

    commit = repository.Commit("", "c" * 40, 0)
    monkeypatch.setattr(calibrate, "judge", judge)
    monkeypatch.setattr(calibrate, "resolve", lambda *args: commit)
    monkeypatch.setattr(calibrate, "export", export)

    def calibrated(name: str, versions: list, runners: list[str]) -> dict:
        monkeypatch.setattr(calibrate, "load", lambda: versions)
        out, work = tmp_path / name, tmp_path / f"{name}-work"
        out.mkdir()
        work.mkdir()
        assert calibrate.calibrate(tmp_path, "HEAD", out, work, runners)
        return json.loads((out / "calibration.json").read_text())

    body = calibrated("one", [local, runner], [])
    assert [v["name"] for v in body["broken_versions"]] == ["local"]
    assert body["not_judged"] == [{"name": "runner", "row": "J13", "needs": "docker"}]
    assert "not judged  J13  runner" in capsys.readouterr().out
    assert asked == [({"J08"}, []), ({"J08"}, [])]
    body = calibrated("two", [local, runner], ["docker"])
    assert len(body["broken_versions"]) == 2 and body["not_judged"] == []
    with pytest.raises(GateFault, match="not once"):
        calibrated("three", [local, calibrate.Broken("s", "J13", "q", "", stale)], [])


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


def test_a_version_that_expects_blocked_is_not_caught_by_a_failure() -> None:
    broken = calibrate.Broken("b", "J12", "scanner-missing", "", [], "blocked")

    def caught(before: list[str], status: str, after: list[str]) -> bool:
        now = {"status": status, "problems": after, "reason": "why"}
        return calibrate.decide(broken, {"problems": before}, now)[0]

    assert caught([], "blocked", ["scanner-missing"])
    assert not caught([], "fail", ["scanner-missing"])
    assert not caught([], "blocked", ["no-wheel"])
    assert not caught([], "pass", [])


def test_a_partial_fix_must_leave_exactly_the_problems_it_names() -> None:
    leaves = ("equals-exit", "equals-unnamed")
    broken = calibrate.Broken("b", "J12.1774", leaves[0], "", [], leaves=leaves)
    before = ["absent-exit", *leaves]

    def caught(before: list[str], status: str, after: list[str]) -> bool:
        now = {"status": status, "problems": after, "reason": "why"}
        return calibrate.decide(broken, {"problems": before}, now)[0]

    assert caught(before, "fail", list(leaves))
    assert not caught(before, "pass", [])  # the row is green on a partial fix
    assert not caught(before, "fail", before)  # it fixed nothing
    assert not caught(before, "fail", [leaves[0]])  # it fixed more
    assert not caught(before, "fail", [*leaves, "given-control"])  # and broke more
    assert not caught(list(leaves), "fail", list(leaves))  # nothing else was red
    assert not caught([], "fail", list(leaves))  # the issue is already fixed


def test_a_change_that_no_longer_matches_is_refused(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.py").write_text("x = 1\nx = 1\n")
    for find in ("x = 2", "x = 1"):  # not there, and there twice
        change = [{"file": "a.py", "find": find, "replace": "y"}]
        broken = calibrate.Broken("b", "J01", "p", "", change)
        with pytest.raises(GateFault, match="not once"):
            calibrate.commit_broken(broken, source, tmp_path / find.replace(" ", ""))
