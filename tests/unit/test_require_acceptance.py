"""A release is refused unless `acceptance-release` passed on the tagged commit.

`release.yml` published any `v*` tag, whatever the acceptance gate said of its
commit. On 2bc967ea, the base of this change, every check the pull request showed
was green (`acceptance-pr` and its suffixes, `acceptance-selftest`) and the
release rule's `acceptance-release` was red: a tag there would have published.
`pre-release-check` now fetches the commit's check runs and gives them to
`scripts/dev/require_acceptance.py`, which refuses unless the newest
`acceptance-release` run finished green.

The first half tests that script on the API's answer as `gh api --paginate
--slurp` writes it. The second reads `release.yml`: where the step sits, how it
fetches, the job's token, and when the Docker Hub page is updated. The step, its
job and the job's condition are compared with the text written here, so that an
added key, command or comment fails a test. The `if:` expressions are evaluated
for each kind of run, by a small evaluator that knows only what they use and
fails on anything else.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts.dev import require_acceptance

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
SCRIPT = ROOT / "scripts" / "dev" / "require_acceptance.py"

SHA = "2bc967ea0cdfc673cc8a0d561932566d9db1f97e"
OTHER_SHA = "11496c09b2b09460134d6e5e8784f3bb64a31bd5"
NAME = "acceptance-release"
JOB_URL = "https://github.com/jimmy058910/jmo-security-repo/actions/runs/{}/job/{}"


# --- the script -------------------------------------------------------------


def _run(
    name: str = NAME,
    *,
    suite: int,
    run_id: int,
    conclusion: str | None = "success",
    status: str = "completed",
    sha: str = SHA,
    app: str = "github-actions",
    started: str | None = "2026-12-05T23:54:08Z",
) -> dict:
    """A check run, with the fields the API gives that the decision could use."""
    return {
        "id": run_id,
        "name": name,
        "head_sha": sha,
        "status": status,
        "conclusion": conclusion,
        "started_at": started,
        "completed_at": None if status != "completed" else "2026-12-06T00:05:00Z",
        "check_suite": {"id": suite},
        "app": {"slug": app},
        "html_url": JOB_URL.format(suite, run_id),
    }


def _decide(tmp_path, capsys, *pages, extra: tuple[str, ...] = ()) -> tuple[int, str]:
    """Write the pages as `gh api --paginate --slurp` does, and run the script."""
    path = tmp_path / "check-runs.json"
    slurped = [{"total_count": len(p), "check_runs": list(p)} for p in pages]
    path.write_bytes(json.dumps(slurped).encode("utf-8"))
    code = require_acceptance.main([str(path), SHA, *extra])
    return code, capsys.readouterr().out


def _base_commit_runs() -> list[dict]:
    """2bc967ea's acceptance runs as the API gave them on 2026-12-06."""
    pr, release = 128663794544, 128667795426
    return [
        _run(
            "acceptance-release-j14",
            suite=release,
            run_id=145877428310,
            conclusion="failure",
        ),
        _run(
            "acceptance-release",
            suite=release,
            run_id=145877428294,
            conclusion="failure",
        ),
        _run(
            "acceptance-release-j13",
            suite=release,
            run_id=145877428203,
            conclusion="failure",
        ),
        _run(
            "acceptance-release-j03",
            suite=release,
            run_id=145877428183,
            conclusion="failure",
        ),
        _run("acceptance-selftest", suite=release, run_id=145877427956),
        _run("acceptance-pr-j14", suite=pr, run_id=145872578703),
        _run("acceptance-pr", suite=pr, run_id=145872578688),
        _run("acceptance-pr-j13", suite=pr, run_id=145872578687),
        _run("acceptance-pr-j03", suite=pr, run_id=145872578685),
        _run("acceptance-selftest", suite=pr, run_id=145872578524),
    ]


def test_the_base_commit_is_refused_on_its_red_release_run(tmp_path, capsys) -> None:
    # Everything the pull request showed was green; the release rule was red.
    code, out = _decide(tmp_path, capsys, _base_commit_runs())
    assert code == 1
    assert "conclusion failure" in out
    assert JOB_URL.format(128667795426, 145877428294) in out
    assert "Fix the rows" in out
    assert len(out.strip().splitlines()) == 2


def test_a_green_acceptance_release_passes(tmp_path, capsys) -> None:
    code, out = _decide(tmp_path, capsys, [_run(suite=10, run_id=100)])
    assert code == 0
    assert "Passed" in out


def test_no_run_of_that_name_refuses(tmp_path, capsys) -> None:
    pr_only = [r for r in _base_commit_runs() if r["name"].startswith("acceptance-pr")]
    code, out = _decide(tmp_path, capsys, pr_only)
    assert code == 1
    assert "push to dev or main" in out
    assert "manual run of the Acceptance workflow" in out


def test_an_empty_answer_refuses(tmp_path, capsys) -> None:
    # What the API gives for a commit that never ran the gate.
    code, out = _decide(tmp_path, capsys, [])
    assert code == 1
    assert "No acceptance-release check run" in out


def test_suffixed_checks_alone_do_not_count(tmp_path, capsys) -> None:
    # Only the name without a suffix is required for now; its suffixes, and any
    # name that merely starts with it, stand in for nothing.
    suffixed = [
        _run(f"{NAME}{suffix}", suite=10, run_id=100 + i)
        for i, suffix in enumerate(("-j03", "-j13", "-j14", "x", " "))
    ]
    code, out = _decide(tmp_path, capsys, suffixed)
    assert code == 1
    assert "No acceptance-release check run" in out


def test_a_name_must_match_in_full_and_in_case(tmp_path, capsys) -> None:
    code, _ = _decide(tmp_path, capsys, [_run("Acceptance-Release", suite=1, run_id=1)])
    assert code == 1


# The newer suite and run started EARLIER here, and sits first in the file, so an
# order by time, by position or by age each picks the wrong one.
NEWER_RED_OLDER_GREEN = [
    _run(suite=200, run_id=2000, conclusion="failure", started="2026-12-01T00:00:00Z"),
    _run(suite=100, run_id=1000, conclusion="success", started="2026-12-05T00:00:00Z"),
]
NEWER_GREEN_OLDER_RED = [
    _run(suite=200, run_id=2000, conclusion="success", started="2026-12-01T00:00:00Z"),
    _run(suite=100, run_id=1000, conclusion="failure", started="2026-12-05T00:00:00Z"),
]


def test_an_older_green_suite_does_not_excuse_a_newer_red_one(tmp_path, capsys) -> None:
    code, out = _decide(tmp_path, capsys, NEWER_RED_OLDER_GREEN)
    assert code == 1
    assert JOB_URL.format(200, 2000) in out


def test_an_older_red_suite_does_not_block_a_newer_green_one(tmp_path, capsys) -> None:
    code, out = _decide(tmp_path, capsys, NEWER_GREEN_OLDER_RED)
    assert code == 0
    assert JOB_URL.format(200, 2000) in out


def test_the_suite_decides_before_the_run_id(tmp_path, capsys) -> None:
    # A run's id can be higher in an older suite: suite order comes first.
    runs = [
        _run(suite=200, run_id=10, conclusion="failure"),
        _run(suite=100, run_id=99, conclusion="success"),
    ]
    code, _ = _decide(tmp_path, capsys, runs)
    assert code == 1


@pytest.mark.parametrize(
    ("higher", "lower", "expected"),
    [("failure", "success", 1), ("success", "failure", 0)],
)
def test_in_one_suite_the_higher_run_id_decides(
    tmp_path, capsys, higher, lower, expected
) -> None:
    # Measured on 093a7858: a re-run's copy has the same suite and the same
    # started_at and completed_at as the run it copies, and a higher id.
    runs = [
        _run(suite=127152904020, run_id=143936705808, conclusion=lower),
        _run(suite=127152904020, run_id=143942660410, conclusion=higher),
    ]
    code, out = _decide(tmp_path, capsys, runs)
    assert code == expected
    assert JOB_URL.format(127152904020, 143942660410) in out


@pytest.mark.parametrize("status", ["queued", "in_progress"])
def test_an_unfinished_newest_run_refuses_after_an_older_success(
    tmp_path, capsys, status
) -> None:
    older = _run(suite=100, run_id=1000)
    newest = _run(suite=200, run_id=2000, status=status, conclusion=None, started=None)
    code, out = _decide(tmp_path, capsys, [older, newest])
    assert code == 1
    assert f"status {status}" in out
    assert "Wait for it to finish" in out
    assert "gh run rerun" in out


def test_status_is_read_even_where_the_conclusion_says_success(
    tmp_path, capsys
) -> None:
    # The API gives a null conclusion until a run completes; a run that is not
    # completed never passes, whatever its conclusion field holds.
    newest = _run(suite=200, run_id=2000, status="in_progress", conclusion="success")
    code, out = _decide(tmp_path, capsys, [newest])
    assert code == 1
    assert "Wait for it to finish" in out
    assert "Re-run that Acceptance run" not in out


@pytest.mark.parametrize("status", ["waiting", "requested", "pending", "mystery"])
def test_any_status_but_completed_refuses(tmp_path, capsys, status) -> None:
    code, out = _decide(tmp_path, capsys, [_run(suite=1, run_id=1, status=status)])
    assert code == 1
    assert "Wait for it to finish" in out


def test_a_completed_run_with_no_conclusion_refuses(tmp_path, capsys) -> None:
    code, out = _decide(tmp_path, capsys, [_run(suite=1, run_id=1, conclusion=None)])
    assert code == 1
    assert "conclusion null" in out
    assert "Re-run that Acceptance run" in out


@pytest.mark.parametrize(
    ("conclusion", "advice"),
    [
        ("failure", "Fix the rows"),
        ("cancelled", "Re-run that Acceptance run"),
        ("timed_out", "Re-run that Acceptance run"),
        ("stale", "Re-run that Acceptance run"),
        ("skipped", "Re-run that Acceptance run"),
        ("neutral", "Re-run that Acceptance run"),
        ("action_required", "Re-run that Acceptance run"),
        ("startup_failure", "Re-run that Acceptance run"),
        ("a_conclusion_not_yet_invented", "Re-run that Acceptance run"),
    ],
)
def test_every_other_conclusion_refuses(tmp_path, capsys, conclusion, advice) -> None:
    # GitHub's required checks also accept skipped and neutral. A release does not.
    code, out = _decide(
        tmp_path, capsys, [_run(suite=1, run_id=1, conclusion=conclusion)]
    )
    assert code == 1
    assert f"conclusion {conclusion}" in out
    assert advice in out
    if advice != "Fix the rows":
        assert JOB_URL.format(1, 1) in out
        assert "gh run rerun" in out


def test_no_advice_says_to_run_the_release_workflow_again(tmp_path, capsys) -> None:
    # A manual run without dry_run starts prepare-release, which bumps the version.
    # Starting the Acceptance workflow is allowed; starting any other is not.
    outs = []
    for conclusion in (None, "failure", "cancelled", "neutral"):
        _, out = _decide(
            tmp_path, capsys, [_run(suite=1, run_id=1, conclusion=conclusion)]
        )
        outs.append(out)
    for status in ("queued", "in_progress"):
        _, out = _decide(tmp_path, capsys, [_run(suite=1, run_id=1, status=status)])
        outs.append(out)
    outs.append(_decide(tmp_path, capsys, [])[1])
    outs.append(_decide(tmp_path, capsys, TIED_AND_DIFFERENT)[1])
    for out in outs:
        lowered = out.lower()
        assert "release.yml" not in lowered, out
        assert "the release workflow" not in lowered, out
        assert re.findall(r"workflow run\s+(\S+)", out) in ([], ["acceptance.yml"]), out


def test_no_run_names_how_to_keep_the_tag_and_how_to_move_on(tmp_path, capsys) -> None:
    # The tagged commit can be given its check by a manual run of the Acceptance
    # workflow from the tag; after it, the failed release jobs can be re-run.
    code, out = _decide(tmp_path, capsys, [], extra=("--release-run", "4242"))
    assert code == 1
    assert "gh workflow run acceptance.yml --ref <the tag>" in out
    assert "gh run rerun 4242 --failed" in out
    assert "tag a commit whose acceptance-release is already green" in out
    assert len(out.strip().splitlines()) == 2


def test_the_release_run_id_is_named_in_the_rerun_command(tmp_path, capsys) -> None:
    runs = [_run(suite=1, run_id=1, status="in_progress", conclusion=None)]
    _, out = _decide(tmp_path, capsys, runs, extra=("--release-run", "4242"))
    assert "gh run rerun 4242 --failed" in out


def test_a_run_from_another_app_is_ignored(tmp_path, capsys) -> None:
    alone = [_run(suite=1, run_id=1, app="some-other-app")]
    assert _decide(tmp_path, capsys, alone)[0] == 1
    # Newer and red, but not made by GitHub Actions: the Actions run decides.
    beside = [
        _run(suite=9, run_id=9, app="some-other-app", conclusion="failure"),
        _run(suite=1, run_id=1),
    ]
    assert _decide(tmp_path, capsys, beside)[0] == 0


def test_a_run_for_another_commit_refuses(tmp_path, capsys) -> None:
    code, out = _decide(tmp_path, capsys, [_run(suite=1, run_id=1, sha=OTHER_SHA)])
    assert code == 1
    assert "another commit" in out
    mixed = [_run(suite=1, run_id=1), _run(suite=2, run_id=2, sha=OTHER_SHA)]
    assert _decide(tmp_path, capsys, mixed)[0] == 1


def test_an_older_run_for_another_commit_refuses_too(tmp_path, capsys) -> None:
    # The newest run is green and for the commit; every run counted is checked.
    runs = [_run(suite=2, run_id=2), _run(suite=1, run_id=1, sha=OTHER_SHA)]
    code, out = _decide(tmp_path, capsys, runs)
    assert code == 1
    assert "another commit" in out


# One run twice, as pages fetched while it changes can hold it: the copy that
# comes first is green, so an order by position would pass the release.
TIED_AND_DIFFERENT = [
    _run(suite=7, run_id=70, status="completed", conclusion="success"),
    _run(suite=7, run_id=70, status="in_progress", conclusion=None),
]


def test_the_same_run_twice_decides_as_one(tmp_path, capsys) -> None:
    code, out = _decide(tmp_path, capsys, [_run(suite=7, run_id=70)] * 2)
    assert code == 0
    assert "Passed" in out


def test_the_same_run_twice_and_different_cannot_be_decided(tmp_path, capsys) -> None:
    for runs in (TIED_AND_DIFFERENT, TIED_AND_DIFFERENT[::-1]):
        code, out = _decide(tmp_path, capsys, runs, extra=("--release-run", "4242"))
        assert code == 2
        assert out.startswith("Cannot decide")
        assert "check suite 7 and run 70" in out
        assert "gh run rerun 4242 --failed" in out
        assert len(out.strip().splitlines()) == 2


def test_a_tie_with_another_commit_is_refused_as_another_commit(
    tmp_path, capsys
) -> None:
    # The commit check comes first, tied or not.
    runs = [_run(suite=7, run_id=70), _run(suite=7, run_id=70, sha=OTHER_SHA)]
    code, out = _decide(tmp_path, capsys, runs)
    assert code == 1
    assert "another commit" in out


@pytest.mark.parametrize(
    ("first_page", "second_page", "expected"),
    [
        ([_run(suite=1, run_id=1)], [_run(suite=2, run_id=2, conclusion="failure")], 1),
        ([_run(suite=1, run_id=1, conclusion="failure")], [_run(suite=2, run_id=2)], 0),
    ],
)
def test_every_page_is_read(
    tmp_path, capsys, first_page, second_page, expected
) -> None:
    filler = [_run("unrelated", suite=1, run_id=i) for i in range(10, 108)]
    code, _ = _decide(tmp_path, capsys, filler + first_page, second_page)
    assert code == expected


def test_a_missing_file_cannot_be_read(tmp_path, capsys) -> None:
    assert require_acceptance.main([str(tmp_path / "absent.json"), SHA]) == 2
    assert "Cannot decide" in capsys.readouterr().out


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"\n",
        # `gh api --paginate` without --slurp: pages glued as `}{`.
        b'{"total_count":2,"check_runs":[]}{"total_count":2,"check_runs":[]}',
        # One page, as `gh api` writes without --paginate --slurp.
        b'{"total_count":0,"check_runs":[]}',
        b"[]",
        b'[{"total_count":0}]',
        b'[{"check_runs":{}}]',
        b'[{"check_runs":["x"]}]',
        b"\xff\xfe",
    ],
)
def test_text_that_is_not_the_apis_answer_cannot_be_read(tmp_path, content) -> None:
    path = tmp_path / "check-runs.json"
    path.write_bytes(content)
    assert require_acceptance.main([str(path), SHA]) == 2


def test_very_deep_nesting_cannot_be_read(tmp_path, capsys) -> None:
    # json.loads raises RecursionError here, which is not a JSONDecodeError.
    path = tmp_path / "check-runs.json"
    path.write_bytes(b"[" * 100_000 + b"]" * 100_000)
    assert require_acceptance.main([str(path), SHA]) == 2
    assert "is not one JSON document" in capsys.readouterr().out


def test_an_integer_too_long_to_convert_cannot_be_read(tmp_path, capsys) -> None:
    # Past the limit, json.loads raises ValueError, which is not a
    # JSONDecodeError. The runner's Python has the default limit, 4300 digits:
    # it is set here so that PYTHONINTMAXSTRDIGITS cannot change the test.
    path = tmp_path / "check-runs.json"
    path.write_bytes(b'[{"check_runs": [{"id": ' + b"9" * 5000 + b"}]}]")
    limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(4300)
    try:
        assert require_acceptance.main([str(path), SHA]) == 2
    finally:
        sys.set_int_max_str_digits(limit)
    assert "is not one JSON document" in capsys.readouterr().out


@pytest.mark.parametrize("missing", ["id", "check_suite"])
def test_a_counted_run_with_no_order_cannot_be_read(tmp_path, capsys, missing) -> None:
    run = _run(suite=1, run_id=1)
    run[missing] = None
    assert _decide(tmp_path, capsys, [run])[0] == 2


@pytest.mark.parametrize("commit", [SHA[:8], SHA.upper(), "", f"{SHA}0"])
def test_the_commit_must_be_a_full_sha(tmp_path, commit) -> None:
    path = tmp_path / "check-runs.json"
    path.write_bytes(json.dumps([{"check_runs": [_run(suite=1, run_id=1)]}]).encode())
    assert require_acceptance.main([str(path), commit]) == 2


def test_the_script_run_as_a_program_exits_with_its_decision(tmp_path) -> None:
    # The step runs this file with python3, and its exit code, not its output,
    # decides whether the step fails.
    red = tmp_path / "red.json"
    red.write_bytes(
        json.dumps(
            [{"check_runs": [_run(suite=1, run_id=1, conclusion="failure")]}]
        ).encode("utf-8")
    )
    green = tmp_path / "green.json"
    green.write_bytes(
        json.dumps([{"check_runs": [_run(suite=1, run_id=1)]}]).encode("utf-8")
    )
    for path, expected in ((red, 1), (tmp_path / "absent.json", 2), (green, 0)):
        done = subprocess.run(
            [sys.executable, str(SCRIPT), str(path), SHA],
            capture_output=True,
            timeout=60,
            check=False,
        )
        assert done.returncode == expected, (path.name, done.stdout, done.stderr)


def test_the_script_needs_only_the_standard_library() -> None:
    # The step runs it with the runner's python3, before anything is installed.
    tree = ast.parse(SCRIPT.read_bytes().decode("utf-8"))
    imported = {
        alias.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    } | {
        node.module.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module
    }
    assert imported - {"__future__"} <= set(sys.stdlib_module_names), imported


# --- release.yml --------------------------------------------------------------


def _jobs() -> dict:
    return yaml.safe_load(WORKFLOW.read_bytes().decode("utf-8"))["jobs"]


def _guard() -> tuple[list[dict], dict]:
    steps = _jobs()["pre-release-check"]["steps"]
    found = [s for s in steps if "require_acceptance.py" in s.get("run", "")]
    assert len(found) == 1, "pre-release-check must run require_acceptance.py once"
    return steps, found[0]


def _commands(run: str) -> list[str]:
    """The step's shell commands, continuation lines joined, comments left out."""
    joined = re.sub(r"\\\n\s*", " ", run.replace("\r\n", "\n"))
    lines = (line.strip() for line in joined.splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def test_the_guard_runs_directly_after_the_checkout() -> None:
    # Before uv, the venv and the tool installs: a refusal costs seconds.
    steps, guard = _guard()
    assert steps[0].get("uses", "").startswith("actions/checkout@")
    assert steps[1] is guard


def test_the_checkout_step_has_no_settings_of_its_own() -> None:
    # With a repository or a ref, the guard would run another tree's script. The
    # version after the @ is left free: Dependabot raises it.
    steps, _ = _guard()
    assert sorted(steps[0]) == ["name", "uses"]
    assert steps[0]["uses"].startswith("actions/checkout@")


def test_the_fetch_goes_to_a_file_and_the_script_reads_that_file() -> None:
    # The step's shell is `bash -e` without pipefail: a failed fetch piped into
    # the script would be judged on an empty answer instead of failing the step.
    _, guard = _guard()
    assert "|" not in guard["run"]
    commands = _commands(guard["run"])
    fetch = [c for c in commands if c.startswith("gh api ")]
    judge = [c for c in commands if "require_acceptance.py" in c]
    assert len(fetch) == 1 and len(judge) == 1, commands
    written = re.search(r'>\s*"(\$RUNNER_TEMP/[^"]+)"\s*$', fetch[0])
    assert written, fetch[0]
    assert judge[0].startswith(
        f'python3 scripts/dev/require_acceptance.py "{written[1]}" '
    )


def test_the_fetch_is_a_get_of_every_run_of_that_name() -> None:
    _, guard = _guard()
    fetch = next(c for c in _commands(guard["run"]) if c.startswith("gh api "))
    words = fetch.split()
    assert "--paginate" in words and "--slurp" in words
    url = re.search(r'"(repos/[^"]+/check-runs\?[^"]+)"', fetch)
    assert url, fetch
    query = set(url[1].split("?", 1)[1].split("&"))
    assert query == {"filter=all", "check_name=acceptance-release", "per_page=100"}
    # Any field makes `gh api` send a POST.
    for flag in ("-f", "-F", "--field", "--raw-field", "-X", "--method", "--input"):
        assert flag not in words, flag


def test_the_commit_is_github_sha_passed_through_env() -> None:
    _, guard = _guard()
    env = guard.get("env", {})
    names = [
        k for k, v in env.items() if re.fullmatch(r"\$\{\{\s*github\.sha\s*\}\}", v)
    ]
    assert len(names) == 1, env
    for command in _commands(guard["run"]):
        assert re.search(rf"\$\{{?{names[0]}\b", command), command


def test_the_guard_has_a_token_and_no_expression_in_its_script() -> None:
    _, guard = _guard()
    assert guard.get("env", {}).get("GH_TOKEN") in (
        "${{ secrets.GITHUB_TOKEN }}",
        "${{ github.token }}",
    )
    assert "${{" not in guard["run"]


def test_pre_release_check_holds_only_contents_and_checks_read() -> None:
    # A job's block replaces the workflow's: packages, id-token and
    # security-events write are not this job's to use.
    assert _jobs()["pre-release-check"]["permissions"] == {
        "contents": "read",
        "checks": "read",
    }


# The tests below allow only what is there: the step's keys, its script and
# its env, the job's keys and its condition, each compared whole, so that a
# change nobody listed fails too. Every test above this line passed with
# continue-on-error or an if: on this step, with `; exit 0` after the script,
# and with a comment line that ends in a backslash before a line `exit 0`.

GUARD_RUN = (
    "gh api --paginate --slurp \\\n"
    '  "repos/${GITHUB_REPOSITORY}/commits/${TAGGED_COMMIT}/check-runs'
    '?filter=all&check_name=acceptance-release&per_page=100" \\\n'
    '  > "$RUNNER_TEMP/acceptance-check-runs.json"\n'
    "python3 scripts/dev/require_acceptance.py "
    '"$RUNNER_TEMP/acceptance-check-runs.json" \\\n'
    '  "$TAGGED_COMMIT" --release-run "$GITHUB_RUN_ID"\n'
)


def test_the_guard_step_has_only_a_name_its_env_and_its_script() -> None:
    _, guard = _guard()
    assert sorted(guard) == ["env", "name", "run"]


def test_the_guard_step_runs_exactly_this_script() -> None:
    # The whole text as the YAML parser gives it, and not the commands read out
    # of it: Bash does not continue a comment line that ends in a backslash.
    _, guard = _guard()
    assert guard["run"] == GUARD_RUN


def test_the_guard_step_env_is_exactly_its_token_and_the_commit() -> None:
    _, guard = _guard()
    assert guard["env"] == {
        "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
        "TAGGED_COMMIT": "${{ github.sha }}",
    }


def test_nothing_around_the_guard_step_changes_how_it_runs() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_bytes().decode("utf-8"))
    job = workflow["jobs"]["pre-release-check"]
    assert "continue-on-error" not in job
    assert "defaults" not in job
    # No env, shell, container or strategy of the job's own reaches the step.
    assert sorted(job) == [
        "if",
        "name",
        "permissions",
        "runs-on",
        "steps",
        "timeout-minutes",
    ]
    assert "defaults" not in workflow


def test_the_workflow_env_holds_only_its_seven_entries() -> None:
    # The workflow's env reaches every step, the guard step too. Only the names
    # are pinned; the values may change.
    workflow = yaml.safe_load(WORKFLOW.read_bytes().decode("utf-8"))
    assert sorted(workflow["env"]) == [
        "AWS_REGION",
        "IMAGE_NAME_DOCKERHUB",
        "IMAGE_NAME_ECR_PUBLIC",
        "IMAGE_NAME_GHCR",
        "REGISTRY_DOCKERHUB",
        "REGISTRY_ECR_PUBLIC",
        "REGISTRY_GHCR",
    ]


def test_pre_release_check_runs_for_every_version_tag_and_nothing_else() -> None:
    # pypi-publish needs this job's success, so where it is skipped nothing is
    # published; where it runs for more refs, the guard judges more than tags.
    assert _jobs()["pre-release-check"]["if"] == "startsWith(github.ref, 'refs/tags/v')"


# A small evaluator for the `if:` expressions below, for exactly what they use.
# Anything else raises, so a change that brings in an operator, a function or a
# context it does not know fails the tests instead of being misread.
_TOKEN = re.compile(
    r"\s*(?:(?P<op>&&|\|\||==|!|\(|\)|,)|(?P<str>'(?:[^']|'')*')"
    r"|(?P<word>[A-Za-z_][A-Za-z0-9_.-]*))"
)


def _tokens(text: str) -> list[tuple[str, str]]:
    found, at = [], 0
    text = text.strip()
    while at < len(text):
        m = _TOKEN.match(text, at)
        if not m or m.end() == at:
            raise ValueError(f"the evaluator does not know {text[at:]!r}")
        kind = m.lastgroup
        found.append((kind, m[kind]))
        at = m.end()
        while at < len(text) and text[at].isspace():
            at += 1
    return found


def _truthy(value) -> bool:
    return value not in (None, False, 0, "")


def _equal(a, b) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.casefold() == b.casefold()
    if type(a) is type(b):
        return a == b

    # GitHub compares values of different types as numbers: null and false are 0.
    def number(v):
        if v is None:
            return 0
        if isinstance(v, bool):
            return int(v)
        try:
            return float(v)
        except (TypeError, ValueError):
            return float("nan")

    return number(a) == number(b)


def evaluate(expression: str, context: dict):
    """GitHub's value of `expression`, for the parts of the language listed in
    the brief: always(), &&, ||, !, ==, startsWith, true/false, and the
    contexts given. Unknown names raise KeyError, unknown syntax ValueError."""
    tokens = _tokens(expression)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else (None, None)

    def take(expected=None):
        nonlocal pos
        token = peek()
        if token[0] is None or (expected and token[1] != expected):
            raise ValueError(f"expected {expected!r} at token {pos} of {expression!r}")
        pos += 1
        return token

    def either():
        value = both()
        while peek()[1] == "||":
            take()
            right = both()
            value = value if _truthy(value) else right
        return value

    def both():
        value = equals()
        while peek()[1] == "&&":
            take()
            right = equals()
            value = right if _truthy(value) else value
        return value

    def equals():
        value = negation()
        if peek()[1] == "==":
            take()
            value = _equal(value, negation())
        return value

    def negation():
        if peek()[1] == "!":
            take()
            return not _truthy(negation())
        return primary()

    def primary():
        kind, text = take()
        if text == "(":
            value = either()
            take(")")
            return value
        if kind == "str":
            return text[1:-1].replace("''", "'")
        if kind != "word":
            raise ValueError(f"unexpected {text!r} in {expression!r}")
        if peek()[1] == "(":
            take("(")
            args = []
            while peek()[1] != ")":
                args.append(either())
                if peek()[1] == ",":
                    take(",")
            take(")")
            if text == "always" and not args:
                return True
            if text == "startsWith" and len(args) == 2:
                a, b = ("" if v is None else str(v) for v in args)
                return a.casefold().startswith(b.casefold())
            raise ValueError(f"the evaluator does not know {text}()")
        literals = {"true": True, "false": False}
        if text in literals:
            return literals[text]
        return context[text]

    value = either()
    if pos != len(tokens):
        raise ValueError(f"unread tokens in {expression!r}: {tokens[pos:]}")
    return value


def _condition(job: str) -> str:
    text = _jobs()[job]["if"]
    text = text.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    # Without a status function GitHub adds success(), which this does not model.
    assert "always()" in text, f"{job}'s if: no longer calls always()"
    return text


TAG, BRANCH = "refs/tags/v2.0.0", "refs/heads/main"


def _context(event, ref, pre, merge, dry_run) -> dict:
    return {
        "github.event_name": event,
        "github.ref": ref,
        "inputs.dry_run": dry_run,
        "needs.pre-release-check.result": pre,
        "needs.docker-merge.result": merge,
    }


@pytest.mark.parametrize(
    ("event", "ref", "pre", "merge", "dry_run", "runs"),
    [
        pytest.param("push", TAG, "success", "success", None, True, id="tag-green"),
        pytest.param(
            "push", TAG, "failure", "skipped", None, False, id="tag-check-failed"
        ),
        pytest.param(
            "workflow_dispatch",
            BRANCH,
            "skipped",
            "skipped",
            False,
            True,
            id="version-bump",
        ),
        pytest.param(
            "workflow_dispatch",
            BRANCH,
            "skipped",
            "success",
            True,
            False,
            id="dry-branch",
        ),
        pytest.param(
            "workflow_dispatch",
            TAG,
            "success",
            "success",
            True,
            False,
            id="dry-tag-pass",
        ),
        pytest.param(
            "workflow_dispatch",
            TAG,
            "failure",
            "success",
            True,
            False,
            id="dry-tag-fail",
        ),
        pytest.param(
            "push", TAG, "cancelled", "skipped", None, False, id="tag-cancelled"
        ),
        # A manual run without dry_run, from a v* tag: pre-release-check runs,
        # and docker-merge follows pypi-publish, which needs its success.
        pytest.param(
            "workflow_dispatch",
            TAG,
            "success",
            "success",
            False,
            True,
            id="manual-tag-pass",
        ),
        pytest.param(
            "workflow_dispatch",
            TAG,
            "failure",
            "skipped",
            False,
            False,
            id="manual-tag-fail",
        ),
    ],
)
def test_docker_hub_readme_stays_away_from_a_refused_release(
    event, ref, pre, merge, dry_run, runs
) -> None:
    job = _jobs()["docker-hub-readme"]
    needs = job["needs"] if isinstance(job["needs"], list) else [job["needs"]]
    assert "pre-release-check" in needs
    condition = _condition("docker-hub-readme")
    assert (
        _truthy(evaluate(condition, _context(event, ref, pre, merge, dry_run))) is runs
    )


@pytest.mark.parametrize(
    ("event", "pre", "dry_run", "runs"),
    [
        ("push", "success", None, True),
        ("push", "failure", None, False),
        ("push", "cancelled", None, False),
        ("push", "skipped", None, False),
        # The dry run ignores pre-release-check, as it did before this change.
        ("workflow_dispatch", "failure", True, True),
        # A manual run from a v* tag without dry_run: not after the guard failed.
        ("workflow_dispatch", "failure", False, False),
    ],
)
def test_pypi_publish_still_requires_pre_release_check(
    event, pre, dry_run, runs
) -> None:
    condition = _condition("pypi-publish")
    assert "needs.pre-release-check.result == 'success'" in " ".join(condition.split())
    context = _context(event, TAG, pre, "skipped", dry_run)
    assert _truthy(evaluate(condition, context)) is runs


@pytest.mark.parametrize(
    "expression",
    [
        "needs.pre-release-check.result != 'failure'",
        "success()",
        "contains(github.ref, 'v')",
        "github.actor == 'x'",
        "always() && (github.ref",
        "always() & true",
    ],
)
def test_the_evaluator_refuses_what_it_does_not_know(expression) -> None:
    context = _context("push", TAG, "success", "success", None)
    with pytest.raises((KeyError, ValueError)):
        evaluate(expression, context)


def test_the_evaluator_reads_a_null_input_as_github_does() -> None:
    # On a push, `inputs` is empty: !inputs.dry_run is true, and null == true is not.
    context = _context("push", TAG, "success", "success", None)
    assert evaluate("!inputs.dry_run", context) is True
    assert evaluate("inputs.dry_run == true", context) is False
    assert evaluate("startsWith(github.ref, 'refs/tags/v')", context) is True
