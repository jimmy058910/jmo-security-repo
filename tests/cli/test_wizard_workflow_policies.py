"""`jmo wizard --emit-gha FILE --policy NAME` writes a workflow that evaluates NAME.

The workflow left the names out (#1868). In Docker mode the wizard did not say so.
Outside it, the wizard looked for OPA on this machine, and dropped the names when
there was none, although the workflow runs on another machine. Now its scan step
runs `jmo ci` with each name, in both modes: a native workflow installs OPA with
`jmo tools install`, and the image has it.

A script and a Makefile run on this machine, so for them the check for OPA stays.
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

import scripts.cli.tool_manager  # noqa: F401  (patched below by name)
from scripts.cli import wizard
from scripts.cli.jmo import build_parser
from scripts.cli.wizard_flows.config_models import TargetConfig, WizardConfig
from tests.conftest import skip_on_windows

NAMES = ["zero-secrets", "our own rules"]
NOTICE = (
    "The workflow evaluates the --policy names, in place of the policies jmo.yml "
    "names, with JMo's built-in policies: your own policies in ~/.jmo/policies are "
    "not on the runner."
)

both_modes = pytest.mark.parametrize(
    "use_docker", [False, True], ids=["native", "docker"]
)


@pytest.fixture
def workflow(tmp_path, monkeypatch) -> Path:
    """Where the wizard writes the workflow, on a machine without OPA.

    Its folder is not there yet, so a run that writes nothing leaves no folder."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    WizardConfig.set_db_path(None)
    with (
        patch("scripts.cli.tool_manager.ToolManager"),
        patch("scripts.cli.wizard.check_tools_for_matrix", return_value=(True, [])),
        patch("scripts.cli.scan_utils.tool_exists", return_value=False),
    ):
        yield tmp_path / "workflows" / "security.yml"
    WizardConfig.set_db_path(None)


def _wizard(use_docker: bool, **kwargs) -> int:
    return wizard.run_wizard(
        yes=True, target_type="repo", target="repo", use_docker=use_docker, **kwargs
    )


def _run_text(workflow: Path) -> str:
    """The scan step's `run` text, as it stands in the written file.

    The file must be UTF-8: given its bytes, `yaml` would read UTF-16 too."""
    text = workflow.read_bytes().decode("utf-8")
    steps = yaml.safe_load(text)["jobs"]["security-scan"]["steps"]
    (run,) = [one["run"] for one in steps if one.get("name") == "Run Security Scan"]
    return run


def _scan_step(workflow: Path) -> list[str]:
    """The words of the scan step.

    A shell joins a line that ends in a backslash with the next one, and
    `shlex.split` does not. It takes any other line break for a space, where a
    shell ends the command: `test_a_real_shell_runs_jmo_once_with_each_name`
    holds that."""
    return shlex.split(_run_text(workflow).replace("\\\n", ""))


def _calls_of_jmo(run: str, folder: Path) -> list[list[bytes]]:
    """The arguments of each call of `jmo` when a real `bash -e`, as GitHub's
    runner starts a step with, runs the text `run`.

    A stand-in `jmo` is the only program on its PATH, so nothing real starts. It
    writes the number of its arguments and each argument, every one ended by a
    NUL, which no argument can hold."""
    jmo, calls, step = (folder / one for one in ("bin/jmo", "calls", "step.sh"))
    jmo.parent.mkdir(parents=True)
    jmo.write_bytes(b"""#!/bin/sh\nprintf '%s\\0' "$#" "$@" >> "$CALLS"\n""")
    jmo.chmod(0o755)
    step.write_bytes(run.encode())
    bash = shutil.which("bash")
    assert bash
    env = {"PATH": str(jmo.parent), "HOME": str(folder), "CALLS": str(calls)}

    done = subprocess.run(
        [bash, "-e", str(step)], cwd=folder, env=env, capture_output=True, timeout=60
    )

    assert done.returncode == 0, done.stderr
    fields = calls.read_bytes().split(b"\0")
    assert fields.pop() == b""
    made = []
    while fields:
        count = int(fields.pop(0))
        made.append(fields[:count])
        del fields[:count]
    return made


@both_modes
@pytest.mark.parametrize("fail_on", [None, "HIGH"], ids=["no-threshold", "threshold"])
def test_the_scan_step_is_jmo_ci_with_each_name(use_docker, fail_on, workflow):
    """Read by jmo's own parser: `jmo scan` has no --policy. A name with a space
    is one word, and the names come last."""
    assert (
        _wizard(use_docker, emit_gha=str(workflow), policies=NAMES, fail_on=fail_on)
        == 0
    )

    program, *argv = _scan_step(workflow)
    args = build_parser().parse_args(argv)
    assert (program, args.cmd, args.policies) == ("jmo", "ci", NAMES)
    assert (args.fail_on, args.repo) == (fail_on, ".")
    assert argv[-4:] == ["--policy", NAMES[0], "--policy", NAMES[1]]


@skip_on_windows  # no bash there, and a shell script cannot be started as `jmo`
@both_modes
@pytest.mark.parametrize("fail_on", [None, "HIGH"], ids=["no-threshold", "threshold"])
def test_a_real_shell_runs_jmo_once_with_each_name(
    use_docker, fail_on, workflow, tmp_path
):
    """In Docker mode the job runs in the image, so there too the step starts
    `jmo` itself. A line that lost its backslash would end the command, and jmo
    would run without the names."""
    given = {"policies": NAMES, "fail_on": fail_on}
    assert _wizard(use_docker, emit_gha=str(workflow), **given) == 0

    (words,) = _calls_of_jmo(_run_text(workflow), tmp_path / "runner")

    target, results = [b"--repo", b"."], [b"--results-dir", b"results"]
    assert words == [
        b"ci",
        *(results + target if use_docker else target + results),
        *([b"--fail-on", b"HIGH"] if fail_on else []),
        *(b"--policy", b"zero-secrets", b"--policy", b"our own rules"),
    ]
    args = build_parser().parse_args([word.decode() for word in words])
    assert (args.cmd, args.policies) == ("ci", NAMES)
    assert (args.fail_on, args.repo) == (fail_on, ".")


def test_the_wizard_that_asks_questions_keeps_the_names_without_opa_too(
    workflow, monkeypatch
):
    """Without `--yes` a missing OPA is a question. For a workflow it is not
    asked: `input` has no answer here, so asking fails the test."""
    target = TargetConfig()
    target.type = "repo"
    for name, value in {
        "stdin_closed": lambda: False,
        "select_execution_mode": lambda force_docker=False: False,
        "select_target_type": lambda: "repo",
        "configure_repo_target": lambda: target,
        "configure_advanced": lambda manager, tools: (None, None, ""),
        "review_and_confirm": lambda config, manager, tools: True,
    }.items():
        monkeypatch.setattr(wizard, name, value)
    monkeypatch.setattr(
        "scripts.cli.scan_utils.check_version_drift_before_scan",
        lambda *args, **kwargs: True,
    )

    assert wizard.run_wizard(emit_gha=str(workflow), policies=NAMES) == 0

    assert build_parser().parse_args(_scan_step(workflow)[1:]).policies == NAMES


@pytest.mark.parametrize("emit", ["emit_script", "emit_make"])
def test_a_script_or_a_makefile_still_drops_the_names_without_opa(
    emit, workflow, tmp_path, capsys
):
    """They run on this machine. Each wins over `--emit-gha` when both are given,
    and then no workflow is written."""
    written = tmp_path / "written"

    assert (
        _wizard(False, emit_gha=str(workflow), policies=NAMES, **{emit: str(written)})
        == 0
    )

    assert "continuing without policy evaluation" in capsys.readouterr().out
    content = written.read_text(encoding="utf-8")
    assert "jmo scan " in content
    assert "--policy" not in content
    assert not workflow.exists()


@both_modes
def test_the_wizard_says_what_the_workflow_evaluates(use_docker, workflow, capsys):
    assert _wizard(use_docker, emit_gha=str(workflow), policies=NAMES) == 0

    lines = capsys.readouterr().out.splitlines()
    (generated,) = [i for i, line in enumerate(lines) if "Generated:" in line]
    assert lines.count(NOTICE) == 1
    assert lines.index(NOTICE) < generated


@both_modes
def test_with_skip_policies_the_workflow_is_the_one_without_names(
    use_docker, workflow, capsys
):
    """And in neither case is there anything to say about the names."""
    assert _wizard(use_docker, emit_gha=str(workflow)) == 0
    without = workflow.read_bytes()

    assert (
        _wizard(use_docker, emit_gha=str(workflow), policies=NAMES, skip_policies=True)
        == 0
    )

    assert workflow.read_bytes() == without
    assert build_parser().parse_args(_scan_step(workflow)[1:]).cmd == "scan"
    assert "The workflow evaluates" not in capsys.readouterr().out


@both_modes
@pytest.mark.parametrize(
    ("name", "why"),
    [
        ("a${{ secrets.TOKEN }}", "GitHub Actions evaluates"),
        ("zero-secrets\ncurl h.example", "line break"),
        ("zero-secrets\rcurl h.example", "line break"),
    ],
    ids=["expression", "new-line", "carriage-return"],
)
def test_a_name_the_workflow_cannot_carry_is_refused_and_nothing_is_written(
    name, why, use_docker, workflow, capsys
):
    """GitHub puts a secret in place of an expression before the shell runs, and
    after a line break the rest of a name would be a command of its own."""
    assert _wizard(use_docker, emit_gha=str(workflow), policies=[name]) == 1

    out = capsys.readouterr().out
    assert why in out
    assert "The workflow evaluates" not in out
    assert not workflow.parent.exists()
