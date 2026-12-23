"""What a Docker-mode wizard passes into the container for policy, by option.

A Docker command passes the four JMO_POLICY_* variables by name (#1776), so a
container evaluates what is set where the command runs. `--skip-policies` asks
for no policy evaluation: then the command, the emitted script and the emitted
Makefile pass none of them, as before #1776, whatever is exported. And a
`--policy` name is still not passed into the container (#1775), so the wizard
says so rather than let a user believe the container evaluates it: when it
runs the command or shows it, and when it writes it into a script or a
Makefile.

The container evaluates what those variables and the jmo.yml in its own
working folder, /scan, set, with JMo's built-in policies. For a repository
target that jmo.yml is the target's own, mounted there; for an image or a URL
nothing is mounted there, and it is the one the image was built with.

JMO_DEDUP_THRESHOLD is no policy setting, so it goes into the container with
`--skip-policies` too (#2044).
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import scripts.cli.tool_manager  # noqa: F401  (patched below by name)
from scripts.cli import wizard
from scripts.cli.wizard import run_wizard
from scripts.cli.wizard_flows.command_builder import (
    POLICY_ENV_VARS,
    build_command_parts,
)
from scripts.cli.wizard_flows.config_models import WizardConfig
from scripts.cli.wizard_generators import JMO_DOCKER_IMAGE_FULL
from tests.conftest import skip_on_windows

EXPORTED = {
    "JMO_POLICY_ENABLED": "true",
    "JMO_POLICY_AUTO_EVALUATE": "true",
    "JMO_POLICY_DEFAULT_POLICIES": "zero-secrets",
    "JMO_POLICY_FAIL_ON_VIOLATION": "true",
}
NOTICE = "The --policy names are not passed into the container"


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name, value in EXPORTED.items():
        monkeypatch.setenv(name, value)
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    WizardConfig.set_db_path(None)
    yield repo
    WizardConfig.set_db_path(None)


def _wizard(repo: Path, **kwargs) -> int:
    return run_wizard(
        yes=True, target_type="repo", target=str(repo), use_docker=True, **kwargs
    )


def _passed(argv: list[str]) -> list[str]:
    """What each `-e` before the image passes into the container."""
    image = argv.index(JMO_DOCKER_IMAGE_FULL)
    return [argv[i + 1] for i in range(image) if argv[i] == "-e"]


@pytest.mark.parametrize("skip", [True, False], ids=["skip-policies", "no-flag"])
@patch("scripts.cli.wizard.execute_scan", return_value=0)
@patch("scripts.cli.wizard.check_tools_for_matrix", return_value=(True, []))
def test_skip_policies_passes_no_policy_setting_into_the_container(
    _tools, mock_scan, skip, project, tmp_path
):
    """The command the wizard runs, the script and the Makefile target, from
    `jmo wizard --docker` with all four variables exported."""
    assert _wizard(project, skip_policies=skip) == 0
    command = build_command_parts(mock_scan.call_args[0][0])
    script, make = tmp_path / "scan.sh", tmp_path / "Makefile.scan"
    assert _wizard(project, skip_policies=skip, emit_script=str(script)) == 0
    assert _wizard(project, skip_policies=skip, emit_make=str(make)) == 0

    for text in (
        " ".join(command),
        script.read_text(encoding="utf-8"),
        make.read_text(encoding="utf-8"),
    ):
        for name in POLICY_ENV_VARS:
            assert (name in text) is not skip, (name, text)


@patch("scripts.cli.wizard.execute_scan", return_value=0)
@patch("scripts.cli.wizard.check_tools_for_matrix", return_value=(True, []))
def test_skip_policies_still_passes_the_dedup_threshold_into_the_container(
    _tools, mock_scan, project
):
    """`jmo wizard --docker --skip-policies` turns the policies off, not the
    merging of findings: a threshold set for the scan still reaches it."""
    assert _wizard(project, skip_policies=True) == 0

    command = build_command_parts(mock_scan.call_args[0][0])
    assert _passed(command).count("JMO_DEDUP_THRESHOLD") == 1


@skip_on_windows  # a shell script cannot be started as `docker` there
def test_the_docker_run_that_the_wizard_starts_is_given_the_dedup_threshold(
    project, tmp_path, monkeypatch
):
    """The whole way, with a stand-in `docker` as the only program on PATH.

    Docker reads the value of a bare `-e NAME` from its own environment. So
    the container gets the threshold only when the name stands among Docker's
    options, before the image, and the variable reaches the `docker` that the
    wizard starts.
    """
    programs = tmp_path / "programs"
    programs.mkdir()
    docker = programs / "docker"
    docker.write_text(
        "#!/bin/sh\n"
        """printf '%s\\n' "$@" > "$0.argv"\n"""
        """printf '%s' "$JMO_DEDUP_THRESHOLD" > "$0.threshold"\n""",
        encoding="utf-8",
    )
    docker.chmod(0o755)
    monkeypatch.setenv("PATH", str(programs))
    monkeypatch.setenv("JMO_DEDUP_THRESHOLD", "0.55")
    config = WizardConfig()
    config.use_docker = True
    config.results_dir = str(tmp_path / "results")
    config.target.type = "repo"
    config.target.repo_mode = "repo"
    config.target.repo_path = str(project)

    assert wizard.execute_scan(config, yes=True, manager=MagicMock()) == 0

    argv = (programs / "docker.argv").read_text(encoding="utf-8").splitlines()
    assert _passed(argv).count("JMO_DEDUP_THRESHOLD") == 1
    assert (programs / "docker.threshold").read_text(encoding="utf-8") == "0.55"


@pytest.mark.parametrize(
    ("use_docker", "policies", "said"),
    [
        (True, ["zero-secrets"], True),
        (True, [], False),
        (False, ["zero-secrets"], False),
    ],
    ids=["docker-with-names", "docker-without", "native-with-names"],
)
@patch("scripts.cli.wizard._prompt_yes_no", return_value=False)
def test_a_docker_scan_given_policy_names_says_they_do_not_reach_it(
    _no, use_docker, policies, said, project, capsys
):
    """The container evaluates what the four variables and the jmo.yml in
    /scan set, so `--policy A` with `JMO_POLICY_DEFAULT_POLICIES=B` evaluates
    B there. Said before the command, also when it is not run now."""
    config = WizardConfig()
    config.use_docker = use_docker
    config.target.type = "repo"
    config.target.repo_mode = "repo"
    config.target.repo_path = str(project)
    config.policies = policies

    assert wizard.execute_scan(config, yes=False, manager=MagicMock()) == 0

    out = capsys.readouterr().out
    assert (NOTICE in out) is said
    if said:
        assert out.index(NOTICE) < out.index("Generated command:")


@patch("scripts.cli.wizard.execute_scan", return_value=0)
@patch("scripts.cli.wizard.check_tools_for_matrix", return_value=(True, []))
def test_skip_policies_wins_over_policy_in_docker_mode_too(_tools, mock_scan, project):
    """No names are kept, so there is nothing to say about them."""
    assert _wizard(project, policies=["zero-secrets"], skip_policies=True) == 0

    config = mock_scan.call_args[0][0]
    assert (config.skip_policies, config.policies) == (True, [])


@pytest.mark.parametrize("emit", ["emit_script", "emit_make"])
@pytest.mark.parametrize(
    ("use_docker", "policies", "said"),
    [
        (True, ["zero-secrets"], True),
        (True, None, False),
        (False, ["zero-secrets"], False),
    ],
    ids=["docker-with-names", "docker-without", "native-with-names"],
)
@patch("scripts.cli.wizard._check_policy_tools", return_value=(True, True))
@patch("scripts.cli.wizard.check_tools_for_matrix", return_value=(True, []))
def test_a_written_docker_command_given_policy_names_says_they_do_not_reach_it(
    _tools, _opa, emit, use_docker, policies, said, project, tmp_path, capsys
):
    """`--emit-script` and `--emit-make-target` return before the wizard
    shows a command, and the script or Makefile they write runs later, so the
    notice comes before the file is written. A native command carries the
    names (#1775): nothing to say there. The OPA check passes, as in Docker
    mode, so a native run keeps its names."""
    written = tmp_path / "written"

    assert (
        run_wizard(
            yes=True,
            target_type="repo",
            target=str(project),
            use_docker=use_docker,
            policies=policies,
            **{emit: str(written)},
        )
        == 0
    )

    out = capsys.readouterr().out
    assert (NOTICE in out) is said
    if said:
        assert out.index(NOTICE) < out.index("Generated:")
        assert "built-in policies" in out
    content = written.read_text(encoding="utf-8")
    assert ("--policy zero-secrets" in content) is (
        policies is not None and not use_docker
    )
