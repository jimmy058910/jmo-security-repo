"""
Tests for wizard_generators.py - Artifact generation functions.

Coverage targets:
- generate_makefile_target
- generate_shell_script basic generation
- generate_github_actions with Docker and native modes
- generate_github_actions with all target types (repo, image, url, iac, gitlab, k8s)
- Proper escaping and formatting in generated files
- Environment variable handling
- Secrets detection and setup steps

There are no scan profiles (v2.0.0): nothing here selects one, and threads /
timeout defaults come from jmo.yml's top level (or 4 / 600), not a profile.
"""

import os
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from scripts.cli.wizard_generators import (
    JMO_DOCKER_IMAGE_FULL,
    generate_github_actions,
    generate_makefile_target,
    generate_shell_script,
)
from scripts.core.tool_registry import TOOL_MATRIX
from tests.conftest import run_jmo_command, skip_on_windows


# Mock config classes
@dataclass
class MockTarget:
    """Mock target configuration."""

    type: str = "repo"
    repo_mode: str = "repo"
    image_name: str | None = None
    images_file: str = ""
    url: str | None = None
    urls_file: str = ""
    api_spec: str = ""
    iac_type: str | None = None
    iac_path: str = ""
    gitlab_repo: str | None = None
    gitlab_url: str = "https://gitlab.com"
    k8s_context: str | None = None
    k8s_namespace: str = ""
    k8s_all_namespaces: bool = False


@dataclass
class MockConfig:
    """Mock wizard configuration."""

    threads: int | None = None
    timeout: int | None = None
    fail_on: str | None = None
    use_docker: bool = False
    policies: list[str] = field(default_factory=list)
    target: MockTarget = field(default_factory=MockTarget)


# Fixtures
@pytest.fixture
def mock_config():
    """Create mock wizard configuration."""
    return MockConfig()


# generate_makefile_target tests
def test_generate_makefile_target_repo_workflow(mock_config):
    """Test Makefile generation for repo workflow."""
    result = generate_makefile_target(mock_config, "jmo scan --repo .")

    assert ".PHONY: security-scan" in result
    assert ".PHONY: security-report" in result
    assert ".PHONY: security-clean" in result
    assert "jmo scan --repo ." in result
    assert "jmo report ./results" in result
    assert "rm -rf results/" in result


def test_generate_makefile_target_selects_no_profile(mock_config):
    """The Makefile names no profile, in a command or in its help text."""
    result = generate_makefile_target(mock_config, "jmo scan --repo .")

    assert "--profile" not in result
    assert "profile" not in result.lower()


# generate_shell_script tests
def test_generate_shell_script_basic(mock_config):
    """Test basic shell script generation."""
    result = generate_shell_script(mock_config, "jmo scan --repo .")

    assert "#!/usr/bin/env bash" in result
    assert "set -euo pipefail" in result
    assert "jmo scan --repo ." in result


def test_generate_shell_script_multiline_command(mock_config):
    """Test shell script with multiline command."""
    command = "jmo scan --repo . \\\n  --threads 4 \\\n  --timeout 600"
    result = generate_shell_script(mock_config, command)

    assert "#!/usr/bin/env bash" in result
    assert command in result


# generate_github_actions tests
def test_generate_github_actions_docker_mode(mock_config):
    """Test GitHub Actions generation with Docker mode."""
    mock_config.use_docker = True
    mock_config.threads = 4
    mock_config.timeout = 600

    result = generate_github_actions(mock_config)

    assert "name: Security Scan" in result
    assert "runs-on: ubuntu-latest" in result
    assert "container:" in result
    assert f"image: {JMO_DOCKER_IMAGE_FULL}" in result
    assert "jmo scan --results-dir results" in result
    assert "--profile-name" not in result
    assert "--threads 4" in result
    assert "--timeout 600" in result
    assert "upload-artifact@v7" in result
    assert "upload-sarif@v4" in result


def test_generate_github_actions_docker_mode_with_image(mock_config):
    """Test GitHub Actions Docker mode with image target."""
    mock_config.use_docker = True
    mock_config.target.type = "image"
    mock_config.target.image_name = "nginx:latest"

    result = generate_github_actions(mock_config)

    assert "--image nginx:latest" in result


def test_generate_github_actions_docker_mode_with_url(mock_config):
    """Test GitHub Actions Docker mode with URL target."""
    mock_config.use_docker = True
    mock_config.target.type = "url"
    mock_config.target.url = "https://example.com"

    result = generate_github_actions(mock_config)

    assert "--url https://example.com" in result


def test_generate_github_actions_docker_mode_with_fail_on(mock_config):
    """A threshold makes the Docker workflow run `jmo ci`, which defines --fail-on.

    `jmo scan` does not: `--fail-on HIGH` there resolves as a prefix of
    `--fail-on-store-error` and leaves HIGH unrecognised, so the job exits 2.
    """
    mock_config.use_docker = True
    mock_config.fail_on = "HIGH"

    result = generate_github_actions(mock_config)

    assert "jmo ci --results-dir results" in result
    assert "jmo scan" not in result
    assert "--fail-on HIGH" in result


def test_generate_github_actions_native_mode_repo(mock_config):
    """Test GitHub Actions generation with native mode (repo)."""
    mock_config.use_docker = False
    mock_config.target.type = "repo"
    mock_config.target.repo_mode = "repos-dir"

    result = generate_github_actions(mock_config)

    assert "name: Security Scan" in result
    assert "runs-on: ubuntu-latest" in result
    assert "container:" not in result  # No container in native mode
    assert "setup-python@v7" in result  # its version: the test below
    assert "Install Security Tools" in result
    assert "jmo scan" in result
    # The checkout itself: `--repos-dir .` scanned each subdirectory of it as a
    # repository and never the root's files.
    assert "--repo ." in result
    assert "--repos-dir" not in result
    assert "--profile-name" not in result
    # Tools comment lists the whole matrix, derived rather than typed
    assert f"# Tools: {', '.join(TOOL_MATRIX)}" in result


def test_the_native_workflow_installs_jmo_with_yara_x(mock_config):
    """yara-x is the `[yara]` extra (decided 2026-11-05, #1577): a workflow that
    installs bare `jmo-security` runs every scan without it."""
    import shlex

    from packaging.requirements import Requirement

    mock_config.use_docker = False
    steps = yaml.safe_load(generate_github_actions(mock_config))["jobs"][
        "security-scan"
    ]["steps"]
    (install,) = [s for s in steps if s.get("name") == "Install JMo Security"]

    words = shlex.split(install["run"])
    assert words[:2] == ["pip", "install"]
    requirement = Requirement(words[2])
    assert requirement.name == "jmo-security"
    assert requirement.extras == {"yara"}


def test_the_native_workflow_installs_the_scanners(mock_config):
    """Its "Install Security Tools" step held only comments.

    So the scan step found no scanner and stopped ("None of the requested
    tools are installed"), or scanned with whatever the runner happened to have.
    """
    import shlex

    import yaml

    from scripts.cli.jmo import build_parser

    mock_config.use_docker = False
    mock_config.target.type = "repo"

    steps = yaml.safe_load(generate_github_actions(mock_config))["jobs"][
        "security-scan"
    ]["steps"]
    run = next(s["run"] for s in steps if s.get("name") == "Install Security Tools")
    commands = [
        ln.strip()
        for ln in run.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]

    assert commands, "the install step runs nothing"
    for command in commands:
        argv = shlex.split(command)
        assert argv[0] == "jmo", command
        parsed = build_parser().parse_args(argv[1:])
        assert (parsed.cmd, parsed.tools_command) == ("tools", "install")
        assert parsed.yes is True, "a CI job cannot answer a prompt"


def test_the_native_workflow_installs_a_python_the_package_supports(mock_config):
    """It set up Python 3.11 for a package that requires 3.12, so its
    `pip install jmo-security` could never succeed. The floor is read from
    pyproject.toml, so the next bump cannot leave the template behind.
    """
    import re
    import tomllib
    from pathlib import Path

    pyproject = Path(__file__).parents[2] / "pyproject.toml"
    requires = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"][
        "requires-python"
    ]
    floor = tuple(int(n) for n in re.fullmatch(r">=(\d+)\.(\d+)", requires).groups())
    mock_config.use_docker = False
    mock_config.target.type = "repo"

    result = generate_github_actions(mock_config)

    pinned = re.search(r"python-version: '(\d+)\.(\d+)'", result)
    assert pinned, "no python-version in the native workflow"
    assert tuple(int(n) for n in pinned.groups()) >= floor, (
        f"workflow sets up Python {'.'.join(pinned.groups())}, "
        f"package requires {requires}"
    )


def test_generate_github_actions_native_mode_single_repo(mock_config):
    """Test GitHub Actions native mode with single repo."""
    mock_config.use_docker = False
    mock_config.target.type = "repo"
    mock_config.target.repo_mode = "repo"

    result = generate_github_actions(mock_config)

    assert "--repo ." in result


def test_generate_github_actions_native_mode_image(mock_config):
    """Test GitHub Actions native mode with image target."""
    mock_config.use_docker = False
    mock_config.target.type = "image"
    mock_config.target.image_name = "myapp:latest"

    result = generate_github_actions(mock_config)

    assert "--image myapp:latest" in result


def test_generate_github_actions_native_mode_url(mock_config):
    """Test GitHub Actions native mode with URL target."""
    mock_config.use_docker = False
    mock_config.target.type = "url"
    mock_config.target.url = "https://api.example.com"

    result = generate_github_actions(mock_config)

    assert "--url https://api.example.com" in result


def test_generate_github_actions_native_mode_iac_terraform(mock_config):
    """Test GitHub Actions native mode with IaC (Terraform) target."""
    mock_config.use_docker = False
    mock_config.target.type = "iac"
    mock_config.target.iac_type = "terraform"
    mock_config.target.iac_path = "infra/stack.yaml"

    result = generate_github_actions(mock_config)

    assert "--terraform-state infra/stack.yaml" in result


def test_generate_github_actions_native_mode_iac_cloudformation(mock_config):
    """Test GitHub Actions native mode with IaC (CloudFormation) target."""
    mock_config.use_docker = False
    mock_config.target.type = "iac"
    mock_config.target.iac_type = "cloudformation"
    mock_config.target.iac_path = "infra/stack.yaml"

    result = generate_github_actions(mock_config)

    assert "--cloudformation infra/stack.yaml" in result


def test_generate_github_actions_native_mode_iac_k8s_manifest(mock_config):
    """Test GitHub Actions native mode with IaC (K8s manifest) target."""
    mock_config.use_docker = False
    mock_config.target.type = "iac"
    mock_config.target.iac_type = "k8s-manifest"
    mock_config.target.iac_path = "infra/stack.yaml"

    result = generate_github_actions(mock_config)

    assert "--k8s-manifest infra/stack.yaml" in result


def test_generate_github_actions_native_mode_gitlab(mock_config):
    """Test GitHub Actions native mode with GitLab target."""
    mock_config.use_docker = False
    mock_config.target.type = "gitlab"
    mock_config.target.gitlab_repo = "myorg/myrepo"

    result = generate_github_actions(mock_config)

    assert "--gitlab-repo myorg/myrepo" in result
    assert "Configure GitLab Access" in result
    assert "GITLAB_TOKEN: ${{ secrets.GITLAB_TOKEN }}" in result
    assert "NOTE: Add GITLAB_TOKEN secret" in result


def _native_scan_command(config) -> str:
    """The native workflow's scan step, as its shell receives it."""
    workflow = yaml.safe_load(generate_github_actions(config))
    steps = workflow["jobs"]["security-scan"]["steps"]
    run = next(s["run"] for s in steps if s.get("name") == "Run Security Scan")
    return run.replace("\\\n", " ")


def _native_scan_argv(config) -> list[str]:
    """The `jmo` argv of the native workflow's scan step, as its shell lexes it."""
    return shlex.split(_native_scan_command(config))


def _gitlab_config(mock_config, url):
    mock_config.use_docker = False
    mock_config.target.type = "gitlab"
    mock_config.target.gitlab_repo = "dev/app"
    mock_config.target.gitlab_url = url
    return mock_config


def test_generate_github_actions_native_mode_gitlab_keeps_a_self_hosted_url(
    mock_config,
):
    """Without `--gitlab-url` the workflow cloned `dev/app` from gitlab.com and
    offered it the self-hosted instance's token."""
    argv = _native_scan_argv(_gitlab_config(mock_config, "https://gitlab.example.test"))

    assert argv[argv.index("--gitlab-url") + 1] == "https://gitlab.example.test"
    assert argv[argv.index("--gitlab-repo") + 1] == "dev/app"


def test_generate_github_actions_native_mode_gitlab_emits_the_url_a_scan_clones_from(
    mock_config,
):
    argv = _native_scan_argv(
        _gitlab_config(mock_config, "  gitlab.example.test:8443/gl/ ")
    )

    assert argv[argv.index("--gitlab-url") + 1] == "https://gitlab.example.test:8443/gl"


@pytest.mark.parametrize(
    "url",
    ["https://gitlab.com", "https://gitlab.com/", "HTTPS://gitlab.com", "", "  ", None],
    ids=["default", "slash", "uppercase", "empty", "blank", "none"],
)
def test_generate_github_actions_native_mode_gitlab_default_url_is_no_flag(
    mock_config, url
):
    """The wizard's default is gitlab.com, which `jmo scan` assumes."""
    result = generate_github_actions(_gitlab_config(mock_config, url))

    assert "--gitlab-url" not in result
    assert "--gitlab-repo dev/app" in result


@pytest.mark.parametrize(
    "url",
    [
        "https://gitlab.example.test/$(touch${IFS}/tmp/pwned);id",
        "https://gitlab.example.test/`id`",
        "https://gitlab.example.test/it's",
        'https://gitlab.example.test/say"hi"',
    ],
    ids=["substitution", "backticks", "single-quote", "double-quotes"],
)
def test_generate_github_actions_native_mode_gitlab_quotes_the_url(mock_config, url):
    """The step is shell: the URL is written shell-quoted, so a shell reads it
    back as the URL and nothing more."""
    config = _gitlab_config(mock_config, url)

    command = _native_scan_command(config)

    assert f"--gitlab-url {shlex.quote(url)}" in command
    argv = shlex.split(command)
    assert argv[argv.index("--gitlab-url") + 1] == url


@pytest.mark.parametrize(
    ("url", "named"),
    [
        ("ssh://git@gitlab.example.test", "ssh://"),
        ("https://deploy:hunter2@gitlab.example.test", "--gitlab-token"),
        ("https:/gitlab.example.test", "scheme word"),
    ],
    ids=["ssh", "userinfo", "scheme-word"],
)
def test_generate_github_actions_native_mode_gitlab_refuses_a_url_the_scan_refuses(
    mock_config, url, named
):
    with pytest.raises(ValueError, match="gitlab") as refused:
        generate_github_actions(_gitlab_config(mock_config, url))

    assert named in str(refused.value)
    assert "hunter2" not in str(refused.value)


# The fields that hold a file, each with what a refusal calls the file.
_URL_FIELDS = {"type": "url", "url": "https://api.example.test"}
_FILE_FIELDS = {
    "images_file": ({"type": "image"}, "the images file"),
    "urls_file": ({"type": "url"}, "the URLs file"),
    "api_spec": (_URL_FIELDS, "the API definition"),
    "iac_path": ({"type": "iac", "iac_type": "terraform"}, "the IaC file"),
}
_FILE_OPTIONS = {
    "images_file": "--images-file",
    "urls_file": "--urls-file",
    "api_spec": "--api-spec",
}


def _file_config(field_name, value, use_docker=False):
    target = MockTarget(**{**_FILE_FIELDS[field_name][0], field_name: str(value)})
    return MockConfig(use_docker=use_docker, target=target)


@pytest.mark.parametrize("use_docker", [False, True], ids=["native", "docker"])
@pytest.mark.parametrize("field_name", _FILE_FIELDS)
def test_a_file_outside_the_checkout_is_refused_by_its_kind(
    field_name, use_docker, tmp_path, monkeypatch
):
    """The runner's checkout cannot hold it, and the path is this machine's."""
    (tmp_path / "repo").mkdir()
    monkeypatch.chdir(tmp_path / "repo")
    config = _file_config(field_name, tmp_path / "elsewhere" / "a.txt", use_docker)

    with pytest.raises(ValueError) as refused:
        generate_github_actions(config)

    assert str(refused.value) == (
        f"{_FILE_FIELDS[field_name][1]} is outside the working directory, and the "
        "workflow runs on a checkout of this repository: run the wizard from the "
        "repository that holds the file"
    )


@pytest.mark.parametrize("field_name", _FILE_OPTIONS)
def test_a_file_is_named_by_its_path_in_the_checkout(field_name, tmp_path, monkeypatch):
    """Given absolute, as the wizard's prompts store it, and with a space."""
    monkeypatch.chdir(tmp_path)
    argv = _native_scan_argv(_file_config(field_name, tmp_path / "my lists" / "a.txt"))

    assert argv[argv.index(_FILE_OPTIONS[field_name]) + 1] == "my lists/a.txt"


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_an_api_definition_given_by_address_stays_as_it_is(scheme):
    address = f"{scheme}://api.example.test/v1/../openapi.json?a=1&b=2"
    argv = _native_scan_argv(_file_config("api_spec", address))

    assert argv[argv.index("--api-spec") + 1] == address
    # `shlex.split` gives the whole address from an unquoted line too.
    command = _native_scan_command(_file_config("api_spec", address))
    assert f"--api-spec {shlex.quote(address)}" in command


@pytest.mark.parametrize("use_docker", [False, True], ids=["native", "docker"])
@pytest.mark.parametrize("field_name", _FILE_OPTIONS)
def test_a_file_value_that_github_would_evaluate_is_refused(field_name, use_docker):
    config = _file_config(field_name, "a${{ secrets.TOKEN }}.txt", use_docker)

    with pytest.raises(ValueError, match=rf"^target\.{field_name} holds "):
        generate_github_actions(config)


def test_an_api_definition_without_a_url_is_refused_as_the_command_builder_does():
    from scripts.cli.wizard_flows.command_builder import build_url_args

    target = MockTarget(type="url", api_spec="openapi.yaml")
    with pytest.raises(ValueError, match="--api-spec needs --url") as workflow:
        generate_github_actions(MockConfig(target=target))
    with pytest.raises(ValueError) as command:
        build_url_args(target)

    assert str(workflow.value) == str(command.value)


@pytest.mark.parametrize(
    ("use_docker", "last"),
    [(False, ["kubectl config view"]), (True, [])],
    ids=["native", "docker"],
)
def test_the_kubectl_step_calls_kubectl_only_on_the_runner(use_docker, last):
    """The Docker job runs inside the JMo image, which has no kubectl."""
    target = MockTarget(type="k8s", k8s_context="prod")
    workflow = generate_github_actions(MockConfig(use_docker=use_docker, target=target))
    steps = yaml.safe_load(workflow)["jobs"]["security-scan"]["steps"]
    (run,) = [s["run"] for s in steps if s.get("name") == "Configure kubectl"]

    assert run.splitlines() == [
        "mkdir -p ~/.kube",
        'echo "${{ secrets.KUBECONFIG }}" > ~/.kube/config',
        *last,
    ]


def test_generate_github_actions_native_mode_k8s(mock_config):
    """Test GitHub Actions native mode with Kubernetes target."""
    mock_config.use_docker = False
    mock_config.target.type = "k8s"
    mock_config.target.k8s_context = "production"

    result = generate_github_actions(mock_config)

    assert "--k8s-context production" in result
    assert "Configure kubectl" in result
    assert "KUBECONFIG" in result
    assert "NOTE: Add KUBECONFIG secret" in result


def test_generate_github_actions_native_mode_with_fail_on(mock_config):
    """A threshold makes the native workflow run `jmo ci` (see the Docker test)."""
    mock_config.use_docker = False
    mock_config.fail_on = "CRITICAL"

    result = generate_github_actions(mock_config)

    assert "jmo ci" in result
    assert "jmo scan" not in result
    assert "--fail-on CRITICAL" in result


def test_generate_github_actions_native_mode_with_custom_threads(mock_config):
    """Test GitHub Actions native mode with custom threads."""
    mock_config.use_docker = False
    mock_config.threads = 8

    result = generate_github_actions(mock_config)

    assert "--threads 8" in result


def test_generate_github_actions_native_mode_with_custom_timeout(mock_config):
    """Test GitHub Actions native mode with custom timeout."""
    mock_config.use_docker = False
    mock_config.timeout = 1200

    result = generate_github_actions(mock_config)

    assert "--timeout 1200" in result


def test_generate_github_actions_writes_no_unset_value(
    mock_config, tmp_path, monkeypatch
):
    """With no threads or timeout from the wizard, neither flag is written,
    even where the generating machine's jmo.yml sets both: the scan in CI reads
    the repository's own. A copied `--timeout` won over opengrep's and zap's
    900 s minimum (#1627); a copied `--threads` fixed a count over `auto`."""
    (tmp_path / "jmo.yml").write_bytes(b"threads: 6\ntimeout: 900\n")
    monkeypatch.chdir(tmp_path)
    mock_config.use_docker = False
    mock_config.threads = None
    mock_config.timeout = None

    result = generate_github_actions(mock_config)

    assert "--threads" not in result
    assert "--timeout" not in result


def test_generate_github_actions_wizard_values_beat_scan_defaults(mock_config):
    """An explicit wizard setting wins over the jmo.yml / built-in default."""
    mock_config.threads = 2
    mock_config.timeout = 120

    with patch(
        "scripts.cli.wizard_flows.config_models.scan_defaults",
        return_value=(7, 777),
    ):
        result = generate_github_actions(mock_config)

    assert "--threads 2" in result
    assert "--timeout 120" in result
    assert "--threads 7" not in result


# What a GitHub-hosted runner needs of the workflow. These tests read the parsed
# workflow: a line at the wrong place is still in the text. PyYAML reads the key
# `on` as True.
_TARGETS = {
    "repo": {"type": "repo"},
    "image": {"type": "image", "image_name": "nginx:1.27"},
    "terraform": {
        "type": "iac",
        "iac_type": "terraform",
        "iac_path": "infra/main.tfstate",
    },
    "cloudformation": {
        "type": "iac",
        "iac_type": "cloudformation",
        "iac_path": "infra/stack.yaml",
    },
    "k8s-manifest": {
        "type": "iac",
        "iac_type": "k8s-manifest",
        "iac_path": "infra/deploy.yaml",
    },
    "url": {"type": "url", "url": "https://example.com"},
    "gitlab": {"type": "gitlab", "gitlab_repo": "dev/app"},
    "k8s": {"type": "k8s", "k8s_context": "prod"},
}
_SETUP_STEPS = {"gitlab": ["Configure GitLab Access"], "k8s": ["Configure kubectl"]}
_NATIVE_ONLY_STEPS = [
    "Set up Python",
    "Install JMo Security",
    "Install Security Tools",
]

every_target = pytest.mark.parametrize("target", _TARGETS)
both_modes = pytest.mark.parametrize(
    "use_docker", [False, True], ids=["native", "docker"]
)


def _workflow_text(target: str, use_docker: bool, **choices) -> str:
    return generate_github_actions(
        MockConfig(
            use_docker=use_docker, target=MockTarget(**_TARGETS[target]), **choices
        )
    )


def _only_job(workflow: dict) -> dict:
    (job,) = workflow["jobs"].values()
    return job


@pytest.mark.parametrize(
    ("target", "choices"),
    [
        *((target, {}) for target in _TARGETS),
        ("repo", {"fail_on": "HIGH"}),
        ("repo", {"policies": ["owasp-top-10"]}),
    ],
    ids=[*_TARGETS, "fail-on", "policy"],
)
def test_the_docker_workflow_starts_its_container_as_root(target, choices):
    """The image's own user is uid 1000 and the runner's is uid 1001, so the job
    as generated stopped in the checkout step, which could not write its files."""
    job = _only_job(yaml.safe_load(_workflow_text(target, True, **choices)))

    assert job["container"] == {
        "image": JMO_DOCKER_IMAGE_FULL,
        "options": "--user root",
    }


@every_target
def test_the_native_workflow_has_no_container(target):
    text = _workflow_text(target, False)

    assert "container" not in _only_job(yaml.safe_load(text))
    assert "--user root" not in text


@both_modes
@every_target
def test_the_workflow_declares_the_permissions_of_its_sarif_upload(target, use_docker):
    """Without the block, a repository whose default token is read-only gives the
    upload no `security-events: write`."""
    text = _workflow_text(target, use_docker)
    workflow = yaml.safe_load(text)

    assert list(workflow) == ["name", True, "permissions", "jobs"]
    assert workflow["permissions"] == {
        "contents": "read",
        "actions": "read",
        "security-events": "write",
    }
    assert "permissions" not in _only_job(workflow)
    # PyYAML keeps the last of two equal keys; GitHub refuses the file.
    assert text.count("permissions:") == 1


@both_modes
@every_target
def test_the_workflow_keeps_its_steps(target, use_docker):
    job = _only_job(yaml.safe_load(_workflow_text(target, use_docker)))

    assert list(job) == ["runs-on", *(["container"] if use_docker else []), "steps"]
    assert [step.get("name", step.get("uses")) for step in job["steps"]] == [
        "actions/checkout@v7",
        *([] if use_docker else _NATIVE_ONLY_STEPS),
        *_SETUP_STEPS.get(target, []),
        "Run Security Scan",
        "Upload Results",
        "Upload SARIF",
    ]
    assert job["steps"][-1]["if"] == "always()"


def test_the_docker_workflow_says_why_its_container_starts_as_root():
    lines = [line.strip() for line in _workflow_text("repo", True).splitlines()]
    image = lines.index(f"image: {JMO_DOCKER_IMAGE_FULL}")
    comment = lines[image + 1 : lines.index("options: --user root")]

    assert 1 <= len(comment) <= 2
    assert all(line.startswith("# ") for line in comment)
    assert "checkout" in " ".join(comment)
    native = _workflow_text("repo", False)
    assert not [line for line in comment if line in native]


# A value with a line break, or with another character that a workflow cannot
# hold. `|` marks where it stands.
_BROKEN_VALUES = {
    "images_file": ({"type": "image"}, "images_file", "a|.txt"),
    "urls_file": ({"type": "url"}, "urls_file", "a|.txt"),
    "api_spec-file": (_URL_FIELDS, "api_spec", "a|.yaml"),
    "api_spec-address": (_URL_FIELDS, "api_spec", "https://api.example.test/a|"),
    "iac_path": ({"type": "iac", "iac_type": "terraform"}, "iac_path", "a|.tf"),
    "image_name": ({"type": "image"}, "image_name", "nginx|"),
    "url": ({"type": "url"}, "url", "https://example.test/a|"),
}


def _emit_by_the_wizard(fields: dict, use_docker: bool) -> int:
    """The wizard's exit code for this target, on a machine it asks no scanner of."""
    from scripts.cli import wizard

    def preset(target, *_given):
        for field_name, value in fields.items():
            setattr(target, field_name, value)

    with (
        patch("scripts.cli.tool_manager.ToolManager"),
        patch("scripts.cli.wizard.check_tools_for_matrix", return_value=(True, [])),
        patch("scripts.cli.wizard._apply_target_preset", side_effect=preset),
    ):
        return wizard.run_wizard(
            yes=True,
            target_type=fields["type"],
            target="given by preset()",
            use_docker=use_docker,
            emit_gha="scan.yml",
        )


@both_modes
@pytest.mark.parametrize(
    "line_break", ["\n", "\r", "\u2028"], ids=["line-feed", "return", "separator"]
)
@pytest.mark.parametrize("case", _BROKEN_VALUES)
def test_a_value_with_a_line_break_writes_no_workflow(
    case, line_break, use_docker, tmp_path, monkeypatch, capsys
):
    """Quoting keeps a line break, so the rest of the value stood in the YAML as
    a line of its own, and an indented `id: marker` became a key of the step."""
    monkeypatch.chdir(tmp_path)
    fields, name, value = _BROKEN_VALUES[case]
    broken = value.replace("|", f"{line_break}        id: marker")

    code = _emit_by_the_wizard({**fields, name: broken}, use_docker)

    said = capsys.readouterr()
    assert code == 1
    assert not Path("scan.yml").exists()
    refusal = f"Wizard error: target.{name} holds a control character or a line break"
    assert refusal in said.out
    assert "marker" not in said.out + said.err


@both_modes
@pytest.mark.parametrize("path", ["~/marker.txt", "~marker.txt"])
@pytest.mark.parametrize("field_name", _FILE_FIELDS)
def test_a_path_that_begins_with_a_tilde_writes_no_workflow(
    field_name, path, use_docker, tmp_path, monkeypatch, capsys
):
    """The scan reads it as a home folder, with `./` before it too."""
    monkeypatch.chdir(tmp_path)
    fields, what = _FILE_FIELDS[field_name]

    code = _emit_by_the_wizard({**fields, field_name: path}, use_docker)

    said = capsys.readouterr()
    assert code == 1
    assert not Path("scan.yml").exists()
    assert f'Wizard error: {what} has a path that begins with "~"' in said.out
    assert "marker" not in said.out + said.err


@pytest.mark.parametrize("character", ["\0", "\t", "\x1b", "\x7f", "\x85", "\u2029"])
@pytest.mark.parametrize(
    ("target_type", "field_name"),
    [("image", "image_name"), ("gitlab", "gitlab_repo"), ("k8s", "k8s_context")],
)
def test_any_control_character_is_refused(target_type, field_name, character):
    target = MockTarget(type=target_type, **{field_name: f"a{character}b"})

    with pytest.raises(ValueError, match=rf"^target\.{field_name} holds a control"):
        generate_github_actions(MockConfig(target=target))


@both_modes
def test_a_link_to_a_name_with_a_line_break_writes_no_workflow(use_docker, tmp_path):
    """The real command, on a name that the repository chooses. Its PATH is an
    empty folder and its home is new, so the wizard finds no scanner to ask."""
    folder, nothing = tmp_path / "repo", tmp_path / "nothing"
    folder.mkdir()
    nothing.mkdir()
    try:
        (folder / "a\n        id: marker").write_text("nginx:1.27\n", encoding="utf-8")
        (folder / "images.txt").symlink_to("a\n        id: marker")
    except (OSError, NotImplementedError):
        pytest.skip("this system cannot hold such a name, or make a link to it")
    done = run_jmo_command(
        [
            *("wizard", "--yes", "--target-type", "image", "--target", "images.txt"),
            *("--emit-gha", "scan.yml"),
            *(["--docker"] if use_docker else []),
        ],
        cwd=folder,
        env={
            **os.environ,
            "PATH": str(nothing),
            "HOME": str(nothing),
            "USERPROFILE": str(nothing),
        },
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=100,
    )

    assert done.returncode == 1, done.stdout + done.stderr
    assert "Wizard error: target.images_file holds" in done.stdout
    assert not (folder / "scan.yml").exists()


def _scan_run(steps: list[dict]) -> str:
    (run,) = [step["run"] for step in steps if step.get("name") == "Run Security Scan"]
    return run


@both_modes
@pytest.mark.parametrize(
    "name",
    [
        "my list.txt",
        "it's.txt",
        "a #b.txt",
        pytest.param("a: b.txt", marks=skip_on_windows),  # a drive there
        pytest.param(" a.txt ", marks=skip_on_windows),  # it drops the last space
    ],
)
@pytest.mark.parametrize("field_name", _FILE_FIELDS)
def test_an_awkward_file_name_keeps_the_structure_of_the_workflow(
    field_name, name, use_docker, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    plain, awkward = (
        _only_job(
            yaml.safe_load(
                generate_github_actions(_file_config(field_name, given, use_docker))
            )
        )["steps"]
        for given in ("plain.txt", name)
    )
    words = shlex.split(_scan_run(awkward).replace("\\\n", " "))
    option = _FILE_OPTIONS.get(field_name, "--terraform-state")

    assert [list(step) for step in awkward] == [list(step) for step in plain]
    assert words[words.index(option) + 1] == name


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None,
    reason="runs the scan line under a real sh",
)
@both_modes
@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("api_spec", "https://api.example.test/v1/../openapi.json?a=1&b=2"),
        ("images_file", "it's my list.txt"),
    ],
)
def test_a_real_shell_gives_the_scan_the_whole_value(
    field_name, value, use_docker, tmp_path, monkeypatch
):
    """Unquoted, the `&` of an address ends the command: `jmo` gets half of the
    address, and natively the shell starts `--results-dir` as a program."""
    monkeypatch.chdir(tmp_path)
    workflow = yaml.safe_load(
        generate_github_actions(_file_config(field_name, value, use_docker))
    )
    record = "jmo() { { echo CALL; printf '%s\\n' \"$@\"; } >> calls; }\n"

    done = subprocess.run(
        ["sh", "-e", "-c", record + _scan_run(_only_job(workflow)["steps"])],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert done.returncode == 0, done.stderr
    first, *args = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    assert first == "CALL"
    assert "CALL" not in args
    assert args[args.index(_FILE_OPTIONS[field_name]) + 1] == value
    assert args[args.index("--results-dir") + 1] == "results"
