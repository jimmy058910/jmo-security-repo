"""Every `jmo` command the wizard writes into a file must be one `jmo` accepts.

`jmo wizard` generates Makefiles, shell scripts and GitHub Actions workflows
(it generated GitLab CI and docker-compose files too, until v2.0.0 found
nothing called those generators). Those are not documentation -- a user
commits them and a pipeline runs them. Measured on `origin/dev`, thirteen of the
`jmo ci` / `jmo report` invocations in `wizard_generators.py` exited **2**:

    $ jmo ci --repos-dir . --profile fast --fail-on HIGH
    jmo: error: unrecognized arguments: fast
    $ echo $?
    2

`--profile` is a boolean timing flag on both `ci` and `report`; profile
selection is `--profile-name` (#755). The unit tests in
`test_wizard_generators.py` asserted the generated strings *verbatim*, so they
were green for a command that could not run -- they compared the template to
itself.

This guard compares the template to the **parser** instead, which is the only
oracle that can say whether a command works. It covers the whole class, not the
one flag: any generated command using a flag that does not exist, a subcommand
that was renamed, or a value where a boolean is expected, fails here.

v2.0.0 removed scan profiles outright: no `--profile-name`, no `jmo fast`,
`jmo balanced` or `jmo full`. The parser rejects all of them, so the parse test
already fails on any that come back -- but only if it is handed a command that
contains one. `test_no_generated_command_selects_a_profile` asserts on the text
itself, so a profile token hiding somewhere the extractor does not reach (a
comment the user will uncomment, a help line) cannot survive either.
"""

from __future__ import annotations

import argparse
import io
import re
import shlex
import sys
from contextlib import redirect_stderr
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from scripts.cli import jmo
from scripts.cli.wizard_generators import (
    generate_github_actions,
    generate_makefile_target,
    generate_shell_script,
)

# The subcommands that used to select a profile; `jmo <name>` is now an unknown
# subcommand. `deep` was only ever a profile name, never a subcommand.
REMOVED_PROFILE_SUBCOMMANDS = ("fast", "balanced", "full")

# Subcommands whose invocations we extract. Anything else on a line beginning
# `jmo ` is still extracted -- an unknown subcommand is exactly the kind of
# breakage worth failing on.
_JMO_CALL = re.compile(r"\bjmo\s+([a-z][a-z-]*)\b(.*)$")


@dataclass
class _Target:
    type: str = "repo"
    repo_mode: str = "repo"
    image_name: str | None = None
    url: str | None = None
    iac_type: str | None = None
    gitlab_repo: str | None = None
    k8s_context: str | None = None


@dataclass
class _Config:
    threads: int | None = None
    timeout: int | None = None
    fail_on: str | None = None
    use_docker: bool = False
    policies: list[str] = field(default_factory=list)
    target: _Target = field(default_factory=_Target)


def _logical_lines(text: str) -> list[str]:
    """Physical lines with shell `\\` continuations joined into one.

    The GitHub Actions templates split one `jmo scan` over several lines of a
    `run: |` block. Read line by line, only `jmo scan` itself reached the
    parser and every flag on the continuation lines went unchecked.
    """
    lines: list[str] = []
    pending = ""
    for raw in text.splitlines():
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        lines.append(pending + raw)
        pending = ""
    if pending:
        lines.append(pending)
    return lines


def extract_commands(text: str) -> list[list[str]]:
    """Every jmo invocation in a generated artifact, as argv lists."""
    found: list[list[str]] = []
    for raw in _logical_lines(text):
        line = raw.strip().lstrip("-").strip()
        line = line.split("||")[0].split("#")[0].strip()
        if not line:
            continue
        call = _JMO_CALL.search(line)
        if call:
            found.append([call.group(1), *call.group(2).split()])
    return found


def _wizard_command(fail_on: str = "") -> str:
    """The `{command}` the wizard substitutes into Makefile / script templates.

    Built by the real command builder, not typed here: a hand-written stand-in
    is exactly how a template can stay green while the wizard emits something
    else (the mirror-of-a-mirror shape in `.claude/rules/testing.rules.md`).
    This file used `"jmo scan --repo . --profile-name balanced"`, and so never
    saw that the builder's own output with a severity threshold,
    `jmo scan ... --fail-on HIGH`, exits 2. Native mode, because that is the
    `jmo ...` form the extractor reads; the Docker form is
    `docker run ... <image> scan ...`.
    """
    from scripts.cli.wizard_flows.command_builder import build_command_parts
    from scripts.cli.wizard_flows.config_models import WizardConfig

    config = WizardConfig()
    config.target.type = "repo"
    config.target.repo_mode = "repo"
    config.target.repo_path = "."
    config.threads = 4
    config.timeout = 600
    config.fail_on = fail_on
    return " ".join(build_command_parts(config))


def generated_artifacts() -> list[tuple[str, str]]:
    """(label, content) for every artifact the wizard can write."""
    cfg = _Config()
    artifacts: list[tuple[str, str]] = []
    artifacts.append(
        ("makefile", generate_makefile_target(cfg, _wizard_command("HIGH")))
    )
    for fail_on in ("", "HIGH"):
        artifacts.append(
            (
                f"shell-script:fail_on={fail_on or 'none'}",
                generate_shell_script(cfg, _wizard_command(fail_on)),
            )
        )
    # A workflow writes --threads and --timeout only when the wizard was given
    # them (#1627), so it is generated both ways: with them, their flags reach
    # the parser too.
    for use_docker in (False, True):
        for fail_on in (None, "HIGH"):
            for given in (False, True):
                c = _Config(use_docker=use_docker, fail_on=fail_on)
                if given:
                    c.threads, c.timeout = 4, 300
                artifacts.append(
                    (
                        f"github-actions:docker={use_docker}:fail_on={fail_on}"
                        f":given={given}",
                        generate_github_actions(c),
                    )
                )
    return artifacts


def parse_ok(argv: list[str]) -> tuple[bool, str]:
    """Ask the real parser whether it accepts this command."""
    buf = io.StringIO()
    with patch.object(sys, "argv", ["jmo", *argv]), redirect_stderr(buf):
        try:
            jmo.parse_args()
        except SystemExit as exc:
            if exc.code in (0, None):  # --help / --version
                return True, ""
            return False, buf.getvalue().strip()
        except argparse.ArgumentError as exc:  # pragma: no cover - defensive
            return False, str(exc)
    return True, ""


ALL_COMMANDS = [
    (label, cmd)
    for label, text in generated_artifacts()
    for cmd in extract_commands(text)
]


def test_extractor_meta_guard():
    """An extractor that finds nothing passes every assertion built on it.

    This used to be a literal floor (`>= 40`), calibrated while gitlab-ci and
    docker-compose were generated once per profile. It is derived instead: every
    artifact the wizard writes must yield at least one command, which is the
    property the floor stood in for and cannot go stale when the artifact set
    changes. The named checks pin the plain `jmo ...` line and the
    continuation-joined GitHub Actions `run:` block, whose flags used to go
    unread.
    """
    labels = {label for label, _text in generated_artifacts()}
    assert len(ALL_COMMANDS) >= len(labels), (
        f"extractor found {len(ALL_COMMANDS)} commands in {len(labels)} artifacts"
    )
    silent = labels - {label for label, _cmd in ALL_COMMANDS}
    assert not silent, f"no jmo command extracted from {sorted(silent)}"
    subcommands = {cmd[0] for _label, cmd in ALL_COMMANDS}
    for expected in ("scan", "ci", "report"):
        assert expected in subcommands, f"extractor found no `{expected}` invocation"

    # The scan step only: the native workflow also runs `jmo tools install --yes`.
    # --threads sits on a continuation line, in a workflow given a thread count.
    gha = [
        cmd
        for label, cmd in ALL_COMMANDS
        if label.startswith("github-actions")
        and label.endswith(":given=True")
        and cmd[0] in ("scan", "ci")
    ]
    assert gha and all("--threads" in cmd for cmd in gha), (
        f"continuation lines of the GitHub Actions `run:` block were not joined: {gha}"
    )


def _profile_selections(argv: list[str]) -> list[str]:
    """What in `argv` would select a scan profile, if anything."""
    found = []
    if argv and argv[0] in REMOVED_PROFILE_SUBCOMMANDS:
        found.append(f"the `jmo {argv[0]}` subcommand")
    if "--profile-name" in argv:
        found.append("--profile-name")
    return found


@pytest.mark.parametrize(
    ("label", "argv"),
    [(label, cmd) for label, cmd in ALL_COMMANDS],
    ids=[f"{label}:{' '.join(cmd[:3])}" for label, cmd in ALL_COMMANDS],
)
def test_no_generated_command_selects_a_profile(label, argv):
    """v2.0.0 has no scan profiles; a generated command must not ask for one."""
    selections = _profile_selections(argv)
    assert not selections, f"{label}: `jmo {' '.join(argv)}` uses {selections}"


@pytest.mark.parametrize(
    ("label", "text"),
    generated_artifacts(),
    ids=[label for label, _text in generated_artifacts()],
)
def test_no_generated_artifact_mentions_profile_selection(label, text):
    """The same property on the raw text, for what the extractor cannot see.

    A comment such as `# jmo scan --profile-name deep` is not a command today
    and is one after a user uncomments it.
    """
    assert "--profile-name" not in text, f"{label} mentions --profile-name"
    hit = re.search(r"\bjmo\s+(?:fast|balanced|full)\b", text)
    assert hit is None, f"{label} mentions `{hit.group(0) if hit else ''}`"


def test_the_profile_selection_check_bites():
    """Negative control for the two tests above, and for the parser beneath them.

    `_profile_selections` must flag both removed forms, and the parser must
    reject them too -- otherwise a profile token could pass both guards.
    """
    assert _profile_selections(["scan", "--repo", ".", "--profile-name", "fast"])
    for sub in REMOVED_PROFILE_SUBCOMMANDS:
        argv = [sub, "--repo", "."]
        assert _profile_selections(argv)
        ok, _err = parse_ok(argv)
        assert not ok, f"the parser still accepts `jmo {sub}`"
    ok, _err = parse_ok(["scan", "--repo", ".", "--profile-name", "fast"])
    assert not ok, "the parser still accepts `jmo scan --profile-name`"


@pytest.mark.parametrize(
    ("label", "argv"),
    [(label, cmd) for label, cmd in ALL_COMMANDS],
    ids=[f"{label}:{' '.join(cmd[:3])}" for label, cmd in ALL_COMMANDS],
)
def test_generated_command_is_accepted_by_the_parser(label, argv):
    ok, err = parse_ok(argv)
    assert ok, f"{label}: `jmo {' '.join(argv)}` is rejected by jmo's own parser\n{err}"


def _scan_option_strings(argv: list[str]) -> set[str]:
    """The options of the deepest parser `argv` reaches.

    `tools install --yes` defines `--yes` on `install`, not on `tools`, so
    stopping at the first subcommand called a real flag undefined.
    """
    parser = jmo.build_parser()
    depth = 0
    for token in argv:
        subparsers = next(
            (
                a
                for a in parser._actions
                if isinstance(getattr(a, "choices", None), dict)
            ),
            None,
        )
        if subparsers is None or token not in subparsers.choices:
            break
        parser = subparsers.choices[token]
        depth += 1
    if depth == 0:
        return set()  # not a subcommand at all: the parse test reports it
    return {opt for act in parser._actions for opt in act.option_strings}


@pytest.mark.parametrize(
    ("label", "argv"),
    [(label, cmd) for label, cmd in ALL_COMMANDS],
    ids=[f"{label}:{' '.join(cmd[:3])}" for label, cmd in ALL_COMMANDS],
)
def test_every_generated_flag_is_defined_exactly(label, argv):
    """Parsing is not enough: an abbreviation parses until it does not.

    The test above asks whether argparse ACCEPTS the command, and it accepts an
    unambiguous prefix. So `jmo scan --profile deep` passed it for as long as
    `--profile-name` was the only option starting with `--profile` -- twenty
    generated commands relied on that, across the Makefile, GitLab CI and
    docker-compose templates.

    The correctness of every generated artifact then rests on a constraint
    nobody knows about: that no second `jmo scan` option may ever begin with
    `--profile`. One plausible future flag breaks all twenty at once, with
    `ambiguous option`, and does NOT break the tests of the change that added
    it (#1019).
    """
    defined = _scan_option_strings(argv)
    if not defined:
        pytest.skip(f"`jmo {argv[0]}` is not a subcommand with options")
    undefined = sorted(
        tok for tok in argv if tok.startswith("--") and tok not in defined
    )
    assert not undefined, (
        f"{label}: `jmo {' '.join(argv)}` emits {undefined}, which "
        f"`jmo {argv[0]}` does not define. It may resolve by prefix today; "
        f"emit the canonical name (#1019)."
    )


#: What each repository mode must leave on the parsed namespace, native and in
#: the container. `_wizard_command` fixes `repo_mode = "repo"`, which is why
#: this oracle never saw tsv mode's `--tsv`, rejected by `jmo scan` natively and
#: in Docker for as long as the mode existed (#1299).
_REPO_MODES = {
    "repo": {"repo"},
    "repos-dir": {"repos_dir"},
    "targets": {"targets"},
    "tsv": {"tsv", "dest"},
}


def _mode_argv(repo_mode: str, use_docker: bool, tmp_path) -> list[str]:
    """The argv `jmo` itself receives for one repository mode."""
    from scripts.cli.wizard_flows.command_builder import build_command_parts
    from scripts.cli.wizard_flows.config_models import WizardConfig
    from scripts.cli.wizard_generators import JMO_DOCKER_IMAGE_FULL

    config = WizardConfig()
    config.use_docker = use_docker
    config.results_dir = str(tmp_path / "results")
    config.target.type = "repo"
    config.target.repo_mode = repo_mode
    config.target.repo_path = str(tmp_path / "repo")
    config.target.tsv_path = str(tmp_path / "repos.tsv")
    parts = build_command_parts(config)
    anchor = JMO_DOCKER_IMAGE_FULL if use_docker else "jmo"
    return parts[parts.index(anchor) + 1 :]


@pytest.mark.parametrize("use_docker", [False, True], ids=["native", "docker"])
@pytest.mark.parametrize("repo_mode", sorted(_REPO_MODES))
def test_every_repository_mode_builds_a_command_that_scans_it(
    repo_mode, use_docker, tmp_path
):
    """Parses, names only flags `jmo` defines, and carries the mode's target.

    Parsing alone is not enough here: a command with no target at all parses,
    and that is exactly what the Docker branch emitted for tsv mode.
    """
    if use_docker and repo_mode == "targets":
        # A targets file lists host paths the container cannot see: refused
        # with a reason (`test_docker_targets_mode_is_refused_with_the_reason`).
        with pytest.raises(ValueError, match="container"):
            _mode_argv(repo_mode, use_docker, tmp_path)
        return

    argv = _mode_argv(repo_mode, use_docker, tmp_path)

    ok, err = parse_ok(argv)
    assert ok, f"`jmo {' '.join(argv)}` is rejected by jmo's own parser\n{err}"
    undefined = [
        tok
        for tok in argv
        if tok.startswith("--") and tok not in _scan_option_strings(argv)
    ]
    assert not undefined, f"`jmo {' '.join(argv)}` emits {undefined}"
    parsed = jmo.build_parser().parse_args(argv)
    for dest in _REPO_MODES[repo_mode]:
        assert getattr(parsed, dest), f"{repo_mode}: `{' '.join(argv)}` sets no {dest}"


def test_a_known_bad_command_is_actually_rejected():
    """Negative control.

    Without this, a `parse_ok` that returned True unconditionally -- or a
    parser that quietly tolerated anything -- would make every case above
    vacuous. This is the exact form the wizard used to emit.
    """
    ok, err = parse_ok(
        ["ci", "--repos-dir", ".", "--profile", "fast", "--fail-on", "HIGH"]
    )
    assert not ok, (
        "the parser accepted `ci --profile fast`, so the guard proves nothing"
    )
    assert "unrecognized arguments" in err.lower(), err


# --------------------------------------------------------------------------
# Every file the wizard writes names its target, in both modes (#1554)
# --------------------------------------------------------------------------

_URL_WITH_METACHARACTERS = "https://app.example.test/search?q=1&next=$(id)"
_IMAGE = {"image": ["registry.example.test/app:1.0"]}
_URL = {"url": [_URL_WITH_METACHARACTERS]}
_SPEC_ADDRESS = {**_URL, "api_spec": "https://app.example.test/openapi.json"}
_GITLAB = {"gitlab_repo": "team/app", "gitlab_url": "https://gitlab.example.test"}
_K8S_ONE = {"k8s_context": "prod", "k8s_namespace": "payments"}
_K8S_ALL = {"k8s_context": "prod", "k8s_all_namespaces": True}

# Every way to give the wizard a target -> (fields set on its TargetConfig, then
# the target options its scan command must set, exactly: in the workflow of both
# modes, which runs on a checkout; in the native script and Makefile target; and
# in the Docker ones, where a file has its name inside the container). None: the
# wizard refuses it.
_WAYS: dict[str, tuple[dict, dict, dict, dict | None]] = {
    "repo": (
        {"type": "repo", "repo_mode": "repo", "repo_path": "."},
        {"repo": "."},
        {"repo": "."},
        {"repo": "/scan"},
    ),
    "repos-dir": (
        {"type": "repo", "repo_mode": "repos-dir", "repo_path": "repos"},
        {"repo": "."},
        {"repos_dir": "repos"},
        {"repos_dir": "/scan"},
    ),
    "targets": (
        {"type": "repo", "repo_mode": "targets", "repo_path": "repos.txt"},
        {"repo": "."},
        {"targets": "repos.txt"},
        None,
    ),
    "tsv": (
        {
            "type": "repo",
            "repo_mode": "tsv",
            "tsv_path": "repos.tsv",
            "tsv_dest": "clones",
        },
        {"repo": "."},
        {"tsv": "repos.tsv", "dest": "clones"},
        {"tsv": "/repos.tsv", "dest": "/repos-tsv"},
    ),
    "image": (
        {"type": "image", "image_name": "registry.example.test/app:1.0"},
        _IMAGE,
        _IMAGE,
        _IMAGE,
    ),
    "images-file": (
        {"type": "image", "images_file": "lists/images.txt"},
        {"images_file": "lists/images.txt"},
        {"images_file": "lists/images.txt"},
        {"images_file": "/images.txt"},
    ),
    "terraform": (
        {"type": "iac", "iac_type": "terraform", "iac_path": "infra/prod.tfstate"},
        {"terraform_state": "infra/prod.tfstate"},
        {"terraform_state": "infra/prod.tfstate"},
        {"terraform_state": "/scan/iac-file"},
    ),
    "cloudformation": (
        {"type": "iac", "iac_type": "cloudformation", "iac_path": "infra/stack.yaml"},
        {"cloudformation": "infra/stack.yaml"},
        {"cloudformation": "infra/stack.yaml"},
        {"cloudformation": "/scan/iac-file"},
    ),
    "k8s-manifest": (
        {"type": "iac", "iac_type": "k8s-manifest", "iac_path": "infra/app.yaml"},
        {"k8s_manifest": "infra/app.yaml"},
        {"k8s_manifest": "infra/app.yaml"},
        {"k8s_manifest": "/scan/iac-file"},
    ),
    "url": ({"type": "url", "url": _URL_WITH_METACHARACTERS}, _URL, _URL, _URL),
    "urls-file": (
        {"type": "url", "urls_file": "lists/urls.txt"},
        {"urls_file": "lists/urls.txt"},
        {"urls_file": "lists/urls.txt"},
        {"urls_file": "/urls.txt"},
    ),
    "api-spec-file": (
        {
            "type": "url",
            "url": _URL_WITH_METACHARACTERS,
            "api_spec": "api/openapi.yaml",
        },
        {**_URL, "api_spec": "api/openapi.yaml"},
        {**_URL, "api_spec": "api/openapi.yaml"},
        {**_URL, "api_spec": "/api-spec.yaml"},
    ),
    "api-spec-address": (
        {
            "type": "url",
            "url": _URL_WITH_METACHARACTERS,
            "api_spec": _SPEC_ADDRESS["api_spec"],
        },
        _SPEC_ADDRESS,
        _SPEC_ADDRESS,
        _SPEC_ADDRESS,
    ),
    "gitlab": ({"type": "gitlab", **_GITLAB}, _GITLAB, _GITLAB, _GITLAB),
    "k8s-namespace": ({"type": "k8s", **_K8S_ONE}, _K8S_ONE, _K8S_ONE, _K8S_ONE),
    "k8s-all": ({"type": "k8s", **_K8S_ALL}, _K8S_ALL, _K8S_ALL, _K8S_ALL),
}

# What a generated scan command sets besides its target.
_NOT_A_TARGET = {"results_dir", "history_db", "allow_missing_tools", "human_logs"}

both_modes = pytest.mark.parametrize(
    "use_docker", [False, True], ids=["native", "docker"]
)


def _way_config(way: str, use_docker: bool):
    from scripts.cli.wizard_flows.config_models import WizardConfig

    config = WizardConfig()
    config.use_docker = use_docker
    for name, value in _WAYS[way][0].items():
        assert hasattr(config.target, name), name
        setattr(config.target, name, value)
    return config


def _workflow_jmo_line(way: str, use_docker: bool) -> str:
    """The one `jmo scan` line of the wizard's workflow, continuations joined."""
    workflow = yaml.safe_load(generate_github_actions(_way_config(way, use_docker)))
    (job,) = workflow["jobs"].values()
    lines = [
        line.strip()
        for step in job["steps"]
        for line in _logical_lines(step.get("run", ""))
        if re.match(r"\s*jmo (scan|ci)\b", line)
    ]
    assert len(lines) == 1, lines
    return lines[0]


def _command_words(way: str, output: str, use_docker: bool) -> list[str]:
    """The scan command of one generated file, as its shell splits it."""
    from scripts.cli.wizard import generate_command

    if output == "workflow":
        return shlex.split(_workflow_jmo_line(way, use_docker))
    config = _way_config(way, use_docker)
    command = generate_command(config)
    if output == "script":
        return shlex.split(generate_shell_script(config, command).splitlines()[-1])
    makefile = generate_makefile_target(config, command)
    recipe = makefile.split("\nsecurity-scan:\n")[1].split("\n\n")[0]
    return shlex.split(recipe.splitlines()[-1].replace("$$", "$"))


def _jmo_argv(words: list[str]) -> list[str]:
    """What `jmo` receives, natively or as the arguments of its image."""
    from scripts.cli.wizard_generators import JMO_DOCKER_IMAGE_FULL

    if words[0] == "jmo":
        return words[1:]
    assert words[:2] == ["docker", "run"], words
    return words[words.index(JMO_DOCKER_IMAGE_FULL) + 1 :]


def _target_options(argv: list[str]) -> dict[str, object]:
    """Every option the real parser reads from `argv` that a bare `jmo scan` does
    not set, so an option too many shows as well as one too few."""
    parser = jmo.build_parser()
    bare = vars(parser.parse_args(["scan"]))
    return {
        dest: value
        for dest, value in vars(parser.parse_args(argv)).items()
        if dest not in _NOT_A_TARGET and value != bare[dest]
    }


@both_modes
@pytest.mark.parametrize("output", ["workflow", "script", "make"])
@pytest.mark.parametrize("way", _WAYS)
def test_every_output_names_exactly_the_wizards_target(
    way, output, use_docker, tmp_path, monkeypatch
):
    """The workflow dropped a file of images, a file of URLs and an API
    definition: its scan had no target, or not the one the user chose. Docker
    mode once named only repo, image and url targets (#1554)."""
    monkeypatch.chdir(tmp_path)
    _fields, workflow, native, docker = _WAYS[way]
    expected = workflow if output == "workflow" else docker if use_docker else native

    if expected is None:
        with pytest.raises(ValueError, match="container"):
            _command_words(way, output, use_docker)
        return
    argv = _jmo_argv(_command_words(way, output, use_docker))

    assert argv[0] == "scan"
    assert _target_options(argv) == expected, argv
    # The parser keeps one of two equal options, so they are counted too.
    for dest in expected:
        option = "--" + dest.replace("_", "-")
        if option == "--terraform-state" and output != "workflow":
            option = "--terraform"  # the short form the command builder writes
        assert argv.count(option) == 1, (option, argv)


@both_modes
@pytest.mark.parametrize("way", _WAYS)
def test_the_workflow_spells_its_options_in_full(way, use_docker):
    """The parser takes an unambiguous prefix too, until it is ambiguous (#1019)."""
    argv = _jmo_argv(_command_words(way, "workflow", use_docker))
    options = {word for word in argv if word.startswith("--")}

    assert options
    assert options <= _scan_option_strings(argv)


@both_modes
@pytest.mark.parametrize(
    ("given", "named"),
    [("./-a.txt", "./-a.txt"), ("a/~b.txt", "a/~b.txt"), ("a~.txt", "a~.txt")],
    ids=["dash", "tilde-in-a-folder", "tilde-later"],
)
@pytest.mark.parametrize(
    ("way", "field_name", "dest"),
    [
        ("images-file", "images_file", "images_file"),
        ("urls-file", "urls_file", "urls_file"),
        ("api-spec-file", "api_spec", "api_spec"),
        ("terraform", "iac_path", "terraform_state"),
    ],
)
def test_a_path_with_a_leading_dash_or_a_later_tilde_names_its_file(
    way, field_name, dest, given, named, use_docker, tmp_path, monkeypatch
):
    """`-a.txt` is an option to the parser. A `~` means a home folder only at the
    start of a path, where the wizard refuses it."""
    monkeypatch.chdir(tmp_path)
    fields, expected, *rest = _WAYS[way]
    expected = {**expected, dest: named}
    monkeypatch.setitem(_WAYS, way, ({**fields, field_name: given}, expected, *rest))
    argv = _jmo_argv(_command_words(way, "workflow", use_docker))

    assert _target_options(argv) == expected
    assert argv[argv.index("--" + dest.replace("_", "-")) + 1] == named


@pytest.mark.parametrize(
    ("way", "file", "inside", "mode"),
    [
        ("images-file", "lists/images.txt", "/images.txt", ""),
        ("urls-file", "lists/urls.txt", "/urls.txt", ""),
        ("api-spec-file", "api/openapi.yaml", "/api-spec.yaml", ":ro"),
    ],
)
def test_the_docker_script_mounts_the_file_its_option_names(
    way, file, inside, mode, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    words = _command_words(way, "script", True)
    mounts = [words[i + 1] for i, word in enumerate(words) if word == "-v"]

    assert f"{(tmp_path / file).resolve()}:{inside}{mode}" in mounts
    assert inside in _target_options(_jmo_argv(words)).values()


@both_modes
def test_workflow_values_reach_the_shell_quoted(use_docker):
    """`&` backgrounded the scan and `$(...)` ran a command: the URL went into
    the `run:` block bare. Tokenised as a shell does, no operator may appear."""
    line = _workflow_jmo_line("url", use_docker)
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    words = list(lexer)
    operators = [w for w in words if w and set(w) <= set("();<>|&")]
    assert operators == [], (operators, line)
    assert _URL_WITH_METACHARACTERS in words


@pytest.mark.parametrize("use_docker", [False, True], ids=["native", "docker"])
def test_an_iac_file_outside_the_checkout_is_refused(use_docker, tmp_path, monkeypatch):
    """The workflow runs on a checkout of the repository the wizard ran in. A
    file outside it cannot exist on the runner, and its absolute path would be
    this machine's, written into a committed workflow."""
    from scripts.cli.wizard_flows.config_models import WizardConfig

    (tmp_path / "repo").mkdir()
    monkeypatch.chdir(tmp_path / "repo")
    config = WizardConfig()
    config.use_docker = use_docker
    config.target.type = "iac"
    config.target.iac_type = "terraform"
    config.target.iac_path = str(tmp_path / "elsewhere" / "prod.tfstate")

    with pytest.raises(ValueError, match="outside") as refused:
        generate_github_actions(config)
    assert str(tmp_path) not in str(refused.value)


# --------------------------------------------------------------------------
# Docker artifacts create the directories they mount (#1307)
# --------------------------------------------------------------------------

# Stands in for docker: names every `-v` source that does not exist yet, as a
# Linux engine would create it, owned by root, where the image's user cannot
# write. Then records that it ran.
_FAKE_DOCKER = """#!/bin/sh
while [ $# -gt 0 ]; do
  if [ "$1" = "-v" ]; then
    src="${2%%:*}"
    [ -e "$src" ] || echo "missing: $src" >> "$FAKE_DOCKER_LOG"
    shift
  fi
  shift
done
echo ran >> "$FAKE_DOCKER_LOG"
"""


def _docker_config(tmp_path, repo_mode: str):
    from scripts.cli.wizard_flows.config_models import WizardConfig

    (tmp_path / "repo").mkdir()
    (tmp_path / "repos.tsv").write_text("url\n", encoding="utf-8")
    config = WizardConfig()
    config.use_docker = True
    config.results_dir = str(tmp_path / "out" / "results")
    config.target.type = "repo"
    config.target.repo_mode = repo_mode
    config.target.repo_path = str(tmp_path / "repo")
    config.target.tsv_path = str(tmp_path / "repos.tsv")
    config.target.tsv_dest = str(tmp_path / "clones")
    return config


@pytest.mark.skipif(sys.platform == "win32", reason="runs the artifact under bash")
@pytest.mark.parametrize("repo_mode", ["repo", "tsv"])
@pytest.mark.parametrize("artifact", ["script", "make"])
def test_docker_artifacts_create_the_directories_they_mount(
    artifact, repo_mode, tmp_path, monkeypatch
):
    """Run as emitted, with the results directory (and tsv's clone destination)
    absent: every mount source must exist by the time docker runs."""
    import os
    import shutil
    import subprocess

    from scripts.cli.wizard import generate_command

    # The history database's directory resolves against the working directory.
    monkeypatch.chdir(tmp_path)
    config = _docker_config(tmp_path, repo_mode)
    command = generate_command(config)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(_FAKE_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    log = tmp_path / "docker.log"
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_DOCKER_LOG": str(log),
    }

    if artifact == "script":
        path = tmp_path / "scan.sh"
        path.write_bytes(generate_shell_script(config, command).encode("utf-8"))
        # As its shebang says: `set -o pipefail` is bash's, and Ubuntu's dash
        # rejects it (Debian's accepts it, which hid this locally).
        argv = ["bash", str(path)]
    else:
        if shutil.which("make") is None:
            pytest.skip("make is not installed")
        path = tmp_path / "Makefile.security"
        path.write_bytes(generate_makefile_target(config, command).encode("utf-8"))
        argv = ["make", "-f", str(path), "security-scan"]

    done = subprocess.run(
        argv, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert log.read_text(encoding="utf-8").splitlines() == ["ran"]


def test_the_printed_docker_command_says_to_create_its_directories(
    tmp_path, capsys, monkeypatch
):
    """Declined at "Execute now?", the wizard prints the command to run later;
    run by hand, the directories it mounts must come first."""
    import shlex

    from scripts.cli import wizard

    monkeypatch.chdir(tmp_path)
    config = _docker_config(tmp_path, "tsv")
    with patch.object(wizard, "_prompt_yes_no", return_value=False):
        assert wizard.execute_scan(config) == 0

    later = capsys.readouterr().out.split("run it later:")[1].splitlines()
    lines = [line.strip() for line in later if line.strip()]
    # Resolved, as the mounts are: /var is a symlink on macOS.
    dirs = [
        Path(config.results_dir).resolve(),
        (tmp_path / "clones").resolve(),
        (tmp_path / ".jmo").resolve(),  # the history database's (#1484)
    ]
    expected = shlex.join(["mkdir", "-p", *map(str, dirs)])
    assert lines[0] == expected, lines
    assert lines[1].startswith("docker run"), lines
