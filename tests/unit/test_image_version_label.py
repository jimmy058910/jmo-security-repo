"""The Docker image's version label is the version it was built with (#1341).

`Dockerfile` labelled every image `org.opencontainers.image.version="1.0.2"`
while the jmo inside was 1.1.1, and nothing that built the image set it. It was
decided on 2026-12-01 that the last stage makes the label from a build argument,
JMO_VERSION, and that everything that builds an image it can publish passes
pyproject.toml's version as that argument: release.yml's two build jobs, and
the Makefile's `docker-build` and `docker-build-local` (`jmo build` is in
tests/cli/test_build_version_label.py). Built without it, the label must say
that no version was given, and hold no number that could pass for one.

The argument sits after the stage's last RUN. Every RUN after an ARG sees it as
an environment variable, so a new value would run every later RUN again: each
release, and each build without the argument, would install everything anew.

Building the image takes many minutes, so these read the files that decide the
label. acceptance row J13.1341 builds it on a runner.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / "Dockerfile"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"
MAKEFILE = REPO_ROOT / "Makefile"
GUIDE = REPO_ROOT / "docs" / "DOCKER_README.md"

ARGUMENT = "JMO_VERSION"
VERSION_LABEL = "org.opencontainers.image.version"
NUMBER = re.compile(r"\d+\.\d+")
# A version no installed jmo has, so a value that came from elsewhere shows.
GIVEN = "9.9.9"


# --- Dockerfile ---------------------------------------------------------------


def _last_stage() -> list[str]:
    """The last stage's instructions, from its FROM, each on one line.

    Comment and blank lines go first, as Docker drops them inside a continued
    instruction too. read_text's universal newlines turn a Windows checkout's
    CRLF into LF, so each `\\` is directly before the newline it continues."""
    lines = DOCKERFILE.read_text(encoding="utf-8").splitlines()
    kept = [
        line for line in lines if line.strip() and not line.lstrip().startswith("#")
    ]
    joined = re.sub(r"\\\n", " ", "\n".join(kept))
    instructions = [line.strip() for line in joined.splitlines()]
    starts = [i for i, ins in enumerate(instructions) if _keyword(ins) == "FROM"]
    assert starts, "the Dockerfile has no FROM"
    return instructions[starts[-1] :]


def _keyword(instruction: str) -> str:
    return instruction.split(None, 1)[0].upper()


def _declared(instruction: str) -> dict[str, str | None]:
    """The ARGs an ARG instruction declares: name to default, None for none."""
    found: dict[str, str | None] = {}
    for word in shlex.split(instruction.split(None, 1)[1]):
        name, equals, default = word.partition("=")
        found[name] = default if equals else None
    return found


_PAIR = re.compile(r"""(\S+?)=("(?:[^"\\]|\\.)*"|'[^']*'|\S+)""")


def _version_label() -> tuple[str | None, dict[str, str | None], int | None]:
    """The raw value of the last stage's last version label, the ARGs its stage
    declares before it, and the index of the first of those that the label
    names. The value keeps its quotes: Docker substitutes in double quotes and
    bare words, and not in single quotes."""
    stage = _last_stage()
    declared: dict[str, str | None] = {}
    where: dict[str, int] = {}
    found: tuple[str | None, dict[str, str | None], int | None] = (None, {}, None)
    for index, instruction in enumerate(stage):
        keyword = _keyword(instruction)
        if keyword == "ARG":
            for name, default in _declared(instruction).items():
                declared[name] = default
                where.setdefault(name, index)
        elif keyword == "LABEL":
            for key, value in _PAIR.findall(instruction.split(None, 1)[1]):
                if key.strip("\"'") == VERSION_LABEL:
                    names = set(_names(value)) & set(declared)
                    first = min((where[n] for n in names), default=None)
                    found = (value, dict(declared), first)
    return found


_REFERENCE = re.compile(
    r"\$\{(?P<braced>[A-Za-z_]\w*)(?:(?P<op>:?[-+])(?P<word>[^}]*))?\}"
    r"|\$(?P<bare>[A-Za-z_]\w*)"
)


def _names(value: str) -> list[str]:
    if value.startswith("'"):
        return []
    return [m["braced"] or m["bare"] for m in _REFERENCE.finditer(value)]


def _evaluate(value: str, args: dict[str, str | None]) -> str:
    """The label's value with `args` as the build's arguments, None for one
    that is unset. Knows `$X`, `${X}`, `${X:-word}`, `${X-word}`, `${X:+word}`
    and `${X+word}`; any other substitution fails the test rather than being
    read wrongly."""
    if value.startswith("'"):
        return value[1:-1]
    if value.startswith('"'):
        value = value[1:-1]

    def substitute(m: re.Match[str]) -> str:
        name = m["braced"] or m["bare"]
        current = args.get(name)
        op, word = m["op"], m["word"] or ""
        if op is None:
            return current or ""
        if op == ":-":
            return current or word
        if op == "-":
            return current if current is not None else word
        if op == ":+":
            return word if current else ""
        return word if current is not None else ""  # "+"

    result = _REFERENCE.sub(substitute, value)
    assert "$" not in result, f"cannot read the substitution in {value!r}"
    return result


def test_the_version_label_is_made_from_a_build_argument_of_its_stage() -> None:
    value, declared, first = _version_label()
    assert value is not None, (
        f"the last stage sets no {VERSION_LABEL} label, so the image carries its "
        "base image's version"
    )
    assert ARGUMENT in declared and ARGUMENT in _names(value), (
        f"the version label is {value}, not made from the build argument {ARGUMENT} "
        "declared in its stage before it; an ARG before a FROM is not seen there"
    )
    given = {**declared, ARGUMENT: GIVEN}
    assert _evaluate(value, given) == GIVEN, (
        f"built with --build-arg {ARGUMENT}={GIVEN}, the label is "
        f"{_evaluate(value, given)!r}"
    )


def test_built_without_the_argument_the_label_holds_no_version() -> None:
    value, declared, _ = _version_label()
    assert value is not None, f"the last stage sets no {VERSION_LABEL} label"
    plain = _evaluate(value, declared)
    assert plain, f"built without {ARGUMENT}, the version label {value} is empty"
    assert not NUMBER.search(plain), (
        f"built without {ARGUMENT}, the version label is {plain!r}, which reads as "
        "a version; it must say that no version was given"
    )


def test_the_argument_is_declared_after_the_stages_last_run() -> None:
    stage = _last_stage()
    value, _, first = _version_label()
    assert value is not None and first is not None, (
        f"the version label is not made from an ARG of its stage: {value}"
    )
    runs = [i for i, ins in enumerate(stage) if _keyword(ins) == "RUN"]
    assert runs and first > runs[-1], (
        f"`{stage[first]}` comes before the stage's last RUN, `{stage[runs[-1]][:60]}"
        "...`, so every new version installs everything after it again"
    )


def test_the_docker_guide_builds_the_image_with_the_argument() -> None:
    guide = GUIDE.read_text(encoding="utf-8")
    assert re.search(
        rf"^docker build .*--build-arg {ARGUMENT}=", guide, re.MULTILINE
    ), f"{GUIDE.name} shows no `docker build --build-arg {ARGUMENT}=...`"


# --- release.yml ----------------------------------------------------------------

BUILD_JOBS = ("docker-build-amd64", "docker-build-arm64")
_FROM_STEP = re.compile(
    rf"{ARGUMENT}=\$\{{\{{\s*steps\.([A-Za-z_][\w-]*)\.outputs\.([A-Za-z_][\w-]*)"
    r"\s*\}\}"
)


def _version_step(job: str) -> tuple[dict, str]:
    """The step of `job` whose output its build-push-action step passes as the
    argument, and that output's name."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = workflow["jobs"][job]["steps"]
    builds = [
        i
        for i, step in enumerate(steps)
        if step.get("uses", "").startswith("docker/build-push-action@")
    ]
    assert len(builds) == 1, f"{job} has {len(builds)} build-push-action steps"
    build_args = str(steps[builds[0]].get("with", {}).get("build-args", ""))
    passed = [
        line.strip()
        for line in build_args.splitlines()
        if line.strip().startswith(f"{ARGUMENT}=")
    ]
    assert len(passed) == 1, f"{job}'s build passes {ARGUMENT} {len(passed)} times"
    source = _FROM_STEP.fullmatch(passed[0])
    assert source, (
        f"{job} passes `{passed[0]}`, not an output of a step that reads "
        "pyproject.toml; github.ref_name is `v2.0.0` on a tag and a branch name on "
        "a dry run"
    )
    step_id, output = source.groups()
    found = [i for i, step in enumerate(steps) if step.get("id") == step_id]
    assert len(found) == 1, f"{job} has no single step with id {step_id}"
    assert found[0] < builds[0], f"{job}'s step {step_id} runs after the build"
    step = steps[found[0]]
    assert "if" not in step, f"{job}'s step {step_id} can be skipped: {step['if']}"
    return step, output


@pytest.mark.parametrize("job", BUILD_JOBS)
def test_each_release_build_passes_the_version_its_own_job_reads(job: str) -> None:
    step, output = _version_step(job)
    run = step.get("run", "")
    assert "pyproject.toml" in run and "tomllib" in run, run
    assert "${{" not in run, f"an expression in a script: {run}"
    writes = [
        line
        for line in run.splitlines()
        if "GITHUB_OUTPUT" in line and re.search(rf"\b{re.escape(output)}=", line)
    ]
    assert writes, f"{job}'s step writes no `{output}=` to $GITHUB_OUTPUT: {run}"


@pytest.mark.skipif(sys.platform == "win32", reason="runs the step's script in bash")
@pytest.mark.parametrize("job", BUILD_JOBS)
def test_each_release_version_step_writes_pyprojects_version(
    job: str, tmp_path: Path
) -> None:
    """The script itself, as GitHub runs it, in a tree whose version is GIVEN:
    the output the build reads must hold that version."""
    if shutil.which("bash") is None:
        pytest.skip("bash is not installed")
    step, output = _version_step(job)
    (tmp_path / "pyproject.toml").write_text(
        f'[project]\nname = "jmo-security"\nversion = "{GIVEN}"\n', encoding="utf-8"
    )
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").symlink_to(sys.executable)
    script = tmp_path / "step.sh"
    script.write_text(step["run"], encoding="utf-8")
    outputs = tmp_path / "github_output"
    outputs.touch()
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "GITHUB_OUTPUT": str(outputs),
    }

    ran = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )

    assert ran.returncode == 0, ran.stderr
    written = dict(
        line.split("=", 1)
        for line in outputs.read_text(encoding="utf-8").splitlines()
        if "=" in line
    )
    assert written.get(output) == GIVEN, written


# --- Makefile -----------------------------------------------------------------

# Records its arguments, one a line, in place of the `docker` a recipe runs.
FAKE_DOCKER = '#!/bin/sh\nprintf "%s\\n" "$@" > "$FAKE_DOCKER_LOG"\n'


def _docker_argv(target: str, folder: Path, bin_dir: Path) -> list[str]:
    """The arguments `make <target>`, run in `folder`, gives `docker`."""
    log = folder / "argv.log"
    # Nothing from an outer make or shell may set VERSION for this one.
    outer = ("VERSION", "MAKEFLAGS", "MFLAGS", "MAKELEVEL")
    env = {k: v for k, v in os.environ.items() if k not in outer}
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["FAKE_DOCKER_LOG"] = str(log)
    made = subprocess.run(
        ["make", "-s", "-f", str(MAKEFILE), target],
        cwd=folder,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert made.returncode == 0, made.stderr
    args = log.read_text(encoding="utf-8").splitlines()
    assert args[:1] == ["build"], args
    return args


@pytest.mark.skipif(sys.platform == "win32", reason="runs the Makefile under sh")
@pytest.mark.parametrize("target", ["docker-build", "docker-build-local"])
def test_a_make_target_passes_the_version_pyproject_gives(
    target: str, tmp_path: Path
) -> None:
    """Run in a folder whose pyproject.toml says GIVEN, the build is given it.
    In one with no pyproject.toml VERSION is empty, and no argument is given:
    an empty one would leave the label empty."""
    if shutil.which("make") is None:
        pytest.skip("make is not installed")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(FAKE_DOCKER, encoding="utf-8")
    (bin_dir / "docker").chmod(0o755)
    with_version, without = tmp_path / "with", tmp_path / "without"
    with_version.mkdir()
    without.mkdir()
    (with_version / "pyproject.toml").write_text(
        f'[project]\nname = "jmo-security"\nversion = "{GIVEN}"\n', encoding="utf-8"
    )

    given = _docker_argv(target, with_version, bin_dir)
    none = _docker_argv(target, without, bin_dir)

    passed = [arg for arg in given if arg.startswith(f"{ARGUMENT}=")]
    assert passed == [f"{ARGUMENT}={GIVEN}"], given
    assert given[given.index(passed[0]) - 1] == "--build-arg", given
    assert not [arg for arg in none if ARGUMENT in arg], none
