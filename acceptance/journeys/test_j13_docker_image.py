"""J13: one Docker image does the job.

README.md promises one image that holds every tool, and gives the `docker run`
command that scans a folder with it. So the image must build from the commit's
own Dockerfile and hold each tool at its pinned version. Each one is asked for
its own version. That command must then finish a scan: see
jmo_gate/promised.py.

Three things differ from what a user would type:

  the image   is the one just built, not the one on a registry
  the folder  is writable by anyone. The image's user has uid 1000, and a
              runner's has another
  the name    each container gets one, so that it can be removed

docs/DOCKER_README.md says OSV-Scanner's databases are not in the image. So the
project has no lockfile, and OSV-Scanner is skipped.

The row needs a runner with Docker. Building the image takes many minutes.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from jmo_gate.guides import decode
from jmo_gate.image import Docker
from jmo_gate.process import Command
from jmo_gate.product import Run, declared_version, declared_yara, said_version
from jmo_gate.promised import PROGRAMS, expect_finished, expect_pinned, lay_out
from jmo_gate.record import RowRecord, error_line

VERSION_LABEL = "org.opencontainers.image.version"
# Where a fix must document the build argument that the label is made from.
DOCUMENTED_IN = "docs/DOCKER_README.md"
FROM_DOCKERFILE = "from-dockerfile"
NUMBER = re.compile(r"\d+\.\d+")


def need_image(row: RowRecord, build: Command) -> None:
    if build.exit_code == 0:
        return
    said = error_line(build.stderr)
    row.stop(
        "image-build",
        f"the image does not build: {said or 'no output'}",
        detail={
            "exit": build.exit_code,
            "timed_out": build.timed_out,
            "error": said,
        },
    )


@pytest.mark.row("J13.1341")
def test_the_images_version_label_is_what_it_holds(
    run: Run, row: RowRecord, folder: Path
) -> None:
    """Issue #1341. The image is built with Docker alone, from the commit's
    Dockerfile, so a label that only the release workflow sets is not seen.
    Docker's build cache makes these builds short after J13's.

    It was decided on 2026-12-01 that the Dockerfile takes the version as a build
    argument, which DOCUMENTED_IN documents, and makes the label from it. The
    literal goes. So the argument's name is read from the Dockerfile's version
    label, and the image is built with it set to pyproject.toml's version. The
    label must then be that version, and so must `jmo --version` inside. A second
    build without the argument must not carry a wrong number: its label must say
    plainly that no version was given, so it may hold no version number at all.

    rows.toml's `build_arg` is this row's one setting: "from-dockerfile", as
    decided, or "" for one plain build whose label must match the jmo inside."""
    (mode,) = [one.build_arg for one in run.inputs.rows if one.id == row.row_id]
    source = run.source_copy(folder / "source")
    with row.reading("pyproject.toml"):
        declared = declared_version(run.build)
    name = None
    options: list[str] = []
    if mode == FROM_DOCKERFILE:
        path = source / "Dockerfile"
        dockerfile = decode(path.read_bytes())[0] if path.is_file() else ""
        name, line = label_argument(dockerfile)
        if name is None:
            row.problem(
                "label-not-from-build-arg",
                "the Dockerfile's version label is not made from a build argument: "
                f"{line or 'it has no such label'}",
            )
        else:
            options = ["--build-arg", f"{name}={declared}"]
            path = source / DOCUMENTED_IN
            documented = decode(path.read_bytes())[0] if path.is_file() else ""
            if not re.search(rf"--build-arg[ =]{re.escape(name)}\b", documented):
                row.problem(
                    "build-arg-undocumented",
                    f"{DOCUMENTED_IN} does not show `--build-arg {name}=...`, the "
                    "build argument that the version label is made from",
                    detail=name,
                )
    docker = Docker(row, folder)
    with docker.built(source, *options) as build:
        need_image(row, build)
        version = docker.run("--version")
        row.expect_exit(version, 0, "version-exit")
        label = docker.label(VERSION_LABEL)
        inside, said = said_version(version), label.stdout.strip()
        wanted = {inside} if mode != FROM_DOCKERFILE else {inside, declared}
        if label.exit_code != 0 or {said} != wanted:
            given = f"built with {name}={declared}, " if name else ""
            row.problem(
                "version-label",
                f"{given}the image's version label is {said or 'empty'}, "
                f"pyproject.toml says {declared}, and the jmo in it is {inside}",
                detail={"label": said, "inside": inside, "declared": declared},
                command=label,
            )
    if name is None:
        return
    plain = Docker(row, folder)
    with plain.built(source) as build:
        need_image(row, build)
        label = plain.label(VERSION_LABEL)
        said = label.stdout.strip()
        if label.exit_code != 0 or not said or NUMBER.search(said):
            row.problem(
                "plain-build-label",
                f"built without {name}, the image's version label is "
                f"{said or 'empty'}, which does not say plainly that no version "
                "was given",
                detail={"label": said},
                command=label,
            )


def label_argument(dockerfile: str) -> tuple[str | None, str]:
    """The build argument that the final stage's version label is made from,
    and that label's instruction. None if the label is a literal, or names an
    argument that its stage does not declare."""
    joined = re.sub(r"\\\r?\n", " ", dockerfile)
    declared: set[str] = set()
    found: tuple[str | None, str] = (None, "")
    for line in joined.splitlines():
        words = line.strip()
        if re.match(r"(?i)FROM\s", words):
            declared = set()  # an ARG before FROM must be declared again
        elif argument := re.match(r"(?i)ARG\s+([A-Za-z_]\w*)", words):
            declared.add(argument.group(1))
        elif re.match(r"(?i)LABEL\s", words) and VERSION_LABEL in words:
            value = re.search(
                rf"{re.escape(VERSION_LABEL)}=(\"[^\"]*\"|'[^']*'|\S+)", words
            )
            used = re.search(r"\$\{?([A-Za-z_]\w*)", value.group(1)) if value else None
            name = used.group(1) if used and used.group(1) in declared else None
            found = (name, words)
    return found


@pytest.mark.row("J13")
def test_the_image_holds_every_tool_and_finishes_a_scan(
    run: Run, row: RowRecord, folder: Path
) -> None:
    docker = Docker(row, folder)
    source = run.source_copy(folder / "source")
    with docker.built(source) as build:
        need_image(row, build)
        versions = {}
        for tool, ask in PROGRAMS.items():
            said = docker.run(ask, options=["--entrypoint", tool])
            versions[tool] = said_version(said)
        zap = docker.run("-version", options=["--entrypoint", "zap"])
        last = zap.stdout.strip().splitlines()[-1:]
        versions["zap"] = last[0] if zap.exit_code == 0 and last else "none"
        # "none": not there, or it cannot say. An image that lacks it fails both.
        expect_pinned(row, {tool: run.pinned(tool) for tool in versions}, versions)
        yara = docker.run(
            *("-c", "import importlib.metadata as m; print(m.version('yara-x'))"),
            options=["--entrypoint", "python3"],
        )
        with row.reading("pyproject.toml"):
            pin = declared_yara(run.build)
        got = yara.stdout.strip() if yara.exit_code == 0 else None
        if pin is None or got != pin:
            row.problem(
                "yara-engine",
                f"YARA-X is {got}, and pyproject.toml's yara extra pins {pin}",
                detail={"expected": pin, "got": got},
                command=yara,
            )

        project = lay_out(folder / "project")
        for path in (project, *project.rglob("*")):
            path.chmod(0o777 if path.is_dir() else 0o666)
        mount = ["--volume", f"{project}:/scan"]
        scan = docker.run(
            *("scan", "--repo", "/scan", "--results-dir", "/scan/results"),
            "--human-logs",
            options=mount,
            timeout=1800,
        )
        try:
            expect_finished(row, scan, project / "results")
        finally:
            if (project / "results").is_dir():
                docker.open_up(project / "results")
