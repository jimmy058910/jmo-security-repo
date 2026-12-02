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

from pathlib import Path

import pytest
from jmo_gate.image import Docker
from jmo_gate.process import Command
from jmo_gate.product import Run, declared_version, declared_yara, said_version
from jmo_gate.promised import PROGRAMS, expect_finished, expect_pinned, lay_out
from jmo_gate.record import RowRecord, error_line

VERSION_LABEL = "org.opencontainers.image.version"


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
    """Issue #1341: the label equals `jmo --version`, run inside the image. The
    image is built with Docker alone, from the commit's Dockerfile. So a label that
    only the release workflow sets is not seen. It was decided on 2026-12-01 that
    a plain build must give the right label. The row's `build_arg` in rows.toml is
    the one thing to change if that changes: it names a build argument that is
    then given pyproject.toml's version. Docker's build cache makes this second
    build a short one."""
    (name,) = [one.build_arg for one in run.inputs.rows if one.id == row.row_id]
    options: list[str] = []
    if name:
        with row.reading("pyproject.toml"):
            options = ["--build-arg", f"{name}={declared_version(run.build)}"]
    docker = Docker(row, folder)
    with docker.built(run.source_copy(folder / "source"), *options) as build:
        need_image(row, build)
        version = docker.run("--version")
        row.expect_exit(version, 0, "version-exit")
        label = docker.label(VERSION_LABEL)
        inside, said = said_version(version), label.stdout.strip()
        if label.exit_code != 0 or said != inside:
            row.problem(
                "version-label",
                f"the image's version label is {said or 'empty'}, and the jmo in "
                f"it is {inside}",
                detail={"label": said, "inside": inside},
                command=label,
            )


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
