"""J13's Docker image and containers, and their removal.

Killing the `docker` command leaves its container running. So every container
gets a name, and is removed by that name whatever happens. The image is removed
too. Docker keeps both outside the gate's own folders, and so does its build
cache, which is left alone.
"""

from __future__ import annotations

import shutil
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from .process import CALLER, Command, inherited, run
from .record import Blocked, RowRecord

# Where the caller's Docker is.
DOCKER = ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG")


def need_docker(row: RowRecord, cwd: Path) -> dict[str, str]:
    """The environment for `docker`. Raise `Blocked` unless Docker answers."""
    env = inherited((*CALLER, *DOCKER)) | {"LANG": "C.UTF-8"}
    if shutil.which("docker", path=env.get("PATH")) is None:
        raise Blocked("docker-missing", "docker is not installed on this host")
    running = run(
        ["docker", "version"], cwd=cwd, env=env, timeout=60, scratch=row.scratch
    )
    if running.exit_code != 0:
        raise Blocked(
            "docker-not-running",
            "this host's Docker does not answer",
            commands=[running],
        )
    return env


class Docker:
    def __init__(self, row: RowRecord, cwd: Path) -> None:
        self.row = row
        self.cwd = cwd
        self.image = f"jmo-gate-{uuid.uuid4().hex[:12]}"
        self.env = need_docker(row, cwd)

    def _quiet(self, *args: str, timeout: float = 300) -> Command:
        return run(
            ["docker", *args],
            cwd=self.cwd,
            env=self.env,
            timeout=timeout,
            scratch=self.row.scratch,
        )

    @contextmanager
    def built(self, source: Path, *options: str) -> Iterator[Command]:
        """Build the image from `source`, and remove it afterwards."""
        try:
            yield self.row.run(
                ["docker", "build", "--tag", self.image, *options, str(source)],
                cwd=self.cwd,
                env=self.env,
                timeout=2700,
            )
        finally:
            self._quiet("image", "rm", "--force", self.image)

    def label(self, name: str) -> Command:
        """The value of one of the image's labels, as its own output."""
        return self.row.save(
            self._quiet(
                *("image", "inspect", "--format"),
                *(f'{{{{index .Config.Labels "{name}"}}}}', self.image),
            )
        )

    def open_up(self, folder: Path) -> None:
        """Let the gate remove what a container wrote to `folder`. The image's
        user owns those files, and some of them are for it alone."""
        name = f"jmo-gate-{uuid.uuid4().hex[:12]}"
        try:
            self.row.save(
                self._quiet(
                    *("run", "--rm", "--pull=never", "--name", name),
                    *("--volume", f"{folder}:/opened", "--entrypoint", "chmod"),
                    *(self.image, "-R", "a+rwX", "/opened"),
                )
            )
        finally:
            self._quiet("rm", "--force", name)

    def run(
        self, *args: str, options: Sequence[str] = (), timeout: float = 120
    ) -> Command:
        """`docker run` on the image that was built, and never on one with the
        same name from a registry."""
        name = f"jmo-gate-{uuid.uuid4().hex[:12]}"
        try:
            return self.row.run(
                ["docker", "run", "--rm", "--pull=never", "--name", name]
                + [*options, self.image, *args],
                cwd=self.cwd,
                env=self.env,
                timeout=timeout,
            )
        finally:
            self._quiet("rm", "--force", name)
