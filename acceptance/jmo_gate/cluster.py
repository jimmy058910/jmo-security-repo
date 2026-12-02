"""J17's throwaway Kubernetes cluster: kind, which runs one inside Docker.

The cluster has its own name, its own Docker network and its own kubeconfig, so
it cannot touch another cluster on this host. janitor.py removes it, and is
started before the cluster is made. Before that, janitor.py --sweep removes the
gate's clusters that a run left behind hours ago, and swept.json says which.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import ACCEPTANCE
from .image import need_docker
from .process import run
from .record import Blocked, RowRecord

# The node image that kind 0.33.0 uses by default.
NODE = "kindest/node"
NODE_TAG = "v1.37.0"
NODE_DIGEST = "sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
NODE_IMAGE = f"{NODE}:{NODE_TAG}@{NODE_DIGEST}"
NODE_STORED = f"{NODE}@{NODE_DIGEST}"  # how `docker images` lists it


class Janitor:
    """Starts janitor.py. See there."""

    def __init__(self, env: dict[str, str], cluster: str, image: str) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-B", str(ACCEPTANCE / "jmo_gate" / "janitor.py")]
            + [cluster, *([image] if image else [])],
            cwd="/",  # the gate's folders may be removed while it runs
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            start_new_session=True,
        )
        assert self.proc.stdout is not None
        if self.proc.stdout.readline() != b"ready\n":
            raise RuntimeError("the cluster's clean-up process did not start")

    def finish(self) -> list[str]:
        """Have it clean up, and return what it could not remove."""
        try:
            said, _ = self.proc.communicate(timeout=600)
            return list(json.loads(said))
        except (subprocess.TimeoutExpired, ValueError):
            return ["the clean-up process did not say"]


@dataclass(frozen=True)
class Cluster:
    context: str  # what kubectl, trivy and jmo call it


@contextmanager
def cluster(row: RowRecord, cwd: Path, home: Path, manifest: str) -> Iterator[Cluster]:
    """Make a cluster that holds `manifest`, with its kubeconfig in `home`, and
    remove it afterwards. Raise `Blocked` when this host cannot."""
    env = need_docker(row, cwd)
    for program in ("kind", "kubectl"):
        if shutil.which(program, path=env.get("PATH")) is None:
            raise Blocked(
                f"{program}-missing",
                f"{program} is not installed on this host",
                detail=program,
            )

    def quiet(*argv: str, timeout: float, **setting: str):
        done = run(
            argv, cwd=cwd, env=env | setting, timeout=timeout, scratch=row.scratch
        )
        return row.save(done)

    def need(key: str, what: str, *argv: str, timeout: float, **setting: str) -> None:
        done = quiet(*argv, timeout=timeout, **setting)
        if done.exit_code != 0:
            raise Blocked(key, f"{what} on this host", commands=[done])

    swept = quiet(
        *(sys.executable, "-I", "-B", str(ACCEPTANCE / "jmo_gate" / "janitor.py")),
        "--sweep",
        timeout=900,
    )
    row.keep("swept.json", swept.stdout or json.dumps({"error": swept.stderr[-500:]}))
    name = f"jmo-gate-{uuid.uuid4().hex[:12]}"
    had_image = quiet("docker", "image", "inspect", NODE_STORED, timeout=60)
    janitor = Janitor(env, name, "" if had_image.exit_code == 0 else NODE_STORED)
    kubeconfig = home / ".kube" / "config"
    kubeconfig.parent.mkdir(parents=True, exist_ok=True)
    workload = cwd / "workload.yaml"
    workload.write_bytes(manifest.encode())
    remains: list[str] = []
    try:
        need(
            *("node-image", "kind's node image could not be downloaded"),
            *("docker", "pull", "--quiet", NODE_IMAGE),
            timeout=600,
        )
        need(
            *("cluster-failed", "kind could not make a cluster"),
            *("kind", "create", "cluster", "--name", name, "--image", NODE_IMAGE),
            *("--kubeconfig", str(kubeconfig), "--wait", "180s"),
            timeout=420,
            KIND_EXPERIMENTAL_DOCKER_NETWORK=name,
        )
        context = f"kind-{name}"
        # kubectl keeps a cache in its home.
        need(
            *("workload-failed", "the cluster did not take its workload"),
            *("kubectl", "--kubeconfig", str(kubeconfig), "--context", context),
            *("apply", "--filename", str(workload)),
            timeout=120,
            HOME=str(home),
        )
        yield Cluster(context)
    finally:
        remains = janitor.finish()
        row.keep("removed.json", json.dumps({"cluster": name, "left": remains}) + "\n")
        if remains:
            print(f"J17 left in Docker: {remains}", file=sys.stderr)
    if remains:
        raise Blocked(
            "cluster-not-removed",
            f"the cluster {name} was not fully removed: {', '.join(remains)}",
            detail="left in Docker",
        )
