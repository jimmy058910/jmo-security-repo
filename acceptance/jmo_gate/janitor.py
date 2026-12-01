"""Remove a kind cluster when the process that made it ends, however it ends.

    python -I janitor.py CLUSTER [IMAGE]

A `finally` is not enough for a cluster. Its containers belong to Docker, and
not to the gate. A caller that stops a late gate kills the gate's whole process
group, and then no `finally` runs.

So this starts before the cluster is made. It leaves the gate's process group and
its tree, and then waits for its standard input to close. Only the process that
started it holds the other end, so that happens when that process closes it, and
also when it is killed. Then it removes everything, says what is left as one JSON
list, and ends. That is the only clean-up, so each run tests it.

It asks nothing but Docker. The gate's working folder, with the kubeconfig in
it, may be gone by then. The Docker network has the cluster's name. IMAGE is
given only when this run pulled it. It is kept while a container uses it, which
after the first look can only be another run's.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time

LABEL = "io.x-k8s.kind.cluster"  # kind puts it on each of its containers
PASSES = 30
PAUSE = 1.0


def docker(*args: str) -> tuple[int, str]:
    try:
        done = subprocess.run(
            ["docker", *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""
    return done.returncode, done.stdout.decode("utf-8", "replace")


def left(cluster: str, image: str) -> list[str] | None:
    """What is still there. None when Docker does not say."""
    code, ids = docker("ps", "--all", "--quiet", "--filter", f"label={LABEL}={cluster}")
    nets_code, nets = docker("network", "ls", "--format", "{{.Name}}")
    if code or nets_code:
        return None
    found = [f"container {name}" for name in ids.split()]
    found += [f"network {name}" for name in nets.split() if name == cluster]
    if image:
        images_code, images = docker(
            "images", "--digests", "--format", "{{.Repository}}@{{.Digest}}"
        )
        if images_code:
            return None
        users_code, users = docker(
            "ps", "--all", "--quiet", "--filter", f"ancestor={image}"
        )
        if users_code:
            return None
        if image in images.split() and not users.split():
            found.append(f"image {image}")
    return found


def remove(cluster: str, image: str) -> list[str]:
    """Docker may still be making a container for a client that was killed. So
    this stops only after two looks in a row find nothing."""
    clean = 0
    remains: list[str] | None = None
    for _ in range(PASSES):
        remains = left(cluster, image)
        clean = clean + 1 if remains == [] else 0
        if clean == 2:
            return []
        for what in remains or ():
            kind, _, name = what.partition(" ")
            if kind == "container":
                docker("rm", "--force", "--volumes", name)
            else:
                docker(kind, "rm", name)
        time.sleep(PAUSE)
    return ["Docker did not answer"] if remains is None else remains


def main(cluster: str, image: str = "") -> None:
    if os.fork():
        os._exit(0)  # the one below now belongs to init, not to the gate
    for name in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGPIPE):
        signal.signal(name, signal.SIG_IGN)
    os.write(1, b"ready\n")
    while os.read(0, 4096):
        pass
    remains = json.dumps(remove(cluster, image)).encode()
    try:
        os.write(1, remains)
    except OSError:  # nobody is left to read it
        pass


if __name__ == "__main__":
    main(*sys.argv[1:])
