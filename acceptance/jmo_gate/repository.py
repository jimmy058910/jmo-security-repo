"""Read one commit from the repository the gate was given.

`git archive` is not used, because what it exports can change while the
commit's id stays the same. Measured with git 2.47.3: a replace ref swapped a
file's content, and in `.git/info/attributes` an `export-ignore` line dropped a
file and a filter rewrote one.

So the tree is read with `ls-tree` and its files with `cat-file --batch`, which
apply no attributes and no filters. Every call ignores replace refs, and the
user's and the system's git settings. Git still reads the repository's own
config file and trusts its object store, so this is not a check on either.
"""

from __future__ import annotations

import errno
import io
import os
import re
import subprocess
from pathlib import Path
from typing import NamedTuple

from . import GateFault
from .process import CALLER, inherited

SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_COMMITTER = re.compile(rb"^committer .* (\d+) [+-]\d{4}$", re.MULTILINE)
# What a file system says when a tree's own names do not fit together.
_CLASHES = (errno.EEXIST, errno.EISDIR, errno.ENOTDIR, errno.ENAMETOOLONG)


class UnsafeTree(Exception):
    """The commit's files cannot be written out safely. That is the
    candidate's problem, and not a fault in the gate."""


class Commit(NamedTuple):
    git_dir: str
    sha: str
    time: int


def git(
    args: list[str], cwd: Path, stdin: bytes = b""
) -> subprocess.CompletedProcess[bytes]:
    env = inherited(CALLER) | {
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ATTR_NOSYSTEM": "1",
    }
    try:
        return subprocess.run(
            ["git", "--no-replace-objects", *args],
            cwd=cwd,
            env=env,
            input=stdin,
            capture_output=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GateFault(f"git {args[0]} did not finish: {exc}") from exc


def _read(commit: Commit, args: list[str], cwd: Path, stdin: bytes = b"") -> bytes:
    done = git([f"--git-dir={commit.git_dir}", *args], cwd, stdin)
    if done.returncode != 0:
        said = done.stderr.decode("utf-8", "replace").strip()
        raise GateFault(f"git {args[0]} failed on {commit.sha}: {said}")
    return done.stdout


def resolve(repo: Path, name: str, cwd: Path) -> Commit:
    """The commit `name` means in `repo`, which may be bare."""
    found = git(["-C", str(repo), "rev-parse", "--absolute-git-dir"], cwd)
    if found.returncode != 0:
        said = found.stderr.decode("utf-8", "replace").strip()
        raise GateFault(f"--repo {repo} cannot be used as a git repository: {said}")
    git_dir = os.fsdecode(found.stdout).rstrip("\n")
    named = git(
        [
            *(f"--git-dir={git_dir}", "rev-parse", "--verify", "--quiet"),
            *("--end-of-options", f"{name}^{{commit}}"),
        ],
        cwd,
    )
    sha = named.stdout.decode("utf-8", "replace").strip()
    if named.returncode != 0 or not SHA.fullmatch(sha):
        raise GateFault(f"--commit {name!r} is not a commit in {repo}")
    # The commit object itself: `git show` would follow the repository's
    # log settings.
    commit = Commit(git_dir, sha, 0)
    header = _read(commit, ["cat-file", "commit", sha], cwd).partition(b"\n\n")[0]
    committer = _COMMITTER.search(header)
    if committer is None:
        raise GateFault(f"commit {sha} does not say when it was made")
    return commit._replace(time=int(committer.group(1)))


def _entries(commit: Commit, target: Path, cwd: Path) -> list[tuple[str, str, Path]]:
    """(mode, object id, where it goes) of each tracked file, without the
    commit's own `acceptance/`."""
    listing = _read(commit, ["ls-tree", "-r", "-z", "--full-tree", commit.sha], cwd)
    entries = []
    for line in listing.split(b"\0")[:-1]:
        about, _, name = line.partition(b"\t")
        mode, _, oid = about.decode("ascii").split()
        parts = os.fsdecode(name).split("/")
        if parts[0] == "acceptance":
            continue
        # Git refuses to add such names, but a tree can be written without it.
        if any(p in ("", ".", "..") or p.lower() == ".git" for p in parts):
            raise UnsafeTree(f"it has a file named {'/'.join(parts)!r}")
        entries.append((mode, oid, target.joinpath(*parts)))
    return entries


def export(commit: Commit, target: Path, cwd: Path) -> None:
    """Write the commit's files under `target`, exactly as committed. Modes and
    times come from the commit, so the caller's umask cannot change the wheel."""
    entries = _entries(commit, target, cwd)
    files = [entry for entry in entries if entry[0] != "160000"]
    wanted = "".join(f"{oid}\n" for _, oid, _ in files).encode("ascii")
    objects = io.BytesIO(_read(commit, ["cat-file", "--batch"], cwd, wanted))
    target.mkdir(parents=True)
    links: list[tuple[Path, str]] = []
    try:
        for mode, oid, path in files:
            header = objects.readline().decode("ascii", "replace").split()
            if header[:2] != [oid, "blob"]:
                raise GateFault(f"git cannot read {oid}, a file of {commit.sha}")
            data = objects.read(int(header[2]))
            objects.read(1)  # the line break after each object
            if mode == "120000":
                if not data or b"\0" in data:
                    name = path.relative_to(target).as_posix()
                    raise UnsafeTree(f"its link {name!r} leads nowhere")
                links.append((path, os.fsdecode(data)))
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o755 if mode == "100755" else 0o644)
            os.utime(path, (commit.time, commit.time))
        # A submodule's files are in another repository. It is an empty folder,
        # as it is for `git archive`.
        for _, _, path in (entry for entry in entries if entry[0] == "160000"):
            path.mkdir(parents=True, exist_ok=True)
        # Links come last, so no file is ever written through one.
        for path, leads_to in links:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(leads_to)
    except OSError as exc:
        if exc.errno not in _CLASHES:
            raise GateFault(f"{commit.sha} cannot be written out: {exc}") from exc
        kind = type(exc).__name__
        raise UnsafeTree(f"its file names do not fit together ({kind})") from exc
    root = os.path.realpath(target)
    for path, _ in links:
        if not Path(os.path.realpath(path)).is_relative_to(root):
            name = path.relative_to(target).as_posix()
            raise UnsafeTree(f"its link {name!r} leads out of it")
