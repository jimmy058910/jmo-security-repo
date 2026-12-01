"""The gate: build one commit of JMo, install it clean, and judge each row.

    ./gate --repo CLONE --commit COMMIT --out FOLDER [--rows J04,J07]

README.md beside this folder holds the contract. Here, `main` returns `PASSED`
or `RED` only when a scorecard it has checked says so. Anything else, a crash
included, becomes exit 2 in launch.sh, so no failure of the gate can look like
a result.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import signal
import sys
import tempfile
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from . import ACCEPTANCE, GateFault, keys, scorecard
from .process import CALLER, Command, inherited, run
from .product import Context

# launch.sh turns these into 0 and 1, and everything else into 2.
PASSED = 10
RED = 11

_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_ROW_FOLDER = re.compile(r"J\d\d(?:\.\w+)?")


def git(args: list[str], scratch: Path) -> Command:
    return run(
        ["git", *args], cwd=scratch, env=inherited(CALLER), timeout=60, scratch=scratch
    )


def in_checkout(path: Path) -> bool:
    return any((folder / ".git").exists() for folder in (path, *path.parents))


def prepare_out(out: Path) -> None:
    """Make `out` usable, without an earlier run's scorecard or evidence. This
    comes first, so a run that then fails leaves no scorecard behind.

    `evidence` is a common name, so a folder of that name is only removed when
    it holds nothing but row folders. Anything else in it is somebody's work."""
    evidence = out / "evidence"
    try:
        out.mkdir(parents=True, exist_ok=True)
        (out / "scorecard.json").unlink(missing_ok=True)
        if evidence.is_symlink() or evidence.exists():
            foreign = evidence.is_symlink() or any(
                entry.is_symlink()
                or not entry.is_dir()
                or not _ROW_FOLDER.fullmatch(entry.name)
                for entry in evidence.iterdir()
            )
            if foreign:
                raise GateFault(
                    f"{evidence} holds something this gate did not write, so it "
                    "was left alone: choose another --out"
                )
            shutil.rmtree(evidence)
        evidence.mkdir()
    except OSError as exc:
        raise GateFault(f"--out {out} cannot be used: {exc}") from exc


def make_work(out: Path) -> Path:
    """A folder for this run's builds, homes and scans, outside every checkout.

    It goes inside `out`, which its caller chose and which can hold it: /tmp is
    a small RAM disk on some hosts. When `out` is in a checkout, as it is in CI,
    it goes in the system's temporary folder.
    """
    parents = [out] if not in_checkout(out) else [Path(tempfile.gettempdir()).resolve()]
    if in_checkout(parents[0]):
        raise GateFault(
            f"both --out and the temporary folder {parents[0]} are inside a "
            "checkout: set TMPDIR to a folder that is not"
        )
    try:
        return Path(tempfile.mkdtemp(prefix="gate-work-", dir=parents[0]))
    except OSError as exc:
        raise GateFault(f"no working folder in {parents[0]}: {exc}") from exc


def resolve_candidate(repo: Path, commit: str, scratch: Path) -> tuple[str, str, str]:
    """The git directory, the full sha and the commit's time."""
    found = git(["-C", str(repo), "rev-parse", "--absolute-git-dir"], scratch)
    if found.exit_code != 0:
        raise GateFault(f"--repo {repo} is not a git repository")
    git_dir = found.stdout.strip()
    at = f"--git-dir={git_dir}"
    named = git(
        [
            *(at, "rev-parse", "--verify", "--quiet"),
            *("--end-of-options", f"{commit}^{{commit}}"),
        ],
        scratch,
    )
    sha = named.stdout.strip()
    if named.exit_code != 0 or not _SHA.fullmatch(sha):
        raise GateFault(f"--commit {commit!r} is not a commit in {repo}")
    shown = git([at, "show", "--no-patch", "--format=%ct", sha], scratch)
    if shown.exit_code != 0:
        raise GateFault(f"git cannot read commit {sha}")
    return git_dir, sha, shown.stdout.strip()


def journeys_commit(scratch: Path) -> str:
    """Which commit these journeys are from.

    `git archive` writes it into journeys-commit.txt (the `export-subst`
    attribute in acceptance/.gitattributes). In a checkout git says, and
    changes not yet committed are marked, because no commit holds them.
    """
    try:
        text = (ACCEPTANCE / "journeys-commit.txt").read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise GateFault(f"journeys-commit.txt cannot be read: {exc}") from exc
    if _SHA.fullmatch(text):
        return text
    here = ["-C", str(ACCEPTANCE)]
    tracked = git([*here, "ls-files", "--error-unmatch", "gate"], scratch)
    head = git([*here, "rev-parse", "--verify", "HEAD"], scratch)
    changes = git([*here, "status", "--porcelain", "--", "."], scratch)
    if tracked.exit_code or head.exit_code or changes.exit_code:
        raise GateFault(
            "these journeys do not say which commit they are from: run them "
            "from `git archive <commit> acceptance`, or from a checkout"
        )
    return head.stdout.strip() + ("-dirty" if changes.stdout.strip() else "")


def judge(args: argparse.Namespace, out: Path, work: Path, started: str) -> int:
    rows = scorecard.load_rows()
    selected = scorecard.select(rows, args.rows)
    repo = Path(args.repo).resolve()
    git_dir, sha, commit_time = resolve_candidate(repo, args.commit, work)
    context = Context(
        git_dir=git_dir,
        commit=sha,
        commit_time=commit_time,
        journeys_commit=journeys_commit(work),
        out=str(out),
        work=str(work),
        keys=str(keys.cache_root().absolute()),
        started=started,
        selected=selected,
    )
    context_file = work / "context.json"
    context_file.write_text(json.dumps(asdict(context)), encoding="utf-8")

    # pytest gets a process of its own, in a folder outside every checkout, with
    # none of the caller's settings. Its exit code is not the gate's.
    journeys = run(
        [sys.executable, "-I", "-B"]
        + [str(ACCEPTANCE / "launch.py"), "journeys", str(context_file)],
        cwd=work,
        env=inherited(CALLER) | {"LANG": "C.UTF-8", "TMPDIR": str(work)},
        timeout=3600,
        scratch=work,
    )
    print(journeys.stdout, end="")
    print(journeys.stderr, end="", file=sys.stderr)
    path = out / "scorecard.json"
    if not path.is_file():
        raise GateFault("the journeys wrote no scorecard")
    card = json.loads(path.read_text(encoding="utf-8"))
    passed = scorecard.verdict(card, rows, selected, sha)
    if journeys.exit_code != (0 if passed else 1):
        raise GateFault(
            f"pytest exited {journeys.exit_code}, against the scorecard's rows"
        )
    for card_row in card["rows"]:
        print(f"{card_row['id']}  {card_row['status']:8}  {card_row['reason']}")
    return PASSED if passed else RED


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="gate",
        description="Build one commit of JMo, install it clean, and judge each row.",
        epilog="Exit 0: every row that ran passed. 1: at least one is fail or "
        "blocked. 2: the gate could not run, and no scorecard can be trusted.",
        allow_abbrev=False,
    )
    parser.add_argument("--repo", required=True, help="a git clone of JMo")
    parser.add_argument("--commit", required=True, help="the commit to judge")
    parser.add_argument("--out", required=True, help="where the results go")
    parser.add_argument("--rows", help="only these rows, such as J04,J07")
    args = parser.parse_args(argv)

    started = datetime.now(UTC).isoformat(timespec="seconds")
    # A SIGTERM must still stop what is running and remove the working folder.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(2))
    out = Path(args.out).resolve()
    work = None
    result = None
    prepared = False
    try:
        prepare_out(out)
        prepared = True
        work = make_work(out)
        result = judge(args, out, work, started)
        return result
    except GateFault as fault:
        print(f"gate: could not run: {fault}", file=sys.stderr)
        return 2
    finally:
        if result is None and prepared:
            (out / "scorecard.json").unlink(missing_ok=True)
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)
