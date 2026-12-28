"""A killed `jmo scan` resumes without the targets that had finished (#1908).

The targets were collected in the order of submission: until the first one had
ended, none behind it was checkpointed. A crash or a kill then lost them all, and
`--resume` scanned them again.

Each scan is the real `jmo scan` in a process of its own, with a stand-in for the
job that scans a repository. The process kills itself from inside the slow job, so
the kill depends on no timing, and it reaches the interpreter also where that is
started through a launcher (a Windows venv).
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

from scripts.cli.scan_session import SESSION_FILE

ROOT = Path(__file__).resolve().parents[2]

# argv: "kill" or "finish", the file that lists what was scanned, then jmo's own.
CHILD = """
import os, signal, sys, threading

from scripts.cli import jmo, scan_jobs, scan_session
from scripts.core.scan_timings import State, ToolRun, write_scan_timings

mode, scanned = sys.argv[1:3]
sys.argv[1:3] = []
lock, fast_saved = threading.Lock(), threading.Event()
save_session = scan_session.save_session


def save(session, path):
    written = save_session(session, path)
    if written and {("repo", "fast1"), ("repo", "fast2")} <= set(
        session.completed_targets
    ):
        fast_saved.set()
    return written


def scan_repository(repo, results_dir, *args, result_name, **kwargs):
    with lock, open(scanned, "a", encoding="utf-8") as listed:
        listed.write(result_name + "\\n")
    if mode == "kill" and result_name == "slow":
        fast_saved.wait(10)  # when it does not come, the kill comes all the same
        os.kill(os.getpid(), getattr(signal, "SIGKILL", signal.SIGTERM))
    rows = {"trivy": ToolRun("trivy", State.RAN, seconds=0.0, exit_code=0)}
    out = results_dir / result_name
    out.mkdir(parents=True, exist_ok=True)
    write_scan_timings(
        out, rows, target=result_name, target_type="repo", wall_seconds=0.0
    )
    return result_name, rows


scan_session.save_session = save
scan_jobs.scan_repository = scan_repository
jmo._check_scan_tools = lambda args, tools: (tools, [])
jmo._warn_critical_updates = lambda *args, **kwargs: None
sys.exit(jmo.cmd_scan(jmo.parse_args()))
"""


def test_only_the_target_that_had_not_finished_is_scanned_again(tmp_path):
    names = ["slow", "fast1", "fast2"]  # the slow one is submitted first
    for name in ("home", *names):
        (tmp_path / name).mkdir()
    (tmp_path / "child.py").write_bytes(CHILD.encode())
    (tmp_path / "jmo.yml").write_bytes(b"outputs: [json]\n")
    listed = "".join(f"{tmp_path / name}\n" for name in names)
    (tmp_path / "targets.txt").write_bytes(listed.encode())
    results = tmp_path / "results"
    env = {
        **os.environ,
        "HOME": str(tmp_path / "home"),
        "USERPROFILE": str(tmp_path / "home"),
        "PYTHONPATH": str(ROOT),
    }

    def scan(mode, *extra):
        """The process, and the names of the repositories it scanned."""
        scanned = tmp_path / f"{mode}.txt"
        paths = {
            "--targets": "targets.txt",
            "--config": "jmo.yml",
            "--results-dir": "results",
            "--history-db": "history.db",
        }
        flags = [x for flag, name in paths.items() for x in (flag, tmp_path / name)]
        proc = subprocess.run(
            [sys.executable, tmp_path / "child.py", mode, scanned, "scan", *flags]
            + ["--tools", "trivy", "--threads", "3", *extra],
            cwd=tmp_path,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=25,
        )
        assert scanned.exists(), proc.stderr.decode(errors="replace")
        return proc, sorted(scanned.read_text(encoding="utf-8").split())

    killed, scanned = scan("kill")

    said = killed.stderr.decode(errors="replace")
    assert scanned == sorted(names), said
    if sys.platform == "win32":
        assert killed.returncode != 0, said
    else:
        assert killed.returncode == -signal.SIGKILL, said
    session = json.loads((results / SESSION_FILE).read_bytes())
    completed = {t["target_id"]: t["completed"] for t in session["targets"].values()}
    assert completed == {"slow": False, "fast1": True, "fast2": True}

    resumed, scanned = scan("finish", "--resume")

    assert resumed.returncode == 0, resumed.stderr.decode(errors="replace")
    assert scanned == ["slow"]
    metadata = json.loads((results / ".scan_metadata.json").read_bytes())
    assert sorted(row["target"] for row in metadata["tool_runs"]) == sorted(names)
    assert not (results / SESSION_FILE).exists()
