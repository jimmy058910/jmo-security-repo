"""J14: a clean Windows machine finishes a scan in two commands.

The v2.0.0 design spec, section 11: "A clean Windows VM with no Python reaches a
finished scan in two commands." Section 12 says this takes uv as already there.
So the two commands are README.md's:

  uv tool install --python 3.12 "jmo-security[yara]"
  jmo scan --repo ./myapp --human-logs

The first one installs the candidate's wheel, which the gate built on this host,
and not the one on PyPI. Both run in a profile made for this row, with nothing in
it. Like a clean machine, it has no Python of its own: uv must use one that it
installs. The PATH has uv, git and Windows itself, and the folder where uv puts
`jmo`. uv's installer puts that folder on the PATH.

What a runner cannot give:

  a new Windows account   the profile is a new folder, in the same account
  a console               nobody can answer a prompt, so JMo does not ask
                          whether to install the scanners

Neither document says what a finished scan is. Pull request #1709, which tried
this by hand, did not count a scan that exits 0 with 11 scanners missing. So this
row goes by docs/TOOLS.md instead: see jmo_gate/promised.py. The exit code and
the scanners have keys of their own, `scan-exit` and `scanners-missing`.

The row needs a Windows runner. The gate needs a `sh` there, such as the one that
comes with Git for Windows.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from jmo_gate.product import EXE, PYTHON, Run
from jmo_gate.promised import expect_finished, lay_out
from jmo_gate.record import RowRecord


@pytest.mark.row("J14")
def test_install_and_scan_finish_a_scan_on_a_clean_machine(
    run: Run, row: RowRecord, folder: Path
) -> None:
    run.need_platform("win", "Windows")
    run.need_jmo()
    # A short name: Windows limits how long a path can be.
    env = run.clean_profile(run.work / "p14")
    wheel = Path(run.build.wheel.removesuffix("[yara]"))
    shutil.copyfile(wheel, folder / wheel.name)

    install = row.run(
        ["uv", "tool", "install", "--python", PYTHON, f"./{wheel.name}[yara]"],
        cwd=folder,
        env=env,
        timeout=900,
    )
    if not row.expect_exit(install, 0, "install-exit"):
        return
    if not (Path(env["UV_TOOL_BIN_DIR"]) / f"jmo{EXE}").is_file():
        row.stop("no-jmo-command", "the install left no `jmo` command")

    lay_out(folder / "myapp")
    scan = row.run(
        ["jmo", "scan", "--repo", "./myapp", "--human-logs"],
        cwd=folder,
        env=env,
        timeout=1800,
    )
    expect_finished(row, scan, folder / "results")
