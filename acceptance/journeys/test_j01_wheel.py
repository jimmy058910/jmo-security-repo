"""J01: the wheel builds, installs and reports its version."""

from __future__ import annotations

import re

import pytest
from jmo_gate.product import PYTHON, Run, declared_version
from jmo_gate.record import RowRecord


@pytest.mark.row("J01")
def test_the_wheel_builds_installs_and_reports_its_version(
    run: Run, row: RowRecord
) -> None:
    for command in run.build.commands:
        row.ran(command)
    if run.build.problem is not None:
        problem = run.build.problem
        row.stop(problem.key, problem.text, detail=problem.detail)

    # uv only warns about an extra the wheel does not have.
    yara = row.save(
        run.product_python("import importlib.metadata as m; m.version('yara-x')")
    )
    if yara.exit_code != 0:
        row.problem(
            "no-yara-extra", "the [yara] extra did not install yara-x", command=yara
        )
    python = row.save(
        run.product_python("import sys; print(*sys.version_info[:2], sep='.')")
    )
    if python.stdout.strip() != PYTHON:
        got = python.stdout.strip()
        row.problem("python", f"JMo runs on Python {got}, not {PYTHON}", detail=got)

    folder = run.folder("J01")
    version = row.run(["jmo", "--version"], cwd=folder, env=run.env(folder / "home"))
    if not row.expect_exit(version, 0, "version-exit"):
        return
    with row.reading("pyproject.toml"):
        declared = declared_version(run.build)
    printed = re.search(r"\bv?(\d+\.\d+\.\d+\S*)", version.stdout)
    got = printed.group(1) if printed else "no version"
    if got != declared:
        row.problem(
            "version",
            f"`jmo --version` says {got}, and pyproject.toml says {declared}",
            detail={"expected": declared, "got": got},
        )
