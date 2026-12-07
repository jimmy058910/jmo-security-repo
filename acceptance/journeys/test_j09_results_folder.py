"""J09.1730: a results folder's name does not hide findings.

docs/TOOLS.md says that the results folder is not scanned when it is inside the
scanned tree. JMo gives its name to Opengrep as a pattern. Issue #1730 says that
the special characters in it must be escaped. Without that, a name such as
`out[1]` also matches `out1`, so Opengrep skips that folder, and the scan still
exits 0.

Each folder here holds a file with the same mistake. Both must be reported,
except the one in the results folder, which is from an earlier scan. So taking
the exclusion away is no fix. The plain names are controls.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import RowRecord

PLANTED = b"eval(input())\n"
READ = ("src/a.py", "out1/b.py")
# The characters in the issue, each in a name that matches `out1` as a pattern,
# but for the ones that cannot. `[` alone is not a whole pattern. `!` and `#` mean
# something else where a pattern starts. A backslash makes the next character
# plain, so `out\1` matches `out1`.
NAMES = {
    "plain-control": "results",
    "near-control": "outX",
    "brackets": "out[1]",
    "question": "ou?1",
    "star": "ou*",
    "open-bracket": "out[1",
    "exclamation": "!out1",
    "hash": "#out1",
    "backslash": "out\\1",
}


@pytest.mark.row("J09.1730")
def test_a_results_folders_name_hides_nothing(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    run.need_platform("linux", "Linux, for these names")
    home = run.home_with(folder / "home", "opengrep")
    for key, name in NAMES.items():
        place = folder / key
        project = place / "project"
        for file in (*READ, f"{name}/old.py"):
            path = project / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(PLANTED)
        done = jmo(
            *("scan", "--repo", "project", "--tools", "opengrep"),
            *("--results-dir", f"project/{name}", "--no-store-history"),
            home=home,
            cwd=place,
        )
        summary = project / name / "summaries" / "findings.json"
        row.keep(f"{key}-findings.json", summary)
        if not row.expect_exit(done, 0, f"{key}-exit"):
            continue
        with row.reading(f"{key}/findings.json"):
            found = json.loads(summary.read_text(encoding="utf-8"))["findings"]
            got = {str(finding["location"]["path"]) for finding in found}
        lost = sorted(set(READ) - got)
        if lost:
            row.problem(
                f"{key}-lost",
                f"with the results folder `{name}`, the scan exited 0 and did "
                f"not report {', '.join(lost)}",
                detail=lost,
                command=done,
            )
        extra = sorted(got - set(READ))
        if extra:
            row.problem(
                f"{key}-read-results",
                f"with the results folder `{name}`, the scan also read it: "
                f"{', '.join(extra)}",
                detail=extra,
                command=done,
            )
