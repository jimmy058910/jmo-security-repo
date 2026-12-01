"""Print a scorecard as Markdown: what was judged, then one table row per row.

python3 render_scorecard.py OUT/scorecard.json > scorecard.md

It needs Python 3 and nothing else. Exit 2: the file is not a scorecard.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def cell(text: object) -> str:
    """Text as one table cell: no line break, and no column break."""
    return " ".join(str(text).split()).replace("|", "\\|")


def render(card: dict[str, Any]) -> str:
    rows = card["rows"]
    counts = {
        status: sum(row["status"] == status for row in rows)
        for status in ("pass", "fail", "blocked", "not_run")
    }
    environment = card["environment"]
    tools = ", ".join(f"{k} {v}" for k, v in environment["tools"].items())
    lines = [
        "# JMo acceptance scorecard",
        "",
        f"- Candidate commit: `{card['candidate']['commit']}`",
        f"- Wheel sha256: `{card['candidate']['wheel_sha256'] or 'no wheel'}`",
        f"- Journeys commit: `{card['journeys']['commit']}`",
        f"- Python {environment['python']} on {environment['platform']}. "
        f"Tools: {tools or 'none installed'}",
        f"- Ran from {card['started']} to {card['finished']}",
        f"- Rows: {', '.join(f'{n} {status}' for status, n in counts.items())}",
        "",
        "| Row | Status | Promise | Reason | Issues |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        status = row["status"] if row["status"] == "pass" else f"**{row['status']}**"
        issues = ", ".join(f"#{number}" for number in row["issues"])
        cells = (row["id"], status, row["promise"], row["reason"], issues)
        lines.append("| " + " | ".join(cell(c) for c in cells) + " |")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: render_scorecard.py SCORECARD.json", file=sys.stderr)
        return 2
    try:
        text = render(json.loads(Path(argv[0]).read_text(encoding="utf-8")))
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as exc:
        print(f"{argv[0]} is not a scorecard: {exc!r}", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(text.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
