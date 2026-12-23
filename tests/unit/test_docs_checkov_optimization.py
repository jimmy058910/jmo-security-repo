"""The scan optimization guide's Checkov example passes no `--framework` (#2043).

On a repository JMo passes Checkov a `--framework` of its own, and one in
`per_tool.checkov.flags` is added to it. So an example that passes one makes the scan
read more, in a guide about reading less.
"""

from __future__ import annotations

import re
from pathlib import Path

GUIDE = Path(__file__).resolve().parents[2] / "docs" / "SCAN_OPTIMIZATION.md"


def test_the_checkov_example_passes_no_framework():
    text = GUIDE.read_text(encoding="utf-8")
    blocks = re.findall(r"^```yaml\n(.*?)^```", text, re.MULTILINE | re.DOTALL)
    examples = [block for block in blocks if "\n  checkov:\n" in block]
    assert examples, f"no per_tool.checkov example in {GUIDE.name}"

    # In the whole text of the example: it offers options as comments too.
    offering = [example for example in examples if "--framework" in example]
    assert offering == []
