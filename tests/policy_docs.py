"""The Rego policies that the documents print, read from the documents themselves.

`tests/integration/test_builtin_policy_decisions.py` runs these policies with OPA, and
`tests/unit/test_policy_doc_blocks.py` checks without OPA that no other policy is
printed. Both read them here, so a policy that the second knows is one the first runs.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]

GUIDE = "docs/examples/custom-policy-examples.md"
POLICY_AS_CODE = "docs/POLICY_AS_CODE.md"
README = "policies/README.md"

#: The four policies of the custom-policy guide, by their packages.
GUIDE_PACKAGES = (
    "jmo.policy.sql_injection",
    "jmo.policy.container_security",
    "jmo.policy.cwe_top_25",
    "jmo.policy.cloud_misconfiguration",
)

DOC_TEMPLATE = "policy-as-code-template"
DOC_SQL = "policy-as-code-sql"
README_TEMPLATE = "readme-template"
README_CONTAINER = "readme-container"
README_CWE = "readme-cwe"

#: The policies that the other documents print: the file and the package of each.
OTHER_POLICIES = {
    DOC_TEMPLATE: (POLICY_AS_CODE, "jmo.policy.custom"),
    DOC_SQL: (POLICY_AS_CODE, "jmo.policy.sql_injection"),
    README_TEMPLATE: (README, "jmo.policy.my_policy"),
    README_CONTAINER: (README, "jmo.policy.container_security"),
    README_CWE: (README, "jmo.policy.cwe_top_25"),
}

_FENCE = re.compile(r"^([ \t]*)(`{3,}|~{3,})[ \t]*([^\s`]*)")
_PACKAGE = re.compile(r"(?m)^[ \t]*package[ \t]+(\S+)")


class Block(NamedTuple):
    """A fenced block: its document, the line of its opening fence, and its text."""

    file: str
    line: int
    text: str

    @property
    def package(self) -> str | None:
        """The package of a policy, or None for a fragment."""
        found = _PACKAGE.search(self.text)
        return found[1] if found else None


def read(file: str) -> str:
    return (ROOT / file).read_text(encoding="utf-8")


def fenced(file: str, language: str) -> list[Block]:
    """The document's fenced blocks in one language, without their indentation."""
    blocks = []
    opened: re.Match[str] | None = None
    start, body = 0, []
    for number, line in enumerate(read(file).split("\n"), start=1):
        fence = _FENCE.match(line)
        if opened is None:
            if fence:
                opened, start, body = fence, number, []
        elif fence and not fence[3] and fence[2].startswith(opened[2]):
            if opened[3].lower() == language:
                blocks.append(Block(file, start, "\n".join([*body, ""])))
            opened = None
        else:
            body.append(line.removeprefix(opened[1]))
    return blocks


def other_policy(name: str) -> str:
    """The text of one of `OTHER_POLICIES`, as its document prints it."""
    file, package = OTHER_POLICIES[name]
    (text,) = (b.text for b in fenced(file, "rego") if b.package == package)
    return text
