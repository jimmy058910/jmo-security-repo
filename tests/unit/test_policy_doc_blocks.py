"""Every policy that a document prints is one that a test runs (#1996).

Users copy these policies. Those of the custom-policy guide had tests since #1825, and
nothing ran the others: both templates let a HIGH finding without a source line pass.
`tests/integration/test_builtin_policy_decisions.py` runs all nine now, where there is
an OPA. This file needs none. It fails when a document prints a policy or a fragment
that nobody has decided about, and it checks what no policy test reads: the fragments,
and the sample files of the guide.

What these checks do not see:

- a fragment in a fence that is not labelled `rego`, and a policy there whose package is
  outside `jmo.policy`;
- a direct read in brackets (`finding["remediation"]`), and `concat` on the CWE objects
  through a variable. Only the OPA tests find those, so not in a fragment;
- whether a sample file is valid as a whole. They look for the faults that these had: an
  indented comment in a Dockerfile fails, a Deployment must use `matchLabels`, and what
  is inside a container is not read;
- which Markdown files are tracked. They read the working tree, so that they also run in
  an export, and a local note that holds a policy fails them on that machine.
"""

from __future__ import annotations

import re

import pytest
import yaml

from tests.policy_docs import (
    GUIDE,
    GUIDE_PACKAGES,
    OTHER_POLICIES,
    POLICY_AS_CODE,
    README,
    ROOT,
    fenced,
    read,
)

DOCUMENTS = sorted(
    path.relative_to(ROOT).as_posix()
    for pattern in ("*.md", "docs/**/*.md", "policies/**/*.md")
    for path in ROOT.glob(pattern)
)
BLOCKS = [block for file in DOCUMENTS for block in fenced(file, "rego")]

#: A policy that a user could copy, in whatever fence, quote or list it stands
_POLICY_LINE = re.compile(r"(?m)^[ \t>*+-]*package[ \t]+jmo\.policy\b")
_REGO_FENCE = re.compile(r"(?i)(?:`{3,}|~{3,})[ \t]*rego\b")

#: What drops a violation: a direct read of an optional field, and `concat` on objects
_DROPS = re.compile(
    r"\.startLine\b|\.remediation\b"
    r'|\bconcat\(\s*"[^"]*"\s*,[^|)]*\bcweTop25_2024\b'
)


def test_every_policy_in_the_documents_is_a_known_one():
    """A new one fails here until it is in `tests/policy_docs.py`. The OPA tests take
    their policies from there, so it is then run too."""
    printed = [(block.file, block.package) for block in BLOCKS if block.package]

    known = [(GUIDE, package) for package in GUIDE_PACKAGES]
    assert sorted(printed) == sorted([*known, *OTHER_POLICIES.values()])


def test_every_fragment_in_the_documents_is_a_known_one():
    """No test runs a fragment. Read a new one against the rules below, then count it."""
    fragments = {block.file: 0 for block in BLOCKS}
    for block in BLOCKS:
        fragments[block.file] += block.package is None

    assert fragments == {GUIDE: 0, POLICY_AS_CODE: 5, README: 3}


def test_no_policy_stands_outside_a_rego_block():
    """The tests above see `rego` blocks only, so nothing may hide from that reader."""
    assert {GUIDE, POLICY_AS_CODE, README} <= set(DOCUMENTS)
    for file in DOCUMENTS:
        text = read(file)
        blocks = [block for block in BLOCKS if block.file == file]

        assert len(_REGO_FENCE.findall(text)) == len(blocks), file
        seen = sum(len(_POLICY_LINE.findall(block.text)) for block in blocks)
        assert len(_POLICY_LINE.findall(text)) == seen, f"a policy outside: {file}"


def test_no_block_drops_a_violation():
    """A violation that reads a field its finding does not have is not made at all."""
    drops = []
    wrong_halves = []
    for block in BLOCKS:
        text = block.text
        if block.file == POLICY_AS_CODE and text.startswith("# WRONG"):
            # The guide shows the fault once on purpose, above the right way
            wrong, right, rest = text.partition("# RIGHT")
            wrong_halves.append(_DROPS.findall(wrong))
            text = right + rest
        drops += [(block.file, block.line, found) for found in _DROPS.findall(text)]

    assert drops == []
    assert wrong_halves == [[".remediation"]]


@pytest.mark.parametrize(
    ("rego", "drops"),
    [
        ('"line": finding.location.startLine,', True),
        ('"line": object.get(finding.location, "startLine", 0),', False),
        ('"remediation": finding.remediation,', True),
        ('"remediation": object.get(finding, "remediation", ""),', False),
        ('concat(", ", finding.compliance.cweTop25_2024)', True),
        ('concat(", ", [e.id | some e in finding.compliance.cweTop25_2024])', False),
    ],
)
def test_the_check_knows_a_drop_from_the_right_way(rego, drops):
    assert bool(_DROPS.search(rego)) is drops


def test_the_sample_dockerfiles_keep_comments_on_lines_of_their_own():
    """Docker reads a `#` after an instruction as part of it: `FROM a # b` is an error."""
    samples = fenced(GUIDE, "dockerfile")

    assert len(samples) == 2
    for sample in samples:
        lines = sample.text.splitlines()
        assert any(line.startswith("FROM ") for line in lines)
        assert not [ln for ln in lines if "#" in ln and not ln.startswith("#")]


def test_the_sample_deployments_are_ones_that_kubernetes_accepts():
    manifests = [yaml.safe_load(sample.text) for sample in fenced(GUIDE, "yaml")]
    deployments = [m for m in manifests if m.get("kind") == "Deployment"]

    assert len(deployments) == 2
    for deployment in deployments:
        assert deployment["apiVersion"] == "apps/v1"
        spec = deployment["spec"]
        assert "containers" not in spec
        template = spec["template"]
        assert template["spec"]["containers"]
        wanted = spec.get("selector", {}).get("matchLabels")
        assert wanted, "a Deployment needs a selector"
        assert wanted.items() <= template["metadata"]["labels"].items()
