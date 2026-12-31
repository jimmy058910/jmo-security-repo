"""A `<<` in jmo.suppress.yml means the same with every PyYAML tried.

PyYAML 6.0.5 applies only the last of several `<<` in one mapping, so an entry
could lose its `expires` and never end, or lose a selector and cover more. 6.0.4
uses the last mapping of a `<<` list. Either changed what `--fail-on` stops. The
file now has the rule jmo.yml has: each `<<` counts, a later one over an earlier
one, in a list the earlier mapping wins, and a mapping's own key beats both.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import sys
from pathlib import Path

import pytest
import yaml

from scripts.cli import jmo
from scripts.core.kev_integration import KEVClient
from scripts.core.suppress import Suppression, append_suppression, load_suppressions

PAST = dt.date(2020, 1, 1)
FUTURE = dt.date(2999, 1, 1)
ANCHORS = """\
old: &old {expires: 2020-01-01}
new: &new {expires: 2999-01-01}
note: &note {reason: fixture}
rule: &rule {ruleId: B101}
src: &src {path: src/*}
suppressions:
"""
EXPIRY_FIRST = f"{ANCHORS}- id: a\n  <<: *old\n  <<: *note\n"

# case: (jmo.suppress.yml, its one rule)
RULES = {
    "expiry-first": (EXPIRY_FIRST, Suppression(id="a", reason="fixture", expires=PAST)),
    "a-list-each": (
        f"{ANCHORS}- id: a\n  <<: [*old]\n  <<: [*note]\n",
        Suppression(id="a", reason="fixture", expires=PAST),
    ),
    "selector-first": (
        f"{ANCHORS}- <<: *rule\n  <<: *src\n",
        Suppression(rule_id="B101", path="src/*"),
    ),
    "entries-first": (
        "x: &x\n  suppressions:\n  - id: a\ny: &y {other: 1}\n<<: *x\n<<: *y\n",
        Suppression(id="a"),
    ),
    "impossible-date": (
        f"{ANCHORS}- id: a\n  <<: *old\n  <<: {{reason: 2026-02-30}}\n",
        Suppression(id="a", reason="2026-02-30", expires=PAST),
    ),
    "the-later-one-wins": (
        f"{ANCHORS}- id: a\n  <<: *old\n  <<: *new\n",
        Suppression(id="a", expires=FUTURE),
    ),
    "list-old-first": (
        f"{ANCHORS}- id: a\n  <<: [*old, *new]\n",
        Suppression(id="a", expires=PAST),
    ),
    "list-new-first": (
        f"{ANCHORS}- id: a\n  <<: [*new, *old]\n",
        Suppression(id="a", expires=FUTURE),
    ),
    "list-one-key-node": (
        "suppressions:\n- id: a\n  <<: [{&k expires: 2020-01-01}, {*k : 2999-01-01}]\n",
        Suppression(id="a", expires=PAST),
    ),
    "own-key-in-a-merged-mapping": (
        "k: &k expires\nz: &z\n  *k : 2999-01-01\n"
        "x: &x\n  <<: *z\n  *k : 2020-01-01\n"
        "suppressions:\n- id: a\n  <<: *x\n",
        Suppression(id="a", expires=PAST),
    ),
    "own-key": (
        f"{ANCHORS}- id: a\n  expires: 2020-01-01\n  <<: *new\n",
        Suppression(id="a", expires=PAST),
    ),
}


def write(folder: Path, text: str) -> Path:
    path = folder / "jmo.suppress.yml"
    path.write_bytes(text.encode())
    return path


@pytest.mark.parametrize("case", RULES)
def test_the_rule_does_not_depend_on_the_installed_pyyaml(case, tmp_path, monkeypatch):
    """CI installs one PyYAML, and it may read a case right by itself. So the
    second load shows that its merge is not the one used."""
    text, rule = RULES[case]
    path = write(tmp_path, text)

    assert list(load_suppressions(str(path)).values()) == [rule]

    def refuse(self, node):
        raise AssertionError("PyYAML's own merge was used")

    monkeypatch.setattr(yaml.constructor.SafeConstructor, "flatten_mapping", refuse)

    assert list(load_suppressions(str(path)).values()) == [rule]


def test_the_writer_keeps_the_bytes_and_the_expiry(tmp_path):
    path = write(tmp_path, EXPIRY_FIRST)

    assert append_suppression(path, finding_id="b", reason="seen") is True

    assert path.read_bytes() == f"{EXPIRY_FIRST}- id: b\n  reason: seen\n".encode()
    assert load_suppressions(str(path)) == {
        "a": Suppression(id="a", reason="fixture", expires=PAST),
        "b": Suppression(id="b", reason="seen"),
    }


@pytest.fixture
def results(tmp_path, monkeypatch) -> Path:
    """One HIGH finding, in a working folder and a home of the test's own."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
    # The catalogue would come from the network.
    monkeypatch.setattr(KEVClient, "_load_catalog", lambda self: None)
    repo = tmp_path / "results" / "individual-repos" / "app"
    repo.mkdir(parents=True)
    secret = {
        "SourceMetadata": {"Data": {"Filesystem": {"file": "app.py", "line": 3}}},
        "DetectorName": "Github",
        "Verified": True,
    }
    (repo / "trufflehog.json").write_bytes(json.dumps(secret).encode())
    (tmp_path / "jmo.yml").write_bytes(b"outputs: [json]\n")
    return tmp_path / "results"


@pytest.mark.parametrize(
    ("merge", "code"),
    [
        (None, 1),
        ("  <<: *old\n  <<: *note\n", 1),
        ("  <<: *new\n  <<: *note\n", 0),
        ("  <<: [*old, *new]\n", 1),
        ("  <<: [*new, *old]\n", 0),
    ],
    ids=["no-file", "expired", "not-expired", "list-old-first", "list-new-first"],
)
def test_an_expired_suppression_does_not_open_the_gate(
    merge, code, results, monkeypatch
):
    if merge is not None:
        write(results, f"{ANCHORS}- ruleId: '*'\n{merge}")
    monkeypatch.setattr(sys, "argv", ["jmo", "report", "results", "--fail-on", "HIGH"])

    assert jmo.cmd_report(jmo.parse_args()) == code


@pytest.mark.parametrize("text", ["!!map [a]\n", "!!map foo\n"], ids=["list", "text"])
def test_a_top_that_is_no_mapping_is_reported_not_raised(text, tmp_path, caplog):
    path = write(tmp_path, text)

    with caplog.at_level(logging.WARNING, logger="scripts.core.suppress"):
        assert load_suppressions(str(path)) == {}

    (record,) = caplog.records
    assert record.levelname == "ERROR"
    assert "is not valid YAML" in record.getMessage()
