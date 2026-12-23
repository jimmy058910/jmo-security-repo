"""The timing tests run in the nightly, not on a pull request (#1901).

A timing test is there to show that something is fast enough or small enough, by
a bound on elapsed time, on a rate or on memory. One that fails on a loaded
runner says nothing about the change under review. The nightly runs them all, and
that is where a real slowdown is seen. So ci.yml deselects their two markers,
`benchmark` and `stress`, wherever it runs or collects the general suite, and the
nightly deselects neither.

Each half fails without a red check: a deselected test is in no summary, and a
timing test without its marker is back on every pull request. So these tests ask
of each command whether it selects a test with given markers, not which words its
`-m` holds.
"""

from __future__ import annotations

import argparse
import ast
import re
import shlex
import tomllib
from itertools import takewhile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
PERFORMANCE = ROOT / "tests" / "performance"
NIGHTLY = "nightly-extended-tests"
TIMING_MARKERS = {"benchmark", "stress"}
# The markers of a timing test, as three kinds of it carry them.
TIMING_TESTS = ({"benchmark"}, {"stress"}, {"benchmark", "slow"})

# The tests under tests/performance/ with neither marker, and why each judges no
# time or memory. They stay on pull requests. Six marked ones there judge none
# either, and keep the marker they had.
JUDGES_NO_TIME = {
    "test_history_db_perf.py::test_index_usage_verified": "reads query plans",
    "test_policy_performance.py::test_availability_check_agrees_with_the_product": (
        "compares two answers to whether OPA is usable"
    ),
    "test_prioritization_performance.py::TestEPSSPerformance::test_cache_hit_ratio": (
        "counts the API calls that the cache saved"
    ),
}


# ---------------------------------------------------------------------------
# What a pytest command of a workflow selects
# ---------------------------------------------------------------------------


def _pytest_commands(workflow: str, job: str | None = None) -> list[list[str]]:
    """The arguments of each pytest command of a workflow, or of one job in it."""
    path = ROOT / ".github" / "workflows" / workflow
    jobs = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]
    commands: list[list[str]] = []
    for spec in [jobs[job]] if job else jobs.values():
        for step in spec.get("steps", []):
            # `\` continues a line in bash, a backtick in PowerShell.
            script = re.sub(r"[\\`]\n", " ", step.get("run", ""))
            for line in script.splitlines():
                if "pytest" not in line.split() or line.lstrip().startswith("#"):
                    continue
                words = shlex.split(line)
                if "pytest" in words:  # and not only inside a message
                    arguments = words[words.index("pytest") + 1 :]
                    ends = {"|", "||", "&&", ";"}
                    commands.append(list(takewhile(lambda w: w not in ends, arguments)))
    return commands


def _marker_expression(arguments: list[str]) -> str | None:
    """The `-m` that pytest obeys: quoted or not, and the last one wins.

    pytest puts `addopts` before the command's own arguments, so a command without
    an `-m` has the one of pyproject.toml.
    """
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    addopts = shlex.split(pyproject["tool"]["pytest"]["ini_options"]["addopts"])
    parser = argparse.ArgumentParser()
    parser.add_argument("-m")
    expression: str | None = parser.parse_known_args([*addopts, *arguments])[0].m
    return expression


def _selects(expression: str | None, markers: set[str]) -> bool:
    """Does this `-m` select a test that carries just these markers?

    Read as pytest reads it, for this grammar: marker names, `and`, `or`, `not` and
    parentheses. Python gives these the same precedence. Anything else raises, also
    a form that pytest knows, such as `name(key=1)`: what this cannot read must
    fail, not pass.
    """
    if expression is None:
        return True

    def value(node: ast.expr) -> bool:
        match node:
            case ast.Name():
                return node.id in markers
            case ast.UnaryOp(op=ast.Not()):
                return not value(node.operand)
            case ast.BoolOp():
                # A list, so that every part is read and none hides an unknown form.
                parts = [value(part) for part in node.values]
                return all(parts) if isinstance(node.op, ast.And) else any(parts)
        raise ValueError(f"cannot read {ast.unparse(node)!r} in -m {expression!r}")

    return value(ast.parse(expression, mode="eval").body)


# ---------------------------------------------------------------------------
# Which markers a test carries
# ---------------------------------------------------------------------------

_Test = ast.FunctionDef | ast.AsyncFunctionDef


def _markers(node: ast.Module | ast.ClassDef | _Test) -> set[str]:
    """Each `pytest.mark.<name>` on it, or in a `pytestmark` of its own."""
    places = list(getattr(node, "decorator_list", []))
    for statement in node.body:
        if isinstance(statement, ast.Assign):
            if [ast.unparse(t) for t in statement.targets] == ["pytestmark"]:
                places.append(statement.value)
    parts = [part for place in places for part in ast.walk(place)]
    names = [ast.unparse(part) for part in parts if isinstance(part, ast.Attribute)]
    return {n.split(".")[2] for n in names if n.startswith("pytest.mark.")}


def _tests(path: Path) -> dict[str, set[str]]:
    """The tests of a file by node id, each with its own and inherited markers."""

    def below(
        node: ast.Module | ast.ClassDef, prefix: str, inherited: set[str]
    ) -> dict[str, set[str]]:
        found: dict[str, set[str]] = {}
        markers = inherited | _markers(node)
        for child in node.body:
            if isinstance(child, ast.ClassDef):
                found |= below(child, f"{prefix}::{child.name}", markers)
            elif isinstance(child, _Test) and child.name.startswith("test"):
                found[f"{prefix}::{child.name}"] = markers | _markers(child)
        return found

    return below(ast.parse(path.read_text(encoding="utf-8")), path.name, set())


# ---------------------------------------------------------------------------
# The rule
# ---------------------------------------------------------------------------


def test_every_general_run_in_ci_deselects_the_timing_tests() -> None:
    expressions = [_marker_expression(c) for c in _pytest_commands("ci.yml")]
    general = [e for e in expressions if "not requires_tools" in (e or "")]
    # Linux, macOS, Windows, the two collection floors and the Windows groups.
    assert len(general) >= 6, general
    for expression in general:
        for marker in sorted(TIMING_MARKERS):
            assert not _selects(expression, {marker}), f"{expression}: runs {marker}"
        assert _selects(expression, set()), f"{expression}: runs no unmarked test"


def test_the_nightly_runs_the_whole_suite_with_the_timing_tests() -> None:
    commands = _pytest_commands("scheduled.yml", NIGHTLY)
    (whole_suite,) = [c for c in commands if "tests/" in c]
    expression = _marker_expression(whole_suite)
    for markers in TIMING_TESTS:
        assert _selects(expression, markers), f"{expression}: leaves out {markers}"


def test_the_nightly_runs_the_performance_folder() -> None:
    # The folder as a whole argument: another job names one file inside it.
    commands = _pytest_commands("scheduled.yml", NIGHTLY)
    (folder,) = [c for c in commands if "tests/performance/" in c]
    expression = _marker_expression(folder)
    for markers in TIMING_TESTS:
        assert _selects(expression, markers), f"{expression}: leaves out {markers}"


def test_policy_gate_runs_the_policy_timing_tests() -> None:
    """The one exception: they need OPA, and no nightly run of them has it."""
    file = PERFORMANCE / "test_policy_performance.py"
    commands = _pytest_commands("ci.yml", "policy-gate")
    (by_path,) = [c for c in commands if f"tests/performance/{file.name}" in c]
    timing = {name: m for name, m in _tests(file).items() if m & TIMING_MARKERS}
    assert timing, "no timing test was read from the file"
    expression = _marker_expression(by_path)
    for name, markers in timing.items():
        assert _selects(expression, markers), f"{expression}: leaves out {name}"


def test_every_performance_test_is_marked_or_listed() -> None:
    """Equal, so a listed test that is gone or now marked fails too."""
    unmarked = [
        name
        for path in sorted(PERFORMANCE.glob("test_*.py"))
        for name, markers in _tests(path).items()
        if not markers & TIMING_MARKERS
    ]
    assert sorted(unmarked) == sorted(JUDGES_NO_TIME), (
        "mark a timing test `benchmark`, on the test itself; list one that judges "
        "no time in JUDGES_NO_TIME with the reason"
    )
