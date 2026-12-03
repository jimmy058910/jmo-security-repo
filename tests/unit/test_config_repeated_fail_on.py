"""A second `fail_on` must not loosen the severity gate (#1803).

PyYAML keeps one of two equal keys and says nothing, so `fail_on: LOW` followed
by `fail_on: CRITICAL` gated on CRITICAL alone, and a HIGH finding passed. It
was decided on the issue, on 2026-12-01, that JMo exits 2 and names the
repeated `fail_on`. Other repeated keys were not decided, and are not judged.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts.cli import jmo
from scripts.core.config import Config, _ConfigLoader, load_config

TOP = "at the top level of"
MERGED = "in a mapping that '<<' merges into the top level of"

# case: (jmo.yml, where its repeated `fail_on` is)
REFUSED = {
    "loosened": ("fail_on: LOW\nfail_on: CRITICAL\n", TOP),
    "tightened": ("fail_on: CRITICAL\nfail_on: LOW\n", TOP),
    "same-value": ("fail_on: HIGH\nfail_on: HIGH\n", TOP),
    "apart": ("fail_on: LOW\nthreads: 2\nfail_on: CRITICAL\n", TOP),
    "value-tag": ("!!value fail_on: LOW\nfail_on: CRITICAL\n", TOP),
    "alias-key": ("&k fail_on: LOW\nthreads: 2\n*k : CRITICAL\n", TOP),
    # PyYAML retags the shared `!!value` key of line 1 as it loads it, so the
    # `!!str` key on line 2 is the text after its `=`: a second `fail_on`.
    "built-key": (
        "&k !!value timeout: 5\n!!str {*k : x, =: fail_on}: LOW\nfail_on: CRITICAL\n",
        TOP,
    ),
    "merged": ("<<: {fail_on: LOW, fail_on: CRITICAL}\n", MERGED),
    "merged-anchor": ("d: &d\n  fail_on: LOW\n  fail_on: CRITICAL\n<<: *d\n", MERGED),
    "merged-twice-over": (
        "a: &a {fail_on: LOW, fail_on: CRITICAL}\nb: &b {<<: *a}\n<<: *b\n",
        MERGED,
    ),
    # The top-level `fail_on` decides the threshold here, but the file still
    # writes one twice, and is refused whatever its values are.
    "merged-under-own": (
        "<<: {fail_on: LOW, fail_on: CRITICAL}\nfail_on: HIGH\n",
        MERGED,
    ),
}

ACCEPTED = {
    "once": "fail_on: LOW\n",
    "absent": "threads: 2\n",
    # The same shape, where `fail_on` is not the text after `=`: that key is
    # `log_level`, and the file has one `fail_on`.
    "built-key-other": (
        "&k !!value timeout: 5\n!!str {*k : fail_on, =: log_level}: INFO\nfail_on: LOW\n"
    ),
    # A key set beside `<<` replaces the merged one. That is what `<<` is for.
    "overrides-merged": "base: &b {fail_on: LOW}\n<<: *b\nfail_on: CRITICAL\n",
    "one-mapping-merged-twice": "a: &a {fail_on: LOW}\n<<: [*a, *a]\n",
    "merges-itself": "&r {fail_on: LOW, <<: *r}\n",
}


def load(tmp_path: Path, text: str) -> Config:
    path = tmp_path / "jmo.yml"
    path.write_text(text, encoding="utf-8")
    return load_config(str(path))


def loaded(text: str) -> Any:
    loader = _ConfigLoader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


@pytest.mark.parametrize("case", REFUSED)
def test_a_repeated_fail_on_is_named(case, tmp_path):
    text, where = REFUSED[case]

    problems = load(tmp_path, text).invalid

    assert len(problems) == 1
    assert problems[0].startswith(
        f"fail_on is written 2 times {where} {tmp_path / 'jmo.yml'}"
    )


@pytest.mark.parametrize("case", ACCEPTED)
def test_a_file_with_one_fail_on_is_not_refused(case, tmp_path):
    """The other direction: a file that sets the threshold once must still
    work, however its keys are spelled."""
    assert load(tmp_path, ACCEPTED[case]).invalid == []


@pytest.mark.parametrize(
    "text", [t for t, _ in REFUSED.values()] + list(ACCEPTED.values())
)
def test_the_file_loads_as_before(text):
    """Counting must not change what the file sets: the gate still reads it."""
    assert loaded(text) == yaml.safe_load(text)


def test_each_copy_is_counted(tmp_path):
    problems = load(
        tmp_path, "fail_on: LOW\nfail_on: HIGH\nfail_on: CRITICAL\n"
    ).invalid

    assert problems[0].startswith("fail_on is written 3 times at the top level")


# --- The commands ---------------------------------------------------------------

LOOSENED = REFUSED["loosened"][0]


class Reached(Exception):
    """Raised by whatever a refused command must never get to."""


@pytest.fixture
def run(tmp_path, monkeypatch):
    """Runs `jmo <command>` on a config, in a folder of its own."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "repo").mkdir()
    (tmp_path / "results" / "individual-repos" / "repo").mkdir(parents=True)

    def reached(*args, **kwargs):
        raise Reached

    # What a scan does first that a user could see or wait for.
    monkeypatch.setattr(jmo, "_check_first_run", reached)
    monkeypatch.setattr(
        "scripts.cli.report_orchestrator.gather_results", reached, raising=True
    )

    def command(name: str, text: str, *extra: str) -> int:
        (tmp_path / "jmo.yml").write_text(text, encoding="utf-8")
        target = ["results"] if name == "report" else ["--repo", "repo"]
        argv = ["jmo", name, *target, "--config", "jmo.yml", "--human-logs", *extra]
        monkeypatch.setattr(sys, "argv", argv)
        return getattr(jmo, f"cmd_{name}")(jmo.parse_args())

    return command


@pytest.mark.parametrize("command", ["report", "scan", "ci"])
def test_a_repeated_fail_on_stops_the_command_before_it_starts(
    command, run, tmp_path, capsys
):
    """Exit 2, nothing checked. A plain scan gates on `fail_on` in its report,
    so it stops before its tools run, as for a bad policy setting."""
    assert run(command, LOOSENED, "--log-level", "ERROR") == 2

    assert "fail_on is written 2 times at the top level of jmo.yml" in (
        capsys.readouterr().err
    )
    assert not (tmp_path / "results" / "summaries").exists()


@pytest.mark.parametrize("command", ["report", "ci"])
def test_the_flag_does_not_hide_a_repeated_fail_on(command, run, capsys):
    """`--fail-on` sets this run's threshold. The file is still wrong for a
    run without it."""
    assert run(command, LOOSENED, "--fail-on", "HIGH") == 2
    assert "fail_on is written 2 times" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["report", "scan", "ci"])
def test_one_fail_on_does_not_stop_the_command(command, run):
    """The control: without it, the refusals above could come from anything."""
    with pytest.raises(Reached):
        run(command, "fail_on: LOW\n")
