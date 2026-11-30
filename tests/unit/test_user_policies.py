"""A user's policy that cannot be read is never replaced by the built-in one.

A policy in `~/.jmo/policies` overrides the built-in one of its name. When JMo
could not read that directory it found no override, evaluated the built-in
policy, and an enforced gate passed that the user's policy would have failed.
`Path.glob()` yields nothing for a directory it cannot list, on every Python,
and 3.14's `Path.exists()` is False for a path it cannot check.

Permissions here are real ones, and OPA is not needed: a stand-in engine
records the file it was asked to evaluate, because the question is which policy
decides. The same cases against the real OPA are in
`tests/integration/test_builtin_policy_decisions.py`.
"""

from __future__ import annotations

import argparse
import errno
import io
import json
import os
import re
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.cli.policy_commands import cmd_policy
from scripts.cli.report_orchestrator import cmd_report
from scripts.cli.wizard_flows.policy_flow import policy_evaluation_menu
from scripts.core import policy_engine
from scripts.core.exceptions import OPANotFoundException, PolicyUnreadableException
from scripts.core.policy_engine import (
    PolicyResult,
    UserPolicies,
    builtin_policies_dir,
)
from scripts.core.reporters.policy_reporter import evaluate_policies
from tests.conftest import needs_permissions, path_mode, skip_on_windows

NAME = "zero-secrets"
JMO = ".jmo"
POLICIES = ".jmo/policies"
OVERRIDE = f".jmo/policies/{NAME}.rego"


# --- The states a user's policy can be in ------------------------------------

NO_PERMISSION = os.strerror(errno.EACCES)
NOT_A_DIRECTORY = os.strerror(errno.ENOTDIR)
NOT_A_FILE = "the user policy is not a file"

# State -> (what is locked, its mode, the path that then cannot be read).
LOCKED = {
    "policies-000": (POLICIES, 0o000, POLICIES),
    "policies-400": (POLICIES, 0o400, OVERRIDE),
    "jmo-000": (JMO, 0o000, POLICIES),
    "jmo-400": (JMO, 0o400, POLICIES),
    "file-000": (OVERRIDE, 0o000, OVERRIDE),
}
# State -> (the link, what it points to, what is wrong with it).
LINKS = {
    "file-broken-link": (OVERRIDE, "gone.rego", os.strerror(errno.ENOENT)),
    "file-looping-link": (OVERRIDE, OVERRIDE, os.strerror(errno.ELOOP)),
    "file-link-to-a-directory": (OVERRIDE, "", NOT_A_FILE),
    "policies-broken-link": (POLICIES, "unmounted", NOT_A_DIRECTORY),
    "policies-looping-link": (POLICIES, POLICIES, NOT_A_DIRECTORY),
    "jmo-broken-link": (JMO, "unmounted", NOT_A_DIRECTORY),
    "jmo-looping-link": (JMO, JMO, NOT_A_DIRECTORY),
}
# State -> (what is there, what is wrong with it).
WRONG_KIND = {
    "file-is-a-directory": (OVERRIDE, NOT_A_FILE),
    "file-is-a-fifo": (OVERRIDE, NOT_A_FILE),  # reading one waits for a writer
    "policies-is-a-file": (POLICIES, NOT_A_DIRECTORY),
    "jmo-is-a-file": (JMO, NOT_A_DIRECTORY),
}

UNREADABLE = [
    *(pytest.param(s, marks=needs_permissions) for s in LOCKED),
    *(pytest.param(s, marks=skip_on_windows) for s in LINKS),
    *(
        pytest.param(s, marks=[skip_on_windows] if "fifo" in s else [])
        for s in WRONG_KIND
    ),
]
# Those where the directory, not the file in it, is what cannot be read.
UNLISTABLE = [
    pytest.param("policies-000", marks=needs_permissions),
    pytest.param("policies-broken-link", marks=skip_on_windows),
    "policies-is-a-file",
]


def write_policy(home: Path, name: str = NAME) -> Path:
    path = home / POLICIES / f"{name}.rego"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("package jmo.policy.user\n", encoding="utf-8")
    return path


@contextmanager
def unreadable(state: str, home: Path):
    """Put the user's policy in this state, then make it removable again."""
    if state in LOCKED:
        write_policy(home)
        path, mode, _ = LOCKED[state]
        with path_mode(home / path, mode):
            yield
        return

    path = home / (LINKS[state] if state in LINKS else WRONG_KIND[state])[0]
    path.parent.mkdir(parents=True, exist_ok=True)
    if state in LINKS:
        path.symlink_to(home / LINKS[state][1])
    elif state == "file-is-a-directory":
        path.mkdir()
    elif state == "file-is-a-fifo":
        os.mkfifo(path)
    else:
        path.write_text("package jmo.policy.user\n", encoding="utf-8")
    yield


def assert_names_the_cause(state: str, home: Path, message: str) -> None:
    """The message ends with what is wrong and that path, not one near it."""
    if state in LOCKED:
        expected = f"{NO_PERMISSION}: {home / LOCKED[state][2]}"
    elif state in LINKS:
        link, target, problem = LINKS[state]
        expected = f"{problem}: {home / link} (a link to {home / target})"
    else:
        path, problem = WRONG_KIND[state]
        expected = f"{problem}: {home / path}"
    assert re.search(re.escape(expected) + "$", message, re.MULTILINE), (
        f"{expected!r} does not end a line of {message!r}"
    )


# --- A home of its own, and a stand-in for OPA -------------------------------


@pytest.fixture
def home(tmp_path: Path, monkeypatch) -> Path:
    path = tmp_path / "home"
    path.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: path))
    return path


class Engine:
    """Passes the built-in policies and fails the user's, as the bug needs."""

    def __init__(self) -> None:
        self.evaluated: list[Path] = []

    def evaluate(self, findings, policy_path, input_data=None) -> PolicyResult:
        self.evaluated.append(policy_path)
        passed = builtin_policies_dir() in policy_path.parents
        return PolicyResult(policy_name=policy_path.stem, passed=passed)

    def test_policy(self, policy_path, test_data_path) -> PolicyResult:
        return self.evaluate([], policy_path)

    def validate_policy(self, policy_path) -> tuple[bool, str]:
        self.evaluated.append(policy_path)
        return (True, "")

    def get_metadata(self, policy_path) -> dict:
        return {"name": policy_path.stem, "description": ""}


@pytest.fixture
def engine(monkeypatch) -> Engine:
    stand_in = Engine()
    for module in (
        "scripts.core.reporters.policy_reporter",
        "scripts.cli.policy_commands",
        "scripts.cli.wizard_flows.policy_flow",
    ):
        monkeypatch.setattr(f"{module}.PolicyEngine", lambda: stand_in)
    return stand_in


BUILTIN = builtin_policies_dir() / f"{NAME}.rego"


# --- evaluate_policies: `jmo report` and `jmo ci` ----------------------------


@pytest.mark.parametrize("state", UNREADABLE)
def test_an_unreadable_user_policy_has_no_result(state, home, engine, caplog) -> None:
    failures: dict[str, str] = {}
    with unreadable(state, home):
        results = evaluate_policies([], [NAME], failures=failures)

    assert engine.evaluated == [], "a policy decided in place of the user's"
    assert results == {}
    assert_names_the_cause(state, home, failures[NAME])
    # Seen without enforcement too, where nothing else reports it.
    assert f"Failed to evaluate policy '{NAME}': {failures[NAME]}" in caplog.text


@pytest.mark.parametrize("state", UNREADABLE)
def test_only_the_unreadable_policy_loses_its_result(state, home, engine) -> None:
    """One that can be read keeps its own, where JMo can tell that it can."""
    failures: dict[str, str] = {}
    with unreadable(state, home):
        results = evaluate_policies([], [NAME, "pci-dss"], failures=failures)

    assert NAME not in results
    if state.startswith("file-") or state == "policies-400":
        # The directory could be listed: pci-dss has no override in it.
        assert engine.evaluated == [BUILTIN.with_name("pci-dss.rego")]
        assert list(failures) == [NAME]
    else:
        assert engine.evaluated == []
        assert sorted(failures) == ["pci-dss", NAME]


def test_a_policy_only_the_user_has_is_not_called_unknown(home, engine) -> None:
    """It may well be there, so "no such policy" would be a guess."""
    failures: dict[str, str] = {}
    with unreadable("policies-is-a-file", home):
        evaluate_policies([], ["mine"], failures=failures)

    assert "no such policy" not in failures["mine"]
    assert "cannot tell whether there is a user policy" in failures["mine"]


def _no_jmo(home: Path) -> None:
    pass


def _no_policies(home: Path) -> None:
    (home / JMO).mkdir()


def _empty_policies(home: Path) -> None:
    (home / POLICIES).mkdir(parents=True)


def _another_policy(home: Path) -> None:
    write_policy(home, "another")


@pytest.mark.parametrize(
    "arrange", [_no_jmo, _no_policies, _empty_policies, _another_policy]
)
def test_with_no_override_the_builtin_policy_decides(arrange, home, engine) -> None:
    arrange(home)

    results = evaluate_policies([], [NAME])

    assert engine.evaluated == [BUILTIN]
    assert results[NAME].passed is True


def test_no_home_directory_is_no_override(tmp_path, engine) -> None:
    missing = tmp_path / "no" / "home" / POLICIES

    evaluate_policies([], [NAME], user_dir=missing)

    assert engine.evaluated == [BUILTIN]


@skip_on_windows
def test_a_link_to_a_directory_is_followed(home, engine) -> None:
    """`~/.jmo` kept somewhere else, with policies in it and then without."""
    elsewhere = home / "elsewhere"
    elsewhere.mkdir()
    (home / JMO).symlink_to(elsewhere)

    evaluate_policies([], [NAME])
    override = write_policy(home)
    evaluate_policies([], [NAME])

    assert engine.evaluated == [BUILTIN, override]


def test_a_readable_override_decides(home, engine) -> None:
    override = write_policy(home)

    results = evaluate_policies([], [NAME])

    assert engine.evaluated == [override]
    assert results[NAME].passed is False


@skip_on_windows
def test_a_link_to_a_readable_policy_decides(home, engine) -> None:
    target = home / "shared.rego"
    target.write_text("package jmo.policy.user\n", encoding="utf-8")
    override = home / OVERRIDE
    override.parent.mkdir(parents=True)
    override.symlink_to(target)

    evaluate_policies([], [NAME])

    assert engine.evaluated == [override]


@needs_permissions
@pytest.mark.parametrize("locked", [f"{POLICIES}/another.rego", POLICIES])
def test_an_unreadable_policy_of_another_name_does_not_block(
    locked: str, home, engine
) -> None:
    """The directory at 0o400 lists `another` and nothing else."""
    write_policy(home, "another")

    with path_mode(home / locked, 0o400 if locked == POLICIES else 0o000):
        evaluate_policies([], [NAME])

    assert engine.evaluated == [BUILTIN]


@needs_permissions
def test_a_directory_that_only_searches_answers_for_one_name(home, engine) -> None:
    """Mode 0o100 cannot be listed, and still opens a file by its name."""
    write_policy(home, "another")
    with path_mode(home / POLICIES, 0o100):
        evaluate_policies([], [NAME])
    assert engine.evaluated == [BUILTIN]

    override = write_policy(home)
    with path_mode(home / POLICIES, 0o100):
        evaluate_policies([], [NAME])
    assert engine.evaluated == [BUILTIN, override]


@needs_permissions
def test_a_broken_link_is_an_override_where_only_its_name_can_be_asked_for(
    home, engine
) -> None:
    override = home / OVERRIDE
    override.parent.mkdir(parents=True)
    override.symlink_to(home / "gone.rego")

    with path_mode(override.parent, 0o100):
        results = evaluate_policies([], [NAME])

    assert (results, engine.evaluated) == ({}, [])


@needs_permissions
@pytest.mark.parametrize(
    "name", ["../outside", "./zero-secrets", "{home}/.jmo/outside"]
)
def test_a_name_never_reaches_outside_the_directory(name, home, engine) -> None:
    """Asking for one name builds a path from it, where listing compared names.
    Each of these is the path of a file that is there."""
    write_policy(home)
    outside = home / JMO / "outside.rego"
    outside.write_text("package x\n", encoding="utf-8")
    name = name.format(home=home)
    assert (home / POLICIES / f"{name}.rego").exists()
    failures: dict[str, str] = {}

    with path_mode(home / POLICIES, 0o100):
        evaluate_policies([], [name], failures=failures)

    assert engine.evaluated == []
    assert failures[name].startswith("no such policy"), failures


@needs_permissions
@pytest.mark.parametrize("name", ["a\0b", "a\ud800b"], ids=["nul", "surrogate"])
@pytest.mark.parametrize("mode", [0o000, 0o100, 0o700], ids=["000", "100", "700"])
def test_a_name_no_file_can_have_is_not_the_users(mode, name, home) -> None:
    """Asking for one raises ValueError, not OSError. Here and not through
    `evaluate_policies`, which logs the name: a captured surrogate crashes the
    xdist worker that reports it."""
    write_policy(home)

    with path_mode(home / POLICIES, mode):
        assert UserPolicies(home / POLICIES).find(name) is None


@needs_permissions
def test_a_name_no_file_can_have_leaves_other_results_alone(home, engine) -> None:
    """Its ValueError took the result of a policy that had failed with it."""
    override = write_policy(home)
    failures: dict[str, str] = {}

    with path_mode(home / POLICIES, 0o100):
        results = evaluate_policies([], [NAME, "a\0b"], failures=failures)

    assert engine.evaluated == [override]
    assert results[NAME].passed is False
    assert failures["a\0b"].startswith("no such policy"), failures


def test_a_home_that_is_not_a_directory_has_no_override(home, engine) -> None:
    """`HOME=/dev/null`, as a service account may have: nothing can be there."""
    home.rmdir()
    home.write_bytes(b"")

    evaluate_policies([], [NAME])

    assert engine.evaluated == [BUILTIN]


@skip_on_windows
def test_a_home_that_is_a_broken_link_may_have_one(home, engine) -> None:
    home.rmdir()
    home.symlink_to(home.with_name("unmounted"))
    failures: dict[str, str] = {}

    evaluate_policies([], [NAME], failures=failures)

    assert engine.evaluated == []
    assert failures[NAME].endswith(
        f"{home} (a link to {home.with_name('unmounted')})"
    ), failures


def _fake_os(monkeypatch, **replaced) -> None:
    """Change what `policy_engine` alone sees of `os`."""
    fake = SimpleNamespace(**{**vars(os), **replaced})
    monkeypatch.setattr(policy_engine, "os", fake)


def _listdir_finds_nothing(path):
    raise FileNotFoundError(errno.ENOENT, "cannot find the path", str(path))


def test_a_file_in_place_of_jmo_is_not_a_missing_directory_on_windows(
    home, monkeypatch
) -> None:
    """There, listing `file/policies` is FileNotFoundError, as if it were
    missing: POSIX has NotADirectoryError for it."""
    (home / JMO).write_text("", encoding="utf-8")
    _fake_os(monkeypatch, listdir=_listdir_finds_nothing)

    with pytest.raises(PolicyUnreadableException, match="cannot tell") as raised:
        UserPolicies(home / POLICIES).find(NAME)
    assert str(raised.value).endswith(f"{NOT_A_DIRECTORY}: {home / JMO}")


def test_a_directory_listed_as_missing_and_then_there_is_unknown(
    home, monkeypatch
) -> None:
    """Replaced between the two looks, so neither is the answer."""
    write_policy(home)
    _fake_os(monkeypatch, listdir=_listdir_finds_nothing)

    with pytest.raises(PolicyUnreadableException, match="cannot tell"):
        UserPolicies(home / POLICIES).find(NAME)


def test_a_drive_that_cannot_be_reached_is_unknown(home, monkeypatch) -> None:
    """A Windows home on one: not even its root is there."""
    path = SimpleNamespace(**{**vars(os.path), "lexists": lambda p: False})
    _fake_os(monkeypatch, listdir=_listdir_finds_nothing, path=path)

    with pytest.raises(PolicyUnreadableException, match="cannot tell"):
        UserPolicies(home / POLICIES).find(NAME)


@pytest.mark.parametrize("state", UNLISTABLE)
def test_opa_is_not_blamed_for_an_unreadable_user_policy(
    state, tmp_path, home, monkeypatch, caplog
) -> None:
    """`jmo tools install opa` puts it in ~/.jmo too, so what hides the user's
    policies can hide OPA, and only "OPA not installed" was said."""

    def no_opa():
        raise OPANotFoundException()

    for module in ("core.reporters.policy_reporter", "cli.policy_commands"):
        monkeypatch.setattr(f"scripts.{module}.PolicyEngine", no_opa)

    with unreadable(state, home):
        failures: dict[str, str] = {}
        assert evaluate_policies([], [NAME], failures=failures) == {}
        assert_names_the_cause(state, home, failures[NAME])

        caplog.clear()
        assert policy("list", tmp_path) == 1
        assert_names_the_cause(state, home, caplog.text)


def test_a_failed_read_is_reported_with_its_path(home, monkeypatch) -> None:
    """The OSError of a read that fails after the file opened names no path."""
    override = write_policy(home)

    class Unreadable(io.BytesIO):
        def read(self, size=-1):
            raise OSError(errno.EIO, os.strerror(errno.EIO))

    # Undone before the test ends: conftest's guards read files with it too.
    with (
        monkeypatch.context() as patched,
        pytest.raises(PolicyUnreadableException) as raised,
    ):
        patched.setattr(Path, "open", lambda self, mode: Unreadable())
        UserPolicies(home / POLICIES).find(NAME)
    assert f"{os.strerror(errno.EIO)}: {override}" in str(raised.value)


# --- `jmo report`: the exit code ---------------------------------------------


class Log:
    def __init__(self) -> None:
        self.lines: list[tuple[str, str]] = []

    def __call__(self, args, level: str, message: str) -> None:
        self.lines.append((level, message))

    def text(self, level: str) -> str:
        return "\n".join(m for lv, m in self.lines if lv == level)


def report(tmp_path: Path, policies: list[str], enforce: bool) -> tuple[int, Log]:
    config = tmp_path / "jmo.yml"
    config.write_text("outputs:\n  - json\n", encoding="utf-8")
    results = tmp_path / "results"
    (results / "individual-repos" / "repo").mkdir(parents=True)
    log = Log()
    code = cmd_report(
        argparse.Namespace(
            config=str(config),
            results_dir_pos=str(results),
            results_dir_opt=None,
            results_dir=str(results),
            out=None,
            profile=False,
            threads=None,
            fail_on=None,
            policies=policies,
            fail_on_policy_violation=enforce,
            store_history=False,
        ),
        log,
    )
    return code, log


@pytest.mark.parametrize(("enforce", "code"), [(True, 2), (False, 0)])
@pytest.mark.parametrize(
    "state", [*UNLISTABLE, pytest.param("file-000", marks=needs_permissions)]
)
def test_report_with_an_unreadable_user_policy(
    state, enforce, code, tmp_path, home, engine, caplog
) -> None:
    """Exit 2 when enforced (decided 2026-11-18): it was not evaluated, so it
    neither passed nor failed. Otherwise an error line, and exit 0."""
    with unreadable(state, home):
        result, log = report(tmp_path, [NAME], enforce)

    assert (result, engine.evaluated) == (code, [])
    assert f"Failed to evaluate policy '{NAME}'" in caplog.text
    said = log.text("ERROR")
    if enforce:
        assert f"Policy '{NAME}' could not be evaluated: " in said
        assert_names_the_cause(state, home, said)
    else:
        assert said == ""


@pytest.mark.parametrize(
    ("override", "enforce", "code"),
    [(False, True, 0), (False, False, 0), (True, True, 1), (True, False, 0)],
)
def test_report_with_nothing_unreadable(
    override, enforce, code, tmp_path, home, engine
) -> None:
    """The codes that stay: the built-in policy passes, the user's fails."""
    decides = write_policy(home) if override else BUILTIN

    result, _ = report(tmp_path, [NAME], enforce)

    assert (result, engine.evaluated) == (code, [decides])


def test_a_policy_that_failed_is_reported_beside_an_unreadable_one(
    tmp_path, home, engine
) -> None:
    """Exit 2 is the larger code, and the violations are still reported."""
    failing = write_policy(home, "pci-dss")
    with unreadable("file-is-a-directory", home):
        code, log = report(tmp_path, [NAME, "pci-dss"], enforce=True)

    assert (code, engine.evaluated) == (2, [failing])
    assert "pci-dss: FAILED" in log.text("INFO")
    assert "1 policies FAILED" in log.text("ERROR")
    assert f"Policy '{NAME}' could not be evaluated" in log.text("ERROR")
    written = json.loads(
        (tmp_path / "results/summaries/policy_results.json").read_text(encoding="utf-8")
    )
    assert [(p["name"], p["passed"]) for p in written["policies"]] == [
        ("pci-dss", False)
    ]


# --- `jmo policy` ------------------------------------------------------------


def policy(command: str, tmp_path: Path, force: bool = False) -> int:
    findings = tmp_path / "findings.json"
    findings.write_text('{"findings": []}', encoding="utf-8")
    return cmd_policy(
        argparse.Namespace(
            policy_command=command,
            policy=NAME,
            findings_file=str(findings),
            force=force,
        )
    )


@pytest.mark.parametrize("command", ["test", "validate", "show"])
@pytest.mark.parametrize("state", UNREADABLE)
def test_policy_commands_refuse_an_unreadable_user_policy(
    state, command, tmp_path, home, engine, caplog, capsys
) -> None:
    """`test` exited 0 on the built-in policy, or 1, the code of a policy that
    failed. `validate` called a directory of that name valid."""
    with unreadable(state, home):
        code = policy(command, tmp_path)

    assert (code, engine.evaluated) == (2, [])
    assert capsys.readouterr().out == ""
    assert_names_the_cause(state, home, caplog.text)


@pytest.mark.parametrize(
    ("override", "command", "code"),
    [
        (False, "test", 0),
        (True, "test", 1),
        (False, "validate", 0),
        (True, "validate", 0),
    ],
)
def test_policy_commands_with_nothing_unreadable(
    override, command, code, tmp_path, home, engine
) -> None:
    decides = write_policy(home) if override else BUILTIN

    assert (policy(command, tmp_path), engine.evaluated) == (code, [decides])


@pytest.mark.parametrize("state", UNLISTABLE)
def test_policy_list_says_it_could_not_list_the_user_policies(
    state, tmp_path, home, engine, caplog, capsys
) -> None:
    """It printed the built-in policies as if nothing overrode them, exit 0."""
    with unreadable(state, home):
        code = policy("list", tmp_path)

    assert code == 1
    assert NAME in capsys.readouterr().out
    assert "User policies could not be listed" in caplog.text
    assert_names_the_cause(state, home, caplog.text)


@skip_on_windows
def test_policy_install_does_not_write_through_a_broken_link(
    tmp_path, home, engine
) -> None:
    """Without --force it took the link for no policy at all, and copied the
    built-in one to where the user's had been."""
    target = home / "dotfiles" / f"{NAME}.rego"
    target.parent.mkdir()
    override = home / OVERRIDE
    override.parent.mkdir(parents=True)
    override.symlink_to(target)

    assert policy("install", tmp_path) == 1
    assert not target.exists()

    assert policy("install", tmp_path, force=True) == 0
    assert target.read_bytes() == BUILTIN.read_bytes()


# --- The wizard's policy menu ------------------------------------------------


def menu(tmp_path: Path) -> dict[str, PolicyResult]:
    return policy_evaluation_menu(
        tmp_path, [], non_interactive=True, default_policies=[NAME]
    )


@pytest.mark.parametrize("state", UNREADABLE)
def test_the_wizard_has_no_verdict_for_an_unreadable_user_policy(
    state, tmp_path, home, engine, capsys
) -> None:
    with unreadable(state, home):
        results = menu(tmp_path)

    assert (results, engine.evaluated) == ({}, [])
    printed = capsys.readouterr().out
    assert f"{NAME:25} ERROR: " in printed
    assert_names_the_cause(state, home, printed)


@pytest.mark.parametrize("override", [False, True])
def test_the_wizard_evaluates_what_report_does(
    override, tmp_path, home, engine
) -> None:
    """It evaluated the built-in policy whatever the user's said."""
    decides = write_policy(home) if override else BUILTIN

    results = menu(tmp_path)

    assert engine.evaluated == [decides]
    assert results[NAME].passed is not override
