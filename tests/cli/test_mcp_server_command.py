"""`jmo mcp-server` must set the environment variables the server reads.

There were **no tests for `cmd_mcp_server` at all** before this file, which is
why the following survived: the command accepted `--api-key`, advertised it in
`--help` as "optional, enables production mode", and assigned it to
`MCP_API_KEY` -- a variable nothing under `scripts/jmo_mcp/` reads. The server
reads `JMO_MCP_API_KEYS`. So the flag set a value no code consulted, and the
misdirection was invisible because the only other thing `cmd_mcp_server` does is
call a blocking `mcp.run()`.

`--log-level` and `--human-logs` were exported as `MCP_LOG_LEVEL` /
`MCP_HUMAN_LOGS` and read by nothing either. Three advertised flags, zero
effect.

Every expectation here is DERIVED from the server module's own `os.getenv`
calls rather than restated, so a variable renamed on either side fails this
file instead of drifting silently. The extractor carries a meta-guard, because
an extractor that finds nothing passes every assertion built on it.
"""

from __future__ import annotations

import ast
import io
import os
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

from scripts.cli import jmo as cli

# Anchored to this file, not to the cwd. A relative path here would break in
# any worker where another test has chdir'd without restoring -- an
# intermittent failure that looks like a real regression.
REPO_ROOT = Path(__file__).resolve().parents[2]

SERVER_SOURCES = [
    REPO_ROOT / "scripts/jmo_mcp/jmo_server.py",
    REPO_ROOT / "scripts/jmo_mcp/utils/findings_loader.py",
    REPO_ROOT / "scripts/jmo_mcp/utils/rate_limiter.py",
    REPO_ROOT / "scripts/jmo_mcp/utils/source_context.py",
]


def env_vars_the_server_reads() -> set[str]:
    """Every literal passed to os.getenv/os.environ.get under scripts/jmo_mcp/.

    Derived by AST rather than by grep so a substring cannot masquerade as a
    hit -- `"MCP_API_KEY" in source` is True purely because `JMO_MCP_API_KEYS`
    contains it, which is a trap this file exists to avoid falling into.
    """
    names: set[str] = set()
    for path in SERVER_SOURCES:
        tree = ast.parse(path.read_bytes().decode("utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            func = node.func
            attr = getattr(func, "attr", None)
            if attr not in ("getenv", "get"):
                continue
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                names.add(first.value)
    return names


FOLDER_VARIABLES = ("MCP_RESULTS_DIR", "MCP_REPO_ROOT")


def unset(monkeypatch, *names):
    """Unset these variables, and undo what `cmd_mcp_server` writes to them itself.

    `delenv` alone records nothing for a variable that is not set, so the command's
    value would stay, and a later test of the command would read it.
    """
    for name in names:
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)


class Args:
    """Stand-in for the parsed argparse namespace."""

    def __init__(self, **kw):
        self.results_dir = kw.get("results_dir")
        self.repo_root = kw.get("repo_root")
        self.api_key = kw.get("api_key")
        self.log_level = kw.get("log_level")
        self.human_logs = kw.get("human_logs", False)


@pytest.fixture
def run_cmd(monkeypatch, tmp_path):
    """Invoke cmd_mcp_server with mcp.run() stubbed out, return the env delta."""

    def _run(**kw):
        kw.setdefault("results_dir", str(tmp_path / "results"))
        kw.setdefault("repo_root", str(tmp_path))
        unset(
            monkeypatch,
            "MCP_API_KEY",
            "JMO_MCP_API_KEYS",
            "MCP_LOG_LEVEL",
            "MCP_HUMAN_LOGS",
            *FOLDER_VARIABLES,
        )

        from scripts.jmo_mcp import jmo_server

        with mock.patch.object(jmo_server.mcp, "run", lambda *a, **k: None):
            with mock.patch.object(cli.sys, "stderr", io.StringIO()):
                rc = cli.cmd_mcp_server(Args(**kw))
        return rc, dict(os.environ)

    return _run


# ==============================================================================
# The extractor, and its meta-guard
# ==============================================================================


def test_the_extractor_actually_finds_the_server_env_vars():
    """Meta-guard: a silently-empty extractor passes everything below it."""
    names = env_vars_the_server_reads()

    assert len(names) >= 6, f"extractor found only {names}"
    for expected in (
        "MCP_RESULTS_DIR",
        "MCP_REPO_ROOT",
        "JMO_MCP_API_KEYS",
        "JMO_MCP_RATE_LIMIT_ENABLED",
        "MCP_LOG_LEVEL",
        "MCP_HUMAN_LOGS",
    ):
        assert expected in names, f"{expected} missing from {sorted(names)}"


def test_the_server_does_not_read_mcp_api_key():
    """The variable `--api-key` used to set. Nothing reads it; keep it that way.

    If this fails because the server started reading `MCP_API_KEY`, one of the
    two names is now redundant -- pick one rather than supporting both.
    """
    assert "MCP_API_KEY" not in env_vars_the_server_reads()


# ==============================================================================
# Every var the CLI exports must be one the server reads
# ==============================================================================


def test_every_env_var_the_cli_sets_is_one_the_server_reads(run_cmd):
    """The property that was violated, stated directly.

    Rather than listing which variables `cmd_mcp_server` should set, this
    compares what it *did* set against what the server *does* read.
    """
    _rc, after = run_cmd(api_key="prod-key", log_level="DEBUG", human_logs=True)

    read_by_server = env_vars_the_server_reads()
    set_by_cli = {
        var
        for var in after
        if var.startswith(("MCP_", "JMO_MCP_")) and after.get(var) is not None
    }
    # Only consider ones this command is responsible for.
    set_by_cli &= {
        "MCP_RESULTS_DIR",
        "MCP_REPO_ROOT",
        "MCP_API_KEY",
        "JMO_MCP_API_KEYS",
        "MCP_LOG_LEVEL",
        "MCP_HUMAN_LOGS",
    }

    assert set_by_cli, "cmd_mcp_server set no environment at all"
    orphans = sorted(set_by_cli - read_by_server)
    assert orphans == [], f"CLI sets variables the server never reads: {orphans}"


def test_api_key_lands_in_the_variable_the_server_reads(run_cmd):
    _rc, after = run_cmd(api_key="prod-key-123")

    assert after.get("JMO_MCP_API_KEYS") == "prod-key-123"
    assert "MCP_API_KEY" not in after


def test_api_key_flag_actually_populates_api_keys_hashed(run_cmd):
    """The end-to-end assertion #716 asked for.

    Checking that the flag sets an environment variable is the handoff point,
    not the outcome. #716's own suggested fix says it plainly: "add a test
    asserting that the flag results in a non-empty API_KEYS_HASHED -- the
    current tests set the env var directly, which is exactly why the flag path
    was never exercised."

    So this drives the whole path: flag -> environment -> module import ->
    hashed keys. Setting JMO_MCP_API_KEYS by hand would pass even if
    `cmd_mcp_server` went back to writing MCP_API_KEY.
    """
    import hashlib
    import importlib

    from scripts.jmo_mcp import jmo_server

    run_cmd(api_key="prod-key-123")
    importlib.reload(jmo_server)
    try:
        assert [
            hashlib.sha256(b"prod-key-123").hexdigest()
        ] == jmo_server.API_KEYS_HASHED
    finally:
        os.environ.pop("JMO_MCP_API_KEYS", None)
        importlib.reload(jmo_server)


def test_without_the_flag_api_keys_hashed_stays_empty(run_cmd):
    """Negative control: the test above must be able to distinguish the states."""
    import importlib

    from scripts.jmo_mcp import jmo_server

    run_cmd()
    importlib.reload(jmo_server)
    try:
        assert jmo_server.API_KEYS_HASHED == []
    finally:
        importlib.reload(jmo_server)


def test_log_level_and_human_logs_are_exported(run_cmd):
    _rc, after = run_cmd(log_level="DEBUG", human_logs=True)

    assert after.get("MCP_LOG_LEVEL") == "DEBUG"
    assert after.get("MCP_HUMAN_LOGS") == "1"


def test_no_flags_means_no_orphan_variables(run_cmd):
    """Negative control: without the flags, neither variable is invented."""
    _rc, after = run_cmd()

    assert "JMO_MCP_API_KEYS" not in after
    assert "MCP_LOG_LEVEL" not in after
    assert "MCP_HUMAN_LOGS" not in after
    # ...but the two positional-ish settings are always exported.
    assert "MCP_RESULTS_DIR" in after
    assert "MCP_REPO_ROOT" in after


def test_results_dir_and_repo_root_are_resolved_to_absolute_paths(run_cmd, tmp_path):
    _rc, after = run_cmd(results_dir="./results", repo_root=".")

    assert Path(after["MCP_RESULTS_DIR"]).is_absolute()
    assert Path(after["MCP_REPO_ROOT"]).is_absolute()


# ==============================================================================
# Which two folders the command serves: the option, then the variable, then the default
# ==============================================================================


@pytest.fixture
def in_a_folder(monkeypatch, tmp_path):
    """A working folder of the test's own, a home below it, and neither variable set."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    unset(monkeypatch, *FOLDER_VARIABLES)


OPTIONS_AT_THEIR_DEFAULTS = ["--results-dir", "./results", "--repo-root", "."]
EMPTY_OPTIONS = ["--results-dir", "", "--repo-root", ""]
# `{here}` is the test's working folder, and the last pair is relative to it.
ABSOLUTE = ("{here}/a", "{here}/b")


@pytest.mark.parametrize(
    "options, variables, served",
    [
        pytest.param([], ABSOLUTE, ("a", "b"), id="variables"),
        # The parser once gave these values for an option that was not given.
        pytest.param(
            OPTIONS_AT_THEIR_DEFAULTS, ABSOLUTE, ("results", "."), id="options-win"
        ),
        pytest.param(["--results-dir", "x"], ABSOLUTE, ("x", "b"), id="one-option"),
        pytest.param(["--repo-root", "x"], ABSOLUTE, ("a", "x"), id="other-option"),
        pytest.param([], (None, None), ("results", "."), id="defaults"),
        pytest.param([], ("", ""), ("results", "."), id="empty-variables"),
        # A client passes `~` as its JSON file has it: no shell expands it.
        pytest.param([], ("~/a", "~/b"), ("home/a", "home/b"), id="home"),
        pytest.param(EMPTY_OPTIONS, ABSOLUTE, (".", "."), id="empty-options-win"),
        pytest.param([], ("a", "sub/b"), ("a", "sub/b"), id="relative-variables"),
    ],
)
def test_the_two_folders(
    in_a_folder, monkeypatch, tmp_path, capsys, options, variables, served
):
    from scripts.jmo_mcp import jmo_server

    for name, value in zip(FOLDER_VARIABLES, variables, strict=True):
        if value is not None:
            monkeypatch.setenv(name, value.replace("{here}", str(tmp_path)))
    monkeypatch.setattr(jmo_server.mcp, "run", lambda: None)

    args = cli.build_parser().parse_args(["mcp-server", *options])
    assert cli.cmd_mcp_server(args) == 0

    results_dir, repo_root = (str((tmp_path / folder).resolve()) for folder in served)
    assert os.environ["MCP_RESULTS_DIR"] == results_dir
    assert os.environ["MCP_REPO_ROOT"] == repo_root
    printed = capsys.readouterr().err.splitlines()
    assert f"Results directory: {results_dir}" in printed
    assert f"Repository root: {repo_root}" in printed


def test_the_folders_are_set_before_the_server_module_is_imported(
    in_a_folder, monkeypatch, tmp_path
):
    """The module reads both variables once, when it is first imported."""
    at_import = []

    def attribute(name):
        if name != "mcp":
            raise AttributeError(name)
        at_import.append({name: os.environ.get(name) for name in FOLDER_VARIABLES})
        return mock.Mock()

    server = types.ModuleType("scripts.jmo_mcp.jmo_server")
    server.__getattr__ = attribute
    monkeypatch.setitem(sys.modules, server.__name__, server)

    assert cli.cmd_mcp_server(Args()) == 0

    assert at_import[0] == {
        "MCP_RESULTS_DIR": str((tmp_path / "results").resolve()),
        "MCP_REPO_ROOT": str(tmp_path.resolve()),
    }


def test_help_says_when_each_folder_variable_is_used():
    """It said that the variables override the options, and they did nothing."""
    parsers = next(
        action.choices
        for action in cli.build_parser()._actions
        if "mcp-server" in (action.choices or ())
    )
    parser = parsers["mcp-server"]
    helps = {action.dest: action.help for action in parser._actions}

    assert "overrides" not in parser.format_help()
    assert "(used when --results-dir is not given)" in parser.description
    assert "(used when --repo-root is not given)" in parser.description
    assert "MCP_RESULTS_DIR if set, else ./results" in helps["results_dir"]
    assert "MCP_REPO_ROOT if set, else current directory" in helps["repo_root"]


# ==============================================================================
# The server honours the exported logging variables
# ==============================================================================


@pytest.mark.parametrize(
    "level_name, expected",
    [("DEBUG", 10), ("INFO", 20), ("WARN", 30), ("WARNING", 30), ("ERROR", 40)],
)
def test_server_honours_mcp_log_level(monkeypatch, level_name, expected):
    """`--log-level` was parsed, advertised, exported, and discarded."""
    import importlib

    from scripts.jmo_mcp import jmo_server

    monkeypatch.setenv("MCP_LOG_LEVEL", level_name)
    importlib.reload(jmo_server)
    try:
        assert expected == jmo_server._LOG_LEVEL
    finally:
        monkeypatch.undo()
        importlib.reload(jmo_server)


def test_server_falls_back_to_info_on_a_nonsense_log_level(monkeypatch):
    """Negative control: a bad value must not crash the server at import."""
    import importlib
    import logging

    from scripts.jmo_mcp import jmo_server

    monkeypatch.setenv("MCP_LOG_LEVEL", "LOUDEST")
    importlib.reload(jmo_server)
    try:
        assert jmo_server._LOG_LEVEL == logging.INFO
    finally:
        monkeypatch.undo()
        importlib.reload(jmo_server)


@pytest.mark.parametrize(
    "value, expected",
    [("1", True), ("true", True), ("", False), ("0", False), ("false", False)],
)
def test_server_honours_mcp_human_logs(monkeypatch, value, expected):
    import importlib

    from scripts.jmo_mcp import jmo_server

    monkeypatch.setenv("MCP_HUMAN_LOGS", value)
    importlib.reload(jmo_server)
    try:
        assert jmo_server._HUMAN_LOGS is expected
    finally:
        monkeypatch.undo()
        importlib.reload(jmo_server)


# ==============================================================================
# The advertised surface
# ==============================================================================


def test_help_text_names_no_path_that_does_not_exist():
    """`--help` pointed at `uv run mcp dev scripts/mcp/server.py`.

    That path has never existed; the module is scripts/jmo_mcp/jmo_server.py.
    Six more sites in docs/MCP_SETUP.md named a second non-existent path,
    scripts/jmo_mcp/server.py, including two client config blocks meant to be
    copy-pasted.
    """
    import argparse
    import re

    parser = argparse.ArgumentParser(prog="jmo")
    sub = parser.add_subparsers(dest="cmd")
    mcp_parser = cli._add_mcp_args(sub)
    text = (mcp_parser.description or "") + " ".join(
        a.help or "" for a in mcp_parser._actions
    )

    referenced = re.findall(r"scripts/[\w/]+\.py", text)
    assert referenced, "help text no longer references the server module at all"
    for path in referenced:
        assert (REPO_ROOT / path).exists(), (
            f"--help names a path that does not exist: {path}"
        )


def test_help_text_does_not_claim_authentication(run_cmd):
    """It said `--api-key` "enables production mode". It enables nothing."""
    import argparse

    parser = argparse.ArgumentParser(prog="jmo")
    sub = parser.add_subparsers(dest="cmd")
    mcp_parser = cli._add_mcp_args(sub)
    api_key_help = next(
        a.help for a in mcp_parser._actions if "--api-key" in (a.option_strings or [])
    )

    assert "NOT ENFORCED" in api_key_help
    assert "production mode" not in api_key_help


def test_check_mcp_dependencies_handles_missing_pydantic(monkeypatch):
    """Missing pydantic returns ('mcp_missing') instead of ModuleNotFoundError."""
    monkeypatch.setitem(sys.modules, "pydantic", None)
    assert cli._check_mcp_dependencies() == (False, "mcp_missing")


def test_cmd_mcp_server_import_error_hints_extra(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "_check_mcp_dependencies", lambda: (True, None))
    monkeypatch.setitem(sys.modules, "scripts.jmo_mcp.jmo_server", None)
    unset(monkeypatch, *FOLDER_VARIABLES)

    rc = cli.cmd_mcp_server(
        Args(results_dir=str(tmp_path / "results"), repo_root=str(tmp_path))
    )

    err = capsys.readouterr().err
    assert rc == 1
    assert "pip install 'jmo-security[mcp]'" in err
    assert "mcp[cli]>=1.0.0" not in err


def test_prompt_install_dependency_mcp_missing_hints_and_installs(monkeypatch, capsys):
    class _Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.delenv("JMO_NON_INTERACTIVE", raising=False)
    monkeypatch.delenv("CI", raising=False)

    # Non-TTY prints manual extra hint
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    assert cli._prompt_install_dependency("mcp_missing") is False
    err = capsys.readouterr().err
    assert "pip install 'jmo-security[mcp]'" in err
    assert "mcp[cli]>=1.0.0" not in err

    # Declined TTY prompt asks to install mcp[cli]>=2.2.0 and prints extra hint
    monkeypatch.setattr(sys, "stdin", _Tty())
    prompts: list[str] = []

    def _decline(prompt: str = "") -> str:
        prompts.append(prompt)
        return "n"

    monkeypatch.setattr("builtins.input", _decline)
    assert cli._prompt_install_dependency("mcp_missing") is False
    err = capsys.readouterr().err
    assert prompts == ["Install mcp[cli]>=2.2.0? [Y/n]: "]
    assert "pip install 'jmo-security[mcp]'" in err

    # Accepted TTY prompt installs mcp[cli]>=2.2.0 via pip
    monkeypatch.setattr("builtins.input", lambda p="": "y")
    fake_proc = mock.Mock(returncode=0, stderr="")
    with mock.patch("subprocess.run", return_value=fake_proc) as mock_run:
        assert cli._prompt_install_dependency("mcp_missing") is True
    mock_run.assert_called_once()
    assert mock_run.call_args[0][0] == [
        sys.executable,
        "-P",
        "-m",
        "pip",
        "install",
        "mcp[cli]>=2.2.0",
    ]
    assert "mcp[cli]>=2.2.0 installed successfully" in capsys.readouterr().err
