import io
import logging
import sys
import types
from pathlib import Path

from scripts.cli import jmo
from scripts.cli.terminal import stream_supports_color

_TOP_LEVEL_CFG = """
tools: [trufflehog, trivy]
threads: 3
timeout: 111
include: [app-*]
exclude: [test-*]
log_level: DEBUG
retries: 2
per_tool:
  trivy:
    flags: ["--offline-scan"]
"""


def test_effective_scan_settings_merge(tmp_path: Path, monkeypatch):
    """Two layers (v2.0.0, no profiles): jmo.yml's top level, then the CLI."""
    cfg = tmp_path / "jmo.yml"
    cfg.write_bytes(_TOP_LEVEL_CFG.encode("utf-8"))
    args = types.SimpleNamespace(
        config=str(cfg), tools=None, threads=None, timeout=None
    )
    eff = jmo._effective_scan_settings(args)
    # Every top-level scan setting arrives as written.
    assert eff["tools"] == ["trufflehog", "trivy"]
    assert eff["threads"] == 3
    assert eff["timeout"] == 111
    assert eff["retries"] == 2
    assert eff["include"] == ["app-*"]
    assert eff["exclude"] == ["test-*"]
    assert eff["per_tool"] == {"trivy": {"flags": ["--offline-scan"]}}

    # And each CLI flag outranks the value it shadows.
    args = types.SimpleNamespace(
        config=str(cfg), tools=["opengrep"], threads=1, timeout=5
    )
    eff = jmo._effective_scan_settings(args)
    assert eff["tools"] == ["opengrep"]
    assert eff["threads"] == 1
    assert eff["timeout"] == 5


def test_log_json_and_human(capsys, monkeypatch):
    # JSON logs at INFO and above
    args = types.SimpleNamespace(config=None, log_level="INFO", human_logs=False)
    jmo._log(args, "INFO", "hello json")
    err = capsys.readouterr().err
    assert "hello json" in err and err.strip().startswith("{")

    # Human logs without TTY omit ANSI escape sequences
    args = types.SimpleNamespace(config=None, log_level="DEBUG", human_logs=True)
    monkeypatch.setattr(jmo, "stream_supports_color", lambda _s: False)
    jmo._log(args, "DEBUG", "hello plain")
    err = capsys.readouterr().err
    assert "hello plain" in err and "\x1b[" not in err

    # Human logs on a color-capable TTY emit ANSI color and reset sequences
    monkeypatch.setattr(jmo, "stream_supports_color", lambda _s: True)
    jmo._log(args, "DEBUG", "hello tty")
    err = capsys.readouterr().err
    assert "hello tty" in err and "\x1b[36m" in err and "\x1b[0m" in err


def test_scan_log_formatter_gates_ansi_on_color_support(monkeypatch):
    class _Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    record = logging.LogRecord(
        "scripts.test", logging.WARNING, __file__, 1, "check output", None, None
    )

    monkeypatch.setattr(sys, "stderr", io.StringIO())
    plain = jmo._ScanLogFormatter(human=True).format(record)
    assert "WARN" in plain and "check output" in plain
    assert "\x1b[" not in plain

    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(sys, "stderr", _Tty())
    colored = jmo._ScanLogFormatter(human=True).format(record)
    assert "check output" in colored
    assert "\x1b[33m" in colored and "\x1b[0m" in colored

    # configure_scan_logging forwards stream_supports_color(sys.stderr)
    plain_err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", plain_err)
    jmo.configure_scan_logging(types.SimpleNamespace(log_level="WARN", human_logs=True))
    try:
        logging.getLogger("scripts.test").warning("redirected warning")
    finally:
        jmo.reset_scan_logging()
    assert "redirected warning" in plain_err.getvalue()
    assert "\x1b[" not in plain_err.getvalue()

    tty_err = _Tty()
    monkeypatch.setattr(sys, "stderr", tty_err)
    jmo.configure_scan_logging(types.SimpleNamespace(log_level="WARN", human_logs=True))
    try:
        logging.getLogger("scripts.test").warning("tty warning")
    finally:
        jmo.reset_scan_logging()
    assert "tty warning" in tty_err.getvalue()
    assert "\x1b[33m" in tty_err.getvalue() and "\x1b[0m" in tty_err.getvalue()


def test_stream_supports_color(tmp_path: Path, monkeypatch):
    class _Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    log_file = tmp_path / "scan.log"
    with open(log_file, "w", encoding="utf-8") as fh:
        assert stream_supports_color(fh) is False
    assert stream_supports_color(None) is False

    closed = io.StringIO()
    closed.close()
    assert stream_supports_color(closed) is False

    monkeypatch.setattr(sys, "platform", "linux")
    assert stream_supports_color(_Tty()) is True

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.delenv("TERM", raising=False)
    monkeypatch.delenv("WT_SESSION", raising=False)
    assert stream_supports_color(_Tty()) is False
    monkeypatch.setenv("WT_SESSION", "1")
    assert stream_supports_color(_Tty()) is True


def _skip_tools_args(tmp_path: Path, **overrides):
    """A namespace with NO `log_level`, so the default floor is what is tested."""
    cfg = tmp_path / "jmo.yml"
    cfg.write_text("tools: [trufflehog]\n", encoding="utf-8")
    base = {
        "config": str(cfg),
        "tools": ["trufflehog", "opengrep"],
        "threads": None,
        "timeout": None,
        "skip_tools": ["opengrep"],
    }
    base.update(overrides)
    return types.SimpleNamespace(**base)


def test_skip_tools_notice_is_visible_at_the_DEFAULT_log_level(tmp_path, capsys):
    """#871: the notice existed and a normal run could not see it.

    It was emitted with `logging.getLogger(...).info(...)`, and
    `configure_scan_logging()` floors the stdlib `scripts` logger at **WARN**
    while `_log` floors at **INFO**. Measured before the fix, on a real scan:
    default **0** records, `--log-level INFO` 1, `WARN` 0, `DEBUG` 1.

    So this asserts at the *default* level deliberately. Asserting at INFO is
    what let the silence survive -- the record was always there, just never
    where a user would be standing.
    """
    args = _skip_tools_args(tmp_path)
    eff = jmo._effective_scan_settings(args)

    assert eff["tools"] == ["trufflehog"], "the skipped tool must actually be dropped"
    err = capsys.readouterr().err
    assert "opengrep" in err, (
        f"nothing named the skipped tool at the default level: {err!r}"
    )
    assert "--skip-tools" in err


def test_skip_tools_notice_is_emitted_exactly_once(tmp_path, capsys):
    """`_log` and `logging` both reach stderr; emitting on both duplicates.

    That is the trap chunk 10 measured -- `_log` writes JSON to `sys.stderr`
    directly and never touches `logging`, so raising the module logger to the
    user-facing level alongside it prints every line twice. The stdlib record
    is kept at DEBUG as a breadcrumb.
    """
    jmo._effective_scan_settings(_skip_tools_args(tmp_path))
    lines = [ln for ln in capsys.readouterr().err.splitlines() if "opengrep" in ln]
    assert len(lines) == 1, f"expected one record, got {len(lines)}: {lines}"


def test_no_skip_tools_is_silent(tmp_path, capsys):
    """Negative control -- without the flag the line must not fire at all."""
    jmo._effective_scan_settings(_skip_tools_args(tmp_path, skip_tools=[]))
    assert "--skip-tools" not in capsys.readouterr().err


def test_skip_tools_that_matches_nothing_is_silent(tmp_path, capsys):
    """The *second* negative control, and the one that was missing.

    There are two guards here, not one: an outer `if skip_tools and tools` and
    an inner `if dropped`. Passing `skip_tools=[]` only exercises the outer one,
    so a mutation removing the inner guard survived the test above -- it was
    unreachable from it.

    This is the case the inner guard exists for: the user names a tool that is
    not in the effective list, so `skip_tools` is truthy and `dropped` is empty.
    Without it the run reports `Skipping 0 tool(s) at user request
    (--skip-tools):` with nothing after the colon.
    """
    # A real tool that is not in the list. An unknown name is a usage error
    # now (#1279), tested below.
    args = _skip_tools_args(tmp_path, tools=["trufflehog"], skip_tools=["opengrep"])
    eff = jmo._effective_scan_settings(args)

    assert eff["tools"] == ["trufflehog"], "nothing should have been dropped"
    err = capsys.readouterr().err
    assert "--skip-tools" not in err, f"reported a skip that did not happen: {err!r}"
    assert "0 tool(s)" not in err


def test_an_unknown_skip_tools_name_is_refused_by_name(tmp_path):
    """#1279: a typo in --skip-tools used to skip nothing, silently."""
    import pytest

    from scripts.core.tool_descriptors import UnknownToolError

    args = _skip_tools_args(tmp_path, tools=["trufflehog"], skip_tools=["semgrpe"])

    with pytest.raises(UnknownToolError, match="semgrpe"):
        jmo._effective_scan_settings(args)


def test_skip_tools_notice_names_every_dropped_tool(tmp_path, capsys):
    """A count without the names is the silence it replaced, one step removed."""
    args = _skip_tools_args(
        tmp_path,
        tools=["trufflehog", "opengrep", "trivy"],
        skip_tools=["opengrep", "trivy"],
    )
    eff = jmo._effective_scan_settings(args)
    assert eff["tools"] == ["trufflehog"]
    err = capsys.readouterr().err
    assert "2 tool(s)" in err
    assert "opengrep" in err and "trivy" in err
