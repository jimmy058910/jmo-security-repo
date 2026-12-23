"""A scan installs the tools it is missing when nobody can answer (row J14).

README.md promises a finished scan in two commands on a clean machine:
`uv tool install "jmo-security[yara]"`, then `jmo scan`. The scan's pre-flight,
`_check_scan_tools`, went on without the missing tools whenever nobody could
answer its question: stdin not a terminal, `CI` or `JMO_NON_INTERACTIVE` set,
or the input ending at the question. On GitHub's Windows runner the scan
printed the menu, met the end of its input, and ran with ten scanners absent.

Now nobody to answer means the install, which the scan announces with the flag
that turns it off, and at a terminal "Install" is the default answer.
`--no-install` and `--allow-missing-tools` install nothing and ask nothing, and
the missing tool's row is `failed` or `skipped`, `not installed`. YARA-X's
engine can be installed without the pinned rules JMo fetches for it: the rules
are installed with the rest, and YARA-X is never called "not installed".

The `ToolManager` is the real one, status cache included; only its probes of
the disk are replaced, by `tools.disk`, and so is the lookup of the scan itself,
which decides what the line after a failed install says (#2004). The installer is always a stand-in that
records what it was asked, so nothing is downloaded. Where something must not
be called, its stand-in calls `pytest.fail`, whose exception is not an
`Exception`: the pre-flight's own `except Exception` cannot turn it into
"nothing is missing". Each such test also asserts afterwards that it was not
called.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli import jmo
from scripts.cli.installers.models import InstallResult
from scripts.cli.tool_manager import INSTALLED_BY_JMO, ToolManager

UNATTENDED = ("CI", "JMO_NON_INTERACTIVE", "DOCKER_CONTAINER")
LONG_REASON = (
    "Tried binary. Last error: could not fetch the release's checksum file "
    "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/"
    "trivy_0.74.0_checksums.txt"
)


@pytest.fixture
def tools(monkeypatch):
    """What is on disk, as the real ToolManager and the scan see it: each name in
    `disk` is installed, and yara-x has its pinned rules when `rules` holds it."""
    state = SimpleNamespace(disk=set(), rules=set())

    def find_binary(_self, name):
        return f"/stand-in/{name}" if name in state.disk else None

    def version(self, name, _path):
        info = self.registry.get_tool(name)
        return (info.version if info else "1.24.0"), None

    def verify(_self, name):
        if name == "yara-x" and name not in state.rules:
            return False, "the pinned YARA rules are not installed", [INSTALLED_BY_JMO]
        return True, None, []

    monkeypatch.setattr(ToolManager, "_find_binary", find_binary)
    monkeypatch.setattr(
        "scripts.cli.scan_jobs.tool_loop.find_tool",
        lambda name: find_binary(None, name),
    )
    monkeypatch.setattr(ToolManager, "_get_tool_version", version)
    monkeypatch.setattr(ToolManager, "_verify_execution", verify)
    monkeypatch.setattr(ToolManager, "_check_preinstall_deps", lambda _s, _n: [])
    return state


@pytest.fixture
def installer(monkeypatch, tools):
    """A stand-in for ToolInstaller. It records each tool it is asked for and
    does to `tools` what the real `install_tool` does to the disk: the tool is
    found afterwards, and yara-x has its rules. `fail` maps a tool to the
    message of its failed install, `warn` to the warning of its result.
    `interrupt` names the tool during whose install Ctrl-C is pressed: the real
    `install_tool` raises KeyboardInterrupt there, out of its download."""
    stand_in = SimpleNamespace(asked=[], fail={}, warn={}, interrupt=None)

    class _Installer:
        def install_tool(self, name, method=None, force=False):
            stand_in.asked.append(name)
            if name == stand_in.interrupt:
                raise KeyboardInterrupt
            if name in stand_in.fail:
                return InstallResult(
                    tool_name=name, success=False, message=stand_in.fail[name]
                )
            tools.disk.add(name)
            tools.rules.add(name)
            return InstallResult(
                tool_name=name,
                success=True,
                method="binary",
                message=f"Installed binary to ~/.jmo/bin/{name}",
                warning=stand_in.warn.get(name),
            )

    monkeypatch.setattr("scripts.cli.tool_installer.ToolInstaller", _Installer)
    return stand_in


@pytest.fixture
def interrupted_build(monkeypatch):
    """A ToolInstaller whose construction meets Ctrl-C. The import and the
    construction come right after the line that says the scan will download."""
    built: list[bool] = []

    def _interrupted(*_a, **_k):
        built.append(True)
        raise KeyboardInterrupt

    monkeypatch.setattr("scripts.cli.tool_installer.ToolInstaller", _interrupted)
    return built


@pytest.fixture
def no_installer(monkeypatch):
    """The installer must not be started: each attempt is recorded and fails."""
    started: list[bool] = []

    def _never(*_a, **_k):
        started.append(True)
        pytest.fail("the installer was started")

    monkeypatch.setattr("scripts.cli.tool_installer.ToolInstaller", _never)
    return started


def at(monkeypatch, *, terminal: bool, unattended: str | None = None) -> None:
    """A run on a terminal or not, with one of the variables that mark a run
    unattended set, or none of them (a CI runner's own `CI` is cleared)."""
    for name in UNATTENDED:
        monkeypatch.delenv(name, raising=False)
    if unattended:
        monkeypatch.setenv(unattended, "1")
    monkeypatch.setattr(jmo, "stream_is_tty", lambda _stream: terminal)


def answers(monkeypatch, *replies) -> list[str]:
    """`input` gives these replies in turn; an exception class is raised. The
    prompts it was shown are returned."""
    shown: list[str] = []

    def _input(prompt=""):
        shown.append(prompt)
        reply = replies[len(shown) - 1]
        if isinstance(reply, type) and issubclass(reply, BaseException):
            raise reply
        return reply

    monkeypatch.setattr("builtins.input", _input)
    return shown


def never_asked(monkeypatch) -> list[str]:
    shown: list[str] = []

    def _input(prompt=""):
        shown.append(prompt)
        pytest.fail(f"asked with nobody to answer: {prompt!r}")

    monkeypatch.setattr("builtins.input", _input)
    return shown


def preflight(requested: list[str], **flags):
    """`_check_scan_tools` as `cmd_scan` calls it, with its shared ToolManager.
    Returns what it returned, and the namespace."""
    args = argparse.Namespace(
        allow_missing_tools=False,
        no_install=False,
        human_logs=True,
        log_level=None,
        _startup_tool_manager=ToolManager(),
    )
    for name, value in flags.items():
        setattr(args, name, value)
    return jmo._check_scan_tools(args, requested), args


def lines(capsys) -> list[str]:
    captured = capsys.readouterr()
    return (captured.out + captured.err).splitlines()


def announced(said: list[str]) -> list[str]:
    return [line for line in said if "--no-install" in line and "nobody" in line]


# --- nobody can answer: the scan installs ---------------------------------


@pytest.mark.parametrize(
    ("terminal", "unattended"),
    [(False, None), (True, "CI"), (True, "JMO_NON_INTERACTIVE")],
    ids=["not-a-terminal", "CI", "JMO_NON_INTERACTIVE"],
)
def test_nobody_to_answer_installs_and_says_how_to_turn_it_off(
    monkeypatch, capsys, tools, installer, terminal, unattended
):
    tools.disk |= {"gitleaks"}
    installer.fail["hadolint"] = "No installation methods available"
    at(monkeypatch, terminal=terminal, unattended=unattended)
    shown = never_asked(monkeypatch)

    got, _ = preflight(["gitleaks", "trivy", "hadolint"])

    assert installer.asked == ["trivy", "hadolint"]
    assert got == (["gitleaks", "trivy", "hadolint"], ["hadolint"]), (
        "it must return what the install left missing"
    )
    assert shown == []
    said = announced(lines(capsys))
    assert len(said) == 1, "one line says the scan installs, and how to stop it"
    assert "1 of the 3 tool(s) that read these targets are installed" in said[0]


def test_the_end_of_input_at_the_question_installs(
    monkeypatch, capsys, tools, installer
):
    """What GitHub's Windows runner reaches: its empty stdin reads as a
    terminal, the menu is printed, and the input ends at the question."""
    tools.disk |= {"gitleaks"}
    at(monkeypatch, terminal=True)
    shown = answers(monkeypatch, EOFError)

    got, _ = preflight(["gitleaks", "trivy"])

    assert shown == ["\nChoice [1]: "]
    assert installer.asked == ["trivy"]
    assert got == (["gitleaks", "trivy"], [])
    assert len(announced(lines(capsys))) == 1


def test_none_installed_and_nobody_to_answer_installs(monkeypatch, capsys, installer):
    """It used to print an error, say to run `jmo tools install`, and go on
    with nothing installed."""
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    got, _ = preflight(["trivy", "hadolint"])

    assert installer.asked == ["trivy", "hadolint"]
    assert got == (["trivy", "hadolint"], [])
    said = announced(lines(capsys))
    assert (
        said and "0 of the 2 tool(s) that read these targets are installed" in said[0]
    )


def test_what_the_install_put_on_disk_is_what_the_scan_reads(
    monkeypatch, tools, installer
):
    """The shared ToolManager remembered "not installed" for each missing tool
    before the install. Its cache is cleared after it, so the rest of the scan
    sees what is on disk now."""
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    _, args = preflight(["trivy"])

    assert installer.asked == ["trivy"]
    assert args._startup_tool_manager.check_tool("trivy").installed, (
        "the scan read the status it remembered from before the install"
    )


def test_every_warning_of_the_installer_is_shown(monkeypatch, capsys, tools, installer):
    """Even at a log level that hides warnings: three tools are downloaded with
    no checksum, and the scan's install must say so as `jmo tools install`
    does. The line that announces the install is not hidden either."""
    installer.warn["zizmor"] = "not verified: zizmor publishes no checksums"
    installer.warn["osv-scanner"] = (
        "2/11 offline database(s) failed to fetch: npm: timed out; PyPI: "
        "timed out -- re-run `jmo tools update` to retry"
    )
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    preflight(["zizmor", "osv-scanner"], log_level="ERROR")

    said = "\n".join(lines(capsys))
    assert installer.warn["zizmor"] in said
    assert installer.warn["osv-scanner"] in said
    assert "--no-install" in said


def test_a_failed_install_is_named_with_its_whole_reason(
    monkeypatch, capsys, tools, installer
):
    installer.fail["trivy"] = LONG_REASON
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    got, _ = preflight(["trivy"])

    assert got == (["trivy"], ["trivy"])
    assert any(
        "trivy could not be installed" in line and LONG_REASON in line
        for line in lines(capsys)
    ), "the reason was cut short, or not given"


@pytest.mark.parametrize("found", ["nothing", "a copy", "an error"])
def test_the_line_after_a_failed_install_says_what_the_scan_will_do(
    monkeypatch, capsys, tools, installer, found
):
    """The check before the install asks for `zap.sh`, and the scan then for `zap`
    as well: with ZAP on PATH as `zap` the scan said that it went on without ZAP,
    counted it as not installed, and ran it."""
    installer.fail = {"zap": "Download failed.", "nuclei": "Download failed"}
    if found == "a copy":
        tools.disk.add("zap")
    elif found == "an error":
        denied = MagicMock(side_effect=PermissionError(13, "Permission denied"))
        monkeypatch.setattr("scripts.cli.scan_jobs.tool_loop.find_tool", denied)
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    got, _ = preflight(["zap", "nuclei"])

    assert installer.asked == ["zap", "nuclei"], "the scan did not go on"
    left = ["nuclei"] if found == "a copy" else ["zap", "nuclei"]
    assert got == (["zap", "nuclei"], left)
    ends = dict.fromkeys(left, "The scan goes on without it.")
    ends.setdefault("zap", "The scan uses the copy at /stand-in/zap.")
    said = [line for line in lines(capsys) if "could not be installed" in line]
    assert [line.partition("Download failed. ")[2] for line in said] == [
        ends["zap"],
        ends["nuclei"],
    ]


def test_an_installer_that_does_not_start_leaves_what_the_scan_finds(
    monkeypatch, capsys, tools
):
    """Both tools were counted as not installed, and the scan then ran that ZAP."""
    broken = MagicMock(side_effect=RuntimeError("no versions.yaml"))
    monkeypatch.setattr("scripts.cli.tool_installer.ToolInstaller", broken)
    tools.disk.add("zap")  # on PATH, and not as `zap.sh`
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    got, _ = preflight(["zap", "nuclei"])

    assert got == (["zap", "nuclei"], ["nuclei"])
    [said] = [line for line in lines(capsys) if "did not start" in line]
    assert "nothing was installed: no versions.yaml" in said


def test_ctrl_c_during_the_install_cancels(monkeypatch, capsys, tools, installer):
    installer.interrupt = "hadolint"
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    try:
        got, args = preflight(["trivy", "hadolint", "zizmor"])
    except KeyboardInterrupt:
        pytest.fail("Ctrl-C during the install escaped: a traceback, not 130")

    assert got == (None, ["trivy", "hadolint", "zizmor"])
    assert installer.asked == ["trivy", "hadolint"], "the install went on"
    said = [line for line in lines(capsys) if "cancelled" in line]
    assert len(said) == 1
    assert args._startup_tool_manager.check_tool("trivy").installed, (
        "what was installed before Ctrl-C is on disk, and the cache must say so"
    )


# --- YARA-X: its engine is installed, its rules are not ----------------------


def test_yara_x_without_its_rules_gets_them(monkeypatch, capsys, tools, installer):
    tools.disk |= {"trivy", "yara-x"}
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    got, _ = preflight(["trivy", "yara-x"])

    assert installer.asked == ["yara-x"], "the rules were not fetched"
    assert got == (["trivy", "yara-x"], [])
    said = lines(capsys)
    assert not [line for line in said if "yara-x" in line and "not installed" in line]
    assert len(announced(said)) == 1


def test_yara_x_whose_rules_did_not_come_is_not_called_missing(
    monkeypatch, capsys, tools, installer
):
    """Its engine is there, so it runs and fails without rules (settled
    point 7). It is never among the tools the scan says will not run."""
    tools.disk |= {"yara-x"}
    installer.fail["yara-x"] = "the rules archive could not be fetched"
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    got, _ = preflight(["trivy", "yara-x"])

    assert installer.asked == ["trivy", "yara-x"]
    assert got == (["trivy", "yara-x"], [])
    said = lines(capsys)
    assert any(
        "yara-x's rules could not be fetched" in line
        and "the rules archive could not be fetched" in line
        for line in said
    )
    assert not [line for line in said if "yara-x" in line and "not installed" in line]


def test_at_a_terminal_yara_x_without_rules_is_asked_about(
    monkeypatch, capsys, tools, installer
):
    tools.disk |= {"trivy", "yara-x"}
    at(monkeypatch, terminal=True)
    shown = answers(monkeypatch, "")

    got, _ = preflight(["trivy", "yara-x"])

    assert shown == ["\nChoice [1]: "]
    assert installer.asked == ["yara-x"]
    assert got == (["trivy", "yara-x"], [])
    said = lines(capsys)
    assert not [line for line in said if "yara-x" in line and "not installed" in line]
    assert any("yara-x is installed, without the rules" in line for line in said)


# --- at a terminal: the question, with Install as its default ---------------


@pytest.mark.parametrize(
    ("reply", "installs", "expected"),
    [
        ("", True, (["trivy", "hadolint"], [])),
        ("1", True, (["trivy", "hadolint"], [])),
        ("2", False, (["trivy", "hadolint"], ["trivy", "hadolint"])),
        ("3", False, ([], ["trivy", "hadolint"])),
        (KeyboardInterrupt, False, (None, ["trivy", "hadolint"])),
    ],
    ids=["empty", "1", "2", "3", "ctrl-c"],
)
def test_at_a_terminal_the_question_is_asked(
    monkeypatch, capsys, tools, request, reply, installs, expected
):
    """None of the requested tools is installed, which used to skip the
    question. Install is the default: an empty answer installs."""
    stand_in = request.getfixturevalue("installer" if installs else "no_installer")
    at(monkeypatch, terminal=True)
    shown = answers(monkeypatch, reply)

    got, _ = preflight(["trivy", "hadolint"])

    assert shown == ["\nChoice [1]: "]
    assert got == expected
    if installs:
        assert stand_in.asked == ["trivy", "hadolint"]
    else:
        assert stand_in == [], "the installer was started"
    said = lines(capsys)
    assert any("[1] Install" in line for line in said)
    assert "2 of 2 tool(s) not installed:" in said
    assert not announced(said), "a person was there to ask"


# --- the opt-outs: nothing installed, nothing asked -------------------------


@pytest.mark.parametrize("terminal", [False, True], ids=["no-terminal", "terminal"])
@pytest.mark.parametrize(
    "flags",
    [
        {"no_install": True},
        {"allow_missing_tools": True},
        {"no_install": True, "allow_missing_tools": True},
    ],
    ids=["no-install", "allow-missing-tools", "both"],
)
def test_the_opt_outs_install_and_ask_nothing(
    monkeypatch, capsys, tools, no_installer, flags, terminal
):
    tools.disk |= {"gitleaks", "yara-x"}  # yara-x without its rules, too
    at(monkeypatch, terminal=terminal)
    shown = never_asked(monkeypatch)

    got = preflight(["gitleaks", "trivy", "yara-x"], **flags)[0]

    assert got == (["gitleaks", "trivy", "yara-x"], ["trivy"])
    assert no_installer == [] and shown == []
    assert not announced(lines(capsys))


# --- the whole command: jmo scan and jmo ci ---------------------------------


@pytest.fixture
def scan(tmp_path: Path, monkeypatch, tools):
    """`jmo scan` or `jmo ci` of a repository `proj`, in `tmp_path`. A tool is
    installed when it is in `tools.disk`, and none is ever run."""
    project = tmp_path / "proj"
    project.mkdir()
    (project / "README.md").write_bytes(b"# proj\n")
    results = tmp_path / "results"
    monkeypatch.setattr(
        "scripts.cli.scan_jobs.tool_loop.find_tool", lambda *_a, **_k: None
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(jmo, "_check_first_run", lambda: False)
    monkeypatch.setattr(jmo, "_cmd_report_impl", MagicMock(return_value=0))

    def run(command: str, *argv: str) -> int:
        full = [
            "jmo",
            command,
            *(() if "--url" in argv else ("--repo", str(project))),
            *argv,
            "--results-dir",
            str(results),
            "--history-db",
            str(tmp_path / "history.db"),
        ]
        handler = {"scan": jmo.cmd_scan, "ci": jmo.cmd_ci}[command]
        with patch.object(sys, "argv", full):
            return handler(jmo.parse_args())

    def rows() -> dict[str, list[str]]:
        metadata = json.loads((results / ".scan_metadata.json").read_text("utf-8"))
        return {r["tool"]: [r["state"], r["reason"]] for r in metadata["tool_runs"]}

    return SimpleNamespace(run=run, rows=rows, results=results)


@pytest.mark.parametrize("terminal", [False, True], ids=["no-terminal", "terminal"])
@pytest.mark.parametrize("command", ["scan", "ci"])
@pytest.mark.parametrize(
    ("flags", "row"),
    [
        (("--no-install",), ["failed", "not installed"]),
        (("--allow-missing-tools",), ["skipped", "not installed"]),
        (("--no-install", "--allow-missing-tools"), ["skipped", "not installed"]),
    ],
    ids=["no-install", "allow-missing-tools", "both"],
)
def test_the_opt_outs_keep_the_missing_tools_row(
    monkeypatch, scan, tools, no_installer, flags, row, command, terminal
):
    """`--no-install` keeps the record and the exit code of a scan run without
    the tool, as before; `--allow-missing-tools` keeps its own. `jmo ci` hands
    both to its scan."""
    tools.disk |= {"hadolint"}
    at(monkeypatch, terminal=terminal)
    shown = never_asked(monkeypatch)

    rc = scan.run(command, "--tools", "trivy", "hadolint", *flags)

    assert scan.rows()["trivy"] == row
    if "--allow-missing-tools" not in flags:
        assert rc == 1, "a target no tool ran on exits 1, as without the flag"
    assert no_installer == [] and shown == []


@pytest.mark.parametrize("command", ["scan", "ci"])
def test_ctrl_c_during_the_install_exits_130(
    monkeypatch, capsys, scan, installer, command
):
    installer.interrupt = "hadolint"
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    try:
        rc = scan.run(command, "--tools", "trivy", "hadolint")
    except KeyboardInterrupt:
        pytest.fail("Ctrl-C during the install escaped: a traceback, not 130")

    assert rc == 130
    said = lines(capsys)
    assert not [line for line in said if "Traceback" in line]
    assert len([line for line in said if "cancelled" in line]) == 1
    assert not scan.results.exists(), "a cancelled scan wrote results"


def test_ctrl_c_while_the_installer_is_built_cancels(
    monkeypatch, capsys, scan, tools, interrupted_build
):
    """Ctrl-C between the announcement and the first install ends the command
    as Ctrl-C during an install does: one line and exit 130, no traceback."""
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    try:
        got, args = preflight(["trivy", "hadolint"])
    except KeyboardInterrupt:
        pytest.fail("Ctrl-C while the installer was built escaped: a traceback")

    assert got == (None, ["trivy", "hadolint"])
    said = lines(capsys)
    assert not [line for line in said if "Traceback" in line]
    assert len([line for line in said if "cancelled" in line]) == 1
    tools.disk.add("trivy")
    assert args._startup_tool_manager.check_tool("trivy").installed, (
        "the status cache was not cleared on this path"
    )
    tools.disk.discard("trivy")

    try:
        rc = scan.run("scan", "--tools", "trivy", "hadolint")
    except KeyboardInterrupt:
        pytest.fail("Ctrl-C while the installer was built escaped: a traceback")

    assert rc == 130
    said = lines(capsys)
    assert not [line for line in said if "Traceback" in line]
    assert len([line for line in said if "cancelled" in line]) == 1
    assert not scan.results.exists(), "a cancelled scan wrote results"
    assert interrupted_build == [True, True]


def test_a_tool_whose_install_failed_is_recorded_and_the_scan_goes_on(
    monkeypatch, capsys, scan, tools, installer
):
    installer.fail["trivy"] = LONG_REASON
    at(monkeypatch, terminal=False, unattended="CI")
    never_asked(monkeypatch)

    rc = scan.run("scan", "--tools", "trivy", "hadolint")

    assert installer.asked == ["trivy", "hadolint"]
    assert scan.rows()["trivy"] == ["failed", "not installed"]
    assert rc == 1
    said = "\n".join(lines(capsys))
    assert LONG_REASON in said
    assert "will not run: trivy" in said


def test_a_tool_that_the_scan_finds_all_the_same_is_not_said_to_be_missing(
    monkeypatch, capsys, scan, installer
):
    """ZAP is on PATH as `zap`, and its install fails: the scan runs that ZAP. Two
    lines then said that it was not installed and would not run."""
    installer.fail = {"zap": "Download failed", "nuclei": "Download failed"}
    monkeypatch.setattr(
        "scripts.cli.scan_jobs.tool_loop.find_tool",
        lambda name: "/stand-in/zap" if name == "zap" else None,
    )
    runner = MagicMock()
    runner.return_value.run_all_parallel.return_value = []
    monkeypatch.setattr("scripts.cli.scan_jobs.url_scanner.ToolRunner", runner)
    at(monkeypatch, terminal=False)
    never_asked(monkeypatch)

    scan.run("scan", "--url", "http://localhost:9/", "--tools", "zap", "nuclei")

    assert installer.asked == ["zap", "nuclei"]
    [started] = [call.kwargs["tools"] for call in runner.call_args_list]
    assert [tool.command[0] for tool in started] == ["/stand-in/zap"]
    said = "\n".join(lines(capsys))
    assert "The scan uses the copy at /stand-in/zap." in said
    assert "1 requested tool(s) are not installed and will not run: nuclei" in said
    assert "(1 not installed: nuclei)" in said
