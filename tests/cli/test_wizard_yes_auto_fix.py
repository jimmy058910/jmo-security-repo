"""`jmo wizard --yes --auto-fix` asks nothing and installs the tools (#1697).

The non-interactive wizard (`--yes`, or both `--target-type` and `--target`)
runs its auto-fix with nobody to answer. Before this fix, a missing runtime
dependency made that auto-fix print three options and call `input`: with
nothing to read, the `EOFError` was swallowed by the pre-flight's
`except Exception`, the wizard said "Tool check failed: EOF when reading a
line - continuing anyway" and installed no tool. Two things reached it:

* Java, for zap, on a machine without Java (a URL scan);
* yara-x's rules (`INSTALLED_BY_JMO`), which are no runtime dependency at all
  but what `jmo tools install yara-x` fetches (a repository scan).

Now the rules are never a dependency, and without `--install-deps` the
non-interactive wizard installs the tools and says that the dependency was not
installed. The interactive wizard still asks about Java.

That same `except Exception` would swallow an `EOFError` or `AssertionError`
from a stand-in `input`, so here `input` calls `pytest.fail`, whose exception
is a `BaseException` it does not catch, and each test asserts what was
installed as well as what was not. The tools' statuses are set by each test,
not probed: this host's Java and YARA rules decide nothing.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection
from types import SimpleNamespace

import pytest

from scripts.cli import wizard
from scripts.cli.tool_manager import INSTALLED_BY_JMO, ToolManager, ToolStatus
from scripts.cli.wizard_flows.tool_checker import (
    _collect_missing_dependencies,
    check_tools_for_matrix,
)
from scripts.core.install_config import (
    DEPENDENCY_DISPLAY_NAMES,
    DEPENDENCY_MANUAL_COMMANDS,
)
from scripts.core.tool_registry import detect_platform

_COLOUR = re.compile(r"\x1b\[[0-9;]*m")
# What row J15.1697 of the acceptance gate reads as a question, copied from
# acceptance/journeys/test_j15_wizard.py.
_QUESTION = re.compile(
    r"EOF when reading a line|\bChoice\b.*[:\]]\s*$|\[[Yy]/[Nn]\]|Press Enter",
    re.MULTILINE,
)
_MENU = "\nChoice [1]: "


class Machine(ToolManager):
    """A ToolManager whose probes read `statuses`, the tools on this machine.

    The stand-in installer and `install_dependency` record their calls here.
    A tool the installer installs reads as installed afterwards; one that
    lacked Java still lacks it."""

    def __init__(self) -> None:
        super().__init__()
        self.statuses: dict[str, ToolStatus] = {}
        self.checked: list[list[str] | None] = []  # each check_matrix's tools
        self.installs: list[list[str]] = []  # each tool install's tools
        self.deps: list[str] = []  # each install_dependency's dependency

    def check_matrix(self, tools: Collection[str] | None = None):
        self.checked.append(None if tools is None else list(tools))
        return super().check_matrix(tools)

    def check_tool(self, tool_name: str) -> ToolStatus:
        return self.statuses[tool_name]

    def install(self, tools: list[str]) -> SimpleNamespace:
        self.installs.append(list(tools))
        for name in tools:
            lacking = [
                dep
                for dep in self.statuses[name].missing_deps or []
                if dep != INSTALLED_BY_JMO
            ]
            self.statuses[name] = ToolStatus(
                name=name,
                installed=True,
                installed_version="1.0.0",
                execution_ready=not lacking,
                missing_deps=lacking,
            )
        return SimpleNamespace(
            results=[
                SimpleNamespace(
                    tool_name=name, success=True, method="binary", message=""
                )
                for name in tools
            ]
        )


@pytest.fixture
def machine(monkeypatch: pytest.MonkeyPatch) -> Machine:
    """Nothing is installed for real: `ToolInstaller` and `install_dependency`
    are stand-ins that record what they were asked for."""
    m = Machine()

    class Installer:
        def install_tools_parallel(self, tools: list[str], **kwargs):
            return m.install(tools)

    def install_dependency(dep_name: str, platform: str, console=None):
        m.deps.append(dep_name)
        return True, "installed by the stand-in"

    monkeypatch.setattr("scripts.cli.tool_installer.ToolInstaller", Installer)
    monkeypatch.setattr(
        "scripts.cli.tool_installer.install_dependency", install_dependency
    )
    return m


@pytest.fixture
def asked(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Each prompt `input` was given. Being called at all fails the test."""
    prompts: list[str] = []

    def ask(prompt: str = "") -> str:
        prompts.append(prompt)
        pytest.fail(f"asked with nobody to answer: {prompt!r}")

    monkeypatch.setattr("builtins.input", ask)
    return prompts


@pytest.fixture
def answers(monkeypatch: pytest.MonkeyPatch) -> Callable[..., list[str]]:
    """Script `input` with these replies; it returns the prompts given. One
    question more than there are replies fails the test."""

    def script(*replies: str) -> list[str]:
        queue = list(replies)
        prompts: list[str] = []

        def ask(prompt: str = "") -> str:
            prompts.append(prompt)
            if not queue:
                pytest.fail(f"asked once more than scripted: {prompt!r}")
            return queue.pop(0)

        monkeypatch.setattr("builtins.input", ask)
        return prompts

    return script


def _missing(name: str, deps: list[str] | None = None) -> ToolStatus:
    """Not installed; `deps` is what its pre-install check found missing."""
    return ToolStatus(
        name=name,
        installed=False,
        execution_ready=False,
        execution_warning="Tool binary not found",
        missing_deps=deps or [],
    )


def _rules_missing() -> ToolStatus:
    """yara-x's engine is installed and its pinned rules are not, as
    ToolManager._verify_execution reports it."""
    return ToolStatus(
        name="yara-x",
        installed=True,
        installed_version="1.24.0",
        execution_ready=False,
        execution_warning="The pinned YARA rules are not installed",
        missing_deps=[INSTALLED_BY_JMO],
    )


def _printed(capsys: pytest.CaptureFixture[str]) -> str:
    """Both streams, without colours, as the gate reads them."""
    captured = capsys.readouterr()
    return _COLOUR.sub("", captured.out + "\n" + captured.err)


def _installed(machine: Machine) -> list[str]:
    return sorted(tool for tools in machine.installs for tool in tools)


# ---------------------------------------------------------------------------
# The non-interactive wizard
# ---------------------------------------------------------------------------


def test_without_java_the_tools_are_installed_and_nothing_is_asked(
    machine: Machine, asked: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """A URL scan on a machine without Java: zap and nuclei are installed, Java
    is not, and the wizard says how to install Java by hand."""
    machine.statuses = {"zap": _missing("zap", ["java"]), "nuclei": _missing("nuclei")}

    should_continue, _ = check_tools_for_matrix(
        yes=True, auto_fix=True, tools=["zap", "nuclei"], manager=machine
    )

    printed = _printed(capsys)
    # The platform the check itself reads, so each CI shard expects its own.
    by_hand = DEPENDENCY_MANUAL_COMMANDS["java"][detect_platform()]
    assert asked == []
    assert machine.deps == []
    assert _installed(machine) == ["nuclei", "zap"]
    assert should_continue is True
    assert "Tool check failed" not in printed
    assert "(required by: zap)" in printed
    assert "--install-deps" in printed
    assert f"{DEPENDENCY_DISPLAY_NAMES['java']}: {by_hand}" in printed
    assert _QUESTION.search(printed) is None, _QUESTION.search(printed)


def test_yara_x_without_its_rules_goes_to_the_installer_and_no_dependency_is_named(
    machine: Machine, asked: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """A repository scan: yara-x, whose rules are missing, is sent to the
    installer like a missing tool, and nothing is said or asked about a runtime
    dependency. Whether that install fetches the rules is not shown here."""
    machine.statuses = {"yara-x": _rules_missing(), "trivy": _missing("trivy")}

    should_continue, available = check_tools_for_matrix(
        yes=True, auto_fix=True, tools=["yara-x", "trivy"], manager=machine
    )

    printed = _printed(capsys)
    assert asked == []
    assert machine.deps == []
    assert _installed(machine) == ["trivy", "yara-x"]
    assert should_continue is True
    assert sorted(available) == ["trivy", "yara-x"]
    assert "Tool check failed" not in printed
    assert "runtime dependenc" not in printed
    assert "--install-deps" not in printed
    assert _QUESTION.search(printed) is None, _QUESTION.search(printed)


def test_a_clean_machine_gets_every_tool_and_no_question(
    machine: Machine, asked: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """No Java and no rules at once: Java is the one dependency listed."""
    machine.statuses = {
        "zap": _missing("zap", ["java"]),
        "nuclei": _missing("nuclei"),
        "yara-x": _rules_missing(),
        "trivy": _missing("trivy"),
    }

    should_continue, _ = check_tools_for_matrix(
        yes=True, auto_fix=True, tools=list(machine.statuses), manager=machine
    )

    printed = _printed(capsys)
    assert asked == []
    assert machine.deps == []
    assert _installed(machine) == ["nuclei", "trivy", "yara-x", "zap"]
    assert should_continue is True
    assert "Tool check failed" not in printed
    assert "(required by: zap)" in printed
    assert "(required by: yara-x)" not in printed
    assert "--install-deps" in printed
    assert _QUESTION.search(printed) is None, _QUESTION.search(printed)


def test_install_deps_installs_java_without_asking(
    machine: Machine, asked: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    machine.statuses = {"zap": _missing("zap", ["java"]), "nuclei": _missing("nuclei")}

    check_tools_for_matrix(
        yes=True,
        auto_fix=True,
        install_deps=True,
        tools=["zap", "nuclei"],
        manager=machine,
    )

    assert asked == []
    assert machine.deps == ["java"]
    assert _installed(machine) == ["nuclei", "zap"]
    assert "Tool check failed" not in _printed(capsys)


def test_install_deps_installs_no_yara_rules(
    machine: Machine, asked: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """`install_dependency` knows no `yara-rules`; yara-x's install fetches them."""
    machine.statuses = {"zap": _missing("zap", ["java"]), "yara-x": _rules_missing()}

    check_tools_for_matrix(
        yes=True,
        auto_fix=True,
        install_deps=True,
        tools=["zap", "yara-x"],
        manager=machine,
    )

    assert asked == []
    assert machine.deps == ["java"]
    assert _installed(machine) == ["yara-x", "zap"]
    assert "Tool check failed" not in _printed(capsys)


def test_without_auto_fix_nothing_is_installed_or_asked(
    machine: Machine, asked: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    machine.statuses = {"zap": _missing("zap", ["java"]), "nuclei": _missing("nuclei")}

    should_continue, available = check_tools_for_matrix(
        yes=True, tools=["zap", "nuclei"], manager=machine
    )

    assert asked == []
    assert machine.deps == []
    assert machine.installs == []
    assert (should_continue, available) == (True, [])
    assert "Skipping: zap, nuclei" in _printed(capsys)


def test_the_recheck_reads_the_scans_tools_not_the_dependencys(
    machine: Machine, asked: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """The loop over the missing dependencies used to rebind `tools`, so the
    re-check after installing read only the tools that need Java: zap, not
    nuclei."""
    machine.statuses = {"zap": _missing("zap", ["java"]), "nuclei": _missing("nuclei")}

    check_tools_for_matrix(
        yes=True,
        auto_fix=True,
        install_deps=True,
        tools=["zap", "nuclei"],
        manager=machine,
    )

    assert "Re-checking tool status" in _printed(capsys)
    # The pre-flight reads the matrix twice (statuses, then summary), and so
    # does the re-check after installing.
    assert machine.checked == [["zap", "nuclei"]] * 4


def test_target_type_and_target_make_the_wizard_non_interactive(
    monkeypatch: pytest.MonkeyPatch, asked: list[str]
) -> None:
    """Without --yes, both presets also mean nobody is asked, so --auto-fix
    reaches the same non-interactive tool check."""
    calls: list[dict] = []

    def check(**kwargs) -> tuple[bool, list[str]]:
        calls.append(kwargs)
        return False, []

    monkeypatch.setattr(wizard, "check_tools_for_matrix", check)

    rc = wizard.run_wizard(
        target_type="url", target="http://127.0.0.1:9/", auto_fix=True
    )

    assert rc == 0
    assert asked == []
    assert len(calls) == 1
    assert calls[0]["yes"] is True
    assert calls[0]["auto_fix"] is True


# ---------------------------------------------------------------------------
# The interactive wizard
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "installs_java", "goes_on"),
    [("1", True, True), ("2", False, True), ("3", False, False)],
    ids=["install", "skip", "cancel"],
)
def test_the_interactive_wizard_still_asks_about_java(
    machine: Machine,
    answers: Callable[..., list[str]],
    capsys: pytest.CaptureFixture[str],
    answer: str,
    installs_java: bool,
    goes_on: bool,
) -> None:
    """[1] Auto-fix, then the dependency question, whose three answers install
    Java, skip it, or cancel the wizard."""
    machine.statuses = {"zap": _missing("zap", ["java"]), "nuclei": _missing("nuclei")}
    prompts = answers("1", answer)

    should_continue, _ = check_tools_for_matrix(
        yes=False, tools=["zap", "nuclei"], manager=machine
    )

    printed = _printed(capsys)
    assert prompts == [_MENU, _MENU]
    assert "Install missing dependencies?" in printed
    assert machine.deps == (["java"] if installs_java else [])
    assert should_continue is goes_on
    assert _installed(machine) == (["nuclei", "zap"] if goes_on else [])


def test_the_interactive_wizard_asks_nothing_about_yara_rules(
    machine: Machine,
    answers: Callable[..., list[str]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    machine.statuses = {"yara-x": _rules_missing()}
    prompts = answers("1")  # [1] Auto-fix, and no other question

    should_continue, _ = check_tools_for_matrix(
        yes=False, tools=["yara-x"], manager=machine
    )

    assert prompts == [_MENU]
    assert should_continue is True
    assert machine.deps == []
    assert _installed(machine) == ["yara-x"]
    assert "runtime dependenc" not in _printed(capsys)


# ---------------------------------------------------------------------------
# _collect_missing_dependencies
# ---------------------------------------------------------------------------


def test_java_is_still_a_missing_dependency() -> None:
    fix_info = [{"name": "zap", "missing_deps": ["java"]}]

    assert _collect_missing_dependencies(fix_info) == {"java": ["zap"]}


def test_yara_rules_are_not_a_missing_dependency() -> None:
    fix_info = [
        {"name": "zap", "missing_deps": ["java"]},
        {"name": "yara-x", "missing_deps": [INSTALLED_BY_JMO]},
    ]

    assert _collect_missing_dependencies(fix_info) == {"java": ["zap"]}


def test_only_the_rules_are_left_out_of_yara_xs_dependencies() -> None:
    """The rules are skipped by name, not every dependency yara-x reports."""
    fix_info = [{"name": "yara-x", "missing_deps": [INSTALLED_BY_JMO, "java"]}]

    assert _collect_missing_dependencies(fix_info) == {"java": ["yara-x"]}
