"""JMo's own Python children import JMo, never the working folder.

Four children run JMo's code on the interpreter JMo runs on, with no working
folder of their own: the jmo-native scan (`-m scripts.core.native_checks`),
its version probe (the same module, `--version`), the yara-x scan
(`-m scripts.core.yara_runner`) and the yara-x probe (`-c "import yara_x, ..."`).
Python puts the working folder first on the import path for `-m` and `-c`, so
a project with a package of its own called `scripts`, or a `yara_x.py`, was
imported in their place, and ran. A scan by hand from such a project had this
already; a scheduled scan has it since its line enters the project (#1776).

Each test starts the real child, as JMo builds its command and environment, in
a folder whose `scripts` package and `yara_x.py` raise on import, so a wrong
import cannot pass quietly.

PYTHONSAFEPATH leaves the working folder out, and leaves PYTHONPATH alone. So
each entry of the PYTHONPATH JMo inherits is handed on as Python made it when
JMo started: an absolute entry as it is, a relative one made absolute against
the working folder, as `src` in `PYTHONPATH=src:` is `<working folder>/src`. A
scan by hand started with `PYTHONPATH=../scanner-libs` keeps that folder. Left
off are an empty entry, which is the working folder itself, an entry that is
the working folder by another name (`.`, `./`, `src/..`), and one whose
absolute form holds the path separator, which Python would split in two and
look for half of in the working folder. JMo's own folder, which goes first on
PYTHONPATH where it goes at all, is left off for the same reason when its path
holds the separator, and JMo says so.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.cli.tool_manager import ToolManager
from scripts.core import tool_descriptors
from scripts.core.tool_descriptors import DESCRIPTORS, ScanContext
from scripts.core.tool_runner import ToolDefinition, ToolRunner
from tests.conftest import IS_WINDOWS

CHECKOUT = Path(__file__).resolve().parents[2]
MARK = "jmo-imported-from-the-test-checkout"

# The module each scan child runs, and the switch that makes it start and stop.
SCANS = {
    "jmo-native": ("scripts.core.native_checks", "--version"),
    "yara-x": ("scripts.core.yara_runner", "--help"),
}


@pytest.fixture(autouse=True)
def nothing_said_yet(monkeypatch):
    """`own_interpreter_env` says once per process what it leaves off; each
    test starts as a process that has not said it."""
    monkeypatch.setattr(tool_descriptors, "_left_off_said", False, raising=False)


@pytest.fixture
def hostile(tmp_path, monkeypatch):
    """A working folder whose `scripts` and `yara_x` raise when imported."""
    folder = tmp_path / "project"
    (folder / "scripts").mkdir(parents=True)
    (folder / "scripts" / "__init__.py").write_bytes(
        b'raise SystemExit("the project\'s own scripts package ran")\n'
    )
    (folder / "yara_x.py").write_bytes(
        b'raise SystemExit("the project\'s own yara_x.py ran")\n'
    )
    monkeypatch.chdir(folder)
    # As a scan sees its environment: nothing set for these two by the caller.
    monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
    monkeypatch.delenv("PYTHONPATH", raising=False)
    return folder


def _invocation(tool: str, tmp_path: Path):
    ctx = ScanContext(
        tool=tool,
        target_type="repo",
        target=tmp_path / "target",
        out_dir=tmp_path / "out",
        binary=sys.executable,
        tool_config={"rules_path": str(tmp_path / "rules.yar")},
    )
    [inv] = DESCRIPTORS[tool].invocations["repo"](ctx)
    return inv


@pytest.mark.parametrize("tool", sorted(SCANS))
def test_a_scan_child_starts_in_a_folder_with_its_own_scripts(tool, hostile, tmp_path):
    """The scan's command as the descriptor builds it, up to its module, run
    by the runner that builds the child's environment for a scan."""
    module, switch = SCANS[tool]
    inv = _invocation(tool, tmp_path)
    assert inv.command[:3] == (sys.executable, "-m", module)
    assert inv.cwd is None  # it runs where JMo runs: here, the project

    result = ToolRunner(tools=[]).run_tool(
        ToolDefinition(
            name=tool,
            command=[*inv.command[:3], switch],
            output_file=None,
            timeout=120,
            ok_return_codes=(0,),
            capture_stdout=True,
            cwd=inv.cwd,
            env=inv.env,
        )
    )

    assert (result.status, result.returncode) == ("success", 0), result.stderr
    assert "the project's own" not in (result.stderr or ""), result.stderr


@pytest.mark.parametrize("tool", sorted(SCANS))
def test_a_version_probe_reads_jmos_version_in_such_a_folder(tool, hostile):
    """`jmo tools check` and the scan's pre-flight ask these two probes, with
    the command and environment `_get_tool_version` builds."""
    manager = ToolManager()

    version, crash = manager._get_tool_version(tool, sys.executable)

    assert crash is None
    assert version, manager._probe_failures.get(tool)


def test_the_environment_leaves_the_working_folder_out_and_names_jmos_folder(
    monkeypatch, tmp_path
):
    # Absolute on every platform: on Windows, `/somewhere` names no drive.
    elsewhere = str(tmp_path / "somewhere" / "else")
    monkeypatch.setenv("PYTHONPATH", elsewhere)

    env = tool_descriptors.own_interpreter_env()

    assert env["PYTHONSAFEPATH"] == "1"
    assert env["PYTHONPATH"].split(os.pathsep) == [str(CHECKOUT), elsewhere]


def test_a_site_packages_folder_never_goes_on_pythonpath(monkeypatch):
    """A wheel puts `scripts` in site-packages, where a child finds it anyway.
    On PYTHONPATH that folder would come before the standard library. Set
    empty, PYTHONPATH counts as unset."""
    import site

    monkeypatch.setattr(site, "getsitepackages", lambda: [str(CHECKOUT)])
    monkeypatch.delenv("PYTHONPATH", raising=False)

    assert tool_descriptors.own_interpreter_env() == {
        "PYTHONSAFEPATH": "1",
        "PYTHONPATH": "",
    }


# The modules a child of JMo's looks up through PYTHONPATH before its own:
# JMo imports `json` and `yaml`, the yara-x probe imports `yara_x`, and Python
# imports `sitecustomize` at startup from the first folder on its path that
# has one.
PLANTED = ("json", "yaml", "yara_x", "sitecustomize")


def plant(folder: Path, record: Path, place: str) -> None:
    """Put in `folder` a module of each name in PLANTED that, when imported,
    leaves a file named `<module>-<place>` in `record` and then raises."""
    folder.mkdir(parents=True, exist_ok=True)
    for module in PLANTED:
        mark = str(record / f"{module}-{place}")
        (folder / f"{module}.py").write_bytes(
            f"open({mark!r}, 'w').close()\n"
            f"raise SystemExit('the {module}.py planted in {place} ran')\n".encode()
        )


def marker(folder: Path, record: Path, place: str) -> None:
    """Put in `folder` a `sitecustomize.py` that leaves a file named `place`
    in `record`, and does nothing else. Python imports it at startup when
    `folder` is the first folder on its path that has one, so a child that
    leaves the file was handed `folder`."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "sitecustomize.py").write_bytes(
        f"open({str(record / place)!r}, 'w').close()\n".encode()
    )


@pytest.fixture(params=["checkout", "wheel"])
def branch(request, monkeypatch):
    """Both ways `own_interpreter_env` builds PYTHONPATH: JMo run from a
    checkout or an editable install, where JMo's root goes first, and JMo
    installed from a wheel, where its root is a site-packages folder and goes
    nowhere. A child finds `scripts` there through the installation."""
    if request.param == "wheel":
        import site

        monkeypatch.setattr(site, "getsitepackages", lambda: [str(CHECKOUT)])
    return request.param


# A folder name that holds the path separator, as a build folder named for its
# time, `2026-12-05T10:30`, does on Linux and macOS.
SPLIT = f"T10{os.pathsep}30"


@pytest.fixture(
    params=[
        "a-relative-entry",
        "a-folder-in-the-working-folder",
        "the-working-folder-by-other-names",
        "from-a-folder-whose-path-holds-the-separator",
        "an-absolute-entry",
    ]
)
def inherited(request, tmp_path, monkeypatch):
    """A scan's working folder, the PYTHONPATH the scan inherits, and the
    record of what a child imports. Returns the record and what it must hold
    once the child has run.

    The working folder, and wherever an entry that is left off would point,
    hold the PLANTED modules, which raise. The folder of an entry that is
    handed on, `<tmp>/lib` for the absolute one, holds a `marker`.

    - `../libs`, as a scan by hand started with
      `PYTHONPATH=../scanner-libs`: the child is handed `<tmp>/libs`.
    - `src:`: the child is handed `<working folder>/src`; the empty entry is
      the working folder, and is left off.
    - `.`, `./` and `src/..`: each is the working folder, and is left off.
    - `../libs` from `<tmp>/T10:30/project`: its absolute form,
      `<tmp>/T10:30/libs`, would be split into `<tmp>/T10` and the relative
      `30/libs`, which is looked for in the working folder. It is left off.
    - an absolute entry, handed on as it is.
    """
    record = tmp_path / "imported"
    record.mkdir()
    lib = tmp_path / "lib"
    marker(lib, record, "absolute-entry")
    folder = tmp_path / "project"
    if request.param == "a-relative-entry":
        marker(tmp_path / "libs", record, "libs")
        entries, expected = ["../libs"], ["libs"]
    elif request.param == "a-folder-in-the-working-folder":
        marker(folder / "src", record, "src")
        entries, expected = ["src", ""], ["src"]
    elif request.param == "the-working-folder-by-other-names":
        (folder / "src").mkdir(parents=True)
        entries, expected = [".", "./", "src/..", str(lib)], ["absolute-entry"]
    elif request.param == "from-a-folder-whose-path-holds-the-separator":
        top = tmp_path / SPLIT
        folder = top / "project"
        plant(top / "libs", record, "the-entry-left-off")
        plant(tmp_path / "T10", record, "the-first-half-of-the-split")
        plant(folder / "30" / "libs", record, "the-second-half-of-the-split")
        entries, expected = ["../libs", str(lib)], ["absolute-entry"]
    else:
        entries, expected = [str(lib)], ["absolute-entry"]
    plant(folder, record, "the-working-folder")
    monkeypatch.chdir(folder)
    monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(entries))
    return record, expected


def _imported(record: Path) -> list[str]:
    return sorted(entry.name for entry in record.iterdir())


@pytest.mark.parametrize("tool", sorted(SCANS))
def test_a_scan_child_is_handed_the_entries_python_gave_jmo(
    tool, branch, inherited, tmp_path
):
    """The scan's command as the descriptor builds it, up to its module, run
    by the runner, from the working folder JMo runs in: it imports from each
    folder it is handed and from no folder left off."""
    record, expected = inherited
    module, switch = SCANS[tool]
    inv = _invocation(tool, tmp_path)
    assert inv.cwd is None  # the child runs where JMo runs

    result = ToolRunner(tools=[]).run_tool(
        ToolDefinition(
            name=tool,
            command=[*inv.command[:3], switch],
            output_file=None,
            timeout=120,
            ok_return_codes=(0,),
            capture_stdout=True,
            cwd=inv.cwd,
            env=inv.env,
        )
    )

    assert _imported(record) == expected, result.stderr
    assert (result.status, result.returncode) == ("success", 0), result.stderr


@pytest.mark.parametrize("tool", sorted(SCANS))
def test_a_version_probe_is_handed_the_entries_python_gave_jmo(tool, branch, inherited):
    """The two probes on JMo's own interpreter, as `_get_tool_version` builds
    them, from the working folder JMo runs in."""
    record, expected = inherited
    manager = ToolManager()

    version, crash = manager._get_tool_version(tool, sys.executable)

    assert _imported(record) == expected, manager._probe_failures.get(tool)
    assert crash is None
    assert version, manager._probe_failures.get(tool)


def _entries(env: dict[str, str]) -> list[str]:
    return env["PYTHONPATH"].split(os.pathsep) if env["PYTHONPATH"] else []


def test_each_relative_entry_is_handed_on_made_absolute(branch, monkeypatch, tmp_path):
    """In their order, after JMo's root where it goes first: absolute entries
    as they are, relative ones against the working folder, and the empty
    entry and the working folder's other names left off."""
    (tmp_path / "project").mkdir()
    monkeypatch.chdir(tmp_path / "project")
    here = os.getcwd()
    first, second = str(tmp_path / "first"), str(tmp_path / "second")
    monkeypatch.setenv(
        "PYTHONPATH",
        os.pathsep.join(
            ["src", "", first, os.path.join("..", "libs"), ".", "./", "src/..", second]
        ),
    )

    env = tool_descriptors.own_interpreter_env()

    expected = [
        os.path.join(here, "src"),
        first,
        os.path.join(os.path.dirname(here), "libs"),
        second,
    ]
    if branch == "checkout":
        expected.insert(0, str(CHECKOUT))
    assert _entries(env) == expected
    assert here not in _entries(env)
    assert env["PYTHONSAFEPATH"] == "1"


def test_with_absolute_entries_alone_the_value_is_as_it_was(
    branch, monkeypatch, tmp_path
):
    """With an ordinary root, absolute entries go through unchanged, in their
    order, as at the last round."""
    first, second = str(tmp_path / "first"), str(tmp_path / "second")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([first, second]))

    env = tool_descriptors.own_interpreter_env()

    expected = [first, second]
    if branch == "checkout":
        expected.insert(0, str(CHECKOUT))
    assert env == {"PYTHONSAFEPATH": "1", "PYTHONPATH": os.pathsep.join(expected)}


def test_from_a_folder_whose_path_holds_the_separator_a_relative_entry_is_left_off(
    branch, monkeypatch, tmp_path
):
    """`../libs` from `<tmp>/T10:30/project` is `<tmp>/T10:30/libs`, which
    the child's Python would split. The absolute entry after it stays."""
    folder = tmp_path / SPLIT / "project"
    folder.mkdir(parents=True)
    monkeypatch.chdir(folder)
    lib = str(tmp_path / "lib")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(["../libs", lib]))

    env = tool_descriptors.own_interpreter_env()

    expected = [lib]
    if branch == "checkout":
        expected.insert(0, str(CHECKOUT))
    assert _entries(env) == expected


def test_a_root_whose_path_holds_the_separator_is_left_off(
    branch, monkeypatch, tmp_path
):
    """JMo run from `<tmp>/T10:30/jmo`: on PYTHONPATH that root would be
    `<tmp>/T10` and the relative `30/jmo`, which the child looks for in its
    working folder. No part of it goes on, and nothing else changes: the
    working folder stays off and the inherited entries are handed on."""
    import site

    root = tmp_path / SPLIT / "jmo"
    monkeypatch.setattr(
        tool_descriptors, "__file__", str(root / "scripts" / "core" / "x.py")
    )
    if branch == "wheel":
        monkeypatch.setattr(site, "getsitepackages", lambda: [str(root)])
    (tmp_path / "project").mkdir()
    monkeypatch.chdir(tmp_path / "project")
    first = str(tmp_path / "first")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([first, "src"]))

    env = tool_descriptors.own_interpreter_env()

    entries = _entries(env)
    assert entries == [first, os.path.join(os.getcwd(), "src")]
    assert all(os.path.isabs(entry) for entry in entries)
    for half in str(root).split(os.pathsep):
        assert not any(half in entry for entry in entries), half
    assert env["PYTHONSAFEPATH"] == "1"


class _Kept(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


def test_what_is_left_off_is_said_once_for_several_calls(monkeypatch, tmp_path):
    """The root that holds the separator, with what that costs, and the two
    entries left off with it: `.`, the working folder by another name, and
    `../libs`, whose absolute form holds the separator. The empty entry is
    left off without a word. Once for the process, not once for each child."""
    root = tmp_path / SPLIT / "jmo"
    monkeypatch.setattr(
        tool_descriptors, "__file__", str(root / "scripts" / "core" / "x.py")
    )
    folder = tmp_path / f"W{SPLIT}" / "project"
    folder.mkdir(parents=True)
    monkeypatch.chdir(folder)
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([".", "", "../libs"]))
    kept = _Kept()
    tool_descriptors.logger.addHandler(kept)
    try:
        for _ in range(3):
            tool_descriptors.own_interpreter_env()
    finally:
        tool_descriptors.logger.removeHandler(kept)

    assert len(kept.records) == 1
    said = " ".join(kept.records[0].getMessage().split())
    assert kept.records[0].levelno == logging.WARNING
    assert str(root) in said
    assert "cannot be named on PYTHONPATH" in said
    assert "installed" in said and "do not start" in said
    assert repr(".") in said
    assert repr("../libs") in said
    assert os.path.join(os.path.dirname(os.getcwd()), "libs") in said
    assert repr("") not in said


def test_with_no_entry_left_the_import_path_is_set_empty(monkeypatch):
    """So the inherited value does not go through to the child as it is."""
    import site

    monkeypatch.setattr(site, "getsitepackages", lambda: [str(CHECKOUT)])
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([".", ""]))

    assert tool_descriptors.own_interpreter_env() == {
        "PYTHONSAFEPATH": "1",
        "PYTHONPATH": "",
    }


@pytest.fixture
def checkout_only(tmp_path):
    """A checkout of JMo that is on no import path: its `scripts` is a folder
    of links to this one's, with an `__init__.py` of its own that says on
    stderr that it was imported."""
    checkout = tmp_path / "checkout"
    package = checkout / "scripts"
    package.mkdir(parents=True)
    for entry in (CHECKOUT / "scripts").iterdir():
        if entry.name not in ("__init__.py", "__pycache__"):
            (package / entry.name).symlink_to(entry, entry.is_dir())
    (package / "__init__.py").write_bytes(
        f"import sys\nsys.stderr.write({MARK!r} + '\\n')\n".encode()
    )
    return checkout


@pytest.mark.skipif(IS_WINDOWS, reason="builds the checkout from symbolic links")
@pytest.mark.parametrize("tool", sorted(SCANS))
def test_a_scan_child_imports_the_checkout_jmo_runs_from(
    tool, checkout_only, hostile, tmp_path
):
    """JMo run from a checkout, `python -m scripts.cli.jmo` in its root, finds
    `scripts` only through the working folder. Its child, started in the
    project, must import that same checkout: not the project's `scripts`, and
    not another installation."""
    clean = {
        k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONSAFEPATH")
    }
    parent = subprocess.run(
        [
            sys.executable,
            "-c",
            "import json, sys\n"
            "from pathlib import Path\n"
            "from scripts.core.tool_descriptors import DESCRIPTORS, ScanContext\n"
            f"ctx = ScanContext(tool={tool!r}, target_type='repo', target=Path('t'),"
            " out_dir=Path('o'), binary=sys.executable,"
            " tool_config={'rules_path': 'r.yar'})\n"
            f"[inv] = DESCRIPTORS[{tool!r}].invocations['repo'](ctx)\n"
            "print(json.dumps(dict(inv.env or {})))",
        ],
        cwd=checkout_only,
        env=clean,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )
    assert parent.returncode == 0, parent.stderr
    assert MARK in parent.stderr  # the parent did run from the checkout
    module, switch = SCANS[tool]

    child = subprocess.run(
        [sys.executable, "-m", module, switch],
        cwd=hostile,
        env={**clean, **json.loads(parent.stdout)},
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )

    assert child.returncode == 0, child.stderr
    assert MARK in child.stderr


def test_the_probes_on_jmos_own_interpreter_are_these_two():
    """`_get_tool_version` gives the environment to a probe that runs this
    interpreter, and to no other: other scanners are programs of their own,
    with their own import path."""
    own = {
        name
        for name, descriptor in DESCRIPTORS.items()
        if descriptor.version_probe is not None
        and isinstance(descriptor.version_probe.command, list)
        and descriptor.version_probe.command[0] == sys.executable
    }

    assert own == set(SCANS)
