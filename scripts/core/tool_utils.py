"""
Core utility functions for finding security tools.

Provides tool discovery across PATH and JMo-specific installation paths.
Extracted from scripts/cli/scan_utils.py to maintain clean dependency layering
(core never imports from cli).
"""

from __future__ import annotations

import importlib.util
import logging
import os
import shutil
from pathlib import Path, PurePath

from scripts.core.install_config import (
    BINARY_URLS,
    EXTRACT_APP_URLS,
    ISOLATED_TOOLS,
)
from scripts.core.paths import get_isolated_tool_path
from scripts.core.search_path import (
    absolute,
    ordinary_path,
    own_interpreter,
    quoted_folders,
    searched_folders,
)
from scripts.core.tool_registry import BUILTIN_TOOLS, DEPENDENCY_MISSING

# Module-level warning tracker for deduplication (Fix 1.3 - Issue #3)
_warned_tools: set[str] = set()

# Installation hints for supported security tools
TOOL_INSTALL_HINTS = {
    "trufflehog": "Install: brew install trufflehog (macOS) or see https://github.com/trufflesecurity/trufflehog#installation",
    "opengrep": "Install: jmo tools install opengrep or see https://github.com/opengrep/opengrep#installation",
    "trivy": "Install: brew install trivy (macOS) or see https://aquasecurity.github.io/trivy/latest/getting-started/installation/",
    "syft": "Install: brew install syft (macOS) or see https://github.com/anchore/syft#installation",
    "checkov": "Install: pip install checkov or see https://www.checkov.io/2.Basics/Installing%20Checkov.html",
    "hadolint": "Install: brew install hadolint (macOS) or see https://github.com/hadolint/hadolint#install",
    "nuclei": "Install: brew install nuclei (macOS) or see https://docs.projectdiscovery.io/tools/nuclei/install",
    "zap": "Install: Docker image ghcr.io/zaproxy/zaproxy:stable",
    **DEPENDENCY_MISSING,
}


def missing_reason(tool_name: str) -> str:
    """Why a scan found no executable for `tool_name`, as its row and log say
    it: a dependency tool's engine names the extra that adds it (#1577)."""
    return DEPENDENCY_MISSING.get(tool_name, "its executable could not be found")


def clear_tool_warnings() -> None:
    """Clear warning tracker. Call at scan start to reset warning state."""
    global _warned_tools
    _warned_tools = set()


def _is_windows() -> bool:
    """Whether to prefer Windows launcher extensions.

    A function rather than `os.name == "nt"` inline so tests can exercise both
    branches on one host. Monkeypatching `os.name` itself is not an option:
    `pathlib` reads it to choose its flavour, so setting it to "posix" on
    Windows makes `Path()` raise
    `NotImplementedError: cannot instantiate 'PosixPath' on your system`.
    """
    return os.name == "nt"


# How an extracted app's launcher ends, on Windows and elsewhere, in the order
# they are looked for.
_WINDOWS_LAUNCHERS = (".bat", ".cmd", ".exe")
_POSIX_LAUNCHERS = (".sh", "")


def _platform_launcher(directory: Path, stem: str) -> Path | None:
    """Return the launcher for `stem` that this platform can actually execute.

    Java-based tools ship a POSIX `.sh` and a Windows `.bat` **side by side
    in the same directory** (`zap.sh`/`zap.bat`). Picking by name alone gets
    the wrong one half the time.

    Handing Windows the `.sh` does not fail as "not found". `subprocess` raises

        [WinError 193] %1 is not a valid Win32 application

    which reads like a corrupt download rather than the wrong file - which is
    why the failure (first measured on dependency-check) was not obvious from
    its message.

    On Windows a missing `.bat` returns None rather than falling back to the
    `.sh`. `unresolved` is an accounted state the reconciler understands; a
    launcher the platform cannot execute is a run-time failure that, before
    this branch, `--allow-missing-tools` laundered into a recorded success.

    One whose path leads through /proc is passed over.
    """
    for suffix in _WINDOWS_LAUNCHERS if _is_windows() else _POSIX_LAUNCHERS:
        candidate = directory / f"{stem}{suffix}"
        if candidate.is_file() and ordinary_path(candidate):
            return candidate
    return None


def own_copy_places(tool_name: str, jmo_bin: Path) -> list[Path]:
    """Where in `jmo_bin` JMo's own copy of a tool can be, the first one first.

    Empty for every name its installer does not put there (`java`, `docker`,
    `curl`). The installer's own tables say which it does: a release binary
    (BINARY_URLS) is `<tool>`, `<tool>.exe` on Windows, and an extracted app
    (EXTRACT_APP_URLS: ZAP) a launcher in a folder of its own, asked for by the
    app's name or by any of its launchers' (`zap.sh`, `zap.bat`).
    """
    app, ending = os.path.splitext(tool_name)
    suffixes: tuple[str, ...]
    if tool_name in BINARY_URLS:
        stems = [jmo_bin / tool_name, jmo_bin / tool_name / tool_name]
        suffixes = (".exe", ".cmd", ".bat") if _is_windows() else ("",)
    elif app in EXTRACT_APP_URLS and ending in _WINDOWS_LAUNCHERS + _POSIX_LAUNCHERS:
        stems = [jmo_bin / app / app]
        suffixes = _WINDOWS_LAUNCHERS if _is_windows() else _POSIX_LAUNCHERS
    else:
        return []
    return [Path(f"{stem}{suffix}") for stem in stems for suffix in suffixes]


def _jmo_bin() -> Path:
    """~/.jmo/bin by an absolute path, also when HOME is a relative one.

    A scan starts some tools in the scanned repository (hadolint, trivy), where
    a relative path names another file than here. The path is anchored at the
    working folder, and nothing else about it changes: `..` is kept, and no link
    is followed. `..` after a link is the parent of the folder the link leads to,
    so once it is removed, as `os.path.abspath` does, the path names another folder.
    """
    return (Path.home() / ".jmo" / "bin").absolute()


def _own_copy(tool_name: str) -> str | None:
    """JMo's own copy of a tool, the first of `own_copy_places` that can be run and
    whose path does not lead through /proc.

    On Linux and macOS a file this user may not execute is passed over here, so a
    broken one does not hide a working tool on PATH; `find_tool` still finds it
    when PATH holds none. Windows cannot be asked: `os.access` reads a file's
    attributes there, not its access rules, so a file that is there is taken
    (docs/KNOWN_LIMITATIONS.md). The checks are `os.path`'s, which answer False
    for a folder that cannot be searched: `Path.is_file` raises there on Python
    3.12 and 3.13, and PATH may still hold the tool.
    """
    for place in own_copy_places(tool_name, _jmo_bin()):
        can_be_run = os.path.isfile(place) and os.access(place, os.X_OK)
        if can_be_run and ordinary_path(place):
            return str(place)
    return None


def find_program(name: str) -> str | None:
    """Where the program with this name is: an absolute path, or None.

    A name is looked for in the ordinary absolute folders of PATH, in their order.
    Passed over are an empty or relative entry, the working folder, which
    `shutil.which` looks in first on Windows, and a program whose path leads through
    /proc, itself or by a symbolic link. The first answer of `shutil.which` is the right one unless it is
    one of those: then each folder is asked for by its own path.

    On Windows an entry of PATH can be in double quotes, and `shutil.which` finds
    nothing in such a folder. It is asked for by its own path when the name alone has
    no answer. So a program in a folder without quotes can be found before one in an
    earlier folder with them.

    A name with a folder in it is not looked for on PATH. It is found as
    `shutil.which` finds it, and counted from the working folder.
    """
    found = shutil.which(name)
    if os.path.dirname(name):
        return absolute(found) if found else None
    if found and PurePath(found).is_absolute() and ordinary_path(found):
        return found
    folders = searched_folders if found else quoted_folders
    for folder in folders(os.environ.get("PATH", "")):
        found = shutil.which(os.path.join(folder, name))
        if found and ordinary_path(found):
            return found
    return None


def find_tool(tool_name: str) -> str | None:
    """
    Find the executable JMo runs for a tool, or for another program by its name.

    The one lookup order, for scans and (through `ToolManager._find_binary`) for
    `jmo tools install`, `check` and `debug`:

    1. JMo's isolated virtual environment for the tool (checkov)
    2. JMo's own copy in ~/.jmo/bin, for a tool its installer puts there
    3. PATH
    4. beside the interpreter (`own_interpreter`), for a pip-installed tool
    5. ~/.jmo/bin for any name, and for a file there that cannot be run

    At each step a file whose path leads through /proc, itself or by a symbolic link,
    counts as not there, and the next place is asked. A name with a folder in it is the
    path that the caller gave, and is not judged where it is found by that path.

    A tool that runs on JMo's own Python (jmo-native, yara-x) is that Python, and is
    not found when it has no ordinary path.

    Args:
        tool_name: Name of the security tool to find (e.g., 'trivy', 'zap-baseline.py')

    Returns:
        Absolute path to the tool binary if found, None otherwise
    """
    found = _look_up(tool_name)
    return absolute(found) if found else None


def _look_up(tool_name: str) -> str | None:
    """The steps of `find_tool`, each with the path as that step gives it."""
    # `trivy.exe` is trivy, and `checkov.exe` checkov. Only for JMo's own tools:
    # any other name, a path among them, is looked for as it was given.
    stem = tool_name.removesuffix(".exe")
    if stem in BINARY_URLS or stem in ISOLATED_TOOLS:
        tool_name = stem

    # A tool that ships inside JMo runs on this interpreter, wherever it
    # lives: there is no executable of its own to look for.
    if tool_name in BUILTIN_TOOLS:
        return own_interpreter()

    # JMo-managed isolated venvs win over everything, PATH included (#1101).
    #
    # Delegate rather than reimplement. This function used to carry a narrower
    # private copy that looked only for `bin/{tool}` and `Scripts/{tool}.exe`.
    # checkov ships setuptools-style scripts, so its venv holds `checkov` and
    # `checkov.cmd` but no `checkov.exe`: the copy returned None while
    # `get_isolated_tool_path` -- which also tries `.cmd`, no-extension and
    # alternate name forms -- found it. So `jmo tools check` printed
    # "checkov OK 3.3.8" while the scanner resolved None and dropped checkov
    # from every scan. Measured: 0 IaC findings on a repo with 47 .tf files.
    #
    # And it has to come FIRST. `tool_manager._find_binary` checks the isolated
    # venv before PATH; this resolver checked it third, after `shutil.which`
    # and the interpreter's Scripts/, so with a stale user-site copy 1.161.0 on
    # PATH `tools check` said OK 1.172.0 (the venv) while the scanner ran
    # 1.161.0. Two resolvers for one question is the same defect as the four
    # private copies of `_can_encode_unicode` (see
    # tests/cross_platform/test_encoding_drift_guard.py). One implementation,
    # one order.
    isolated = get_isolated_tool_path(tool_name)
    if isolated is not None:
        return str(isolated)

    # Then the copy JMo installed itself, before whatever PATH holds (#1863).
    #
    # PATH came first, so with an older ShellCheck on it a forced install put
    # the pinned one in ~/.jmo/bin, asked the older one for its version and
    # failed, and a scan ran the older one and lost a finding (measured with
    # 0.9.0). A newer copy on PATH now loses to an older one of JMo's: when JMo
    # reads an older version from it, `jmo tools check` shows it as outdated and
    # `jmo tools update` replaces it.
    own = _own_copy(tool_name)
    if own is not None:
        return own

    # Then standard PATH
    path = find_program(tool_name)
    if path:
        return path

    # Then the interpreter's own script directory.
    #
    # `jmo tools install` runs pip against `sys.executable`, so a pip-backed tool
    # lands next to the running interpreter -- `.venv/Scripts/<tool>.exe` when
    # invoked as `.venv/Scripts/python.exe -m scripts.cli.jmo`. That directory is
    # only on PATH if the venv was *activated*, and `jmo` is routinely run by
    # absolute path (make targets, CI, scheduled tasks) where it is not.
    #
    # Measured: `jmo tools install bandit prowler` reported [OK], the executables
    # existed in `.venv/Scripts/`, and `jmo tools check` still said MISSING -- so
    # a tool JMo had just installed itself was invisible to its own scanner.
    #
    # Only for a pip-installed tool (#1288). For any other name this answered
    # whatever sat beside the interpreter: under a system Python in /usr/bin,
    # `find_tool("docker")` found /usr/bin/docker whatever PATH said.
    if tool_name in ISOLATED_TOOLS and (interpreter := own_interpreter()):
        scripts_dir = Path(interpreter).parent
        for candidate in (
            scripts_dir / tool_name,
            scripts_dir / f"{tool_name}.exe",
        ):
            if candidate.is_file() and ordinary_path(candidate):
                return str(candidate)

    # Then ~/.jmo/bin for the names `_own_copy` does not answer for, and for a
    # file of JMo's that cannot be run: found here, `jmo tools check` says why
    # the tool is not ready, where "not installed" would hide the file.
    jmo_bin = _jmo_bin()

    # ZAP baseline script is inside the extracted ZAP directory
    if tool_name == "zap-baseline.py":
        zap_baseline = jmo_bin / "zap" / "zap-baseline.py"
        if zap_baseline.exists() and ordinary_path(zap_baseline):
            return str(zap_baseline)

    # ZAP main launcher. The name is spelled "zap.sh" at every call site, but
    # that is the POSIX launcher's filename, not the tool's identity - Windows
    # needs zap.bat from the same directory.
    if tool_name in ("zap.sh", "zap.bat"):
        zap_launcher = _platform_launcher(jmo_bin / "zap", "zap")
        if zap_launcher is not None:
            return str(zap_launcher)

    # yara-x's engine is a Python wheel, JMo's yara extra, not a CLI:
    # the installed artifact is a compiled extension with no main() and no
    # console script. JMo drives it through scripts/core/yara_runner.py, so the
    # executable that runs yara-x *is* this interpreter - the same shape the
    # version probe uses (`[sys.executable, "-c", "import yara_x, ..."]`).
    #
    # This used to return the pseudo-path "python:yara", which broke the
    # contract three lines of docstring above ("Full path to the tool binary").
    # Being truthy, it passed pre-flight; landing at command[0], it raised
    # FileNotFoundError; and the scanner then matched the resulting "Tool not
    # found" string and, under --allow-missing-tools, wrote a stub and recorded
    # yara as having run clean. Measured: yara.json existed after a scan with
    # HOME and PATH stripped, where yara could not possibly have run.
    #
    # Falls through rather than returning None, so a genuine native yara binary
    # under ~/.jmo/bin is still found by the generic checks below.
    if tool_name == "yara-x" and importlib.util.find_spec("yara_x") is not None:
        return own_interpreter()

    # Generic check for tools in ~/.jmo/bin/{tool}/
    tool_in_subdir = jmo_bin / tool_name / tool_name
    if tool_in_subdir.exists() and ordinary_path(tool_in_subdir):
        return str(tool_in_subdir)

    # Direct binary in ~/.jmo/bin/
    direct_binary = jmo_bin / tool_name
    is_there = direct_binary.exists() and direct_binary.is_file()
    if is_there and ordinary_path(direct_binary):
        return str(direct_binary)

    # Windows: Check for .exe extension (tools like hadolint.exe, shellcheck.exe)
    if _is_windows():
        exe_binary = jmo_bin / f"{tool_name}.exe"
        is_there = exe_binary.exists() and exe_binary.is_file()
        if is_there and ordinary_path(exe_binary):
            return str(exe_binary)

    return None


def tool_exists(tool_name: str, warn: bool = True) -> bool:
    """
    Check if a security tool exists in PATH or JMo installation paths.

    Logs an error with installation hints if the tool is not found.
    Uses deduplication to avoid duplicate warnings (Fix 1.3 - Issue #3).

    Args:
        tool_name: Name of the security tool to check (e.g., 'trivy', 'checkov')
        warn: Whether to show warning if not found (default: True)

    Returns:
        True if tool is found, False otherwise
    """
    if find_tool(tool_name):
        return True

    # Tool not found - show warning with deduplication
    if warn:
        global _warned_tools
        if tool_name not in _warned_tools:
            _warned_tools.add(tool_name)
            logger = logging.getLogger(__name__)
            hint = TOOL_INSTALL_HINTS.get(tool_name, f"Install {tool_name}")
            logger.error(f"Tool '{tool_name}' not found. {hint}")

    return False
