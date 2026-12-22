"""
Tool Installer for JMo Security.

Handles cross-platform installation of security tools with progress
tracking, error handling, and retry logic.

Security: Uses centralized validation from scripts.core.validation for
version string and tool name validation to prevent URL/path injection.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import io
import json
import logging
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import zipfile
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import asdict, replace
from pathlib import Path, PurePosixPath
from typing import IO, Any

from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)

from scripts.cli.installers.models import InstallProgress, InstallResult
from scripts.cli.installers.pip_installer import pip_install_command, python_command
from scripts.cli.tool_commands import _is_link
from scripts.cli.tool_manager import ToolManager, needs_install
from scripts.cli.ui.progress import ParallelInstallProgress
from scripts.core.archive_security import (
    safe_tar_extract,
    safe_zip_extract,
)
from scripts.core.checksums import file_sha256, parse_sha256sums
from scripts.core.git_archive import object_ids
from scripts.core.install_config import (
    BINARY_URLS,
    CHECKSUM_URLS,
    DEPENDENCY_INSTALL_COMMANDS,
    DEPENDENCY_MANUAL_COMMANDS,
    DEPENDENCY_VERIFY_COMMANDS,
    DOWNLOAD_ATTEMPTS,
    DOWNLOAD_RETRY_DELAY_SECONDS,
    DOWNLOAD_TIMEOUT_SECONDS,
    EXTRACT_APP_URLS,
    INSTALL_PRIORITIES,
    ISOLATED_TOOLS,
    PINNED_SHA256,
    SPECIAL_INSTALL,
    UNCHECKSUMMED,
    YARA_RULES_BUNDLE,
    YARA_RULES_REVIEWED,
)
from scripts.core.paths import (
    get_isolated_tool_path,
    get_isolated_venv_path,
    get_yara_rules_dir,
    get_yara_rules_install_dir,
)
from scripts.core.secure_temp import remove_tree, secure_temp_dir
from scripts.core.tool_registry import (
    BUILTIN_TOOLS,
    DEPENDENCY_MISSING,
    DEPENDENCY_TOOLS,
    ToolInfo,
    ToolRegistry,
    detect_platform,
)
from scripts.core.tool_utils import find_tool, own_copy_places, tool_exists
from scripts.core.validation import (
    sanitize_subprocess_output,
    validate_tool_name,
    validate_version,
)
from scripts.core.yara_rules import filter_rules, pinned_rules_installed

logger = logging.getLogger(__name__)


def _is_package_manager_available(pkg_manager: str) -> bool:
    """Check if a package manager is available on this system.

    Args:
        pkg_manager: Package manager name (chocolatey, winget, apt, dnf, brew)

    Returns:
        True if the package manager is available and functional
    """
    check_commands = {
        "chocolatey": ["choco", "--version"],
        "winget": ["winget", "--version"],
        "apt": ["apt-get", "--version"],  # Use apt-get for scripts (apt is interactive)
        "dnf": ["dnf", "--version"],
        "brew": ["brew", "--version"],
    }

    if pkg_manager not in check_commands:
        return False

    try:
        result = subprocess.run(
            check_commands[pkg_manager],
            capture_output=True,
            timeout=10,
            shell=False,  # IMPORTANT: Never use shell=True
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return False


def install_dependency(
    dep_name: str,
    platform: str,
    console: Console | None = None,
) -> tuple[bool, str]:
    """
    Auto-install a runtime dependency (java, for zap).

    Tries each available package manager in order until one succeeds.
    On Windows, the PATH may not update immediately after install,
    so users may need to restart their terminal.

    Args:
        dep_name: Dependency name ("java")
        platform: Current platform ("windows", "linux", "macos")
        console: Optional Rich console for output (uses print if None)

    Returns:
        Tuple of (success: bool, message: str)
    """
    if dep_name not in DEPENDENCY_INSTALL_COMMANDS:
        return False, f"Unknown dependency: {dep_name}"

    platform_commands = DEPENDENCY_INSTALL_COMMANDS[dep_name].get(platform, {})

    if not platform_commands:
        return False, f"No install method for {dep_name} on {platform}"

    def _print(msg: str) -> None:
        if console:
            console.print(msg)
        else:
            print(msg)

    # Determine if running as root (for sudo handling)
    is_root = os.getuid() == 0 if hasattr(os, "getuid") else False
    sudo_available = tool_exists("sudo", warn=False)

    # Try each package manager in order of preference
    for pkg_manager, command in platform_commands.items():
        if not _is_package_manager_available(pkg_manager):
            continue

        # Handle sudo: strip if running as root or sudo not available
        actual_command = list(command)  # Copy to avoid mutation
        if actual_command and actual_command[0] == "sudo":
            if is_root or not sudo_available:
                actual_command = actual_command[1:]  # Strip "sudo"

        # For apt: run apt-get update first (package lists may be stale/missing)
        if pkg_manager == "apt":
            _print("[*] Updating package lists...")
            update_cmd = ["apt-get", "update"]
            if not is_root and sudo_available:
                update_cmd = ["sudo"] + update_cmd
            subprocess.run(update_cmd, capture_output=True, timeout=120)

        try:
            _print(f"[*] Installing {dep_name} via {pkg_manager}...")
            result = subprocess.run(
                actual_command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,  # 5 minute timeout for package install
                shell=False,  # IMPORTANT: Never use shell=True
            )

            if result.returncode == 0:
                # Verify installation succeeded
                verify_cmd = DEPENDENCY_VERIFY_COMMANDS.get(dep_name)
                if verify_cmd:
                    # On Windows, PATH may not update immediately after install
                    verify_result = subprocess.run(
                        verify_cmd,
                        capture_output=True,
                        timeout=10,
                        shell=False,
                    )
                    if verify_result.returncode == 0:
                        return True, f"Installed via {pkg_manager}"
                    else:
                        return (
                            True,
                            f"Installed via {pkg_manager} (restart terminal to use)",
                        )
                return True, f"Installed via {pkg_manager}"
            else:
                # Log error but try next package manager
                stderr_preview = (
                    result.stderr[:100] if result.stderr else "Unknown error"
                )
                _print(f"[dim]  {pkg_manager} failed: {stderr_preview}[/dim]")

        except subprocess.TimeoutExpired:
            _print(f"[yellow]  {pkg_manager} install timed out[/yellow]")
        except Exception as e:
            _print(f"[yellow]  {pkg_manager} error: {e}[/yellow]")

    return False, "No package manager available or all install attempts failed"


def get_manual_dependency_command(dep_name: str, platform: str) -> str:
    """Get manual installation command for a dependency.

    Used as fallback when auto-install fails, providing users with
    copy-paste commands for their platform.

    Args:
        dep_name: Dependency name ("java")
        platform: Current platform ("windows", "linux", "macos")

    Returns:
        Human-readable installation command string
    """
    return DEPENDENCY_MANUAL_COMMANDS.get(dep_name, {}).get(
        platform, f"Install {dep_name} manually"
    )


# Install methods that pin an exact version from versions.yaml. When one of
# these "succeeds" and the binary JMo then resolves still reports another
# version, the install did not change what the scanner runs, and saying [OK]
# beside the old number is the lie #1093 was filed on. Any other method (the
# ZAP archive, an existing install) keeps a mismatch as a warning.
PINNED_INSTALL_METHODS: frozenset[str] = frozenset({"pip", "isolated_venv", "binary"})


def _venv_reusable(venv_dir: Path) -> bool:
    """Whether an existing isolated venv can take another install: it has pip,
    and its pyvenv.cfg records the major.minor Python JMo runs on.

    CPython's venv writes `version = 3.13.5` to pyvenv.cfg and uv's writes
    `version_info = 3.15`. A venv with neither, no readable pyvenv.cfg, or no
    pip (an interrupted creation) cannot be shown to work, so it reads as not
    reusable.
    """
    pip = venv_dir / ("Scripts/pip.exe" if sys.platform == "win32" else "bin/pip")
    if not pip.exists():
        return False
    try:
        text = (venv_dir / "pyvenv.cfg").read_text(encoding="utf-8")
    except (OSError, ValueError):  # ValueError: a pyvenv.cfg that is not UTF-8
        return False
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() in ("version", "version_info"):
            return value.strip().split(".")[:2] == [
                str(sys.version_info.major),
                str(sys.version_info.minor),
            ]
    return False


def _join_warnings(*warnings: str | None) -> str | None:
    """Every warning there is, as the one that an InstallResult carries."""
    return "; ".join(w for w in warnings if w) or None


def _is_the_copy(used: Path, placed: Path) -> bool:
    """`used` is the program that was put at `placed`. The filesystem is asked, and
    not the text of the paths: `bin/x/..` is `bin`, and `bin/zap/../other` is not in
    `bin/zap`. ZAP is put there as a folder, and what a scan runs is the jar beside
    the launcher. So its folder is compared, and not the launcher, which can be a
    link in a folder with another jar. Not the copy when nothing can tell."""
    try:
        return os.path.samefile(used.parent if placed.is_dir() else used, placed)
    except OSError:
        return False


def _say_if_unused(
    result: InstallResult, placed: Path, used: str | None
) -> InstallResult:
    """Warn when JMo runs another copy, `used`, than the one it just placed. An
    isolated environment comes before ~/.jmo/bin, and PATH does when nothing in
    ~/.jmo/bin can be run (a filesystem mounted `noexec`). None is no copy."""
    if used is None:
        lost = f"JMo could not find the program it just installed, {placed}"
        result.warning = _join_warnings(result.warning, lost)
    elif not _is_the_copy(Path(used), placed):
        result.message += f", but JMo runs {used}"
        unused = f"JMo does not use the copy it installed, {placed}: it runs {used}"
        result.warning = _join_warnings(result.warning, unused)
    return result


class _EmptyMembers(zipfile.ZipFile):
    """A zip whose members are unpacked as empty files, to see where each one goes."""

    def open(self, *_args: Any, **_kwargs: Any) -> IO[bytes]:
        return io.BytesIO()


def _dlls_beside(program: Path, unpacked: Path, archive: Path) -> list[Path]:
    """The DLLs in the folder of a Windows program that was unpacked.

    One that is missed stays the earlier version's, beside the new program. So a
    folder that cannot be listed raises (`glob` gives nothing for one, on Python
    3.13 and later), and so does a set that is not the one a zip itself lists. No
    DLLs at all is such a set too, but only in a folder that the zip has the
    program in: in any other, nothing listed and nothing unpacked would be equal.
    """
    with os.scandir(program.parent) as beside:
        dlls = sorted(Path(e) for e in beside if Path(e).suffix.lower() == ".dll")
    if archive.suffix != ".zip":
        return dlls

    def inside(path: str | Path, folder: Path) -> PurePosixPath:
        # Windows does not tell `A.DLL` from `a.dll`, in a file's name or a folder's.
        return PurePosixPath(Path(os.path.relpath(path, folder)).as_posix().lower())

    # `extract` names the path it gave a member, which can differ from the member's
    # name: it leaves out `..`. It is the step of `extractall` that unpacked these.
    again = unpacked.with_name("again")
    with _EmptyMembers(archive) as packed:
        members = {inside(packed.extract(m, again), again) for m in packed.namelist()}
    at = inside(program, unpacked)
    if at not in members:
        raise OSError(
            f"{archive.name} lists no {program.name} in the folder where it was "
            "found, so JMo cannot tell which DLLs belong to it. Nothing was installed"
        )
    listed = {m.name for m in members if m.parent == at.parent and m.suffix == ".dll"}
    found = {dll.name.lower() for dll in dlls}
    if found != listed:
        raise OSError(
            f"{archive.name} lists {len(listed)} DLLs beside {program.name}, and "
            f"{len(found)} were unpacked. "
            f"Only in the archive: {', '.join(sorted(listed - found)) or 'none'}. "
            f"Only unpacked: {', '.join(sorted(found - listed)) or 'none'}. "
            "Nothing was installed"
        )
    return dlls


class ToolInstaller:
    """Cross-platform tool installation manager."""

    def __init__(
        self,
        registry: ToolRegistry | None = None,
        manager: ToolManager | None = None,
        install_dir: Path | None = None,
    ):
        """
        Initialize tool installer.

        Args:
            registry: ToolRegistry instance
            manager: ToolManager instance
            install_dir: Directory for local tool installations
        """
        self._registry = registry
        self._manager = manager
        self.platform = detect_platform()
        # Absolute, as `find_tool` names what is in it, and otherwise as it was
        # given: see `_jmo_bin` for what `os.path.abspath` would do to it.
        self.install_dir = (install_dir or Path.home() / ".jmo" / "bin").absolute()
        self._progress_callback: Callable[[str, int, int], None] | None = None

    @property
    def registry(self) -> ToolRegistry:
        if self._registry is None:
            self._registry = ToolRegistry()
        return self._registry

    @property
    def manager(self) -> ToolManager:
        if self._manager is None:
            self._manager = ToolManager(self.registry)
        return self._manager

    def set_progress_callback(self, callback: Callable[[str, int, int], None]) -> None:
        """Set callback for progress updates: (tool_name, current, total)."""
        self._progress_callback = callback

    def _safe_cleanup_tempdir(self, tmpdir: Path) -> None:
        """Safely clean up temp directory with retry for Windows file locking.

        On Windows, antivirus/indexer can hold file locks momentarily.
        This method retries cleanup with exponential backoff to handle
        transient WinError 32 (file in use) errors.

        Args:
            tmpdir: Path to temporary directory to clean up
        """
        if self.platform != "windows":
            # On non-Windows, let normal cleanup handle it
            return

        for attempt in range(3):
            try:
                if tmpdir.exists():
                    remove_tree(tmpdir)
                break
            except OSError as e:
                # WinError 32: The process cannot access the file
                if attempt < 2:
                    time.sleep(0.5 * (attempt + 1))
                    logger.debug(f"Retry {attempt + 1}/3 cleaning temp dir due to: {e}")
                else:
                    # Final attempt failed, log but don't raise
                    logger.debug(f"Could not fully clean temp dir: {e}")

    @contextmanager
    def _windows_safe_tempdir(self) -> Iterator[Path]:
        """Context manager for temp directories that handles Windows file locking.

        On Windows, temp directory cleanup can fail with WinError 32 when
        antivirus or file indexer holds locks on recently-accessed files.
        This wrapper catches cleanup exceptions and retries with backoff.

        Yields:
            Path to the temporary directory
        """
        temp = secure_temp_dir(prefix="jmo_install_")
        tmppath = temp.__enter__()
        try:
            yield tmppath
        finally:
            # Its own cleanup asks `exists()`, which can raise. It is told of no
            # error: the one in flight, if any, goes on from here by itself.
            self._clean_up(tmppath, lambda: temp.__exit__(None, None, None))

    def _clean_up(self, folder: Path, remove: Callable[[], object]) -> None:
        """Remove a folder of an install. An error is logged and goes no further:
        what the install did, or why it failed, is its result."""
        try:
            # With retry on Windows (WinError 32), before the plain removal.
            self._safe_cleanup_tempdir(folder)
            remove()
        except Exception as e:
            logger.warning(f"Could not remove {folder}: {type(e).__name__}: {e}")

    def _validate_installed_version(
        self, result: InstallResult, expected_version: str
    ) -> InstallResult:
        """
        Validate installed version matches expected and log warning if not.

        Args:
            result: The InstallResult to validate
            expected_version: Expected version from versions.yaml

        Returns:
            Updated InstallResult with version validation info
        """
        result.version_expected = expected_version

        if result.success and result.version_installed:
            # Normalize versions for comparison (strip leading 'v')
            installed = result.version_installed.lstrip("v")
            expected = expected_version.lstrip("v")

            if installed != expected:
                result.version_mismatch = True
                logger.warning(
                    f"Version mismatch for {result.tool_name}: "
                    f"it reports {result.version_installed}, "
                    f"expected {expected_version}"
                )
                if result.method in PINNED_INSTALL_METHODS:
                    # The version check decides the verdict, not the installer's
                    # exit code (#1093). `jmo tools update` printed
                    # `[OK] <tool> (v1.161.0)` two lines after this warning
                    # said expected=1.175.0, then "All 6 tool(s) updated
                    # successfully!" at exit 0.
                    result.success = False
                    if result.method == "binary":
                        # `_install_binary` asks before the download gets the
                        # tool's name, so what JMo runs is what it ran before.
                        result.message = (
                            f"version mismatch: the downloaded {result.tool_name} "
                            f"reports {result.version_installed}, versions.yaml "
                            f"pins {expected_version}. Nothing was installed."
                        )
                    else:
                        result.message = (
                            f"version mismatch after {result.method} install: JMo "
                            f"runs {result.tool_name} {result.version_installed}, "
                            f"versions.yaml pins {expected_version}"
                        )

        return result

    def install_tool(
        self,
        tool_name: str,
        method: str | None = None,
        force: bool = False,
    ) -> InstallResult:
        """
        Install a single tool.

        Args:
            tool_name: Name of the tool to install
            method: Force specific install method (pip, binary)
            force: Reinstall even if already installed

        Returns:
            InstallResult with success/failure details
        """
        import time

        start_time = time.time()

        # Security: Validate tool name format
        if not validate_tool_name(tool_name):
            return InstallResult(
                tool_name=tool_name,
                success=False,
                message=f"Invalid tool name format: '{tool_name}'",
                duration_seconds=time.time() - start_time,
            )

        # Ships inside JMo: nothing to download, even under `force`, and no
        # versions.yaml entry to read (it would fail `Unknown tool` below).
        if tool_name in BUILTIN_TOOLS:
            return InstallResult(
                tool_name=tool_name,
                success=True,
                method="builtin",
                message="Built into JMo, nothing to install",
            )

        # yara-x's engine is the yara extra of JMo (Phase 6, J2; #1577): nothing
        # to download and no versions.yaml row. What install provides is the
        # pinned rule bundle, so it is checked here, before "already installed".
        # Without the engine there is nothing for the rules to serve, and this
        # command cannot add a package to the environment JMo runs in.
        if tool_name == "yara-x":
            if importlib.util.find_spec("yara_x") is None:
                return InstallResult(
                    tool_name="yara-x",
                    success=False,
                    method="dependency",
                    message=DEPENDENCY_MISSING["yara-x"],
                )
            engine = InstallResult(
                tool_name="yara-x",
                success=True,
                method="dependency",
                message="engine installed (the yara extra)",
                version_installed=importlib.metadata.version(
                    DEPENDENCY_TOOLS["yara-x"]
                ),
            )
            if not force and pinned_rules_installed(
                get_yara_rules_dir(), YARA_RULES_BUNDLE["ref"]
            ):
                return replace(
                    engine,
                    method="existing",
                    message="Already installed (pinned rules)",
                )
            return self._post_install(tool_name, engine)

        # Check if already installed
        if not force:
            status = self.manager.check_tool(tool_name)
            if status.installed:
                return InstallResult(
                    tool_name=tool_name,
                    success=True,
                    method="existing",
                    message=f"Already installed (v{status.installed_version})",
                    version_installed=status.installed_version,
                )

        # Get tool info
        tool_info = self.registry.get_tool(tool_name)
        if not tool_info:
            return InstallResult(
                tool_name=tool_name,
                success=False,
                message=f"Unknown tool: {tool_name}",
            )

        # Warn about end-of-life tools
        EOL_TOOLS: dict[str, str] = {
            # Add tools here as they reach end-of-life, before full removal.
            # Format: "tool_name": "Deprecation message for users"
        }
        if tool_name in EOL_TOOLS:
            logger.warning(f"[deprecation] {tool_name}: {EOL_TOOLS[tool_name]}")

        # Check for special installation requirements
        if tool_name in SPECIAL_INSTALL:
            result = self._install_special(tool_name, tool_info, start_time)
            return self._post_install(
                tool_name, self._validate_installed_version(result, tool_info.version)
            )

        # Isolated tools go to their own venv from EVERY entry point (#1101).
        # The parallel installer splits these out before reaching `_install_pip`;
        # this method -- behind `jmo tools install <names>`, `jmo tools update`
        # and the scan-time auto-install -- did not, so a pip install of an
        # isolated tool ran against sys.executable and dragged cryptography
        # 50 -> 46 and, via an mcp==1.29.0 pin a scanner carried, mcp 2.0 -> 1.29
        # off uv.lock. Measured twice.
        if tool_name in ISOLATED_TOOLS:
            if tool_info.pypi_package:
                package_spec = f"{tool_info.pypi_package}=={tool_info.version}"
            else:
                pkg = ISOLATED_TOOLS[tool_name].get("package", tool_name)
                package_spec = pkg if isinstance(pkg, str) else tool_name
            result = self._isolated_pip_install(tool_name, package_spec)
            return self._post_install(
                tool_name, self._validate_installed_version(result, tool_info.version)
            )

        # Try installation methods in priority order
        methods = [method] if method else INSTALL_PRIORITIES.get(self.platform, [])
        attempted_methods = []
        last_error = ""
        warning: str | None = None

        for install_method in methods:
            logger.debug(f"Trying {install_method} for {tool_name}")
            result = self._try_install_method(
                tool_name, tool_info, install_method, start_time
            )
            if result.success:
                # Validate version after successful install
                return self._post_install(
                    tool_name,
                    self._validate_installed_version(result, tool_info.version),
                )
            elif result.version_mismatch:
                return result
            elif not result.not_applicable:
                # Method was attempted but failed
                attempted_methods.append(install_method)
                last_error = result.message
                warning = _join_warnings(warning, result.warning)
                logger.debug(
                    f"{install_method} failed for {tool_name}: {result.message}"
                )

        # All methods failed - provide helpful error message
        duration = time.time() - start_time
        if attempted_methods:
            error_msg = (
                f"Tried {', '.join(attempted_methods)}. Last error: {last_error}"
            )
        else:
            error_msg = (
                f"No installation methods available (tried: {', '.join(methods)})"
            )

        return InstallResult(
            tool_name=tool_name,
            success=False,
            message=error_msg,
            duration_seconds=duration,
            warning=warning,
        )

    def install_tools(
        self,
        tools: list[str],
        skip_installed: bool = True,
    ) -> InstallProgress:
        """
        Install a list of tools one at a time.

        The sequential counterpart of install_tools_parallel(), kept for
        `jmo tools install --sequential`, where one tool's output at a time is
        easier to debug.

        Args:
            tools: Tool names to install
            skip_installed: Skip tools that are already installed

        Returns:
            InstallProgress with results for all tools
        """
        progress = InstallProgress(total=len(tools))

        for i, tool_name in enumerate(tools):
            if self._progress_callback:
                self._progress_callback(tool_name, i + 1, len(tools))

            # Skip only a tool this command has nothing left to do for: yara-x's
            # engine can be installed while the rules JMo fetches are not (#1696).
            if skip_installed:
                status = self.manager.check_tool(tool_name)
                if not needs_install(status):
                    progress.skipped += 1
                    progress.completed += 1
                    progress.results.append(
                        InstallResult(
                            tool_name=tool_name,
                            success=True,
                            method="skipped",
                            message=f"Already installed (v{status.installed_version})",
                            version_installed=status.installed_version,
                        )
                    )
                    continue

            # Install
            result = self.install_tool(tool_name)
            progress.add_result(result)

        return progress

    def install_tools_parallel(
        self,
        tools: list[str],
        skip_installed: bool = False,
        max_workers: int = 4,
        show_progress: bool = True,
    ) -> InstallProgress:
        """
        Install a specific list of tools in parallel.

        Two stages:
        1. pip installs (isolated venvs first, then one batch for the rest)
        2. Parallel binary downloads

        Args:
            tools: List of specific tool names to install
            skip_installed: Skip already-installed tools (default: False)
            max_workers: Maximum concurrent installations (default: 4, max: 8)
            show_progress: Show Rich progress bars (default: True)

        Returns:
            InstallProgress with results for all tools
        """
        if not tools:
            return InstallProgress(total=0)

        # Cap max_workers at 8
        max_workers = min(max_workers, 8)

        # Pre-flight deduplication
        tools = list(dict.fromkeys(tools))

        # Categorize tools by installation method
        pip_tools: list[str] = []
        other_tools: list[str] = []
        skipped_results: list[InstallResult] = []

        for tool_name in tools:
            # Skip by the rule install_tools uses (#1696)
            if skip_installed:
                status = self.manager.check_tool(tool_name)
                if not needs_install(status) and not status.version_error:
                    skipped_results.append(
                        InstallResult(
                            tool_name=tool_name,
                            success=True,
                            method="skipped",
                            message=f"Already installed (v{status.installed_version})",
                            version_installed=status.installed_version,
                        )
                    )
                    continue

            # Categorize by install method. SPECIAL_INSTALL first: a special
            # tool is never batched through pip, whatever its registry entry says.
            if tool_name in SPECIAL_INSTALL:
                other_tools.append(tool_name)
            else:
                tool_info = self.registry.get_tool(tool_name)
                if tool_info and tool_info.pypi_package:
                    pip_tools.append(tool_name)
                else:
                    other_tools.append(tool_name)

        # Create progress tracker
        total_to_install = len(pip_tools) + len(other_tools)
        progress = ParallelInstallProgress(total=len(tools))

        # Add skipped results
        for result in skipped_results:
            progress.on_complete(result.tool_name, result)

        if total_to_install == 0:
            logger.info("No tools to install (all skipped or already installed)")
            return progress.to_install_progress()

        logger.info(
            f"Installing {total_to_install} tools: "
            f"{len(pip_tools)} pip, {len(other_tools)} binary"
        )

        # Handle keyboard interrupt gracefully
        original_handler = signal.getsignal(signal.SIGINT)

        def cancel_handler(_signum: int, _frame: object) -> None:
            progress.cancel()
            logger.info("Cancellation requested...")

        try:
            signal.signal(signal.SIGINT, cancel_handler)
        except ValueError:
            pass  # Not in main thread

        try:
            if show_progress:
                self._install_with_rich_progress(
                    pip_tools, other_tools, progress, max_workers
                )
            else:
                self._install_without_progress(
                    pip_tools, other_tools, progress, max_workers
                )
        except KeyboardInterrupt:
            logger.info("Installation cancelled")
        finally:
            try:
                signal.signal(signal.SIGINT, original_handler)
            except ValueError:
                pass

        return progress.to_install_progress()

    def _install_with_rich_progress(
        self,
        pip_tools: list[str],
        other_tools: list[str],
        progress: ParallelInstallProgress,
        max_workers: int,
    ) -> None:
        """Run parallel installation with Rich progress display."""
        console = Console()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as rich_progress:
            total_tools = len(pip_tools) + len(other_tools)
            main_task = rich_progress.add_task(
                f"[cyan]Installing {total_tools} tools...", total=total_tools
            )

            # Stage 0: Install isolated pip tools (tools with dependency conflicts)
            # These must be installed in separate venvs BEFORE batch pip install
            isolated_pip_tools = [t for t in pip_tools if t in ISOLATED_TOOLS]
            regular_pip_tools = [t for t in pip_tools if t not in ISOLATED_TOOLS]

            if isolated_pip_tools and not progress.is_cancelled():
                for tool_name in isolated_pip_tools:
                    if progress.is_cancelled():
                        break
                    iso_task = rich_progress.add_task(
                        f"[dim]isolated venv: {tool_name}...", total=None
                    )
                    progress.on_start(tool_name)

                    # Get package spec from registry
                    tool_info = self.registry.get_tool(tool_name)
                    if tool_info and tool_info.pypi_package:
                        package_spec = f"{tool_info.pypi_package}=={tool_info.version}"
                    else:
                        # Fallback to using tool name as package
                        pkg = ISOLATED_TOOLS[tool_name].get("package", tool_name)
                        package_spec = pkg if isinstance(pkg, str) else tool_name

                    result = self._isolated_pip_install(tool_name, package_spec)
                    progress.on_complete(tool_name, result)
                    rich_progress.advance(main_task)
                    status = "[green]✓[/]" if result.success else "[red]✗[/]"
                    console.print(f"  {status} {tool_name} (isolated venv)")
                    rich_progress.remove_task(iso_task)

            # Stage 1: Batch pip installs (regular tools only, isolated tools already handled)
            if regular_pip_tools and not progress.is_cancelled():
                pip_task = rich_progress.add_task(
                    f"[dim]pip batch ({len(regular_pip_tools)} packages)...", total=None
                )
                pip_results = self._batch_pip_install(regular_pip_tools, progress)
                for result in pip_results:
                    progress.on_complete(result.tool_name, result)
                    rich_progress.advance(main_task)
                    status = "[green]✓[/]" if result.success else "[red]✗[/]"
                    console.print(f"  {status} {result.tool_name} (pip)")
                rich_progress.remove_task(pip_task)

            # Stage 2: Parallel binary downloads
            if other_tools and not progress.is_cancelled():
                # Track active downloads
                active_tasks: dict[str, TaskID] = {}

                with ThreadPoolExecutor(max_workers=max_workers) as executor:
                    futures = {}
                    for tool_name in other_tools:
                        if progress.is_cancelled():
                            break
                        future = executor.submit(
                            self._install_tool_threadsafe, tool_name, progress
                        )
                        futures[future] = tool_name
                        # Add task for this tool
                        task_id = rich_progress.add_task(
                            f"[dim]  {tool_name}...", total=None
                        )
                        active_tasks[tool_name] = task_id

                    for future in as_completed(futures):
                        if progress.is_cancelled():
                            for f in futures:
                                f.cancel()
                            break

                        tool_name = futures[future]
                        try:
                            result = future.result(timeout=600)
                        except TimeoutError:
                            result = InstallResult(
                                tool_name=tool_name,
                                success=False,
                                message="Installation timed out after 10 minutes",
                            )
                        except Exception as e:
                            logger.error(f"Installation failed for {tool_name}: {e}")
                            result = InstallResult(
                                tool_name=tool_name,
                                success=False,
                                message=str(e),
                            )

                        progress.on_complete(tool_name, result)
                        rich_progress.advance(main_task)

                        # Remove task and print status
                        if tool_name in active_tasks:
                            rich_progress.remove_task(active_tasks[tool_name])
                        status = "[green]✓[/]" if result.success else "[red]✗[/]"
                        method = result.method or "binary"
                        console.print(f"  {status} {tool_name} ({method})")

    def _install_without_progress(
        self,
        pip_tools: list[str],
        other_tools: list[str],
        progress: ParallelInstallProgress,
        max_workers: int,
    ) -> None:
        """Run parallel installation without Rich progress (for non-TTY)."""
        # Stage 0: Install isolated pip tools (tools with dependency conflicts)
        isolated_pip_tools = [t for t in pip_tools if t in ISOLATED_TOOLS]
        regular_pip_tools = [t for t in pip_tools if t not in ISOLATED_TOOLS]

        if isolated_pip_tools and not progress.is_cancelled():
            logger.info(
                f"Installing {len(isolated_pip_tools)} tools in isolated venvs..."
            )
            for tool_name in isolated_pip_tools:
                if progress.is_cancelled():
                    break
                progress.on_start(tool_name)
                tool_info = self.registry.get_tool(tool_name)
                if tool_info and tool_info.pypi_package:
                    package_spec = f"{tool_info.pypi_package}=={tool_info.version}"
                else:
                    pkg = ISOLATED_TOOLS[tool_name].get("package", tool_name)
                    package_spec = pkg if isinstance(pkg, str) else tool_name
                result = self._isolated_pip_install(tool_name, package_spec)
                progress.on_complete(tool_name, result)

        # Stage 1: Batch pip installs (regular tools only)
        if regular_pip_tools and not progress.is_cancelled():
            logger.info(f"Installing {len(regular_pip_tools)} pip packages in batch...")
            pip_results = self._batch_pip_install(regular_pip_tools, progress)
            for result in pip_results:
                progress.on_complete(result.tool_name, result)

        # Stage 2: Parallel binary downloads
        if other_tools and not progress.is_cancelled():
            logger.info(
                f"Installing {len(other_tools)} tools in parallel "
                f"(max {max_workers} workers)..."
            )
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = {
                    executor.submit(self._install_tool_threadsafe, tool, progress): tool
                    for tool in other_tools
                }

                for future in as_completed(futures):
                    if progress.is_cancelled():
                        for f in futures:
                            f.cancel()
                        break

                    tool_name = futures[future]
                    try:
                        result = future.result(timeout=600)
                    except Exception as e:
                        result = InstallResult(
                            tool_name=tool_name,
                            success=False,
                            message=str(e),
                        )
                    progress.on_complete(tool_name, result)

    def _isolated_pip_install(
        self,
        tool_name: str,
        package_spec: str,
    ) -> InstallResult:
        """Install a tool in an isolated virtual environment.

        Used for the tools in ISOLATED_TOOLS, whose pinned dependencies must
        not reach JMo's own environment.

        The isolated venv is created at ~/.jmo/tools/venvs/<tool_name>/

        A venv runs on the Python that built it, so after JMo moves (say
        `uv tool install --python 3.12` over a 3.15 install) a kept venv made
        every later install, `--force` included, build the tool on the old
        Python again (#1695, measured 2026-11-25). A venv that is not
        reusable here is rebuilt, but kept aside until the rebuild works:
        when the old Python is the one the tool installs on (a 3.12 venv after
        JMo moved to 3.15), deleting it first would turn a working tool into
        a missing one. If the rebuild fails, the old venv is put back and
        installed into, as before.

        Args:
            tool_name: Name of the tool
            package_spec: Pip package specification (e.g., "checkov==3.3.30")

        Returns:
            InstallResult with success status and details
        """
        venv_dir = get_isolated_venv_path(tool_name)
        if not venv_dir.exists() or _venv_reusable(venv_dir):
            return self._isolated_pip_install_into(tool_name, package_spec)

        kept = venv_dir.with_name(f"{venv_dir.name}.not-reusable")
        try:
            if kept.exists():
                remove_tree(kept)
            venv_dir.rename(kept)
        except OSError as e:  # a file held open on Windows, say
            logger.warning(f"Could not move {venv_dir} aside to rebuild it: {e}")
            return self._isolated_pip_install_into(tool_name, package_spec)

        logger.info(f"Rebuilding {venv_dir} on {sys.executable}")
        rebuilt = self._isolated_pip_install_into(tool_name, package_spec)
        try:
            if rebuilt.success:
                remove_tree(kept)
                return rebuilt
            if venv_dir.exists():
                remove_tree(venv_dir)
            kept.rename(venv_dir)
        except OSError as e:
            logger.warning(f"Could not clean up after rebuilding {venv_dir}: {e}")
            return rebuilt
        logger.info(f"Rebuilding {venv_dir} failed; installing into the old venv")
        return self._isolated_pip_install_into(tool_name, package_spec)

    def _isolated_pip_install_into(
        self,
        tool_name: str,
        package_spec: str,
    ) -> InstallResult:
        """`_isolated_pip_install`'s steps, into the venv as it is on disk:
        created when absent, otherwise used as found."""
        venv_dir = get_isolated_venv_path(tool_name)
        start_time = time.time()

        try:
            # Step 1: Create venv if it doesn't exist
            if not venv_dir.exists():
                logger.info(f"Creating isolated venv for {tool_name} at {venv_dir}")
                venv_dir.parent.mkdir(parents=True, exist_ok=True)

                # Use --copies on Windows to create actual copies instead of symlinks
                # This ensures the venv's Python is truly isolated
                venv_cmd = python_command("-m", "venv", str(venv_dir))
                if sys.platform == "win32":
                    venv_cmd.append("--copies")

                result = subprocess.run(
                    venv_cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                )
                if result.returncode != 0:
                    return InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="isolated_venv",
                        message=f"Failed to create venv: {result.stderr[:200]}",
                        duration_seconds=time.time() - start_time,
                    )

            # Step 2: Get Python and pip paths in venv (platform-specific)
            if sys.platform == "win32":
                bin_dir = venv_dir / "Scripts"
                python_path = bin_dir / "python.exe"
                pip_path = bin_dir / "pip.exe"
            else:
                bin_dir = venv_dir / "bin"
                python_path = bin_dir / "python"
                pip_path = bin_dir / "pip"

            if not pip_path.exists():
                return InstallResult(
                    tool_name=tool_name,
                    success=False,
                    method="isolated_venv",
                    message=f"pip not found in venv at {pip_path}",
                    duration_seconds=time.time() - start_time,
                )

            # Step 3: Upgrade pip in venv (helps with dependency resolution)
            # Use explicit Python to ensure we're using venv's Python
            subprocess.run(
                python_command(
                    "-m",
                    "pip",
                    "install",
                    "--upgrade",
                    "pip",
                    interpreter=str(python_path),
                ),
                capture_output=True,
                timeout=120,
            )

            # Step 4: Install the package using venv's Python explicitly
            logger.info(f"Installing {package_spec} in isolated venv")
            result = subprocess.run(
                python_command(
                    "-m",
                    "pip",
                    "install",
                    "--quiet",
                    package_spec,
                    interpreter=str(python_path),
                ),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=600,
            )

            if result.returncode != 0:
                return InstallResult(
                    tool_name=tool_name,
                    success=False,
                    method="isolated_venv",
                    message=f"pip install failed: {result.stderr[:200]}",
                    duration_seconds=time.time() - start_time,
                )

            # Step 5: Verify installation by checking if executable exists
            # get_isolated_tool_path already handles alternate names
            tool_path = get_isolated_tool_path(tool_name)
            if tool_path and tool_path.exists():
                # Try to get version using console script with clean environment
                # Clean PATH ensures the script uses venv's Python
                version = None
                try:
                    # Create clean env with venv's bin dir first in PATH
                    clean_env = os.environ.copy()
                    clean_env["PATH"] = (
                        str(bin_dir) + os.pathsep + clean_env.get("PATH", "")
                    )
                    clean_env.pop("PYTHONPATH", None)
                    clean_env.pop("PYTHONHOME", None)

                    version_result = subprocess.run(
                        [str(tool_path), "--version"],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=30,
                        env=clean_env,
                    )
                    if version_result.returncode == 0:
                        output = version_result.stdout + version_result.stderr
                        import re

                        match = re.search(r"(\d+\.\d+\.\d+)", output)
                        if match:
                            version = match.group(1)
                except Exception:
                    pass  # Version detection is best-effort

                return InstallResult(
                    tool_name=tool_name,
                    success=True,
                    method="isolated_venv",
                    message=f"Installed in isolated venv at {venv_dir}",
                    version_installed=version,
                    duration_seconds=time.time() - start_time,
                )
            else:
                return InstallResult(
                    tool_name=tool_name,
                    success=False,
                    method="isolated_venv",
                    message=f"Package installed but {tool_name} executable not found",
                    duration_seconds=time.time() - start_time,
                )

        except subprocess.TimeoutExpired:
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="isolated_venv",
                message="Installation timed out (10 minutes)",
                duration_seconds=time.time() - start_time,
            )
        except Exception as e:
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="isolated_venv",
                message=str(e),
                duration_seconds=time.time() - start_time,
            )

    def _batch_pip_install(
        self,
        pip_tools: list[str],
        progress: ParallelInstallProgress,
    ) -> list[InstallResult]:
        """
        Install multiple pip packages in a single subprocess call.

        More efficient than individual pip install commands because:
        1. Single dependency resolution pass
        2. Shared network connections
        3. Reduced subprocess overhead

        Falls back to individual installs if batch fails.

        NOTE: Tools in ISOLATED_TOOLS are filtered out before this method is called
        and installed separately via _isolated_pip_install().
        """
        results: list[InstallResult] = []
        start_time = time.time()

        # Get package specs from tool registry
        packages: list[str] = []
        tool_to_package: dict[str, str] = {}

        for tool_name in pip_tools:
            tool_info = self.registry.get_tool(tool_name)
            if tool_info and tool_info.pypi_package:
                package_spec = f"{tool_info.pypi_package}=={tool_info.version}"
                packages.append(package_spec)
                tool_to_package[tool_name] = package_spec

        if not packages:
            return results

        # Signal start for all pip tools
        for tool_name in pip_tools:
            progress.on_start(tool_name)

        # Try batch install
        cmd = pip_install_command(packages)

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=600,
            )

            if result.returncode == 0:
                # All succeeded - verify each tool, then fetch what its package
                # does not carry (yara's rules), as every other path does.
                duration = time.time() - start_time
                for tool_name in pip_tools:
                    self.manager.invalidate_status_cache(tool_name)
                    status = self.manager.check_tool(tool_name)
                    installed = InstallResult(
                        tool_name=tool_name,
                        success=True,
                        method="pip_batch",
                        message=f"Installed via pip batch: {tool_to_package.get(tool_name, '')}",
                        version_installed=status.installed_version,
                        duration_seconds=duration / len(pip_tools),
                    )
                    results.append(self._post_install(tool_name, installed))
            else:
                # Batch failed - fall back to individual installs
                logger.warning(
                    f"Batch pip install failed, falling back to individual: "
                    f"{result.stderr[:200] if result.stderr else 'unknown error'}"
                )
                for tool_name in pip_tools:
                    if progress.is_cancelled():
                        results.append(
                            InstallResult(
                                tool_name=tool_name,
                                success=False,
                                method="pip",
                                message="Installation cancelled",
                            )
                        )
                    else:
                        individual_result = self.install_tool(tool_name)
                        results.append(individual_result)

        except subprocess.TimeoutExpired:
            logger.error("Batch pip install timed out after 10 minutes")
            # Fall back to individual installs
            for tool_name in pip_tools:
                if progress.is_cancelled():
                    results.append(
                        InstallResult(
                            tool_name=tool_name,
                            success=False,
                            method="pip",
                            message="Installation cancelled",
                        )
                    )
                else:
                    individual_result = self.install_tool(tool_name)
                    results.append(individual_result)

        except Exception as e:
            logger.error(f"Batch pip install error: {e}")
            for tool_name in pip_tools:
                results.append(
                    InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="pip",
                        message=str(e),
                    )
                )

        return results

    def _install_tool_threadsafe(
        self,
        tool_name: str,
        progress: ParallelInstallProgress,
    ) -> InstallResult:
        """
        Thread-safe wrapper around install_tool().

        Handles progress tracking and cancellation checking.
        """
        if progress.is_cancelled():
            return InstallResult(
                tool_name=tool_name,
                success=False,
                message="Installation cancelled",
            )

        progress.on_start(tool_name)

        try:
            result = self.install_tool(tool_name)
            return result
        except Exception as e:
            logger.error(f"Thread-safe install failed for {tool_name}: {e}")
            return InstallResult(
                tool_name=tool_name,
                success=False,
                message=str(e),
            )

    def _try_install_method(
        self,
        tool_name: str,
        tool_info: ToolInfo,
        method: str,
        start_time: float,
    ) -> InstallResult:
        """Try a specific installation method."""
        import time

        applies, said = False, f"Method {method} does not apply to {tool_name}"
        try:
            if method == "pip" and tool_info.pypi_package:
                return self._install_pip(tool_name, tool_info, start_time)
            elif method == "binary" and tool_name in BINARY_URLS:
                return self._install_binary(tool_name, tool_info, start_time)
        except Exception as e:
            logger.debug(f"Install method {method} failed for {tool_name}: {e}")
            applies, said = True, str(e) or type(e).__name__

        return InstallResult(
            tool_name=tool_name,
            success=False,
            method=method,
            message=said,
            duration_seconds=time.time() - start_time,
            not_applicable=not applies,
        )

    def _install_pip(
        self, tool_name: str, tool_info: ToolInfo, start_time: float
    ) -> InstallResult:
        """Install via pip."""
        import time

        package = tool_info.pypi_package
        if not package:
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="pip",
                message="No PyPI package defined",
            )

        # Security: Validate version string before command construction
        if not validate_version(tool_info.version, tool_name):
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="pip",
                message=f"Invalid version format: '{tool_info.version}'",
                duration_seconds=time.time() - start_time,
            )

        try:
            # Pin to specific version from versions.yaml for reproducibility
            pinned_package = f"{package}=={tool_info.version}"
            cmd = pip_install_command([pinned_package])
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,
            )

            if result.returncode == 0:
                # Verify installation, past the "not installed" memoised before it
                self.manager.invalidate_status_cache(tool_name)
                status = self.manager.check_tool(tool_name)
                return InstallResult(
                    tool_name=tool_name,
                    success=True,
                    method="pip",
                    message=f"Installed via pip: {pinned_package}",
                    version_installed=status.installed_version,
                    duration_seconds=time.time() - start_time,
                )
            else:
                return InstallResult(
                    tool_name=tool_name,
                    success=False,
                    method="pip",
                    message=f"pip install failed: {sanitize_subprocess_output(result.stderr, max_length=200)}",
                    duration_seconds=time.time() - start_time,
                )
        except subprocess.TimeoutExpired:
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="pip",
                message="Installation timed out",
                duration_seconds=time.time() - start_time,
            )
        except Exception as e:
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="pip",
                message=str(e),
                duration_seconds=time.time() - start_time,
            )

    def _install_binary(
        self, tool_name: str, tool_info: ToolInfo, start_time: float
    ) -> InstallResult:
        """Install by downloading binary release."""
        import platform
        import time

        # Security: Validate version string before URL construction
        if not validate_version(tool_info.version, tool_name):
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="binary",
                message=f"Invalid version format: '{tool_info.version}'",
                duration_seconds=time.time() - start_time,
            )

        if tool_name not in BINARY_URLS:
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="binary",
                message="No binary download URL defined",
            )

        # Ensure install directory exists
        self.install_dir.mkdir(parents=True, exist_ok=True)

        # Determine OS and arch for URL
        os_name = self._get_os_name()
        arch = self._get_arch()

        url_config = BINARY_URLS[tool_name]

        # Handle platform-specific URLs (dict) vs universal URLs (str)
        if isinstance(url_config, dict):
            url_template = url_config.get(self.platform)
            if not url_template:
                url_template = url_config.get("default")
            if not url_template:
                return InstallResult(
                    tool_name=tool_name,
                    success=False,
                    method="binary",
                    message=f"No {self.platform} binary URL defined for {tool_name}",
                    duration_seconds=time.time() - start_time,
                )
        else:
            url_template = url_config

        # Compute all architecture variants for URL formatting
        # Different tools use different naming conventions:
        #
        # | Placeholder   | x86_64 value                    | arm64 value                     |
        # |---------------|--------------------------------|--------------------------------|
        # | {arch}        | "x86_64"                        | "arm64"                         |
        # | {arch_amd}    | "amd64"                         | "arm64"                         |
        # | {arch_aarch}  | "x86_64"                        | "aarch64"                       |
        # | {trivy_arch}  | "64bit"                         | "ARM64"                         |
        # | {arch_x64}    | "x64"                           | "arm64"                         |
        # | {arch_x86}    | "x86"                           | machine name (aarch64, arm64)   |

        # Go-style architecture (most common): x86_64 -> amd64
        arch_amd = "amd64" if arch == "x86_64" else "arm64" if arch == "arm64" else arch

        # GNU/Linux style: arm64 -> aarch64
        arch_aarch = (
            "x86_64" if arch == "x86_64" else "aarch64" if arch == "arm64" else arch
        )

        # Trivy's unique format: x86_64 -> "64bit", arm64 -> "ARM64"
        trivy_arch = (
            "64bit" if arch == "x86_64" else "ARM64" if arch == "arm64" else arch
        )

        # gitleaks: x86_64 -> "x64", arm64 -> "arm64"
        arch_x64 = "x64" if arch == "x86_64" else arch

        # opengrep: x86_64 -> "x86", otherwise the platform's own machine name.
        # `arch` has folded aarch64 into arm64, but opengrep's Linux assets say
        # aarch64 and its macOS assets arm64, so the raw name is read again.
        arch_x86 = "x86" if arch == "x86_64" else platform.machine().lower()

        url = url_template.format(
            version=tool_info.version,
            os=os_name,
            arch=arch,
            os_lower=os_name.lower(),
            arch_lower=arch_amd,  # deprecated alias for arch_amd
            arch_amd=arch_amd,
            arch_aarch=arch_aarch,
            trivy_arch=trivy_arch,
            arch_x64=arch_x64,
            arch_x86=arch_x86,
        )

        # Log URL for debugging (helps users report issues with specific asset names)
        logger.debug(f"Downloading {tool_name} from: {url}")

        warning: str | None = None
        try:
            dest = self._destination(tool_name)

            # Download to temp file (preserve extension for archive detection)
            # Use Windows-safe temp directory handler to avoid WinError 32
            with self._windows_safe_tempdir() as tmppath:
                # Extract filename from URL to preserve extension (.tar.gz, .zip, etc.)
                url_filename = url.split("/")[-1].split("?")[0]  # Remove query params
                download_file = tmppath / url_filename

                result = self._download(url, download_file)
                if result is None:
                    return InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="binary",
                        message="No download tool available (curl/wget). Install curl or wget.",
                    )

                if result.returncode != 0:
                    # Provide actionable error message
                    # Sanitize stderr to prevent leaking paths/credentials in logs
                    stderr_raw = (
                        result.stderr.strip() if result.stderr else "Unknown error"
                    )
                    stderr = sanitize_subprocess_output(stderr_raw, max_length=200)
                    if "404" in stderr or "Not Found" in stderr.lower():
                        error_msg = (
                            f"Asset not found at {url}. "
                            f"This may be a version mismatch - check if v{tool_info.version} exists."
                        )
                    elif "403" in stderr or "Forbidden" in stderr:
                        error_msg = f"Access denied. URL: {url}"
                    elif "curl: (22)" in stderr:
                        # curl -f returns exit 22 on HTTP errors
                        error_msg = (
                            f"HTTP error downloading {url}. "
                            f"Check that the release exists at https://github.com/"
                        )
                    else:
                        error_msg = f"Download failed: {stderr}"

                    return InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="binary",
                        message=error_msg,
                        duration_seconds=time.time() - start_time,
                    )

                # Checked before anything is extracted or installed (#1374): a
                # mismatch leaves the binary already installed alone.
                failure, warning = self._verify_release_asset(
                    tool_name, tool_info.version, download_file
                )
                if failure:
                    return InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="binary",
                        message=f"{failure}. Nothing was installed.",
                        duration_seconds=time.time() - start_time,
                    )

                # Extract if archive (download_file already has correct
                # extension), into a directory of its own: the search takes
                # the first file whose name holds the tool's, and the download's
                # directory also holds `<asset>.checksums`, which CI's runner
                # listed first and installed as the binary.
                extract_dir = tmppath / "extracted"
                extract_dir.mkdir()
                binary_path = self._extract_and_find_binary(
                    download_file, tool_name, extract_dir
                )

                if not binary_path:
                    return InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="binary",
                        message="Could not find binary in downloaded archive",
                        duration_seconds=time.time() - start_time,
                        warning=warning,
                    )

                # A Windows build that loads DLLs ships them beside its exe
                # (opengrep 2.0.0's zip: six, four of them imported by the exe
                # itself). Windows looks for them in the exe's own directory, so
                # they go where the exe goes.
                dlls: list[Path] = []
                if self.platform == "windows" and binary_path.is_relative_to(
                    extract_dir
                ):
                    dlls = _dlls_beside(binary_path, extract_dir, download_file)

                # Finished and asked for its version in a folder beside `dest`,
                # before it gets the name. JMo prefers this folder to PATH, so
                # a copy whose version is refused must never be found in it.
                with self._staging(dest) as folder:
                    program = folder / dest.name
                    shutil.copy2(binary_path, program)
                    program.chmod(0o755)  # No-op on Windows, but harmless
                    staged = [
                        Path(shutil.copy2(dll, folder / dll.name)) for dll in dlls
                    ]
                    version, _ = self.manager._get_tool_version(tool_name, str(program))
                    installed = self._validate_installed_version(
                        InstallResult(
                            tool_name=tool_name,
                            success=True,
                            method="binary",
                            message=f"Installed binary to {dest}",
                            version_installed=version,
                            duration_seconds=time.time() - start_time,
                            warning=warning,
                        ),
                        tool_info.version,
                    )
                    if not installed.success:
                        return installed
                    self._put_in_place(program, staged, dest)

                # In place: nothing from here on makes it a failed install.
                return self._ask_which_runs(installed, dest)

        except subprocess.TimeoutExpired:
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="binary",
                message="Download timed out",
                duration_seconds=time.time() - start_time,
                warning=warning,
            )
        except Exception as e:
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="binary",
                message=str(e),
                duration_seconds=time.time() - start_time,
                warning=warning,
            )

    def _destination(self, tool_name: str) -> Path:
        """Where a release binary goes: the place `find_tool` reads it from.

        That is `<tool>`, and `<tool>.exe` on Windows. Keyed on the destination
        platform, NOT on how upstream packaged the download: trufflehog, a
        .tar.gz on Windows, was installed with no .exe and silently never
        scanned (measured).

        A real folder of that name takes the program inside it, when `find_tool`
        looks there (`<tool>/<tool>`). A symbolic link to a folder is not
        followed: on Linux and macOS the program replaces the link itself, and
        the folder is not touched. Anything else raises, before a download: on
        Windows every folder, junction or link to one, which nothing can replace.
        """
        windows = self.platform == "windows"
        dest = self.install_dir / (f"{tool_name}.exe" if windows else tool_name)
        if not (dest.is_dir() or dest.is_junction()):
            return dest
        if not windows and dest.is_symlink():
            return dest
        inside = dest / dest.name
        places = own_copy_places(tool_name, self.install_dir)
        if not _is_link(dest) and inside in places:
            if inside.is_symlink() or not inside.is_dir():
                return inside
            dest = inside
        raise FileExistsError(
            f"{dest} is a folder, or a link to one, and JMo looks for the program "
            f"{tool_name} there. Move it away and install again. Nothing was "
            "installed"
        )

    @contextmanager
    def _staging(self, dest: Path) -> Iterator[Path]:
        """A folder beside `dest`, so that `os.replace` can move a file out of it
        to its name. Removed at the end."""
        folder = dest.with_name(f".jmo_install_{secrets.token_hex(4)}")
        # Not `mkdtemp`: Windows reads its mode, 0o700, as "this user alone", and
        # a file made in such a folder keeps that when it moves out of it.
        folder.mkdir(mode=0o755)
        try:
            yield folder
        finally:
            self._clean_up(folder, lambda: folder.exists() and remove_tree(folder))

    def _put_in_place(self, program: Path, dlls: list[Path], dest: Path) -> None:
        """Give a finished program the name `dest`, and its DLLs theirs beside it.

        `os.replace` changes a name in one step. An install that is killed leaves
        the old program or the new one there, never half of one, and a symbolic
        link is itself replaced: the file it leads to is not JMo's to change.

        Several names cannot change in one step. The DLLs of a Windows program
        (today opengrep's) go first and it goes last: a failed install then never
        leaves the new program, which reports the pinned version, beside old
        DLLs. JMo first asks whether the earlier program can be written to.

        Nothing is put back. A failure after the first DLL leaves new DLLs beside
        the earlier program, which may then not start, and the error names them.
        An install that is killed between two files, or two installs at the same
        time, can leave such a mix with no message (docs/KNOWN_LIMITATIONS.md).
        """
        if dlls:
            try:
                self._patiently(lambda: dest.open("r+b").close())
            except FileNotFoundError:
                pass  # a first install
            except OSError as e:
                raise OSError(
                    f"{dest} is in use or cannot be written ({e}). Nothing was changed"
                ) from e
        new: list[str] = []  # each file whose step is done
        running = ""  # the file whose step has begun
        try:
            for file in [*dlls, program]:
                running = file.name
                self._patiently(os.replace, file, dest.with_name(running))
                new.append(running)
        except BaseException as e:
            # Ctrl-C can arrive when a step is done and not counted yet.
            stopped = not isinstance(e, Exception)
            begun = running if stopped and running not in new else ""
            if not dlls or dest.name in new or not (new or begun):
                raise  # no two files are of different versions
            said = [f"{str(e) or type(e).__name__}. The install "]
            said[0] += "was stopped." if stopped else "failed."
            if new:
                said.append(f"Already the new ones in {dest.parent}: {', '.join(new)}.")
            if begun:
                said.append(f"{begun} may be new{' as well' if new else ''}.")
            if begun != dest.name:
                said.append(
                    f"{dest.name} was not replaced, and an earlier one, if it is "
                    "there, may not start with new DLLs beside it."
                )
            said.append(
                f"What to do: close whatever runs {dest.name}, then run "
                f"`jmo tools install {dest.stem} --force`"
            )
            problem = " ".join(said)
            # Logged too: a parallel install that was cancelled drops its results.
            logger.error(problem)
            if stopped:
                raise
            raise OSError(problem) from e

    def _ask_which_runs(self, installed: InstallResult, dest: Path) -> InstallResult:
        """Say when JMo will run another copy than the one now at `dest`, or that
        it could not tell: `find_tool` can raise, for a folder it may not read."""
        try:
            # The manager memoised "not installed" before this.
            self.manager.invalidate_status_cache(installed.tool_name)
            return _say_if_unused(installed, dest, find_tool(installed.tool_name))
        except Exception as e:
            unknown = f"JMo could not tell which copy of {dest.stem} it will run: "
            unknown += str(e) or type(e).__name__
            installed.warning = _join_warnings(installed.warning, unknown)
            return installed

    def _patiently(self, step: Callable[..., None], *paths: Path) -> None:
        """A step on a file, tried again on Windows, where antivirus can hold a
        program that has just run (see `_safe_cleanup_tempdir`)."""
        for wait in (0.5, 1.0) if self.platform == "windows" else ():
            try:
                return step(*paths)
            except PermissionError:
                time.sleep(wait)
        return step(*paths)

    def _install_special(
        self, tool_name: str, tool_info: ToolInfo, start_time: float
    ) -> InstallResult:
        """Handle special installation cases."""
        import time

        special_type = SPECIAL_INSTALL.get(tool_name)

        if special_type == "extract_app":
            return self._install_extract_app(tool_name, tool_info, start_time)

        return InstallResult(
            tool_name=tool_name,
            success=False,
            method="special",
            message=f"Unknown special install type: {special_type}",
            duration_seconds=time.time() - start_time,
        )

    def _post_install(self, tool_name: str, result: InstallResult) -> InstallResult:
        """Fetch companion data a tool needs but its package does not carry.

        yara-x's wheel is the engine and no detection content
        whatsoever, so an engine-only install matches nothing and produces
        exactly the output of a clean repository. osv-scanner's binary
        carries no vulnerability data either: Phase 4 decision 6 keeps OSV's
        offline databases (~280 MB across eleven ecosystems) out of every
        install artifact and fills them here instead, once osv-scanner itself
        is on disk.
        """
        if tool_name == "yara-x" and result.success:
            return self._install_yara_rules(result)
        if tool_name == "osv-scanner" and result.success:
            return self._install_osv_databases(result)
        return result

    def _install_osv_databases(self, result: InstallResult) -> InstallResult:
        """Fill osv-scanner's offline vulnerability database cache (Task O2).

        Unlike `_install_yara_rules`, a fetch failure here does not flip
        `result.success`: osv-scanner just installed is not useless without
        every one of the eleven ecosystems -- it still runs against whichever
        ecosystem a target's lockfile needs, from a database this fetch just
        populated or one already cached from an earlier run. A failure is
        still LOUD, three ways: named ecosystem and reason on the logger, in
        the result's `.message` (for anything that reads it directly), and in
        `.warning` -- what `print_install_progress` actually renders under
        the [OK] row (fix round 1, review Important #1: a note that only
        ever reached `.message` was invisible there, since that branch is
        read only on failure). A still-missing ecosystem also shows up
        concretely later: `jmo tools check` reports it, and a scan's row
        reads `failed:offline database missing` naming it.
        """
        from scripts.core import osv_database

        fetch_results = osv_database.fetch_all()
        failed = [r for r in fetch_results if not r.success]
        if not failed:
            return result

        detail = "; ".join(f"{r.ecosystem}: {r.message}" for r in failed)
        logger.error(
            f"osv-scanner: {len(failed)}/{len(fetch_results)} offline "
            f"database(s) failed to fetch: {detail}"
        )
        warning = (
            f"{len(failed)}/{len(fetch_results)} offline database(s) failed "
            f"to fetch: {detail} -- re-run `jmo tools update` to retry"
        )
        note = f" (osv-scanner installed; {warning})"
        return replace(
            result,
            message=result.message + note,
            warning=_join_warnings(result.warning, warning),
        )

    def _install_yara_rules(self, result: InstallResult) -> InstallResult:
        """Install the pinned rule bundle into ~/.jmo/yara-rules/.

        Reports failure when the rules do not land, even though the engine
        installed. "yara-x is installed" has to mean "yara-x can detect something";
        an engine with no rules scans every file, matches nothing, and returns a
        clean result indistinguishable from a genuinely clean tree. That is the
        precise failure mode this whole change exists to remove, so it must not
        be reintroduced at the install layer.
        """
        # Not get_yara_rules_dir(): in the image that reads the image's tree.
        rules_dir = get_yara_rules_install_dir()
        url = YARA_RULES_BUNDLE["url"]

        def failed(message: str) -> InstallResult:
            return InstallResult(
                tool_name="yara-x",
                success=False,
                method=result.method,
                message=(
                    f"engine installed, but its rules did not: {message}. "
                    f"yara-x cannot detect anything without them. Retry, or point "
                    f"per_tool.yara-x.rules_path in jmo.yml at your own rule set."
                ),
                version_installed=result.version_installed,
                duration_seconds=result.duration_seconds,
            )

        try:
            with self._windows_safe_tempdir() as tmppath:
                archive = tmppath / "yara-rules.tar.gz"
                proc = self._download(url, archive)
                if proc is None:
                    return failed("no download tool available (curl/wget)")
                if proc.returncode != 0:
                    return failed(
                        f"download failed: "
                        f"{sanitize_subprocess_output(proc.stderr, max_length=200)}"
                    )

                # Checked before extraction: the pin is the commit and what it
                # holds, read from the archive's members, not its bytes (#1573).
                subdir = YARA_RULES_BUNDLE["subdir"]
                found = object_ids(archive, [subdir, "LICENSE"])
                for path, key in ((subdir, "tree"), ("LICENSE", "license_blob")):
                    if found.get(path) != YARA_RULES_BUNDLE[key]:
                        return failed(
                            f"the archive's {path} is "
                            f"{found.get(path, 'missing')}, not the pinned "
                            f"{YARA_RULES_BUNDLE[key]} of commit "
                            f"{YARA_RULES_BUNDLE['ref']}"
                        )

                extract_dir = tmppath / "extracted"
                extract_dir.mkdir()
                with tarfile.open(archive, "r:gz") as tar:
                    safe_tar_extract(tar, extract_dir)

                # GitHub archives nest everything under <repo>-<sha>/; the rules
                # live in a known subdirectory of that. Promoting it keeps the
                # namespace category-relative (`ransomware/Foo`) instead of
                # carrying the SHA into every finding's tags.
                roots = [p for p in extract_dir.iterdir() if p.is_dir()]
                if len(roots) != 1:
                    return failed(f"unexpected archive layout ({len(roots)} roots)")
                src = roots[0] / YARA_RULES_BUNDLE["subdir"]
                if not src.is_dir():
                    return failed(
                        f"'{YARA_RULES_BUNDLE['subdir']}' missing from archive"
                    )

                # Only what JMo may redistribute (Phase 6 decision 6), decided
                # here in the temporary tree: a bundle the filter refuses
                # (UnreviewedRuleFile is a ValueError) leaves the installed
                # rules as they were.
                kept = filter_rules(src, YARA_RULES_REVIEWED)
                if kept.kept_rules == 0:
                    return failed("bundle contained no rule JMo may ship")
                manifest: dict[str, object] = {
                    key: YARA_RULES_BUNDLE[key]
                    for key in ("repo", "ref", "tree", "license")
                }
                manifest |= {
                    "kept_files": kept.kept_files,
                    "kept_rules": kept.kept_rules,
                    "dropped": [asdict(d) for d in kept.dropped],
                }
                (src / "manifest.json").write_bytes(
                    json.dumps(manifest, indent=2).encode("utf-8")
                )

                # The licence has to travel with the rules: DRL binds whoever
                # shares them to keep it, and taking only the rules subtree
                # leaves it behind.
                for name in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
                    licence = roots[0] / name
                    if licence.is_file():
                        shutil.copy2(str(licence), str(src / name))
                        break

                if rules_dir.exists():
                    shutil.rmtree(rules_dir)
                rules_dir.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(src), str(rules_dir))
        except (
            OSError,
            tarfile.TarError,
            ValueError,
            subprocess.SubprocessError,
        ) as exc:
            return failed(f"{type(exc).__name__}: {exc}")

        return InstallResult(
            tool_name="yara-x",
            success=True,
            method=result.method,
            message=(
                f"{result.message} + {kept.kept_rules} rules in {kept.kept_files} "
                f"files ({YARA_RULES_BUNDLE['license']})"
            ),
            version_installed=result.version_installed,
            duration_seconds=result.duration_seconds,
        )

    def _install_extract_app(
        self, tool_name: str, tool_info: ToolInfo, start_time: float
    ) -> InstallResult:
        """Install app that extracts to a directory (e.g., ZAP).

        Downloads archive, extracts to {install_dir}/{tool_name}/ (by default
        ~/.jmo/bin/{tool_name}/, where find_tool looks), and verifies.
        Supports platform-specific URLs (a dict keyed by platform).
        Security: Uses safe_tar_extract/safe_zip_extract to prevent path traversal.
        """
        import time

        # Security: Validate version string before URL construction
        if not validate_version(tool_info.version, tool_name):
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="extract_app",
                message=f"Invalid version format: '{tool_info.version}'",
                duration_seconds=time.time() - start_time,
            )

        if tool_name not in EXTRACT_APP_URLS:
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="extract_app",
                message=f"No extract app URL defined for {tool_name}",
                duration_seconds=time.time() - start_time,
            )

        url_config = EXTRACT_APP_URLS[tool_name]

        # Handle platform-specific URLs (dict) vs universal URLs (str)
        if isinstance(url_config, dict):
            # Get URL for current platform
            url_template = url_config.get(self.platform)
            if not url_template:
                # Try "default" fallback
                url_template = url_config.get("default")
            if not url_template:
                return InstallResult(
                    tool_name=tool_name,
                    success=False,
                    method="extract_app",
                    message=f"No {self.platform} URL defined for {tool_name}",
                    duration_seconds=time.time() - start_time,
                )
        else:
            url_template = url_config

        url = url_template.format(version=tool_info.version)
        app_dir = self.install_dir / tool_name

        logger.debug(f"Downloading {tool_name} from: {url}")

        warning: str | None = None
        try:
            # Use Windows-safe temp directory handler to avoid WinError 32
            with self._windows_safe_tempdir() as tmppath:
                url_filename = url.split("/")[-1]
                download_file = tmppath / url_filename

                # Download, with a larger timeout for a bigger app
                result = self._download(url, download_file, timeout=600)
                if result is None:
                    return InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="extract_app",
                        message="No download tool available (curl/wget)",
                        duration_seconds=time.time() - start_time,
                    )

                if result.returncode != 0:
                    return InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="extract_app",
                        message=f"Download failed: {sanitize_subprocess_output(result.stderr, max_length=200)}",
                        duration_seconds=time.time() - start_time,
                    )

                failure, warning = self._verify_release_asset(
                    tool_name, tool_info.version, download_file
                )
                if failure:
                    return InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="extract_app",
                        message=f"{failure}. Nothing was installed.",
                        duration_seconds=time.time() - start_time,
                    )

                # Remove old installation if exists
                if app_dir.exists():
                    shutil.rmtree(app_dir)

                # Extract
                extract_dir = tmppath / "extracted"
                extract_dir.mkdir()

                if str(download_file).endswith(".tar.gz"):
                    with tarfile.open(download_file, "r:gz") as tar:
                        safe_tar_extract(tar, extract_dir)
                elif str(download_file).endswith(".zip"):
                    with zipfile.ZipFile(download_file, "r") as zip_ref:
                        safe_zip_extract(zip_ref, extract_dir)
                else:
                    return InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="extract_app",
                        message=f"Unknown archive format: {download_file}",
                        duration_seconds=time.time() - start_time,
                    )

                # Find the extracted directory (usually ZAP_X.Y.Z/)
                extracted_dirs = list(extract_dir.iterdir())
                if len(extracted_dirs) == 1 and extracted_dirs[0].is_dir():
                    # Single directory extracted - move its contents
                    src_dir = extracted_dirs[0]
                else:
                    src_dir = extract_dir

                # Move to install location
                shutil.move(str(src_dir), str(app_dir))

                # Make shell scripts and binaries executable
                # (ZIP extraction doesn't preserve Unix permissions)
                for script in app_dir.rglob("*.sh"):
                    script.chmod(0o755)
                for script in app_dir.rglob("*.py"):
                    if script.is_file():
                        script.chmod(0o755)
                # Also make bin/ directory contents executable
                bin_dir = app_dir / "bin"
                if bin_dir.exists():
                    for exe in bin_dir.iterdir():
                        if exe.is_file():
                            exe.chmod(0o755)

                # Verify installation. The manager memoised "not installed"
                # when the install began; ask again now the files exist.
                self.manager.invalidate_status_cache(tool_name)
                status = self.manager.check_tool(tool_name)
                if status.installed:
                    installed = InstallResult(
                        tool_name=tool_name,
                        success=True,
                        method="extract_app",
                        message=f"Installed to {app_dir}",
                        version_installed=status.installed_version,
                        duration_seconds=time.time() - start_time,
                        warning=warning,
                    )
                    return _say_if_unused(installed, app_dir, status.binary_path)
                else:
                    return InstallResult(
                        tool_name=tool_name,
                        success=False,
                        method="extract_app",
                        message="Extraction succeeded but tool not detected",
                        duration_seconds=time.time() - start_time,
                        warning=warning,
                    )

        except Exception as e:
            logger.debug(f"Extract app install failed: {e}")
            return InstallResult(
                tool_name=tool_name,
                success=False,
                method="extract_app",
                message=str(e),
                duration_seconds=time.time() - start_time,
                warning=warning,
            )

    def _get_os_name(self) -> str:
        """Get OS name for binary downloads."""
        if self.platform == "macos":
            return "Darwin"
        elif self.platform == "windows":
            return "Windows"
        return "Linux"

    def _get_arch(self) -> str:
        """Get architecture for binary downloads."""
        import platform

        machine = platform.machine().lower()
        if machine in ("x86_64", "amd64"):
            return "x86_64"
        elif machine in ("aarch64", "arm64"):
            return "arm64"
        elif machine.startswith("arm"):
            return "arm"
        return machine

    def _verify_release_asset(
        self, tool_name: str, version: str, asset: Path
    ) -> tuple[str | None, str | None]:
        """Check a downloaded release asset against the sha256 JMo pins for it
        (#1587) or its release publishes (#1374). Returns (failure, warning): a
        failure when it does not match, has no pin or is not listed, or the
        checksum file cannot be fetched; a warning for the tools UNCHECKSUMMED
        names, so the install says it was not verified rather than implying it
        was. Any other tool is refused."""
        if tool_name in PINNED_SHA256:
            source = "JMo pins"
            expected = PINNED_SHA256[tool_name].get(asset.name)
            if expected is None:
                return (
                    f"JMo pins no sha256 for {asset.name}, so the download "
                    "cannot be verified"
                ), None
        elif tool_name in CHECKSUM_URLS:
            source = "the release publishes"
            sums_url = CHECKSUM_URLS[tool_name].format(
                version=version, asset=asset.name
            )
            sums_file = asset.with_name(asset.name + ".checksums")
            fetched = self._download(sums_url, sums_file)
            if fetched is None or fetched.returncode != 0:
                return f"could not fetch the release's checksum file {sums_url}", None
            expected = parse_sha256sums(
                sums_file.read_bytes().decode("utf-8", errors="replace")
            ).get(asset.name)
            if expected is None:
                return f"{sums_url} lists no sha256 for {asset.name}", None
        elif tool_name in UNCHECKSUMMED:
            # TODO(issue-#1587): check these against the sha256 digest GitHub's
            # API reports for each release asset.
            return None, f"not verified: {UNCHECKSUMMED[tool_name]}"
        else:
            return (
                f"no checksum source is known for {tool_name}, so the download "
                "cannot be verified"
            ), None

        actual = file_sha256(asset)
        if actual != expected:
            return (
                f"sha256 mismatch for {asset.name}: {source} {expected}, "
                f"the download is {actual}"
            ), None
        return None, None

    def _download(
        self, url: str, output_path: Path, timeout: int = DOWNLOAD_TIMEOUT_SECONDS
    ) -> subprocess.CompletedProcess[str] | None:
        """Download `url` to `output_path`, retrying a failure; None when there
        is no download tool.

        Every Dockerfile download retries (`curl --retry 3 --retry-delay 5
        --retry-all-errors`), because GitHub's transient errors failed image
        builds, and the image installs yara-x's rules through this (#1573).
        The retry is here rather than in curl's flags: curl older than 7.71
        rejects `--retry-all-errors`, and wget does not retry an HTTP error.
        Like `--retry-all-errors`, it retries every failure, a 404 included:
        a missing asset costs 15 s of retries before it is reported.
        """
        command = self._get_download_command(url, output_path)
        if not command:
            return None

        def attempt() -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )

        proc = attempt()
        for _ in range(DOWNLOAD_ATTEMPTS - 1):
            if proc.returncode == 0:
                break
            time.sleep(DOWNLOAD_RETRY_DELAY_SECONDS)
            proc = attempt()
        return proc

    def _get_download_command(self, url: str, output_path: Path) -> list[str] | None:
        """Get download command (curl or wget).

        Uses -f flag for curl to fail on HTTP errors (404, 500, etc.)
        rather than saving error pages as the output file.
        """
        if tool_exists("curl", warn=False):
            # -f: Fail silently on server errors (exit non-zero on 4xx/5xx)
            # -S: Show errors even with -s
            # -L: Follow redirects
            return ["curl", "-fsSL", "-o", str(output_path), url]
        elif tool_exists("wget", warn=False):
            # wget already fails on HTTP errors by default
            return ["wget", "-q", "-O", str(output_path), url]
        return None

    def _extract_and_find_binary(
        self, archive_path: Path, tool_name: str, extract_dir: Path
    ) -> Path | None:
        """Extract archive and find binary.

        Security: Uses safe_tar_extract/safe_zip_extract to prevent
        path traversal attacks (CWE-22, Zip Slip vulnerability).
        """
        archive_str = str(archive_path)

        # Define archive extensions to skip when searching for binaries
        archive_extensions = (
            ".tar.gz",
            ".tgz",
            ".tar.xz",
            ".tar.bz2",
            ".zip",
            ".gz",
            ".xz",
        )

        try:
            # Determine archive type and extract using safe extraction
            if archive_str.endswith((".tar.gz", ".tgz")):
                with tarfile.open(archive_path, "r:gz") as tar:
                    safe_tar_extract(tar, extract_dir)
            elif archive_str.endswith(".tar.xz"):
                with tarfile.open(archive_path, "r:xz") as tar:
                    safe_tar_extract(tar, extract_dir)
            elif archive_str.endswith(".zip"):
                with zipfile.ZipFile(archive_path, "r") as zip_ref:
                    safe_zip_extract(zip_ref, extract_dir)
            else:
                # Assume it's a standalone binary
                return archive_path

            # Find the binary - skip archive files to avoid returning the archive itself
            for candidate in extract_dir.rglob("*"):
                # Skip archive files (don't return the archive we just extracted from!)
                if any(str(candidate).endswith(ext) for ext in archive_extensions):
                    continue
                if candidate.is_file() and candidate.name == tool_name:
                    return candidate

            # Second pass: look for files containing the tool name (but not archives)
            for candidate in extract_dir.rglob("*"):
                if any(str(candidate).endswith(ext) for ext in archive_extensions):
                    continue
                if candidate.is_file() and tool_name in candidate.name:
                    return candidate

            # Fallback: find any executable (but not archives)
            for candidate in extract_dir.rglob("*"):
                if any(str(candidate).endswith(ext) for ext in archive_extensions):
                    continue
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return candidate

            return None
        except Exception as e:
            logger.debug(f"Extract failed: {e}")
            return None


def print_install_progress(
    progress: InstallProgress,
    colorize: Callable[[str, str], str] | None = None,
) -> None:
    """Print installation progress summary."""
    if colorize is None:
        colorize = lambda text, color: text  # noqa: E731

    print("\nInstallation Summary:")
    print("-" * 50)

    for result in progress.results:
        if result.success:
            if result.method == "skipped":
                icon = colorize("[SKIP]", "cyan")
            else:
                icon = colorize("[OK]", "green")
            version = (
                f" (v{result.version_installed})" if result.version_installed else ""
            )
            print(f"  {icon} {result.tool_name}{version} - {result.method}")
            # A non-fatal caveat (osv-scanner's databases today): rendered
            # here, not folded into `.message`, because the branch above
            # never reads `.message` on a successful result (review
            # Important #1) -- a note appended only there was invisible in
            # this table, the summary a human actually watches.
            if result.warning:
                print(f"      {colorize('[WARN]', 'yellow')} {result.warning}")
        else:
            icon = colorize("[FAIL]", "red")
            # Not truncated: failure messages carry the asset URL, which is the
            # only way to tell a version mismatch from a bad platform template.
            print(f"  {icon} {result.tool_name} - {result.message}")
            if result.warning:  # an unverified program has run, for its version
                print(f"      {colorize('[WARN]', 'yellow')} {result.warning}")

    print("-" * 50)
    summary_parts = [f"Total: {progress.total}"]
    if progress.successful:
        summary_parts.append(colorize(f"Installed: {progress.successful}", "green"))
    if progress.skipped:
        summary_parts.append(colorize(f"Skipped: {progress.skipped}", "cyan"))
    if progress.failed:
        summary_parts.append(colorize(f"Failed: {progress.failed}", "red"))
    print("  " + ", ".join(summary_parts))
