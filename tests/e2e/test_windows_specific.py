#!/usr/bin/env python3
"""
Windows-Specific E2E Tests for JMo Security.

Tests Windows-specific path handling, UNC paths, and Windows behaviors.
These tests only run on Windows.

Usage:
    pytest tests/e2e/test_windows_specific.py -v
"""

from __future__ import annotations

from tests.conftest import (
    assert_no_jmo_traceback,
    assert_scanned_or_no_tool,
    windows_only,
)

# Every `scan` below pins `--tools` to one cheap, network-free scanner.
#
# These tests assert path, argument and subprocess handling -- not findings,
# and not which tools ran. Every assertion on a scan in this file is "no
# traceback", "no invalid path", or `assert_scanned_or_no_tool`, so the tool
# list is irrelevant to all of them.
#
# Left unpinned they invoke the whole default tool matrix, including
# `semgrep --config auto`, which fetches its rule registry over the network.
# That is minutes against `jmo_runner`'s 120 s budget, and pytest-timeout's
# Windows thread method kills the test thread but not the child, so the xdist
# worker goes down (#833). Measured over eight runs: the failure is *bimodal*
# -- 0 or exactly 7 of these tests, the same 7 every time, depending on whether
# the registry fetch was served from cache. It fires on `dev` and on any branch
# at the same rate, which is what made it read as a regression more than once.
# CI never saw it: CI's shards install no scanners, so the scan returns at once.
#
# The file already applies this same fix to its non-scan commands -- `--version`
# rather than `tools check`, `tools debug <one>` rather than `tools check`. The
# scanning tests were simply never given the same treatment.
CHEAP_TOOLS = ["--tools", "shellcheck"]


def test_every_scan_invocation_pins_its_tool_list():
    """Regression guard for #833. Deliberately NOT `@windows_only`.

    A source-text assertion, so it runs on every platform even though the
    failure only shows up on Windows -- the point is to catch the omission when
    it is written, not on whichever machine happens to be slow that day.

    One missing pin brings the whole failure mode back: that call site runs the
    full default tool matrix, `semgrep --config auto` fetches its rule registry over
    the network, and the xdist worker times out. Measured across the fix:
    177-393 s with 0-10 failures before, ~15 s with 0 failures over three
    consecutive runs after.
    """
    import re
    from pathlib import Path

    source = Path(__file__).read_text(encoding="utf-8")
    # Both needles are assembled from fragments. A source-scanning guard that
    # lives inside the file it scans will otherwise match its own literals and
    # report itself as the violation -- which is exactly what happened twice
    # while writing this.
    token = chr(34) + "sc" + "an" + chr(34)
    pinned = "CHEAP_" + "TOOLS"
    invocations = list(re.finditer(re.escape(token), source))

    # meta-guard: an extractor that finds nothing passes every check below
    assert len(invocations) >= 10, (
        f"found only {len(invocations)} scan invocations; that means the "
        "extractor is broken, not that the file is clean"
    )

    unpinned = [
        source[max(0, m.start() - 70) : m.end() + 70].replace(chr(10), " | ")
        for m in invocations
        if pinned not in source[m.end() : m.end() + 80]
    ]
    assert not unpinned, (
        "these scan invocations do not pin --tools, so they will invoke the "
        f"whole default tool matrix (#833): {unpinned}"
    )


@windows_only
class TestWindowsPathHandling:
    """Test Windows-specific path handling."""

    def test_backslash_paths_in_repo_arg(self, jmo_runner, tmp_path):
        """Verify backslash paths work in --repo argument."""
        # Create test repo
        repo = tmp_path / "test-repo"
        repo.mkdir()
        (repo / "test.py").write_text("x = 1", encoding="utf-8")

        # Use Windows-style path with backslashes
        win_path = str(repo).replace("/", "\\")

        result = jmo_runner(
            [
                "scan",
                *CHEAP_TOOLS,
                "--repo",
                win_path,
                "--allow-missing-tools",
                "--results-dir",
                str(tmp_path / "results"),
            ],
            timeout=120,
        )

        # Path should be accepted
        combined = result.stdout.lower() + result.stderr.lower()
        assert "invalid path" not in combined
        assert "not found" not in combined or "tool" in combined

    def test_mixed_slash_paths(self, jmo_runner, tmp_path):
        """Verify mixed forward/back slashes work."""
        repo = tmp_path / "test-repo"
        repo.mkdir()
        (repo / "test.py").write_text("x = 1", encoding="utf-8")

        # Mix forward and back slashes
        mixed_path = str(repo).replace("\\", "/", 1)

        result = jmo_runner(
            [
                "scan",
                *CHEAP_TOOLS,
                "--repo",
                mixed_path,
                "--allow-missing-tools",
                "--results-dir",
                str(tmp_path / "results"),
            ],
            timeout=120,
        )

        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)

    def test_drive_letter_paths(self, jmo_runner, tmp_path):
        """Verify drive letter paths work correctly."""
        # tmp_path should already have drive letter on Windows
        assert len(str(tmp_path)) > 2 and str(tmp_path)[1] == ":"

        repo = tmp_path / "test-repo"
        repo.mkdir()
        (repo / "test.py").write_text("x = 1", encoding="utf-8")

        result = jmo_runner(
            [
                "scan",
                *CHEAP_TOOLS,
                "--repo",
                str(repo),
                "--allow-missing-tools",
                "--results-dir",
                str(tmp_path / "results"),
            ],
            timeout=120,
        )

        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)

    def test_paths_with_spaces(self, jmo_runner, tmp_path):
        """Verify paths with spaces work on Windows."""
        repo = tmp_path / "test repo with spaces"
        repo.mkdir()
        (repo / "test.py").write_text("x = 1", encoding="utf-8")

        result = jmo_runner(
            [
                "scan",
                *CHEAP_TOOLS,
                "--repo",
                str(repo),
                "--allow-missing-tools",
                "--results-dir",
                str(tmp_path / "results dir"),
            ],
            timeout=120,
        )

        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)

    def test_paths_with_special_chars(self, jmo_runner, tmp_path):
        """Verify paths with special characters work on Windows."""
        # Windows allows these characters in filenames
        repo = tmp_path / "test-repo_v1.0 (copy)"
        repo.mkdir()
        (repo / "test.py").write_text("x = 1", encoding="utf-8")

        result = jmo_runner(
            [
                "scan",
                *CHEAP_TOOLS,
                "--repo",
                str(repo),
                "--allow-missing-tools",
                "--results-dir",
                str(tmp_path / "results"),
            ],
            timeout=120,
        )

        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)

    def test_long_paths(self, jmo_runner, tmp_path):
        """Verify long paths work on Windows (260+ chars).

        Uses the \\\\?\\ extended-length path prefix on Windows to bypass
        the 260-char MAX_PATH limitation. This prefix is the standard way
        to handle long paths without requiring registry changes.
        """
        import os
        import sys

        # Create a deeply nested path
        deep_path = tmp_path
        for i in range(10):
            deep_path = deep_path / f"nested_directory_{i:03d}"

        # On Windows, use \\?\ prefix to bypass MAX_PATH (260 chars)
        if sys.platform == "win32":
            extended = f"\\\\?\\{deep_path}"
            os.makedirs(extended, exist_ok=True)
            test_file = os.path.join(extended, "test.py")
            with open(test_file, "w", encoding="utf-8") as f:
                f.write("x = 1")
        else:
            deep_path.mkdir(parents=True)
            (deep_path / "test.py").write_text("x = 1", encoding="utf-8")

        result = jmo_runner(
            [
                "scan",
                *CHEAP_TOOLS,
                "--repo",
                str(deep_path),
                "--allow-missing-tools",
                "--results-dir",
                str(tmp_path / "results"),
            ],
            timeout=120,
        )

        # May fail due to path length but shouldn't crash
        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)


@windows_only
class TestWindowsEnvironment:
    """Test Windows environment handling."""

    def test_userprofile_env_var(self, jmo_runner, monkeypatch, tmp_path):
        """Verify USERPROFILE is used for home directory on Windows."""
        # Windows uses USERPROFILE instead of HOME
        custom_home = tmp_path / "custom_home"
        custom_home.mkdir()

        monkeypatch.setenv("USERPROFILE", str(custom_home))

        # Use --version (fast) instead of tools check (scans 28+ tools, >60s)
        result = jmo_runner(["--version"], timeout=30)

        # Should work with modified USERPROFILE
        assert result.returncode == 0

    def test_path_separator_handling(self, jmo_runner, tmp_path):
        """Verify PATH separator (;) handling on Windows."""
        repo = tmp_path / "test-repo"
        repo.mkdir()
        (repo / "test.py").write_text("x = 1", encoding="utf-8")

        result = jmo_runner(
            ["scan", *CHEAP_TOOLS, "--repo", str(repo), "--allow-missing-tools"],
            timeout=120,
        )

        # Should work with Windows PATH
        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)


@windows_only
class TestWindowsFileOperations:
    """Test Windows-specific file operations."""

    def test_file_locking_handling(self, jmo_runner, tmp_path):
        """Verify handling of locked files on Windows."""
        repo = tmp_path / "test-repo"
        repo.mkdir()
        test_file = repo / "test.py"
        test_file.write_text("x = 1", encoding="utf-8")

        # Open file to lock it (Windows-specific behavior)
        with open(test_file, encoding="utf-8") as _locked:
            result = jmo_runner(
                [
                    "scan",
                    *CHEAP_TOOLS,
                    "--repo",
                    str(repo),
                    "--allow-missing-tools",
                    "--results-dir",
                    str(tmp_path / "results"),
                ],
                timeout=120,
            )

        # Should handle locked file gracefully
        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)

    def test_history_db_in_appdata(self, jmo_runner, monkeypatch, tmp_path):
        """Verify history database uses AppData on Windows."""
        appdata = tmp_path / "AppData" / "Local"
        appdata.mkdir(parents=True)
        monkeypatch.setenv("LOCALAPPDATA", str(appdata))

        result = jmo_runner(["history", "list"], timeout=60)

        # Should work with Windows AppData location
        assert result.returncode in (0, 1)


@windows_only
class TestWindowsToolDiscovery:
    """Test tool discovery on Windows."""

    def test_exe_extension_handling(self, jmo_runner):
        """Verify .exe extension is handled in tool discovery."""
        # Use single-tool debug (fast) instead of full tools check (checks every TOOL_MATRIX tool, >60s)
        result = jmo_runner(["tools", "debug", "trivy"], timeout=30)

        # Should find tool whether it has .exe or not
        assert result.returncode in (0, 1)
        # Should complete without crashing
        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)

    def test_tool_path_with_program_files(self, jmo_runner, tmp_path):
        """Verify tools in Program Files are discovered."""
        # This is more of a smoke test - actual tool installation varies
        result = jmo_runner(["tools", "debug", "trivy"], timeout=30)

        # Should complete and show path info
        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)


@windows_only
class TestWindowsOutputFormatting:
    """Test output formatting on Windows."""

    def test_unicode_output(self, jmo_runner, tmp_path):
        """Verify Unicode output works on Windows console."""
        repo = tmp_path / "test-repo"
        repo.mkdir()
        (repo / "test.py").write_text("# Unicode: 中文 日本語", encoding="utf-8")

        result = jmo_runner(
            [
                "scan",
                *CHEAP_TOOLS,
                "--repo",
                str(repo),
                "--allow-missing-tools",
                "--human-logs",
            ],
            timeout=120,
        )

        # Should handle Unicode without encoding errors
        # Note: Windows console may have encoding issues but shouldn't crash
        assert_scanned_or_no_tool(result.returncode, result.stderr)

    def test_ansi_color_handling(self, jmo_runner):
        """Verify ANSI color codes work or degrade gracefully."""
        # Use tools list (fast) instead of tools check (scans 28+ tools, >60s)
        result = jmo_runner(["tools", "list"], timeout=30)

        # Should produce output without garbled escape codes
        combined = result.stdout + result.stderr
        # Either has clean output or ANSI codes but shouldn't have broken escape sequences
        assert (
            "\x1b[" not in combined
            or "\x1b[0m" in combined
            or result.returncode in (0, 1)
        )


@windows_only
class TestWindowsSubprocessHandling:
    """Test subprocess handling on Windows."""

    def test_cmd_special_chars_escaped(self, jmo_runner, tmp_path):
        """Verify special characters in paths are escaped for cmd.exe."""
        # Characters that are special in cmd.exe: & | < > ^ %
        # These shouldn't be in paths but we test handling
        repo = tmp_path / "test-repo"
        repo.mkdir()
        (repo / "test.py").write_text("x = 1", encoding="utf-8")

        result = jmo_runner(
            [
                "scan",
                *CHEAP_TOOLS,
                "--repo",
                str(repo),
                "--allow-missing-tools",
            ],
            timeout=120,
        )

        # Should not allow command injection
        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)

    def test_timeout_handling(self, jmo_runner, tmp_path):
        """Verify timeout handling works on Windows."""
        repo = tmp_path / "test-repo"
        repo.mkdir()
        (repo / "test.py").write_text("x = 1", encoding="utf-8")

        result = jmo_runner(
            [
                "scan",
                *CHEAP_TOOLS,
                "--repo",
                str(repo),
                "--timeout",
                "10",
                "--allow-missing-tools",
            ],
            timeout=120,
        )

        # Timeout flag should be accepted
        combined = result.stdout.lower() + result.stderr.lower()
        assert "unrecognized" not in combined
