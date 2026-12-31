"""
Smoke tests for released JMo Security package.

These tests verify the PyPI package and Docker images are correctly published
and functional. `release.yml`'s job `released-package-smoke` runs them after a
release (#1731). Each one is tied to the version it is told to test, so none can
pass on an older release that is still there.

Usage, with the released version:
    JMO_SMOKE_VERSION=2.0.0 python -m pytest tests/smoke -m smoke -v -rs

`-m smoke` is needed, since pyproject.toml deselects these tests by default.
Without JMO_SMOKE_VERSION all of them skip, and `-rs` shows why. The module
release_under_test.py explains it and the four other variables.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.conftest import run_container
from tests.smoke.release_under_test import (
    COMMAND_TIMEOUT,
    PACKAGE,
    PULL_TIMEOUT,
    SCAN_HELP,
    TOP_HELP,
    BadSetting,
    Installed,
    Release,
    check_a_scan_finds_the_planted_key,
    install,
    keep_trying,
    must_print,
    read_settings,
    time_limit,
)

README = Path(__file__).resolve().parents[2] / "README.md"

# Read here for the time limit below. A bad value fails the tests, not the import.
RELEASE: Release | None = None
BAD_SETTING = ""
try:
    RELEASE = read_settings(os.environ)
except BadSetting as error:
    BAD_SETTING = str(error)

pytestmark = pytest.mark.timeout(time_limit(RELEASE.wait if RELEASE else 0))


@pytest.fixture(scope="module", autouse=True)
def release() -> Release:
    """What to test. Every test needs it, so every test skips or fails with it."""
    if BAD_SETTING:
        pytest.fail(BAD_SETTING, pytrace=False)
    if RELEASE is None:
        pytest.skip("JMO_SMOKE_VERSION is not set: it names the release to test")
    return RELEASE


def _curl(url: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["curl", "-fsSL", url],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=COMMAND_TIMEOUT,
    )


# The three fixtures below are shared, and each compares the version before a test
# may use what it gives. A test alone would pass on another version's `--help`.


@pytest.fixture(scope="module")
def installed(release: Release, tmp_path_factory) -> Installed:
    """The release, installed once in a virtual environment of its own."""
    found = install(release, tmp_path_factory.mktemp("released"))
    # Two constants, in pyproject.toml and in jmo.py: one can be right alone.
    asked = f"{PACKAGE} {release.version}"
    must_print(asked, "the installed distribution", found.distribution())
    asked = f"JMo Security v{release.version}"
    must_print(asked, "the installed `jmo --version`", found.run("jmo", "--version"))
    return found


@pytest.fixture(scope="module")
def image(release: Release) -> str:
    """The image, pulled once."""
    if shutil.which("docker") is None:
        pytest.skip("Docker not available")
    result = subprocess.run(
        ["docker", "pull", release.image],
        capture_output=True,
        text=True,
        timeout=PULL_TIMEOUT,
    )
    assert result.returncode == 0, f"Failed to pull {release.image}: {result.stderr}"
    ran = run_container([release.image, "--version"], timeout=COMMAND_TIMEOUT)
    must_print(f"JMo Security v{release.version}", f"{release.image} --version", ran)
    return release.image


@pytest.fixture(scope="module")
def pypi_info(release: Release) -> dict:
    """What PyPI says about this version, asked for once: a wait for each test
    would take the job past its time limit."""
    url = f"https://pypi.org/pypi/{PACKAGE}/{release.version}/json"
    failure = f"PyPI has no {PACKAGE} {release.version} at {url}"
    answer = keep_trying(lambda: _curl(url), failure, release.wait)
    info = json.loads(answer.stdout)["info"]
    asked, found = (PACKAGE, release.version), (info["name"], info["version"])
    if found != asked:
        pytest.fail(f"asked for {asked}, and {url} says {found}", pytrace=False)
    return info


@pytest.mark.smoke
class TestPyPIPackage:
    """Smoke tests for PyPI package."""

    def test_install_gives_the_version_asked_for(self, installed, release):
        """Test the install works and leaves exactly this version."""
        result = installed.distribution()

        assert result.returncode == 0, f"{PACKAGE} not installed: {result.stderr}"
        assert result.stdout.strip() == f"{PACKAGE} {release.version}"

    def test_cli_help_works(self, installed):
        """Test CLI --help command works."""
        result = installed.run("jmo", "--help")

        # Should succeed
        assert result.returncode == 0, f"jmo --help failed: {result.stderr}"

        # Should contain expected help text
        assert all(text in result.stdout for text in TOP_HELP), result.stdout
        assert "scan" in result.stdout.lower()
        assert "report" in result.stdout.lower()

    def test_cli_version_command(self, installed, release):
        """Test the program says the version that was asked for."""
        result = installed.run("jmo", "--version")

        assert result.returncode == 0, f"jmo --version failed: {result.stderr}"
        assert result.stdout.strip() == f"JMo Security v{release.version}"

    def test_basic_scan_command(self, installed, tmp_path):
        """Test a scan and its report find what is planted for them."""
        check_a_scan_finds_the_planted_key([installed.programs / "jmo"], tmp_path)


@pytest.mark.smoke
@pytest.mark.docker
class TestDockerImages:
    """Smoke tests for Docker images."""

    def test_docker_image_available(self, image, release):
        """Test the image can be pulled and holds the version asked for."""
        result = run_container([image, "--version"], timeout=COMMAND_TIMEOUT)

        assert result.returncode == 0, f"Docker --version failed: {result.stderr}"
        assert result.stdout.strip() == f"JMo Security v{release.version}"

    def test_docker_image_help_works(self, image):
        """Test Docker image runs and --help works."""
        result = run_container([image, "--help"], timeout=COMMAND_TIMEOUT)

        # Should succeed
        assert result.returncode == 0, f"Docker --help failed: {result.stderr}"

        # Should contain expected help text
        assert all(text in result.stdout for text in TOP_HELP), result.stdout

    def test_docker_scan_help_works(self, image):
        """Test Docker image scan --help works."""
        result = run_container([image, "scan", "--help"], timeout=COMMAND_TIMEOUT)

        assert result.returncode == 0, f"Docker scan --help failed: {result.stderr}"
        assert all(text in result.stdout for text in SCAN_HELP), result.stdout


@pytest.mark.smoke
class TestDocumentation:
    """Smoke tests for documentation availability, at the release's own ref."""

    @staticmethod
    def _read(path: str, ref: str) -> str:
        result = _curl(
            f"https://raw.githubusercontent.com/jimmy058910/jmo-security-repo/{ref}/{path}"
        )
        assert result.returncode == 0, f"{path} not readable at {ref}: {result.stderr}"
        return result.stdout

    def test_readme_accessible_on_github(self, release):
        """Test README.md is accessible on GitHub."""
        text = self._read("README.md", release.ref)
        assert len(text) > 1000, "README.md too short (likely missing content)"

    def test_user_guide_accessible(self, release):
        """Test USER_GUIDE.md is accessible on GitHub."""
        text = self._read("docs/USER_GUIDE.md", release.ref)
        assert len(text) > 2000, "USER_GUIDE.md too short"


@pytest.mark.smoke
class TestPyPIMetadata:
    """Smoke tests for PyPI metadata."""

    def test_pypi_package_exists(self, pypi_info, release):
        """Test this version of the package exists on PyPI."""
        assert (pypi_info["name"], pypi_info["version"]) == (PACKAGE, release.version)

    def test_pypi_has_the_readme_as_markdown(self, pypi_info):
        """Test PyPI holds the README's text, and has it down as Markdown."""
        lines = README.read_text(encoding="utf-8").splitlines()
        heading = next(line for line in lines if line.startswith("# "))

        assert pypi_info["description_content_type"] == "text/markdown"
        assert heading in pypi_info["description"].splitlines()
        assert len(pypi_info["description"]) > 1000, "README too short on PyPI"
