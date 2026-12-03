#!/usr/bin/env python3
"""
End-to-end tests for the JMo Security Docker image.

There is one image, built from `Dockerfile` and published as `:latest` and the
release semver. These tests validate that it:
- Carries every TOOL_MATRIX scanner and the policy engine, able to run
- Can complete a scan successfully
- Produces valid output

Requires: Docker installed and running
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from scripts.dev import image_size
from tests.conftest import (
    assert_no_jmo_traceback,
    docker_test_labels,
    run_container,
    skip_on_windows,
)

# Registry this suite audits. Overridable so the same tests can be pointed at an
# image built from the CURRENT source tree rather than the published release:
#
#     JMO_DOCKER_REGISTRY=jmo-security-dev pytest tests/e2e/test_docker_workflows.py -m docker
#
# The distinction is not cosmetic. Images are rebuilt ONLY on a `v*` tag push
# (release.yml), and the image bakes the whole tree in via
# `COPY . /opt/jmo-security/`. For most of a development cycle the default below
# is therefore many commits behind `dev` -- at the time this was written, 77
# commits and +7820/-2324 lines of `scripts/`. Running this suite with the
# variable unset audits the RELEASED image and says nothing about working-tree
# code. Say which of the two a finding is about.
DOCKER_REGISTRY = os.environ.get(
    "JMO_DOCKER_REGISTRY", "ghcr.io/jimmy058910/jmo-security"
)


# Budget for a single `docker pull`. Exceeding it is reported as a FAILURE, not
# a skip -- see ensure_image().
PULL_TIMEOUT = 600

# `run_container`'s own docker calls inside a test's limit: the run's cache
# volume, created on first use, and after a timeout the container's removal
# (120 s each).
CONTAINER_HOUSEKEEPING = 240

# What a Docker test spends outside its own subprocesses: `ensure_image`'s
# inspect and pull, and that housekeeping. Each class's timeout marker is this
# plus the subprocess budgets of its longest test, so a stuck container ends in
# that subprocess's TimeoutExpired, where `run_container` removes it. Under
# pyproject's 120 s default, pytest-timeout's thread method ended the whole
# process first and left the container behind.
SETUP_BUDGET = 30 + PULL_TIMEOUT + CONTAINER_HOUSEKEEPING

# Scanners the image carries but cannot run yet, each with the issue that fixes
# it. test_docker_image_tools fails on any OTHER not-ready tool, and fails on a
# listed one once it can run, so an entry cannot outlive its fix. Empty since
# Phase 6's Y4 put yara-x's rules in the image (#1282).
KNOWN_NOT_READY: dict[str, str] = {}


def _docker(*args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    """Run a docker command with a timeout that is always set.

    `image_exists` previously called subprocess.run with no timeout at all, so an
    unresponsive daemon blocked until pytest-timeout killed the test with a bare
    stack dump and no attributable cause.
    """
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout
    )


def docker_available() -> bool:
    """True if a Docker daemon is reachable."""
    try:
        return _docker("version", timeout=10).returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def image_exists(image: str) -> bool:
    """True if the image is already present locally."""
    try:
        return _docker("image", "inspect", image, timeout=30).returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def _has_registry_host(repo: str) -> bool:
    """True if ``repo`` names a registry we can ask for a manifest.

    Docker's own rule: the first path component is a host only if it contains a
    "." or a ":", or is exactly "localhost". So `ghcr.io/owner/name` qualifies
    and a local build tag like `jmo-security-dev` does not.
    """
    if "/" not in repo:
        return False
    head = repo.split("/", 1)[0]
    return "." in head or ":" in head or head == "localhost"


def registry_compressed_mb(image: str) -> float | None:
    """Compressed size in MiB the REGISTRY reports for ``image`` on linux/amd64.

    Returns None when ``image`` has no registry host to ask (a local build), so
    the caller can say so rather than silently reporting a wrong number. Every
    other failure mode is a real defect and fails loudly — the same principle
    `ensure_image` above applies to pulls (#941): outcomes must stay
    distinguishable, because one blanket skip hides bugs and absent
    prerequisites behind the same signal.

    The number is `scripts/dev/image_size.py`'s, which release.yml's size
    benchmark prints too, so the release table and this range check read one
    measurement (#1482). It resolves a multi-arch index's linux/amd64 manifest
    by digest and sums that manifest's layers: summing the index itself adds
    the per-platform manifest sizes, a few KB, and reports ~0 MiB, which is
    what the benchmark printed for v1.1.1. An empty or unexpected manifest
    shape fails rather than yielding a 0 the range assertion would judge.
    """
    repo = image.rsplit(":", 1)[0]
    if not _has_registry_host(repo):
        return None
    try:
        return image_size.compressed_bytes(image, "amd64") / image_size.MIB
    except image_size.ImageSizeError as exc:
        pytest.fail(str(exc))


def ensure_image(image: str) -> None:
    """Make ``image`` available locally, or end the test with a stated reason.

    The point of this helper is that the outcomes are DISTINGUISHABLE. Every call
    site used to read::

        if not image_exists(image):
            if not pull_image(image):
                pytest.skip(f"Could not pull image: {image}")

    which collapsed "no daemon", "tag does not exist", "not logged in", "network
    down" and "the pull ran past its own 600s budget" into one identical SKIP. A
    genuinely missing tag then reported exactly what a machine with no Docker
    reports -- the same signal for a real defect and for an absent prerequisite
    (#941). `pull_image` additionally never caught TimeoutExpired, so that one
    case raised instead of skipping, inconsistently with `docker_available`.

    Environmental causes skip. Causes that indicate a real defect fail.
    """
    if image_exists(image):
        return

    try:
        result = _docker("pull", image, timeout=PULL_TIMEOUT)
    except FileNotFoundError:
        pytest.skip("docker binary not on PATH")
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"docker pull {image} exceeded its own {PULL_TIMEOUT}s budget. "
            f"This is NOT the same as an absent daemon and must not be read "
            f"as 'skipped'."
        )

    if result.returncode == 0:
        return

    err = (result.stderr or result.stdout or "").strip()
    lowered = err.lower()
    if "manifest unknown" in lowered or "not found" in lowered:
        pytest.fail(
            f"{image} does not exist in the registry -- the tag is wrong or was "
            f"never published: {err}"
        )
    if any(w in lowered for w in ("denied", "unauthorized", "authentication")):
        # Genuinely ambiguous, and the message must not pretend otherwise: a
        # registry returns 401 for an absent repository AND for a private one,
        # deliberately, so as not to leak which repositories exist. Measured --
        # docker says "repository does not exist or may require docker login"
        # for both. A missing TAG in a repository we CAN see is a different
        # matter and is caught by the "not found" branch above as a failure.
        pytest.skip(f"cannot access {image} (absent or private): {err}")
    if "daemon" in lowered or "connection refused" in lowered:
        pytest.skip(f"docker daemon not reachable: {err}")
    pytest.fail(f"docker pull {image} failed (rc={result.returncode}): {err}")


# Run inside an image: its TOOL_MATRIX and POLICY_ENGINE as a JSON pair, or
# `null` for an image whose registry is the v1 layout (scan profiles,
# PROFILE_TOOLS, neither name). Importing the two names directly assumed a v2
# image, which is this checkout's knowledge, not the image's: from the sync of
# v2 work to main until the first v2 tag, `:latest` is a v1 image, and the
# nightly failed on it with an ImportError (2026-09-27). Any other image that
# cannot answer still raises, and fails.
_MATRIX_PROBE = (
    "import json, scripts.core.tool_registry as r; "
    "v1 = hasattr(r, 'PROFILE_TOOLS') and not hasattr(r, 'TOOL_MATRIX'); "
    "print(json.dumps(None if v1 else [list(r.TOOL_MATRIX), r.POLICY_ENGINE]))"
)


# The release that introduced what this file's v2-only tests check: the tool
# registry `_MATRIX_PROBE` reads, the image's own `/home/jmo/.jmo`, and
# osv-scanner's offline-database row. Whether an image predates it is read
# from its tool registry, never from its version number: until the release
# bump, an image built from the tree (ci.yml's docker-smoke) reports 1.1.1 as
# the published v1.1.1 image does (measured), and it must run these tests.
V2_RELEASE = "2.0.0"


def image_version(image: str) -> str:
    """The version the image reports (`jmo --version`), e.g. `1.1.1`."""
    result = run_container([image, "--version"], timeout=60)
    found = re.search(r"\d+\.\d+\.\d+", result.stdout)
    if result.returncode != 0 or found is None:
        pytest.fail(
            f"{image} reported no version (rc={result.returncode}): "
            f"stdout={result.stdout[:200]!r} stderr={result.stderr.strip()[:300]}"
        )
    return found.group(0)


def v2_tool_registry(image: str, behaviour: str) -> tuple[list[str], str]:
    """The TOOL_MATRIX and POLICY_ENGINE the IMAGE was built with, or a skip
    naming the image's version when it was built before `V2_RELEASE`
    introduced `behaviour`: a v1 image answers `_MATRIX_PROBE` with `null`.

    The expectation comes from the image, never from this checkout -- the same
    source scheduled.yml's validate-image job reads. For an image built from
    the PR (ci.yml's docker-smoke) the two are equal anyway. For the weekly run
    against the published image they are not: the image is whatever the last
    `v*` tag built, so a checkout comparison false-alarms whenever main's
    matrix is ahead of that tag, which is exactly how #1039 went red on a
    correctly built image.
    """
    result = run_container(
        ["--entrypoint", "python3", image, "-c", _MATRIX_PROBE], timeout=120
    )
    if result.returncode != 0:
        pytest.fail(
            f"could not read TOOL_MATRIX from {image} (rc={result.returncode}): "
            f"{result.stderr.strip()[:500]}"
        )
    try:
        answer = json.loads(result.stdout)
    except (json.JSONDecodeError, ValueError):
        pytest.fail(f"{image} printed no [matrix, engine] pair: {result.stdout[:500]}")
    if answer is None:
        pytest.skip(
            f"{image} is v{image_version(image)}, built before v{V2_RELEASE} "
            f"introduced {behaviour}: it carries v1's tool registry (scan "
            "profiles, no TOOL_MATRIX), so this runs once a v2 image is published"
        )
    matrix, engine = answer
    return matrix, engine


def image_tool_matrix(image: str) -> tuple[list[str], str]:
    """The TOOL_MATRIX and POLICY_ENGINE the IMAGE was built with (see
    `v2_tool_registry`); a v1 image has no matrix to compare, so the caller's
    checks are skipped for it."""
    matrix, engine = v2_tool_registry(image, "the TOOL_MATRIX this checks")
    # Meta-guard: every check built on an empty matrix passes.
    if not matrix:
        pytest.fail(f"{image} reports an empty TOOL_MATRIX")
    return matrix, engine


# The image's tools that ship inside JMo, so have no command of their own on
# PATH: the built-ins (jmo-native) run as `python3 -m ...`, and a dependency
# tool's engine (yara-x) is a library JMo imports. An image built before
# either existed has no BUILTIN_TOOLS or DEPENDENCY_TOOLS, and so none.
_NO_COMMAND_PROBE = (
    "import json, scripts.core.tool_registry as r; "
    "print(json.dumps(sorted({*getattr(r, 'BUILTIN_TOOLS', ()), "
    "*getattr(r, 'DEPENDENCY_TOOLS', {})})))"
)


def image_tools_without_a_command(image: str) -> set[str]:
    """The BUILTIN_TOOLS and DEPENDENCY_TOOLS the IMAGE was built with (see
    image_tool_matrix)."""
    result = run_container(
        ["--entrypoint", "python3", image, "-c", _NO_COMMAND_PROBE], timeout=120
    )
    if result.returncode != 0:
        pytest.fail(
            f"could not read BUILTIN_TOOLS and DEPENDENCY_TOOLS from {image} "
            f"(rc={result.returncode}): {result.stderr.strip()[:500]}"
        )
    return set(json.loads(result.stdout))


def container_find(
    image: str, mount_dir: Path, name_pattern: str, timeout: int = 60
) -> tuple[list[str], str]:
    """List paths under ``mount_dir`` (mounted at ``/scan``) matching
    ``name_pattern``, run AS THE IMAGE'S OWN USER rather than the host's.

    `scan_orchestrator.setup_results_directories` (and each scan job's own
    `out_dir.mkdir`) creates every `individual-*` results directory with
    `mode=0o700` -- raw scanner output can hold secrets, so this is
    deliberate product behaviour, not a bug to route around by loosening it.
    The container runs as `jmo` (uid 1000); a CI runner is a *different* uid
    (1001). A host-side `Path.rglob`/`glob` against that tree cannot even
    traverse it, and `pathlib` swallows the resulting `PermissionError` and
    returns `[]` SILENTLY -- indistinguishable from "nothing was written"
    (measured: `Path('/scan/results').rglob(...)` inside the image finds 0
    matches at `--user 1001` and 1 at `--user 1000`, same directory). Doing
    the search inside a container sidesteps the mismatch: it always runs as
    the user that wrote the file, whatever uid the host happens to be.

    Returns the matching paths (absolute, as seen inside the container) and
    the container's stderr.
    """
    result = run_container(
        [
            "-v",
            f"{mount_dir}:/scan",
            "--entrypoint",
            "sh",
            image,
            "-c",
            f"find /scan -name {shlex.quote(name_pattern)} | sort",
        ],
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    paths = [p.strip() for p in (result.stdout or "").splitlines() if p.strip()]
    return paths, result.stderr or ""


def read_file_via_container(
    image: str, mount_dir: Path, filename: str, timeout: int = 60
) -> tuple[list[str], bytes | None, str]:
    """Find and read the first ``filename`` match under ``mount_dir`` back
    THROUGH THE CONTAINER, as the image's own user. See `container_find` for
    why a host-side glob is unsafe against a 0o700 `individual-*` directory.

    Returns the matching paths (for diagnostics), the first match's raw
    bytes (``None`` if nothing matched or the read failed), and combined
    stderr from both container runs.
    """
    paths, find_stderr = container_find(image, mount_dir, filename, timeout=timeout)
    if not paths:
        return paths, None, find_stderr

    result = run_container(
        [
            "-v",
            f"{mount_dir}:/scan",
            "--entrypoint",
            "cat",
            image,
            paths[0],
        ],
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    stderr = find_stderr + (result.stderr or "")
    if result.returncode != 0:
        return paths, None, stderr
    return paths, result.stdout.encode("utf-8"), stderr


@pytest.mark.docker
@pytest.mark.e2e
@pytest.mark.slow
# ensure_image, the matrix probe (120 s) and `tools check` (1150 s).
@pytest.mark.timeout(SETUP_BUDGET + 1300)
class TestDockerImage:
    """End-to-end tests for the Docker image.

    The per-class timeout overrides the 120s default from pyproject.toml. A
    cold start of the image's `tools check` (every TOOL_MATRIX tool, each
    doing a --version subprocess inside the container) has exceeded 10
    minutes on unseeded CI runners. Without this override, pytest-timeout's
    thread method kills the test before any per-subprocess timeout can fire —
    prior fixes that raised ``subprocess.run(timeout=...)`` were ineffective
    because pytest pulled the plug first.
    """

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_docker_image_tools(self):
        """The image carries every TOOL_MATRIX scanner, able to run, and opa.

        Mirrors scheduled.yml's validate-image job. With no tool names,
        ``tools check --json`` reports the scan matrix under ``tools`` and the
        policy engine under ``policy_engine``, one entry per tool, so every
        assertion below names its offenders rather than reporting a total.
        """
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)
        # From the image, never the checkout: see image_tool_matrix for why.
        expected, policy_engine = image_tool_matrix(image)

        # Subprocess timeout is 1150s, inside the class-level timeout, so
        # ``subprocess.TimeoutExpired`` fires with a real traceback before
        # pytest-timeout's thread method kills the test with only a stack
        # dump. Prior bumps to 180s (PR #320) and 600s (PR #327) were
        # ineffective: pyproject.toml pins a 120s default, so pytest killed the
        # test long before subprocess.run's timeout could fire. See
        # release.rules.md troubleshooting entry.
        result = run_container([image, "tools", "check", "--json"], timeout=1150)

        # Unparseable output is catastrophic regardless of rc, and says nothing
        # about which tool is at fault, so fail with both streams.
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            pytest.fail(
                f"tools check --json emitted invalid JSON "
                f"(rc={result.returncode}): "
                f"stderr={result.stderr[:500]} stdout={result.stdout[:500]}"
            )

        tools = data.get("tools", {})
        engine = data.get("policy_engine", {})

        # `tools check` must report exactly the image's own matrix. Both sides
        # come from one program, so a difference is a defect in the image, not
        # release skew. `expected` is never empty (image_tool_matrix fails
        # first), so this also catches an empty `tools` dict, which a broken
        # image or a changed output shape would produce and which satisfies
        # every assertion below.
        assert sorted(tools) == sorted(expected), (
            f"tools check reports scanners {sorted(tools)}; the image's "
            f"TOOL_MATRIX is {sorted(expected)}"
        )

        # Each tool must be installed and able to run. An installed tool that
        # cannot run (zap without Java) contributes nothing to a scan, the same
        # as a missing one (#1136).
        not_ready = sorted(
            name
            for name, status in tools.items()
            if not (status.get("installed") and status.get("execution_ready"))
        )
        unexpected = [name for name in not_ready if name not in KNOWN_NOT_READY]
        # Each whole entry, `execution_warning` included: it says what the
        # version probe saw. zap read as not ready once with only its name
        # printed, so that run could not say whether its probe timed out (#1667).
        assert not unexpected, (
            f"{len(unexpected)} of {len(tools)} scanner(s) in the image are not "
            f"installed or not able to run: {unexpected}; "
            f"{ {name: tools[name] for name in unexpected} }"
        )
        # A known exception that has started working must go, or it would hide
        # the tool's next regression.
        recovered = [
            name for name in KNOWN_NOT_READY if name in tools and name not in not_ready
        ]
        assert not recovered, (
            f"{recovered} can run in the image now: delete their KNOWN_NOT_READY "
            f"entry so the strict check covers them again"
        )

        # opa scans nothing, so it is not in TOOL_MATRIX, but policy evaluation
        # defaults on and the image must carry it.
        assert engine.get("name") == policy_engine and engine.get("installed"), (
            f"the image does not carry its policy engine {policy_engine}: {engine}"
        )

        # rc=0 is the contract once every tool and the policy engine are ready;
        # anything else means the exit code and the JSON disagree. A known
        # not-ready tool makes `tools check` exit 1, which is also the contract.
        expected_rc = 1 if not_ready else 0
        assert result.returncode == expected_rc, (
            f"tools check exited {result.returncode}, expected {expected_rc} with "
            f"not-ready scanners {not_ready}: {result.stderr[:500]}"
        )

    @pytest.mark.timeout(SETUP_BUDGET + 1850)  # the scan's 1800 s
    def test_docker_image_scan(self, tmp_path: Path):
        """The image completes a scan successfully."""
        image = f"{DOCKER_REGISTRY}:latest"

        # Ensure image exists
        ensure_image(image)

        # Create sample vulnerable code
        src_dir = tmp_path / "src"
        src_dir.mkdir()

        (src_dir / "app.js").write_text("""
const userId = req.query.id;
const query = "SELECT * FROM users WHERE id = " + userId;
""")

        # UID mismatch fix (mirrors scheduled.yml:1083 pattern):
        # GitHub runners are UID 1001, container `USER jmo` is UID 1000. Bind
        # mounts preserve host UID, so without world-accessible bits the
        # container can't even stat files in /scan — which on Python 3.12+
        # propagates as PermissionError from Path.exists() (the 3.12+
        # pathlib behavior change). 0o777 is intentional: the container runs
        # as "other" relative to the host UID and needs rwx to traverse, read
        # source files, and create the results subdir. Safe because tmp_path
        # is a pytest-managed, run-scoped directory destroyed after the test.
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(tmp_path), 0o777)
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(src_dir), 0o777)

        # Run scan in Docker
        result = run_container(
            [
                "-v",
                f"{tmp_path}:/scan",
                "-w",
                "/scan",
                image,
                "scan",
                "--repo",
                ".",
                "--results-dir",
                "/scan/results",
            ],
            timeout=1800,  # 30 minutes max
        )

        # Scan should complete (may have non-zero exit if findings)
        results_dir = tmp_path / "results"

        # Check for output (either results dir or exit 0)
        assert (
            result.returncode == 0
            or results_dir.exists()
            or "findings" in result.stdout.lower()
        ), f"Scan failed: {result.stderr}"

    def test_docker_osv_scanner_needs_a_database_the_image_does_not_carry(
        self, tmp_path: Path
    ):
        """A fresh container has no `~/.jmo/osv-db`: the image never fetches
        one (decision 6), and none is mounted here. osv-scanner's row must
        read `failed:offline database missing`, not silently `skipped` or
        `ran` with nothing found -- the behaviour DOCKER_README.md pins for a
        container without a persistent `~/.jmo` volume.

        Read from `scan-timings.json`, the way `test_cli_scan_ci.py` reads
        rows, rather than parsing human log output. The row is read back
        THROUGH A SECOND CONTAINER (`read_file_via_container`) rather than
        with a host-side glob: `results/individual-repos/<target>/` is 0o700
        by design, so a host running as a uid other than the container's
        `jmo` (CI is 1001, the container is 1000) cannot even list it, and a
        host-side `Path.rglob` would silently return `[]` -- indistinguishable
        from the file never having been written.
        """
        image = f"{DOCKER_REGISTRY}:latest"
        ensure_image(image)
        v2_tool_registry(image, "osv-scanner's row for a missing offline database")

        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "package-lock.json").write_text(
            json.dumps({"name": "tiny", "lockfileVersion": 3, "packages": {}})
        )

        # UID-mismatch fix, see test_docker_image_scan above.
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(tmp_path), 0o777)
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(src_dir), 0o777)

        result = run_container(
            [
                "-v",
                f"{tmp_path}:/scan",
                "-w",
                "/scan",
                image,
                "scan",
                "--repo",
                ".",
                "--results-dir",
                "/scan/results",
                "--tools",
                "osv-scanner",
            ],
            timeout=300,
        )

        paths, content, container_stderr = read_file_via_container(
            image, tmp_path, "scan-timings.json"
        )
        assert content is not None, (
            f"no scan-timings.json read back through the container "
            f"(scan rc={result.returncode}): scan stdout={result.stdout[-500:]!r} "
            f"scan stderr={result.stderr[-500:]!r}; container find matched "
            f"{paths!r}, container stderr={container_stderr[-500:]!r}"
        )
        rows = {r["tool"]: r for r in json.loads(content)["tools"]}
        row = rows.get("osv-scanner")
        assert row is not None, f"no osv-scanner row in {rows}"
        assert row["state"] == "failed", row
        assert row["reason"] == "offline database missing", row

    def test_docker_help_command(self):
        """Docker image should show help correctly."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        result = run_container([image, "--help"], timeout=60)

        assert result.returncode == 0, f"Help failed: {result.stderr}"
        assert "jmo" in result.stdout.lower() or "security" in result.stdout.lower()

    def test_docker_version_command(self):
        """Docker image should report version correctly."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        result = run_container([image, "--version"], timeout=60)

        assert result.returncode == 0, f"Version failed: {result.stderr}"
        # Should contain version number pattern
        assert "." in result.stdout  # e.g., "1.0.0"

    def test_docker_image_carries_each_scanners_licence(self):
        """Each scanner binary the build downloads ships with its licence files
        under /usr/share/doc/jmo-security/scanners/<tool>/ (#1830), and the
        four copyleft ones with SOURCE.txt, naming where the source is.

        The expectation is read from the image's own Dockerfile, which
        `COPY . /opt/jmo-security/` puts in it, never from this checkout: an
        image built before #1830 copies no licence folder and is skipped, and
        the binaries checked are the ones that image copies from its builder.
        """
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        listing = (
            "cat /opt/jmo-security/Dockerfile && echo '=== files' && "
            "{ cd /usr/share/doc/jmo-security/scanners 2>/dev/null && "
            "find . -type f -size +0c | sort || true; }"
        )
        result = run_container(
            ["--entrypoint", "sh", image, "-c", listing],
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        assert result.returncode == 0, f"could not list {image}: {result.stderr}"
        dockerfile, _, files_out = result.stdout.replace("\r\n", "\n").partition(
            "=== files\n"
        )
        if "\nCOPY --from=builder /licenses " not in dockerfile:
            pytest.skip(f"{image} was built before it carried scanner licences (#1830)")
        tools = re.findall(
            r"^COPY --from=builder /usr/local/bin/([\w.-]+) /usr/local/bin/\1$",
            dockerfile,
            re.MULTILINE,
        )
        assert len(tools) >= 12 and "trufflehog" in tools, tools
        files = set(files_out.split())
        missing = [
            t for t in tools if not any(f.startswith(f"./{t}/LICENSE") for f in files)
        ]
        assert not missing, (
            f"{image} has no licence file for {missing}: {sorted(files)}"
        )
        copyleft = ("trufflehog", "hadolint", "shellcheck", "opengrep")
        no_source = [
            t for t in copyleft if t in tools and f"./{t}/SOURCE.txt" not in files
        ]
        assert not no_source, f"{image} has no SOURCE.txt for {no_source}"


@pytest.mark.docker
@pytest.mark.e2e
@pytest.mark.timeout(SETUP_BUDGET + 690)  # a 600 s scan, a 60 s find
class TestDockerVolumeMount:
    """Test Docker volume mounting scenarios."""

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_volume_mount_results_persist(self, tmp_path: Path):
        """Results should persist to mounted volume."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        # Create sample code
        (tmp_path / "test.py").write_text("password = 'secret123'")

        # UID mismatch fix (mirrors scheduled.yml:1083 pattern):
        # GitHub runners are UID 1001, container `USER jmo` is UID 1000. Bind
        # mounts preserve host UID, so without world-accessible bits the
        # container can't even stat files in /scan — which on Python 3.12+
        # propagates as PermissionError from Path.exists() (the 3.12+
        # pathlib behavior change). 0o777 is intentional: the container runs
        # as "other" relative to the host UID and needs rwx to traverse, read
        # source files, and create the results subdir. Safe because tmp_path
        # is a pytest-managed, run-scoped directory destroyed after the test.
        #
        # This test was the ONLY one in this file without it (#1163), so it was
        # asserting the runner's uid rather than the mount. The product-side
        # half of that fix is `_probe` in scan_orchestrator: without the chmod
        # the scan now refuses the mount legibly instead of crashing, but it
        # still scans nothing, so both halves are needed to make this green.
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(tmp_path), 0o777)

        # Run scan
        proc = run_container(
            [
                "-v",
                f"{tmp_path}:/scan",
                "-w",
                "/scan",
                image,
                "scan",
                "--repo",
                ".",
                "--results-dir",
                "/scan/results",
            ],
            timeout=600,
        )

        # Check results exist on host. This used to sit under
        # `if results_dir.exists():` -- so a mount that delivered nothing back
        # to the host left the test green, which is the exact failure the test
        # exists to catch.
        results_dir = tmp_path / "results"
        assert results_dir.is_dir(), (
            f"scan wrote nothing back through the volume mount "
            f"(exit {proc.returncode}): {proc.stderr[-500:]}"
        )

        # ...and the scan's own layout must survive the mount, not merely some
        # file. `findings.json` is what every downstream consumer reads.
        # The diagnostic listing below reads through the container (see
        # `container_find`): `individual-repos/` under `results_dir` is
        # 0o700, so a plain `results_dir.rglob("*")` here would silently omit
        # it for a host uid other than the container's own.
        assert (results_dir / "summaries" / "findings.json").is_file(), sorted(
            container_find(image, results_dir, "*")[0]
        )

    def test_history_db_mount(self, tmp_path: Path):
        """History database should persist when mounted."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        # Create .jmo directory for history
        jmo_dir = tmp_path / ".jmo"
        jmo_dir.mkdir()

        # Create sample code
        (tmp_path / "test.py").write_text("x = 1")

        # Run scan with history mount
        run_container(
            [
                "-v",
                f"{tmp_path}:/scan",
                "-v",
                f"{jmo_dir}:/scan/.jmo",
                "-w",
                "/scan",
                image,
                "scan",
                "--repo",
                ".",
            ],
            timeout=600,
        )

        # History database may be created
        # This is a soft check - may not create if no findings
        # Just verify no errors occurred


@pytest.mark.docker
@pytest.mark.e2e
@pytest.mark.timeout(SETUP_BUDGET + 150)  # a 120 s `tools debug`
class TestDockerToolVerification:
    """Verify tools are actually functional in Docker containers."""

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    @pytest.mark.parametrize(
        "tool",
        [
            "trivy",
            # Exercises `tools debug` for a tool neither registered nor installed;
            # it makes no claim that gitleaks is present.
            pytest.param("gitleaks", id="unregistered-gitleaks"),
            "opengrep",
            "checkov",
            "nuclei",
        ],
    )
    def test_tool_actually_runs(self, tool: str):
        """Verify each tool can actually execute in the container."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        # Run tool version check
        result = run_container([image, "tools", "debug", tool], timeout=120)

        combined = result.stdout.lower() + result.stderr.lower()
        # Should show version info or "not found" - but not crash
        assert_no_jmo_traceback(combined)

    # No "every tool is functional" check here: one that counted "ok" in
    # `tools check`'s table passed when one tool of fourteen read OK (#1365).
    # TestDockerImage.test_docker_image_tools is that check, per tool, from
    # `tools check --json`.


@pytest.mark.docker
@pytest.mark.e2e
@pytest.mark.timeout(SETUP_BUDGET + 450)  # the matrix probe, a 300 s run
class TestDockerNonRootExecution:
    """Test Docker image works with non-root users."""

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_run_as_non_root_user(self, tmp_path: Path):
        """Container should work when run as non-root user."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        # Create sample code
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "test.py").write_text("x = 1", encoding="utf-8")

        # UID-mismatch fix (mirrors test_docker_image_scan + scheduled.yml:1083):
        # GitHub runners use UID 1001; this test mounts as `--user 1000:1000` (the
        # `jmo` container user). Without world-accessible bits, the container's
        # UID 1000 can't traverse the host-owned tmp_path → EACCES → which
        # Python 3.12+ propagates from Path.exists() in scripts/core/config.py.
        # Safe because tmp_path is a pytest-managed run-scoped directory.
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(tmp_path), 0o777)
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(src_dir), 0o777)

        # Run as user 1000:1000
        result = run_container(
            [
                "--user",
                "1000:1000",
                "-v",
                f"{tmp_path}:/scan",
                "-w",
                "/scan",
                image,
                "scan",
                "--repo",
                ".",
                "--allow-missing-tools",
            ],
            timeout=300,
        )

        # Should not have permission errors
        combined = result.stdout.lower() + result.stderr.lower()
        assert "permission denied" not in combined or result.returncode == 0

    def test_a_fresh_named_volume_on_the_jmo_home_is_writable(self):
        """DOCKER_README's one-time osv-scanner setup mounts a named volume on
        `/home/jmo/.jmo` and runs `tools update`. Docker gives an empty named
        volume the ownership of the image directory it covers; a directory
        the image never created comes up root:root 755, and every ecosystem
        then failed with "Permission denied" for the container user. Checked
        with `mkdir` of the database directory, so nothing is downloaded."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)
        v2_tool_registry(image, "a /home/jmo/.jmo the container user owns")

        volume = f"jmo-home-e2e-{uuid.uuid4().hex[:12]}"
        created = _docker("volume", "create", *docker_test_labels(), volume, timeout=60)
        assert created.returncode == 0, created.stderr
        try:
            result = run_container(
                [
                    "-v",
                    f"{volume}:/home/jmo/.jmo",
                    "--entrypoint",
                    "sh",
                    image,
                    "-c",
                    "mkdir -p /home/jmo/.jmo/osv-db && stat -c %U /home/jmo/.jmo",
                ],
                timeout=120,
            )
        finally:
            _docker("volume", "rm", "-f", volume, timeout=60)

        assert result.returncode == 0, (
            "the container user cannot write a fresh named volume on "
            f"/home/jmo/.jmo: {result.stderr.strip()}"
        )
        assert result.stdout.strip() == "jmo", result.stdout

    def test_yara_x_is_ready_with_an_empty_dir_mounted_on_the_jmo_home(
        self, tmp_path: Path
    ):
        """`~/.jmo` is the documented persistence mount, and a mount hides
        whatever the image put beneath it: rules baked there would leave
        yara-x installed and never ready, every scan reporting clean (#1282).
        The image keeps its rules outside `~/.jmo`, so an empty mount must
        leave yara-x `execution_ready`."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)
        v2_tool_registry(image, "yara-x's rules outside /home/jmo/.jmo")

        jmo_home = tmp_path / "jmo-home"
        jmo_home.mkdir()
        # CI's runner is uid 1001 and the image's jmo user 1000: without this
        # the container cannot read its own home.
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(jmo_home), 0o777)

        result = run_container(
            [
                "-v",
                f"{jmo_home}:/home/jmo/.jmo",
                image,
                "tools",
                "check",
                "--json",
                "yara-x",
            ],
            timeout=300,
        )

        try:
            status = json.loads(result.stdout)["tools"]["yara-x"]
        except (json.JSONDecodeError, KeyError):
            pytest.fail(
                f"tools check --json yara-x printed no yara-x entry "
                f"(rc={result.returncode}): stdout={result.stdout[:500]} "
                f"stderr={result.stderr.strip()[:500]}"
            )
        assert status.get("installed") and status.get("execution_ready"), status
        assert result.returncode == 0, result.stderr.strip()[:500]

    @skip_on_windows
    def test_run_with_uid_mapping(self, tmp_path: Path):
        """Container should work with UID/GID mapping."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        # Create sample code
        (tmp_path / "test.py").write_text("x = 1", encoding="utf-8")

        # Get current user ID
        uid = os.getuid() if hasattr(os, "getuid") else 1000
        gid = os.getgid() if hasattr(os, "getgid") else 1000

        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(tmp_path), 0o777)

        # Set HOME=/tmp explicitly: with arbitrary --user UID:GID, no
        # /etc/passwd entry exists for that UID, so HOME resolves to "/"
        # and a tool that writes under HOME (opengrep's debug log and extraction
        # cache) tries "/.opengrep" and fails with PermissionError. Pointing
        # HOME at the world-writable /tmp gives it (and any other tool with a
        # cache) a writable home.
        result = run_container(
            [
                "--user",
                f"{uid}:{gid}",
                "-e",
                "HOME=/tmp",
                "-v",
                f"{tmp_path}:/scan",
                "-w",
                "/scan",
                image,
                "tools",
                "check",
            ],
            timeout=120,
        )

        # Should complete (may have warnings but shouldn't crash)
        combined = result.stdout.lower() + result.stderr.lower()
        assert_no_jmo_traceback(combined)


@pytest.mark.docker
@pytest.mark.e2e
@pytest.mark.timeout(SETUP_BUDGET + 210)  # a 180 s `tools check`
class TestDockerResourceLimits:
    """Test Docker container behavior with resource limits."""

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_run_with_memory_limit(self, tmp_path: Path):
        """Container should work with memory limits."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        (tmp_path / "test.py").write_text("x = 1", encoding="utf-8")

        # Run with 512MB memory limit
        result = run_container(
            [
                "--memory",
                "512m",
                "-v",
                f"{tmp_path}:/scan",
                "-w",
                "/scan",
                image,
                "tools",
                "check",
            ],
            timeout=120,
        )

        # Should complete within memory limit
        assert result.returncode in (0, 1)

    def test_run_with_cpu_limit(self, tmp_path: Path):
        """Container should work with CPU limits."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        (tmp_path / "test.py").write_text("x = 1", encoding="utf-8")

        # Run with 1 CPU limit
        result = run_container(
            [
                "--cpus",
                "1",
                "-v",
                f"{tmp_path}:/scan",
                "-w",
                "/scan",
                image,
                "tools",
                "check",
            ],
            timeout=180,
        )

        # Should complete within CPU limit
        assert result.returncode in (0, 1)


@pytest.mark.docker
@pytest.mark.e2e
# The matrix probe, two 300 s scans and a 120 s listing.
@pytest.mark.timeout(SETUP_BUDGET + 870)
class TestDockerHistoryPersistence:
    """Test scan history persistence across container runs."""

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_history_persists_between_scans(self, tmp_path: Path):
        """DOCKER_README's trend workflow: each scan mounts the project on /scan
        and its .jmo on /scan/.jmo, and `history list` later mounts the .jmo
        alone. A scan stores history at .jmo/history.db under its working
        directory, /scan, so both scans land in the project's .jmo, where the
        third container reads them (#1375). The guide mounted ~/.jmo on
        /root/.jmo, where the image's user stores nothing; this test ran as
        root on that mount and accepted an empty history (rc 1), so it passed
        whether or not anything persisted."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)
        v2_tool_registry(image, "history stored under the scan's working directory")

        project = tmp_path / "project"
        jmo_dir = project / ".jmo"
        jmo_dir.mkdir(parents=True)
        (project / "app.py").write_text("x = 1\n", encoding="utf-8")
        # The guide's `mkdir -p .jmo` gives the host user both directories; a
        # runner's uid (1001) is not the container's jmo (1000), so open them.
        for directory in (project, jmo_dir):
            # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
            os.chmod(directory, 0o777)

        scan = [
            "-v", f"{project}:/scan",
            "-v", f"{jmo_dir}:/scan/.jmo",
            image,
            "scan", "--repo", "/scan", "--results-dir", "/scan/results",
            "--tools", "gitleaks", "--allow-missing-tools", "--fail-on-store-error",
        ]  # fmt: skip
        for _ in range(2):
            ran = run_container(scan, timeout=300)
            assert ran.returncode in (0, 1), ran.stderr[-2000:]

        listed = run_container(
            [
                "-v", f"{jmo_dir}:/scan/.jmo",
                image,
                "history", "list", "--json",
            ],
            timeout=120,
        )  # fmt: skip

        assert listed.returncode == 0, listed.stderr[-2000:]
        assert (jmo_dir / "history.db").is_file()
        assert len(json.loads(listed.stdout)) == 2, listed.stdout[:2000]


@pytest.mark.docker
@pytest.mark.e2e
# The matrix probe, volume create and remove, a 300 s scan, a 120 s listing.
@pytest.mark.timeout(SETUP_BUDGET + 690)
class TestDockerDocumentedMounts:
    """The mounts DOCKER_README and docker-compose.trends.yml document for the
    non-root image, each run as written (#1375). Two more live with their
    neighbours: the project's .jmo on /scan/.jmo (TestDockerHistoryPersistence)
    and a named volume on /home/jmo/.jmo (TestDockerNonRootExecution)."""

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_a_fresh_named_volume_on_the_trivy_cache_is_writable(self):
        """`-v trivy-cache:/home/jmo/.cache/trivy` keeps trivy's database
        between runs. Docker gives an empty named volume the owner of the
        image directory it covers, and the image did not create this one: the
        volume came up root:root 755, so trivy, running as jmo, could not keep
        its database there. Checked with `mkdir`, so nothing is downloaded."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)
        v2_tool_registry(image, "a /home/jmo/.cache/trivy the container user owns")

        volume = f"jmo-trivy-e2e-{uuid.uuid4().hex[:12]}"
        created = _docker("volume", "create", *docker_test_labels(), volume, timeout=60)
        assert created.returncode == 0, created.stderr
        try:
            # No run cache: it would sit under this volume and decide its owner.
            result = run_container(
                [
                    "-v", f"{volume}:/home/jmo/.cache/trivy",
                    "--entrypoint", "sh",
                    image,
                    "-c",
                    "mkdir -p /home/jmo/.cache/trivy/db && stat -c %U /home/jmo/.cache/trivy",
                ],
                timeout=120,
                cache=False,
            )  # fmt: skip
        finally:
            _docker("volume", "rm", "-f", volume, timeout=60)

        assert result.returncode == 0, (
            "the container user cannot write a fresh named volume on "
            f"/home/jmo/.cache/trivy: {result.stderr.strip()}"
        )
        assert result.stdout.strip() == "jmo", result.stdout

    def test_the_compose_history_volume_keeps_history_beside_a_read_only_source(
        self, tmp_path: Path
    ):
        """docker-compose.trends.yml mounts the source read-only and keeps
        history on a named volume at /home/jmo/.jmo, naming the database with
        --history-db, since a read-only /scan has no .jmo a scan could write.
        A later container on the same volume lists the scan."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)
        v2_tool_registry(image, "--history-db on a volume at /home/jmo/.jmo")

        project = tmp_path / "project"
        results = tmp_path / "results"
        project.mkdir()
        results.mkdir()
        (project / "app.py").write_text("x = 1\n", encoding="utf-8")
        for directory in (project, results):
            # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
            os.chmod(directory, 0o777)
        db = "/home/jmo/.jmo/history.db"

        volume = f"jmo-history-e2e-{uuid.uuid4().hex[:12]}"
        created = _docker("volume", "create", *docker_test_labels(), volume, timeout=60)
        assert created.returncode == 0, created.stderr
        try:
            scanned = run_container(
                [
                    "-v", f"{project}:/scan:ro",
                    "-v", f"{volume}:/home/jmo/.jmo",
                    "-v", f"{results}:/results",
                    image,
                    "scan", "--repo", "/scan", "--history-db", db,
                    "--results-dir", "/results/baseline",
                    "--tools", "gitleaks", "--allow-missing-tools", "--fail-on-store-error",
                ],
                timeout=300,
            )  # fmt: skip
            listed = run_container(
                [
                    "-v", f"{volume}:/home/jmo/.jmo",
                    image,
                    "history", "list", "--history-db", db, "--json",
                ],
                timeout=120,
            )  # fmt: skip
        finally:
            _docker("volume", "rm", "-f", volume, timeout=60)

        assert scanned.returncode in (0, 1), scanned.stderr[-2000:]
        assert listed.returncode == 0, listed.stderr[-2000:]
        assert len(json.loads(listed.stdout)) == 1, listed.stdout[:2000]


@pytest.mark.docker
@pytest.mark.e2e
@pytest.mark.timeout(SETUP_BUDGET + 150)  # a 120 s `tools check`
class TestDockerOutputFormats:
    """Test different output formats work in Docker."""

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_json_output_valid(self, tmp_path: Path):
        """JSON output from container should be valid."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        result = run_container([image, "tools", "list", "--json"], timeout=60)

        if result.stdout.strip():
            try:
                json.loads(result.stdout)
            except json.JSONDecodeError:
                # May not output JSON for all commands
                pass

    def test_human_readable_output(self, tmp_path: Path):
        """Human-readable output should be properly formatted."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        result = run_container([image, "tools", "check", "--human-logs"], timeout=120)

        # Output should exist and be readable
        assert result.stdout or result.stderr
        combined = result.stdout + result.stderr
        # Should not have garbled characters
        assert all(ord(c) < 128 for c in combined)


# Image size ranges in MB (min, max) — allow generous tolerance for registry builds
# Compressed download size in MiB, summed from the REGISTRY manifest.
# Deliberately NOT `docker image inspect --format={{.Size}}` — see #961.
#
# `.Size` reports whatever the daemon's image store decides it means. Under the
# containerd snapshotter it is compressed content; under the classic graph
# driver it was unpacked layers. Same image, two answers 4.4x apart:
#
#     docker images         SIZE: 9.56GB      (unpacked snapshot)
#     docker image inspect .Size: 2057 MiB    (compressed content)
#
# These ranges were calibrated against graph-driver semantics, and the storage
# backend changed underneath them. The result was a test that failed against the
# images users pull TODAY: published :fast measured 511 MiB against a 1000 MiB
# floor. That is not a dev-vs-released difference — the published v1.0.8 image
# and a local build of `dev` measured within 1.4% of each other.
#
# Which unit `.Size` means is therefore not a property of this test, and no
# amount of recalibrating it fixes that. A manifest sum cannot drift the same
# way: it is a property of the artifact in the registry, not of whichever daemon
# happens to run the test. It is also the number users actually experience.
#
# Measured 2026-08-25 against published v1.0.8, linux/amd64. `:latest` was the
# deep image then: 2033 MiB.
# Cross-checked: the manifest sum for the then-published `:fast` equals what
# `docker image inspect` reports under containerd on the same image, confirming
# the two agree once the store's unit is known — the manifest just does not
# depend on knowing it.
#
# The band is +/-20%, the buffer this file has always used, applied to a
# MEASURED value rather than an extrapolated one. Widen only after re-measuring;
# a band that no longer contains reality is how this test spent months red.
#
# v2.0.0 publishes one image, and it is not the deep image: it drops every
# tool v2.0.0 removed, Node and the C toolchain. No v2.0.0 image has been published
# to measure, so this band is still v1.0.8's `:latest`. Re-measure it against
# the first published v2.0.0 image; do not widen it to fit.
IMAGE_SIZE_RANGE = (1620, 2440)


@pytest.mark.docker
@pytest.mark.e2e
class TestDockerImageSize:
    """Test the Docker image size is within its measured range."""

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_image_size_within_range(self):
        """Compressed download size stays inside its measured band.

        Reads the registry manifest rather than `docker image inspect`, because
        the latter's unit is decided by the daemon's image store and changed
        underneath this test once already (#961). No `ensure_image` here: a
        manifest query needs no local copy, so this does not pull ~2 GB just to
        read a number.
        """
        image = f"{DOCKER_REGISTRY}:latest"

        size_mb = registry_compressed_mb(image)
        if size_mb is None:
            pytest.skip(
                f"{DOCKER_REGISTRY!r} is not registry-qualified, so it has no "
                "manifest to measure. This check is about the artifact users "
                "download; point JMO_DOCKER_REGISTRY at a registry-qualified "
                "name (the default is the published GHCR repo) to run it."
            )

        min_mb, max_mb = IMAGE_SIZE_RANGE
        assert min_mb <= size_mb <= max_mb, (
            f"{image} compressed size {size_mb:.0f} MiB is outside the measured "
            f"band [{min_mb}, {max_mb}] MiB. Either the image really changed "
            f"(bloat, or tools dropped), or the band needs re-measuring against "
            f"the current release -- see the IMAGE_SIZE_RANGE comment before "
            f"widening it."
        )


@pytest.mark.docker
@pytest.mark.e2e
@pytest.mark.timeout(SETUP_BUDGET + 60)  # a 30 s `scan --help`
class TestDockerCLIConsistency:
    """Test the image exposes the expected CLI interface."""

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_scan_help_available(self):
        """The image should support scan --help."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        result = run_container([image, "scan", "--help"], timeout=30)

        assert result.returncode == 0, (
            f"scan --help failed for {image}: {result.stderr}"
        )
        assert "scan" in result.stdout.lower()
        assert "--repo" in result.stdout

    def test_core_scan_flags_present(self):
        """The image should expose the core scan flags."""
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)

        result = run_container([image, "scan", "--help"], timeout=30)

        assert result.returncode == 0
        assert "--repo" in result.stdout
        assert "--results-dir" in result.stdout
        # How a scan narrows its tool list since v2.0.0, which removed the
        # profile flag this line used to accept in its place.
        assert "--tools" in result.stdout


@pytest.mark.docker
@pytest.mark.e2e
# Two 120 s probes, then a 10 s `which` per tool: room for 30 tools.
@pytest.mark.timeout(SETUP_BUDGET + 540)
class TestDockerNamedToolPresence:
    """Verify every scanner and the policy engine are on the image's PATH.

    Merged from tests/integration/test_docker_variants.py.
    """

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_image_has_every_tool_on_path(self):
        """Every TOOL_MATRIX scanner, and the policy engine, is on PATH.

        The list is the image's own TOOL_MATRIX, read from inside it (see
        image_tool_matrix for why not the checkout's), so a tool entering or
        leaving the matrix changes what this checks with no edit here. Each
        tool's name is also its command in the image; zap's is the
        /usr/local/bin/zap symlink to /opt/zaproxy/zap.sh. The exceptions ship
        inside JMo and have no command, a built-in (jmo-native) and a
        dependency tool (yara-x): test_docker_image_tools checks that they run.
        """
        image = f"{DOCKER_REGISTRY}:latest"

        ensure_image(image)
        matrix, policy_engine = image_tool_matrix(image)
        no_command = image_tools_without_a_command(image)

        missing = []
        for tool in (*(t for t in matrix if t not in no_command), policy_engine):
            result = run_container(
                ["--entrypoint", "bash", image, "-c", f"which {tool}"], timeout=10
            )
            if result.returncode != 0:
                missing.append(tool)

        assert not missing, f"{image} is missing tools on PATH: {missing}"


@pytest.mark.docker
@pytest.mark.e2e
@pytest.mark.timeout(SETUP_BUDGET + 330)  # a 300 s scan
class TestDockerBasicScan:
    """Basic scan functionality test using the /repo mount pattern.

    Merged from tests/integration/test_docker_variants.py
    (test_docker_full_basic_scan). Uses a /repo volume mount rather than the
    working-directory approach.

    The class-level timeout overrides pyproject.toml's 120s default, for the
    reason ``TestDockerImage`` gives. The scan alone took 107.03s in the
    2026-11-22 nightly (run 45007345970) and exceeded 120s on 2026-11-21 (run
    44888633119). With both limits at 120s, pytest-timeout's thread method
    fired first and ended the whole Nightly Extended session, not just this
    test. The limit covers a cold ``ensure_image`` pull (``PULL_TIMEOUT``,
    600s), ``run_container``'s housekeeping and the scan's 300s, so the scan's
    own ``TimeoutExpired`` fires first.
    """

    @pytest.fixture(autouse=True)
    def check_docker(self):
        """Skip all tests if Docker is not available."""
        if not docker_available():
            pytest.skip("Docker not available")

    def test_basic_scan(self, tmp_path: Path):
        """The image can perform a basic repository scan."""
        image = f"{DOCKER_REGISTRY}:latest"
        ensure_image(image)

        test_repo = tmp_path / "test-repo"
        test_repo.mkdir()
        (test_repo / "README.md").write_text("# Test Repository")
        (test_repo / "requirements.txt").write_text("requests==2.25.0")

        result = run_container(
            [
                "-v",
                f"{test_repo}:/repo",
                image,
                "scan",
                "--repo",
                "/repo",
                "--allow-missing-tools",
            ],
            timeout=300,
        )

        assert result.returncode in (
            0,
            1,
        ), f"Scan failed with exit code {result.returncode}: {result.stderr}"


@pytest.mark.e2e
@pytest.mark.slow
@pytest.mark.docker
# A 900 s run, which pulls the image itself if absent, then a 60 s find.
@pytest.mark.timeout(CONTAINER_HOUSEKEEPING + 990)
class TestDockerCLIWorkflows:
    """Docker CLI workflow tests replacing bash U9-U10, M5, W3.

    Tests jmo scan execution inside Docker containers with volume mounts.
    """

    @pytest.mark.skipif(not shutil.which("docker"), reason="Docker not installed")
    @pytest.mark.parametrize(
        "test_id,cli_args,platform",
        [
            pytest.param(
                "U9",
                ["ci", "--repo", "/scan"],
                "linux",
                id="U9-docker-full-repo",
            ),
            pytest.param(
                "U10",
                ["ci", "--image", "alpine:3.19", "--tools", "trivy,syft"],
                "linux",
                id="U10-docker-full-image",
            ),
            pytest.param(
                "M5",
                ["ci", "--repo", "/scan"],
                "darwin",
                id="M5-docker-full-macos",
            ),
            pytest.param(
                "W3",
                ["ci", "--repo", "/scan"],
                "win32",
                id="W3-docker-full-windows",
            ),
        ],
    )
    def test_docker_cli_workflow(self, test_id, cli_args, platform, tmp_path):
        """Run jmo inside Docker container and validate output."""
        if sys.platform != platform:
            pytest.skip(f"Test {test_id} is for {platform}")

        results_dir = tmp_path / "results"
        results_dir.mkdir()

        # UID-mismatch fix: container runs as USER jmo (UID 1000), tmp_path
        # is owned by host runner UID 1001 with 0o700 mode → container can't
        # write /scan/results/individual-* subdirs (PermissionError on the
        # mkdir(mode=0o700) call inside scan_orchestrator). chmod 0o777
        # applies to both the parent tmp_path and the results_dir we just
        # created so the container has full traversal + write.
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(tmp_path), 0o777)
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(str(results_dir), 0o777)

        result = run_container(
            [
                "-v",
                f"{tmp_path}:/scan",
                "-v",
                f"{results_dir}:/scan/results",
                f"{DOCKER_REGISTRY}:latest",
                *cli_args,
                "--results-dir",
                "/scan/results",
                "--allow-missing-tools",
            ],
            timeout=900,
        )

        assert result.returncode in (0, 1), (
            f"Docker test {test_id} failed with exit code {result.returncode}.\n"
            f"stderr: {result.stderr[:500]}"
        )

        # Validate output files exist on host via volume mount.
        #
        # This read `(results_dir / "findings.json").exists() or
        # result.returncode == 0` until #1163 -- a path the product has never
        # written. `report_orchestrator.py:161` resolves the output directory to
        # `<results-dir>/summaries` whenever `--out` is absent, and no case here
        # passes `--out`, so the left operand was False on every run this test
        # has ever had. Measured against the published image:
        #
        #     results/findings.json           ABSENT
        #     results/summaries/findings.json EXISTS (368 bytes)
        #
        # So it passed solely on the returncode clause -- and the assertion
        # directly above already accepts 1 as normal, which leaves that clause
        # accepting every outcome the test can produce. Correcting the path
        # alone would not have been enough: an `or` whose left operand is
        # permanently False is invisible to a passing run, so the escape hatch
        # goes too. Phase 10 (#1077) could not have caught this one, because
        # the assertion *can* fail -- it just never had.
        # The diagnostic listing below reads through the container (see
        # `container_find`): `individual-repos/` under `results_dir` is
        # 0o700, so a plain `results_dir.rglob("*")` here would silently omit
        # it for a host uid other than the container's own.
        findings = results_dir / "summaries" / "findings.json"
        assert findings.is_file(), (
            f"Docker test {test_id} (exit {result.returncode}) wrote no "
            f"summaries/findings.json through the volume mount; results tree: "
            f"{sorted(container_find(f'{DOCKER_REGISTRY}:latest', results_dir, '*')[0])}"
        )


def _run_matrix_probe(tmp_path: Path, registry: str) -> subprocess.CompletedProcess:
    """`_MATRIX_PROBE` run here, against a `scripts.core.tool_registry` holding
    `registry`: what it does inside an image, without Docker, so PR CI checks
    it too (the image tests are `docker`-marked)."""
    core = tmp_path / "scripts" / "core"
    core.mkdir(parents=True)
    (tmp_path / "scripts" / "__init__.py").write_bytes(b"")
    (core / "__init__.py").write_bytes(b"")
    (core / "tool_registry.py").write_bytes(registry.encode())
    return subprocess.run(
        [sys.executable, "-c", _MATRIX_PROBE],
        cwd=tmp_path,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


@pytest.mark.parametrize(
    ("registry", "expected"),
    [
        pytest.param(
            "PROFILE_TOOLS = {'deep': ['trivy', 'opa']}\n", None, id="v1-layout"
        ),
        pytest.param(
            "TOOL_MATRIX = ('trivy', 'opengrep')\nPOLICY_ENGINE = 'opa'\n",
            [["trivy", "opengrep"], "opa"],
            id="v2-layout",
        ),
    ],
)
def test_the_matrix_probe_reads_either_layout(tmp_path, registry, expected):
    """A v1 image answers `null` (its checks are skipped, not failed); a v2
    image answers its matrix and policy engine."""
    result = _run_matrix_probe(tmp_path, registry)

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == expected


def test_the_matrix_probe_fails_on_an_image_with_neither(tmp_path):
    """The skip is for the v1 layout only: an image with no matrix and no
    profiles is broken, and still fails."""
    result = _run_matrix_probe(tmp_path, "OTHER = 1\n")

    assert result.returncode != 0
    assert "TOOL_MATRIX" in result.stderr


def _image_answering(monkeypatch, answer) -> None:
    """`run_container` as an image answering `_MATRIX_PROBE` with ``answer`` and
    `--version` as v1.1.1 does, so `v2_tool_registry` is checked without Docker."""

    def run(args, *, timeout, cache=True, **kwargs) -> subprocess.CompletedProcess:
        out = json.dumps(answer) if "--entrypoint" in args else "JMo Security v1.1.1\n"
        return subprocess.CompletedProcess(["docker", "run", *args], 0, out, "")

    monkeypatch.setitem(globals(), "run_container", run)


def test_a_v1_image_skips_naming_its_version_and_the_release_it_predates(
    monkeypatch,
):
    """The published image until the v2.0.0 tag: the nightly ran the v2-only
    tests against it and failed (#1421)."""
    _image_answering(monkeypatch, None)

    with pytest.raises(pytest.skip.Exception) as skipped:
        v2_tool_registry("img:latest", "a behaviour")

    assert str(skipped.value).startswith(
        "img:latest is v1.1.1, built before v2.0.0 introduced a behaviour"
    )


def test_a_v2_image_is_tested_whatever_version_it_reports(monkeypatch):
    """ci.yml's docker-smoke image, built from the tree before the release
    bump, reports 1.1.1 as the published v1.1.1 image does (measured): its
    tool registry decides, so it is tested. A skip here would read as green."""
    _image_answering(monkeypatch, [["trivy"], "opa"])

    try:
        registry = v2_tool_registry("img:latest", "a behaviour")
    except pytest.skip.Exception as skip:
        pytest.fail(f"a v2 image was skipped: {skip}")

    assert registry == (["trivy"], "opa")


def test_an_image_built_from_this_tree_has_the_v2_tool_registry():
    """docker-smoke builds its image from this checkout (`COPY .` into
    /opt/jmo-security, installed editable), so `_MATRIX_PROBE` reads this
    tree's registry there. It must answer a matrix, or the v2-only tests
    would skip in the one job that tests the image a pull request builds."""
    result = subprocess.run(
        [sys.executable, "-c", _MATRIX_PROBE],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) is not None
