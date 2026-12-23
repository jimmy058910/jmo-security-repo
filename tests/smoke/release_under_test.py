"""What the smoke tests share: which release they test, the wait, the install and the scan.

Five environment variables say what to test. They are read here and nowhere else.

    JMO_SMOKE_VERSION  The version that must be found, such as 2.0.0.
                       Not set: every smoke test skips.
    JMO_SMOKE_WAIT     Seconds to keep asking PyPI for it. Not set: ask once.
    JMO_SMOKE_WHEEL    A wheel file to install instead of the one on PyPI.
    JMO_SMOKE_IMAGE    The image to test.
                       Not set: ghcr.io/jimmy058910/jmo-security:<version>.
    JMO_SMOKE_REF      The git ref the two guides are read at. Not set: v<version>.

One that is set but empty is an error: a broken workflow expression gives that,
and to read it as "not set" would skip the tests or test something else.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

PACKAGE = "jmo-security"

RETRY_EVERY = 30
INSTALL_TIMEOUT = 600
PULL_TIMEOUT = 1800
COMMAND_TIMEOUT = 60  # each short command: making the venv, `jmo report`, curl

# The one thing in the repository the scan test scans, and the rule that reports it.
PLANTED_FILE = "src/lib/supabase.ts"
PLANTED_RULE = "jmo.supabase.service-role-key-in-client-code"

# What tells `jmo --help` from `jmo scan --help`. A unit test reads both from the
# real parser: a wrong text here would turn a healthy release red.
TOP_HELP = ("usage: jmo [-h]", "JMo Security Audit Suite")
SCAN_HELP = ("usage: jmo scan [-h]", "--skip-tools")


@dataclass(frozen=True)
class Release:
    version: str
    wait: int
    wheel: Path | None
    image: str
    ref: str


class BadSetting(ValueError):
    """A JMO_SMOKE_* variable is set to something no run can mean."""


def read_settings(environ: Mapping[str, str]) -> Release | None:
    """The release to test, or None when JMO_SMOKE_VERSION is not set."""
    names = [f"JMO_SMOKE_{n}" for n in ("VERSION", "WAIT", "WHEEL", "IMAGE", "REF")]
    asked = {name: environ.get(name) for name in names}
    for name, value in asked.items():
        if value is not None and not value.strip():
            raise BadSetting(f"{name} is set but empty")
    version, wait, wheel, image, ref = asked.values()
    if version and not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise BadSetting(f"JMO_SMOKE_VERSION is not a version X.Y.Z: {version!r}")
    if wait and not re.fullmatch(r"[0-9]+", wait):
        raise BadSetting(f"JMO_SMOKE_WAIT is not a whole number of seconds: {wait!r}")
    if wheel and not Path(wheel).is_file():
        raise BadSetting(f"JMO_SMOKE_WHEEL is not a file: {wheel!r}")
    if version is None:
        return None
    return Release(
        version=version,
        wait=int(wait or 0),
        wheel=Path(wheel).absolute() if wheel else None,
        image=image or f"ghcr.io/jimmy058910/{PACKAGE}:{version}",
        ref=ref or f"v{version}",
    )


def time_limit(wait: int) -> int:
    """Seconds one test may take, its module's fixtures included: the whole wait
    and a last install, or the pull, and ten minutes for the short commands
    around them. pytest-timeout ends the whole run, so every limit inside a test
    must be reached first."""
    return max(wait + INSTALL_TIMEOUT, PULL_TIMEOUT) + 600


def keep_trying(
    command: Callable[[], subprocess.CompletedProcess[str]],
    failure: str,
    wait: int,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], object] = time.sleep,
) -> subprocess.CompletedProcess[str]:
    """What `command` gives once it exits 0. It is tried again every 30 seconds
    until `wait` seconds have passed, since PyPI can serve its old list for some
    minutes after a publish. A try that hits its own time limit is a failed try."""
    start, tries = clock(), 0
    while True:
        tries += 1
        try:
            result = command()
            if result.returncode == 0:
                return result
            error = result.stderr
        except subprocess.TimeoutExpired as expired:
            error = str(expired)
        waited = clock() - start
        if waited >= wait:
            pytest.fail(
                f"{failure}. Tries: {tries}. Seconds waited: {waited:.0f} of {wait}. "
                f"The last error ends:\n{error.strip()[-2000:]}",
                pytrace=False,
            )
        sleep(min(RETRY_EVERY, wait - waited))


def must_print(asked: str, what: str, ran: subprocess.CompletedProcess[str]) -> None:
    """Fail unless `what` printed exactly `asked`, the version, and exited 0. The
    fixtures check this first, so no test is handed another version."""
    found = ran.stdout.strip()
    if ran.returncode != 0 or found != asked:
        pytest.fail(
            f"asked for {asked!r}, and {what} says {found!r} "
            f"(exit code {ran.returncode}). {ran.stderr}",
            pytrace=False,
        )


def run_at_home(
    home: Path, argv: Sequence[str | Path], timeout: float
) -> subprocess.CompletedProcess[str]:
    """Run `argv` in `home`, as its home folder too, and without PYTHONPATH: JMo
    writes to `~/.jmo`, and PYTHONPATH could make it import this checkout."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    return subprocess.run(
        [str(arg) for arg in argv],
        cwd=home,
        env={**env, "HOME": str(home), "USERPROFILE": str(home)},
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


@dataclass(frozen=True)
class Installed:
    """The release in a virtual environment of its own."""

    home: Path
    programs: Path  # the environment's bin/, or Scripts/ on Windows

    def run(self, program: str, *args: str) -> subprocess.CompletedProcess[str]:
        return run_at_home(self.home, [self.programs / program, *args], COMMAND_TIMEOUT)

    def distribution(self) -> subprocess.CompletedProcess[str]:
        """The name and the version that this environment's Python finds."""
        ask = (
            "from importlib.metadata import distribution as d; "
            f"print(d('{PACKAGE}').metadata['Name'], d('{PACKAGE}').version)"
        )
        return self.run("python", "-c", ask)


def install(release: Release, folder: Path) -> Installed:
    """Install exactly this release, from its wheel file or from PyPI."""
    home, venv = folder / "home", folder / "venv"
    home.mkdir()
    made = run_at_home(home, [sys.executable, "-m", "venv", venv], COMMAND_TIMEOUT)
    assert made.returncode == 0, f"no virtual environment: {made.stdout}{made.stderr}"
    installed = Installed(home, venv / ("Scripts" if os.name == "nt" else "bin"))
    source = str(release.wheel or f"{PACKAGE}=={release.version}")
    # Without the version check, pip's last lines are its error, not a notice.
    options = ["--no-cache-dir", "--disable-pip-version-check"]
    pip = [installed.programs / "python", "-m", "pip", "install", *options, source]
    keep_trying(
        lambda: run_at_home(home, pip, INSTALL_TIMEOUT),
        f"{PACKAGE} {release.version} could not be installed from {source}",
        wait=0 if release.wheel else release.wait,
    )
    return installed


def check_a_scan_finds_the_planted_key(jmo: Sequence[str | Path], folder: Path) -> None:
    """Scan a small repository with `jmo` and report, both in `folder`, and fail
    unless each command writes a report with the one thing that is wrong in it. The
    scanner is jmo-native, which is part of the package, so nothing is downloaded."""
    planted = folder / "repo" / PLANTED_FILE
    planted.parent.mkdir(parents=True)
    planted.write_text(
        "export const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n", encoding="utf-8"
    )
    config, results = folder / "jmo.yml", folder / "results"
    config.write_text("outputs: [json]\n", encoding="utf-8")

    scan = [*jmo, "scan", "--repo", folder / "repo", "--tools", "jmo-native"]
    scan += ["--results-dir", results, "--config", config]
    scan += ["--history-db", folder / "history.db"]
    report = [*jmo, "report", results, "--config", config]
    written = results / "summaries" / "findings.json"
    for name, argv in (("jmo scan", scan), ("jmo report", report)):
        # `jmo scan` writes the report too, and what it wrote must not pass for
        # what `jmo report` writes.
        written.unlink(missing_ok=True)
        ran = run_at_home(folder, argv, COMMAND_TIMEOUT)
        assert ran.returncode == 0, (
            f"`{name}` ended with exit code {ran.returncode}:\n{ran.stdout}{ran.stderr}"
        )
        assert written.is_file(), f"`{name}` wrote no {written}"
        findings = json.loads(written.read_bytes())["findings"]
        found = [(f["ruleId"], f["location"]["path"]) for f in findings]
        assert (PLANTED_RULE, PLANTED_FILE) in found, (
            f"the report that `{name}` wrote holds only {found}"
        )
