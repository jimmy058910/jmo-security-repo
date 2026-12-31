"""The smoke tests of the released package fail on any release but the one asked for.

No workflow ran `tests/smoke`, and each of its eleven tests could pass on an older
release (#1731): the install named no version, the `jmo` tests ran whatever was on
PATH, the image was `:latest`, and the guides were read from `main`. Now
`release.yml`'s job `released-package-smoke` runs them after a release and says
which version to find.

They can only run for real once a release is public. Here they run in a pytest of
their own, in a world of stand-ins: a folder of tiny wheels for pip, and a `docker`
and a `curl` that know what is "published" and refuse what they do not know. That
pytest's PATH is one folder with those two and nothing else, so it cannot reach a
real one. The stand-in `jmo` writes the report that the scan test reads, so one more
test calls the scan check with this checkout's own `jmo`.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import NamedTuple

import pytest
import yaml

from scripts.cli.jmo import build_parser
from scripts.dev import require_passed
from tests.smoke import release_under_test as smoke
from tests.smoke import test_released_package as smoke_tests
from tests.unit.test_release_dry_run import (
    DRY_BRANCH,
    PUSH,
    WORKFLOW,
    _bash,
    _jobs,
    _needs,
    _render,
)
from tests.unit.test_require_acceptance import _truthy, evaluate

ROOT = Path(__file__).resolve().parents[2]
JOB = "released-package-smoke"
ASKED, PREVIOUS, NEWER = "2.0.0", "1.9.9", "2.0.1"
IMAGE = "ghcr.io/jimmy058910/jmo-security"
SHA = "21feb8d990b9a7721355a6c5aeeb8bff0004b59b"
DIGEST = "ab" * 32
PREPARE = {**DRY_BRANCH, "inputs.dry_run": False}  # opens the release pull request

on_unix = pytest.mark.skipif(
    sys.platform == "win32",
    reason="the job runs on Linux, and the stand-ins are scripts that start with #!",
)


# --- the settings ---------------------------------------------------------------


def test_without_a_version_there_is_nothing_to_test() -> None:
    assert smoke.read_settings({}) is None
    assert smoke.read_settings({"JMO_SMOKE_WAIT": "900"}) is None


def test_the_version_alone_gives_the_other_four() -> None:
    assert smoke.read_settings({"JMO_SMOKE_VERSION": ASKED}) == smoke.Release(
        version=ASKED, wait=0, wheel=None, image=f"{IMAGE}:{ASKED}", ref=f"v{ASKED}"
    )


def test_each_variable_is_used_as_given(tmp_path, monkeypatch) -> None:
    (tmp_path / "a.whl").touch()
    monkeypatch.chdir(tmp_path)
    asked = {
        "VERSION": ASKED,
        "WAIT": "900",
        "WHEEL": "a.whl",
        "IMAGE": "i",
        "REF": SHA,
    }
    # The wheel's path is absolute: pip runs in another folder.
    assert smoke.read_settings(
        {f"JMO_SMOKE_{name}": value for name, value in asked.items()}
    ) == smoke.Release(ASKED, 900, tmp_path / "a.whl", "i", SHA)


@pytest.mark.parametrize("value", ["", "  "])
@pytest.mark.parametrize("name", ["VERSION", "WAIT", "WHEEL", "IMAGE", "REF"])
def test_a_variable_that_is_set_but_empty_is_an_error(name, value) -> None:
    environ = {"JMO_SMOKE_VERSION": ASKED, f"JMO_SMOKE_{name}": value}
    with pytest.raises(smoke.BadSetting, match=f"JMO_SMOKE_{name} is set but empty"):
        smoke.read_settings(environ)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        *[("VERSION", v) for v in ("v2.0.0", "2.0", "2.0.0rc1", "latest", "2.0.0\n")],
        *[("WAIT", w) for w in ("15m", "-1", "1.5")],
        *[("WHEEL", w) for w in ("no/such.whl", "dist/*.whl", ".")],
    ],
)
def test_a_value_that_means_nothing_is_an_error(name, value) -> None:
    environ = {"JMO_SMOKE_VERSION": ASKED, f"JMO_SMOKE_{name}": value}
    with pytest.raises(smoke.BadSetting, match=f"JMO_SMOKE_{name} is not a "):
        smoke.read_settings(environ)


# --- the wait -------------------------------------------------------------------


class Pypi:
    """A command that fails until its `works_at`-th try, and the clock and the
    sleep to call it with. A loop that never ends fails here and does not hang."""

    def __init__(self, works_at: int | None, takes: int = 0, hangs: bool = False):
        self.works_at, self.takes, self.hangs = works_at, takes, hangs
        self.now, self.tries, self.slept = 1000.0, 0, []

    def __call__(self) -> subprocess.CompletedProcess[str]:
        self.tries += 1
        self.now += self.takes
        if self.tries == self.works_at:
            return subprocess.CompletedProcess(["pip"], 0, "installed", "")
        if self.hangs:
            raise subprocess.TimeoutExpired(["pip"], self.takes)
        error = f"a warning\nERROR: no such version (try {self.tries})\n"
        return subprocess.CompletedProcess(["pip"], 1, "", error)

    def sleep(self, seconds: float) -> None:
        assert len(self.slept) < 100, "it tries for ever"
        self.slept.append(seconds)
        self.now += seconds

    def ask(self, wait: int) -> subprocess.CompletedProcess[str]:
        return smoke.keep_trying(
            self, f"no jmo-security {ASKED}", wait, lambda: self.now, self.sleep
        )

    def refuses(self, wait: int) -> str:
        with pytest.raises(pytest.fail.Exception) as failure:
            self.ask(wait)
        return str(failure.value)


@pytest.mark.parametrize("hangs", [False, True], ids=["fails", "hits-its-limit"])
@pytest.mark.parametrize(("works_at", "slept"), [(1, []), (3, [30, 30])])
def test_a_version_that_appears_is_found(works_at, slept, hangs) -> None:
    pypi = Pypi(works_at, takes=5, hangs=hangs)
    assert pypi.ask(900).stdout == "installed"
    assert (pypi.tries, pypi.slept) == (works_at, slept)


def test_a_version_never_found_says_what_was_tried() -> None:
    pypi = Pypi(works_at=None, takes=5)
    said = pypi.refuses(100)
    # The last try starts when the wait is over: 0, 35, 70 and 100 seconds.
    assert (pypi.tries, pypi.slept) == (4, [30, 30, 25])
    assert said.startswith(f"no jmo-security {ASKED}. ")
    assert "Tries: 4. Seconds waited: 105 of 100." in said
    assert said.endswith("ERROR: no such version (try 4)")


def test_a_wait_of_zero_asks_once() -> None:
    pypi = Pypi(works_at=2)
    assert "Tries: 1. Seconds waited: 0 of 0." in pypi.refuses(0)
    assert pypi.slept == []


def test_pytest_ends_a_smoke_test_only_after_its_own_limits() -> None:
    # pytest-timeout ends the whole run, with no report: the 120 seconds of
    # pyproject.toml cut the image's pull off long before its own limit.
    short = 6 * smoke.COMMAND_TIMEOUT
    for wait in (0, 900, 3600):
        assert smoke.time_limit(wait) > wait + smoke.INSTALL_TIMEOUT + short
        assert smoke.time_limit(wait) > smoke.PULL_TIMEOUT + short
    assert smoke_tests.pytestmark.name == "timeout"
    assert smoke_tests.pytestmark.args[0] >= smoke.time_limit(0)


# --- the smoke tests themselves, in a world of stand-ins --------------------------


def _real_help() -> dict[str, str]:
    """What `jmo --help` and `jmo scan --help` print, from the real parser."""
    parser = build_parser()
    (commands,) = [
        action
        for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    ]
    scan = commands.choices["scan"]
    return {"--help": parser.format_help(), "scan --help": scan.format_help()}


HELP = _real_help()
WHERE = {"path": smoke.PLANTED_FILE}
FINDINGS = [{"ruleId": smoke.PLANTED_RULE, "location": WHERE}]

RECORD = """
import json, os, sys
def record(program, refused=False):
    seen = {n: os.environ.get(n) for n in ("HOME", "USERPROFILE", "PYTHONPATH")}
    seen |= {"program": program, "args": sys.argv[1:], "cwd": os.getcwd()}
    with open(os.environ["STAND_IN_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps(seen | {"refused": refused}) + "\\n")
def refuse(program):
    record(program, refused=True)
    sys.exit(f"the stand-in {program} does not know {sys.argv[1:]}")
"""

FAKE_JMO = """
def write_report(results):
    os.makedirs(os.path.join(results, "summaries"), exist_ok=True)
    with open(os.path.join(results, "summaries", "findings.json"), "w") as out:
        json.dump({"findings": FINDINGS}, out)
def main():
    args, helps = sys.argv[1:], json.loads(os.environ["STAND_IN_HELP"])
    if " ".join(args) in helps:
        print(helps[" ".join(args)])
    elif args == ["--version"]:
        print("JMo Security v" + SAYS)
    elif args[:1] == ["scan"] and "jmo-native" in args:
        write_report(args[args.index("--results-dir") + 1])
    elif args[:1] == ["report"]:
        write_report(args[1])
    else:
        refuse("jmo")
    record("jmo")
"""

FAKE_DOCKER = """
args, images = sys.argv[1:], json.loads(os.environ["STAND_IN_IMAGES"])
# What tests/conftest.py does around a Docker test. It ignores the exit code.
if args[:2] in (["volume", "create"], ["ps", "--all"], ["volume", "ls"],
                ["rm", "--force"], ["volume", "rm"]):
    sys.exit(0)
image, command = args[-1], args[1:-1]
if args[0] == "run":
    rest = args[1:]
    while rest[0].startswith("-"):
        rest = rest[1:] if rest[0] == "--rm" else rest[2:]
    image, *command = rest
says = json.loads(os.environ["STAND_IN_HELP"])
says["--version"] = "JMo Security v" + images.get(image, "")
asked = " ".join(command)
if not (args[0] == "pull" and not asked or args[0] == "run" and asked in says):
    refuse("docker")
record("docker")
if image not in images:
    sys.exit(f"manifest unknown: {image}")
if asked:
    print(says[asked])
"""

FAKE_CURL = """
pages = json.loads(os.environ["STAND_IN_PAGES"])
if len(sys.argv) != 3 or sys.argv[1] != "-fsSL":
    refuse("curl")
record("curl")
if sys.argv[2] not in pages:
    print("curl: (22) The requested URL returned error: 404", file=sys.stderr)
    sys.exit(22)
print(pages[sys.argv[2]])
"""

STAND_INS = {"docker": RECORD + FAKE_DOCKER, "curl": RECORD + FAKE_CURL}


def _start(program: Path, answer: str) -> None:
    """Start a stand-in once before it is trusted, and compare what it prints. Only
    a folder in which nothing may be started is a reason to skip: a stand-in with a
    mistake in it fails the test."""
    try:
        ran = subprocess.run(
            [program, "--probe"], capture_output=True, encoding="utf-8", timeout=60
        )
    except PermissionError:
        pytest.skip(f"nothing can be started in {program.parent}: is it noexec?")
    assert (ran.returncode, ran.stdout) == (0, answer), f"{program.name}: {ran}"


def _stand_in(folder: Path, name: str, text: str) -> None:
    """A program `name` in `folder` that runs this Python text. The interpreter is
    named inside the script and not after its `#!`, where a space would break it.

    It gets its name only after it has answered. tests/conftest.py fails a unit test
    whose own process starts anything called `curl` (#994), and that stays so. No
    stand-in reads its own name, so what answered is what the tests then find."""
    script, program = folder.parent / f"{name}.py", folder / f"stand-in-{name}"
    answer = f"the stand-in for {name}\n"
    probe = f"import sys\nif sys.argv[1:] == ['--probe']:\n    sys.exit(print({answer!r}, end=''))\n"
    script.write_text(probe + text, encoding="utf-8")
    run = shlex.join([sys.executable, str(script)])
    folder.mkdir(exist_ok=True)
    program.write_text(f'#!/bin/sh\nexec {run} "$@"\n', encoding="utf-8")
    program.chmod(0o755)
    _start(program, answer)
    program.rename(folder / name)


def _path_of(folder: Path, stand_ins: dict[str, str]) -> str:
    """Put these stand-ins in `folder`, and give the PATH that is this folder alone.

    A path with the separator in it would be several entries, and the machine's own
    docker could be in one of them. Nothing is made or started then. It fails and
    does not skip: a skip would leave the file green with its tests not run."""
    if os.pathsep in str(folder):
        pytest.fail(f"no PATH can be {folder} alone: {os.pathsep!r} separates entries")
    for name, text in stand_ins.items():
        _stand_in(folder, name, text)
    return str(folder)


def _wheel(folder: Path, version: str, says: str) -> Path:
    """A `jmo-security` of this version whose `jmo --version` says `says`."""
    info = f"jmo_security-{version}.dist-info"
    files = {
        "stand_in_jmo.py": f"SAYS = {says!r}\nFINDINGS = {FINDINGS!r}\n{RECORD}{FAKE_JMO}",
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: jmo-security\nVersion: {version}\n",
        f"{info}/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{info}/entry_points.txt": "[console_scripts]\njmo = stand_in_jmo:main\n",
    }
    files[f"{info}/RECORD"] = "".join(f"{name},,\n" for name in files)
    folder.mkdir(exist_ok=True)
    path = folder / f"jmo_security-{version}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as wheel:
        for name, text in files.items():
            wheel.writestr(name, text)
    return path


def _guides(ref: str) -> dict[str, str]:
    base = f"https://raw.githubusercontent.com/jimmy058910/jmo-security-repo/{ref}"
    paths = ("README.md", "docs/USER_GUIDE.md")
    return {f"{base}/{path}": "words " * 400 for path in paths}


def _published(*versions: str) -> dict[str, dict[str, str]]:
    """What the registries hold after these releases, the newest named last. Each
    name is mapped to the version that is behind it."""
    api = "https://pypi.org/pypi/jmo-security"
    return {
        "packages": {v: v for v in versions},
        "images": {f"{IMAGE}:{v}": v for v in versions}
        | {f"{IMAGE}:latest": versions[-1]},
        "answers": {f"{api}/{v}/json": v for v in versions}
        | {f"{api}/json": versions[-1]},
    }


def _answer(version: str) -> str:
    info = {
        "name": "jmo-security",
        "version": version,
        "description_content_type": "text/markdown",
        "description": (ROOT / "README.md").read_text(encoding="utf-8"),
    }
    return json.dumps({"info": info})


class Ran(NamedTuple):
    exit_code: int
    results: dict[str, tuple[str, str]]  # test name -> its state and its message
    asked: list[dict]  # what each stand-in was asked
    report: Path
    output: str

    def named(self, state: str) -> set[str]:
        return {name for name, (was, _) in self.results.items() if was == state}

    def args(self, program: str) -> list[list[str]]:
        return [seen["args"] for seen in self.asked if seen["program"] == program]


@pytest.fixture
def run_smoke(tmp_path: Path):
    """Run `tests/smoke` as the job does, against what `world` says is published."""

    def run(
        world: dict,
        *options: str,
        without: str = "",
        folder: Path = tmp_path,
        **environ: str,
    ) -> Ran:
        stand_ins = {k: v for k, v in STAND_INS.items() if k != without}
        path = _path_of(folder / "programs", stand_ins)
        for version, says in world["packages"].items():
            _wheel(folder / "index", version, says)
        for name in ("tmp", "developer"):
            (folder / name).mkdir()
        log, report = folder / "log", folder / "smoke-junit.xml"
        log.touch()
        pages = {url: _answer(v) for url, v in world["answers"].items()}
        for ref in ("main", f"v{ASKED}", f"v{PREVIOUS}", SHA):
            pages |= _guides(ref)
        # As `_run_probes` in test_disk_floor.py: this process may be an xdist
        # worker with options of its own. A temp folder of its own too: conftest
        # keeps a lock for Docker tests in the machine's.
        dropped = ("PYTEST_ADDOPTS", "PYTEST_XDIST_", "JMO_SMOKE_", "PIP_")
        inherited = {k: v for k, v in os.environ.items() if not k.startswith(dropped)}
        ran = subprocess.run(
            [sys.executable, "-m", "pytest", "tests/smoke", "-m", "smoke", "-v"]
            + [f"--junitxml={report}", "-p", "no:cacheprovider"]
            + [f"--basetemp={folder / 'bt'}", *options],
            cwd=ROOT,
            env={
                **inherited,
                "PATH": path,  # and nothing of this machine
                "TMPDIR": str(folder / "tmp"),
                "HOME": str(folder / "developer"),
                "PYTHONPATH": str(ROOT),
                "PIP_NO_INDEX": "1",
                "PIP_FIND_LINKS": str(folder / "index"),
                "STAND_IN_LOG": str(log),
                "STAND_IN_IMAGES": json.dumps(world["images"]),
                "STAND_IN_PAGES": json.dumps(pages),
                "STAND_IN_HELP": json.dumps(HELP),
                **environ,
            },
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=110,
        )
        output = ran.stdout + ran.stderr
        assert report.is_file(), output
        results = {}
        for case in ET.parse(report).iter("testcase"):
            bad = [c for c in case if c.tag in ("error", "failure", "skipped")]
            state = bad[0].tag if bad else "passed"
            text = f"{bad[0].get('message')}\n{bad[0].text}" if bad else ""
            results[case.get("name")] = (state, text)
        asked = [json.loads(line) for line in log.read_text("utf-8").splitlines()]
        assert [seen for seen in asked if seen["refused"]] == [], output
        return Ran(ran.returncode, results, asked, report, output)

    return run


def _tests(group: type) -> set[str]:
    return {name for name in vars(group) if name.startswith("test_")}


PACKAGE_TESTS = _tests(smoke_tests.TestPyPIPackage)
DOCKER_TESTS = _tests(smoke_tests.TestDockerImages)
PYPI_TESTS = _tests(smoke_tests.TestPyPIMetadata)
GUIDE_TESTS = _tests(smoke_tests.TestDocumentation)
ALL_TESTS = PACKAGE_TESTS | DOCKER_TESTS | PYPI_TESTS | GUIDE_TESTS


@on_unix
@pytest.mark.parametrize("newest", [ASKED, NEWER])
def test_all_eleven_pass_on_the_version_asked_for(run_smoke, tmp_path, newest) -> None:
    """Also when a newer one is out, as in a job run again after a later release."""
    world = _published(*dict.fromkeys([PREVIOUS, ASKED, newest]))
    ran = run_smoke(world, JMO_SMOKE_VERSION=ASKED)

    assert ran.named("passed") == ALL_TESTS and len(ALL_TESTS) == 11, ran.output
    assert ran.exit_code == 0
    assert require_passed.main([str(ran.report), "--max-skipped", "0"]) == 0

    # The image is asked for by this version alone, and pulled once. Its version is
    # read twice: before the image is handed out, and in the test of it.
    image = f"{IMAGE}:{ASKED}"
    pull, *runs = ran.args("docker")
    assert pull == ["pull", image]
    assert [run[run.index(image) :] for run in runs] == [
        [image, "--version"],
        [image, "--version"],
        [image, "--help"],
        [image, "scan", "--help"],
    ]
    # One question for the two metadata tests.
    api = f"https://pypi.org/pypi/jmo-security/{ASKED}/json"
    assert [url for _, url in ran.args("curl")] == [*_guides(f"v{ASKED}"), api]

    # `jmo` ran away from the developer's home and from this checkout.
    # Its version is read twice too, and then it helps, scans and reports.
    homes = [seen for seen in ran.asked if seen["program"] == "jmo"]
    assert len(homes) == 5
    for seen in homes:
        assert seen["HOME"] == seen["USERPROFILE"] == seen["cwd"]
        assert Path(seen["HOME"]).is_relative_to(tmp_path / "bt")
        assert seen["PYTHONPATH"] is None
    assert list((tmp_path / "developer").iterdir()) == []


@on_unix
@pytest.mark.parametrize(
    ("part", "tests", "says"),
    [
        # pip names what it did find, so the message shows the older version.
        pytest.param("packages", PACKAGE_TESTS, f"versions: {PREVIOUS}", id="install"),
        pytest.param("images", DOCKER_TESTS, f"unknown: {IMAGE}:{ASKED}", id="image"),
        pytest.param("answers", PYPI_TESTS, "returned error: 404", id="metadata"),
    ],
)
def test_the_previous_version_alone_is_not_enough(run_smoke, part, tests, says) -> None:
    world = _published(PREVIOUS, ASKED) | {part: _published(PREVIOUS)[part]}
    ran = run_smoke(world, JMO_SMOKE_VERSION=ASKED, JMO_SMOKE_WAIT="1")

    assert ran.named("error") == tests, ran.output
    assert ran.named("passed") == ALL_TESTS - tests
    assert ran.exit_code == 1
    for name in tests:
        _, text = ran.results[name]
        assert ASKED in text and says in text, text
        if part != "images":  # what depends on PyPI waits as long as it was told to
            assert " of 1. The last error ends:" in text, text


@on_unix
def test_the_right_name_on_the_previous_version_is_not_enough(run_smoke) -> None:
    """The wheel, the tag and PyPI's page of 2.0.0 are there. What they hold says
    1.9.9, as when one of the version's copies was not raised."""
    world = _published(ASKED)
    for part in world.values():
        part.update(dict.fromkeys(part, PREVIOUS))
    ran = run_smoke(world, JMO_SMOKE_VERSION=ASKED)

    # No test gets to use them, not even one that would not notice.
    assert ran.named("passed") == GUIDE_TESTS, ran.output
    assert ran.named("error") == ALL_TESTS - GUIDE_TESTS
    for name in ran.named("error"):
        assert ASKED in ran.results[name][1] and PREVIOUS in ran.results[name][1]


@on_unix
@pytest.mark.parametrize("says", [PREVIOUS, ASKED])
def test_a_dry_run_refuses_a_wheel_of_the_previous_version(
    run_smoke, tmp_path, says
) -> None:
    """Also when its `jmo --version` says the right one: the distribution's own
    version is compared too."""
    ran = run_smoke(
        _published(ASKED),
        *("-k", "not TestPyPIMetadata"),
        JMO_SMOKE_VERSION=ASKED,
        JMO_SMOKE_WHEEL=str(_wheel(tmp_path / "dist", PREVIOUS, says)),
    )

    assert ran.named("error") == PACKAGE_TESTS, ran.output
    assert ran.named("passed") == DOCKER_TESTS | GUIDE_TESTS
    wrong = f"the installed distribution says 'jmo-security {PREVIOUS}'"
    assert all(wrong in ran.results[name][1] for name in PACKAGE_TESTS), ran.output


def test_the_help_the_tests_look_for_is_the_real_parsers() -> None:
    top, scan = HELP["--help"], HELP["scan --help"]
    assert [text for text in smoke.TOP_HELP if text not in top] == []
    assert [text for text in smoke.SCAN_HELP if text not in scan] == []
    # And neither passes for the other.
    assert [text for text in smoke.TOP_HELP if text in scan] == []
    assert [text for text in smoke.SCAN_HELP if text in top] == []


@on_unix
@pytest.mark.parametrize(
    ("asked", "answer", "tests"),
    [
        pytest.param(
            "--help",
            f"JMo Security v{ASKED}: usage, scan, report",
            {"test_cli_help_works", "test_docker_image_help_works"},
            id="no-help",
        ),
        pytest.param(
            "scan --help",
            HELP["--help"],
            {"test_docker_scan_help_works"},
            id="top-level-help-for-scan",
        ),
    ],
)
def test_another_text_does_not_pass_for_the_help(
    run_smoke, asked, answer, tests
) -> None:
    helps = json.dumps(HELP | {asked: answer})
    ran = run_smoke(_published(ASKED), JMO_SMOKE_VERSION=ASKED, STAND_IN_HELP=helps)

    assert ran.named("failure") == tests, ran.output
    assert ran.named("passed") == ALL_TESTS - tests


def _decoys(folder: Path) -> tuple[Path, Path]:
    """A folder with a `docker` and a `curl` that only write a mark, and the mark."""
    decoys, mark = folder / "decoys", folder / "reached"
    decoys.mkdir()
    for name in ("docker", "curl"):
        text = f'#!/bin/sh\necho {name} "$@" >> {shlex.quote(str(mark))}\n'
        (decoys / name).write_text(text, encoding="utf-8")
        (decoys / name).chmod(0o755)
    return decoys, mark


@on_unix
def test_the_machines_own_docker_and_curl_are_out_of_reach(
    run_smoke, tmp_path, monkeypatch
) -> None:
    """The stand-in `docker` is left out, and one that leaves a mark is first on
    this process's PATH. The Docker tests skip, as for a developer without it."""
    decoys, mark = _decoys(tmp_path)
    monkeypatch.setenv("PATH", f"{decoys}{os.pathsep}{os.environ['PATH']}")

    ran = run_smoke(_published(ASKED), without="docker", JMO_SMOKE_VERSION=ASKED)

    assert not mark.exists(), mark.read_text(encoding="utf-8")
    assert ran.named("skipped") == DOCKER_TESTS, ran.output
    assert ran.named("passed") == ALL_TESTS - DOCKER_TESTS
    assert ran.exit_code == 0


@on_unix
def test_a_folder_that_cannot_be_all_of_path_fails_before_anything_starts(
    run_smoke, tmp_path
) -> None:
    """As with a TMPDIR of `/var/tmp/build:/usr/bin:tmp`. A PATH of that folder has
    the decoys as an entry of its own, where `/usr/bin` would be."""
    decoys, mark = _decoys(tmp_path)
    folder = Path(f"{tmp_path / 'build'}{os.pathsep}{decoys}{os.pathsep}tmp")
    folder.mkdir(parents=True)

    with pytest.raises(pytest.fail.Exception, match="no PATH can be .* alone"):
        run_smoke(_published(ASKED), folder=folder, JMO_SMOKE_VERSION=ASKED)

    assert not mark.exists(), mark.read_text(encoding="utf-8")
    assert list(folder.iterdir()) == []


@on_unix
def test_a_stand_in_with_a_mistake_fails_and_does_not_skip(tmp_path) -> None:
    programs, answer = tmp_path / "programs", "the stand-in for docker\n"
    # One without a mistake: where nothing may be started, this test skips here.
    _stand_in(programs, "good", "")
    # Both kinds are caught here: a skip let through would skip this test too.
    either = (AssertionError, pytest.skip.Exception)
    with pytest.raises(either, match="stand-in-docker: .*SyntaxError") as cannot_run:
        _stand_in(programs, "docker", "def")
    assert not (programs / "docker").exists(), "it got its name all the same"

    program = programs / "stand-in-docker"
    program.write_text("#!/bin/sh\necho something else\n", encoding="utf-8")
    with pytest.raises(either, match="stand-in-docker: .*something else") as wrong:
        _start(program, answer)
    assert cannot_run.type is wrong.type is AssertionError

    program.chmod(0o644)  # refused as in a folder mounted noexec
    with pytest.raises(pytest.skip.Exception, match="nothing can be started in"):
        _start(program, answer)


@on_unix
def test_without_a_version_all_eleven_skip_and_the_gate_is_red(run_smoke) -> None:
    ran = run_smoke(_published(PREVIOUS))

    assert ran.named("skipped") == ALL_TESTS, ran.output
    assert all("JMO_SMOKE_VERSION is not set" in t for _, t in ran.results.values())
    assert ran.exit_code == 0, "pytest itself calls a run of skips a success"
    assert require_passed.main([str(ran.report), "--max-skipped", "0"]) == 1


@on_unix
def test_an_empty_version_fails_all_eleven_and_is_named(run_smoke) -> None:
    ran = run_smoke(_published(ASKED), JMO_SMOKE_VERSION="")

    assert ran.named("error") == ALL_TESTS, ran.output
    named = "JMO_SMOKE_VERSION is set but empty"
    assert all(named in text for _, text in ran.results.values())
    assert ran.exit_code == 1


@on_unix
def test_a_dry_run_tests_what_it_built_and_never_asks_pypi(run_smoke, tmp_path) -> None:
    built = _wheel(tmp_path / "dist", ASKED, ASKED)
    world = _published(PREVIOUS)
    world["images"][f"{IMAGE}@sha256:{DIGEST}"] = ASKED
    ran = run_smoke(
        world,
        *("-k", "not TestPyPIMetadata"),
        JMO_SMOKE_VERSION=ASKED,
        JMO_SMOKE_WHEEL=str(built),
        JMO_SMOKE_IMAGE=f"{IMAGE}@sha256:{DIGEST}",
        JMO_SMOKE_REF=SHA,
    )

    assert ran.named("passed") == set(ran.results) == ALL_TESTS - PYPI_TESTS, ran.output
    assert len(ran.results) == 9
    assert [url for _, url in ran.args("curl")] == [*_guides(SHA)]


@on_unix
def test_a_wheel_file_is_tried_once(run_smoke, tmp_path) -> None:
    broken = tmp_path / f"jmo_security-{ASKED}-py3-none-any.whl"
    broken.write_text("not a wheel", encoding="utf-8")
    ran = run_smoke(
        _published(ASKED),
        *("-k", "TestPyPIPackage"),
        JMO_SMOKE_VERSION=ASKED,
        JMO_SMOKE_WHEEL=str(broken),
        JMO_SMOKE_WAIT="60",
    )

    assert ran.named("error") == PACKAGE_TESTS, ran.output
    assert all("Tries: 1." in t for _, t in ran.results.values()), ran.output


# --- the scan check -------------------------------------------------------------


def _here(code: str) -> list[str]:
    """A command that runs `code` with this checkout first on its import path. With
    `-m scripts.cli.jmo` it would be the `scripts` that the interpreter has installed,
    maybe another checkout's: the check takes PYTHONPATH and the folder away."""
    return [
        sys.executable,
        "-c",
        f"import sys; sys.path.insert(0, {str(ROOT)!r}); {code}",
    ]


WHICH_JMO = "import scripts.cli.jmo as own; print(own.__file__)"
# The scan starts its scanner as a process of its own, in the environment that this
# function gives. A checkout with `:` in its path is left out of it, and the scanner
# is then that of a JMo which the interpreter has installed.
WHICH_SCANNER = """import os, subprocess
from scripts.core.tool_descriptors import own_interpreter_env
show = "import scripts.core.native_checks as own; print(own.__file__)"
env = {**os.environ, **own_interpreter_env()}
sys.exit(subprocess.run([sys.executable, "-c", show], env=env, timeout=50).returncode)
"""


@on_unix
def test_the_scan_check_passes_on_this_checkouts_own_jmo(tmp_path) -> None:
    # Another checkout's finding would say nothing about this one.
    for code, name in (
        (WHICH_JMO, "scripts/cli/jmo.py"),
        (WHICH_SCANNER, "scripts/core/native_checks.py"),
    ):
        ran = smoke.run_at_home(tmp_path, _here(code), smoke.COMMAND_TIMEOUT)
        runs, own = ran.stdout.strip(), str(ROOT / name)
        assert runs == own, f"the scan would run {runs!r}, not {own!r}. {ran.stderr}"

    run = "runpy.run_module('scripts.cli.jmo', run_name='__main__', alter_sys=True)"
    jmo = _here(f"import runpy; {run}")
    smoke.check_a_scan_finds_the_planted_key(jmo, tmp_path)
    # The history database and all else it wrote are in the folder it was given.
    assert (tmp_path / "history.db").is_file()


FAKE_COMMANDS = """
import json, pathlib, sys
code, findings = WHAT_IT_DOES[sys.argv[1]]
report = pathlib.Path("results/summaries/findings.json")
report.parent.mkdir(parents=True, exist_ok=True)
if findings is not None:
    report.write_text(json.dumps({"findings": findings}))
sys.exit(code)
"""
RIGHT = (0, FINDINGS)


@on_unix
@pytest.mark.parametrize(
    ("scan", "report", "says"),
    [
        pytest.param(RIGHT, RIGHT, None, id="both-right"),
        pytest.param((2, []), RIGHT, "`jmo scan` ended with exit code 2", id="scan-2"),
        # The parent took 0 or 1, and any results folder.
        pytest.param(
            (1, FINDINGS), RIGHT, "`jmo scan` ended with exit code 1", id="scan-1"
        ),
        pytest.param(
            RIGHT, (1, FINDINGS), "`jmo report` ended with exit code 1", id="report-1"
        ),
        pytest.param((0, []), RIGHT, "`jmo scan` wrote holds only", id="scan-empty"),
        pytest.param(
            RIGHT, (0, []), "`jmo report` wrote holds only", id="report-empty"
        ),
        # `jmo scan` writes the report too, which hid a `jmo report` that does not.
        pytest.param((0, None), RIGHT, "`jmo scan` wrote no ", id="scan-no-report"),
        pytest.param(RIGHT, (0, None), "`jmo report` wrote no ", id="report-none"),
    ],
)
def test_the_scan_check_needs_the_finding_and_exit_code_0(
    tmp_path, scan, report, says
) -> None:
    does = {"scan": scan, "report": report}
    fake = tmp_path / "jmo.py"
    fake.write_text(f"WHAT_IT_DOES = {does!r}\n{FAKE_COMMANDS}", encoding="utf-8")
    fails = pytest.raises(AssertionError, match=says) if says else None
    with fails or contextlib.nullcontext():
        smoke.check_a_scan_finds_the_planted_key([sys.executable, fake], tmp_path)


# --- the job --------------------------------------------------------------------


def test_the_job_only_reads_and_only_reports() -> None:
    jobs = _jobs()
    job = jobs[JOB]
    assert job["permissions"] == {"contents": "read"}
    assert job["runs-on"] == "ubuntu-latest"
    assert _needs(job) == ["pypi-publish", "docker-merge"]
    assert [name for name in jobs if JOB in _needs(jobs[name])] == []
    # Nothing turns a red step green, and nothing logs in to a registry.
    assert "continue-on-error" not in json.dumps(job)
    assert "login" not in json.dumps(job["steps"])
    assert "|| true" not in json.dumps(job)


@pytest.mark.parametrize(
    ("run", "pypi", "merge", "starts"),
    [
        pytest.param(PUSH, "success", "success", True, id="release"),
        pytest.param(PUSH, "success", "failure", True, id="release-without-image"),
        pytest.param(PUSH, "failure", "skipped", False, id="nothing-published"),
        pytest.param(DRY_BRANCH, "success", "success", True, id="dry-run"),
        pytest.param(DRY_BRANCH, "success", "skipped", True, id="dry-without-image"),
        pytest.param(PREPARE, "success", "success", False, id="release-preparation"),
    ],
)
def test_the_job_starts_when_a_package_was_built_or_published(
    run, pypi, merge, starts
) -> None:
    needs = {"needs.pypi-publish.result": pypi, "needs.docker-merge.result": merge}
    assert _truthy(evaluate(_jobs()[JOB]["if"], {**run, **needs})) is starts


def _steps(run: dict, merge: str = "success") -> tuple[list[dict], dict]:
    """The steps of the job that run while all goes well, and what their
    `${{ }}` can name."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    context = {
        **run,
        "github.ref_name": run["github.ref"].split("/", 2)[2],
        "github.sha": SHA,
        "needs.docker-merge.result": merge,
        "steps.project.outputs.version": ASKED,
    }
    owner = {"github.repository_owner": "jimmy058910"}
    context |= {f"env.{k}": _render(v, owner) for k, v in workflow["env"].items()}
    steps = [
        step
        for step in workflow["jobs"][JOB]["steps"]
        if step.get("if") != "failure()"
        and _truthy(evaluate(step.get("if", "true").strip("${} "), context))
    ]
    return steps, context


def _the_step(steps: list[dict], holds: str) -> dict:
    (found,) = [step for step in steps if holds in step.get("run", "")]
    return found


def _run_step(step: dict, context: dict, folder: Path, **env: str):
    """Its script in bash, in `folder`, with the environment the step gives it."""
    assert "${{" not in step["run"], "a value reaches a script through env:"
    given = {k: _render(v, context) for k, v in step.get("env", {}).items()}
    return _bash(step["run"], folder, cwd=folder, **given, **env)


def test_the_job_installs_the_test_environment_as_pre_release_check_does() -> None:
    def installs(job: str) -> list[dict]:
        return [
            step
            for step in _jobs()[job]["steps"]
            if "setup-uv@" in step.get("uses", "")
            or "uv sync" in step.get("run", "")
            or "GITHUB_PATH" in step.get("run", "")
        ]

    assert len(installs(JOB)) == 3
    assert installs(JOB) == installs("pre-release-check")


@on_unix
def test_the_job_tests_the_version_of_pyproject(tmp_path) -> None:
    steps, context = _steps(PUSH)
    (step,) = [step for step in steps if step.get("id") == "project"]
    (tmp_path / "pyproject.toml").symlink_to(ROOT / "pyproject.toml")

    ran = _run_step(step, context, tmp_path, GITHUB_OUTPUT=str(tmp_path / "output"))

    assert ran.returncode == 0, ran
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    assert (tmp_path / "output").read_text("utf-8") == f"version={project['version']}\n"


FAKE_PYTHON = """
import json, os, sys
told = {k: v for k, v in os.environ.items() if k.startswith("JMO_SMOKE_")}
print(json.dumps([sys.argv[1:], told]))
"""
PYTEST = ["-m", "pytest", "tests/smoke", "-m", "smoke", "-v"]
PYTEST += ["--junitxml=smoke-junit.xml"]
WHEEL = f"jmo_security-{ASKED}-py3-none-any.whl"
RELEASE_TOLD = {"JMO_SMOKE_VERSION": ASKED, "JMO_SMOKE_WAIT": "900"}
DRY_TOLD = {
    "JMO_SMOKE_VERSION": ASKED,
    "JMO_SMOKE_WHEEL": f"dist/{WHEEL}",
    "JMO_SMOKE_IMAGE": f"{IMAGE}@sha256:{DIGEST}",
    "JMO_SMOKE_REF": SHA,
}
NO_IMAGE = f"{IMAGE}@sha256:none-since-docker-merge-did-not-succeed"


@on_unix
@pytest.mark.parametrize(
    ("run", "merge", "artifacts", "args", "told"),
    [
        pytest.param(PUSH, "success", {}, PYTEST, RELEASE_TOLD, id="release"),
        pytest.param(
            DRY_BRANCH,
            "success",
            {"dist-dev": [WHEEL, "a.tar.gz"], "digests-amd64": [DIGEST]},
            [*PYTEST, "-k", "not TestPyPIMetadata"],
            DRY_TOLD,
            id="dry-run",
        ),
        # The wheel is still tested, and the Docker tests name what is missing.
        pytest.param(
            DRY_BRANCH,
            "failure",
            {"dist-dev": [WHEEL, "a.tar.gz"]},
            [*PYTEST, "-k", "not TestPyPIMetadata"],
            {**DRY_TOLD, "JMO_SMOKE_IMAGE": NO_IMAGE},
            id="dry-run-without-image",
        ),
    ],
)
def test_the_tests_are_told_this_and_nothing_more(
    run, merge, artifacts, args, told, tmp_path, monkeypatch
) -> None:
    for name in [name for name in os.environ if name.startswith("JMO_SMOKE_")]:
        monkeypatch.delenv(name)
    steps, context = _steps(run, merge)
    downloads = [
        step["with"] for step in steps if "download-artifact@" in step.get("uses", "")
    ]
    assert [_render(d["name"], context) for d in downloads] == [*artifacts]
    for download, files in zip(downloads, artifacts.values(), strict=True):
        (tmp_path / download["path"]).mkdir()
        for name in files:
            (tmp_path / download["path"] / name).touch()
    # One folder here too: without the stand-in, the step would start a real pytest.
    path = _path_of(tmp_path / "programs", {"python": FAKE_PYTHON})
    for name in ("bash", "basename"):
        Path(path, name).symlink_to(str(shutil.which(name, path=os.defpath)))

    step = _the_step(steps, "pytest")
    ran = _run_step(step, context, tmp_path, PATH=path)

    assert ran.returncode == 0, ran
    assert json.loads(ran.stdout) == [args, told]
    # The tests take each value: none is empty, and the wheel is a file.
    monkeypatch.chdir(tmp_path)
    assert smoke.read_settings(told) is not None


@on_unix
@pytest.mark.parametrize(
    ("run", "passed", "skipped", "code"),
    [
        pytest.param(PUSH, 11, 0, 0, id="release"),
        pytest.param(PUSH, 10, 1, 1, id="release-one-skipped"),
        pytest.param(PUSH, 11, 1, 1, id="release-one-more-skipped"),
        pytest.param(PUSH, 9, 0, 1, id="release-as-few-as-a-dry-run"),
        pytest.param(DRY_BRANCH, 9, 0, 0, id="dry-run"),
        pytest.param(DRY_BRANCH, 8, 1, 1, id="dry-run-one-skipped"),
        pytest.param(DRY_BRANCH, 9, 1, 1, id="dry-run-one-more-skipped"),
    ],
)
def test_a_skipped_test_fails_the_job(run, passed, skipped, code, tmp_path) -> None:
    steps, context = _steps(run)
    cases = ["<testcase/>"] * passed + ["<testcase><skipped/></testcase>"] * skipped
    (tmp_path / "smoke-junit.xml").write_text(
        f"<testsuite>{''.join(cases)}</testsuite>", encoding="utf-8"
    )
    (tmp_path / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)

    gate = _the_step(steps, "require_passed.py")
    assert steps.index(gate) == steps.index(_the_step(steps, "pytest")) + 1
    ran = _run_step(gate, context, tmp_path)

    assert ran.returncode == code, ran
    assert f"{passed} passed, {skipped} skipped" in ran.stdout, ran


@on_unix
@pytest.mark.parametrize("outcome", ["failure", "success", "skipped"])
@pytest.mark.parametrize("run", [PUSH, DRY_BRANCH], ids=["release", "dry-run"])
def test_the_last_step_says_what_a_red_job_means(run, outcome, tmp_path) -> None:
    """The test step failed, or it passed and the step after it failed, or it never
    ran. The outcome cannot tell a failed test from pytest failing by itself, so the
    message says no more than that the result is not complete."""
    job = _jobs()[JOB]["steps"]
    assert job[-1]["if"] == "failure()"
    # A mistyped id in the expression is not among these, and raises KeyError.
    ids = {step["id"] for step in job if "pytest" in step.get("run", "")}
    assert len(ids) == 2
    steps, context = _steps(run)
    context |= {f"steps.{name}.outcome": "skipped" for name in ids}
    context[f"steps.{_the_step(steps, 'pytest')['id']}.outcome"] = outcome

    ran = _run_step(job[-1], context, tmp_path)

    if outcome == "skipped":
        first = "The job failed before the smoke tests ran, so they say nothing about "
        first += "the package. The failed step above says why."
    else:
        first = "The smoke test step ran, and the run has no complete passing result. "
        first += "The failed step above says what failed."
    second = "This was a dry run: nothing was published."
    if run is PUSH:
        second = "The package is already public: docs/RELEASE.md says what to do."
    assert ran.stdout == f"::error::{first} {second}\n", ran
