"""The guides install JMo on a Python it accepts, and name its Ubuntu and OPA (#2042).

A guide that installs JMo on Python 3.11 fails at its first step: pip finds no
current JMo for that Python, and can pick a release so old that it has no
`--policy`. A guide that downloads OPA by hand names a version that JMo has moved
on from. Neither turns anything red here, because nobody runs a guide.

So these tests read the versions that the guides name and hold each against its
source: `requires-python` in pyproject.toml, the `FROM` lines of the Dockerfile
and the OPA pin in versions.yaml. A version is read only where a reader installs
something or an image is named. A sentence such as "on Python 3.14, ..." says
something about that Python, and is right whatever JMo needs.

The table of CI platforms is held against the workflows in the same way.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import NamedTuple

import pytest
import yaml
from packaging.specifiers import SpecifierSet

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
MANUAL = "docs/MANUAL_INSTALLATION.md"
POLICY_GUIDES = (
    "docs/POLICY_AS_CODE.md",
    "docs/examples/policy-workflows.md",
    "policies/README.md",
)

# (file, exact line): why that line may name another version. An entry that
# excuses nothing any more fails.
ALLOWED: dict[tuple[str, str], str] = {
    (
        "docs/examples/custom-policy-examples.md",
        "FROM ubuntu:18.04",
    ): "the outdated image that the example policy is there to block",
}


class Reading(NamedTuple):
    what: str  # Python, Ubuntu or OPA
    version: str
    lineno: int
    line: str


# --- What JMo uses -----------------------------------------------------------


def _text(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def _python_range() -> SpecifierSet:
    return SpecifierSet(
        tomllib.loads(_text("pyproject.toml"))["project"]["requires-python"]
    )


def _ubuntu_release() -> str:
    releases = set(
        re.findall(r"^FROM ubuntu:(\d\d\.\d\d)", _text("Dockerfile"), re.MULTILINE)
    )
    assert len(releases) == 1, f"the Dockerfile's stages name {sorted(releases)}"
    return releases.pop()


def _opa_pin() -> str:
    return str(
        yaml.safe_load(_text("versions.yaml"))["special_tools"]["opa"]["version"]
    )


def _is_right(reading: Reading) -> bool:
    if reading.what == "Python":
        return _python_range().contains(reading.version)
    return reading.version == (
        _ubuntu_release() if reading.what == "Ubuntu" else _opa_pin()
    )


# --- The reader --------------------------------------------------------------

_PYTHON = re.compile(
    r"""\bpython:(3\.\d+)            # an image
      | \bpython@?(3\.\d+)           # a package of apt, dnf or Homebrew
      | \bPython\.Python\.(3\.\d+)   # a package of WinGet
      | --python[ =]["']?(3\.\d+)    # an option of uv
    """,
    re.VERBOSE,
)
_PYTHON_FOLDER = re.compile(r"\bPython3(\d\d)\b")
_PYTHON_KEY = re.compile(r"\bpython-version:([^#]*)")

_UBUNTU = re.compile(
    r"""\bubuntu:(\d\d\.\d\d)\b
      | \bubuntu:\s*\{\s*version:\s*["'](\d\d\.\d\d)["']
    """,
    re.VERBOSE,
)
_UBUNTU_NAME = re.compile(r"\bUbuntu (\d\d\.\d\d)\b")
_UBUNTU_NAME_OR_DISTRO = re.compile(r"\bUbuntu[ -](\d\d\.\d\d)\b")
_ABOUT_AN_IMAGE = re.compile(r"\b(images?|base)\b", re.IGNORECASE)

_OPA = re.compile(
    r"""open-policy-agent/opa/releases/download/v?(\d[^/\s"']*)
      | \bOPA_VERSION["'\s:=?-]*v?(\d[\w.]*)
    """,
    re.VERBOSE,
)
_SETUP_OPA = "open-policy-agent/setup-opa@"
_VERSION_KEY = re.compile(r"""^\s*version:\s*["']?v?([^"'\s#$]+)""")


def read_versions(text: str, *, every_ubuntu: bool = False) -> list[Reading]:
    """Each version of Python, Ubuntu and OPA that a text installs or names an
    image by. With `every_ubuntu`, each Ubuntu release it names at all."""
    readings: list[Reading] = []
    in_setup_opa = False
    for lineno, line in enumerate(text.splitlines(), 1):
        found = [("Python", v) for v in _groups(_PYTHON, line)]
        found += [("Python", f"3.{v}") for v in _PYTHON_FOLDER.findall(line)]
        for value in _PYTHON_KEY.findall(line):
            found += [("Python", v) for v in re.findall(r"\b3\.\d+", value)]

        found += [("Ubuntu", v) for v in _groups(_UBUNTU, line)]
        if every_ubuntu:
            found += [("Ubuntu", v) for v in _UBUNTU_NAME_OR_DISTRO.findall(line)]
        elif _ABOUT_AN_IMAGE.search(line):
            found += [("Ubuntu", v) for v in _UBUNTU_NAME.findall(line)]

        found += [("OPA", v) for v in _groups(_OPA, line)]
        # A step runs from its first `- ` to the next one, or to the end of the
        # block it stands in.
        if _SETUP_OPA in line:
            in_setup_opa = True
        elif re.match(r"\s*(- |```)", line):
            in_setup_opa = False
        elif in_setup_opa:
            found += [("OPA", v) for v in _VERSION_KEY.findall(line)]

        readings += [Reading(what, v, lineno, line.strip()) for what, v in found]
    return readings


def _groups(pattern: re.Pattern[str], line: str) -> list[str]:
    """The one group of each match that took part in it."""
    return [match[match.lastindex or 0] for match in pattern.finditer(line)]


def _guides() -> list[str]:
    """Every guide that is read. The dated plans under docs/superpowers/ say what
    was true when they were written."""
    docs = [
        path.relative_to(REPO_ROOT).as_posix()
        for path in (REPO_ROOT / "docs").rglob("*")
        if path.suffix in {".md", ".yml", ".yaml", ".sh"} or path.name == "Jenkinsfile"
    ]
    return [
        "README.md",
        "QUICKSTART.md",
        "SECURITY.md",
        "policies/README.md",
        "scripts/dashboard/README.md",
        *sorted(rel for rel in docs if not rel.startswith("docs/superpowers/")),
    ]


def _guide_readings() -> list[tuple[str, Reading]]:
    return [
        (rel, reading)
        for rel in _guides()
        for reading in read_versions(_text(rel), every_ubuntu=rel == MANUAL)
    ]


# --- The guides --------------------------------------------------------------


@pytest.mark.parametrize("what", ["Python", "Ubuntu", "OPA"])
def test_the_guides_name_only_versions_that_jmo_uses(what: str) -> None:
    wrong = [
        f"{rel}:{reading.lineno}: {reading.version}: {reading.line}"
        for rel, reading in _guide_readings()
        if reading.what == what
        and not _is_right(reading)
        and (rel, reading.line) not in ALLOWED
    ]

    assert not wrong, (
        f"JMo needs Python {_python_range()}, its image is built on Ubuntu "
        f"{_ubuntu_release()}, and it pins OPA {_opa_pin()}. These lines name "
        f"another {what}:\n" + "\n".join(wrong)
    )


def test_every_exception_still_excuses_a_line() -> None:
    excused = {
        (rel, reading.line)
        for rel, reading in _guide_readings()
        if not _is_right(reading)
    }

    assert set(ALLOWED) <= excused, (
        f"ALLOWED excuses lines that are gone or right: {set(ALLOWED) - excused}"
    )


@pytest.mark.parametrize("what", ["Python", "Ubuntu"])
def test_the_guides_give_the_reader_something_to_read(what: str) -> None:
    """A reader that finds nothing finds nothing wrong. OPA is left out: the
    guides leave its version to `jmo tools install opa`."""
    assert [rel for rel, reading in _guide_readings() if reading.what == what]


def test_the_windows_folders_are_of_the_python_that_winget_installs() -> None:
    """The version is part of the folder's name, so a reader who adds another
    folder to the PATH has no `jmo` command, and no error that says why."""
    manual = _text(MANUAL)
    installed = re.findall(r"winget install Python\.Python\.(3\.\d+)", manual)
    folders = [f"3.{minor}" for minor in _PYTHON_FOLDER.findall(manual)]

    assert len(installed) == 1
    assert folders
    assert set(folders) == set(installed)


# --- The reader, on short texts ----------------------------------------------

# {v} is the version, and {folder} the same without its dot.
FORMS = [
    ("Python", "  image: python:{v}"),
    ("Python", "FROM python:{v}-slim"),
    ("Python", "sudo apt install -y python{v} python3-pip git"),
    ("Python", "brew install python@{v}"),
    ("Python", "winget install Python.Python.{v}"),
    ("Python", r"`C:\Users\<username>\Programs\Python\Python{folder}\Scripts`"),
    ("Python", 'uv tool install --python {v} "jmo-security[yara]"'),
    ("Python", "    python-version: '{v}'  # not 3.12"),
    ("Python", '  python-version: ["{v}"]'),
    ("Ubuntu", "FROM ubuntu:{v} AS runtime"),
    ("Ubuntu", '  ubuntu: {{ version: "{v}", registry: "docker.io" }}'),
    ("Ubuntu", "Our Docker images use Ubuntu {v} LTS."),
    ("Ubuntu", "Ubuntu {v} LTS is the base."),
    (
        "OPA",
        "wget https://github.com/open-policy-agent/opa/releases/download/v{v}/opa_linux_amd64",
    ),
    (
        "OPA",
        "- uses: open-policy-agent/setup-opa@v2\n  with:\n    version: '{v}'",
    ),
    ("OPA", "        OPA_VERSION = '{v}'"),
    ("OPA", '  OPA_VERSION: "{v}"'),
    ("OPA", "export OPA_VERSION={v}"),
]
WRONG = {"Python": "3.10", "Ubuntu": "18.04", "OPA": "0.1.0"}


def _right(what: str) -> str:
    if what == "Python":
        accepted = _python_range()
        return next(f"3.{n}" for n in range(100) if accepted.contains(f"3.{n}"))
    return _ubuntu_release() if what == "Ubuntu" else _opa_pin()


@pytest.mark.parametrize(("what", "form"), FORMS)
def test_the_reader_judges_each_form(what: str, form: str) -> None:
    for version, right in ((WRONG[what], False), (_right(what), True)):
        text = form.format(v=version, folder=version.replace(".", ""))

        readings = read_versions(text)

        assert [(r.what, r.version) for r in readings] == [(what, version)], text
        assert _is_right(readings[0]) is right, text


@pytest.mark.parametrize(
    "form", ["- Ubuntu {v} LTS recommended", "wsl --install -d Ubuntu-{v}"]
)
def test_only_the_manual_guide_is_read_for_every_ubuntu(form: str) -> None:
    """It names the release a reader is to install JMo on, not only the image's."""
    for version, right in ((WRONG["Ubuntu"], False), (_right("Ubuntu"), True)):
        line = form.format(v=version)

        readings = read_versions(line, every_ubuntu=True)

        assert readings == [Reading("Ubuntu", version, 1, line)]
        assert _is_right(readings[0]) is right
        assert read_versions(line) == []


@pytest.mark.parametrize(
    "text",
    [
        "Before v1.0.0, Python 3.8 was enough.",
        "- On Python 3.11, `jmo ci` ends with a traceback.",
        "sudo apt install -y python3-venv git curl",
        "    python-version: ${{ matrix.python-version }}",
        "- **`python-version` is required.** Without it uv may pick 3.11.",
        "    runs-on: ubuntu-22.04",
        "**Environment:** WSL2 with Ubuntu 22.04 or later",
        "1. **Install OPA 1.0+** (Rego v1 syntax):",
        "wget https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa",
        "- uses: open-policy-agent/setup-opa@v2\n  with:\n    version: ${{ env.OPA }}",
        "- uses: open-policy-agent/setup-opa@v2\n- uses: a/b@v1\n  with:\n    version: '0.1.0'",
    ],
)
def test_the_reader_leaves_other_text_alone(text: str) -> None:
    assert read_versions(text) == []


# --- The table of CI platforms -----------------------------------------------


def _table_pairs() -> dict[str, set[tuple[str, str]]]:
    """The pairs of runner and Python in docs/PLATFORM_NOTES.md: those of the
    nightly's row, and those of the other rows."""
    section = _text("docs/PLATFORM_NOTES.md").split("## CI/CD Platform Matrix\n")[1]
    table = section[section.index("|") :].split("\n\n")[0].splitlines()
    header, _, *rows = [
        [cell.strip() for cell in line.strip("|").split("|")] for line in table
    ]
    assert header == ["Platform", "Python", "Runner", "When"]

    pairs: dict[str, set[tuple[str, str]]] = {"ci": set(), "nightly": set()}
    for _platform, pythons, runners, when in rows:
        pairs["nightly" if when.startswith("every night") else "ci"] |= {
            (runner, python)
            for runner in re.findall(r"`([^`]+)`", runners)
            for python in re.findall(r"3\.\d+", pythons)
        }
    return pairs


def _workflow_pairs() -> dict[str, set[tuple[str, str]]]:
    ci = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))["jobs"]
    scheduled = yaml.safe_load(
        (WORKFLOWS / "scheduled.yml").read_text(encoding="utf-8")
    )
    nightly = scheduled["jobs"]["nightly-cross-platform"]["strategy"]["matrix"]

    # The matrix of test-sharded is one expression, so its runners are searched for.
    sharded = ci["test-sharded"]
    runners = re.findall(r'"os":"([^"]+)"', sharded["strategy"]["matrix"]["include"])
    assert runners
    windows = ci["windows-native-shard"]
    return {
        "ci": {(runner, _set_up_python(sharded)) for runner in runners}
        | {(windows["runs-on"], _set_up_python(windows))},
        "nightly": {
            (runner, python)
            for runner in nightly["os"]
            for python in nightly["python-version"]
        },
    }


def _set_up_python(job: dict) -> str:
    [version] = [
        step["with"]["python-version"]
        for step in job["steps"]
        if "python-version" in step.get("with", {})
    ]
    return version


def test_the_table_of_ci_platforms_is_what_the_workflows_run() -> None:
    """The nightly's pairs are compared by themselves. They hold those of most
    other rows too, so in one set a change of `test-sharded` would not show."""
    assert _table_pairs() == _workflow_pairs()


# --- OPA comes after JMo -----------------------------------------------------

_INSTALLS_JMO = re.compile(r"\binstall\b.*\bjmo-security\b")
_INSTALLS_OPA = re.compile(r"\bjmo tools install opa\b")
# The declarative Jenkins pipeline puts its `--policy` options in a variable, so
# the option that needs them counts too.
_ASKS_FOR_A_POLICY = re.compile(r"\bjmo ci\b.*--(?:fail-on-)?policy\b")


def _blocks_that_install_jmo() -> list[tuple[str, list[str]]]:
    """Each fenced block of the policy guides that installs JMo, by its place, as
    its lines with every continued line joined to the one it continues."""
    blocks = []
    for rel in POLICY_GUIDES:
        text = _text(rel)
        for match in re.finditer(
            r"^ *```\w+\n(.*?)^ *```$", text, re.MULTILINE | re.DOTALL
        ):
            lines = match[1].replace("\\\n", " ").splitlines()
            if any(_INSTALLS_JMO.search(line) for line in lines):
                lineno = text.count("\n", 0, match.start()) + 1
                blocks.append((f"{rel}:{lineno}", lines))
    assert blocks
    return blocks


def test_the_policy_guides_install_opa_with_the_jmo_they_installed() -> None:
    """`jmo tools install opa` is a command of JMo, so it fails before JMo is there."""
    early = []
    for place, lines in _blocks_that_install_jmo():
        jmo = [n for n, line in enumerate(lines) if _INSTALLS_JMO.search(line)]
        opa = [n for n, line in enumerate(lines) if _INSTALLS_OPA.search(line)]
        if opa and opa[0] < jmo[0]:
            early.append(place)

    assert not early, f"these blocks install OPA before JMo: {early}"


def test_the_policy_guides_install_opa_before_a_policy_is_asked_for() -> None:
    """Without OPA, `jmo ci --policy` cannot judge the policy that it is given."""
    without = []
    for place, lines in _blocks_that_install_jmo():
        has_opa = True
        for line in lines:
            if _INSTALLS_JMO.search(line):
                has_opa = False
            elif _INSTALLS_OPA.search(line):
                has_opa = True
            elif _ASKS_FOR_A_POLICY.search(line) and not has_opa:
                without.append(place)
                break

    assert not without, f"these blocks ask for a policy without OPA: {without}"
