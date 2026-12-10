"""Build the candidate's wheel, install it, and run the installed `jmo`.

Adapted from tests/integration/test_wheel_install.py: the sdist first and the
wheel from it, which is the release's route, then an install that holds only
the wheel and its dependencies. The differences are that the sources are the
candidate commit's own files (repository.py), never a working tree, and that the
install is the one README.md documents:
`uv tool install --python 3.12 "...[yara]"`.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

import yaml

from . import GateFault, keys
from .inputs import Inputs
from .process import CALLER, NETWORK, SYSTEM, WINDOWS, Command, inherited, run
from .promised import HOST_TOOLS, PROGRAMS
from .record import Blocked, Problem, RowRecord, error_line, signature
from .repository import Commit, UnsafeTree, export

PYTHON = "3.12"

# Where a Linux host keeps its own programs.
HOST_FOLDERS = ("/usr/bin", "/bin")
# What no `jmo` may reach: the user's own crontab, and Docker. A row that is
# about one of them gives `jmo` a stand-in.
OFF_LIMITS = {"crontab", "docker"}
# For the rows that need encryption. JMo's uv.lock has this version, and it is
# pinned so that a new release cannot change what those rows see.
CRYPTOGRAPHY = "cryptography==50.0.2"
# The light set that J02 installs.
TOOLS = ("zizmor", "gitleaks", "shellcheck", "hadolint", "opengrep", "opa")
# Where a virtual environment keeps its programs, and what they end in.
SCRIPTS, EXE = ("Scripts", ".exe") if WINDOWS else ("bin", "")
# Where J01 and J02 take what they expect, the schema J10 uses if it has the
# pinned hash, and documents that rows compare with what JMo does. They are read
# before the build, because the candidate's `setup.py` runs in the folder that
# holds them.
FINDING_SCHEMA = "docs/schemas/common_finding.v1.json"
DECLARED = (
    "pyproject.toml",
    "versions.yaml",
    FINDING_SCHEMA,
    "jmo.yml",
    "docs/HISTORY_GUIDE.md",
    "docs/POLICY_AS_CODE.md",
    "docs/CLI_REFERENCE.md",
)
_VERSION = re.compile(r"\d+\.\d+\.\d+")


@dataclass(frozen=True)
class Context:
    """What one run was asked to do. The gate writes it and the journeys'
    process reads it."""

    git_dir: str
    commit: str
    commit_time: int
    journeys_commit: str
    out: str
    work: str
    keys: str
    started: str
    selected: list[str]
    runners: list[str] = field(default_factory=list)  # see scorecard.RUNNERS


@dataclass
class Build:
    source: Path
    wheel: str = ""  # what `uv tool install` is given, with its extra
    wheel_sha256: str = ""
    commands: list[Command] = field(default_factory=list)
    # The text of each `DECLARED` file, as committed.
    committed: dict[str, str] = field(default_factory=dict)
    # Why there is no installed `jmo`, if there is none.
    problem: Problem | None = None


@dataclass
class Tools:
    home: Path
    install: Command
    versions: dict[str, str]  # what each installed tool says it is


class Run:
    """What the journeys share. Each part is made once, when a row needs it."""

    def __init__(self, context: Context, inputs: Inputs) -> None:
        self.context = context
        self.inputs = inputs
        self.work = Path(context.work)
        self.tmp = self.work / "tmp"
        self.tmp.mkdir(exist_ok=True)
        self.bin = self.work / "bin"
        self._keys: dict[str, keys.Key | Blocked] = {}

    def record(self, row_id: str) -> RowRecord:
        return RowRecord(row_id, Path(self.context.out) / "evidence" / row_id, self.tmp)

    def folder(self, row_id: str) -> Path:
        """A row's own working folder, outside every checkout."""
        path = self.work / "rows" / row_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def uv_env(self) -> dict[str, str]:
        return inherited(CALLER) | {
            "LANG": "C.UTF-8",
            "TMPDIR": str(self.tmp),
            "UV_NO_CONFIG": "1",
            "UV_NO_PROGRESS": "1",
            "UV_TOOL_DIR": str(self.work / "uv-tools"),
            "UV_TOOL_BIN_DIR": str(self.bin),
            # The same commit builds the same bytes, so the hash can be compared.
            "SOURCE_DATE_EPOCH": str(self.context.commit_time),
        }

    def env(self, home: Path, bin_dir: Path | None = None) -> dict[str, str]:
        """What a user's shell gives `jmo`, with a home folder of its own. The
        caller's PATH is left out: a scanner on it would stand in for one JMo
        did not install. `bin_dir` holds another install of `jmo`."""
        home.mkdir(parents=True, exist_ok=True)
        path = os.pathsep.join([str(bin_dir or self.bin), self.host_path])
        env = inherited((*NETWORK, *SYSTEM)) | {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "LANG": "C.UTF-8",
            "PATH": path,
            "TMPDIR": str(self.tmp),
        }
        if WINDOWS:
            for name, folder in (("APPDATA", "Roaming"), ("LOCALAPPDATA", "Local")):
                place = home / "AppData" / folder
                place.mkdir(parents=True, exist_ok=True)
                env[name] = str(place)
            # Measured: hadolint asks Windows for the Documents folder, which
            # Windows looks for under the profile, and exits 1 where there is
            # none. A real account has one.
            (home / "Documents").mkdir(parents=True, exist_ok=True)
            env |= {"TEMP": str(self.tmp), "TMP": str(self.tmp)}
        return env

    def clean_profile(self, home: Path) -> dict[str, str]:
        """A machine with uv and nothing it has installed: no Python, no cache
        and no tool. uv's folders are its usual ones, in this new profile."""
        uv = shutil.which("uv")
        if uv is None:
            raise GateFault("uv is not on PATH")
        # uv alone, in a folder of its own. Measured: the folder it was in had a
        # ShellCheck too, and the clean machine's scan ran that.
        only_uv = self.work / "uv-only" / f"uv{EXE}"
        if not only_uv.exists():
            only_uv.parent.mkdir()
            if WINDOWS:
                shutil.copyfile(uv, only_uv)
            else:
                only_uv.symlink_to(uv)
        bin_dir = home / ".local" / "bin"
        env = self.env(home, bin_dir)
        data = Path(env["APPDATA"]) if WINDOWS else home / ".local" / "share"
        cache = Path(env["LOCALAPPDATA"]) if WINDOWS else home / ".cache"
        return env | {
            "PATH": os.pathsep.join([env["PATH"], str(only_uv.parent)]),
            "UV_TOOL_BIN_DIR": str(bin_dir),
            "UV_TOOL_DIR": str(data / "uv" / "tools"),
            "UV_PYTHON_INSTALL_DIR": str(data / "uv" / "python"),
            "UV_CACHE_DIR": str(cache / "uv" / "cache"),
            "UV_PYTHON_PREFERENCE": "only-managed",
            "UV_NO_CONFIG": "1",
            "UV_NO_PROGRESS": "1",
        }

    @cached_property
    def host_path(self) -> str:
        """The host's own programs, as a PATH, without any tool JMo installs.

        A tool the host has stands in for the one JMo would install. Measured:
        with ShellCheck 0.9.0 on the PATH, which GitHub's Ubuntu image has,
        `jmo tools install shellcheck` installs nothing. On Linux this is a
        folder of links to /usr/bin and /bin. On Windows it is the system's own
        folders, and git's."""
        return self.host_without()

    def host_without(self, *hidden: str) -> str:
        """The same, without these programs too."""
        if WINDOWS:
            root = Path(os.environ["SYSTEMROOT"])
            system = root / "System32"
            folders = [system, root, system / "WindowsPowerShell" / "v1.0"]
            git = shutil.which("git")
            return os.pathsep.join(
                map(str, [*folders, *([Path(git).parent] if git else [])])
            )
        view = self.work / "-".join(("host-bin", *hidden))
        view.mkdir()
        absent = HOST_TOOLS | OFF_LIMITS | set(hidden)
        for folder in HOST_FOLDERS:
            for entry in os.scandir(folder):
                link = view / entry.name
                if entry.name not in absent and not link.is_symlink():
                    link.symlink_to(entry.path)
        return str(view)

    def need_platform(self, platform: str, name: str) -> None:
        if not sys.platform.startswith(platform):
            raise Blocked(
                "wrong-host",
                f"this row needs {name}, and this host is {sys.platform}",
                detail={"needs": platform},
            )

    def source_copy(self, target: Path) -> Path:
        """The commit's files once more, which no build has run in."""
        commit = Commit(
            self.context.git_dir, self.context.commit, self.context.commit_time
        )
        try:
            export(commit, target, self.work)
        except UnsafeTree as exc:
            text = f"needs the commit's files (J01): {exc}"
            raise Blocked("no-source", text, detail=str(exc)) from exc
        return target

    @cached_property
    def build(self) -> Build:
        folder = self.work / "build"
        folder.mkdir()
        build = Build(source=folder / "src")
        commit = Commit(
            self.context.git_dir, self.context.commit, self.context.commit_time
        )
        try:
            export(commit, build.source, self.work)
        except UnsafeTree as exc:
            text = f"the commit's files cannot be written out safely: {exc}"
            build.problem = Problem("source-export", text, str(exc))
            return build
        for name in DECLARED:
            path = build.source / name
            if path.is_file():
                build.committed[name] = path.read_bytes().decode("utf-8", "replace")

        def step(argv: list[str], key: str, what: str) -> bool:
            done = run(
                argv, cwd=folder, env=self.uv_env(), timeout=300, scratch=self.tmp
            )
            build.commands.append(done)
            if done.exit_code == 0:
                return True
            build.problem = Problem(
                key,
                f"{what}: {error_line(done.stderr) or 'no output'}",
                {
                    "exit": done.exit_code,
                    "timed_out": done.timed_out,
                    "error": error_line(done.stderr),
                },
                done,
            )
            return False

        if not step(
            ["uv", "build", "--python", PYTHON, "--out-dir", "dist", "src"],
            "wheel-build",
            "the wheel does not build",
        ):
            return build
        wheels = sorted((folder / "dist").glob("*.whl"))
        if len(wheels) != 1:
            text = f"the build made {len(wheels)} wheels, not one"
            build.problem = Problem(
                "wheel-build", text, len(wheels), build.commands[-1]
            )
            return build
        build.wheel_sha256 = hashlib.sha256(wheels[0].read_bytes()).hexdigest()
        build.wheel = f"{wheels[0]}[yara]"
        relative = f"./dist/{wheels[0].name}[yara]"
        if not step(
            ["uv", "tool", "install", "--python", PYTHON, relative],
            "wheel-install",
            "the wheel does not install",
        ):
            return build
        if not (self.bin / f"jmo{EXE}").exists():
            text = "the installed wheel has no `jmo` command"
            build.problem = Problem("no-jmo-command", text, None, build.commands[-1])
        return build

    def need_jmo(self) -> None:
        """Raise `Blocked` unless the wheel built and installed."""
        problem = self.build.problem
        if problem is not None:
            cause = signature("J01", "fail", [problem])
            raise Blocked(
                "no-wheel",
                f"needs the installed wheel (J01): {problem.text}",
                detail=cause,
                commands=self.build.commands,
            )

    def product_program(self) -> Path:
        """The Python that JMo is installed in."""
        return self.work / "uv-tools" / "jmo-security" / SCRIPTS / f"python{EXE}"

    def product_python(self, code: str) -> Command:
        """Ask the Python that JMo is installed in, from outside any checkout."""
        return run(
            [str(self.product_program()), "-I", "-c", code],
            cwd=self.work,
            env=self.env(self.work / "home"),
            timeout=60,
            scratch=self.tmp,
        )

    def pinned(self, tool: str) -> str | None:
        """The version versions.yaml pins at the candidate commit."""
        try:
            sections = yaml.safe_load(self.build.committed["versions.yaml"])
            for name in ("binary_tools", "special_tools", "python_tools"):
                if tool in sections[name]:
                    return str(sections[name][tool]["version"])
        except (OSError, ValueError, LookupError, TypeError, yaml.YAMLError):
            pass
        return None

    def _install(self, name: str, *named: str, timeout: float) -> Tools:
        """Install these tools, or all of them, in a home folder of their own."""
        self.need_jmo()
        home = self.work / f"{name}-home"
        env = self.env(home)
        install = run(
            ["jmo", "tools", "install", "--yes", *named],
            cwd=self.folder(name),
            env=env,
            timeout=timeout,
            scratch=self.tmp,
        )
        return Tools(home, install, self.installed(home, named or PROGRAMS))

    def installed(self, home: Path, tools: Iterable[str]) -> dict[str, str]:
        """What each of these programs that JMo installed in `home` says it is."""
        env = self.env(home)
        versions = {}
        for tool in tools:
            # The file JMo installed, where docs/TOOLS.md says it goes, and
            # never one found on PATH.
            binary = home / ".jmo" / "bin" / tool
            if tool == "checkov":
                binary = home / ".jmo" / "tools" / "venvs" / tool / SCRIPTS / tool
            if not binary.is_file():
                continue
            said = run(
                [str(binary), PROGRAMS[tool]],
                cwd=home,
                env=env,
                timeout=120,
                scratch=self.tmp,
            )
            versions[tool] = said_version(said)
        return versions

    @cached_property
    def tools(self) -> Tools:
        return self._install("tools", *TOOLS, timeout=600)

    @cached_property
    def full_tools(self) -> Tools:
        """Every tool, as `jmo tools install` installs them. ZAP is asked by the
        name of its jar, because to run it needs Java, and docs/TOOLS.md says
        JMo does not install that."""
        tools = self._install("full", timeout=1800)
        jars = sorted((tools.home / ".jmo" / "bin" / "zap").glob("zap-*.jar"))
        if jars:
            match = _VERSION.search(jars[0].name)
            tools.versions["zap"] = match.group() if match else "none"
        return tools

    @cached_property
    def cluster_tools(self) -> Tools:
        """Trivy, for J17, which is not one of J02's tools. J17 owns this home."""
        return self._install("cluster", "trivy", timeout=600)

    @cached_property
    def history_tools(self) -> Tools:
        """The two scanners that read git history. J18 owns this home."""
        return self._install("history", "gitleaks", "trufflehog", timeout=600)

    def need_tool(self, tool: str) -> str:
        """The version of one of J02's tools. Raise `Blocked` without it."""
        return self.need_from(self.tools, tool)

    def need_from(self, tools: Tools, tool: str) -> str:
        """The same for a tool from another install."""
        version = tools.versions.get(tool, "none")
        if version == "none":
            raise Blocked(
                "scanner-missing",
                f"{tool} is not installed",
                detail=tool,
                commands=[tools.install],
            )
        return version

    def home_with(self, home: Path, tool: str) -> Path:
        """A home folder of a row's own, with one of the tools JMo installed.
        The home that holds them all is shared, so no row may write to it."""
        self.need_tool(tool)
        target = home / ".jmo" / "bin" / tool
        target.parent.mkdir(parents=True, exist_ok=True)
        os.link(self.tools.home / ".jmo" / "bin" / tool, target)
        return home

    def installed_pyyaml(self) -> str:
        said = self.product_python("import yaml; print(yaml.__version__)")
        return said.stdout.strip()

    def install_with_pyyaml(self, version: str) -> Path:
        return self.install_with(f"pyyaml=={version}")

    def install_with_cryptography(self) -> Path:
        return self.install_with(CRYPTOGRAPHY)

    def install_with(self, package: str) -> Path:
        """Install the same wheel again, with this package. Returns the folder
        that holds its `jmo`."""
        name, _, version = package.partition("==")
        root = self.work / "-".join(filter(None, (name, version)))
        env = self.uv_env() | {
            "UV_TOOL_DIR": str(root / "tools"),
            "UV_TOOL_BIN_DIR": str(root / "bin"),
        }
        done = run(
            ["uv", "tool", "install", "--python", PYTHON]
            + ["--with", package, self.build.wheel],
            cwd=self.work,
            env=env,
            timeout=300,
            scratch=self.tmp,
        )
        if done.exit_code != 0:
            raise Blocked(
                f"{name}-install",
                f"the wheel does not install with {package}: "
                f"{error_line(done.stderr) or 'no output'}",
                detail={name: version, "exit": done.exit_code},
                commands=[done],
            )
        return root / "bin"

    def key(self, name: str) -> keys.Key:
        """An answer key's folder. A key that could not be completed is not
        tried again for the next row: with no network, each try is slow."""
        if name not in self._keys:
            try:
                self._keys[name] = keys.ensure(
                    name, self.inputs.pins[name], Path(self.context.keys)
                )
            except Blocked as blocked:
                self._keys[name] = blocked
        found = self._keys[name]
        if isinstance(found, Blocked):
            raise found
        return found

    def environment(self, python: str) -> dict[str, Any]:
        """The scorecard's `python` is the one JMo ran on, when it ran."""
        if self.build.problem is None:
            said = self.product_python(
                "import platform as p; print(p.python_version())"
            )
            python = said.stdout.strip() or python
        tools: dict[str, str] = {}
        for name in ("tools", "full_tools", "cluster_tools", "history_tools"):
            if name in self.__dict__:
                tools |= self.__dict__[name].versions
        return {"python": python, "tools": dict(sorted(tools.items()))}


def said_version(said: Command) -> str:
    """The version a tool gives for itself, or "none" if it gives none."""
    match = _VERSION.search(said.stdout + said.stderr)
    return match.group() if match and said.exit_code == 0 else "none"


def declared_yara(build: Build) -> str | None:
    """The version of YARA-X that pyproject.toml's `yara` extra pins."""
    declared = tomllib.loads(build.committed["pyproject.toml"])
    for need in declared["project"]["optional-dependencies"]["yara"]:
        name, _, version = str(need).replace(" ", "").partition("==")
        if name == "yara-x" and version:
            return version
    return None


def shipped_opa(build: Build) -> dict[str, Any]:
    """The `policy.opa` settings in the jmo.yml that JMo ships, if it has any."""
    try:
        return dict(yaml.safe_load(build.committed["jmo.yml"])["policy"]["opa"])
    except (LookupError, TypeError, ValueError, yaml.YAMLError):
        return {}


def declared_version(build: Build) -> str:
    declared = tomllib.loads(build.committed["pyproject.toml"])
    return str(declared["project"]["version"])
