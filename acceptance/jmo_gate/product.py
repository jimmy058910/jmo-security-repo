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
import tomllib
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

import yaml

from . import keys
from .inputs import Inputs
from .process import CALLER, NETWORK, Command, inherited, run
from .record import Blocked, Problem, RowRecord, error_line, signature
from .repository import Commit, UnsafeTree, export

PYTHON = "3.12"

# The light set, and how each tool is asked for its own version.
TOOLS = {
    "zizmor": "--version",
    "gitleaks": "version",
    "shellcheck": "--version",
    "hadolint": "--version",
    "opengrep": "--version",
    "opa": "version",
}
# Where J01 and J02 take what they expect, and the schema J10 uses if it has the
# pinned hash. They are read before the build, because the candidate's `setup.py`
# runs in the folder that holds them.
FINDING_SCHEMA = "docs/schemas/common_finding.v1.json"
DECLARED = ("pyproject.toml", "versions.yaml", FINDING_SCHEMA)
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
        return inherited(NETWORK) | {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "LANG": "C.UTF-8",
            "PATH": f"{bin_dir or self.bin}:/usr/bin:/bin",
            "TMPDIR": str(self.tmp),
        }

    def need_absent(self, *tools: str) -> None:
        """Raise `Blocked` if this host has one of these tools where `jmo` can
        see it: a row about a missing tool could not be tried then."""
        path = self.env(self.work / "home")["PATH"]
        found = sorted(tool for tool in tools if shutil.which(tool, path=path))
        if found:
            raise Blocked(
                "tool-on-host",
                f"this host has {', '.join(found)} in /usr/bin or /bin, so it "
                "cannot be missing here",
                detail=found,
            )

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
        if not (self.bin / "jmo").exists():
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

    def product_python(self, code: str) -> Command:
        """Ask the Python that JMo is installed in, from outside any checkout."""
        python = self.work / "uv-tools" / "jmo-security" / "bin" / "python"
        return run(
            [str(python), "-I", "-c", code],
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

    @cached_property
    def tools(self) -> Tools:
        self.need_jmo()
        home = self.work / "tools-home"
        env = self.env(home)
        install = run(
            ["jmo", "tools", "install", "--yes", *TOOLS],
            cwd=self.folder("tools"),
            env=env,
            timeout=600,
            scratch=self.tmp,
        )
        versions = {}
        for tool, ask in TOOLS.items():
            # The file JMo installed, never one found on PATH.
            binary = home / ".jmo" / "bin" / tool
            if not binary.is_file():
                continue
            said = run(
                [str(binary), ask], cwd=home, env=env, timeout=60, scratch=self.tmp
            )
            match = _VERSION.search(said.stdout + said.stderr)
            versions[tool] = match.group() if match and said.exit_code == 0 else "none"
        return Tools(home, install, versions)

    def need_tool(self, tool: str) -> str:
        """The version of a tool JMo installed. Raise `Blocked` without one."""
        version = self.tools.versions.get(tool, "none")
        if version == "none":
            raise Blocked(
                "scanner-missing",
                f"{tool} is not installed",
                detail=tool,
                commands=[self.tools.install],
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
        """Install the same wheel again, with this PyYAML. Returns the folder
        that holds its `jmo`."""
        root = self.work / f"pyyaml-{version}"
        env = self.uv_env() | {
            "UV_TOOL_DIR": str(root / "tools"),
            "UV_TOOL_BIN_DIR": str(root / "bin"),
        }
        done = run(
            ["uv", "tool", "install", "--python", PYTHON]
            + ["--with", f"pyyaml=={version}", self.build.wheel],
            cwd=self.work,
            env=env,
            timeout=300,
            scratch=self.tmp,
        )
        if done.exit_code != 0:
            raise Blocked(
                "pyyaml-install",
                f"the wheel does not install with PyYAML {version}: "
                f"{error_line(done.stderr) or 'no output'}",
                detail={"pyyaml": version, "exit": done.exit_code},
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
        tools = self.tools.versions if "tools" in self.__dict__ else {}
        return {"python": python, "tools": dict(sorted(tools.items()))}


def declared_version(build: Build) -> str:
    declared = tomllib.loads(build.committed["pyproject.toml"])
    return str(declared["project"]["version"])
