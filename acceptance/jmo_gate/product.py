"""Build the candidate's wheel, install it, and run the installed `jmo`.

Adapted from tests/integration/test_wheel_install.py: the sdist first and the
wheel from it, which is the release's route, then an install that holds only
the wheel and its dependencies. The differences are that the sources come from
`git archive` of the candidate, never a working tree, and that the install is
the one README.md documents: `uv tool install --python 3.12 "...[yara]"`.
"""

from __future__ import annotations

import hashlib
import re
import tarfile
import tomllib
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

import yaml

from . import GateFault, keys
from .process import CALLER, NETWORK, Command, inherited, run
from .record import Blocked, Problem, RowRecord, error_lines, signature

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
_VERSION = re.compile(r"\d+\.\d+\.\d+")


@dataclass(frozen=True)
class Context:
    """What one run was asked to do. The gate writes it and the journeys'
    process reads it."""

    git_dir: str
    commit: str
    commit_time: str
    journeys_commit: str
    out: str
    work: str
    keys: str
    started: str
    selected: list[str]


@dataclass
class Build:
    source: Path
    wheel_sha256: str = ""
    commands: list[Command] = field(default_factory=list)
    # Why there is no installed `jmo`, if there is none.
    problem: Problem | None = None

    def read(self, name: str) -> str:
        return (self.source / name).read_text(encoding="utf-8")


@dataclass
class Tools:
    home: Path
    install: Command
    versions: dict[str, str]  # what each installed tool says it is


def export(git_dir: str, commit: str, target: Path, work: Path) -> None:
    """The candidate's tracked files, without its own `acceptance/`. Raises
    `tarfile.TarError` for a tree that cannot be unpacked safely, such as one
    with a link that leaves it."""
    tar = target.with_suffix(".tar")
    # An explicit git directory: from a folder inside a checkout, `git archive`
    # exports that folder alone.
    made = run(
        ["git", f"--git-dir={git_dir}", "archive", "--format=tar"]
        + [f"--output={tar}", commit],
        cwd=work,
        env=inherited(CALLER),
        timeout=120,
        scratch=work,
    )
    if made.exit_code != 0:
        raise GateFault(f"git archive of {commit} failed: {made.stderr.strip()}")
    with tarfile.open(tar) as archive:
        members = [
            m for m in archive if m.name.rstrip("/").split("/")[0] != "acceptance"
        ]
        archive.extractall(target, members=members, filter="data")
    tar.unlink()


class Run:
    """What the journeys share. Each part is made once, when a row needs it."""

    def __init__(self, context: Context) -> None:
        self.context = context
        self.work = Path(context.work)
        self.tmp = self.work / "tmp"
        self.tmp.mkdir(exist_ok=True)
        self.bin = self.work / "bin"
        self._keys: dict[str, Path | Blocked] = {}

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
            "SOURCE_DATE_EPOCH": self.context.commit_time,
        }

    def env(self, home: Path) -> dict[str, str]:
        """What a user's shell gives `jmo`, with a home folder of its own. The
        caller's PATH is left out: a scanner on it would stand in for one JMo
        did not install."""
        home.mkdir(parents=True, exist_ok=True)
        return inherited(NETWORK) | {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "LANG": "C.UTF-8",
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "TMPDIR": str(self.tmp),
        }

    @cached_property
    def build(self) -> Build:
        folder = self.work / "build"
        folder.mkdir()
        build = Build(source=folder / "src")
        try:
            export(self.context.git_dir, self.context.commit, build.source, self.work)
        except tarfile.TarError as exc:
            kind = type(exc).__name__
            text = f"the commit's files cannot be unpacked safely ({kind})"
            build.problem = Problem("source-export", text, kind)
            return build

        def step(argv: list[str], key: str, what: str) -> bool:
            done = run(
                argv, cwd=folder, env=self.uv_env(), timeout=300, scratch=self.tmp
            )
            build.commands.append(done)
            if done.exit_code == 0:
                return True
            build.problem = Problem(
                key,
                f"{what}: " + (" ".join(error_lines(done.stderr, 1)) or "no output"),
                {
                    "exit": done.exit_code,
                    "timed_out": done.timed_out,
                    "errors": error_lines(done.stderr),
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
        wheel = f"./dist/{wheels[0].name}[yara]"
        if not step(
            ["uv", "tool", "install", "--python", PYTHON, wheel],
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
            sections = yaml.safe_load(self.build.read("versions.yaml"))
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

    def key(self, name: str) -> Path:
        """An answer key's folder. A key that could not be completed is not
        tried again for the next row: with no network, each try is slow."""
        if name not in self._keys:
            try:
                self._keys[name] = keys.ensure(name, Path(self.context.keys))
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
    return str(tomllib.loads(build.read("pyproject.toml"))["project"]["version"])
