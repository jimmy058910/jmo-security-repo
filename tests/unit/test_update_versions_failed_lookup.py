"""A version lookup that failed is named, and is never "up to date" (#1999).

`update_versions.py` asks `gh` and `pip` for each tool's latest version. A lookup
that failed printed a warning for its tool, and the run then ended as one that had
found nothing to update: "All tools are up to date", exit 0. release.yml took that
for its answer, so a release could go out with old tools.

These run `main()` on a registry of their own, with a stand-in for the two programs.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


def _load_module():
    script = (
        Path(__file__).resolve().parents[2] / "scripts" / "dev" / "update_versions.py"
    )
    spec = importlib.util.spec_from_file_location("update_versions", script)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


update_versions = _load_module()

REGISTRY = """\
python_tools:
  checkov: {version: 3.4.11, pypi_package: checkov}
binary_tools:
  trivy:
    version: 0.74.0
    github_repo: aquasecurity/trivy
  syft:
    version: 1.57.2
    github_repo: anchore/syft
special_tools:
  opa:
    version: 1.23.0
    github_repo: open-policy-agent/opa
"""
CURRENT = {"checkov": "3.4.11", "trivy": "0.74.0", "syft": "1.57.2", "opa": "1.23.0"}
UP_TO_DATE = re.compile(r"up[ -]to[ -]date")


@pytest.fixture
def run(monkeypatch, capsys, tmp_path):
    """Run the script. `latest` answers for each tool, and None is a failed lookup.
    `add` puts an entry called `local` at the head of a section."""
    registry = tmp_path / "versions.yaml"
    registry.write_bytes(REGISTRY.encode())
    monkeypatch.setattr(update_versions, "VERSIONS_YAML", registry)

    def _run(*args: str, add: tuple[str, str] = ("", ""), **latest: str | None):
        section, fields = add
        entry = f"{section}:\n  local: {{version: 1.0.0{fields}}}\n"
        registry.write_bytes(REGISTRY.replace(f"{section}:\n", entry, 1).encode())
        answers = CURRENT | latest
        _run.asked = {}

        def program(cmd, **_):
            if cmd[:2] == ["gh", "api"]:
                tool = re.fullmatch(r"repos/[^/]+/(.+)/releases/latest", cmd[2])[1]
                text = json.dumps({"tag_name": f"v{answers[tool]}"})
            else:
                assert cmd[:3] == ["pip", "index", "versions"], cmd
                tool = cmd[3]
                text = f"{tool} ({answers[tool]})\nAvailable versions: ..."
            _run.asked[tool] = cmd[0]
            if answers[tool] is None:
                raise subprocess.CalledProcessError(4, cmd)
            return SimpleNamespace(stdout=text)

        # The module's own name for it, so nothing else loses `subprocess`.
        monkeypatch.setattr(
            update_versions,
            "subprocess",
            SimpleNamespace(
                run=program, CalledProcessError=subprocess.CalledProcessError
            ),
        )
        monkeypatch.setattr(sys, "argv", ["update_versions.py", *args])
        code = update_versions.main()
        out = re.sub(r"\x1b\[[0-9;]*m", "", capsys.readouterr().out)
        return code, out.splitlines(), registry.read_text(encoding="utf-8")

    return _run


def _named(*tools: str) -> str:
    return (
        f"[warn] Could not look up the latest version of {len(tools)} tool(s): "
        + ", ".join(tools)
    )


def test_every_lookup_worked_and_nothing_is_outdated(run) -> None:
    code, lines, _ = run("--check-latest")
    assert code == 0
    assert lines[-1] == "[ok] All tools are up to date"
    assert "[ok] trivy: 0.74.0 (latest)" in lines


def test_an_outdated_tool_is_no_failure(run) -> None:
    code, lines, _ = run("--check-latest", trivy="0.75.0")
    assert code == 0
    # release.yml and maintenance.yml look for these two words.
    assert "[warn] trivy: 0.74.0 → 0.75.0 (UPDATE AVAILABLE)" in lines
    assert lines[-1] == "[warn] 1 tool(s) have updates available"
    assert run("--check-latest", "--fail-if-outdated", trivy="0.75.0")[0] == 1


@pytest.mark.parametrize(
    "failing",
    [["trivy"], ["checkov"], ["checkov", "trivy", "syft", "opa"]],
    ids=["one-github", "pypi", "all"],
)
def test_a_failed_lookup_is_named_last_and_has_its_own_exit_code(run, failing) -> None:
    code, lines, _ = run("--check-latest", **dict.fromkeys(failing))
    assert code == update_versions.EXIT_LOOKUP_FAILED == 3
    assert lines[-1] == _named(*failing)
    for tool in ("checkov", "trivy", "syft", "opa"):  # every tool still has its line
        said = "Failed to check latest version" if tool in failing else "(latest)"
        assert [ln for ln in lines if f"] {tool}: " in ln and said in ln], tool
    assert not UP_TO_DATE.search("\n".join(lines))


@pytest.mark.parametrize("flags", [[], ["--fail-if-outdated"]])
def test_a_failed_lookup_counts_before_an_outdated_tool(run, flags) -> None:
    code, lines, _ = run("--check-latest", *flags, trivy="0.75.0", opa=None)
    assert code == 3
    assert lines[-2:] == ["[warn] 1 tool(s) have updates available", _named("opa")]


# The registry makes both source fields optional, in every section.
no_source = pytest.mark.parametrize(
    "fields",
    [
        "",
        ", pypi_package: null, github_repo: null",
        ", pypi_package: '', github_repo: ''",
    ],
    ids=["missing", "null", "empty"],
)
NO_SOURCE = "[warn] local: no pypi_package or github_repo to check against"


@no_source
@pytest.mark.parametrize("section", ["python_tools", "binary_tools", "special_tools"])
def test_a_tool_with_no_source_is_not_a_failed_lookup(run, section, fields) -> None:
    code, lines, _ = run("--check-latest", add=(section, fields))
    assert code == 0
    assert lines.count(NO_SOURCE) == 1
    assert set(run.asked) == set(CURRENT)  # every other tool is still looked up
    assert lines[-1] == "[ok] All tools are up to date"


@no_source
@pytest.mark.parametrize("section", ["binary_tools", "special_tools"])
def test_a_tool_with_no_source_hides_no_failure_before_it(run, section, fields) -> None:
    code, lines, _ = run("--check-latest", add=(section, fields), checkov=None)
    assert code == 3
    assert NO_SOURCE in lines
    assert "[ok] opa: 1.23.0 (latest)" in lines  # it stands after both
    assert lines[-1] == _named("checkov")


@pytest.mark.parametrize(
    ("section", "fields", "program"),
    [
        ("binary_tools", ", pypi_package: local", "pip"),
        ("python_tools", ", github_repo: acme/local", "gh"),
        ("python_tools", ", pypi_package: '', github_repo: acme/local", "gh"),
    ],
    ids=["binary-on-pypi", "python-on-github", "python-with-an-empty-package"],
)
def test_the_source_decides_where_to_look_not_the_section(
    run, section, fields, program
) -> None:
    add = (section, fields)
    code, lines, _ = run("--check-latest", add=add, local="1.0.0")
    assert (code, run.asked["local"]) == (0, program)
    assert "[ok] local: 1.0.0 (latest)" in lines

    code, lines, _ = run("--check-latest", add=add, local="1.1.0")
    assert code == 0
    assert "[warn] local: 1.0.0 → 1.1.0 (UPDATE AVAILABLE)" in lines

    code, lines, _ = run("--check-latest", add=add, local=None)
    assert (code, lines[-1]) == (3, _named("local"))


def test_update_all_moves_the_others_and_still_fails(run) -> None:
    """release.yml runs it after a check that passed, and it asks again."""
    code, lines, registry = run("--update-all", trivy="0.75.0", opa=None)
    assert code == 3
    assert lines[-1] == _named("opa")
    assert "version: 0.75.0" in registry
    assert "version: 1.23.0" in registry

    code, lines, _ = run("--update-all", opa=None)
    assert code == 3
    assert not UP_TO_DATE.search("\n".join(lines))
    assert run("--update-all", trivy="0.75.0")[0] == 0


def test_check_outdated_names_it_and_goes_on(run) -> None:
    """The weekly job files issues with it, so it keeps exit 0."""
    code, lines, _ = run("--check-outdated", opa=None)
    assert code == 0
    assert lines[-1] == _named("opa")
    assert not UP_TO_DATE.search("\n".join(lines))
