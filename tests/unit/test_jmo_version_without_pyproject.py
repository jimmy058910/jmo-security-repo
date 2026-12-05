"""The version JMo writes in a wheel installation, which has no pyproject.toml (#1147).

A wheel installs `scripts/` into site-packages and does not ship
`pyproject.toml`. Three writers looked for that file beside their own source, so
in a wheel installation findings.json and findings.yaml said `jmo_version`
1.0.0, the SARIF driver said 1.0.2, and `jmo attest` stopped with
FileNotFoundError before it wrote a statement.

Each test here points the `__file__` of the writers and of the shared resolver
into an empty folder laid out like site-packages, and gives the lookup of the
installed package's version an answer that no checkout declares. Only that
lookup can give the version the tests expect. If the lookup fails, the resolver
finds no pyproject.toml above its own file and gives "unknown", as it would in a
wheel.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

from scripts.core import jmo_version
from scripts.core.attestation import provenance
from scripts.core.reporters import basic_reporter, sarif_reporter, yaml_reporter

# Not the checkout's version, and not 1.0.0 or 1.0.2, which the writers used to
# write when they found no pyproject.toml.
INSTALLED_VERSION = "9.8.7"


@pytest.fixture
def wheel_installation(tmp_path: Path) -> Iterator[None]:
    """Lay the modules out as a wheel does and give the installed version."""
    site_packages = tmp_path / "site-packages"
    site_packages.mkdir()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(jmo_version, "version", lambda name: INSTALLED_VERSION)
        for module in (jmo_version, basic_reporter, sarif_reporter, provenance):
            relative = Path(*module.__name__.split(".")).with_suffix(".py")
            patch.setattr(module, "__file__", str(site_packages / relative))
        jmo_version.get_jmo_version.cache_clear()
        yield
    # Cleared once the patches are undone, so no other test sees INSTALLED_VERSION.
    jmo_version.get_jmo_version.cache_clear()


@pytest.mark.usefixtures("wheel_installation")
def test_findings_json_and_yaml_name_the_installed_version(tmp_path: Path) -> None:
    """Both reports take their `meta` block from basic_reporter's metadata."""
    basic_reporter.write_json([], tmp_path / "findings.json")
    yaml_reporter.write_yaml([], tmp_path / "findings.yaml")

    as_json = json.loads((tmp_path / "findings.json").read_text(encoding="utf-8"))
    as_yaml = yaml.safe_load((tmp_path / "findings.yaml").read_text(encoding="utf-8"))
    assert as_json["meta"]["jmo_version"] == INSTALLED_VERSION
    assert as_yaml["meta"]["jmo_version"] == INSTALLED_VERSION


@pytest.mark.usefixtures("wheel_installation")
def test_sarif_driver_names_the_installed_version(tmp_path: Path) -> None:
    """A SARIF upload credits its findings to the version its driver names."""
    sarif_reporter.write_sarif([], tmp_path / "findings.sarif")

    sarif = json.loads((tmp_path / "findings.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["tool"]["driver"]["version"] == INSTALLED_VERSION


@pytest.mark.usefixtures("wheel_installation")
def test_attestation_builder_names_the_installed_version(tmp_path: Path) -> None:
    """`jmo attest` writes this statement; its builder names the version.

    The generator is built inside the test, after the fixture's patches, because
    its `__init__` looks the version up and keeps it.
    """
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps({"findings": []}), encoding="utf-8")

    statement = provenance.ProvenanceGenerator().generate(
        findings_path=findings, tools=[], targets=[]
    )

    builder = statement["predicate"]["runDetails"]["builder"]
    assert builder["version"]["jmo"] == INSTALLED_VERSION
