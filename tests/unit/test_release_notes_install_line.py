"""The release notes' install command installs the documented extra.

A GitHub release told readers `pip install jmo-security==X`, which since
#1577 installs JMo without the YARA-X engine. Handed over 2026-11-05: the
notes name the install the docs name, `jmo-security[yara]`.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from scripts.dev import generate_release_notes as notes_module


def test_the_release_notes_install_the_yara_extra(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("CHANGELOG.md").write_text(
        "## [2.0.1] - 2027-01-15\n\n### Fixed\n\n- **A fix.** What it was, and what it is.\n",
        encoding="utf-8",
    )
    with patch.object(
        notes_module, "get_contributors_since_last_release", return_value=[]
    ):
        notes = notes_module.format_release_notes("2.0.1", "v2.0.1")

    assert 'pip install "jmo-security[yara]==2.0.1"' in notes
    assert "pip install jmo-security==" not in notes
