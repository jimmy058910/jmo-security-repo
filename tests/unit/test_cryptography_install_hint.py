"""The command JMo prints where the `cryptography` package cannot be imported.

Encrypting the stored findings needs `cryptography`, and the documented install,
`uv tool install --python 3.12 "jmo-security[yara]"`, does not bring it. Each
expected text is written out here rather than built from the constant, so that a
wrong constant fails these tests.

These tests are not in `test_history_db.py`'s `TestEncryptionDecryption`: that
class is skipped where `cryptography` cannot be imported, and these need no
package.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

import pytest

from scripts.core.history_db import (
    CRYPTOGRAPHY_INSTALL_HINT,
    decrypt_raw_finding,
    encrypt_raw_finding,
)

REPO = Path(__file__).resolve().parents[2]


def _no_package(monkeypatch: pytest.MonkeyPatch) -> None:
    # `None` in sys.modules makes the import raise ImportError, as it does
    # where the package is not installed.
    monkeypatch.setitem(sys.modules, "cryptography.fernet", None)


def test_the_hint_adds_the_package_to_the_documented_install() -> None:
    assert CRYPTOGRAPHY_INSTALL_HINT == (
        'uv tool install --python 3.12 "jmo-security[yara]" --with cryptography '
        "(or pip install cryptography)"
    )


def test_every_extra_the_hint_names_exists() -> None:
    """Every extra in a `jmo-security[...]` of the hint is one `pyproject.toml` has.

    The library's message used to say `pip install "jmo-security[encryption]"`,
    and JMo has no `encryption` extra, so that command did not add the package.
    """
    pyproject = tomllib.loads((REPO / "pyproject.toml").read_bytes().decode("utf-8"))
    extras = set(pyproject["project"]["optional-dependencies"])

    named = [
        extra.strip()
        for group in re.findall(r"jmo-security\[([^\]]*)\]", CRYPTOGRAPHY_INSTALL_HINT)
        for extra in group.split(",")
    ]

    assert named, "the hint names no jmo-security[...] extra to check"
    assert set(named) <= extras, f"not extras of JMo: {sorted(set(named) - extras)}"


def test_encrypting_without_the_package_names_the_command_that_adds_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JMO_ENCRYPTION_KEY", "test-key-32-chars-long-here!!")
    _no_package(monkeypatch)

    with pytest.raises(ImportError) as raised:
        encrypt_raw_finding('{"secret": "my-api-key"}')

    assert str(raised.value) == (
        "cryptography library required for encryption. Install with: "
        'uv tool install --python 3.12 "jmo-security[yara]" --with cryptography '
        "(or pip install cryptography)"
    )


def test_decrypting_without_the_package_names_the_command_that_adds_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The package is imported before the key is read, so no key is needed.
    monkeypatch.delenv("JMO_ENCRYPTION_KEY", raising=False)
    _no_package(monkeypatch)

    with pytest.raises(ImportError) as raised:
        decrypt_raw_finding("not-a-fernet-token")

    assert str(raised.value) == (
        "cryptography library required for decryption. Install with: "
        'uv tool install --python 3.12 "jmo-security[yara]" --with cryptography '
        "(or pip install cryptography)"
    )
