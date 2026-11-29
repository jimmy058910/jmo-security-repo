"""`stat_probe` answers the same on every Python (#1747).

Python 3.14's `Path.exists()`, `is_dir()` and `is_file()` return False where
3.12's and 3.13's raise. The expected answers are 3.12's, written out: taken
from the `Path` methods, they would change with the Python that runs this.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path

import pytest

from scripts.core.stat_probe import probe_exists, probe_is_dir, probe_is_file
from tests.conftest import needs_permissions, path_mode, skip_on_windows

PROBES = [probe_exists, probe_is_dir, probe_is_file]


def test_a_directory_and_a_file_are_told_apart(tmp_path: Path) -> None:
    file = tmp_path / "file"
    file.write_bytes(b"x")

    assert [probe(tmp_path) for probe in PROBES] == [True, True, False]
    assert [probe(file) for probe in PROBES] == [True, False, True]


@pytest.mark.parametrize("probe", PROBES)
@pytest.mark.parametrize("name", ["nope", "nope/inside", "file/inside", "nul\0"])
def test_what_is_not_there_is_false(tmp_path: Path, probe, name: str) -> None:
    (tmp_path / "file").write_bytes(b"x")

    assert probe(tmp_path / name) is False


@skip_on_windows  # symlinks need privileges there
@pytest.mark.parametrize("probe", PROBES)
def test_a_link_to_nothing_or_to_itself_is_false(tmp_path: Path, probe) -> None:
    (tmp_path / "dangling").symlink_to(tmp_path / "nope")
    (tmp_path / "loop").symlink_to(tmp_path / "loop")

    assert probe(tmp_path / "dangling") is False
    assert probe(tmp_path / "loop") is False


@needs_permissions
@pytest.mark.parametrize("probe", PROBES)
@pytest.mark.parametrize("mode", [0o000, 0o400], ids=["000", "400"])
def test_anything_under_a_directory_it_may_not_search_raises(
    tmp_path: Path, probe, mode: int
) -> None:
    """A path that is not there as well: the OS refuses before it looks."""
    locked = tmp_path / "locked"
    (locked / "there").mkdir(parents=True)
    link = tmp_path / "link"
    link.symlink_to(locked / "there")

    with path_mode(locked, mode):
        for path in (locked / "there", locked / "nope", link):
            with pytest.raises(PermissionError):
                probe(path)


@needs_permissions
def test_the_directory_itself_is_there(tmp_path: Path) -> None:
    """Its own permissions cover what is inside it, not its own stat."""
    with path_mode(tmp_path, 0o000):
        assert probe_exists(tmp_path) is True
        assert probe_is_dir(tmp_path) is True


@skip_on_windows  # a long name is error 123 or 206 there
@pytest.mark.parametrize("probe", PROBES)
def test_a_name_too_long_for_the_filesystem_raises(tmp_path: Path, probe) -> None:
    """Not a permission: 3.14 answers False for every error, not only EACCES."""
    with pytest.raises(OSError) as caught:
        probe(tmp_path / ("n" * 300))
    assert caught.value.errno == errno.ENAMETOOLONG


class _WindowsError(OSError):
    """An `OSError` with Windows' `winerror`, which other platforms leave out."""

    def __init__(self, number: int, winerror: int) -> None:
        super().__init__(number, os.strerror(number))
        self._winerror = winerror

    @property
    def winerror(self) -> int:  # type: ignore[override]
        return self._winerror


@pytest.mark.parametrize("probe", PROBES)
@pytest.mark.parametrize(
    ("number", "winerror", "missing"),
    [
        (errno.EACCES, 21, True),  # the drive is not ready
        (errno.EINVAL, 123, True),  # a name Windows does not allow
        (errno.EINVAL, 1921, True),  # a link that leads back to itself
        (errno.EACCES, 5, False),  # access denied
    ],
)
def test_windows_errors_are_sorted_by_their_own_number(
    tmp_path: Path, monkeypatch, probe, number: int, winerror: int, missing: bool
) -> None:
    """21's errno is EACCES, as "access denied" is, so errno cannot tell a
    missing drive from a refusal, and 123 (`a<b`) must stay "does not exist"."""

    def refused(self: Path, **_kwargs) -> os.stat_result:
        raise _WindowsError(number, winerror)

    # Patched only around the check: the suite's own guards call stat() too.
    with monkeypatch.context() as patched:
        patched.setattr(Path, "stat", refused)
        try:
            answer = probe(tmp_path)
        except OSError:
            answer = "raised"

    assert answer == (False if missing else "raised")
