"""The history is read in a folder with a `#`, a `?` or a `%` in its name.

Most of the commands that only read the history open it by an address, and SQLite
ends the path in one at a `#` or a `?` and decodes `%XX` in it. A scan was stored in
a folder called `C#`, and then `jmo history list` said "no such table: scans" and left
an empty file `C` beside the folder (#2040). `jmo history verify` opens the database
by its path, and it did read such a folder.

The commands run here are real ones, in a child process with a home of its own.
"""

from __future__ import annotations

import os
import re
import sqlite3
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

import pytest

from scripts.core.history_db import _read_only_uri_text, read_only_uri, store_scan
from tests.conftest import IS_LINUX, unix_only, windows_only

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"

NAMES = [
    "a#b",
    pytest.param("a?b", marks=unix_only),  # Windows has no such name
    "a%20b",
    "a%b",
    "C#",
    "a b",
    # From its bytes, so that the test can make it in a locale without the letter.
    pytest.param(os.fsdecode("\u00e9t\u00e9".encode()), id="not-ascii"),
]
# Four of the commands that read the history. `{id}` is the id of the stored scan.
COMMANDS = {
    "history list": ["history", "list"],
    "history show": ["history", "show", "{id}"],
    "trends show": ["trends", "show", "{id}"],
    "history query": ["history", "query", "SELECT COUNT(*) FROM scans"],
}
each_listed_command = pytest.mark.parametrize("command", COMMANDS)


def _store(folder: Path) -> tuple[Path, str]:
    """Store one scan in a new database in `folder`: the database and the id."""
    folder.mkdir(parents=True)
    db = folder / "history.db"
    return db, store_scan(folder.parent, ["trivy"], db_path=db, findings=[])


def _check_it_reads(jmo_runner, command: str, db: Path, scan_id: str) -> None:
    """`command` reads the one scan in `db`, and adds nothing beside its folder."""
    beside = db.parent.parent
    before = sorted(os.listdir(beside))
    argv = [arg.format(id=scan_id) for arg in COMMANDS[command]]

    done = jmo_runner(
        [*argv, "--history-db", str(db)], encoding="utf-8", errors="replace"
    )

    # Together, because the fault could show in both.
    after = sorted(os.listdir(beside))
    assert (done.returncode, after) == (0, before), done.stderr
    if command == "history query":
        assert re.findall(r"\d+", done.stdout) == ["1"]
    else:
        assert scan_id[:8] in done.stdout


@each_listed_command
@pytest.mark.parametrize("name", NAMES)
def test_each_listed_command_reads_the_history_in_a_folder_with_a_listed_name(
    tmp_path, jmo_runner, name, command
):
    db, scan_id = _store(tmp_path / "projects" / name)

    _check_it_reads(jmo_runner, command, db, scan_id)


@each_listed_command
@pytest.mark.skipif(
    not IS_LINUX,
    reason="only Linux is known to take bytes that are not UTF-8 as a folder name",
)
def test_each_listed_command_reads_the_history_in_a_folder_whose_name_is_not_utf8(
    tmp_path, jmo_runner, command
):
    """Such a name reaches Python as text that UTF-8 cannot encode, so the address
    is made of the bytes the name has on disk. `jmo history stats` is not in the
    list, and it fails in such a folder."""
    db, scan_id = _store(tmp_path / "projects" / os.fsdecode(b"x\xff"))

    _check_it_reads(jmo_runner, command, db, scan_id)


@windows_only
@pytest.mark.parametrize("command", ["history list", "history query"])
def test_history_list_and_query_read_the_history_on_a_network_share(
    tmp_path, jmo_runner, command
):
    """SQLite has no WAL mode over a network, and a stored database is in it, so
    this one is taken out of it first."""
    db, scan_id = _store(tmp_path / "projects" / "app")
    conn = sqlite3.connect(db)
    mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
    conn.close()
    assert mode == "delete"
    share = f"\\\\localhost\\{db.drive[0]}$"

    _check_it_reads(
        jmo_runner, command, Path(share + str(db)[len(db.drive) :]), scan_id
    )


@pytest.mark.parametrize(
    ("path", "address"),
    [
        (
            PurePosixPath("/home/me/a#b/history.db"),
            "file:///home/me/a%23b/history.db?mode=ro",
        ),
        (
            PurePosixPath("/home/me/a?b/50%/a%20b/history.db"),
            "file:///home/me/a%3Fb/50%25/a%2520b/history.db?mode=ro",
        ),
        (
            PureWindowsPath(r"C:\x\a#b\history.db"),
            "file:///C:/x/a%23b/history.db?mode=ro",
        ),
        (
            PureWindowsPath(r"\\server\share\x\history.db"),
            "file:////server/share/x/history.db?mode=ro",
        ),
    ],
    ids=["posix", "posix-question-mark-and-percent", "windows-drive", "windows-share"],
)
def test_the_address_escapes_the_path_and_keeps_its_start(path: PurePath, address: str):
    """The drive's colon stays, and a share keeps both of its slashes: with the
    server as the address's host, SQLite says "invalid uri authority"."""
    assert _read_only_uri_text(path) == address


def test_the_address_of_a_relative_path_is_that_of_the_whole_path(
    tmp_path, monkeypatch
):
    """The default database is the relative `.jmo/history.db`."""
    monkeypatch.chdir(tmp_path)

    assert read_only_uri(Path("a#b/history.db")) == _read_only_uri_text(
        tmp_path.resolve() / "a#b" / "history.db"
    )


def test_only_history_db_has_the_text_of_a_read_only_address():
    """`jmo history query` wrote its own, which SQLite refuses for a share. This looks
    for the text `mode=ro` in the Python files under `scripts/`."""
    writers = {
        path.relative_to(SCRIPTS).as_posix()
        for path in SCRIPTS.rglob("*.py")
        if "mode=ro" in path.read_text(encoding="utf-8")
    }

    assert writers == {"core/history_db.py"}
