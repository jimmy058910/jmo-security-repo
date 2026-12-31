"""`jmo history repair` keeps every backup and puts back the right counts (#2035, #2036).

A repair that failed after it had deleted the old database left an empty one. The next
repair copied that over the backup, and then no file held the scans. So each repair makes
a backup of its own, of the database's files as they are on disk, and writes to no name
that is taken.

This file runs on Windows too: a file mode, and a symbolic link, are the only things
that a case is skipped for there. What else is true of the modes is in
`test_history_db_permissions.py`.
"""

from __future__ import annotations

import errno
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
from collections.abc import Callable
from contextlib import closing
from itertools import takewhile
from pathlib import Path

import pytest

from scripts.core import history_integrity
from scripts.core.history_db import SEVERITIES
from scripts.core.history_integrity import recover_database
from tests.conftest import IS_WINDOWS
from tests.scan_records import Scans, finding, ran

REPO = Path(__file__).resolve().parents[2]
BACKUP = "history.db.backup"
needs_symlinks = pytest.mark.skipif(
    IS_WINDOWS, reason="a Windows account may not be allowed to make a symbolic link"
)
needs_modes = pytest.mark.skipif(
    IS_WINDOWS, reason="Windows has no file mode that keeps other users out"
)

# 13 findings, as in the issue.
FOUND = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 3, "INFO": 4}


def store(folder: Path, *severities: str, name: str = "f") -> Path:
    """Store a scan with a finding of each severity in the folder's database."""
    scans = Scans(folder, "history")
    found = [
        finding(f"{name}{number}", "hadolint", severity)
        for number, severity in enumerate(severities)
    ]
    scans.add(found, {"app": [ran("hadolint")]})
    return scans.database


@pytest.fixture
def db(tmp_path: Path) -> Path:
    """One scan with 13 findings."""
    return store(tmp_path, *(s for s, count in FOUND.items() for _ in range(count)))


def change(db: Path, *statements: str) -> None:
    with closing(sqlite3.connect(db)) as conn, conn:
        for statement in statements:
            conn.execute(statement)


def give_a_refused_severity(db: Path) -> None:
    """The new database takes no such finding, so the import fails."""
    change(
        db,
        "PRAGMA ignore_check_constraints = ON",
        "UPDATE findings SET severity = 'NO SEVERITY' WHERE rowid = 1",
    )


def give_an_orphan(db: Path) -> None:
    """A finding whose scan is missing goes back, and the check afterwards names it."""
    change(db, "UPDATE findings SET scan_id = 'no such scan' WHERE rowid = 1")


def killed(db: Path, *statements: str) -> None:
    """Run these in another process, and kill it while it has the database open."""
    writer = (
        "import sqlite3, sys, time\n"
        "conn = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
        "for statement in sys.argv[2:]:\n"
        "    conn.execute(statement).fetchall()\n"
        "print('done', flush=True)\n"
        "time.sleep(60)\n"
    )
    with subprocess.Popen(
        [sys.executable, "-c", writer, str(db), *statements], stdout=subprocess.PIPE
    ) as process:
        try:
            assert process.stdout is not None
            assert process.stdout.readline().strip() == b"done"
        finally:
            process.kill()


def leave_a_wal(db: Path) -> None:
    """A committed change that is only in the `-wal`."""
    killed(
        db,
        "PRAGMA journal_mode = WAL",
        "PRAGMA wal_autocheckpoint = 0",
        "UPDATE scans SET branch = 'only in the wal'",
    )
    assert beside(db, "-wal").stat().st_size
    assert b"only in the wal" not in db.read_bytes()


def leave_a_journal(db: Path) -> None:
    """Half of a change that was not committed: the main file has it, and the `-journal`
    holds what it takes to undo it."""
    before = db.read_bytes()
    killed(
        db,
        "PRAGMA journal_mode = DELETE",
        "PRAGMA cache_size = 5",
        "BEGIN",
        "UPDATE findings SET message = hex(randomblob(8000))",
    )
    assert beside(db, "-journal").stat().st_size
    assert db.read_bytes()[4096:] != before[4096:]


def beside(path: Path, added: str) -> Path:
    return Path(f"{path}{added}")


def tables(db: Path) -> dict[str, list[str]]:
    """What SQLite reads in a database. It is read in a copy, with the files beside it:
    opening a database can change them."""
    folder = db.parent / "read"
    folder.mkdir()
    for added in ("", "-wal", "-journal"):
        if beside(db, added).exists():
            shutil.copyfile(beside(db, added), folder / f"copy{added}")
    try:
        with closing(sqlite3.connect(folder / "copy")) as conn:
            conn.execute("PRAGMA ignore_check_constraints = ON")
            assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            query = "SELECT name FROM sqlite_master WHERE type = 'table'"
            return {
                name: sorted(map(repr, conn.execute(f"SELECT * FROM {name}")))
                for (name,) in conn.execute(query).fetchall()
            }
    finally:
        shutil.rmtree(folder)


def counts(db: Path) -> list[tuple[int, ...]]:
    """The counts that each scan has, which must be those of its findings."""
    columns = ["total_findings", *(f"{s.lower()}_count" for s in SEVERITIES)]
    with closing(sqlite3.connect(db)) as conn:
        query = f"SELECT id, {', '.join(columns)} FROM scans ORDER BY timestamp, id"
        found = conn.execute(query).fetchall()
        for scan_id, *stored in found:
            of_scan = "SELECT severity FROM findings WHERE scan_id = ?"
            rows = [row[0] for row in conn.execute(of_scan, (scan_id,))]
            assert stored == [len(rows), *(rows.count(s) for s in SEVERITIES)]
    return [tuple(stored) for _, *stored in found]


def picture(path: Path) -> tuple:
    """What tells whether a file, a folder or a link is as it was."""
    found = path.lstat()
    if path.is_symlink():
        holds: object = os.readlink(path)
    elif path.is_dir():
        holds = sorted(entry.name for entry in path.iterdir())
    else:
        holds = path.read_bytes()
    return found.st_ino, found.st_mode, holds


def files(folder: Path) -> set[str]:
    return {entry.name for entry in folder.iterdir()}


# --- the issue's own run ----------------------------------------------------------


@pytest.fixture
def jmo(tmp_path: Path) -> Callable[..., subprocess.CompletedProcess[str]]:
    """The command as a user runs it, in a process and with a home folder of its own."""
    home = tmp_path / "home"
    home.mkdir()
    env = os.environ | {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "PYTHONPATH": str(REPO),
        "PYTHONIOENCODING": "utf-8",
    }

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "scripts.cli.jmo", "history", *args],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            encoding="utf-8",
            timeout=120,
        )

    return run


def do_the_steps(said: str) -> list[str]:
    """Do what the output says to put the backup back, and return what was copied."""
    copied = []
    for verb, rest in re.findall(r"^  \d+\. (\w+) (.*)$", said, re.MULTILINE):
        paths = re.findall(r'"([^"]+)"', rest)
        assert all(Path(path).is_absolute() for path in paths)
        if verb == "Remove":
            assert [Path(path).name.removeprefix("history.db") for path in paths] == [
                "",
                "-wal",
                "-shm",
                "-journal",
            ]
            for path in paths:
                Path(path).unlink(missing_ok=True)
        else:
            assert verb == "Copy"
            shutil.copyfile(*paths)
            copied.append(paths[0])
    assert copied
    return copied


def named_files(said: str) -> list[str]:
    """The files of the backup, which are named one on a line."""
    after = re.split(r"The backup holds .*:\n|Backup created:\n", said)[1]
    lines = takewhile(lambda line: line.startswith("  "), after.splitlines())
    return [line.strip() for line in lines]


@pytest.mark.timeout(300)
@pytest.mark.parametrize("stored_between", [False, True])
def test_a_second_repair_keeps_the_backup_of_the_first(db, jmo, stored_between):
    """The second one found an empty database, copied it over the backup and exited 0."""
    give_a_refused_severity(db)
    before = tables(db)
    repair = ("repair", "--force", "--history-db", str(db))

    first = jmo(*repair)

    assert first.returncode == 1, first.stderr
    assert "CHECK constraint failed: severity" in first.stdout
    backup = db.with_name(BACKUP)
    assert named_files(first.stdout) == [str(backup)]
    kept = picture(backup)
    assert tables(db)["scans"] == []

    if stored_between:
        store(db.parent, "LOW", name="later")
    second = jmo(*repair)

    assert second.returncode == 0, second.stdout + second.stderr
    assert named_files(second.stdout) == [f"{backup}.2"]
    assert len(tables(beside(backup, ".2"))["scans"]) == stored_between
    assert picture(backup) == kept
    assert tables(backup) == before

    assert do_the_steps(first.stdout) == [str(backup)]

    assert tables(db) == before
    listed = jmo("list", "--json", "--history-db", str(db))
    assert [scan["total_findings"] for scan in json.loads(listed.stdout)] == [13]

    third = jmo(*repair)

    assert third.returncode == 1
    assert "CHECK constraint failed: severity" in third.stdout
    assert named_files(third.stdout) == [f"{backup}.3"]
    assert picture(backup) == kept


# --- the name of the backup -------------------------------------------------------


def _file(path: Path, db: Path) -> None:
    path.write_bytes(b"an earlier backup")


def _folder(path: Path, db: Path) -> None:
    path.mkdir()
    (path / "a file").write_bytes(b"of somebody")


def _link_to_a_file(path: Path, db: Path) -> None:
    (db.parent / "elsewhere").write_bytes(b"an earlier backup")
    path.symlink_to(db.parent / "elsewhere")


def _link_to_nowhere(path: Path, db: Path) -> None:
    path.symlink_to(db.parent / "nowhere")


def _link_to_the_database(path: Path, db: Path) -> None:
    path.symlink_to(db)


def _hard_link_to_the_database(path: Path, db: Path) -> None:
    os.link(db, path)


@pytest.mark.parametrize(
    "take",
    [
        _file,
        _folder,
        pytest.param(_link_to_a_file, marks=needs_symlinks),
        pytest.param(_link_to_nowhere, marks=needs_symlinks),
        pytest.param(_link_to_the_database, marks=needs_symlinks),
        _hard_link_to_the_database,
    ],
)
def test_what_has_the_name_already_stays_as_it_is(db, take):
    original = db.read_bytes()
    taken = db.with_name(BACKUP)
    take(taken, db)
    before = picture(taken)
    there = files(db.parent)

    result = recover_database(db)

    assert result["success"], result["errors"]
    assert result["backup_files"] == [result["backup_path"]] == [f"{taken}.2"]
    assert beside(taken, ".2").read_bytes() == original
    assert picture(taken) == before
    assert files(db.parent) == there | {f"{BACKUP}.2"}
    if take is _link_to_a_file:
        assert (db.parent / "elsewhere").read_bytes() == b"an earlier backup"


def test_each_repair_takes_the_next_number(db):
    made = [recover_database(db)["backup_path"] for _ in range(3)]

    first = db.with_name(BACKUP)
    assert made == [str(first), f"{first}.2", f"{first}.3"]
    assert all(len(tables(Path(path))["findings"]) == 13 for path in made)


@pytest.mark.parametrize("added", ["-wal", "-journal", "-shm"])
def test_a_name_with_a_leftover_beside_it_is_not_free(db, added):
    """SQLite would read the leftover as part of the new backup."""
    leftover = beside(db.with_name(BACKUP), added)
    leftover.write_bytes(b"of an earlier backup")
    before = picture(leftover)

    result = recover_database(db)

    assert result["backup_files"] == [str(db.with_name(f"{BACKUP}.2"))]
    assert picture(leftover) == before
    assert not db.with_name(BACKUP).exists()


@needs_symlinks
@pytest.mark.parametrize("added", ["-wal", "-journal", "-shm"])
def test_a_leftover_that_is_a_link_to_nowhere_counts_too(db, added):
    """Whatever is made later where it leads would be part of the backup."""
    leftover = beside(db.with_name(BACKUP), added)
    leftover.symlink_to(db.parent / "nowhere")

    result = recover_database(db)

    assert result["backup_files"] == [str(db.with_name(f"{BACKUP}.2"))]
    assert os.readlink(leftover) == str(db.parent / "nowhere")


@pytest.mark.parametrize("taken", ["", "-wal"])
def test_a_name_that_another_process_takes_meanwhile_is_left_to_it(
    db, monkeypatch, taken
):
    """The `-wal` is copied first. So when the other one takes the main file's name, this
    repair has a file under that name already, and removes it."""
    leave_a_wal(db)
    copied = [db.read_bytes(), beside(db, "-wal").read_bytes()]
    other = beside(db.with_name(BACKUP), taken)
    there = files(db.parent) - {"history.db-wal", "history.db-shm"}
    create = history_integrity._create_private

    def late(path: Path):
        if path == other:
            other.write_bytes(b"of the other process")
        return create(path)

    monkeypatch.setattr(history_integrity, "_create_private", late)

    result = recover_database(db)

    assert result["success"], result["errors"]
    second = db.with_name(f"{BACKUP}.2")
    assert result["backup_files"] == [str(second), f"{second}-wal"]
    assert [Path(path).read_bytes() for path in result["backup_files"]] == copied
    assert other.read_bytes() == b"of the other process"
    assert files(db.parent) == there | {other.name, second.name, f"{second.name}-wal"}


# --- what the backup holds --------------------------------------------------------


def test_the_backup_holds_the_changes_that_are_only_in_the_wal(db):
    """They were in the repaired database, and missing from its backup."""
    leave_a_wal(db)
    original = [db.read_bytes(), beside(db, "-wal").read_bytes()]
    before = tables(db)

    result = recover_database(db)

    backup = db.with_name(BACKUP)
    assert result["success"], result["errors"]
    assert result["backup_path"] == str(backup)
    assert result["backup_files"] == [str(backup), f"{backup}-wal"]
    assert [Path(path).read_bytes() for path in result["backup_files"]] == original
    assert tables(backup) == before
    assert "only in the wal" in tables(backup)["scans"][0]


def test_the_backup_holds_the_journal_of_a_change_that_was_cut_off(db):
    """Without it, the backup would be a damaged mix of old and new pages."""
    before = tables(db)
    leave_a_journal(db)
    original = [db.read_bytes(), beside(db, "-journal").read_bytes()]

    result = recover_database(db)

    backup = db.with_name(BACKUP)
    assert result["success"], result["errors"]
    assert result["backup_files"] == [str(backup), f"{backup}-journal"]
    assert [Path(path).read_bytes() for path in result["backup_files"]] == original
    assert tables(backup) == before


@pytest.mark.parametrize("empty", [(), ("-wal",), ("-wal", "-journal")])
def test_an_absent_or_empty_side_file_is_not_part_of_the_backup(db, empty):
    for added in empty:
        beside(db, added).write_bytes(b"")

    result = recover_database(db)

    assert result["success"], result["errors"]
    assert result["backup_files"] == [str(db.with_name(BACKUP))]
    assert not [name for name in files(db.parent) if name.startswith(f"{BACKUP}-")]


@needs_symlinks
def test_the_wal_of_a_linked_database_is_beside_the_file_it_leads_to(tmp_path):
    (tmp_path / "real").mkdir()
    real = store(tmp_path / "real", "HIGH")
    leave_a_wal(real)
    before = tables(real)
    (tmp_path / "here").mkdir()
    link = tmp_path / "here" / "history.db"
    link.symlink_to(real)

    result = recover_database(link)

    backup = link.with_name(BACKUP)
    assert result["backup_files"] == [str(backup), f"{backup}-wal"]
    assert tables(backup) == before


@needs_modes
@pytest.mark.parametrize("umask", [0o022, 0o477])
def test_nobody_else_can_read_the_backup_while_it_is_written(db, monkeypatch, umask):
    """And its owner can afterwards, also with a umask that takes that away."""
    leave_a_wal(db)
    for path in (db, beside(db, "-wal")):
        path.chmod(0o644)
    modes = []

    def look_and_copy(original, copy):
        modes.append(stat.S_IMODE(os.fstat(copy.fileno()).st_mode))
        shutil.copyfileobj(original, copy)

    monkeypatch.setattr(history_integrity, "copyfileobj", look_and_copy)
    previous = os.umask(umask)
    try:
        result = recover_database(db)
    finally:
        os.umask(previous)

    assert result["success"], result["errors"]
    assert modes == [0o600 & ~umask] * 2
    assert len(result["backup_files"]) == 2
    for path in result["backup_files"]:
        assert stat.S_IMODE(Path(path).stat().st_mode) == 0o600


# --- a backup that cannot be made -------------------------------------------------


@pytest.fixture
def not_opened(monkeypatch) -> None:
    def refuse(path):
        raise AssertionError(f"{path} was opened")

    monkeypatch.setattr(history_integrity, "get_connection", refuse)


def _no_backup(result: dict) -> str:
    """What is true of a repair that made none. Returns the error."""
    assert (result["success"], result["database_replaced"]) == (False, False)
    assert (result["backup_path"], result["backup_files"]) == (None, [])
    (error,) = result["errors"]
    return error


def _longer(db: Path) -> None:
    with db.open("ab") as source:
        source.write(b"x")


def _longer_wal(db: Path) -> None:
    _longer(beside(db, "-wal"))


def _a_journal_appears(db: Path) -> None:
    beside(db, "-journal").write_bytes(b"x")


def _wal_moved_into_the_main_file(db: Path) -> None:
    """As every other command does when it closes the database."""
    change(db, "UPDATE scans SET tag = 'later'")
    assert not beside(db, "-wal").exists()


def _written_over(db: Path) -> None:
    """The size is the same."""
    found = db.stat()
    db.write_bytes(db.read_bytes()[::-1])
    os.utime(db, ns=(found.st_atime_ns, found.st_mtime_ns + 10**9))


def _another_file(db: Path) -> None:
    """The size and the time are the same."""
    os.replace(shutil.copy2(db, db.with_name("another")), db)


@pytest.mark.parametrize(
    "disturb",
    [
        _longer,
        _longer_wal,
        _a_journal_appears,
        _wal_moved_into_the_main_file,
        _written_over,
        _another_file,
    ],
)
def test_a_copy_of_a_database_that_changes_meanwhile_is_not_kept(
    db, monkeypatch, not_opened, disturb
):
    """The copies of two files could then fit no moment of the database."""
    leave_a_wal(db)
    earlier = db.with_name(BACKUP)
    earlier.write_bytes(b"an earlier backup")
    after: dict[str, tuple] = {}

    def copy_and_disturb(original, copy):
        shutil.copyfileobj(original, copy)
        if not after:
            original.close()  # Windows does not replace an open file.
            disturb(db)
            after.update({n: picture(db.parent / n) for n in files(db.parent)})
            del after[f"{BACKUP}.2-wal"]  # The copy just made.

    monkeypatch.setattr(history_integrity, "copyfileobj", copy_and_disturb)

    error = _no_backup(recover_database(db))

    assert error == "Backup failed: the database changed while it was copied"
    assert {n: picture(db.parent / n) for n in files(db.parent)} == after


def _cut_off(error: BaseException) -> Callable:
    """Copies the first file, and stops in the middle of the second."""
    copies = []

    def copy(original, target):
        copies.append(target)
        if len(copies) == 1:
            return shutil.copyfileobj(original, target)
        target.write(original.read(100))
        raise error

    return copy


def test_a_copy_that_fails_leaves_nothing_of_this_backup(db, monkeypatch, not_opened):
    leave_a_wal(db)
    earlier = db.with_name(BACKUP)
    earlier.write_bytes(b"an earlier backup")
    there = {path: picture(db.parent / path) for path in files(db.parent)}
    full = OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(history_integrity, "copyfileobj", _cut_off(full))

    error = _no_backup(recover_database(db))

    assert error.startswith("Backup failed: ") and "No space left" in error
    assert {path: picture(db.parent / path) for path in files(db.parent)} == there


def test_ctrl_c_leaves_nothing_of_this_backup(db, monkeypatch, not_opened):
    leave_a_wal(db)
    there = {path: picture(db.parent / path) for path in files(db.parent)}
    monkeypatch.setattr(history_integrity, "copyfileobj", _cut_off(KeyboardInterrupt()))

    with pytest.raises(KeyboardInterrupt):
        recover_database(db)

    assert {path: picture(db.parent / path) for path in files(db.parent)} == there


def test_a_database_that_cannot_be_deleted_is_not_replaced(db):
    """As on Windows, where another process has it open."""

    class Held(type(db)):
        def unlink(self, missing_ok=False):
            raise PermissionError("used by another process")

    before = tables(db)

    result = recover_database(Held(db))

    assert result["errors"] == [
        "Fresh database creation failed: used by another process"
    ]
    assert result["database_replaced"] is False
    assert result["backup_files"] == [str(db.with_name(BACKUP))]
    assert tables(db) == before


# --- the counts -------------------------------------------------------------------


def test_the_counts_of_a_scan_are_those_of_its_findings_after_each_repair(db):
    """13 findings read as 26 after one repair and as 39 after two."""
    store(db.parent, "HIGH", name="later")
    store(db.parent)
    expected = [(13, 1, 2, 3, 3, 4), (1, 0, 1, 0, 0, 0), (0, 0, 0, 0, 0, 0)]
    assert sorted(counts(db)) == sorted(expected)

    for _ in range(2):
        assert recover_database(db)["success"]
        assert sorted(counts(db)) == sorted(expected)


def test_a_repair_corrects_the_counts_that_an_earlier_one_made_too_high(db):
    store(db.parent)
    change(
        db,
        "UPDATE scans SET total_findings = 39, critical_count = 3, high_count = 6, "
        "medium_count = 9, low_count = 9, info_count = 12",
    )

    assert recover_database(db)["success"]

    assert sorted(counts(db)) == [(0, 0, 0, 0, 0, 0), (13, 1, 2, 3, 3, 4)]


def test_no_other_column_of_a_scan_changes(db):
    change(db, "UPDATE scans SET is_dirty = 1, duration_seconds = 7.5, tag = 'v1'")
    before = tables(db)["scans"]

    assert recover_database(db)["success"]

    assert tables(db)["scans"] == before


# --- what the command says --------------------------------------------------------


def _is_a_folder(db: Path, monkeypatch) -> None:
    db.unlink()
    db.mkdir()


def _is_no_database(db: Path, monkeypatch) -> None:
    db.write_bytes(b"this is no database" * 100)


def _no_new_database(db: Path, monkeypatch) -> None:
    def refuse(path: Path) -> None:
        raise OSError("no room")

    monkeypatch.setattr(history_integrity, "init_database", refuse)


def _refused_finding(db: Path, monkeypatch) -> None:
    give_a_refused_severity(db)


def _orphan(db: Path, monkeypatch) -> None:
    give_an_orphan(db)


NO_BACKUP = "No backup was made, and the database was not replaced."
NOT_REPLACED = "The database was not replaced."
INCOMPLETE = "The database is now empty or incomplete."
CHECK_ONLY = (
    "The scans and their findings were put back. Only the check of the new database "
    "afterwards found problems."
)
HOLDS = "The backup holds the database's files as they were before the repair:"
PUT_BACK = "To put the backup back:"
WAY_BACK = "Only if you want to go back to the state before the repair:"
REPAIR_AGAIN = (
    "After that, a new `jmo history repair` will not touch this backup, but it stops at "
    "the same error until its cause is gone."
)
SENTENCES = {NO_BACKUP, NOT_REPLACED, INCOMPLETE, CHECK_ONLY, HOLDS, PUT_BACK}
SENTENCES |= {WAY_BACK, REPAIR_AGAIN}
FAILURES = [
    (_is_a_folder, "Backup failed: ", False, {NO_BACKUP}),
    (_is_no_database, "Data dump failed: ", False, {NOT_REPLACED, HOLDS}),
    (
        _no_new_database,
        "Fresh database creation failed: ",
        True,
        {INCOMPLETE, HOLDS, PUT_BACK, REPAIR_AGAIN},
    ),
    (
        _refused_finding,
        "Data import failed: ",
        True,
        {INCOMPLETE, HOLDS, PUT_BACK, REPAIR_AGAIN},
    ),
    (
        _orphan,
        "Post-recovery verification failed: ",
        True,
        {CHECK_ONLY, HOLDS, WAY_BACK, REPAIR_AGAIN},
    ),
]


@pytest.mark.parametrize(("why", "error", "replaced", "sentences"), FAILURES)
def test_each_failure_says_what_it_did_to_the_database(
    db, capsys, monkeypatch, why, error, replaced, sentences
):
    earlier = db.with_name(BACKUP)
    earlier.write_bytes(b"an earlier backup")
    before = picture(earlier)
    why(db, monkeypatch)
    capsys.readouterr()

    assert Scans.jmo("history", "repair", "--force", "--history-db", str(db)) == 1

    out = capsys.readouterr().out
    said = " ".join(out.split())
    assert f"Errors: - {error}" in said
    others = SENTENCES - sentences
    if NO_BACKUP in sentences:
        others -= {NOT_REPLACED}
    assert [sentence for sentence in sentences if sentence not in said] == []
    assert [sentence for sentence in others if sentence in said] == []
    assert "None" not in said
    if HOLDS in sentences:
        assert named_files(out) == [f"{earlier}.2"]
    assert len(re.findall(r"^  \d\. ", out, re.MULTILINE)) == 2 * replaced
    assert picture(earlier) == before


@pytest.mark.parametrize(("why", "error", "replaced", "sentences"), FAILURES)
def test_the_json_of_a_failure_has_the_backup_and_no_steps(
    db, capsys, monkeypatch, why, error, replaced, sentences
):
    why(db, monkeypatch)
    capsys.readouterr()
    command = ["history", "repair", "--force", "--json", "--history-db", str(db)]

    assert Scans.jmo(*command) == 1

    out, err = capsys.readouterr()
    result = json.loads(out)
    assert result["errors"][0].startswith(error)
    made = [str(db.with_name(BACKUP))] if HOLDS in sentences else []
    assert result["backup_files"] == made
    assert result["backup_path"] == (made[0] if made else None)
    assert result["database_replaced"] is replaced
    assert [sentence for sentence in SENTENCES if sentence in out + err] == []


def test_a_success_names_the_files_and_that_they_can_go(db, capsys):
    leave_a_wal(db)
    backup = db.with_name(BACKUP)
    command = ["history", "repair", "--force", "--history-db", str(db)]
    capsys.readouterr()

    assert Scans.jmo(*command) == 0

    out = capsys.readouterr().out
    assert f"Backup created:\n  {backup}\n  {backup}-wal\nYou can delete" in out
    assert "once you have checked the repaired history" in out
    assert not [sentence for sentence in SENTENCES if sentence in out]

    assert Scans.jmo(*command, "--json") == 0

    result = json.loads(capsys.readouterr().out)
    assert result["backup_files"] == [f"{backup}.2"]
    assert result["database_replaced"] is True


@pytest.mark.parametrize("leave", [None, leave_a_wal, leave_a_journal])
@pytest.mark.parametrize("why", [give_a_refused_severity, give_an_orphan])
def test_the_printed_steps_put_the_backup_back(db, capsys, monkeypatch, why, leave):
    """Also when the user named the database by a path that is not absolute."""
    why(db)
    before = tables(db)
    if leave:
        leave(db)
        before = tables(db)
    monkeypatch.chdir(db.parent)
    capsys.readouterr()

    assert Scans.jmo("history", "repair", "--force", "--history-db", "history.db") == 1

    said = capsys.readouterr().out
    assert tables(db) != before
    side = {None: [], leave_a_wal: ["-wal"], leave_a_journal: ["-journal"]}[leave]
    made = [str(db.with_name(BACKUP)), *(f"{db.with_name(BACKUP)}{s}" for s in side)]
    assert do_the_steps(said) == made
    assert tables(db) == before
