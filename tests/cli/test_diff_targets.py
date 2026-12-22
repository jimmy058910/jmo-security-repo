"""`jmo diff` compares a target with the same target, on a record of that scan.

A finding names the folder its results are in, and the next scan can give that
folder to another target. A results directory that is used again also holds two
accounts of its scanners, and one of them can be an earlier scan's. Both let a
scanner that never looked close another target's findings (#1979, the review of
its first repair).

The two results directories are written by the product's own code: the folder
names, the rows, the timing files, and the metadata as `jmo scan` writes it
(`tests/scan_records.py`).
"""

from __future__ import annotations

import errno
import json
import logging
import os
import shutil
from contextlib import closing
from pathlib import Path

import pytest

from scripts.cli.path_sanitizers import _sanitize_path_component
from scripts.cli.scan_jobs.iac_scanner import iac_target_name
from scripts.cli.scan_jobs.url_scanner import url_folder_name
from scripts.cli.scan_orchestrator import unique_names
from scripts.cli.scan_session import SESSION_FILE
from scripts.core.diff_engine import DiffEngine
from scripts.core.history_db import get_connection, get_scan_tool_runs, store_scan
from scripts.core.reporters.diff_sarif_reporter import write_sarif_diff
from scripts.core.scan_timings import (
    SCAN_TIMINGS_FILENAME,
    SCAN_TIMINGS_SCHEMA_VERSION,
    Reason,
)
from tests.conftest import unix_only
from tests.scan_records import (
    failed,
    leave_unfinished,
    ran,
    skipped,
    write_findings,
    write_metadata,
    write_target,
)

NO_RECORD = "the second scan has no record of which scanners ran"
NO_FIRST_TARGET = "the first scan has no record of this target"
ABSENT = "target not in the second scan"
UNREADABLE = "its row in the second scan's record could not be read"


def finding(tool, folder="app", kind="repo", fid="f1", **extra):
    return {
        "id": fid,
        "ruleId": "R1",
        "severity": "HIGH",
        "message": "m",
        "tool": {"name": tool},
        "location": {"path": "a", "startLine": 1},
        "target": {"type": kind, "name": folder},
        **extra,
    }


def scan(results: Path, targets, findings=(), *, metadata=True, files=True) -> Path:
    """`targets` is a list of (type, folder, label, rows)."""
    write_findings(results, findings)
    if files:
        for kind, folder, label, rows in targets:
            write_target(results, rows, kind=kind, name=folder, label=label)
    if metadata:
        write_metadata(results, [((k, label), rows) for k, _, label, rows in targets])
    return results


def compare(first: Path, second: Path) -> tuple[list[str], dict[str, list[tuple]]]:
    """The ids of the resolved findings, and why each other one is not checked."""
    diff = DiffEngine().compare_directories(first, second)
    unchecked = {
        u.finding["id"]: [(n.tool, n.reason) for n in u.not_checked]
        for u in diff.unchecked
    }
    return sorted(f["id"] for f in diff.resolved), unchecked


# --- another target in the folder ---------------------------------------------


def _folders(kind: str, labels: list[str]) -> list[str]:
    """What `jmo scan` calls these targets' folders, in the order given."""
    if kind == "url":
        return unique_names([url_folder_name(url) for url in labels])
    if kind == "image":
        return unique_names([_sanitize_path_component(image) for image in labels])
    types, names = zip(*(label.split(":", 1) for label in labels), strict=True)
    for iac_type, name, label in zip(types, names, labels, strict=True):
        assert iac_target_name(iac_type, Path("/src") / name) == label
    return unique_names(
        [_sanitize_path_component(Path(name).stem) for name in names], list(types)
    )


# Two targets that `jmo scan` gives one folder name, and a scanner that reads both.
TWINS = {
    "url": ("https://example.org/admin", "https://example.org/shop", "zap"),
    "image": ("org/app:1", "org_app:1", "syft"),
    "iac": ("terraform:main.tf", "cloudformation:main.yml", "checkov"),
}


@pytest.fixture(params=TWINS)
def twins(request, tmp_path):
    """The two targets of one type, and `scan_of`, which scans the labels in the
    order given, each with its rows, and names each finding by its target."""
    kind = request.param
    one, other, tool = TWINS[kind]

    def scan_of(name, rows, found=()):
        folders = dict(zip(rows, _folders(kind, list(rows)), strict=True))
        return scan(
            tmp_path / name,
            [(kind, folders[label], label, row) for label, row in rows.items()],
            [finding(tool, folders[label], kind, fid=label) for label in found],
        )

    return one, other, tool, scan_of


@pytest.mark.parametrize("which", [0, 1])
def test_a_target_whose_scanner_failed_is_not_vouched_for_by_another(twins, which):
    one, other, tool, scan_of = twins
    missed, seen = (one, other) if which == 0 else (other, one)
    ok, no = [ran(tool)], [failed(tool, Reason.TIMED_OUT)]
    first = scan_of("first", {one: ok, other: ok}, found=[one, other])
    second = scan_of("second", {other: ok, one: ok} | {missed: no})
    assert compare(first, second) == ([seen], {missed: [(tool, "timed out")]})


def test_a_target_that_only_gave_its_folder_away_is_not_in_the_second_scan(twins):
    one, other, tool, scan_of = twins
    first = scan_of("first", {one: [ran(tool)]}, found=[one])
    second = scan_of("second", {other: [ran(tool)]})
    assert compare(first, second) == ([], {one: [(tool, ABSENT)]})


def test_a_target_that_changed_folders_and_was_checked_is_resolved(twins):
    one, other, tool, scan_of = twins
    first = scan_of("first", {one: [ran(tool)], other: [ran(tool)]}, [one, other])
    second = scan_of("second", {other: [ran(tool)], one: [ran(tool)]})
    assert compare(first, second) == (sorted([one, other]), {})


@pytest.mark.parametrize(
    "now",
    ["http://example.org/a", "https://example.org/a/", "https://example.org/a?q=1"],
)
def test_a_url_is_its_whole_text(tmp_path, now):
    before = "https://example.org/a"
    first = scan(
        tmp_path / "first",
        [("url", "example.org", before, [ran("zap")])],
        [finding("zap", "example.org", "url")],
    )
    second = scan(tmp_path / "second", [("url", "example.org", now, [ran("zap")])])
    assert compare(first, second) == ([], {"f1": [("zap", ABSENT)]})


# --- the first scan's name for the target -------------------------------------


def _drop_folder(folder: Path) -> None:
    shutil.rmtree(folder)


def _drop_file(folder: Path) -> None:
    (folder / SCAN_TIMINGS_FILENAME).unlink()


def _write(text: str):
    def write(folder: Path) -> None:
        (folder / SCAN_TIMINGS_FILENAME).write_text(text, encoding="utf-8")

    return write


def _change(**fields):
    def change(folder: Path) -> None:
        path = folder / SCAN_TIMINGS_FILENAME
        document = json.loads(path.read_text("utf-8")) | fields
        path.write_text(json.dumps(document), encoding="utf-8")

    return change


@pytest.mark.parametrize(
    "damage",
    [
        _drop_folder,
        _drop_file,
        _write("{"),
        _write("[" * 100_000),
        _change(schema_version=2, tools=[{"tool": "trivy", "status": "success"}]),
        _change(schema_version=2, tools=[]),
        _change(tools="bad"),
        _change(schema_version=None),
        _change(schema_version=True),
        _change(target=None),
        _change(target=""),
        _change(target_type="url"),
    ],
    ids=[
        "no-folder",
        "no-file",
        "not-json",
        "too-deep",
        "v1",
        "v1-no-rows",
        "no-list",
        "null-version",
        "version-true",
        "null-label",
        "empty",
        "other-type",
    ],
)
def test_a_first_scan_that_cannot_name_the_target(tmp_path, damage):
    image = [("image", "nginx_1.27", "nginx:1.27", [ran("trivy")])]
    found = [finding("trivy", "nginx_1.27", "image")]
    first = scan(tmp_path / "first", image, found)
    second = scan(tmp_path / "second", image)
    assert compare(first, second) == (["f1"], {})
    damage(first / "individual-images" / "nginx_1.27")
    assert compare(first, second) == ([], {"f1": [("trivy", NO_FIRST_TARGET)]})


@pytest.mark.parametrize("name", ["../individual-images/nginx", "..", "a/b", ""])
def test_a_folder_name_that_leads_elsewhere_is_not_followed(tmp_path, name):
    """It comes from a file, and is joined to a path to find the label."""
    image = [("image", "nginx", "nginx", [ran("trivy")])]
    first = scan(tmp_path / "first", image, [finding("trivy", name, "image")])
    second = scan(tmp_path / "second", image)
    why = "the finding names no target"
    assert compare(first, second) == ([], {"f1": [("trivy", why)]})


def test_a_repository_baseline_of_summaries_alone_still_resolves(tmp_path):
    """What a CI job keeps of its baseline. A repository's folder is its label."""
    app = [("repo", "app", "app", [ran("hadolint")])]
    first = scan(tmp_path / "first", [], [finding("hadolint")], metadata=False)
    assert [p.name for p in first.iterdir()] == ["summaries"]
    assert compare(first, scan(tmp_path / "second", app)) == (["f1"], {})


# --- the second scan's two accounts --------------------------------------------


@pytest.fixture
def first(tmp_path):
    found = [finding("hadolint", fid="h1"), finding("trivy", fid="t1")]
    app = [("repo", "app", "app", [ran("hadolint"), ran("trivy")])]
    return scan(tmp_path / "first", app, found)


@pytest.fixture
def second(tmp_path):
    app = [("repo", "app", "app", [ran("hadolint"), ran("trivy")])]
    return scan(tmp_path / "second", app)


NO = failed("hadolint", Reason.EXIT_CODE)
H1_FAILED = (["t1"], {"h1": [("hadolint", "unaccepted exit code")]})


@pytest.mark.parametrize("stale", ["timings", "metadata"])
def test_a_ran_that_an_earlier_scan_left_never_wins(tmp_path, first, stale):
    """`timings`: the file could not be rewritten. `metadata`: the scan was
    interrupted before its end, where it writes that file."""
    second = tmp_path / "second"
    old, new = [ran("hadolint"), ran("trivy")], [NO, ran("trivy")]
    scan(second, [("repo", "app", "app", new if stale == "metadata" else old)])
    write_metadata(second, {"app": old if stale == "metadata" else new})
    assert compare(first, second) == H1_FAILED


def test_a_row_that_says_why_comes_before_one_that_is_missing(tmp_path, first):
    second = scan(tmp_path / "second", [("repo", "app", "app", [NO, ran("trivy")])])
    write_metadata(second, {"app": [ran("trivy")]})
    assert compare(first, second) == H1_FAILED


def test_the_metadata_alone_is_a_record(tmp_path, first):
    app = [("repo", "app", "app", [NO, ran("trivy")])]
    second = scan(tmp_path / "second", app, files=False)
    assert not (second / "individual-repos").exists()
    assert compare(first, second) == H1_FAILED


def test_a_timing_file_that_is_gone_says_nothing_against_the_metadata(first, second):
    _drop_file(second / "individual-repos" / "app")
    assert compare(first, second) == (["h1", "t1"], {})


@pytest.mark.parametrize(
    "text",
    ['{"tools": []}', '{"tool_runs": "bad"}', '{"tool_runs": {}}', "[]", "null"]
    + ['"tool_runs"', "{", "", "[" * 100_000],
    ids=lambda text: text[:20] or "empty",
)
def test_metadata_that_is_there_and_no_use_resolves_nothing(
    first, second, text, caplog
):
    """It cannot say whether the target folders are this scan's or left over."""
    (second / ".scan_metadata.json").write_text(text, encoding="utf-8")
    assert compare(first, second) == (
        [],
        {"h1": [("hadolint", NO_RECORD)], "t1": [("trivy", NO_RECORD)]},
    )
    assert "is listed as not checked" in caplog.text


def test_metadata_with_no_rows_lists_no_target(first, second):
    write_metadata(second, {})
    assert compare(first, second)[1]["h1"] == [("hadolint", ABSENT)]


@pytest.mark.parametrize(("label", "resolved"), [("app", True), ("other", False)])
def test_without_metadata_the_label_in_the_timing_file_decides(
    tmp_path, first, label, resolved
):
    app = [("repo", "app", label, [ran("hadolint"), ran("trivy")])]
    second = scan(tmp_path / "second", app, metadata=False)
    absent = {"h1": [("hadolint", ABSENT)], "t1": [("trivy", ABSENT)]}
    assert compare(first, second) == ((["h1", "t1"], {}) if resolved else ([], absent))


@pytest.mark.parametrize("where", ["metadata", "timings"])
@pytest.mark.parametrize("failed_one", [0, 1])
def test_a_label_two_targets_share_needs_both(tmp_path, where, failed_one):
    """`prod/main.tf` and `dev/main.tf`: nothing tells which one is meant."""
    label = "terraform:main.tf"
    rows = [[ran("checkov")], [ran("checkov")]]
    rows[failed_one] = [failed("checkov", Reason.TIMED_OUT)]
    both = [("iac", f, label, r) for f, r in zip(("main", "main-2"), rows, strict=True)]
    first = scan(tmp_path / "first", both[:1], [finding("checkov", "main", "iac")])
    second = scan(
        tmp_path / "second",
        both,
        metadata=where == "metadata",
        files=where == "timings",
    )
    assert compare(first, second) == ([], {"f1": [("checkov", "timed out")]})


# --- a scan that did not finish -------------------------------------------------

UNFINISHED = "the second scan did not finish"


@pytest.mark.parametrize("unfinished", [True, False])
def test_a_target_whose_folder_an_interrupted_scan_took(tmp_path, unfinished):
    """The directory held a complete scan of the site. The next one was of a page
    on the same host, in the same folder, and was stopped: the site's `ran` row
    is in the metadata still, and nothing of this scan contradicts it."""
    site, page = "http://127.0.0.1:35613", "http://127.0.0.1:35613/shop"
    folder = url_folder_name(site)
    assert url_folder_name(page) == folder
    whole = [("url", folder, site, [ran("zap")])]
    first = scan(tmp_path / "first", whole, [finding("zap", folder, "url")])
    second = scan(tmp_path / "second", whole)
    stopped = [failed("zap", Reason.INTERRUPTED)]
    write_target(second, stopped, kind="url", name=folder, label=page)
    if unfinished:
        leave_unfinished(second)

    resolved = ["f1"] if not unfinished else []
    reason = {} if not unfinished else {"f1": [("zap", UNFINISHED)]}
    assert compare(first, second) == (resolved, reason)
    diff = DiffEngine().compare_directories(first, second)
    assert diff.statistics["trend"] == ("stable" if unfinished else "improving")
    write_sarif_diff(diff, tmp_path / "diff.sarif")
    (result,) = json.loads((tmp_path / "diff.sarif").read_text("utf-8"))["runs"][0][
        "results"
    ]
    assert result["baselineState"] == ("unchanged" if unfinished else "absent")
    assert ("suppressions" in result) is not unfinished

    stored = [
        store_scan(d, ["zap"], db_path=tmp_path / "h.db") for d in (first, second)
    ]
    in_history = DiffEngine().compare_scans(*stored, tmp_path / "h.db")
    assert [f["id"] for f in in_history.resolved] == resolved
    assert len(in_history.unchecked) == len(reason)


def _empty(path: Path) -> None:
    path.write_bytes(b"")


def _not_json(path: Path) -> None:
    path.write_bytes(b"{")


def _another_version(path: Path) -> None:
    path.write_bytes(b'{"version": 99}')


@pytest.mark.parametrize("sign", [_empty, _not_json, _another_version, Path.mkdir])
def test_the_checkpoint_is_the_sign_whatever_it_holds(first, second, sign):
    assert compare(first, second) == (["h1", "t1"], {})
    sign(second / SESSION_FILE)
    why = {"h1": [("hadolint", UNFINISHED)], "t1": [("trivy", UNFINISHED)]}
    assert compare(first, second) == ([], why)


def in_both_modes(tmp_path, first, second) -> tuple[list[str], list[str], list[int]]:
    """What two directories resolve, what they do once stored, and how many
    scanner rows each of them stored."""
    where = tmp_path / "both.db"
    ids = [store_scan(d, ["hadolint"], db_path=where) for d in (first, second)]
    stored = DiffEngine().compare_scans(*ids, where).resolved
    with closing(get_connection(where, read_only=True)) as conn:
        rows = [len(get_scan_tool_runs(conn, scan_id)) for scan_id in ids]
    return compare(first, second)[0], sorted(f["id"] for f in stored), rows


def _not_found(*winerror) -> FileNotFoundError:
    """A `FileNotFoundError` as Python builds it on Windows, where it has the
    system's own error number. With no argument it has none, as elsewhere."""
    error = FileNotFoundError(errno.ENOENT, "The system cannot find it")
    for number in winerror:
        error.winerror = number  # type: ignore[attr-defined]
    return error


# What Windows reports as ENOENT and does not mean that a file is not there: an
# invalid drive, no more files, a network path or name that was not found, a bad
# path, a name that is too long.
NOT_ABSENT = [
    pytest.param(_not_found(number), id=f"WinError-{number}")
    for number in (15, 18, 53, 67, 161, 206)
]
ABSENT_ERRORS = [
    pytest.param(_not_found(), id="ENOENT"),
    pytest.param(_not_found(None), id="WinError-None"),
    pytest.param(_not_found(2), id="WinError-2"),
    pytest.param(_not_found(3), id="WinError-3"),
]


def _fail_for(monkeypatch, path: Path, error: Exception) -> None:
    """Every way to ask the system for `path` raises `error`, link or not."""
    for name in ("stat", "lstat"):
        real = getattr(os, name)

        def ask(asked, *args, _real=real, **kwargs):
            if not isinstance(asked, int) and os.fspath(asked) == str(path):
                raise error
            return _real(asked, *args, **kwargs)

        monkeypatch.setattr(os, name, ask)


CANNOT_TELL = [
    *(
        pytest.param(OSError(number, os.strerror(number)), id=errno.errorcode[number])
        for number in (
            errno.EBADF,
            errno.ELOOP,
            errno.ENOTDIR,
            errno.EACCES,
            errno.EIO,
        )
    ),
    pytest.param(ValueError("embedded null byte"), id="ValueError"),
    pytest.param(RuntimeError("anything else"), id="RuntimeError"),
    *NOT_ABSENT,
]


@pytest.mark.parametrize("side", ["first", "second"])
@pytest.mark.parametrize("error", CANNOT_TELL)
def test_a_checkpoint_that_cannot_be_asked_for_is_there(
    tmp_path, first, second, side, error, monkeypatch
):
    """The earlier scan's `ran` is beside it, and would resolve everything."""
    unfinished = {"first": first, "second": second}[side]
    leave_unfinished(unfinished)
    _fail_for(monkeypatch, unfinished / SESSION_FILE, error)
    rows = [0, 2] if side == "first" else [2, 0]
    assert in_both_modes(tmp_path, first, second) == ([], [], rows)
    reason = f"the {side} scan did not finish"
    why = {"h1": [("hadolint", reason)], "t1": [("trivy", reason)]}
    assert compare(first, second)[1] == why


@pytest.mark.parametrize("side", ["first", "second"])
@pytest.mark.parametrize("error", ABSENT_ERRORS)
def test_only_no_such_file_means_that_the_scan_finished(
    tmp_path, first, second, side, error, monkeypatch
):
    asked = {"first": first, "second": second}[side] / SESSION_FILE
    _fail_for(monkeypatch, asked, error)
    both = ["h1", "t1"]
    assert in_both_modes(tmp_path, first, second) == (both, both, [2, 2])


def _fail_read(monkeypatch, path: Path, error: Exception) -> None:
    read_bytes = Path.read_bytes

    def read(self):
        if self == path:
            raise error
        return read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", read)


NO_RECORD_AT_ALL = {"h1": [("hadolint", NO_RECORD)], "t1": [("trivy", NO_RECORD)]}


@pytest.fixture
def second_failed(second):
    """The scan failed, as its metadata says, beside an earlier scan's `ran`."""
    rows = [failed(tool, Reason.TIMED_OUT) for tool in ("hadolint", "trivy")]
    write_metadata(second, {"app": rows})
    return second


@pytest.mark.parametrize("error", CANNOT_TELL)
def test_metadata_that_cannot_be_asked_for_is_not_missing(
    first, second_failed, error, monkeypatch
):
    _fail_for(monkeypatch, second_failed / ".scan_metadata.json", error)
    assert compare(first, second_failed) == ([], NO_RECORD_AT_ALL)


@pytest.mark.parametrize(
    "error",
    [
        *ABSENT_ERRORS,
        pytest.param(PermissionError(errno.EACCES, "Permission denied"), id="EACCES"),
        pytest.param(RuntimeError("anything else"), id="RuntimeError"),
    ],
)
def test_metadata_that_is_there_and_cannot_be_opened_is_not_missing(
    first, second_failed, error, monkeypatch
):
    """On Windows, opening a file loses the system's error number: a network
    path that cannot be reached looks like a file that is not there."""
    why = {"h1": [("hadolint", "timed out")], "t1": [("trivy", "timed out")]}
    assert compare(first, second_failed) == ([], why)
    _fail_read(monkeypatch, second_failed / ".scan_metadata.json", error)
    assert compare(first, second_failed) == ([], NO_RECORD_AT_ALL)


@unix_only
def test_metadata_that_is_a_link_to_nowhere_is_not_missing(first, second):
    link = second / ".scan_metadata.json"
    link.unlink()
    link.symlink_to("nowhere")
    assert compare(first, second) == ([], NO_RECORD_AT_ALL)


@pytest.mark.parametrize("error", ABSENT_ERRORS)
def test_without_metadata_the_timing_files_decide(
    first, second_failed, error, monkeypatch
):
    _fail_for(monkeypatch, second_failed / ".scan_metadata.json", error)
    assert compare(first, second_failed) == (["h1", "t1"], {})


@unix_only
@pytest.mark.parametrize("side", ["first", "second"])
@pytest.mark.parametrize("leads_to", [SESSION_FILE, "nowhere"])
def test_a_link_with_the_checkpoints_name_is_there(
    tmp_path, first, second, side, leads_to
):
    """Back to itself, or nowhere: the system finds no file behind either."""
    link = {"first": first, "second": second}[side] / SESSION_FILE
    link.symlink_to(leads_to)
    assert not link.exists()
    rows = [0, 2] if side == "first" else [2, 0]
    assert in_both_modes(tmp_path, first, second) == ([], [], rows)


def test_the_metadata_of_an_unfinished_scan_is_not_read(first, second, caplog):
    """A damaged one, left from the scan before, is not worth a second warning."""
    (second / ".scan_metadata.json").write_text("{", encoding="utf-8")
    leave_unfinished(second)
    assert compare(first, second)[0] == []
    (said,) = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert "did not finish" in said and "jmo scan --resume" in said


# --- a folder whose record cannot be had, and no metadata ----------------------

SHARED = "terraform:main.tf"  # `prod/main.tf` and `dev/main.tf`


def _shared_label(tmp_path, *, metadata: bool, main=None) -> tuple[Path, Path]:
    """Two IaC files of one label: `main` failed, or holds `main`, and `main-2`
    ran."""
    rows = main or [failed("checkov", Reason.TIMED_OUT)]
    both = [("iac", "main", SHARED, rows), ("iac", "main-2", SHARED, [ran("checkov")])]
    first = scan(tmp_path / "first", both[:1], [finding("checkov", "main", "iac")])
    return first, scan(tmp_path / "second", both, metadata=metadata)


def _damaged(monkeypatch, folder: Path) -> None:
    (folder / SCAN_TIMINGS_FILENAME).write_text("{", encoding="utf-8")


def _holds(version, tools=()):
    """A document as JMo v1.1.1 wrote it, whose label is the folder's name. A
    version of `...` leaves the key out."""

    def write(monkeypatch, folder: Path) -> None:
        document = {
            "schema_version": version,
            "target": folder.name,
            "target_type": "iac",
            "wall_seconds": 1.0,
            "outcome": "completed",
            "error": None,
            "tools": list(tools),
        }
        if version is ...:
            del document["schema_version"]
        path = folder / SCAN_TIMINGS_FILENAME
        path.write_text(json.dumps(document), encoding="utf-8")

    return write


V1_ROW = {"tool": "checkov", "status": "success", "attempts": 1}
NOT_OF_V2 = {
    "v1-no-rows": _holds(2),
    "v1-rows": _holds(2, [V1_ROW]),
    "version-1": _holds(1),
    "no-version": _holds(...),
    "null-version": _holds(None),
    "version-true": _holds(True),
    "version-text": _holds("5"),
    "version-text-rows": _holds("5", [ran("checkov").to_dict()]),
    # A fraction is no version either, below 3 or above it.
    "version-2.5": _holds(2.5, [ran("checkov").to_dict()]),
    "version-3.5": _holds(3.5, [ran("checkov").to_dict()]),
}


def _without_a_list(monkeypatch, folder: Path) -> None:
    _change(target=folder.name, tools="bad")(folder)


def _without_its_file(monkeypatch, folder: Path) -> None:
    (folder / SCAN_TIMINGS_FILENAME).unlink()


def _folder_fails(error: Exception):
    return lambda monkeypatch, folder: _fail_for(monkeypatch, folder, error)


def _file_fails(error: Exception):
    return lambda monkeypatch, folder: _fail_read(
        monkeypatch, folder / SCAN_TIMINGS_FILENAME, error
    )


FAILS = {
    "EACCES": PermissionError(errno.EACCES, "Permission denied"),
    "EBADF": OSError(errno.EBADF, "Bad file descriptor"),
    "WinError-53": _not_found(53),
}
CANNOT_BE_HAD = {
    **{f"folder-{name}": _folder_fails(error) for name, error in FAILS.items()},
    **{f"file-{name}": _file_fails(error) for name, error in FAILS.items()},
    **NOT_OF_V2,
    "damaged": _damaged,
    "no-list": _without_a_list,
    "no-file": _without_its_file,
}


@pytest.mark.parametrize("how", CANNOT_BE_HAD)
def test_without_metadata_a_folder_with_no_record_may_be_the_targets(
    tmp_path, how, monkeypatch
):
    """The other folder of the label says `ran`, and this one would say that its
    scanner failed."""
    first, second = _shared_label(tmp_path, metadata=False)
    assert compare(first, second) == ([], {"f1": [("checkov", "timed out")]})
    CANNOT_BE_HAD[how](monkeypatch, second / "individual-iac" / "main")
    assert compare(first, second) == ([], {"f1": [("checkov", NO_RECORD)]})


def test_without_metadata_a_record_of_another_target_is_passed_over(
    tmp_path, monkeypatch
):
    """The negative control of the documents above: v2 wrote this one."""
    first, second = _shared_label(tmp_path, metadata=False)
    main = second / "individual-iac" / "main"
    _holds(SCAN_TIMINGS_SCHEMA_VERSION)(monkeypatch, main)
    assert compare(first, second) == (["f1"], {})


@pytest.mark.parametrize("version", [3, 4, SCAN_TIMINGS_SCHEMA_VERSION])
def test_every_version_of_v2_is_a_record(first, second, version):
    (second / ".scan_metadata.json").unlink()
    _change(schema_version=version)(second / "individual-repos" / "app")
    assert compare(first, second) == (["h1", "t1"], {})


@pytest.mark.parametrize("how", CANNOT_BE_HAD)
@pytest.mark.parametrize("checked", [True, False])
def test_usable_metadata_does_without_such_a_folder(
    tmp_path, how, checked, monkeypatch
):
    main = [ran("checkov")] if checked else None
    first, second = _shared_label(tmp_path, metadata=True, main=main)
    CANNOT_BE_HAD[how](monkeypatch, second / "individual-iac" / "main")
    why = {"f1": [("checkov", "timed out")]}
    assert compare(first, second) == ((["f1"], {}) if checked else ([], why))


def test_without_metadata_what_is_no_folder_or_is_gone_is_passed_over(
    tmp_path, monkeypatch
):
    first, second = _shared_label(tmp_path, metadata=False, main=[ran("checkov")])
    assert compare(first, second) == (["f1"], {})
    (second / "individual-iac" / "notes.txt").write_text("mine", encoding="utf-8")
    _fail_for(monkeypatch, second / "individual-iac" / "main", _not_found(2))
    assert compare(first, second) == (["f1"], {})


@pytest.mark.parametrize("folder", ["app", "other"])
def test_a_repository_needs_its_own_folder_only(tmp_path, folder, monkeypatch):
    """Its label is its folder's name, so no other folder can be its."""
    both = [("repo", name, name, [ran("hadolint")]) for name in ("app", "other")]
    first = scan(tmp_path / "first", both[:1], [finding("hadolint")])
    second = scan(tmp_path / "second", both, metadata=False)
    _damaged(monkeypatch, second / "individual-repos" / folder)
    own = {"f1": [("hadolint", NO_RECORD)]}
    assert compare(first, second) == (([], own) if folder == "app" else (["f1"], {}))


# --- a row that cannot be read -------------------------------------------------


def edit_rows(second: Path, where: str, change) -> None:
    """Change the list of rows in one of the two accounts, and take the other
    away. hadolint's row is the first."""
    timings = second / "individual-repos" / "app" / SCAN_TIMINGS_FILENAME
    metadata = second / ".scan_metadata.json"
    path, other, key = (
        (timings, metadata, "tools")
        if where == "timings"
        else (metadata, timings, "tool_runs")
    )
    other.unlink()
    document = json.loads(path.read_text("utf-8"))
    document[key] = change(document[key])
    # JSON has no infinity, and `1e900` is one to Python's reader.
    text = json.dumps(document).replace("Infinity", "1e900")
    path.write_text(text, encoding="utf-8")


BAD_ROWS = {
    "null-tool": lambda row: row | {"tool": None, "state": "failed"},
    "empty-tool": lambda row: row | {"tool": "", "state": "failed"},
    "number-for-a-tool": lambda row: row | {"tool": 7, "state": "failed"},
    "no-tool": lambda row: {k: v for k, v in row.items() if k != "tool"},
    "infinite-count": lambda row: row | {"invocations": float("inf")},
    "unknown-state": lambda row: row | {"state": "exploded"},
    "unknown-reason": lambda row: row | {"state": "failed", "reason": "gremlins"},
    "not-an-object": lambda row: "hadolint ran",
}


@pytest.mark.parametrize("where", ["timings", "metadata"])
@pytest.mark.parametrize("bad", BAD_ROWS)
def test_a_bad_row_costs_its_own_scanner_only(first, second, where, bad, caplog):
    edit_rows(second, where, lambda rows: [BAD_ROWS[bad](rows[0]), rows[1]])
    assert compare(first, second) == (["t1"], {"h1": [("hadolint", UNREADABLE)]})
    said = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(said) == 1
    assert "may be listed as not checked" in said[0]


@pytest.mark.parametrize("where", ["timings", "metadata"])
@pytest.mark.parametrize(
    "bad",
    [{"state": "PRIVATE"}, {"tool": {"extra": "PRIVATE"}}, {"seconds": "PRIVATE"}],
    ids=["state", "tool", "seconds"],
)
def test_no_warning_holds_a_value_of_a_bad_row(first, second, where, bad, caplog):
    """An error quotes what it could not read, and a log is shared."""
    edit_rows(second, where, lambda rows: [rows[0] | bad, rows[1]])
    assert compare(first, second)[0] == ["t1"]
    said = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(said) == 1 and "PRIVATE" not in said[0]


@pytest.mark.parametrize("where", ["timings", "metadata"])
def test_a_bad_row_beside_a_good_one_of_the_same_scanner(first, second, where):
    edit_rows(second, where, lambda rows: [*rows, rows[0] | {"state": "exploded"}])
    assert compare(first, second) == (["t1"], {"h1": [("hadolint", UNREADABLE)]})


@pytest.mark.parametrize("where", ["timings", "metadata"])
def test_two_rows_of_one_scanner_must_both_say_it_checked(first, second, where):
    edit_rows(second, where, lambda rows: [rows[0] | NO.to_dict(), *rows])
    assert compare(first, second) == H1_FAILED


@pytest.mark.parametrize("key", ["target", "target_type"])
@pytest.mark.parametrize("nobody", [None, "", 7])
def test_a_row_that_does_not_say_whose_it_is(first, second, key, nobody):
    """The target's own rows may be the ones that lost their name."""
    edit_rows(second, "metadata", lambda rows: [r | {key: nobody} for r in rows])
    unread = {"h1": [("hadolint", UNREADABLE)], "t1": [("trivy", UNREADABLE)]}
    assert compare(first, second) == ([], unread)


# --- git history, in the metadata's rows ---------------------------------------


@pytest.mark.parametrize("counts", [(2, 1), (1, 2)])
def test_both_accounts_must_say_that_history_was_read(tmp_path, counts):
    leak = finding("gitleaks", secretContext={"commit": "abc123"})
    rows = [[ran("gitleaks", invocations=n)] for n in counts]
    first = scan(tmp_path / "first", [], [leak])
    second = scan(tmp_path / "second", [("repo", "app", "app", rows[0])])
    write_metadata(second, {"app": rows[1]})
    assert compare(first, second) == (
        [],
        {"f1": [("gitleaks", "git history not read")]},
    )


def test_a_skip_that_counts_as_checked_does_so_in_both(tmp_path, first):
    rows = [skipped("hadolint", Reason.NO_DOCKERFILES), ran("trivy")]
    second = scan(tmp_path / "second", [("repo", "app", "app", rows)])
    assert compare(first, second) == (["h1", "t1"], {})
