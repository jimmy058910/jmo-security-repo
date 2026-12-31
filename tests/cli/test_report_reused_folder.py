"""A report on a results directory that an earlier scan used too.

A scan writes the folders of its own targets, and those of an earlier scan stay.
`target_folders` of `.scan_metadata.json` names the scan's own. The report that a
scan makes leaves the others out. `jmo report` by itself reads them all, because
several scans into one directory can be reported together, and says which the last
scan did not write. The tests build the directories by hand. The reports of scans
that ran are in `test_scan_target_names.py`.
"""

from __future__ import annotations

import json
import os
import types
from functools import partial
from pathlib import Path

import pytest
import yaml

from scripts.cli import jmo, report_orchestrator
from scripts.core import normalize_and_report
from scripts.core.normalize_and_report import as_one_line, folders_of_earlier_scans
from tests.conftest import IS_WINDOWS
from tests.scan_records import (
    Scans,
    leave_unfinished,
    ran,
    write_metadata,
    write_target,
)
from tests.unit.test_raw_secret_redaction import ALPHA, _ndjson, _th_tree

BY_ITSELF = (
    "{}: the last scan did not write {} of the target folders here ({}), and this "
    "report holds their findings too; delete a folder that should not be reported"
)
HEADING = "## Results folders left out"


def _scanned(results: Path, name: str, level: str = "warning", **label) -> Path:
    """A repository's folder, in which hadolint reported one thing: of HIGH
    severity for `error`, and MEDIUM for `warning`."""
    folder = write_target(results, [ran("hadolint")], name=name, **label)
    found = {"code": "DL3020", "level": level, "message": "m", "file": "Dockerfile"}
    (folder / "hadolint.json").write_text(
        json.dumps([found | {"line": 1, "column": 1}]), encoding="utf-8"
    )
    return folder


@pytest.fixture
def results(tmp_path) -> Path:
    """The last scan wrote `app`, with a MEDIUM finding. An earlier one wrote
    `old`, with a HIGH one."""
    _scanned(tmp_path / "results", "app")
    _scanned(tmp_path / "results", "old", "error")
    write_metadata(tmp_path / "results", {"app": [ran("hadolint")]})
    return tmp_path / "results"


@pytest.fixture
def report(results, tmp_path, monkeypatch, capsys):
    """Return `report(*flags, of_its_scan=False)`: `jmo report` as a user types it,
    or the report that a scan makes at its end; its exit code, the warnings it
    logged, and what its files hold."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    config = tmp_path / "jmo.yml"
    config.write_bytes(yaml.safe_dump({"outputs": ["json", "md", "yaml"]}).encode())

    def run(*flags: str, of_its_scan: bool = False):
        argv = ["report", str(results), "--config", str(config), *flags]
        capsys.readouterr()
        with monkeypatch.context() as patched:
            if of_its_scan:
                its_own = partial(report_orchestrator.cmd_report, scan_ended=True)
                patched.setattr(jmo, "_cmd_report_impl", its_own)
            code = Scans.jmo(*argv)
        lines = capsys.readouterr().err.splitlines()
        logged = [json.loads(line) for line in lines if line.startswith("{")]
        summaries = results / "summaries"
        document = json.loads((summaries / "findings.json").read_bytes())
        in_yaml = yaml.safe_load((summaries / "findings.yaml").read_bytes())
        return types.SimpleNamespace(
            code=code,
            warned=[r["msg"] for r in logged if r["level"].startswith("WARN")],
            meta=document["meta"],
            yaml_meta=in_yaml["meta"],
            found=sorted(f["target"]["name"] for f in document["findings"]),
            summary=(summaries / "SUMMARY.md").read_text(encoding="utf-8"),
            lines=lines,
        )

    return run


def _record(results: Path, *folders: str) -> None:
    path = results / ".scan_metadata.json"
    path.write_text(json.dumps({"target_folders": folders}), encoding="utf-8")


def _refuse(monkeypatch, name: str) -> None:
    """The system does not say what lies at a path that ends in `name`."""
    real = Path.stat

    def stat(self, **options):
        if self.name == name:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, **options)

    monkeypatch.setattr(Path, "stat", stat)


def _separators_of_windows(monkeypatch) -> None:
    """For the module that reads the record alone. Paths stay this system's."""
    names = {**vars(os), "sep": "\\", "altsep": "/"}
    monkeypatch.setattr(normalize_and_report, "os", types.SimpleNamespace(**names))


def _asked_of_the_system(monkeypatch, results: Path) -> list[Path]:
    """Every path that `folders_of_earlier_scans` asks the system about, made
    absolute. `pathlib` asks through these functions. A path that begins with a
    drive or a share replaces what it is joined to, and is seen here as it is."""
    asked: list[Path] = []

    def noted(real):
        def ask(path, *args, **options):
            asked.append(Path(os.path.abspath(path)))
            return real(path, *args, **options)

        return ask

    with monkeypatch.context() as patched:
        for name in ("stat", "lstat", "listdir", "scandir"):
            patched.setattr(os, name, noted(getattr(os, name)))
        folders_of_earlier_scans(results)
    return asked


class TestAReportByItself:
    def test_holds_every_folder_and_names_the_older_one(self, results, report):
        got = report("--fail-on", "HIGH")

        assert (got.code, got.found) == (1, ["app", "old"])
        assert got.warned == [BY_ITSELF.format(results, 1, "individual-repos/old")]
        assert got.meta["target_count"] == 2
        assert HEADING not in got.summary
        for meta in (got.meta, got.yaml_meta):
            assert "left_out_folders" not in meta

        assert report("--log-level", "ERROR").warned == []

    def test_names_ten_at_most(self, results, report):
        for n in range(11):
            _scanned(results, f"p{n:02}")
        names = ["old", *(f"p{n:02}" for n in range(9))]

        got = report()

        named = ", ".join(f"individual-repos/{name}" for name in names)
        assert got.warned == [BY_ITSELF.format(results, 12, f"{named} and 2 more")]
        assert len(got.found) == 13

    @pytest.mark.parametrize("of_its_scan", [False, True])
    @pytest.mark.parametrize(
        "record", ["no file", "not JSON", "no key", [], ["individual-repos/app", 5]]
    )
    def test_says_nothing_without_a_record(self, results, report, record, of_its_scan):
        """A scan of JMo v1.x left none, and it cannot be told from this one's."""
        path = results / ".scan_metadata.json"
        document = json.loads(path.read_bytes())
        document["target_folders"] = record
        if record == "no key":
            del document["target_folders"]
        path.write_text(json.dumps(document), encoding="utf-8")
        if record == "not JSON":
            path.write_text("{", encoding="utf-8")
        elif record == "no file":
            path.unlink()

        got = report("--fail-on", "HIGH", of_its_scan=of_its_scan)

        assert (got.code, got.found, got.warned) == (1, ["app", "old"], [])
        assert "left_out_folders" not in got.meta

    def test_does_not_ask_when_the_scan_is_unfinished(self, results, report):
        """The record there is an earlier scan's."""
        leave_unfinished(results)

        got = report()

        assert got.found == ["app", "old"]
        assert len(got.warned) == 1
        assert "did not finish" in got.warned[0]


class TestAScansOwnReport:
    def test_keeps_its_own_folder_when_the_system_knows_no_folder(
        self, results, report, monkeypatch
    ):
        """A folder that is named in the record is the scan's own by its name."""
        _scanned(results, "app", "error")
        monkeypatch.setattr(os.path, "samestat", lambda one, other: False)

        got = report("--fail-on", "HIGH", of_its_scan=True)

        assert (got.code, got.found) == (1, ["app"])
        assert got.meta["left_out_folders"] == ["individual-repos/old"]

    def test_leaves_out_what_a_tool_could_not_read_there(self, results, report):
        folder = write_target(results, [ran("opengrep")], name="old")
        error = {"message": "Syntax error", "path": "broken.py", "level": "warn"}
        (folder / "opengrep.json").write_text(
            json.dumps({"results": [], "errors": [error]}), encoding="utf-8"
        )

        assert "broken.py" in report().summary
        got = report(of_its_scan=True)

        assert "broken.py" not in got.summary
        assert HEADING in got.summary

    def test_takes_the_secrets_out_of_the_folders_it_leaves_out(self, results, report):
        folder = write_target(results, [ran("trufflehog")], name="old")
        record = {"DetectorName": "AWS", "Raw": "a-made-up-secret", "Verified": False}
        output = folder / "trufflehog.json"
        output.write_text(json.dumps(record) + "\n", encoding="utf-8")

        got = report(of_its_scan=True)

        assert got.meta["left_out_folders"] == ["individual-repos/old"]
        assert "a-made-up-secret" not in output.read_text(encoding="utf-8")

    def test_is_written_when_an_older_name_is_not_utf_8(self, results, report):
        name = "old\udcff"
        try:
            (results / "individual-repos" / name).mkdir()
        except (OSError, UnicodeError):
            pytest.skip("this system does not let the test make such a name")
        folder = _scanned(results, name, "error", label="old")

        got = report("--fail-on", "HIGH", of_its_scan=True)

        left_out = ["individual-repos/old", "individual-repos/old\\udcff"]
        assert (got.code, got.found) == (0, ["app"])
        assert got.meta["left_out_folders"] == left_out
        assert got.yaml_meta["left_out_folders"] == left_out
        assert {f"- `{name}`" for name in left_out} < {*got.summary.splitlines()}
        assert "/old\\udcff is not reported: " in got.warned[1]

        # `jmo report` by itself reads the folder, and cannot write a finding of it.
        (folder / "hadolint.json").write_text("[]", encoding="utf-8")
        warned = BY_ITSELF.format(results, 2, ", ".join(left_out))
        assert report().warned == [warned]


class TestTheFoldersOfEarlierScans:
    def test_a_folder_spelled_another_way_is_the_scans_own(self, results):
        """And one that is recorded and not there is passed over."""
        _scanned(results, "web")
        folders = results / "individual-repos"
        try:
            (folders / "spelled").symlink_to(folders / "app", target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("this system does not let the test make a symbolic link")
        _record(results, "individual-repos/gone", "individual-repos/spelled")

        assert folders_of_earlier_scans(results) == [
            "individual-repos/old",
            "individual-repos/web",
        ]

    def test_a_name_in_other_letters_is_the_same_folder_where_the_system_says_so(
        self, results
    ):
        """On Windows and macOS `--repo ./App` writes into an `app` that is there."""
        if not (results / "individual-repos" / "App").exists():
            pytest.skip("this file system tells `App` from `app`")
        _record(results, "individual-repos/App")

        assert folders_of_earlier_scans(results) == ["individual-repos/old"]

    def test_one_that_the_system_will_not_look_up_ends_it(self, results, monkeypatch):
        """When it lies on the disk, as for `gather_results`: what is in it is not
        known."""
        _refuse(monkeypatch, "old")

        with pytest.raises(PermissionError):
            folders_of_earlier_scans(results)


class TestARecordedFolderThatIsNotOnTheDisk:
    """The scan records a target's folder also when it could not be made. The report
    looks at it only to compare a folder on the disk with it."""

    @pytest.mark.parametrize(
        "name", ["n" * 300, "\ud800"], ids=["too-long", "in-no-path"]
    )
    def test_stops_no_report(self, results, report, name):
        rows = [ran("hadolint")]
        write_metadata(results, {"app": rows, name: rows})

        got = report("--fail-on", "HIGH", of_its_scan=True)

        assert (got.code, got.found) == (0, ["app"])
        assert got.meta["left_out_folders"] == ["individual-repos/old"]
        assert ["/individual-repos/old is not" in line for line in got.warned] == [True]

        got = report("--fail-on", "HIGH")

        assert (got.code, got.found) == (1, ["app", "old"])
        assert got.warned == [BY_ITSELF.format(results, 1, "individual-repos/old")]

    @pytest.mark.parametrize("recorded", [["app"], ["app", "n" * 300]])
    def test_leaves_no_secret_in_any_folder(self, results, report, recorded):
        rows = [ran("trufflehog")]
        write_metadata(results, dict.fromkeys(recorded, rows))
        outputs = [
            write_target(results, rows, name=name) / "trufflehog.json"
            for name in ("app", "old")
        ]
        for output in outputs:
            output.write_bytes(_ndjson(_th_tree(ALPHA, "keys/live.pem")))

        got = report(of_its_scan=True)

        assert got.meta["left_out_folders"] == ["individual-repos/old"]
        assert [ALPHA in output.read_text(encoding="utf-8") for output in outputs] == [
            False,
            False,
        ]

    def test_may_be_one_the_system_does_not_tell_of(self, results, report, monkeypatch):
        rows = [ran("hadolint")]
        write_metadata(results, {"app": rows, "shut": rows})
        _refuse(monkeypatch, "shut")

        got = report(of_its_scan=True)

        assert (got.code, got.found) == (0, ["app"])
        assert got.meta["left_out_folders"] == ["individual-repos/old"]


GOOD = "individual-repos/app"
# None names a folder of a target: a list that holds one is no record.
BAD = {
    "parent": "../private/child",
    "absolute": "/private/child",
    "parent-inside": "individual-repos/../x",
    "two-names": "individual-repos/a/b",
    "no-name": "individual-repos/",
    "dot": "individual-repos/.",
    "dots": "individual-repos/..",
    "another-folder": "nowhere/app",
    "backslash-only": "individual-repos\\app",
    "share": "\\\\server\\share\\x",
    "drive": "C:\\x",
    "nul": "individual-repos/a\0b",
}
# One name on Linux and macOS, as of the Kubernetes context `corp\\prod`, and two on
# Windows.
WITH_BACKSLASH = {
    "k8s": ("k8s", "corp\\prod_default"),
    "repo": ("repo", "a\\b"),
}


class TestAListThatLeadsOutOfTheDirectoryIsNoRecord:
    """The file lies in the results directory, which can come from somewhere else. A
    report must not ask the system about a path that such a file names."""

    @pytest.mark.parametrize("entry", BAD.values(), ids=BAD)
    def test_nothing_is_left_out_and_nothing_said(self, results, report, entry):
        _record(results, GOOD, entry)

        for of_its_scan in (True, False):
            got = report("--fail-on", "HIGH", of_its_scan=of_its_scan)

            assert (got.code, got.found, got.warned) == (1, ["app", "old"], [])
            assert "left_out_folders" not in got.meta

    @pytest.mark.parametrize("entry", BAD.values(), ids=BAD)
    def test_no_entry_of_it_reaches_the_system(self, results, monkeypatch, entry):
        _record(results, GOOD, entry)

        assert _asked_of_the_system(monkeypatch, results) == []

    def test_a_record_is_looked_up_inside_the_directory(self, results, monkeypatch):
        _record(results, GOOD, "individual-web/gone")

        asked = _asked_of_the_system(monkeypatch, results)

        assert results / "individual-web" / "gone" in asked
        assert [path for path in asked if not path.is_relative_to(results)] == []

    @pytest.mark.skipif(IS_WINDOWS, reason="a backslash separates folders on Windows")
    @pytest.mark.parametrize(
        ("kind", "name"), WITH_BACKSLASH.values(), ids=WITH_BACKSLASH
    )
    def test_a_backslash_is_part_of_a_name(self, results, report, kind, name):
        folder = _scanned(results, name, kind=kind)
        _record(results, GOOD, f"{folder.parent.name}/{name}")

        got = report("--fail-on", "HIGH", of_its_scan=True)

        assert (got.code, got.found) == (0, sorted(["app", name]))
        assert got.meta["left_out_folders"] == ["individual-repos/old"]

    @pytest.mark.parametrize(
        "stand_in",
        [
            True,
            pytest.param(
                False,
                marks=pytest.mark.skipif(not IS_WINDOWS, reason="only on Windows"),
            ),
        ],
        ids=["stand-in", "windows"],
    )
    @pytest.mark.parametrize(
        ("kind", "name"), WITH_BACKSLASH.values(), ids=WITH_BACKSLASH
    )
    def test_and_separates_two_on_windows(
        self, results, report, monkeypatch, kind, name, stand_in
    ):
        """There the scan's folder is `prod_default` in `corp`, where no report
        looks for findings."""
        _scanned(results, name, kind=kind)
        _record(results, GOOD, f"{normalize_and_report.TARGET_FOLDERS[kind]}/{name}")
        if stand_in:
            _separators_of_windows(monkeypatch)

        assert _asked_of_the_system(monkeypatch, results) == []
        got = report("--fail-on", "HIGH", of_its_scan=True)

        assert (got.code, got.warned) == (1, [])
        assert {"app", "old"} <= {*got.found}
        assert "left_out_folders" not in got.meta


class TestANameInALineOfTheLog:
    @pytest.mark.parametrize("of_its_scan", [True, False])
    def test_begins_no_line_of_its_own(self, results, report, of_its_scan):
        """Under `--human-logs`, where the line is written as it is."""
        name = "archive\nERROR 00:00:00 sample message\nend"
        try:
            (results / "individual-repos" / name).mkdir()
        except OSError:
            pytest.skip("this system does not let a folder's name hold a line break")
        _scanned(results, name)

        got = report("--human-logs", of_its_scan=of_its_scan)

        (warning,) = [line for line in got.lines if "archive" in line]
        assert r"archive\nERROR 00:00:00 sample message\nend" in warning
        assert [line for line in got.lines if line.startswith(("ERROR", "end"))] == []

    @pytest.mark.parametrize(
        ("name", "written"),
        [
            ("a\nb", r"a\nb"),
            ("a\rb", r"a\rb"),
            ("\x1b[31m", r"\x1b[31m"),
            ("a\x85b", r"a\x85b"),
            ("a\u2028b", r"a\u2028b"),
            ("a\u2029b", r"a\u2029b"),
            (r"a\nb", r"a\nb"),
            ("old\udcff", r"old\udcff"),
            ("individual-repos/my app é", "individual-repos/my app é"),
        ],
    )
    def test_is_written_on_one_line(self, name, written):
        assert as_one_line(name) == written
