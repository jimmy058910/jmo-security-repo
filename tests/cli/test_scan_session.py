"""
Tests for scripts/cli/scan_session.py - Scan session checkpointing.

Covers:
- ScanSession dataclass (creation, serialization, roundtrip, properties)
- ToolRecord and TargetRecord (creation, serialization)
- Atomic file I/O (create, overwrite, parent dir creation, cleanup on failure)
- Session load/save (valid, corrupt, missing, version mismatch)
- Config hash (deterministic, change detection, missing file)
- Session validation (all present, missing files, skip incomplete)
- What a resumed scan may skip: rows that can be read, and the same targets (#2000)
- Format summary (minutes, hours, days display)
"""

import json
import os
import time
from pathlib import Path

import pytest

from scripts.cli.scan_session import (
    SESSION_FILE,
    SESSION_VERSION,
    ScanSession,
    TargetIdentity,
    TargetRecord,
    ToolRecord,
    _atomic_write_json,
    _entries,
    compute_config_hash,
    delete_session,
    format_differences,
    format_session_summary,
    found_image_id,
    load_session,
    save_session,
    validate_session_results,
)
from scripts.core.scan_timings import Reason, State, ToolRun


def _rows(**ran: bool) -> dict[str, ToolRun]:
    """Rows from `tool=True` (ran) or `tool=False` (failed)."""
    return {
        tool: ToolRun(tool, State.RAN)
        if ok
        else ToolRun(tool, State.FAILED, Reason.EXIT_CODE)
        for tool, ok in ran.items()
    }


# ── ToolRecord ──────────────────────────────────────────────────


class TestToolRecord:
    def test_default_values(self):
        tr = ToolRecord(name="trivy")
        assert tr.name == "trivy"
        assert tr.status == "pending"
        assert tr.error == ""
        assert tr.output_file == ""

    def test_to_dict(self):
        tr = ToolRecord(
            name="semgrep",
            status="completed",
            error="",
            output_file="/out/semgrep.json",
        )
        d = tr.to_dict()
        assert d["name"] == "semgrep"
        assert d["status"] == "completed"

    def test_from_dict(self):
        d = {
            "name": "bandit",
            "status": "failed",
            "error": "timeout",
            "output_file": "",
        }
        tr = ToolRecord.from_dict(d)
        assert tr.name == "bandit"
        assert tr.status == "failed"
        assert tr.error == "timeout"

    def test_roundtrip(self):
        tr = ToolRecord(
            name="trivy", status="completed", error="", output_file="/path/to/out.json"
        )
        tr2 = ToolRecord.from_dict(tr.to_dict())
        assert tr2.name == tr.name
        assert tr2.status == tr.status
        assert tr2.output_file == tr.output_file


# ── TargetRecord ──────────────────────────────────────────────────


class TestTargetRecord:
    def test_default_values(self):
        tr = TargetRecord(target_type="repo", target_id="myrepo")
        assert tr.target_type == "repo"
        assert tr.target_id == "myrepo"
        assert tr.completed is False
        assert tr.tools == {}

    def test_with_tools(self):
        tools = {"trivy": ToolRecord(name="trivy", status="completed")}
        tr = TargetRecord(
            target_type="image", target_id="nginx:latest", completed=True, tools=tools
        )
        assert tr.completed is True
        assert "trivy" in tr.tools

    def test_roundtrip(self):
        tools = {
            "trivy": ToolRecord(name="trivy", status="completed"),
            "semgrep": ToolRecord(name="semgrep", status="failed", error="crash"),
        }
        tr = TargetRecord(
            target_type="repo", target_id="myrepo", completed=True, tools=tools
        )
        tr2 = TargetRecord.from_dict(tr.to_dict())
        assert tr2.target_type == "repo"
        assert tr2.completed is True
        assert tr2.tools["trivy"].status == "completed"
        assert tr2.tools["semgrep"].error == "crash"


# ── ScanSession ──────────────────────────────────────────────────


class TestScanSession:
    def test_creation(self):
        session = ScanSession(
            session_id="test-123",
            config_hash="abc123",
            started_at=time.time(),
            pid=os.getpid(),
        )
        assert session.session_id == "test-123"
        assert session.total_targets == 0
        assert session.completed_count == 0
        assert session.version == SESSION_VERSION

    def test_register_target(self):
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        session.register_target("repo", "myrepo", ["trivy", "semgrep"])
        assert session.total_targets == 1
        assert ("repo", "myrepo") in session.targets
        assert "trivy" in session.targets[("repo", "myrepo")].tools
        assert "semgrep" in session.targets[("repo", "myrepo")].tools

    def test_mark_target_complete(self):
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        session.register_target("repo", "myrepo", ["trivy", "semgrep"])
        session.mark_target_complete("repo", "myrepo", _rows(trivy=True, semgrep=False))
        assert session.targets[("repo", "myrepo")].completed is True
        assert session.targets[("repo", "myrepo")].tools["trivy"].status == "completed"
        assert session.targets[("repo", "myrepo")].tools["semgrep"].status == "failed"

    def test_a_completed_targets_rows_come_back_under_the_jobs_name(self):
        """A resumed scan reports a target it skips under the name its scan job
        recorded: an IaC target's session id is its path, but its rows say
        `terraform:main.tf`, and history keys on that."""
        session = ScanSession(session_id="t", config_hash="h", started_at=0.0, pid=1)
        session.register_target("iac", "/work/main.tf", ["checkov"])
        rows = {"checkov": ToolRun("checkov", State.RAN, seconds=2.0, attempts=1)}
        session.mark_target_complete(
            "iac", "/work/main.tf", rows, name="terraform:main.tf"
        )

        kept = ScanSession.from_dict(session.to_dict()).completed_rows(
            "iac", "/work/main.tf"
        )

        assert kept == ("terraform:main.tf", rows)
        assert session.completed_rows("iac", "never-registered") is None

    def test_an_image_a_gitlab_target_named_survives_a_round_trip(self):
        """Found mid-scan, so no target list names it: a resumed scan has only
        the session to learn it from (#1311). One still pending, or one the
        user asked for, is not among them."""
        session = ScanSession(session_id="t", config_hash="h", started_at=0.0, pid=1)
        session.register_target("gitlab", "group/app", ["trivy"])
        session.register_target("image", "nginx:latest", ["trivy"])
        found, pending = found_image_id("alpine:3.19"), found_image_id("redis:7")
        session.register_target("image", found, ["trivy"], found_in="group/app")
        session.register_target("image", pending, ["trivy"], found_in="group/app")
        for target in (("gitlab", "group/app"), ("image", "nginx:latest")):
            session.mark_target_complete(*target, _rows(trivy=True))
        session.mark_target_complete(
            "image", found, _rows(trivy=True), name="alpine:3.19"
        )

        restored = ScanSession.from_dict(session.to_dict())

        assert restored.found_images() == {found: ("alpine:3.19", "group/app")}
        assert restored.targets[("image", found)].found_in == "group/app"
        assert restored.targets[("image", "nginx:latest")].found_in == ""

    def test_a_found_images_id_is_never_another_targets(self):
        """A project whose Dockerfile names its own path untagged (`acme/api`)
        gave the image the project's id, and one record held both targets
        (#1311). Typed, a found image is also apart from an `--image` of the
        same reference, a target of the same type."""
        session = ScanSession(session_id="t", config_hash="h", started_at=0.0, pid=1)
        session.register_target("gitlab", "acme/api", ["trufflehog"])
        session.register_target(
            "image", found_image_id("acme/api"), ["trufflehog"], found_in="acme/api"
        )

        assert found_image_id("acme/api") != "acme/api"
        assert [t.target_type for t in session.targets.values()] == ["gitlab", "image"]

    def test_targets_of_two_types_with_one_id_are_two_records(self):
        """`--repo ./nginx --image nginx` registered `nginx` twice and the
        second replaced the first: completing one completed both, and a
        resumed scan reported one target's rows as the other's (#1406)."""
        session = ScanSession(session_id="t", config_hash="h", started_at=0.0, pid=1)
        session.register_target("repo", "nginx", ["trivy"])
        session.register_target("image", "nginx", ["trivy"])
        session.mark_target_complete("image", "nginx", _rows(trivy=True), name="nginx")

        for kept in (session, ScanSession.from_dict(session.to_dict())):
            assert kept.total_targets == 2
            assert kept.is_target_completed("image", "nginx") is True
            assert kept.is_target_completed("repo", "nginx") is False
            assert kept.completed_rows("repo", "nginx") is None
            assert kept.completed_rows("image", "nginx") == ("nginx", _rows(trivy=True))

    def test_a_session_written_keyed_by_id_alone_still_loads(self):
        """A file from before #1406 keys each record by its id; each record
        carries its type, which is what the session keys by now."""
        old = {
            "version": SESSION_VERSION,
            "session_id": "t",
            "config_hash": "h",
            "started_at": 0.0,
            "pid": 1,
            "targets": {
                "myrepo": {
                    "target_type": "repo",
                    "target_id": "myrepo",
                    "completed": True,
                    "tools": {"trivy": {"name": "trivy", "status": "completed"}},
                    "name": "myrepo",
                    "rows": {"trivy": _rows(trivy=True)["trivy"].to_dict()},
                },
                "nginx:latest": {
                    "target_type": "image",
                    "target_id": "nginx:latest",
                    "completed": False,
                    "tools": {"trivy": {"name": "trivy", "status": "pending"}},
                },
            },
        }

        session = ScanSession.from_dict(old)

        assert session.is_target_completed("repo", "myrepo") is True
        assert session.completed_rows("repo", "myrepo") == ("myrepo", _rows(trivy=True))
        assert session.is_target_completed("image", "nginx:latest") is False

    def test_mark_target_complete_records_a_skip_as_skipped(self):
        """A skipped tool is neither completed nor failed, and says why."""
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        session.register_target("repo", "myrepo", ["trivy", "hadolint"])
        session.mark_target_complete(
            "repo",
            "myrepo",
            {
                **_rows(trivy=True),
                "hadolint": ToolRun("hadolint", State.SKIPPED, Reason.NO_DOCKERFILES),
            },
        )
        assert session.targets[("repo", "myrepo")].completed is True
        assert session.targets[("repo", "myrepo")].tools["trivy"].status == "completed"
        assert session.targets[("repo", "myrepo")].tools["hadolint"].status == "skipped"
        assert (
            session.targets[("repo", "myrepo")].tools["hadolint"].error
            == "skipped:no Dockerfiles"
        )

    def test_mark_nonexistent_target(self):
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        # Should not raise
        session.mark_target_complete("repo", "nonexistent", _rows(trivy=True))

    def test_completed_and_pending_targets(self):
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        session.register_target("repo", "repo1", ["trivy"])
        session.register_target("repo", "repo2", ["trivy"])
        session.register_target("repo", "repo3", ["trivy"])

        session.mark_target_complete("repo", "repo1", _rows(trivy=True))
        session.mark_target_complete("repo", "repo3", _rows(trivy=True))

        assert session.completed_count == 2
        assert ("repo", "repo2") in session.pending_targets
        assert ("repo", "repo1") in session.completed_targets
        assert ("repo", "repo3") in session.completed_targets

    def test_is_target_completed(self):
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        session.register_target("repo", "repo1", ["trivy"])
        assert session.is_target_completed("repo", "repo1") is False
        session.mark_target_complete("repo", "repo1", _rows(trivy=True))
        assert session.is_target_completed("repo", "repo1") is True
        assert session.is_target_completed("repo", "nonexistent") is False

    def test_roundtrip_serialization(self):
        session = ScanSession(
            session_id="test-456",
            config_hash="deadbeef",
            started_at=1234567890.0,
            pid=42,
        )
        session.register_target("repo", "repo1", ["trivy", "semgrep"])
        session.register_target("image", "nginx:latest", ["trivy"])
        session.mark_target_complete("repo", "repo1", _rows(trivy=True, semgrep=False))

        data = session.to_dict()
        session2 = ScanSession.from_dict(data)

        assert session2.session_id == "test-456"
        assert session2.config_hash == "deadbeef"
        assert session2.started_at == 1234567890.0
        assert session2.pid == 42
        assert session2.total_targets == 2
        assert session2.completed_count == 1
        assert session2.targets[("repo", "repo1")].tools["trivy"].status == "completed"
        assert session2.targets[("repo", "repo1")].tools["semgrep"].status == "failed"


class TestWhatAResumedScanMaySkip:
    """#2000."""

    @staticmethod
    def _session(*targets: TargetIdentity) -> ScanSession:
        session = ScanSession(session_id="t", config_hash="h", started_at=0.0, pid=1)
        for t in targets:
            session.register_target(
                t.target_type, t.target_id, ["trivy"], source=t.source, folder=t.folder
            )
        return ScanSession.from_dict(session.to_dict())

    def test_a_target_that_differs_twice_is_named_once(self):
        old = TargetIdentity("url", "http://h/a", "DIGEST-1", "h")
        other = TargetIdentity("image", "nginx", "DIGEST-2", "nginx")
        session = self._session(old, other)
        # Found in a GitLab target: no scan is given one, so none lacks it.
        session.register_target("image", found_image_id("a:1"), [], found_in="g/app")

        assert session.differences([other, old]) == []
        (said,) = session.differences([other, old._replace(source="D", folder="h-2")])
        assert said == (
            "url http://h/a (the same name, but another --api-spec and another "
            "results folder: h in the stopped scan, h-2 now)"
        )

    @pytest.mark.parametrize("held", [None, 7, ""])
    def test_one_that_names_no_encoding_was_written_under_another(self, held):
        """A name in it can be read, and what it means on the disk is not known."""
        stored = self._session().to_dict()
        assert ScanSession.from_dict(stored).other_encoding() == []
        now = stored.pop("fs_encoding")
        if held is not None:
            stored["fs_encoding"] = held

        assert ScanSession.from_dict(stored).other_encoding() == [
            f"the file-system encoding (not recorded in the stopped scan, {now} now)"
        ]

    def test_ten_are_named_and_the_others_counted(self):
        session = self._session(
            *(TargetIdentity("image", f"i{n}", "D", f"i{n}") for n in range(12))
        )

        text = format_differences(session.differences([]), 3)

        assert text.count("(in the stopped scan, not a target of this run)") == 10
        assert text.endswith(
            "; and 2 more. This run also refused 3 of the things it was given; each "
            'has its own "Not scanning" warning.'
        )
        assert "refused" not in format_differences(session.differences([]), 0)

    @pytest.mark.parametrize("which", ["found", "gitlab"])
    def test_a_gitlab_target_and_its_images_are_completed_together(self, which):
        """One left behind would count as scanned already, so the others would
        get other folders than the first time."""
        session = ScanSession(session_id="t", config_hash="h", started_at=0.0, pid=1)
        session.register_target("gitlab", "g/app", ["trivy"])
        session.register_target("gitlab", "g/web", ["trivy"])
        for image, by in (("a:1", "g/app"), ("b:1", "g/app"), ("c:1", "g/web")):
            session.register_target("image", found_image_id(image), [], found_in=by)
        for key in session.targets:
            session.mark_target_complete(*key, _rows(trivy=True))
        bad = {"found": ("image", found_image_id("b:1")), "gitlab": ("gitlab", "g/app")}
        session.targets[bad[which]].rows["trivy"]["state"] = "?"

        restored = ScanSession.from_dict(session.to_dict())

        assert restored.pending_targets == [("gitlab", "g/app")]
        assert restored.completed_targets == [
            ("gitlab", "g/web"),
            ("image", found_image_id("c:1")),
        ]


# ── Atomic Write ──────────────────────────────────────────────────


class TestAtomicWrite:
    def test_create_new_file(self, tmp_path):
        path = tmp_path / "test.json"
        _atomic_write_json(path, {"key": "value"})
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data == {"key": "value"}

    def test_overwrite_existing(self, tmp_path):
        path = tmp_path / "test.json"
        _atomic_write_json(path, {"version": 1})
        _atomic_write_json(path, {"version": 2})
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data["version"] == 2

    def test_creates_parent_dirs(self, tmp_path):
        path = tmp_path / "subdir" / "deep" / "test.json"
        _atomic_write_json(path, {"nested": True})
        assert path.exists()
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data["nested"] is True

    @pytest.mark.parametrize(
        "fails", ["", "write", "write takes nothing", "fsync", "close"]
    )
    def test_it_is_written_whole_or_not_at_all(self, tmp_path, monkeypatch, fails):
        """A `write` that takes a part reports no error. The part replaced the
        earlier file, and the save said that it had worked (#2000)."""
        path = tmp_path / SESSION_FILE
        path.write_bytes(b"the earlier file")
        session = ScanSession(session_id="new", config_hash="h", started_at=0.0, pid=1)
        session.register_target("repo", "app", ["trivy"])
        real, writes = os.write, []
        real_close = os.close

        def write(fd, data):
            writes.append(len(data))
            if len(writes) == 3 and fails == "write":
                raise OSError(28, "No space left on device")
            if len(writes) == 3 and fails == "write takes nothing":
                return 0
            return real(fd, data[:37])

        def fsync(fd):
            if fails == "fsync":
                raise OSError(5, "Input/output error")

        def close(fd):
            real_close(fd)  # it is closed, whatever is said: twice raises EBADF
            if fails == "close":
                raise OSError(5, "Input/output error")

        with monkeypatch.context() as patched:
            patched.setattr(os, "write", write)
            patched.setattr(os, "fsync", fsync)
            patched.setattr(os, "close", close)
            saved = save_session(session, path)

        assert len(writes) >= 3
        assert os.listdir(tmp_path) == [SESSION_FILE], "no temporary file stays"
        if fails:
            assert saved is False
            assert path.read_bytes() == b"the earlier file"
        else:
            assert saved is True
            assert json.loads(path.read_bytes()) == session.to_dict()


# ── Load/Save Session ──────────────────────────────────────────────


class TestLoadSaveSession:
    def test_save_and_load(self, tmp_path):
        session_path = tmp_path / "session.json"
        session = ScanSession(
            session_id="roundtrip",
            config_hash="abc",
            started_at=time.time(),
            pid=os.getpid(),
        )
        session.register_target("repo", "myrepo", ["trivy"])
        save_session(session, session_path)
        assert session_path.exists()

        loaded = load_session(session_path)
        assert loaded is not None
        assert loaded.session_id == "roundtrip"
        assert loaded.total_targets == 1

    def test_load_missing_file(self, tmp_path):
        result = load_session(tmp_path / "missing.json")
        assert result is None

    def test_load_corrupt_json(self, tmp_path):
        session_path = tmp_path / "session.json"
        session_path.write_text("not json {{{", encoding="utf-8")
        result = load_session(session_path)
        assert result is None

    def test_load_non_dict_json(self, tmp_path):
        session_path = tmp_path / "session.json"
        session_path.write_text("[1, 2, 3]", encoding="utf-8")
        result = load_session(session_path)
        assert result is None

    def test_one_that_cannot_be_read_is_said_and_not_raised(self, tmp_path, caplog):
        """A folder of its name cannot be read on any system."""
        (tmp_path / "session.json").mkdir()

        assert load_session(tmp_path / "session.json") is None
        assert len(caplog.messages) == 1
        assert caplog.messages[0].startswith("Cannot read session file")

    @pytest.mark.parametrize("held", [[1], 7, "text", {"version": 2, "targets": [1]}])
    def test_one_of_another_shape_is_said_and_not_raised(self, tmp_path, caplog, held):
        (tmp_path / "session.json").write_text(json.dumps(held), encoding="utf-8")

        assert load_session(tmp_path / "session.json") is None
        assert len(caplog.messages) == 1
        assert caplog.messages[0].startswith("Corrupt session file")

    @pytest.mark.parametrize("rows", [["ran"], 7, "ran"])
    def test_rows_that_are_no_mapping_leave_the_target_to_scan(
        self, tmp_path, caplog, rows
    ):
        """An `AttributeError` came out of `load_session` (#2000)."""
        session = ScanSession(session_id="t", config_hash="h", started_at=0.0, pid=1)
        for name in ("app", "web"):
            session.register_target("repo", name, ["trivy"])
            session.mark_target_complete("repo", name, _rows(trivy=True))
        data = session.to_dict()
        data["targets"]["repo:app"]["rows"] = rows
        (tmp_path / "session.json").write_text(json.dumps(data), encoding="utf-8")

        loaded = load_session(tmp_path / "session.json")

        assert loaded is not None
        assert loaded.pending_targets == [("repo", "app")]
        assert loaded.completed_targets == [("repo", "web")]
        assert caplog.messages == [
            "Session target app has no rows that can be read: the target is scanned "
            "again"
        ]

    def test_load_version_mismatch(self, tmp_path):
        session_path = tmp_path / "session.json"
        data = {
            "version": 999,
            "session_id": "old",
            "config_hash": "abc",
            "started_at": 0.0,
            "pid": 1,
        }
        session_path.write_text(json.dumps(data), encoding="utf-8")
        result = load_session(session_path)
        assert result is None

    def test_load_valid_version(self, tmp_path):
        session_path = tmp_path / "session.json"
        data = {
            "version": SESSION_VERSION,
            "session_id": "current",
            "config_hash": "abc",
            "started_at": 0.0,
            "pid": 1,
            "targets": {},
        }
        session_path.write_text(json.dumps(data), encoding="utf-8")
        result = load_session(session_path)
        assert result is not None
        assert result.session_id == "current"


# ── Delete Session ──────────────────────────────────────────────


class TestDeleteSession:
    def test_delete_existing(self, tmp_path):
        session_path = tmp_path / "session.json"
        session_path.write_text("{}", encoding="utf-8")
        delete_session(session_path)
        assert not session_path.exists()

    def test_delete_missing(self, tmp_path, caplog):
        # Should not raise
        delete_session(tmp_path / "missing.json")
        assert caplog.messages == []

    def test_it_does_not_ask_first_whether_the_file_is_there(
        self, tmp_path, monkeypatch
    ):
        """`exists()` answers no when the system would not say (Python 3.14),
        and the file then stayed without a word (#2000)."""
        session_path = tmp_path / "session.json"
        session_path.write_text("{}", encoding="utf-8")
        monkeypatch.setattr(Path, "exists", lambda self, **kwargs: False)

        delete_session(session_path)

        assert not os.path.lexists(session_path)

    @pytest.mark.parametrize("winerror", [None, 53])
    def test_one_that_stays_is_said(self, tmp_path, monkeypatch, caplog, winerror):
        """53: the network path was not found, which Python reports as a
        `FileNotFoundError` too and which says nothing about the file."""
        error = PermissionError(13, "Permission denied")
        if winerror is not None:
            error = FileNotFoundError(2, "The network path was not found")
            error.winerror = winerror

        def refuse(self, *args, **kwargs):
            raise error

        monkeypatch.setattr(Path, "unlink", refuse)

        delete_session(tmp_path / "session.json")

        assert len(caplog.messages) == 1
        assert caplog.messages[0].startswith("Could not remove ")


# ── Config Hash ──────────────────────────────────────────────


class TestConfigHash:
    def test_deterministic(self, tmp_path):
        config = tmp_path / "jmo.yml"
        config.write_text("threads: 4\n", encoding="utf-8")
        h1 = compute_config_hash(config)
        h2 = compute_config_hash(config)
        assert h1 == h2
        assert len(h1) == 64  # SHA-256 hex

    def test_change_detection(self, tmp_path):
        config = tmp_path / "jmo.yml"
        config.write_text("threads: 4\n", encoding="utf-8")
        h1 = compute_config_hash(config)
        config.write_text("threads: 8\n", encoding="utf-8")
        h2 = compute_config_hash(config)
        assert h1 != h2

    def test_missing_file(self, tmp_path):
        result = compute_config_hash(tmp_path / "nonexistent.yml")
        assert result == ""

    def test_accepts_string_path(self, tmp_path):
        config = tmp_path / "jmo.yml"
        config.write_text("tools: [trivy]\n", encoding="utf-8")
        h = compute_config_hash(str(config))
        assert len(h) == 64


# ── Session Validation ──────────────────────────────────────────


class TestValidateSessionResults:
    @pytest.mark.parametrize(
        ("held", "there"),
        [
            (["scan-timings.json"], True),
            (["trivy.log", "deep/trivy.json"], False),
            (["x.json/trivy.log"], False),
            ([], False),
            (None, False),
        ],
        ids=["output", "only deeper", "a folder named x.json", "empty", "not there"],
    )
    def test_each_target_is_asked_for_its_own_folder(self, tmp_path, held, there):
        """One listing of the type's folder stood for all of them (#2000)."""
        session = ScanSession(session_id="t", config_hash="h", started_at=0.0, pid=1)
        for name in ("app", "web"):
            session.register_target("repo", name, ["trivy"], folder=f"in-{name}")
            session.mark_target_complete("repo", name, _rows(trivy=True))
        app, web = (tmp_path / "individual-repos" / f"in-{n}" for n in ("app", "web"))
        app.mkdir(parents=True)
        (app / "scan-timings.json").write_text("{}", encoding="utf-8")
        if held is not None:
            web.mkdir()
        for name in held or []:
            (web / name).parent.mkdir(exist_ok=True)
            (web / name).write_text("{}", encoding="utf-8")

        assert validate_session_results(session, tmp_path) is there

    @pytest.mark.parametrize("folder", ["", None, 7, "a\0b"])
    def test_one_without_a_folder_that_can_be_is_missing(self, tmp_path, folder):
        """It cannot be looked at, whatever else lies there."""
        session = ScanSession(session_id="t", config_hash="h", started_at=0.0, pid=1)
        session.register_target("repo", "app", ["trivy"], folder="app")
        session.mark_target_complete("repo", "app", _rows(trivy=True))
        (tmp_path / "individual-repos" / "app").mkdir(parents=True)
        for output in ("individual-repos/x.json", "individual-repos/app/x.json"):
            (tmp_path / output).write_text("{}", encoding="utf-8")
        data = session.to_dict()
        data["targets"]["repo:app"]["folder"] = folder

        assert validate_session_results(session, tmp_path) is True
        assert validate_session_results(ScanSession.from_dict(data), tmp_path) is False

    def test_a_name_this_encoding_cannot_write_is_not_missing(
        self, tmp_path, monkeypatch
    ):
        """`UnicodeEncodeError` is a `ValueError`, as a NUL character gives one, and
        a folder that was there read as missing."""
        assert _entries(tmp_path / "a\0b") is None

        def ask(path):
            raise UnicodeEncodeError("ascii", str(path), 0, 1, "not in range(128)")

        with monkeypatch.context() as patched:
            patched.setattr(os, "scandir", ask)
            assert _entries(tmp_path / "a\0b") is None
            with pytest.raises(UnicodeEncodeError):
                _entries(tmp_path / "\xe9")

    def test_all_present(self, tmp_path):
        results_dir = tmp_path / "results"
        repo_dir = results_dir / "individual-repos" / "myrepo"
        repo_dir.mkdir(parents=True)
        (repo_dir / "trivy.json").write_text("{}", encoding="utf-8")

        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        session.register_target("repo", "myrepo", ["trivy"], folder="myrepo")
        session.mark_target_complete("repo", "myrepo", _rows(trivy=True))

        assert validate_session_results(session, results_dir) is True

    def test_missing_results_dir(self, tmp_path):
        results_dir = tmp_path / "results"
        # Don't create the directory

        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        session.register_target("repo", "myrepo", ["trivy"], folder="myrepo")
        session.mark_target_complete("repo", "myrepo", _rows(trivy=True))

        assert validate_session_results(session, results_dir) is False

    def test_no_output_files(self, tmp_path):
        results_dir = tmp_path / "results"
        repo_dir = results_dir / "individual-repos" / "myrepo"
        repo_dir.mkdir(parents=True)
        # Don't create any JSON files

        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        session.register_target("repo", "myrepo", ["trivy"], folder="myrepo")
        session.mark_target_complete("repo", "myrepo", _rows(trivy=True))

        assert validate_session_results(session, results_dir) is False

    def test_skip_incomplete_targets(self, tmp_path):
        results_dir = tmp_path / "results"
        repo_dir = results_dir / "individual-repos"
        repo_dir.mkdir(parents=True)

        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        session.register_target("repo", "myrepo", ["trivy"])
        # Not marked complete - should be skipped in validation

        assert validate_session_results(session, results_dir) is True

    def test_empty_session(self, tmp_path):
        results_dir = tmp_path / "results"
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=0.0,
            pid=1,
        )
        assert validate_session_results(session, results_dir) is True


# ── Format Summary ──────────────────────────────────────────────


class TestFormatSummary:
    def test_seconds_ago(self):
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=time.time() - 30,
            pid=1,
        )
        session.register_target("repo", "repo1", ["trivy"])
        summary = format_session_summary(session)
        assert "30s ago" in summary
        assert "0/1 targets" in summary

    def test_minutes_ago(self):
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=time.time() - 2700,
            pid=1,  # 45 min
        )
        for i in range(29):
            session.register_target("repo", f"repo{i}", ["trivy"])
        for i in range(18):
            session.mark_target_complete("repo", f"repo{i}", _rows(trivy=True))

        summary = format_session_summary(session)
        assert "45min ago" in summary
        # The target count closes the summary: nothing (formerly the scan
        # profile) follows it.
        assert summary.startswith("Previous scan (started ")
        assert summary.endswith(", 18/29 targets)")

    def test_hours_ago(self):
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=time.time() - 7200,
            pid=1,  # 2 hours
        )
        summary = format_session_summary(session)
        assert "2.0h ago" in summary

    def test_days_ago(self):
        session = ScanSession(
            session_id="test",
            config_hash="hash",
            started_at=time.time() - 172800,
            pid=1,  # 2 days
        )
        summary = format_session_summary(session)
        assert "2.0d ago" in summary


# ── Integration: End-to-End Session Lifecycle ────────────────────


class TestSessionLifecycle:
    def test_full_lifecycle(self, tmp_path):
        """Test: create session -> checkpoint targets -> save -> reload -> resume."""
        session_path = tmp_path / ".jmo" / "scan-session.json"

        # Create session
        session = ScanSession(
            session_id="lifecycle-test",
            config_hash="abc123",
            started_at=time.time(),
            pid=os.getpid(),
        )
        session.register_target("repo", "repo1", ["trivy", "semgrep"])
        session.register_target("repo", "repo2", ["trivy", "semgrep"])
        session.register_target("image", "nginx:latest", ["trivy"])

        # Complete first target and checkpoint
        session.mark_target_complete("repo", "repo1", _rows(trivy=True, semgrep=True))
        save_session(session, session_path)

        # Simulate crash: load from disk
        restored = load_session(session_path)
        assert restored is not None
        assert restored.completed_count == 1
        assert restored.is_target_completed("repo", "repo1") is True
        assert restored.is_target_completed("repo", "repo2") is False
        assert restored.is_target_completed("image", "nginx:latest") is False

        # Complete remaining targets
        restored.mark_target_complete("repo", "repo2", _rows(trivy=True, semgrep=False))
        restored.mark_target_complete("image", "nginx:latest", _rows(trivy=True))
        save_session(restored, session_path)

        # Clean exit
        delete_session(session_path)
        assert not session_path.exists()

    def test_config_change_invalidates_session(self, tmp_path):
        """Test: config change between sessions causes session discard."""
        config = tmp_path / "jmo.yml"
        session_path = tmp_path / "session.json"

        # Session 1 with config v1
        config.write_text("tools: [trivy]\n", encoding="utf-8")
        hash1 = compute_config_hash(config)
        session = ScanSession(
            session_id="s1",
            config_hash=hash1,
            started_at=time.time(),
            pid=1,
        )
        session.register_target("repo", "myrepo", ["trivy"])
        session.mark_target_complete("repo", "myrepo", _rows(trivy=True))
        save_session(session, session_path)

        # Config changes
        config.write_text("tools: [trivy, semgrep]\n", encoding="utf-8")
        hash2 = compute_config_hash(config)

        # Load and check hash mismatch
        restored = load_session(session_path)
        assert restored is not None
        assert restored.config_hash != hash2  # Config changed


class TestWhereTheCheckpointLives:
    def test_a_scan_leaves_nothing_beside_its_results(self, tmp_path, monkeypatch):
        """The checkpoint sat at `<results dir's parent>/.jmo/`, and only the
        file was removed when the scan ended. Measured: `jmo scan` with the
        default `--results-dir results` and `--history-db` pointed elsewhere
        left an empty `.jmo/` in the working directory after every run."""
        import sys
        from pathlib import Path
        from unittest.mock import patch

        from scripts.cli import jmo
        from scripts.cli.tool_manager import ToolManager, ToolStatus

        work = tmp_path / "work"
        work.mkdir()
        project = tmp_path / "proj"
        project.mkdir()
        (project / "README.md").write_bytes(b"# proj\n")
        monkeypatch.setattr(
            ToolManager,
            "check_tool",
            lambda _self, name, *_a, **_k: ToolStatus(name=name, installed=True),
        )
        monkeypatch.setattr(
            "scripts.cli.scan_jobs.tool_loop.find_tool", lambda *_a, **_k: None
        )
        monkeypatch.chdir(work)
        monkeypatch.setenv("CI", "true")
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "home"))
        argv = ["jmo", "scan", "--repo", str(project), "--tools", "trivy"]
        argv += ["--history-db", str(tmp_path / "db" / "history.db")]

        with patch.object(sys, "argv", argv):
            jmo.cmd_scan(jmo.parse_args())

        assert sorted(os.listdir(work)) == ["results"]
        assert (work / "results" / ".scan_metadata.json").is_file(), (
            "the scan did not get as far as writing its results"
        )
        assert not (work / "results" / SESSION_FILE).exists()
