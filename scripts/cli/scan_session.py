"""
Scan session checkpointing for crash recovery and resume.

Provides crash-resilient scan sessions that checkpoint after each target
completes, enabling resume without re-scanning completed targets.

Session file: <results dir>/.scan_session.json (SESSION_FILE)

Architecture:
1. Before scanning, check for existing session file
2. If valid session exists, and its config, file-system encoding and targets
   match, offer resume
3. A new session is written over the old file, before any tool runs
4. During scan, checkpoint after each target completes (atomic write)
5. On clean exit, delete session file
6. On crash/interrupt, session file persists for next run

Atomic writes use tempfile + os.replace() which is atomic on both NTFS and POSIX.
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import sys
import tempfile
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

from scripts.core.scan_timings import SESSION_FILE as SESSION_FILE
from scripts.core.scan_timings import (
    TARGET_FOLDERS,
    State,
    ToolRun,
    is_there,
    no_such_file,
)

logger = logging.getLogger(__name__)

# Session file format version for forward compatibility. Version 2 (#2000): each
# target's `source` and `folder`, without which a resumed scan cannot tell
# whether its targets are those of the stopped one.
SESSION_VERSION = 2

# The most differences between two scans' targets that one message names.
MAX_DIFFERENCES_NAMED = 10


class TargetIdentity(NamedTuple):
    """What makes a target of this scan the same as one of an earlier scan
    (#2000): its session key, what it is, and the folder its output goes to.

    `source` is a digest, because what a target is can hold a credential (a
    GitLab address, an API definition's URL) and the session file must not.
    `scan_orchestrator.identify_targets` makes them.
    """

    target_type: str
    target_id: str
    source: str
    folder: str


# What differs when a target has its earlier name and another `source`. An
# image's name is its whole source.
_OTHER_SOURCE = {
    "repo": "another path",
    "iac": "another path",
    "url": "another --api-spec",
    "gitlab": "another --gitlab-url",
    "k8s": "another context and namespace",
}


def _fs_encoding() -> str:
    """What decides which bytes on the disk a name stands for in this process."""
    return f"{sys.getfilesystemencoding()}/{sys.getfilesystemencodeerrors()}"


def found_image_id(reference: str) -> str:
    """The session id of an image a GitLab target named (#1311).

    Apart from an `--image` of the same reference: both are image targets, and
    the session keys a target by its type and id (#1406). A scan that resumes
    with an `--image` it did not have first would otherwise share one record
    with the image found the first time. An image reference holds no space,
    so none starts `image: `.
    """
    return f"image: {reference}"


@dataclass
class ToolRecord:
    """Status of a single tool within a target scan."""

    name: str
    status: str = "pending"  # pending, completed, failed, skipped
    error: str = ""
    output_file: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "error": self.error,
            "output_file": self.output_file,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ToolRecord:
        return cls(
            name=data["name"],
            status=data.get("status", "pending"),
            error=data.get("error", ""),
            output_file=data.get("output_file", ""),
        )


@dataclass
class TargetRecord:
    """Status of a single scan target."""

    target_type: str  # repo, image, iac, url, gitlab, k8s
    target_id: str  # Unique identifier for this target
    completed: bool = False
    tools: dict[str, ToolRecord] = field(default_factory=dict)
    # A completed target's accounting rows and the name its scan job recorded
    # them under: a resumed scan skips the target but still reports its rows.
    name: str = ""
    rows: dict[str, dict[str, Any]] = field(default_factory=dict)
    # The GitLab target whose repository named this image (#1311): such an
    # image is found mid-scan, not registered up front, so a resumed scan
    # finds it here. Empty for a target the scan was asked for.
    found_in: str = ""
    # `TargetIdentity`'s two (#2000). `source` is for a target the scan was asked
    # for. `folder` is there for a found image too, and "" for one that failed
    # before it had a folder.
    source: str = ""
    folder: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_type": self.target_type,
            "target_id": self.target_id,
            "completed": self.completed,
            "tools": {name: tr.to_dict() for name, tr in self.tools.items()},
            "name": self.name,
            "rows": self.rows,
            "found_in": self.found_in,
            "source": self.source,
            "folder": self.folder,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TargetRecord:
        tools = {}
        for name, tool_data in data.get("tools", {}).items():
            tools[name] = ToolRecord.from_dict(tool_data)
        rows, folder = data.get("rows"), data.get("folder")
        return cls(
            target_type=data["target_type"],
            target_id=data["target_id"],
            completed=data.get("completed", False),
            tools=tools,
            name=data.get("name", ""),
            rows=rows if isinstance(rows, dict) else {},
            found_in=data.get("found_in", ""),
            source=data.get("source", ""),
            folder=folder if isinstance(folder, str) else "",
        )

    def rows_can_be_read(self) -> bool:
        """Whether every row of this completed target can be read, and it has
        any; each reason why not is logged.

        A resumed scan reports these rows for a target it does not scan again,
        so without one of them its record would look whole and not be (#2000).
        """
        if not self.rows:
            logger.warning(
                "Session target %s has no rows that can be read: the target is "
                "scanned again",
                self.target_id,
            )
            return False
        readable = True
        for tool, data in self.rows.items():
            try:
                ToolRun.from_dict(data)
            except Exception as exc:  # whatever it raises, as `read_tool_rows` does
                readable = False
                logger.warning(
                    "Session row for %s/%s unreadable (%s): the target is scanned "
                    "again",
                    self.target_id,
                    tool,
                    exc,
                )
        return readable


#: A target's key in a session: its type and its id. Keyed by the id alone,
#: `--repo ./nginx --image nginx` shared one record, and completing one target
#: completed the other (#1406).
TargetKey = tuple[str, str]


@dataclass
class ScanSession:
    """Checkpoint state for a scan session."""

    session_id: str
    config_hash: str
    started_at: float
    pid: int
    targets: dict[TargetKey, TargetRecord] = field(default_factory=dict)
    version: int = SESSION_VERSION
    # Every id and folder here is text, and is a name on the disk only with this.
    fs_encoding: str = field(default_factory=_fs_encoding)

    @property
    def completed_targets(self) -> list[TargetKey]:
        """The (type, id) of each completed target."""
        return [key for key, t in self.targets.items() if t.completed]

    @property
    def pending_targets(self) -> list[TargetKey]:
        """The (type, id) of each target not yet completed."""
        return [key for key, t in self.targets.items() if not t.completed]

    @property
    def total_targets(self) -> int:
        return len(self.targets)

    @property
    def completed_count(self) -> int:
        return len(self.completed_targets)

    def register_target(
        self,
        target_type: str,
        target_id: str,
        tools: list[str],
        found_in: str = "",
        source: str = "",
        folder: str = "",
    ) -> None:
        """Register a target for scanning; `found_in` names the GitLab target
        whose repository named it, for an image found mid-scan. `source` is its
        `TargetIdentity`'s, for one the scan was asked for. `folder` is its results
        folder, for a found image too."""
        tool_records = {name: ToolRecord(name=name) for name in tools}
        self.targets[(target_type, target_id)] = TargetRecord(
            target_type=target_type,
            target_id=target_id,
            tools=tool_records,
            found_in=found_in,
            source=source,
            folder=folder,
        )

    def mark_target_complete(
        self,
        target_type: str,
        target_id: str,
        rows: Mapping[str, ToolRun],
        name: str | None = None,
    ) -> None:
        """Mark a target as completed, with each tool's state from its row.

        The rows themselves are kept, with `name` (what the scan job recorded
        the target as), so a resumed scan can report a target it does not
        scan again.
        """
        target = self.targets.get((target_type, target_id))
        if target is None:
            return
        target.completed = True
        target.name = name or target_id
        target.rows = {tool: row.to_dict() for tool, row in rows.items()}
        status = {
            State.RAN: "completed",
            State.FAILED: "failed",
            State.SKIPPED: "skipped",
        }
        for tool_name, row in rows.items():
            if tool_name in target.tools:
                target.tools[tool_name].status = status[row.state]
                target.tools[tool_name].error = row.label if row.reason else ""

    def found_images(self) -> dict[str, tuple[str, str]]:
        """Each completed image a GitLab target named (#1311), by its session
        id: its reference and that target. A resumed scan reports and does not
        rescan them, and no target list names them."""
        return {
            t.target_id: (t.name or t.target_id, t.found_in)
            for t in self.targets.values()
            if t.found_in and t.completed and t.target_type == "image"
        }

    def is_target_completed(self, target_type: str, target_id: str) -> bool:
        """Check if a specific target has been completed."""
        target = self.targets.get((target_type, target_id))
        return target is not None and target.completed

    def completed_rows(
        self, target_type: str, target_id: str
    ) -> tuple[str, dict[str, ToolRun]] | None:
        """A completed target's recorded name and rows, or None for a target
        that is not completed. Every row can be read: a target with one that
        cannot is not completed (`from_dict`)."""
        target = self.targets.get((target_type, target_id))
        if target is None or not target.completed:
            return None
        rows = {tool: ToolRun.from_dict(data) for tool, data in target.rows.items()}
        return target.name or target_id, rows

    def other_encoding(self) -> list[str]:
        """The one difference there is when this session was written under another
        file-system encoding, else nothing.

        To be asked before anything is looked at by a name from here: equal names
        are then other folders, and a resumed scan wrote one repository's output
        over a completed one's (#2000).
        """
        now = _fs_encoding()
        if self.fs_encoding == now:
            return []
        stopped = self.fs_encoding or "not recorded"
        return [f"the file-system encoding ({stopped} in the stopped scan, {now} now)"]

    def differences(self, given: Iterable[TargetIdentity]) -> list[str]:
        """How the targets `given` now differ from those this session was
        started with, one text for each target; empty when a resumed scan may
        skip the completed ones (#2000).

        An image found in a GitLab target is left out: no scan is given one.
        The order is no difference of its own: where it matters, it gives a
        target another folder. No text holds a digest, and none holds more of a
        target than its type, its id and its results folder. A URL's id is its
        address.
        """
        stopped = {key: t for key, t in self.targets.items() if not t.found_in}
        now = {(t.target_type, t.target_id): t for t in given}
        found: list[str] = []
        for key, old in stopped.items():
            new = now.get(key)
            if new is None:
                # Not given now, or given and refused.
                found.append(
                    f"{' '.join(key)} (in the stopped scan, not a target of this run)"
                )
                continue
            changed = []
            if not old.source:
                changed.append("its place could not be determined in the stopped scan")
            elif new.source != old.source:
                changed.append(_OTHER_SOURCE.get(old.target_type, "another source"))
            if new.folder != old.folder:
                changed.append(
                    f"another results folder: {old.folder} in the stopped scan, "
                    f"{new.folder} now"
                )
            if changed:
                found.append(
                    f"{' '.join(key)} (the same name, but {' and '.join(changed)})"
                )
        found += [
            f"{' '.join(key)} (given now, not in the stopped scan)"
            for key in now
            if key not in stopped
        ]
        return found

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "session_id": self.session_id,
            "config_hash": self.config_hash,
            "started_at": self.started_at,
            "pid": self.pid,
            "fs_encoding": self.fs_encoding,
            # JSON keys are strings. Each record carries its type and id, which
            # is what loading keys it by, so the key is only a label.
            "targets": {
                f"{t.target_type}:{t.target_id}": t.to_dict()
                for t in self.targets.values()
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanSession:
        # Keyed by each record's own type and id, not the stored key: a file
        # written before #1406 keys by the id alone, and loads the same.
        targets = {}
        for target_data in data.get("targets", {}).values():
            record = TargetRecord.from_dict(target_data)
            targets[(record.target_type, record.target_id)] = record
        # Decided once, here, so that the counts, the question at the terminal
        # and `scan_all` agree on what a resumed scan does not scan again.
        for record in list(targets.values()):
            if record.completed and not record.rows_can_be_read():
                record.completed = False
                # Only the scan of its GitLab target finds the image again.
                gitlab = targets.get(("gitlab", record.found_in))
                if record.found_in and gitlab is not None:
                    gitlab.completed = False

        def found_again(record: TargetRecord) -> bool:
            gitlab = targets.get(("gitlab", record.found_in))
            return bool(record.found_in) and not (gitlab and gitlab.completed)

        # A GitLab target that is scanned again finds its images again. One left
        # here would count as scanned already, and the others would then get
        # other folders than the first time, each over another one's output.
        targets = {k: t for k, t in targets.items() if not found_again(t)}
        fs_encoding = data.get("fs_encoding")
        return cls(
            session_id=data["session_id"],
            config_hash=data["config_hash"],
            started_at=data.get("started_at", 0.0),
            pid=data.get("pid", 0),
            targets=targets,
            version=data.get("version", SESSION_VERSION),
            # "", which is no encoding, where the file does not say.
            fs_encoding=fs_encoding if isinstance(fs_encoding, str) else "",
        )


def compute_config_hash(config_path: Path | str) -> str:
    """Compute SHA-256 hash of config file for change detection.

    Args:
        config_path: Path to jmo.yml config file

    Returns:
        Hex digest of SHA-256 hash, or empty string if file doesn't exist
    """
    config_path = Path(config_path)
    if not config_path.exists():
        return ""
    try:
        content = config_path.read_bytes()
        return hashlib.sha256(content).hexdigest()
    except OSError:
        return ""


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    """Write JSON data atomically using tempfile + os.replace().

    os.replace() is atomic on both NTFS (same volume) and POSIX filesystems.
    We create the temp file in the same directory to ensure same-volume operation.
    It replaces the earlier file only once all of it is on the disk.

    Args:
        path: Target file path
        data: JSON-serializable data
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    # `mkstemp` takes `link/..` out of its folder as text, and then that is another
    # folder than the one made here. Windows itself takes it out so, everywhere.
    if os.name != "nt":
        path = Path(os.path.realpath(path.parent, strict=True)) / path.name
    rest = memoryview(json.dumps(data, indent=2).encode("utf-8"))

    # Create temp file in same directory for atomic replace
    fd, tmp_path = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=".scan-session-",
        suffix=".tmp",
    )
    try:
        # One `write` can take a part and report no error, as on a disk that is
        # filling up: the file then ended in the middle of a word (#2000).
        while rest:
            written = os.write(fd, rest)
            if not written:
                raise OSError(errno.EIO, "nothing more could be written", tmp_path)
            rest = rest[written:]
        os.fsync(fd)
        # Marked closed first: a `close` that fails has closed it all the same.
        closing, fd = fd, -1
        os.close(closing)
        os.replace(tmp_path, str(path))
    except Exception:
        if fd >= 0:
            os.close(fd)
        # Clean up temp file on failure
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def save_session(session: ScanSession, session_path: Path) -> bool:
    """Save session checkpoint to disk (atomic write).

    Args:
        session: Session to save
        session_path: Path to session file

    Returns:
        Whether it was written. When not, the reason is logged and the file
        that was there, if any, is as it was.
    """
    try:
        _atomic_write_json(session_path, session.to_dict())
    except Exception as e:
        logger.warning(f"Failed to save scan session checkpoint: {e}")
        return False
    return True


def load_session(session_path: Path) -> ScanSession | None:
    """Load session from disk.

    Args:
        session_path: Path to session file

    Returns:
        ScanSession if valid, None if missing/unreadable/corrupt/wrong version
    """
    try:
        if not is_there(session_path):
            return None
        data = json.loads(session_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise TypeError("it holds no JSON object")
        if data.get("version", 0) != SESSION_VERSION:
            logger.warning(
                f"Session file version mismatch: expected {SESSION_VERSION}, "
                f"got {data.get('version', 'unknown')}"
            )
            return None
        return ScanSession.from_dict(data)
    except OSError as e:
        logger.warning(f"Cannot read session file {session_path}: {e}")
        return None
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        logger.warning(f"Corrupt session file {session_path}: {e}")
        return None


def delete_session(session_path: Path) -> None:
    """Delete session file (clean exit). One that stays is said: `jmo diff` and
    `jmo report` then take the scan that did finish for an unfinished one.

    Args:
        session_path: Path to session file
    """
    try:
        session_path.unlink()
    except OSError as e:
        # `no_such_file` may be asked here: `unlink` is a question to the file
        # system and keeps `winerror`, as `lstat` does; opening a file loses it.
        if no_such_file(e):
            return
        logger.warning(
            "Could not remove %s (%s). The scan did finish, but `jmo diff` and "
            "`jmo report` treat it as unfinished until that file is gone: remove it "
            "yourself.",
            session_path,
            e.strerror or type(e).__name__,
        )


def _entries(folder: Path) -> list[os.DirEntry[str]] | None:
    """What lies in `folder`, or None when it is not there. Every other error is
    raised: `glob` and `stat_probe` answer some of them with "nothing here"."""
    if "\0" in str(folder):  # no path can hold one
        return None
    try:
        with os.scandir(folder) as listed:
            return list(listed)
    except OSError as exc:
        if no_such_file(exc):
            return None
        raise


def validate_session_results(session: ScanSession, results_dir: Path) -> bool:
    """Verify that completed target output files still exist on disk.

    If output files were deleted (e.g., results directory wiped), the session
    is invalid and should be discarded. Each completed target's own folder is
    looked at: every job writes at least `scan-timings.json` directly into it.
    An image found in a GitLab target may have no folder, when its scan raised,
    so of those it only matters that the ones there can be listed.

    Args:
        session: Session to validate
        results_dir: Base results directory

    Returns:
        True if all completed targets have output files, False otherwise

    Raises:
        OSError: The system would not say. They may well be there: a scan that
            took them for missing would write over them, and one that went on
            without them would report nothing of theirs (#2000).
    """
    done = [t for t in session.targets.values() if t.completed]
    for target in done:
        if target.found_in:
            continue
        type_dir = TARGET_FOLDERS.get(target.target_type)
        if type_dir is None or not target.folder:
            logger.info(f"No results folder known for {target.target_id}")
            return False
        folder = results_dir / type_dir / target.folder
        if not any(
            e.name.endswith(".json") and e.is_file(follow_symlinks=False)
            for e in _entries(folder) or []
        ):
            logger.info(f"No output files found in {folder}")
            return False

    named = {t.found_in for t in done if t.found_in}
    prefixes = tuple(
        f"{t.folder}__"
        for t in done
        if t.target_type == "gitlab" and t.target_id in named
    )
    if prefixes:
        for entry in _entries(results_dir / TARGET_FOLDERS["image"]) or []:
            if entry.name.startswith(prefixes):
                _entries(Path(entry.path))  # only for the error it may raise
    return True


def format_differences(differences: list[str], refused: int) -> str:
    """One text naming how a scan's targets differ from the stopped one's.

    `refused` counts what this run was given and could not use: a difference does
    not say that this is why a target is missing. Counted and not named: what it
    was, or why it was refused, can hold an address with a credential (#2000).
    """
    text = "; ".join(differences[:MAX_DIFFERENCES_NAMED])
    if len(differences) > MAX_DIFFERENCES_NAMED:
        text += f"; and {len(differences) - MAX_DIFFERENCES_NAMED} more"
    if refused:
        text += (
            f". This run also refused {refused} of the things it was given; each has "
            'its own "Not scanning" warning.'
        )
    return text


def format_session_summary(session: ScanSession) -> str:
    """Format human-readable session summary.

    Args:
        session: Session to summarize

    Returns:
        Summary string like "Previous scan (started 45min ago, 18/30 targets)"
    """
    elapsed = time.time() - session.started_at

    if elapsed < 60:
        time_str = f"{int(elapsed)}s ago"
    elif elapsed < 3600:
        time_str = f"{int(elapsed / 60)}min ago"
    elif elapsed < 86400:
        hours = elapsed / 3600
        time_str = f"{hours:.1f}h ago"
    else:
        days = elapsed / 86400
        time_str = f"{days:.1f}d ago"

    completed = session.completed_count
    total = session.total_targets

    return f"Previous scan (started {time_str}, {completed}/{total} targets)"
