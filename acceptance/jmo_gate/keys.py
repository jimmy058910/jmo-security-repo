"""The upstream answer keys, pinned by commit and by each file's sha256.

The pins are the gate's own (answer_keys.json). Read from the candidate, they
would let the code under test choose what it is graded against.

The files are never committed: they hold planted secrets and deliberately
vulnerable projects. They are kept where scripts/dev/fetch_answer_keys.py keeps
them, in the same layout, so one download serves both. Candidate code could
rewrite that cache, so a check made when a file is fetched says nothing about
its bytes when they are used. `Key.read` hashes the very bytes it returns.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import GateFault
from .record import Blocked


@dataclass(frozen=True)
class Key:
    name: str
    folder: Path
    files: dict[str, str]  # each file's pinned sha256

    def read(self, path: str) -> bytes:
        """One file's bytes, checked against its pin as they are used. Every
        file was right when the key was completed, so one that is not right now
        was changed during this run. Then no result of the run can be trusted,
        and that is a gate fault (exit 2)."""
        try:
            data = (self.folder / path).read_bytes()
        except OSError as exc:
            kind = type(exc).__name__
            raise GateFault(
                f"{self.name}'s {path} went missing during this run ({kind})"
            ) from exc
        if hashlib.sha256(data).hexdigest() != self.files[path]:
            raise GateFault(f"{self.name}'s {path} was changed during this run")
        return data


def cache_root() -> Path:
    named = os.environ.get("JMO_ANSWER_KEYS_DIR")
    return Path(named) if named else Path.home() / ".cache" / "jmo-answer-keys"


def _matches(path: Path, expected: str) -> bool:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest() == expected
    except OSError:
        return False


def _download(url: str) -> bytes | None:
    for attempt in range(3):
        if attempt:
            time.sleep(2 * attempt)
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                return response.read()
        except (urllib.error.URLError, http.client.HTTPException, OSError):
            continue
    return None


def _fetch(target: Path, url: str, expected: str) -> str | None:
    """Put one file in place once its bytes match. Returns the problem, if any."""
    if _matches(target, expected):
        return None
    data = _download(url)
    if data is None:
        return "unavailable"
    if hashlib.sha256(data).hexdigest() != expected:
        return "mismatch"
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as partial:
            partial.write(data)
        os.replace(partial.name, target)
    except OSError:
        return "unwritable"
    return None


def ensure(name: str, pin: dict[str, Any], root: Path) -> Key:
    """A key whose every file matches its pin, after fetching what is missing.
    Raises `Blocked` when it cannot be completed."""
    folder = root / name / pin["commit"]
    # After one file fails the rest are not fetched. With no network, waiting
    # for each of 105 files would outlast any caller's patience.
    failed = threading.Event()

    def fetch(item: tuple[str, str]) -> str | None:
        path, expected = item
        if failed.is_set():
            return None
        url = pin["url"].format(commit=pin["commit"], path=path)
        problem = _fetch(folder / path, url, expected)
        if problem:
            failed.set()
        return problem

    with ThreadPoolExecutor(max_workers=8) as pool:
        problems = {p for p in pool.map(fetch, pin["files"].items()) if p}
    if problems:
        why = " and ".join(sorted(problems))
        raise Blocked(
            "answer-key",
            f"the {name} answer key is not complete: at least one file is {why}",
            detail={"key": name, "problems": sorted(problems)},
        )
    return Key(name, folder, pin["files"])


# --- Vibeproof's two projects -------------------------------------------------
#
# Upstream stores no credential. Its own test runner builds `.env` and
# `.env.example` from templates when it runs, and so does this. The values are
# put together here, so nothing shaped like a key is in this file.

_TEMPLATES = {
    "vulnerable": ("env.fixture", ".env"),
    "clean": ("env.example.fixture", ".env.example"),
}


def _jwt(role: str) -> str:
    def part(value: dict[str, str]) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    claims = {"role": role, "iss": "supabase", "ref": "abcdefgh"}
    signed = "fixture" + "signature" + str(len(role))
    return ".".join([part({"alg": "HS256", "typ": "JWT"}), part(claims), signed])


def _values() -> dict[str, str]:
    return {
        "__ANON_JWT__": _jwt("anon"),
        "__SERVICE_JWT__": _jwt("service_role"),
        "__STRIPE_LIVE__": "_".join(
            ["sk", "live", "51QaBcDeFgHiJkL" + "mNoPqRsTuVwXyZ0987"]
        ),
        "__DB_PASSWORD__": "fixture" + "Only" + "Passw0rd",
    }


def vibeproof_project(key: Key, name: str, target: Path) -> Path:
    """Copy one of Vibeproof's projects to `target`, as its own runner does."""
    template, built = _TEMPLATES[name]
    # Only the pinned files: anything else in the cache was never checked.
    prefix = f"test/fixtures/{name}/"
    for path in key.files:
        if path.startswith(prefix):
            copy = target / path.removeprefix(prefix)
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(key.read(path))
    body = key.read(prefix + template)
    for token, value in _values().items():
        body = body.replace(token.encode(), value.encode())
    left = sorted(set(re.findall(rb"__[A-Z_]+__", body)))
    if left:  # names only: `body` holds the values
        raise GateFault(f"{template}: no value for {[t.decode() for t in left]}")
    (target / built).write_bytes(body)
    return target
