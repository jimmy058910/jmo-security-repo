"""The upstream answer keys, pinned by commit and by each file's sha256.

The pins are the gate's own (answer_keys.json). Read from the candidate, they
would let the code under test choose what it is graded against.

The files are never committed: they hold planted secrets and deliberately
vulnerable projects. They are kept where scripts/dev/fetch_answer_keys.py keeps
them, in the same layout, so one download serves both. Every file is checked on
every run, and a journey only ever works on a copy.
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
from pathlib import Path
from typing import Any

from . import ACCEPTANCE, GateFault
from .record import Blocked


def pins(name: str) -> dict[str, Any]:
    try:
        text = (ACCEPTANCE / "answer_keys.json").read_text(encoding="utf-8")
        return json.loads(text)[name]
    except (OSError, ValueError, LookupError) as exc:
        raise GateFault(f"answer_keys.json has no usable {name!r}: {exc}") from exc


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


def ensure(name: str, root: Path) -> Path:
    """The folder of a key whose every file matches its pin, fetching what is
    missing. Raises `Blocked` when it cannot be completed."""
    key = pins(name)
    folder = root / name / key["commit"]
    # After one file fails the rest are not fetched. With no network, waiting
    # for each of 105 files would outlast any caller's patience.
    failed = threading.Event()

    def fetch(item: tuple[str, str]) -> str | None:
        path, expected = item
        if failed.is_set():
            return None
        url = key["url"].format(commit=key["commit"], path=path)
        problem = _fetch(folder / path, url, expected)
        if problem:
            failed.set()
        return problem

    with ThreadPoolExecutor(max_workers=8) as pool:
        problems = {p for p in pool.map(fetch, key["files"].items()) if p}
    if problems:
        why = " and ".join(sorted(problems))
        raise Blocked(
            "answer-key",
            f"the {name} answer key is not complete: at least one file is {why}",
            detail={"key": name, "problems": sorted(problems)},
        )
    return folder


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


def vibeproof_project(key: Path, name: str, target: Path) -> Path:
    """Copy one of Vibeproof's projects to `target`, as its own runner does."""
    template, built = _TEMPLATES[name]
    source = key / "test" / "fixtures" / name
    # Only the pinned files: anything else in the cache was never checked.
    prefix = f"test/fixtures/{name}/"
    for path in pins("vibeproof")["files"]:
        if path.startswith(prefix):
            rel = path.removeprefix(prefix)
            (target / rel).parent.mkdir(parents=True, exist_ok=True)
            (target / rel).write_bytes((source / rel).read_bytes())
    body = (target / template).read_bytes()
    for token, value in _values().items():
        body = body.replace(token.encode(), value.encode())
    left = sorted(set(re.findall(rb"__[A-Z_]+__", body)))
    if left:  # names only: `body` holds the values
        raise GateFault(f"{template}: no value for {[t.decode() for t in left]}")
    (target / built).write_bytes(body)
    return target
