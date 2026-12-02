"""The gate's own inputs, all read before anything of the candidate runs.

The candidate's code runs as the gate's user, first in the wheel's build and
then as `jmo`. A file read after that may be one it rewrote. Measured with the
first version, which read exceptions.toml when J05 ran: a `setup.py` that added
to it turned a false alarm into a pass.

So all of them are loaded here, once, when the journeys' process starts. Do not
read them from a fixture or a cached function: those run when a row first asks,
which is after J01 has built the wheel.
"""

from __future__ import annotations

import hashlib
import json
import tomllib
from dataclasses import dataclass
from typing import Any

from . import ACCEPTANCE, GateFault
from .scorecard import Row, load_rows

EXCEPTION_KEYS = {"project", "rule", "file", "line", "reason"}
GUIDE_KEYS = {"commands", "summaries", "red", "issues"}
PIN_KEYS = {"commit", "url", "files"}
# OASIS's own schema, unchanged:
# https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
SARIF_SCHEMA = "schemas/sarif-2.1.0.json"
SARIF_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
# docs/schemas/common_finding.v1.json, as reviewed. J10 uses the candidate's copy
# only when it has this hash, so the candidate cannot choose its own schema. When
# the schema changes, review the change and then update this.
FINDING_SCHEMA_SHA256 = (
    "a05467e1bb37a93dc625b963e56f252b1a8b24044f06e0e1c6fff9687fedc46e"
)


@dataclass(frozen=True)
class Inputs:
    rows: list[Row]
    exceptions: list[dict[str, Any]]
    pins: dict[str, dict[str, Any]]
    sarif_schema: dict[str, Any]
    guides: dict[str, dict[str, Any]]  # guides.toml: the user guides as dev had them


def load() -> Inputs:
    try:
        text = (ACCEPTANCE / "exceptions.toml").read_text(encoding="utf-8")
        exceptions = tomllib.loads(text)["exception"]
        pins = json.loads((ACCEPTANCE / "answer_keys.json").read_text(encoding="utf-8"))
        sarif = (ACCEPTANCE / SARIF_SCHEMA).read_bytes()
        text = (ACCEPTANCE / "guides.toml").read_text(encoding="utf-8")
        guides = tomllib.loads(text).get("guide", {})
        sarif_schema = json.loads(sarif)
        usable = (
            all(set(e) == EXCEPTION_KEYS for e in exceptions)
            and all(set(pins[name]) >= PIN_KEYS for name in ("vibeproof", "zizmor"))
            # An empty pin would let the J16 rows' reach check pass vacuously.
            and bool(guides)
            and all(set(pin) == GUIDE_KEYS for pin in guides.values())
        )
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as exc:
        raise GateFault(f"one of the gate's inputs cannot be read: {exc!r}") from exc
    if not usable:
        raise GateFault(
            "exceptions.toml, answer_keys.json or guides.toml lacks a required key"
        )
    if hashlib.sha256(sarif).hexdigest() != SARIF_SHA256:
        raise GateFault(f"{SARIF_SCHEMA} is not the schema OASIS published")
    return Inputs(load_rows(), exceptions, pins, sarif_schema, guides)
