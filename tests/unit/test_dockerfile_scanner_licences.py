"""The Docker image carries each downloaded scanner's licence files (#1830).

The builder stage downloads every scanner but ZAP as a release binary or
archive and the runtime stage copies only the binary, so the licence the
binary came under, which its own archive often holds, was left behind. Now each
download step puts that tool's licence files in `/licenses/<tool>/`, and the
runtime stage copies the folder to `/usr/share/doc/jmo-security/scanners/`.
ZAP's archive is copied whole, `license/` included.

The set of tools is read from the runtime stage's `COPY --from=builder
/usr/local/bin/<tool>` lines, the binaries the image actually ships, so a
scanner added there without its licence fails here. A missing file fails the
image build itself: each step extracts a named archive member or fetches with
`curl -f`. Building the image is what proves the files arrive; this test is the
check a contributor's machine can run without Docker.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

#: The licences that ask for the source to be offered with a binary: AGPL-3.0
#: (trufflehog), GPL-3.0 (hadolint, shellcheck) and LGPL-2.1 (opengrep).
COPYLEFT = {"trufflehog", "hadolint", "shellcheck", "opengrep"}


def _stages() -> tuple[str, str]:
    text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    builder, sep, runtime = text.partition("\nFROM ubuntu:24.04 AS runtime\n")
    assert sep, "the Dockerfile's runtime stage was not found"
    return builder, runtime


def _shipped_binaries(runtime: str) -> list[str]:
    return re.findall(
        r"^COPY --from=builder /usr/local/bin/([\w.-]+) /usr/local/bin/\1$",
        runtime,
        re.MULTILINE,
    )


def test_every_shipped_binary_has_its_licence_collected() -> None:
    builder, runtime = _stages()
    tools = _shipped_binaries(runtime)
    # The reading found the binaries, so an empty list cannot pass.
    assert len(tools) >= 12 and {"trufflehog", "opengrep", "osv-scanner"} <= set(
        tools
    ), tools
    missing = [
        t for t in tools if not re.search(rf"/licenses/{re.escape(t)}\b", builder)
    ]
    assert not missing, f"the builder stage keeps no licence file for {missing}"


def test_each_copyleft_tool_names_its_source() -> None:
    builder, _ = _stages()
    missing = [
        t for t in sorted(COPYLEFT) if f"> /licenses/{t}/SOURCE.txt" not in builder
    ]
    assert not missing, f"no SOURCE.txt is written for {missing}"


def test_the_runtime_stage_copies_the_licences() -> None:
    _, runtime = _stages()
    assert (
        "COPY --from=builder /licenses /usr/share/doc/jmo-security/scanners\n"
        in runtime
    )
    assert "COPY --from=builder /opt/zaproxy /opt/zaproxy\n" in runtime, (
        "ZAP's licences arrive with its whole directory; copying less would drop them"
    )
