---
name: verify
description: Adversarial CLI verification of jmo against real fixtures, fail-closed exit codes, and Windows encoding hazards.
---

# Verify (`jmo` Adversarial CLI Check)

Run the real `jmo` binary from `.venv/bin/jmo` (or a freshly built wheel via `make dist-verify`) with `CI=true` and `</dev/null` against `samples/fixtures/infra-demo`. Do not rely on mocked unit tests alone — actively try to break changed behavior:

1. **Bad or missing arguments:** run `jmo scan` (no target) and unknown flags; confirm exit `2` with no partial output directory written.
2. **Unknown tool with `--dry-run`:** run `jmo tools install nonexistent_tool --dry-run` and `jmo scan --repo samples/fixtures/infra-demo --tools nonexistent_tool --no-store-history`; both must exit `2`.
3. **Missing tool / missing OPA (fail closed):** run with `PATH=/usr/bin:/bin` and an empty temp `HOME`:
   - `jmo scan --repo samples/fixtures/infra-demo --tools trivy --no-install --no-store-history --results-dir <tmp>` must exit non-zero and log the missing tool (never silent `0`).
   - `jmo report <tmp> --policy owasp-top-10 --fail-on-policy-violation` with OPA absent must exit `2` (never silent `0`).
4. **History isolation & repeated runs:** verify `--no-store-history` neither creates nor mutates `.jmo/history.db`, then re-run against the same `--results-dir` to catch stale-artifact or SQLite lock bugs.
5. **Windows encoding hazards:** unset `PYTHONUTF8` and exercise changed CLI output with `PYTHONIOENCODING=cp1252` and `cp437` (or run `make platform-check`) to catch codec crashes CI's `PYTHONUTF8=1` masks.
6. **Report exact evidence:** include exact commands, exit codes, and observed stdout/stderr — never summarize from memory.
