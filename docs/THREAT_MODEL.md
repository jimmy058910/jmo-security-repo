# JMo Security Threat Model

This document defines the trust boundaries, security invariants, and non-goals of JMo Security's Python orchestration, reporting, MCP, and container wrapper code. For CVE disclosure and bundled-scanner vulnerability context, see [SECURITY.md](../SECURITY.md).

## Trust Boundaries

### 1. Untrusted Scan Inputs

Target repositories, source files, symlinks, archives, container images, SARIF/JSON/YAML scanner outputs, repo-local configs, and `--url` targets are untrusted. A malicious target must not achieve code execution, file write outside the results directory, or a falsified clean verdict.

### 2. Subprocess Invocation (CWE-78)

- Every scanner, git, and system subprocess uses an explicit argument list with `shell=False` and a bounded `timeout=` ([python-safety.rules.md](../.claude/rules/python-safety.rules.md)); `shell=True` is prohibited.
- On Windows, `CreateProcess` passes `.bat`/`.cmd` launchers through `cmd.exe`, which re-parses `& | ^ < > %` and rejects UNC working directories. JMo neutralizes metacharacters (`checkov_skip_path_pattern`), bypasses batch wrappers where feasible (`zap_java`), and refuses unsafe batch invocations via `batch_argv_refusal` (`scripts/cli/scan_utils.py`), guarded across all descriptors by `tests/unit/test_batch_launcher_argv.py`.

### 3. Path, Symlink, and Archive Sanitization (CWE-22)

- User-controlled path segments and output directories pass through `_sanitize_path_component()` and `_validate_output_path()` (`scripts/cli/path_sanitizers.py`).
- Tool names, versions, paths, and URLs are allowlist-validated in `scripts/core/validation.py` before URL interpolation or filesystem use.
- Archive extraction uses `safe_tar_extract()` and `safe_zip_extract()` (`scripts/core/archive_security.py`) to reject `../` traversal, absolute paths, and escaping symlinks.

### 4. Docker Container UID and Volume Isolation

- The Docker image runs as non-root `USER jmo` (UID 1000). Per-target raw output directories (`results/individual-*/`) use mode `0o700` because raw scanner outputs can contain secrets prior to redaction.
- Host bind-mount UID mismatches (e.g. UID 1001 vs 1000) can raise `EACCES`. Because Python 3.14 turns `PermissionError` in `Path.exists()`/`is_dir()` into `False`, code where unreadable must not read as missing uses `scripts/core/stat_probe.py`.
- Local container scans should combine `--read-only --tmpfs /tmp` and `--network=none` ([SECURITY.md](../SECURITY.md)).

### 5. Fail-Closed Exit Codes (`0` / `1` / `2`)

Every `jmo` command uses the three-code contract ([CLI_REFERENCE.md](CLI_REFERENCE.md#exit-codes)):
- `0` — command ran and passed (clean scan, passing policy, GO validation).
- `1` — command ran and reported findings, policy failure, or a runtime error.
- `2` — usage error or unable to reach a verdict (unknown tool/policy, no usable target, or missing OPA / unreadable policy under `--fail-on-policy-violation`).

A security gate that could not evaluate must never exit `0`.

### 6. MCP Server Boundary

The stdio MCP server does not authenticate callers (`JMO_MCP_API_KEYS` is not enforced; see [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)). Treat it like a local shell. Impact is bounded mechanically: `query_findings_db` enforces SQLite `mode=ro` plus read-only SQL validation, `apply_fix` is preview-only, and `mark_resolved` writes only expiring entries (max 365 days) to tracked `jmo.suppress.yml`.

## High-Severity Assets and Invariants

- **Centralized compliance enrichment:** Performed once in `scripts/core/normalize_and_report.py`; adapters return raw findings only and never enrich.
- **Secret redaction:** Normalized reports and history omit raw secret text. `scripts/core/secret_output_redaction.py` replaces raw secrets in `individual-*` scanner outputs with per-pass keyed stand-ins and strips Trivy image/cluster secret metadata.
- **Windows encoding and line endings:** Console output relies on `harden_console_streams()` (`scripts/core/unicode_utils.py`, never codec-name denylists). File rewrites preserve bytes (`write_bytes()` / `newline=""`). Native Windows CI (`windows-native-shard`) omits `PYTHONUTF8=1` so locale-codec bugs cannot hide behind UTF-8 mode.
- **Supply-chain pins:** `versions.yaml` is the single source of truth for scanner versions (`update_versions.py --sync`); Docker release downloads verify pinned SHA-256 digests through `scripts/dev/fetch_image_download.sh` and `scripts/dev/image_downloads.sha256`.

## Out of Scope / Non-Goals

- **Upstream scanner and base-image CVEs:** Tracked and upgraded via [SECURITY.md](../SECURITY.md) and `versions.yaml`, not patched in JMo's Python orchestration layer.
- **Implausible synthetic fuzz inputs:** Pathological inputs outside realistic scanned repositories.
- **Local host privilege isolation / multi-tenant MCP:** Protecting against a local user who already holds shell access, or authenticating remote callers on stdio MCP.
