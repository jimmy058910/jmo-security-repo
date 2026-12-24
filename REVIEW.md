# Code Review Guide

Focused PR review checklist for JMo Security. See [CLAUDE.md](CLAUDE.md) for contributor
guardrails. Judge what the change adds or makes worse. Behaviour recorded in
[docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) is already known, so it is not a new finding.

## Important Findings (Block Merge)

- **Subprocess injection (CWE-78):** any `shell=True`, shell-interpolated command string,
  a new `subprocess.run()` without `timeout=`, or unguarded `& | ^ < > %` / UNC `cwd` reaching
  a Windows `.bat`/`.cmd` shim ([python-safety.rules.md](.claude/rules/python-safety.rules.md),
  [windows-encoding.rules.md](.claude/rules/windows-encoding.rules.md)).
- **Path or symlink traversal (CWE-22):** untrusted paths or archive extraction bypassing
  `_sanitize_path_component()`, `_validate_output_path()` (`scripts/cli/path_sanitizers.py`),
  `scripts/core/validation.py`, or `safe_tar_extract()`/`safe_zip_extract()`
  (`scripts/core/archive_security.py`).
- **Compliance enrichment outside `normalize_and_report.py`:** adapters emit raw
  `CommonFinding` records and never enrich directly.
- **Wrong exit codes (`0` / `1` / `2`):** silent `0` (or `1` where `2` is required) when
  OPA is missing under `--fail-on-policy-violation`, a tool or policy name is unknown, or
  no usable target/tool ran ([CLI_REFERENCE.md](docs/CLI_REFERENCE.md#exit-codes)).
- **Windows encoding and EOL flips:** `Path.write_text()` converting LF files to CRLF,
  `read_text()` flattening CRLF on rewrites (require `write_bytes()` / `newline=""`),
  codec-name denylists instead of `harden_console_streams()`, or tests that pass only under
  `PYTHONUTF8=1`.
- **Bypassed version or download pins:** hand-edited tool versions in `Dockerfile*` or
  workflows bypassing `versions.yaml` (`update_versions.py --sync`), a release program
  downloaded in `Dockerfile` without `scripts/dev/fetch_image_download.sh` (which checks its
  SHA-256), or any other download there without `curl -fsSL` and retries
  ([docker.rules.md](.claude/rules/docker.rules.md)).
- **Weakened tests or acceptance checks:** lowered coverage or Windows collection floors,
  broadened skips, deleted assertions, or weakened checks in `acceptance/**`,
  `scripts/dev/require_passed.py`, or `scripts/dev/check_skip_set.py`.
- **Secret leaks:** unredacted credentials in normalized reports, history DB, logs, or
  `individual-*` scanner outputs.

## Review Rules

1. **Diff failing-test ID *sets*, never counts:** a fix can repair N tests while breaking
   N others with identical totals.
2. **Read `windows-2022` and Windows native shard logs, not just green ticks:** sum skip
   counts across `Windows native console encoding shard` jobs, and on `dev`/`main` pushes
   inspect `Test windows-2022 Shard 1/1` logs and annotations (`continue-on-error: true`
   shows green over exit-code-1 failures).
3. **Verify doc and EOL guards:** confirm `python3 scripts/dev/check_doc_links.py`,
   `python3 scripts/dev/check_eol_flips.py`, and zero AI-attribution trailers.
4. **Skip lockfiles and generated files:** skip line-by-line review of `uv.lock`,
   `scripts/dashboard/dist/`, `scripts/jmo_rules/`, and `.test_durations` unless the PR
   specifically modifies generation or packaging.
5. **Style nit cap:** at most **5 style nits** per review; never block on style when
   `ruff check` and `ruff format --check` pass.
