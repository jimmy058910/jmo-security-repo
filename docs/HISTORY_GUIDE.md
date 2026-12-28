# Historical Storage Guide

**Track security scans over time for trend analysis, regression detection, and compliance reporting.**

## Table of Contents

- [Overview](#overview)
- [Quick Start](#quick-start)
- [Security & Privacy Features](#security--privacy-features)
- [CLI Commands](#cli-commands)
- [Database Schema](#database-schema)
- [Workflow Examples](#workflow-examples)
- [CI/CD Integration](#cicd-integration)
- [Best Practices](#best-practices)
- [Performance Benchmarks](#performance-benchmarks)
- [Troubleshooting](#troubleshooting)
- [Advanced History Queries](#advanced-history-queries)
- [Future Enhancements](#future-enhancements)

---

## Overview

The Historical Storage feature stores scan results in a local SQLite database, enabling:

- **Trend Analysis**: Track finding counts over time (critical/high/medium/low)
- **Regression Detection**: Compare current scan with previous runs
- **Compliance Reporting**: Prove security posture improvements over time
- **Dashboard Data Layer**: Future support for time-series visualizations
- **Multi-Branch Tracking**: Compare security across dev/staging/prod branches

**Key Features:**

- **SQLite Database**: Zero-configuration, file-based storage (`.jmo/history.db`)
- **Finding History**: Stores each finding's id, severity, tool, rule, location, title, message, remediation, compliance mappings, CVSS score, risk ratings and the scanner's raw record
- **Automatic Aggregation**: Severity counts updated via database triggers
- **Git Integration**: Tracks commit hash, branch, tag, dirty status
- **CI/CD Metadata**: Captures the CI provider and the build ID
- **Multi-Target Support**: Works across all 6 target types (repos, images, IaC, URLs, GitLab, K8s)

---

## Quick Start

**A scan stores itself:**

```bash
# Stores the scan in .jmo/history.db when at least one tool ran
jmo scan --repo ./myapp

# Custom database location
jmo scan --repo ./myapp --history-db ./scans.db
```

**Manual storage after scanning:**

```bash
# Run scan first
jmo scan --repo ./myapp --results-dir ./results

# Store results by hand: for results that a scan did not store (a run with
# --no-store-history, or results from elsewhere). A plain scan already stores its
# own run, so storing ./results again in the same database adds a second copy
# under a new id
jmo history store --results-dir ./results

# Or store them in a database of your choice
jmo history store --results-dir ./results --history-db ./scans.db
```

---

## Security & Privacy Features

The historical storage system includes comprehensive security and privacy controls designed with a **privacy-first, defense-in-depth approach**.

### Privacy-First Defaults

**By default, JMo does NOT collect hostname or username metadata.** This ensures your personal information stays private without requiring any configuration.

**Default Behavior:**

- **CI metadata collected** (ci_provider, ci_build_id) - Non-PII, useful for tracking builds
- **Hostname NOT collected** - Your machine name stays private
- **Username NOT collected** - Your OS username stays private

**Opt-In to Metadata Collection:**

If you want to track which machine ran scans (useful for multi-developer teams or debugging), use the `--collect-metadata` flag:

```bash
# Opt-in to hostname/username collection
jmo scan --repo ./myapp --collect-metadata
```

**When to use `--collect-metadata`:**

- Team environments where you want to track which developer's machine ran the scan
- Debugging scan environment differences (production vs staging builders)
- Compliance requirements to log scan operator identity

**When to skip `--collect-metadata` (default):**

- Personal projects where privacy matters
- Shared CI/CD runners where hostname/username is meaningless
- Any scenario where you don't want PII in the database

**CI Metadata (Always Collected):**

CI metadata is always collected because it's non-PII and critical for tracking build context:

- `ci_provider`: Detected CI system: `github`, `gitlab` or `jenkins`, when `GITHUB_ACTIONS`, `GITLAB_CI` or `JENKINS_URL` is set to a non-empty value; `NULL` when none is
- `ci_build_id`: The GitHub run id (`GITHUB_RUN_ID`), the GitLab pipeline id (`CI_PIPELINE_ID`) or the Jenkins build number (`BUILD_NUMBER`); `NULL` when no CI is detected

### Secret Redaction

**Automatic secret redaction** prevents sensitive data from being stored in the history database.

**How it works:**

- The secret scanners' raw records are stored with the secret redacted: `Raw` and `RawV2` for trufflehog, `snippet` for gitleaks
- Opengrep's findings are stored without the code they matched (below)
- The other scanners (trivy and checkov, for example) keep their full raw data
- Redaction is **automatic and always enabled**

**Opengrep findings:** any rule can match a line that also holds a secret, so history keeps none of the matched code, whatever the rule:

- **Kept:** the rule, message, severity, file, line and the rule's metadata.
- **Not stored in `raw_finding`:** `lines`, `metavars`, `dataflow_trace`, `fix` and every other `extra` field not known to be free of code.
- **Not stored in `remediation`:** a rule's suggested fix, which is the matched code rewritten, and the steps that apply it. This includes a fix merged into another tool's finding. The reports still show it.
- **The message can still quote code.** Some rules put part of the match in their message, which is stored as it is, in the `message` column and in `raw_finding` ([Known limitations](KNOWN_LIMITATIONS.md#an-opengrep-message-in-historydb-can-quote-the-code-it-matched)).
- **Older databases keep what they have.** Findings stored before this change still hold the code. To be sure it is gone, delete `history.db`, and `history.db-wal` and `history.db-shm` if they are there.

**Example:**

```bash
# The scanner's own record (trufflehog). JMo's adapter already leaves Raw and RawV2
# out of findings.json; the history redacts them again if they are there
{
  "DetectorName": "AWS",
  "Raw": "AKIAIOSFODNN7EXAMPLE",
  "RawV2": "arn:aws:iam::123456789012:user/example"
}

# In history.db (raw_finding column)
{
  "DetectorName": "AWS",
  "Raw": "[REDACTED]",
  "RawV2": "[REDACTED]"
}
```

**Disable raw finding storage entirely:**

If you want maximum privacy and don't need raw finding data in the history database, use `--no-store-raw-findings`:

```bash
# Don't store ANY raw finding data in history database
jmo scan --repo ./myapp --no-store-raw-findings
```

**When to use `--no-store-raw-findings`:**

- Compliance requirements prohibit storing any potential secret data
- Database size is a concern (less is stored per finding)
- You only need aggregate statistics (severity counts, trends)

**Database Schema Impact:**

- The `findings.raw_finding` column is **nullable**
- Redacted secrets show `"[REDACTED]"` placeholder
- `--no-store-raw-findings` stores `NULL` in the `raw_finding` column. The other columns, the message included, are stored as usual

### Finding Data Encryption

**Encrypt raw finding data** using Fernet symmetric encryption for defense-in-depth security.

**Setup:**

```bash
# 1. Generate encryption key (32-byte base64-encoded)
export JMO_ENCRYPTION_KEY=$(python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")

# 2. Run scan with encryption enabled
jmo scan --repo ./myapp --encrypt-findings

# 3. To keep a key, see "Generating encryption keys" below
```

**Key Requirements:**

- **Environment variable:** `JMO_ENCRYPTION_KEY` must be set to a non-empty value
- **The `cryptography` package:** it must be importable in the Python environment that `jmo` runs in. A plain install of `jmo-security` does not include it, so install the `cryptography` package into that same environment. Without it, `--encrypt-findings` is always refused, with or without a key, and the refusal names the package
- **Key format:** any non-empty string. The program checks neither its length nor its format, so use a generated random key
- **Key derivation:** the Fernet key is derived from the SHA-256 hash of the value, so a value of any length gives a key of the right length

**Error if key missing:**

When `JMO_ENCRYPTION_KEY` is not set, a `jmo scan` with `--encrypt-findings` stops before it scans anything and exits 2. Its log line (JSON) says "--encrypt-findings cannot encrypt the findings: JMO_ENCRYPTION_KEY is not set. Nothing was scanned." Without the `cryptography` package, the message names the package too.

```bash
jmo scan --repo ./myapp --encrypt-findings
```

**What gets encrypted:**

- Only the `raw_finding` column in the `findings` table
- Metadata (severity, rule_id, file paths, timestamps) and the message and remediation columns remain **unencrypted** for querying
- Encryption uses **Fernet symmetric encryption** (AES-128-CBC with HMAC authentication)

**No decryption on retrieval:**

Even with `JMO_ENCRYPTION_KEY` set, wherever `jmo history export`, `jmo history show` or `jmo history query` puts a `raw_finding` in its output, it is still encrypted, as it was stored. The other columns, such as a finding's severity, rule, file path, message and remediation and a scan's time, are not encrypted, so these commands show them as they do without `--encrypt-findings`. No `jmo` command in this release decrypts a stored finding.

**When to use `--encrypt-findings`:**

- Shared databases (multi-user access, need to protect raw findings)
- Compliance requirements for encryption at rest
- Defense-in-depth strategy (redaction + encryption + file permissions)

**When to skip `--encrypt-findings`:**

- You want to read `raw_finding` back through `jmo`: no `jmo` command decrypts it
- Single-user local databases (file permissions sufficient)
- Performance-critical environments (encryption adds ~10-20ms overhead)
- Key management complexity outweighs benefits

### File Permissions Hardening

**Automatic file permissions** ensure only the database owner can read/write the history database.

**Default Behavior (Unix/Linux/macOS):**

```bash
# After first stored scan
ls -la .jmo/history.db
# -rw------- 1 user user 2.4M Nov 04 14:30 .jmo/history.db
#  ^^^ Owner-only read/write (0o600)
```

**File Permissions:**

- **Unix/Linux/macOS:** `0o600` (owner read/write, no group/other access)
- **Windows:** JMo sets no permissions; the file keeps those that Windows gives it
- **Enforcement:** On Unix/Linux/macOS, applied whenever a command opens the database for writing (a stored scan, `prune`, `optimize`, `verify`, `migrate`), not when a command such as `list` or `export` only reads it

**Security Benefits:**

- Prevents other users on shared systems from reading scan results
- Protects against accidental disclosure if database copied
- Complements encryption (defense-in-depth)

**Override (NOT recommended):**

File permissions are enforced automatically and cannot be disabled. If you need to share the database, use proper access controls:

To share results, share a copy of an export, not the database: a JSON export holds each finding's `raw_finding`, the scanner's own record, which can include a secret, so read the export and take out what must not leave before you share it; the example below assumes a folder that only you can read.

```bash
# Export one scan, named by its full id: share a copy you have read, not the database
jmo history export --scan-id 5f0c2a9e-3b71-4d8a-9c2e-7a1b6d4e8f03 > export.json
```

### Defense-in-Depth Strategy

**Combine the security layers; this example stores no raw findings, so it encrypts nothing but still requires `JMO_ENCRYPTION_KEY`:**

```bash
# 1. Generate encryption key
export JMO_ENCRYPTION_KEY=$(python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")

# 2. Run scan with all security flags
# --encrypt-findings           Layer 1: Encrypt raw findings where they are stored (with Layer 2 none are, but the key is still required)
# --no-store-raw-findings      Layer 2: Don't store raw data at all
# --collect-metadata omitted   Layer 3: No PII collection (default)
jmo scan --repo ./myapp \
  --encrypt-findings \
  --no-store-raw-findings

# 3. Verify database permissions
ls -la .jmo/history.db
# -rw------- 1 user user ...    # Layer 4: File permissions
```

**Security Layers:**

1. **Privacy-first defaults:** No PII collection (hostname/username)
2. **Secret redaction:** Automatic for secret scanners
3. **Encryption:** Fernet symmetric encryption for raw findings, where they are stored; this example stores none, so it encrypts nothing but still requires `JMO_ENCRYPTION_KEY`
4. **File permissions:** Owner-only access (0o600 on Unix)

**Recommended Configurations by Use Case:**

| Use Case | `--collect-metadata` | `--encrypt-findings` | `--no-store-raw-findings` | Rationale |
|----------|---------------------|---------------------|--------------------------|-----------|
| **Personal projects** | No | No | Yes | Maximum privacy, minimal overhead |
| **Team development** | Yes | No | No | Track developers, file permissions sufficient |
| **Shared CI/CD runners** | No | Yes | No | Encrypt sensitive data, no PII |
| **Compliance audits** | Yes | Yes | Yes | Full auditability, no raw findings stored |
| **Enterprise (multi-tenant)** | Yes | Yes | No | Encryption + PII for full context |

### Environment Variables Reference

| Variable | Purpose | Default | Required For |
|----------|---------|---------|--------------|
| `JMO_ENCRYPTION_KEY` | Encryption key: any non-empty value, from which the Fernet key is derived with SHA-256 | Not set | `--encrypt-findings` |
| `JMO_HISTORY_DB` | Path of the history database that the MCP server's `query_findings_db` tool reads. The `jmo history` and `jmo trends` commands do not read it: they take `--history-db` | Not set | Nothing (optional) |

**Generating encryption keys:**

The program accepts any non-empty value and checks neither its length nor its format, so use a generated random key, such as the 32 random bytes below. Keep the key you use in a password manager or in your CI system's secret store, and set the variable from there, as the `read` line does: not on a command line, which the shell history keeps, and not in a shell start file such as `~/.bashrc`.

```bash
# A random key for this shell
export JMO_ENCRYPTION_KEY="$(openssl rand -base64 32)"

# A key you keep in a password manager: paste it and press Enter
IFS= read -rs JMO_ENCRYPTION_KEY && export JMO_ENCRYPTION_KEY
```

### CLI Integration Summary

**The security flags are options of `jmo scan`.** `jmo history store` has none of them, so a scan stored by hand with `jmo history store` keeps its raw findings unencrypted.

```bash
# jmo scan (integrated)
jmo scan --repo ./myapp \
  --collect-metadata \
  --encrypt-findings \
  --no-store-raw-findings
```

**Flag Compatibility:**

- `--encrypt-findings` + `--no-store-raw-findings`: Compatible (no raw finding is stored, so nothing is encrypted, but the key is still required)
- `--collect-metadata` + `--encrypt-findings`: Compatible (metadata unencrypted, findings encrypted)
- All three flags together: Compatible (as in the first line, nothing is encrypted, but the key is still required)

---

## CLI Commands

### `jmo history store`

**Store scan results in history database.**

```bash
jmo history store --results-dir RESULTS_DIR [OPTIONS]
```

**Options:**

- `--results-dir DIR` - Results directory containing `summaries/findings.json` (REQUIRED)
- `--commit HASH` - Git commit hash (auto-detected if in Git repo)
- `--branch NAME` - Git branch name (auto-detected if in Git repo)
- `--tag TAG` - Git tag (auto-detected if in Git repo)
- `--history-db PATH` - Database path (default: `.jmo/history.db`)

**Example:**

```bash
jmo history store --results-dir ./results --branch main
```

### `jmo history list`

**List stored scans with summary statistics.**

```bash
jmo history list [OPTIONS]
```

**Options:**

- `--branch NAME` - Filter by Git branch
- `--since DELTA` - Only scans at most this old: `<N>d` (days), `<N>h` (hours), `<N>m` (minutes) or `<N>s` (seconds); a bare number is days
- `--limit N` - Limit results (default: 50)
- `--json` - Output as JSON instead of table
- `--history-db PATH` - Database path (default: `.jmo/history.db`)

**Example:**

```bash
# List all scans
jmo history list

# List scans on main branch
jmo history list --branch main

# List last 10 scans in JSON format
jmo history list --limit 10 --json

# List scans from the last 24 hours
jmo history list --since 1d
```

**Sample Output:**

```text
┏━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━┓
┃ Scan ID     ┃ Timestamp           ┃ Branch ┃ Findings ┃ Critical ┃ High ┃ Duration (s) ┃
┡━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━┩
│ a1b2c3d4... │ 2025-11-02 14:30:15 │ main   │       42 │        3 │   12 │        245.2 │
│ e5f6g7h8... │ 2025-11-01 09:15:42 │ main   │       38 │        2 │   10 │        238.7 │
│ i9j0k1l2... │ 2025-10-31 16:20:03 │ dev    │       15 │        0 │    5 │         89.3 │
└─────────────┴─────────────────────┴────────┴──────────┴──────────┴──────┴──────────────┘
```

### `jmo history show`

**Show detailed information for a specific scan.**

```bash
jmo history show SCAN_ID [OPTIONS]
```

**Arguments:**

- `SCAN_ID` - Full or partial UUID (e.g., `a1b2c3d4` or full `a1b2c3d4-...`)

**Options:**

- `--findings` - Add the scan's findings: all of them with `--json`, the first 10 without it
- `--json` - Output as JSON
- `--history-db PATH` - Database path (default: `.jmo/history.db`)

**Example:**

```bash
# Show scan details (accepts partial UUID)
jmo history show a1b2c3d4

# Full output in JSON
jmo history show a1b2c3d4-5e6f-7890-abcd-1234567890ab --json
```

**Sample Output:**

```text
Scan: a1b2c3d4-5e6f-7890-abcd-1234567890ab
──────────────────────────────────────────────────────────────────────
Timestamp:       2025-11-02T14:30:15+00:00
Branch:          main
Commit:          abc1234 (clean)
Tag:             v1.2.3
Tools:           4 (checkov, opengrep, trivy, trufflehog)
Duration:        245.2 seconds
JMo Version:     1.1.1

Findings Summary:
  CRITICAL:      3
  HIGH:          12
  MEDIUM:        18
  LOW:           9
  INFO:          0
  ──────────────
  TOTAL:         42
```

The targets, the hostname and username (recorded only with `--collect-metadata`) and the CI fields are in `--json`.

**Which tool made the scan slow.** After the summary, `show` prints a `Tool Runs:`
section with one line per target and tool: the target, the tool, its seconds, and what
it recorded (`ran`, `skipped:<reason>` or `failed:<reason>`, as in
[What a scan records](TOOLS.md#what-a-scan-records)). A skipped tool shows no seconds.
A tool that does not read that kind of target (`needs --url`, `not for this target
type`) is counted rather than listed; `--json` carries every row as `tool_runs`.

```text
Tool Runs:
  myapp                    hadolint               skipped:no Dockerfiles
  myapp                    opengrep       412.3s  ran
  myapp                    trivy           38.1s  ran
  (2 row(s) for tools that do not read their target; --json lists them)
```

Scans stored before v2.0.0 have no rows, and the section is omitted.

### `jmo history diff`

**Compare two historical scans from the SQLite database.**

```bash
jmo history diff SCAN_ID_1 SCAN_ID_2 [OPTIONS]
```

**Arguments:**

- `SCAN_ID_1` - First scan ID (baseline, typically the older scan)
- `SCAN_ID_2` - Second scan ID (comparison, typically the newer scan)

**Options:**

- `--json` - Output the full diff as JSON
- `--history-db PATH` - Database path (default: `.jmo/history.db`)

**Use Cases:**

- Compare baseline scan vs current scan
- Track remediation progress over time
- Detect security regressions

**Example:**

```bash
# List available scans with their full ids
jmo history list --json

# Compare two scans; both ids are given in full, as history list --json prints them
jmo history diff 5f0c2a9e-3b71-4d8a-9c2e-7a1b6d4e8f03 b8e41d73-6c2f-4a95-8e07-2d9c3f5a1b64

# Output:
#  Diff: 5f0c2a9e... → b8e41d73...
#
#  New findings:       12
#  Resolved findings:  5
#  Not checked:        3
#  Unchanged findings: 210
#
#    New Findings (top 10):
#   - HIGH     CKV_AWS_18                     terraform/aws/s3.tf
#   ...
#
#    Not Checked (top 10):
#   - HIGH     DL3006                         Dockerfile
#       hadolint: unaccepted exit code
#   ...
```

A finding of the first scan that is not in the second counts as **resolved** only when
its scanner checked again. When the scanner failed, was not installed or was not asked
for in the second scan, the finding is **not checked**: listed apart, with the reason for
each scanner that did not check. The rule and the reasons are in the
[Diff Guide](DIFF_GUIDE.md#resolved-and-not-checked), and `jmo diff --scan` names the
same findings. A scan stored by JMo v1.x has no record of its scanners, so a comparison
with it resolves nothing.

The console view lists at most 10 new, 10 resolved and 10 not-checked findings. Each list
begins with the most severe finding and says how many are left out. For the complete set,
or to filter by severity or change type, take the JSON and process it:

```bash
# Every new CRITICAL/HIGH finding
jmo history diff 5f0c2a9e-3b71-4d8a-9c2e-7a1b6d4e8f03 b8e41d73-6c2f-4a95-8e07-2d9c3f5a1b64 --json \
  | python -c "import json,sys; d=json.load(sys.stdin); \
      print('\n'.join(f\"{f['severity']:8} {f['rule_id']:30} {f['path']}\" \
      for f in d['new'] if f['severity'] in ('CRITICAL','HIGH')))"
```

The JSON has four keys — `new`, `resolved`, `unchanged`, `unchecked` — each a list of
findings. A finding in `unchecked` also has `not_checked`, a list with the `tool`, the
`state` of its row in the second scan (`null` when it has none) and the `reason`.

**See Also:**

- `jmo diff` - Compare result directories
- `jmo trends compare` - Compare against baseline with statistics

### `jmo history query`

**Query stored scans and findings with one SQL `SELECT`.**

```bash
jmo history query QUERY [OPTIONS]
```

**Arguments:**

- `QUERY` - One SQL statement that reads, such as a `SELECT`. The database is opened read-only: a statement that would change it, or one that returns no result set, exits 1

**Options:**

- `--format FORMAT` - `table` (default), `json` (a list of rows) or `csv`
- `--history-db PATH` - Database path (default: `.jmo/history.db`)

Findings are in the `findings` table, with columns such as `scan_id`, `severity` (upper case), `rule_id`, `path`, `start_line`, `tool`, `title` and `message`. Scans are in the `scans` table, with `id`, `timestamp`, `branch`, `tag` and the severity counts. Each row of `findings` belongs to one scan through `scan_id`, and a stored scan can have none. The first example limits the query to the scan with the greatest `timestamp`, whatever its branch or target; to query a particular scan, name its full id.

**Example:**

```bash
# Critical findings of the scan with the greatest timestamp; within one second,
# rowid breaks the tie. Where it matters which scan is meant, name the scan by its id
jmo history query "SELECT rule_id, path, start_line FROM findings WHERE severity = 'CRITICAL' AND scan_id = (SELECT id FROM scans ORDER BY timestamp DESC, rowid DESC LIMIT 1)"

# Findings in specific files, in every stored scan
jmo history query "SELECT scan_id, severity, rule_id, start_line FROM findings WHERE path GLOB 'src/auth/*.py'"

# Findings for specific rule, in every stored scan
jmo history query "SELECT scan_id, severity, path, start_line FROM findings WHERE rule_id = 'CVE-2024-9999'"

# Combined filters
jmo history query "SELECT scan_id, rule_id, path FROM findings WHERE severity = 'HIGH' AND path GLOB 'src/*' LIMIT 50"
```

### `jmo history prune`

**Remove old scans from history database.**

```bash
jmo history prune --older-than DELTA [OPTIONS]
```

**Options:**

- `--older-than DELTA` - Delete scans older than this (REQUIRED): `<N>d` (days), `<N>h` (hours), `<N>m` (minutes) or `<N>s` (seconds); a bare number is days. A scan's findings are deleted with it
- `--dry-run` - Show what would be deleted without deleting
- `--force` - Skip the confirmation prompt. Without it, when scans match, `prune` asks `Proceed? (y/N)` and reads the answer from standard input: `y` or `Y` deletes (a pipe that supplies `y` counts), and any other answer, or input that is closed or at its end, prints `Aborted.` and deletes nothing. Nothing is asked when no scan matches or with `--dry-run`. An abort exits 0, as a deletion does, so a scheduled job that should delete needs `--force`
- `--history-db PATH` - Database path (default: `.jmo/history.db`)

**Example:**

```bash
# Delete scans older than 90 days
jmo history prune --older-than 90d

# Preview what would be deleted
jmo history prune --older-than 30d --dry-run
```

### `jmo history export`

**Export stored scans with their findings, to standard output.**

```bash
jmo history export [OPTIONS]
```

The export is printed: redirect it to a file. Without `--scan-id`, it reads at most 10,000 scans, newest first. There is no export of the scan metadata alone; `jmo history list --json` prints that.

A JSON export holds each finding's `raw_finding`, which can include a secret: the examples below assume a folder that only you can read.

**Options:**

- `--scan-id ID` - Export specific scan only (full or partial UUID). A partial id must match one scan only: when several match, the command says so, exports nothing and exits 1
- `--since DELTA` - Only scans at most this old, as for `jmo history list` (e.g., `30d`). With `--scan-id`, the named scan is exported whatever its age: an explicit scan id takes precedence
- `--format FORMAT` - `json` (default): a list of scans, each with all its findings, `raw_finding` included. `csv`: one row per finding (scan, time, branch, fingerprint, severity, tool, rule, path, line and the first 100 characters of the message), without `raw_finding`
- `--history-db PATH` - Database path (default: `.jmo/history.db`)

**Example:**

```bash
# The metadata of the last 100 scans, without findings
jmo history list --json --limit 100 > scans.json

# One scan with its findings, named by its full id
jmo history export --scan-id 5f0c2a9e-3b71-4d8a-9c2e-7a1b6d4e8f03 > scan.json
```

### `jmo history stats`

**Show database statistics.**

```bash
jmo history stats [OPTIONS]
```

**Options:**

- `--json` - Output as JSON
- `--history-db PATH` - Database path (default: `.jmo/history.db`)

**Example:**

```bash
jmo history stats
```

**Sample Output:**

```text
Database: .jmo/history.db
Size:     2.4 MB
────────────────────────────────────────────────────────────
Scans:            127
Findings:         3,842
Date Range:       2024-08-15 to 2025-11-02

Scans by Branch:
  main                  113 scans
  (no branch recorded)   14 scans

Findings by Severity:
  CRITICAL       42  (  1.1%)
  HIGH          385  ( 10.0%)
  MEDIUM        892  ( 23.2%)
  LOW         1,823  ( 47.4%)
  INFO          700  ( 18.2%)

Top Tools:
  trivy                 1,245 findings
  opengrep                982 findings
  trufflehog              615 findings
  osv-scanner             588 findings
  checkov                 412 findings
```

### `jmo history optimize`

**Optimize the SQLite history database: reclaim unused space and refresh the query planner's statistics.**

```bash
jmo history optimize [OPTIONS]
```

**Options:**

- `--history-db PATH` - Database path (default: `.jmo/history.db`)
- `--json` - Output results as JSON

**Description:**

Runs `VACUUM`, then `ANALYZE`, then counts the indexes. When `VACUUM` or `ANALYZE`
fails, for example because another program is writing to the database, it names the
failed step on standard error and exits 1.
It is **non-destructive** — it reclaims pages the database has already freed and
refreshes the query planner's statistics. It deletes no scans and no findings.
To remove data, use `jmo history prune --older-than 90d`, which deletes the scans
older than 90 days.

**Use Cases:**

- After pruning old scans (`jmo history prune`)
- Query performance degradation
- Scheduled maintenance

**Example:**

```bash
jmo history optimize

# Output:
# Optimizing database: .jmo/history.db
#
# [OK] Optimization complete
#
# Size before:       555.30 MB
# Size after:        551.35 MB
# Space reclaimed:   3.95 MB
# Indices optimized: 18
```

> **`VACUUM` only reclaims space the database has already freed.** If a scan
> history is large because it genuinely holds many findings, optimize will
> report a small reduction — in the run above, 3.95 MB of 555 MB. That is not a
> failure; it means there was little free space to reclaim. Use
> `jmo history stats` to see what is actually stored, and
> `jmo history prune --older-than <N>d --dry-run` before deleting anything.

**See Also:**

- `jmo history prune` - Remove old scans
- `jmo history verify` - Check database integrity

### `jmo history verify`

**Verify SQLite history database integrity.**

```bash
jmo history verify [OPTIONS]
```

**Options:**

- `--json` - Output results as JSON
- `--history-db PATH` - Database path (default: `.jmo/history.db`)

**Description:**

Verify SQLite history database integrity by:

- Checking for corruption (`PRAGMA integrity_check` and `PRAGMA quick_check`)
- Checking foreign key constraints (`PRAGMA foreign_key_check`)

**Use Cases:**

- Troubleshooting database errors
- Post-upgrade verification
- Scheduled health checks
- Before database backup

**Example:**

```bash
# Verify database integrity
jmo history verify

# Successful output:
# Verifying database integrity: .jmo/history.db
#
# ✅ Database integrity verification PASSED
#
# Database Statistics:
#   Scans:          4
#   Findings:       27
#   Indices:        18
#   Size:           0.16 MB

# Failed output (exit code 1):
# ❌ Database integrity verification FAILED
#
# Errors found: 2
#   - database disk image is malformed
#   - database disk image is malformed
#
# Consider running: jmo history repair
```

**See Also:**

- `jmo history optimize` - Optimize database
- Troubleshooting - SQLite issues

---

## Database Schema

The history database uses SQLite with the following schema:

**Tables:**

- `scans` - Scan metadata (timestamp, branch, tools, the targets scanned, severity counts, CI metadata). Each target's type is on its `scan_tool_runs` rows: a scan can hold several types
- `findings` - Individual findings (fingerprint, severity, tool, rule, location, message, remediation, and the scanner's raw record in `raw_finding`). The framework mappings are columns too: `owasp_top10`, `cwe_top25`, `cis_controls`, `nist_csf`, `pci_dss` and `mitre_attack`
- `scan_tool_runs` - One row per target and tool: state (`ran` / `skipped` / `failed`), reason, seconds, exit code, attempts, and `own_config`, a JSON list of the target's own config files the tool read (NULL when none). Keyed by scan, target type, target and tool; created, or given a missing column, on the first store into an older database
- `scan_metadata` - Further values of a scan by key: `results_dir`, the results folder it was stored from
- `schema_version` - Database schema version for migrations

**Key Features:**

- **Foreign Key Constraints**: CASCADE deletion (deleting scan removes findings)
- **Automatic Triggers**: Severity counts auto-updated on INSERT/DELETE
- **Indices**: Optimized for common queries (timestamp DESC, branch, severity, rule_id)
- **Views**: `latest_scan_by_branch`, `finding_history` for quick queries
- **WAL Mode**: Write-Ahead Logging for concurrency and crash resilience

**Schema (Security & Privacy):**

- **`findings.raw_finding` column**: Changed from `NOT NULL` to **nullable** to support `--no-store-raw-findings` flag
- **`scans.hostname` column**: Changed from always populated to **NULL by default** (requires `--collect-metadata` opt-in)
- **`scans.username` column**: Changed from always populated to **NULL by default** (requires `--collect-metadata` opt-in)
- **Encryption support**: `raw_finding` column can store encrypted data (Fernet format) when `--encrypt-findings` used
- **File permissions**: Database file automatically set to `0o600` (owner-only) on Unix systems

**Upgrading a pre-v2.0.0 database:**

v2.0.0 removed scan profiles, so `scans` no longer has a `profile` column. It has no
`target_type` column either: one column could not type a scan of two target types, and it
recorded `repo` for every scan. `jmo history migrate` drops both columns, their CHECK
constraints and their `idx_scans_profile` / `idx_scans_target_type` indexes from an older
database in place, without rebuilding the table, so every stored scan and finding is kept.
You do not have to run it by hand: the next scan that is stored (or
`jmo history store`) performs the same drops before it inserts. A database a v2.0.0
development build already recorded as 2.0.0 is not migrated again, and loses
`target_type` at its next store instead.

```bash
jmo history migrate
```

**Database Location:**

- Default: `.jmo/history.db` (relative to working directory)
- Custom: `--history-db PATH`, the same flag on every command that reads or writes the history. `jmo mcp-server` has no such flag: its `query_findings_db` tool takes the path from the environment variable `JMO_HISTORY_DB`, and without it reads `.jmo/history.db` under the repository root or, when there is none, under the working directory
- CI/CD: Recommended `.jmo/` directory
- **Git:** JMo does not add the database to your `.gitignore`: add the line `.jmo/` yourself
- **Security:** File permissions automatically enforced (0o600 on Unix)

---

## Workflow Examples

A `jmo scan --repo` records a branch and a tag only when the folder it scans has `.git` at its top: the branch checked out there (`HEAD` for a detached checkout), and a tag only when the commit checked out there carries that tag.

### Daily Development Workflow

```bash
# ./myapp is a git repository with dev checked out
# Morning: Baseline scan
jmo scan --repo ./myapp

# Afternoon: After changes
jmo scan --repo ./myapp

# Compare with previous scan
jmo history list --branch dev --limit 2
```

### Pre-Release Compliance Workflow

```bash
# A results folder made new for this release: the scan line names no --results-dir,
# so it writes into results, and the report read below is the one this scan wrote
mkdir results || { echo "FAIL: could not make a new folder results"; exit 1; }

# Run a full scan before release
jmo scan --repo ./myapp
[ $? -eq 0 ] || { echo "FAIL: the release scan exited non-zero"; exit 1; }

# The release scan's own id, from its JSON report (written when json is among the scan's outputs, as by default)
SCAN_ID=$(jq -er '.meta.scan_id | strings' results/summaries/findings.json) \
  || { echo "FAIL: no scan id in results/summaries/findings.json"; exit 1; }

# One query: that scan must be in the history, with no critical finding
jmo history query "SELECT critical_count FROM scans WHERE id = '$SCAN_ID'" --format json \
  | jq -e 'length == 1 and .[0].critical_count == 0' > /dev/null \
  || { echo "FAIL: the history does not show scan $SCAN_ID with no critical findings"; exit 1; }
```

### Multi-Branch Comparison

```bash
# Assumes a clean checkout of ./myapp that has both branches
# Scan production branch
git -C ./myapp switch main && jmo scan --repo ./myapp

# Scan staging branch
git -C ./myapp switch staging && jmo scan --repo ./myapp

# Compare the newest stored scan of each branch (the scan above only when it ran)
jmo history list --branch main --limit 1
jmo history list --branch staging --limit 1
```

### Historical Trend Analysis

```bash
# Run once a week; ./myapp is a git repository with main checked out
jmo scan --repo ./myapp

# View trends
jmo history list --branch main --limit 12  # Last 12 scans

# Export the last 30 days for external analysis
jmo history export --since 30d > monthly-report.json
```

---

## CI/CD Integration

### GitHub Actions

```yaml
- name: Run security scan with history
  run: |
    pip install jmo-security
    jmo scan --repo .

    # Upload database as artifact for trend tracking
    tar -czf history-db.tar.gz .jmo/history.db

- name: Upload history database
  uses: actions/upload-artifact@v7
  with:
    name: scan-history
    path: history-db.tar.gz
    retention-days: 90
```

### GitLab CI

```yaml
security_scan:
  image: python:3.12
  script:
    - pip install jmo-security
    - jmo scan --repo . --history-db scans.db
    - jmo history stats --history-db scans.db
  artifacts:
    paths:
      - scans.db
    expire_in: 3 months
```

---

## Best Practices

1. **Let the scan store itself** (no manual `history store` needed)
2. **Consistent tool sets** - Compare scans run with the same tools (the same `--tools` or `jmo.yml` `tools:` list)
3. **Regular pruning** - Run `jmo history prune --older-than 90d` monthly to limit database size (with `--force` in a scheduled job)
4. **Git integration** - Run scans in Git repos for automatic branch/commit tracking
5. **CI artifact storage** - Upload `.jmo/history.db` as CI artifact for persistence
6. **Database backups** - Back up `.jmo/history.db` before major schema changes

---

## Performance Benchmarks

**Validated:** November 2025
**Test Environment:** Linux (WSL2), Python 3.12, SQLite 3.x

The historical storage database is **production-ready** with performance exceeding all targets by 9-117x:

| Operation | Volume | Performance | Target | Status |
|-----------|--------|-------------|--------|--------|
| Store findings | 1,000 findings | **0.017s** | <2s | **117x faster** |
| Query scans | 10,000 scans | **0.052s (52ms)** | <500ms | **9.6x faster** |
| Batch insert | 10,000 findings | **0.151s** | <5s | **33x faster** |
| Recent scans query | 100 scans | **<1ms** | N/A | **Sub-millisecond** |
| Single scan lookup | 1 scan | **<0.1ms** | N/A | **Near-instant** |

**Scalability Projections:**

- **Small Deployment** (1-10 repos, daily scans): <1 MB database, <1ms queries
- **Medium Deployment** (10-50 repos, multiple scans/day): ~20-50 MB, <10ms queries
- **Large Deployment** (100+ repos, CI/CD integration): ~200-500 MB, <50ms queries
- **Enterprise** (1000+ repos, continuous scanning): ~2-5 GB, <100ms queries

**Supported Scale:** Up to **1 million scans** without modification.

**Index Usage:** All 5 critical queries use indices (100% coverage verified).

**Throughput:**

- **Insert:** ~60,000 findings/second (batch operations)
- **Query:** ~190,000 scans/second (list operations)
- **Single lookup:** Near-instant (primary key lookup)

---

## Troubleshooting

### Issue: "Database is locked" error

- **Cause:** Multiple processes writing to database simultaneously
- **Fix:** Ensure only one scan writes at a time, or use separate database files

### Issue: "findings.json not found"

- **Cause:** Trying to store before report phase completes
- **Fix:** Ensure `jmo report` completes before `jmo history store`, or let the scan store itself, which handles timing automatically

### Issue: Database growing too large

- **Cause:** Hundreds of scans accumulating
- **Fix:** Run `jmo history prune --older-than 90d` to delete the scans older than 90 days, then `jmo history optimize`: deleting scans does not shrink the file, and optimize runs `VACUUM`, which gives the freed space back when it succeeds

### Issue: Git context not captured

- **Cause:** The scanned folder has no `.git` at its top
- **Fix:** Pass the repository's root to `--repo`, or store the results by hand with `jmo history store --results-dir ./results --branch NAME --commit HASH`

---

## Advanced History Queries

### Python API for custom integrations

Phase 7 adds 9 specialized query functions to `scripts/core/history_db.py` designed for future integrations with interactive dashboards, AI-powered remediation systems, and compliance reporting tools.

### React Dashboard Integration

Each of these functions fetches the data for a part of an interactive web dashboard built with React and Recharts in one call:

#### `get_dashboard_summary(conn, scan_id)` - Dashboard-Ready Summary

A summary of one scan, assembled from several queries:

```python
from scripts.core.history_db import get_connection, get_dashboard_summary

conn = get_connection(".jmo/history.db")
summary = get_dashboard_summary(conn, "abc123")
```

Illustrative output, with `...` for what is left out:

```text
{
    "scan": {...},  # Full scan metadata
    "severity_counts": {"CRITICAL": 5, "HIGH": 12, "MEDIUM": 18, ...},
    "top_rules": [
        {"rule_id": "CVE-2024-1234", "count": 8, "severity": "HIGH"},
        ...
    ],
    "tools_used": ["trivy", "opengrep", "trufflehog"],
    "findings_by_tool": {"trivy": 45, "opengrep": 32, ...},
    "compliance_coverage": {
        "total_findings": 100,
        "findings_with_compliance": 85,
        "coverage_percentage": 85.0
    }
}
```

**Performance:** ~5-10ms for single scan

#### `get_timeline_data(conn, branch, days=30)` - Time-Series Trends

Optimized for Recharts line/area charts showing severity trends:

```python
timeline = get_timeline_data(conn, branch="main", days=30)

# Returns a list with one data point for each day that has a scan, from that day's latest scan:
[
    {
        "date": "2025-11-01",
        "timestamp": 1761993015,
        "CRITICAL": 3,
        "HIGH": 12,
        "MEDIUM": 18,
        "LOW": 25,
        "INFO": 5,
        "total": 63
    },
    ...
]
```

**Performance:** 30 days: ~10-20ms, 90 days: ~20-40ms

#### `get_finding_details_batch(conn, fingerprints)` - Lazy Loading

Batch fetch finding details for drill-down views:

```python
# User clicks on "12 HIGH findings" in dashboard
fingerprints = ["abc123", "def456", "ghi789"]
findings = get_finding_details_batch(conn, fingerprints)

# Returns a list of rows of the findings table, one for each scan that holds the finding
```

**Performance:** 100 findings: ~10-20ms, 1000 findings: ~50-100ms

#### `search_findings(conn, query, filters=None)` - Full-Text Search

Search across findings with filters:

```python
# Search for SQL injection findings
results = search_findings(
    conn,
    query="SQL injection",
    filters={
        "severity": "HIGH",
        "branch": "main",
        "date_range": (1761955200, 1764547199),  # Unix seconds, UTC: 2025-11-01 to 2025-11-30
        "limit": 50
    }
)
```

**Performance:** Simple query: ~5-10ms, With filters: ~10-20ms

### MCP Server Integration

These functions provide AI-ready data formats for Model Context Protocol servers enabling Claude to suggest remediation strategies:

#### `get_finding_context(conn, fingerprint)` - Full Context for AI Remediation

```python
from scripts.core.history_db import get_finding_context

context = get_finding_context(conn, "abc123")

# Returns:
{
    "finding": {...},  # Current finding
    "history": [...],  # Same finding in past scans (up to 10)
    "similar_findings": [...],  # Related findings (up to 5)
    "remediation_history": [...],  # If fixed before, when/how?
    "compliance_impact": {
        "frameworks": ["OWASP A03:2021", "CWE-CWE-89", "PCI DSS {'requirement': '6.2.4', ...}"],
        "severity_justification": "..."  # The finding's message
    }
}
```

`frameworks` writes a CWE with the prefix twice (`CWE-CWE-89`), and each PCI DSS entry as the text of a Python dictionary.

**Use Case:** AI assistant provides context-aware remediation:

```text
User: "How do I fix finding abc123?"

Claude (using MCP Server):
- "This SQL injection (CWE-89) has appeared 3 times in past 60 days"
- "Previous fix: Use parameterized queries (resolved 2024-10-15)"
- "Compliance impact: OWASP A03:2021, PCI DSS 6.5.1"
- "Suggested fix: [code snippet]"
```

**Performance:** ~10-30ms

#### `get_scan_diff_for_ai(conn, scan_id_1, scan_id_2)` - AI-Optimized Diff

```python
diff = get_scan_diff_for_ai(conn, "scan1", "scan2")

# Returns:
{
    "new_findings": [...],  # Each with a "priority_score" (1-10), the highest first
    "resolved_findings": [...],  # With "likely_fix" heuristics
    "unchecked_findings": [...],  # Gone, but not looked for again: with "not_checked"
    "context": {
        "scan_1": {...},  # The stored record of each scan
        "scan_2": {...},
        "commit_diff": "abc1234 → def5678",
        "time_delta_days": 7
    }
}

# Priority scoring formula:
# - CRITICAL 10, HIGH 7, MEDIUM 4, LOW 2, INFO 1
# - + 2 when the finding has an OWASP, CWE or PCI DSS mapping
# - at most 10
```

**Use Case:** AI prioritizes remediation tasks:

```text
Claude: "Top 3 priorities from this diff:
1. [Priority 10] CVE-2024-9999 (CRITICAL, PCI DSS, CIS)
2. [Priority 9] SQL injection in auth.py (HIGH, OWASP A03)
3. [Priority 9] Hardcoded AWS key (HIGH, OWASP A02)"
```

**Performance:** ~20-50ms

#### `get_recurring_findings(conn, branch, min_occurrences=3)` - Whack-a-Mole Detection

Identifies findings that keep reappearing (systemic issues):

```python
recurring = get_recurring_findings(conn, branch="main", min_occurrences=3)

# Returns:
[
    {
        "fingerprint": "abc123",
        "rule_id": "hardcoded-secret",
        "path": "src/config.py",
        "severity": "HIGH",
        "occurrence_count": 5,
        "first_seen": "2025-09-01T10:30:15+00:00",
        "last_seen": "2025-11-01T14:20:03+00:00",
        "avg_days_between_fixes": 15.2,
        "message": "Hardcoded secret in source code"
    },
    ...
]
```

**Use Case:** AI suggests process improvements:

```text
Claude: "Warning: 'hardcoded-secret' has recurred 5 times (avg 15.2 days between fixes).
This indicates a systemic issue. Consider:
1. Pre-commit hooks (detect before push)
2. Developer training on secrets management
3. Secrets scanning in CI/CD pipeline"
```

**Performance:** 100 scans: ~50-100ms

### Compliance Reporting

These functions enable framework-specific compliance dashboards and trend analysis:

#### `get_compliance_summary(conn, scan_id, framework="all")` - Multi-Framework Summary

```python
summary = get_compliance_summary(conn, "abc123", framework="all")
```

Illustrative output, with `...` for what is left out:

```text
{
    "scan_id": "abc123...",
    "timestamp": "2025-11-01T10:30:15+00:00",
    "framework_summaries": {
        "owasp_top10_2021": {
            "A01:2021": {"count": 5, "severities": {"HIGH": 3, "MEDIUM": 2}},
            "A02:2021": {"count": 8, "severities": {"CRITICAL": 2, "HIGH": 6}},
            ...
        },
        "cwe_top25_2024": {
            "CWE-79": {"count": 12, "severities": {...}},
            ...
        },
        "cis_controls_v8_1": {...},
        "nist_csf_2_0": {...},
        "pci_dss_4_0": {...},
        "mitre_attack": {...}
    },
    "coverage_stats": {
        "total_findings": 100,
        "findings_with_compliance": 85,
        "coverage_percentage": 85.0,
        "by_framework": {
            "owasp": 72,
            "cwe": 68,
            "cis": 45,
            "nist": 52,
            "pci": 38,
            "mitre": 15
        }
    }
}
```

Under `cis_controls_v8_1`, `pci_dss_4_0` and `mitre_attack` the keys are the text of a Python dictionary, such as `"{'control': '16.2', 'title': ...}"`.

**Single-framework query:**

```python
# OWASP Top 10 only
owasp_summary = get_compliance_summary(conn, "abc123", framework="owasp")
```

**Performance:** Single framework: ~10-20ms, All frameworks: ~50-100ms

#### `get_compliance_trend(conn, branch, framework, days=30)` - Improvement Tracking

Track compliance improvements over time:

```python
trend = get_compliance_trend(conn, branch="main", framework="owasp", days=30)

# Returns:
{
    "framework": "owasp",
    "branch": "main",
    "days": 30,
    "trend": "improving",  # or "degrading", "stable", "insufficient_data"
    "data_points": [  # With at least two matching scans, one for each, the oldest first. Otherwise empty
        {
            "date": "2025-11-01",
            "scan_id": "abc123",
            "total_findings_with_framework": 25,
            "critical_count": 2,
            "high_count": 5
        },
        ...
    ],
    "insights": ["OWASP findings reduced by 40.0% (25 → 15)"],
    "summary_stats": {
        "first_scan_count": 25,
        "last_scan_count": 15,
        "change_percentage": -40.0,
        "avg_findings_per_scan": 18.5
    }
}
```

**Use Case:** Compliance dashboard showing progress:

```text
OWASP Top 10 Compliance (Last 30 Days)
--------------------------------------
Status: Improving (40% reduction)
```

**Performance:** 30 days: ~20-50ms, 90 days: ~50-100ms

### Performance Summary

All Phase 7 functions target <100ms response times:

| Function | Typical Data | Performance | Target |
|----------|--------------|-------------|--------|
| `get_dashboard_summary` | 1 scan | 5-10ms | <50ms |
| `get_timeline_data` | 30 days | 10-20ms | <50ms |
| `get_finding_details_batch` | 100 findings | 10-20ms | <100ms |
| `search_findings` | Simple query | 5-10ms | <50ms |
| `get_finding_context` | 1 finding + history | 10-30ms | <100ms |
| `get_scan_diff_for_ai` | 2 scans | 20-50ms | <100ms |
| `get_recurring_findings` | 100 scans | 50-100ms | <100ms |
| `get_compliance_summary` (single) | 1 scan | 10-20ms | <50ms |
| `get_compliance_summary` (all) | 1 scan | 50-100ms | <100ms |
| `get_compliance_trend` | 30 days | 20-50ms | <100ms |

The functions use indexes. `search_findings` can use them for its filters: its substring search checks the rows those filters leave, and without filters it can scan the whole findings table.

### Example Use Cases

#### Use Case 1: React Dashboard Component

```javascript
// Dashboard.jsx
import React, { useState, useEffect } from 'react';
import { LineChart, Line, XAxis, YAxis, Tooltip } from 'recharts';

function SecurityDashboard({ scanId }) {
  const [summary, setSummary] = useState(null);
  const [timeline, setTimeline] = useState([]);

  useEffect(() => {
    // Fetch data from Python backend API
    fetch(`/api/history/dashboard/${scanId}`)
      .then(res => res.json())
      .then(data => setSummary(data));

    fetch(`/api/history/timeline?branch=main&days=30`)
      .then(res => res.json())
      .then(data => setTimeline(data));
  }, [scanId]);

  return (
    <div>
      <h2>Security Scan Summary</h2>
      <div>
        <span>CRITICAL: {summary?.severity_counts.CRITICAL}</span>
        <span>HIGH: {summary?.severity_counts.HIGH}</span>
      </div>

      <LineChart width={800} height={400} data={timeline}>
        <XAxis dataKey="date" />
        <YAxis />
        <Line type="monotone" dataKey="CRITICAL" stroke="#dc2626" />
        <Line type="monotone" dataKey="HIGH" stroke="#ea580c" />
        <Tooltip />
      </LineChart>
    </div>
  );
}
```

**Backend API endpoint (Flask example):**

```python
from flask import Flask, jsonify, request
from scripts.core.history_db import get_connection, get_dashboard_summary, get_timeline_data

app = Flask(__name__)

@app.route('/api/history/dashboard/<scan_id>')
def dashboard_summary(scan_id):
    conn = get_connection(".jmo/history.db")
    summary = get_dashboard_summary(conn, scan_id)
    return jsonify(summary)

@app.route('/api/history/timeline')
def timeline():
    branch = request.args.get("branch", "main")
    days = request.args.get("days", 30, type=int)
    conn = get_connection(".jmo/history.db")
    data = get_timeline_data(conn, branch, days)
    return jsonify(data)
```

#### Use Case 2: MCP Server for Claude Integration

```python
# mcp_server.py
from mcp.server import MCPServer
from scripts.core.history_db import get_connection, get_finding_context, get_scan_diff_for_ai

server = MCPServer("jmo-security-mcp")

@server.tool("get_finding_remediation")
async def get_remediation(fingerprint: str) -> dict:
    """Provide AI with full context for remediation suggestions."""
    conn = get_connection(".jmo/history.db")
    context = get_finding_context(conn, fingerprint)

    return {
        "finding": context["finding"]["message"],
        # The history holds the newest scans with this finding, at most 10
        "history": f"Present in {len(context['history'])} of the returned scans",
        "last_fix": context["remediation_history"][0] if context["remediation_history"] else None,
        "compliance": context["compliance_impact"],
        "suggestion": generate_fix_suggestion(context)  # AI-powered: a function of your own
    }

@server.tool("prioritize_findings")
async def prioritize_findings(scan1: str, scan2: str) -> list:
    """Return prioritized list of new findings for remediation."""
    conn = get_connection(".jmo/history.db")
    diff = get_scan_diff_for_ai(conn, scan1, scan2)

    return [
        {
            "priority": f["priority_score"],
            "rule_id": f["rule_id"],
            "path": f["path"],
            "message": f["message"]
        }
        for f in diff["new_findings"][:10]  # Top 10
    ]
```

#### Use Case 3: Compliance Reporting Dashboard

```python
# compliance_report.py
from scripts.core.history_db import get_connection, get_compliance_summary, get_compliance_trend

def generate_compliance_report(scan_id, output_format="html"):
    conn = get_connection(".jmo/history.db")

    # Get current compliance status
    summary = get_compliance_summary(conn, scan_id, framework="all")

    # Get trends for each framework
    frameworks = ["owasp", "cwe", "cis", "nist", "pci", "mitre"]
    trends = {}
    for framework in frameworks:
        trends[framework] = get_compliance_trend(conn, "main", framework, days=90)

    # Generate HTML report
    html = f"""
    <h1>Compliance Report</h1>
    <h2>Current Status</h2>
    <ul>
        <li>OWASP Top 10: {summary['framework_summaries']['owasp_top10_2021']}</li>
        <li>CWE Top 25: {summary['framework_summaries']['cwe_top25_2024']}</li>
    </ul>

    <h2>90-Day Trends</h2>
    <ul>
        <li>OWASP: {trends['owasp']['trend']} ({trends['owasp']['insights'][0]})</li>
        <li>CWE: {trends['cwe']['trend']} ({trends['cwe']['insights'][0]})</li>
    </ul>
    """

    return html
```

### Future Integration Examples

These functions are designed for extensibility:

1. **Grafana Dashboards**: Query functions provide Prometheus-style metrics
2. **Slack/Teams Bots**: Real-time compliance trend alerts
3. **Jupyter Notebooks**: Data science analysis of security posture
4. **GitHub Actions**: Automated compliance gate checks
5. **Security Information and Event Management (SIEM)**: Export findings to Splunk/ELK

See [scripts/core/history_db.py](../scripts/core/history_db.py) for complete function signatures and implementation details.

---

## Future Enhancements

- **Time-series dashboard** - Interactive charts showing trends over time
- **Metrics API** - REST API for external monitoring systems
- **Custom tags** - Label scans with custom metadata (environment, team, project)
- **Alert thresholds** - Notify when findings exceed baselines
- **Import command** - `jmo history import` for loading external scan data

**For Developers:** The history database API (`scripts/core/history_db.py`) is designed for extensibility. Future features can use:

- `list_scans(conn, branch, since)` - Time-series data for trend analysis
- `get_findings_for_scan(conn, scan_id, severity)` - Finding details for comparisons
- `get_database_stats(conn)` - Aggregate statistics for dashboards

See [scripts/core/history_db.py](../scripts/core/history_db.py) for complete API documentation.
