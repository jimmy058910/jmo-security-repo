# MCP Server Setup Guide

This guide explains how to set up and use Model Context Protocol (MCP) servers with Claude Code in the jmo-security-repo project.

## Quick Reference

### 3-Step Setup

```bash
# 1. Install JMo with MCP support, then run a scan
pip install "jmo-security[mcp]"
jmo scan --repo . --tools trufflehog opengrep trivy

# 2. Add the "jmo-security" server to your client's configuration:
#    see "Client Configuration" below

# 3. Reload AI assistant
# Claude Code: Restart / VS Code: Ctrl+Shift+P → "Developer: Reload Window"
```

### Common AI Queries

```text
@jmo-security What are the CRITICAL and HIGH severity findings?
@jmo-security Show me all opengrep findings
@jmo-security What findings are in src/api/auth.py?
@jmo-security Suggest fix for XSS in src/app.js line 42
@jmo-security Mark fingerprint-abc123 as false_positive "Test code"
```

### MCP Tools Summary

| Tool | Purpose | Status | Example |
|------|---------|--------|---------|
| `get_security_findings` | Query with filters | working | `Show HIGH in src/` |
| `get_finding_context` | Get code context (`finding://` resource) | working | `Get context for abc123` |
| `query_findings_db` | Read-only SQL over scan history | working | `Which findings recur?` |
| `get_server_info` | Server status | working | `Server status?` |
| `apply_fix` | Preview an AI patch | **preview only** — applying is not implemented | `Fix CWE-79 in app.js:42` |
| `mark_resolved` | Record a resolution as a suppression | working, with two limits | `Mark as false_positive` |

`apply_fix` is callable and always returns `success: False` on the path that
would change a file. Do not build a remediation workflow on it yet.

`mark_resolved` writes to `jmo.suppress.yml`, so the finding is filtered on the
next run. Two limits, both deliberate and both documented below: every entry it
writes **expires** (90 days by default, 365 at most), and `resolution="fixed"`
writes nothing, because a fix is confirmed by re-scanning rather than by hiding
the finding.

---

## Overview

MCP servers extend Claude Code's capabilities by providing additional context and tools. This guide covers two types of MCP servers:

**JMo Security MCP Server** (provided by this project):

- **AI Remediation Orchestration** - Query security findings and scan history,
  preview fixes, and record a resolution as a suppression that expires.
  Applying a fix is not implemented; see the tool table above.

**Third-Party MCP Servers** (optional integrations):

1. **Context7** - Up-to-date code documentation for libraries and frameworks
2. **GitHub** - GitHub API integration for repos, issues, PRs, and more
3. **Chrome DevTools** - Browser automation and debugging capabilities

## JMo Security MCP Server (AI Remediation)

The JMo Security MCP server gives an AI client structured access to JMo scan
results. Querying (findings, source context, scan history) is fully working.
Of the two write-side tools, `mark_resolved` works and `apply_fix` only
previews: applying a patch is not implemented, and its return value says so.

### Features

- 🔍 **Query Security Findings** - Filter and paginate scan results
- 🗃️ **Query Scan History** - Read-only SQL over `.jmo/history.db`
- 🔧 **Preview Fixes** - AI-suggested patches, validated and previewed.
  **Applying them is not implemented.**
- ✅ **Track Resolutions** - `mark_resolved` records a decision as a
  suppression in `jmo.suppress.yml`, so the report phase filters it. Entries
  always expire.
- 🛡️ **Rate Limiting** - Token bucket algorithm (100 req/min default), one
  bucket per authenticated principal, falling back to a single shared bucket on
  a transport that supplies no identity (which stdio does not)
- 🚫 **No Authentication** - callers are not authenticated and there is no
  setting that changes this. See [Authentication](#authentication--there-is-none).

### Quick Start

**Default (rate limiting on, no authentication -- there is no other mode):**

```bash
# Run MCP server with default settings
jmo mcp-server --results-dir ./results --repo-root .

# Or via environment variables
export MCP_RESULTS_DIR=./results
export MCP_REPO_ROOT=.
jmo mcp-server
```

**Tuned rate limiting** (still no authentication; see below):

```bash
# Set API keys (comma-separated)
export JMO_MCP_API_KEYS="key1,key2,key3"

# Enable rate limiting (default: enabled)
export JMO_MCP_RATE_LIMIT_ENABLED="true"
export JMO_MCP_RATE_LIMIT_CAPACITY="100"        # Burst capacity
export JMO_MCP_RATE_LIMIT_REFILL_RATE="1.67"    # Tokens/sec (100 req/min)

# Run server
export MCP_RESULTS_DIR=./results
export MCP_REPO_ROOT=.
jmo mcp-server
```

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `MCP_RESULTS_DIR` | `./results` | Path to JMo Security scan results. Used when `--results-dir` is not given |
| `MCP_REPO_ROOT` | `.` | Path to repository root (for source context). Used when `--repo-root` is not given |
| `JMO_MCP_API_KEYS` | *(empty)* | Comma-separated API keys. Hashed at import and **never compared against anything** -- grants and denies nothing. |
| `JMO_MCP_RATE_LIMIT_ENABLED` | `true` | Enable rate limiting |
| `JMO_MCP_RATE_LIMIT_CAPACITY` | `100` | Burst capacity (max requests before throttling) |
| `JMO_MCP_RATE_LIMIT_REFILL_RATE` | `1.67` | Tokens per second (1.67 = 100 req/min) |
| `MCP_LOG_LEVEL` | `INFO` | `DEBUG`/`INFO`/`WARN`/`ERROR`. Set by `jmo mcp-server --log-level`. Under `jmo mcp-server` use the option: without it JMo's own messages are shown from `WARN` up, whatever the variable says. |
| `MCP_HUMAN_LOGS` | *(unset)* | Terse log format. Set by `jmo mcp-server --human-logs`. |
| `JMO_HISTORY_DB` | *(unset)* | Scan-history database that `query_findings_db` reads. When it is not set: `.jmo/history.db` under the repository root if that file exists, otherwise `.jmo/history.db` in the current folder. |

### Available Tools

#### 1. `get_security_findings`

Query security findings with filters and pagination.

**Parameters:**

- `severity`: Filter by severity levels (e.g., `["HIGH", "CRITICAL"]`)
- `tool`: Filter by tool name, exact match (e.g., `"opengrep"`, `"trivy"`)
- `rule_id`: Filter by the scanner's `ruleId`, exact match (e.g., `"DL3006"`). A
  CWE mapping alone does not match.
- `path`: Filter by file path (substring match)
- `limit`: Maximum findings to return (default: 100, max: 1000). Must not be
  negative. Requests above 1000 are capped, and the **response reports the
  applied limit** -- page with `result["limit"]`, not with what you asked for.
- `offset`: Pagination offset (default: 0). Must not be negative.

**Example:**

```python
# Get all HIGH and CRITICAL findings
get_security_findings(severity=["HIGH", "CRITICAL"], limit=10)

# Get findings from opengrep in src/api
get_security_findings(tool="opengrep", path="src/api")
```

#### 2. `apply_fix` — preview only; applying is NOT IMPLEMENTED

Validate and preview an AI-suggested patch. **`dry_run=False` writes nothing**
and returns `success: False`. There is no patch application yet, so do not
build a remediation workflow on it.

**Parameters:**

- `finding_id`: Fingerprint ID of the finding. Must exist, or `ValueError`.
- `patch`: Unified diff (git diff format). Must contain a hunk header
  (`@@ -n,m +n,m @@`), or `ValueError` — it used to echo any string back as a
  "preview", including `"rm -rf / ; not a diff"`.
- `confidence`: AI confidence score, `0.0`-`1.0` inclusive. Out of range is a
  `ValueError`; `99.0` and `-4.0` were previously accepted.
- `explanation`: Human-readable explanation of the fix
- `dry_run`: Preview patch without applying (default: `False`)

**Example:**

```python
# Preview. Returns {"success": True, "dry_run": True, "dry_run_preview": ...}
apply_fix(
    finding_id="fingerprint-abc123",
    patch=(
        "--- a/src/app.js\n+++ b/src/app.js\n"
        "@@ -42,1 +42,1 @@\n"
        "-  res.send(userInput)\n"
        "+  res.send(sanitize(userInput))\n"
    ),
    confidence=0.95,
    explanation="Added sanitization to prevent XSS",
    dry_run=True
)

# There is no step 2 yet. This returns {"success": False, "error": ...}
# and changes no file.
apply_fix(..., dry_run=False)
```

#### 3. `mark_resolved` — records the decision as a suppression

Appends an entry to `jmo.suppress.yml` in `MCP_REPO_ROOT`, keyed on the
finding's fingerprint. The report phase already consults that file, so the
finding is filtered on the next run. Start that run (`jmo scan` or `jmo report`)
from the repository root: the report reads `jmo.suppress.yml` in the results
directory or, when there is none, the one in the current folder.

This is not a new store. `jmo.suppress.yml` selects on `id` = the exact
fingerprint, plus `reason` and an optional `expires` — which is precisely what
this call carries. The tool used to persist nothing at all; the in-code plan
was a separate `.jmo/resolutions.json` with its own dashboard badges and report
filtering, i.e. a second implementation of a feature that already ships.

**Two deliberate limits.**

1. **Every entry expires.** `expires_days` defaults to **90** and is capped at
   **365**. There is no way to request a permanent suppression through this
   tool — edit `jmo.suppress.yml` by hand for that. The cap is the point: an AI
   client suppressing a security finding forever is the failure mode this
   guards against, and a bound that can be waived is not a bound.
2. **`resolution="fixed"` writes nothing** and returns `success: False` with an
   explanation. A suppressed finding and a genuinely fixed one produce the same
   empty scan output, so suppressing a "fix" destroys the one signal that tells
   a real fix from a failed one. Re-scan to confirm; if it persists, the fix did
   not take. Use `wont_fix` or `risk_accepted` to record a decision not to act.

**The write is byte-preserving.** Existing content is a prefix of the result —
comments, ordering and line endings are untouched — and the candidate is parsed
by the real suppression loader before anything on disk changes. If it would not
load back, nothing is written and the error says why. A config whose list is in
flow style (`suppressions: []`) is refused for that reason: rewrite it as a
block list.

**Parameters:**

- `finding_id`: Fingerprint ID of the finding. Must exist, or `ValueError`.
- `resolution`: Resolution type (`fixed`, `false_positive`, `wont_fix`,
  `risk_accepted`). Anything else is a `ValueError`.
- `comment`: Optional explanation. Recorded as the entry's `reason`.
- `expires_days`: 1-365, default 90. Out of range is a `ValueError`.

**Example:**

```python
# Returns {"success": True, "suppressed": True, "config_path": ".../jmo.suppress.yml",
#          "expires": "2026-11-20", "finding_id": ..., "resolution": ..., "timestamp": ...}
mark_resolved(
    finding_id="0000eba9addb92a7",
    resolution="false_positive",
    comment="This is a test file, not production code"
)
```

Calling it twice on the same finding is not an error: the second call returns
`already_suppressed: True`, writes nothing, and reports the expiry that is
actually on disk.

#### 3b. `query_findings_db`

Read-only SQL over the scan-history database (`.jmo/history.db`). Undocumented
here until chunk 20 of the v1.1.0 audit; it is a real, working tool.

**Parameters:**

- `query`: SQL string. `SELECT` / `EXPLAIN` / `WITH` and a small allowlist of
  `PRAGMA`s only. Note the parameter is named `query`, not `sql`.
- `params`: Optional list of bind values for `?` placeholders.

**Returns:** `{"columns": [...], "rows": [[...]], "row_count": N,
"truncated": bool}`. Rows are **lists**, not dicts, and are capped at 500.

**Safety:** the connection is opened `mode=ro` *and* the statement is validated
against a forbidden-keyword and multi-statement policy, so writes fail at two
independent layers. Verified in chunk 20 against a copy of a real 1833-scan
database: 17 mutation attempts — `DROP`, `DELETE`, `ATTACH`, stacked statements,
`PRAGMA journal_mode=WAL`, mixed case, comment-prefixed — all rejected, file
byte-identical afterwards.

The keyword scan reads the SQL code only, not string literals or comments, so a
search for the *text* of a forbidden word runs:
`SELECT * FROM findings WHERE message LIKE '%DROP%'`.

#### 4. `get_server_info`

Get server configuration and status.

**Returns:**

- `version`: the version of the JMo that is running, the one `jmo --version` prints
- `results_dir`, `repo_root`: the folders in use
- `total_findings`, `severity_distribution`
- `available_tools`: the scanners that have findings in these results
- `authentication_enforced`: always `false`
- `note`: a usage hint, or `error` in its place when there are no scan results

### Rate Limiting

Rate limiting uses a **token bucket algorithm** with burst capacity and sustained rate:

- **Burst Capacity:** Maximum requests allowed in a burst (default: 100)
- **Refill Rate:** Tokens added per second (default: 1.67 = 100 req/min)
- **One bucket per authenticated principal.** The key is the
  `(client_id, issuer, subject)` triple mcp's own `principal_components`
  returns, read from the request's auth context — so two users of one OAuth
  client get separate budgets whenever the token verifier supplies a subject.
  **Under stdio there is no principal**, so every request falls back to a
  single `anonymous` bucket. That is not a limitation there: each client spawns
  its own server subprocess, so one bucket per process is one bucket per
  client. It would matter only if several clients were pointed at one
  long-lived process, which requires an HTTP transport, which is where the
  per-principal keying takes effect.

  This line has been wrong in both directions. It originally claimed "Separate
  buckets for each client (by API key or IP)", which was false — every request
  was charged to a hardcoded `anonymous` bucket, and a second caller's *first
  ever* request was refused once the first had drained the budget. Chunk 20
  corrected it to describe the shared bucket; #952 then made the accounting
  real.

**Examples:**

```bash
# High-traffic production (1000 req/min)
export JMO_MCP_RATE_LIMIT_CAPACITY="1000"
export JMO_MCP_RATE_LIMIT_REFILL_RATE="16.67"

# Low-traffic development (10 req/min)
export JMO_MCP_RATE_LIMIT_CAPACITY="10"
export JMO_MCP_RATE_LIMIT_REFILL_RATE="0.167"

# Disable rate limiting (development only)
export JMO_MCP_RATE_LIMIT_ENABLED="false"
```

### Authentication — there is none

**The server does not authenticate callers, and no setting turns it on.** Every
client that can reach the process is trusted. Only rate limiting is enforced.

**What actually happens when you set `JMO_MCP_API_KEYS`:**

- The keys are SHA-256 hashed at server startup, and then never compared
  against anything. MCP's stdio transport gives the tool functions no request
  context, so there is no caller credential to compare them to.
- The server logs a `WARNING` saying so, and `get_server_info()` returns
  `authentication_enforced: false`. Check that field rather than inferring
  authentication from the presence of keys.
- The keys are read at **module import**. Setting the variable afterwards has
  no effect.

`jmo mcp-server --api-key <key>` sets `JMO_MCP_API_KEYS` for you. It used to set
`MCP_API_KEY`, which nothing read, while advertising itself as enabling
"production mode".

**Setting API Keys** (for the day a transport supplies caller identity — this
grants nothing today):

```bash
# Generate secure keys (example)
export JMO_MCP_API_KEYS="$(openssl rand -hex 32),$(openssl rand -hex 32)"

# Or use static keys
export JMO_MCP_API_KEYS="prod-key-1,prod-key-2,prod-key-3"
```

**Security Best Practices:**

- ✅ Use long, random keys (≥32 bytes)
- ✅ Rotate keys regularly (quarterly minimum)
- ✅ Store keys in environment variables, not files
- ✅ Use different keys per environment (dev/staging/prod)
- ❌ Never commit keys to version control

### Client Configuration

To use the JMo Security MCP server in Claude Code, add to `.mcp.json` in your project's root:

```json
{
  "mcpServers": {
    "jmo-security": {
      "command": "jmo",
      "args": ["mcp-server"],
      "env": {
        "MCP_RESULTS_DIR": "./results",
        "MCP_REPO_ROOT": ".",
        "JMO_MCP_RATE_LIMIT_ENABLED": "true",
        "JMO_MCP_RATE_LIMIT_CAPACITY": "100",
        "JMO_MCP_RATE_LIMIT_REFILL_RATE": "1.67"
      },
      "description": "JMo Security AI remediation orchestration"
    }
  }
}
```

### Troubleshooting

**Error:** `MCP SDK not installed` or `cannot import name 'TypeAdapter' from 'pydantic'`

**Automatic Detection:** When you run `jmo mcp-server`, it automatically detects missing dependencies and offers to install them:

```text
$ jmo mcp-server

⚠️  MCP requires pydantic v2+, but you have pydantic v1 installed.
   This is a common issue when other packages pin pydantic to v1.

Install pydantic>=2.11.0? [Y/n]: y

Installing pydantic>=2.11.0...
✓ pydantic>=2.11.0 installed successfully!

✗ Dependencies still not satisfied: pydantic_v1
  You may need to restart your terminal or check for conflicts.
  Run: pip check | grep pydantic
```

Run `jmo mcp-server` again: the running process still holds the old pydantic, and
the next start uses the new one. When stdin is not a terminal, as when a client
starts the server, nothing is installed and the command exits 1.

**Manual Installation (if auto-install fails):**

```bash
# Install MCP SDK
pip install 'jmo-security[mcp]'

# Upgrade pydantic to v2+ (required by MCP)
pip install 'pydantic>=2.11.0'

# Verify no conflicts
pip check | grep pydantic
```

**Note:** Some older packages may pin pydantic to v1. If you encounter conflicts, consider using a virtual environment specifically for MCP features.

**Error:** `No scan results found`

**Solution:** Run a scan first to generate `results/summaries/findings.json`:

```bash
jmo scan --repo .
```

**Error:** `Rate limit exceeded`

**Solution:** Increase capacity or wait for tokens to refill:

```bash
# Option 1: Increase capacity
export JMO_MCP_RATE_LIMIT_CAPACITY="200"

# Option 2: Disable temporarily (dev only)
export JMO_MCP_RATE_LIMIT_ENABLED="false"
```

### MCP Resource

JMo Security also exposes a resource for full finding context:

**`finding://{fingerprint}`** - Returns:

- Full CommonFinding object with all metadata
- Source code snippet (20 lines of context around the vulnerability)
- Compliance framework mappings (OWASP, CWE, NIST, PCI DSS, CIS, ATT&CK)
- Remediation guidance and references
- Tool-specific metadata (CVSS scores, confidence ratings)

**Example Usage:**

```text
@jmo-security Show context for finding fp-abc123
```

Returns structured data for AI-assisted triage.

### GitHub Copilot Integration

For VS Code users with GitHub Copilot, add JMo Security as an MCP server:

**`.vscode/mcp.json` in your workspace:**

```json
{
  "servers": {
    "jmo-security": {
      "command": "jmo",
      "args": ["mcp-server"],
      "env": {
        "MCP_RESULTS_DIR": "./results",
        "MCP_REPO_ROOT": "."
      }
    }
  }
}
```

**Usage in Copilot Chat:**

```text
"What are the CRITICAL findings?"
"Fix the SQL injection in src/api/db.py"
"Show compliance mappings for finding abc123"
```

### Security & Privacy

**What the Tools Can Write:**

- `mark_resolved` appends an expiring entry to `jmo.suppress.yml` under the
  repository root
- The other tools leave your project's files and the stored findings unchanged,
  and `apply_fix` only previews
- A query of the scan history can make SQLite create `history.db-wal` and
  `history.db-shm` beside the database

**Local Execution:**

- The server reads local files, and its tools make no network requests
- What a tool returns goes to your AI assistant
- A report, which `jmo scan` runs too, may use the network when it finds CVEs:
  it sends the CVE IDs that have no valid cached answer to FIRST.org (EPSS
  scores), and downloads CISA's KEV list unless its cached copy is still valid

**What the Server Reads:**

- Findings, from the results directory
- Source files, from the repository root only; a path that leaves it is refused
- Scan history, from `JMO_HISTORY_DB`, or `.jmo/history.db` under the repository
  root, or `.jmo/history.db` in the current folder

### AI Triage Workflow

**Example: Batch Triage with AI Assistance**

```text
# 1. Query high-priority findings
@jmo-security Show HIGH and CRITICAL findings in src/api/

# 2. Get context for specific finding
@jmo-security Get context for fingerprint abc123

# 3. Generate fix suggestion
@jmo-security Suggest a fix for the SQL injection in db.py:42

# 4. Preview fix (dry_run)
@jmo-security Apply fix with dry_run=true for finding abc123

# 5. Apply the patch yourself, then re-scan to confirm the fix.
#    If you decide not to fix it, record that instead:
@jmo-security Mark abc123 as risk_accepted with comment "Mitigated by WAF"
```

**CI/CD Integration Example:**

```yaml
# .github/workflows/security-triage.yml
- name: Run security scan
  run: |
    jmo scan --repo . --results-dir ./results

# The client starts the server itself, from its MCP configuration
- name: Generate triage summary
  run: |
    # Use Claude Code or similar to query findings
    claude "Summarize CRITICAL findings and suggest fixes"
```

---

## Third-Party MCP Servers

## Configuration Method

We use **project-scoped configuration** via `.mcp.json` for the following reasons:

- ✅ The template, `.mcp.json.example`, syncs via git; each machine keeps its own copy
- ✅ Consistent setup for all developers
- ✅ Version-controlled (via `.mcp.json.example`)
- ✅ Works seamlessly with Claude Code CLI

### Why Not VS Code Extensions?

VS Code marketplace has MCP server extensions, but they are:

- ❌ Not syncable across machines via git
- ❌ Installed per-machine, not per-project
- ❌ Less flexible for team collaboration

## Setup Instructions

### Prerequisites

1. **Node.js** >= v18.0.0 (for Context7 and Chrome DevTools)
2. **Docker** (for GitHub MCP server)
3. **GitHub Personal Access Token** set as `GH_TOKEN` environment variable (for GitHub MCP server)

### Step 1: Verify GitHub Token Environment Variable

This project uses the `GH_TOKEN` environment variable for GitHub authentication. Verify it's set:

```bash
# Verify token is set
echo $GH_TOKEN
```

If not set, create a GitHub Personal Access Token:

1. Go to GitHub Settings → Developer settings → Personal access tokens → Tokens (classic)
2. Click "Generate new token (classic)"
3. Select scopes:
   - `repo` (Full control of private repositories)
   - `read:org` (Read org and team membership)
   - `read:packages` (Download packages from GitHub Package Registry)
4. Copy the token and add to your shell environment:

**For bash/zsh** (`~/.bashrc` or `~/.zshrc`):

```bash
export GH_TOKEN="ghp_your_token_here"
```

**For fish** (`~/.config/fish/config.fish`):

```fish
set -gx GH_TOKEN "ghp_your_token_here"
```

Reload your shell or run `source ~/.bashrc` (or equivalent).

### Step 2: Copy and Configure MCP Files

```bash
cd /path/to/jmo-security-repo
cp .mcp.json.example .mcp.json
```

The template is already set up with all three third-party servers. **Note:** `.mcp.json` is gitignored to protect your tokens. Claude Code reads project-scoped servers from `.mcp.json` in the project's root.

### Step 3: Verify Setup

Claude Code will automatically detect `.mcp.json` in your project's root. To verify:

```bash
# List configured MCP servers
claude mcp list

# Get details about a specific server
claude mcp get context7
claude mcp get github
claude mcp get chrome-devtools
```

Alternatively, in Claude Code (VS Code or CLI), use:

```text
/mcp
```

## Usage

### Context7 - Up-to-Date Library Documentation

Context7 dynamically fetches **version-specific, up-to-date documentation** from official sources and injects it directly into your prompt context. This eliminates outdated API information and hallucinated functions.

#### How to Use Context7

Simply add "use context7" to your prompt when asking about external libraries:

```text
"How do I use pytest fixtures with tmp_path? use context7"
"What's the correct way to use subprocess.run securely? use context7"
"Show me the latest Trivy JSON output format. use context7"
```

#### Best Use Cases for This Project

Context7 is **particularly valuable** for:

1. **External Security Tool Integration**
   - "How do I parse the latest Semgrep SARIF output? use context7"
   - "What fields are available in Trivy JSON v2 schema? use context7"
   - "Show me Checkov's current CLI flags. use context7"

2. **Python Library Updates**
   - "What's new in pytest 8.x for fixtures? use context7"
   - "How do I use the latest jsonschema validation API? use context7"
   - "Show me PyYAML safe loading best practices. use context7"

3. **Docker/Container Tooling**
   - "What's the correct Dockerfile syntax for multi-stage Python builds? use context7"
   - "How do I configure GitHub Actions Docker builds? use context7"

4. **CI/CD Integration**
   - "Show me the latest GitHub Actions workflow syntax for matrix builds. use context7"
   - "How do I configure Codecov uploads with OIDC? use context7"

#### Important Limitations

⚠️ **Context7 only supports public libraries in its database.** It **cannot**:

- ❌ Upload your custom project documentation
- ❌ Index private repositories
- ❌ Learn from your CLAUDE.md or README.md
- ❌ Store project-specific patterns

**Your project's documentation (CLAUDE.md, USER_GUIDE.md, etc.) is already provided to Claude Code through conversation context and file reads - no MCP needed!**

#### Available Tools

Context7 provides two tools:

1. **`resolve-library-id`** - Converts library name to Context7 format
   - Example: "pytest" → "/pytest-dev/pytest"
   - Example: "semgrep" → "/semgrep/semgrep"

2. **`get-library-docs`** - Fetches documentation for specific library
   - Supports version-specific queries: "/vercel/next.js/v14.3.0"
   - Supports topic filtering: `topic: "hooks"`

#### When NOT to Use Context7

- ❌ "How does our adapter pattern work?" → Use `Read` tool on CLAUDE.md
- ❌ "Explain the two-phase architecture" → Already documented in project
- ❌ "Show me the CommonFinding schema" → Read docs/schemas/common_finding.v1.json
- ✅ "How does pytest parametrize work?" → use context7 (external library)

### GitHub MCP Server

Provides tools for GitHub operations. Example prompts:

```text
"List all open issues in this repository"
"Create a new issue titled 'Bug: test failure'"
"Show me the latest pull requests"
"Search for code containing 'CommonFinding'"
```

**Available Toolsets:**

- `context` - Repository context and file operations
- `repos` - Repository management
- `issues` - Issue tracking
- `pull_requests` - PR management
- `users` - User information

### Chrome DevTools

Enables browser automation and debugging. Example prompts:

```text
"Check the LCP of web.dev"
"Take a screenshot of the dashboard at localhost:8000"
"Analyze network requests for this page"
"Record a performance trace"
```

## Troubleshooting

### Context7 Not Working

**Error:** `Command not found: npx`

**Solution:** Install Node.js >= v18.0.0

```bash
# macOS
brew install node

# Ubuntu/Debian
curl -fsSL https://deb.nodesource.com/setup_18.x | sudo -E bash -
sudo apt-get install -y nodejs

# Verify
node --version  # Should be >= v18.0.0
```

### GitHub MCP Server Not Working

**Error:** `Cannot connect to the Docker daemon`

**Solution:** Install and start Docker

```bash
# macOS
brew install --cask docker
open /Applications/Docker.app

# Ubuntu/Debian
sudo apt-get update
sudo apt-get install docker.io
sudo systemctl start docker
sudo systemctl enable docker

# Add user to docker group (logout required)
sudo usermod -aG docker $USER
```

**Error:** `Authentication failed`

**Solution:** Check your GitHub token:

```bash
# Verify token is set
echo $GH_TOKEN

# If empty, add to your shell config and reload
```

### Chrome DevTools Not Working

**Error:** `Chrome not found`

**Solution:** Install Google Chrome

```bash
# macOS
brew install --cask google-chrome

# Ubuntu/Debian
wget https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb
sudo dpkg -i google-chrome-stable_current_amd64.deb
sudo apt-get install -f
```

### MCP Servers Not Detected

**Error:** `No MCP servers configured`

**Solution:**

1. Ensure `.mcp.json` exists in the project's root
2. Restart Claude Code / VS Code completely
3. Try using `/mcp` within Claude Code to see server status
4. Check VS Code Output panel (View → Output → select "MCP Servers") for error logs

## Multi-Computer Setup

Since `.mcp.json` is gitignored, you need to set it up on each machine:

1. Clone/pull the repository
2. Copy the configuration file:

   ```bash
   cp .mcp.json.example .mcp.json
   ```

3. Set `GH_TOKEN` environment variable
4. Restart VS Code
5. Verify with `/mcp` in Claude Code

The configuration is identical across machines, ensuring consistency.

## Security Considerations

- ✅ `.mcp.json` is gitignored to prevent token leaks
- ✅ `.mcp.json.example` is committed for reference
- ✅ GitHub token is stored in environment variables, not in files
- ✅ A pre-commit hook checks for private keys (not for GitHub tokens)

**Never commit `.mcp.json` or any file containing your GitHub token.**

## Advanced Configuration

### Customizing GitHub Toolsets

Edit `.mcp.json` to enable only specific GitHub toolsets:

```json
{
  "mcpServers": {
    "github": {
      "command": "docker",
      "args": [
        "run",
        "-i",
        "--rm",
        "-e",
        "GITHUB_PERSONAL_ACCESS_TOKEN",
        "-e",
        "GITHUB_TOOLSETS=repos,issues",
        "ghcr.io/github/github-mcp-server"
      ],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "${GH_TOKEN}",
        "GITHUB_TOOLSETS": "repos,issues"
      }
    }
  }
}
```

### Using a Different Chrome Profile

For Chrome DevTools with a specific user profile:

```json
{
  "mcpServers": {
    "chrome-devtools": {
      "command": "npx",
      "args": ["-y", "chrome-devtools-mcp@latest"],
      "env": {
        "CHROME_USER_DATA_DIR": "/path/to/chrome/profile"
      }
    }
  }
}
```

## Comparison: When to Use Each MCP

| Task | Best Tool | Example |
|------|-----------|---------|
| External library docs | Context7 | "Show me latest pytest fixtures API use context7" |
| Project documentation | Read tool | "Read CLAUDE.md to understand architecture" |
| GitHub operations | GitHub MCP | "Create an issue for adding a new tool adapter" |
| Dashboard testing | Chrome DevTools | "Screenshot dashboard with mobile viewport" |

## Additional Resources

- [MCP Official Documentation](https://modelcontextprotocol.io/)
- [Context7 GitHub](https://github.com/upstash/context7)
- [GitHub MCP Server](https://github.com/github/github-mcp-server)
- [Chrome DevTools MCP](https://github.com/ChromeDevTools/chrome-devtools-mcp)
- [Claude Code MCP Guide](https://docs.claude.com/en/docs/claude-code/mcp)

## Summary and Recommendations

### Quick Decision Guide

**Minimal Setup (Most Users):**

```json
{
  "mcpServers": {
    "context7": { /* ... */ },
    "github": { /* ... */ }
  }
}
```

✅ Context7 for external library docs
✅ GitHub for repo operations
⏩ Skip Chrome DevTools unless testing dashboard

**Full Setup (Heavy Development):**

```json
{
  "mcpServers": {
    "context7": { /* ... */ },
    "github": { /* ... */ },
    "chrome-devtools": { /* ... */ }
  }
}
```

✅ All three MCP servers enabled
✅ Useful for automated testing workflows

### Key Takeaways

1. **Context7 Limitations:**
   - ❌ Cannot upload custom project docs
   - ❌ Does not index private repos
   - ✅ Your project docs are already provided via CLAUDE.md and file reads!
   - ✅ Use only for external libraries (pytest, semgrep, trivy, etc.)

2. **When to Use Each:**
   - **Context7** → "How does pytest parametrize work? use context7"
   - **Read tool** → "Show me the CommonFinding schema" (project docs)
   - **GitHub MCP** → "Create an issue for adding support for a new scanner"

### Performance Tips

1. **Context7:** Use sparingly for external libs only
   - ✅ "How does semgrep SARIF work? use context7"
   - ❌ "How does our adapter pattern work?" (use Read instead)

2. **Combine Tools:** Use Read for project docs + Context7 for external
   - "Read CLAUDE.md for adapter pattern, then use context7 for pytest best practices"

## Support

For issues or questions:

1. Check this guide first
2. Review the troubleshooting section
3. Open an issue in the repository with details about your setup

---

## Related Documentation

**Core Guides:**

- [User Guide](USER_GUIDE.md) - Complete reference documentation
- [Results Guide](RESULTS_GUIDE.md) - Understanding scan output formats
- [Quick Start](../QUICKSTART.md) - 5-minute setup

**Historical and Analysis:**

- [Historical Storage Guide](HISTORY_GUIDE.md) - SQLite database for scan persistence
- [Trend Analysis Guide](TRENDS_GUIDE.md) - Statistical trend analysis over time
- [Machine-Readable Diffs Guide](DIFF_GUIDE.md) - Compare two scans

**Integration:**

- [CI/CD Integration](USER_GUIDE.md#cicd-pipeline-integration-strategy) - CI/CD integration help
- [Docker Guide](DOCKER_README.md) - Container deployment
- [SLSA Attestation Guide](SLSA_GUIDE.md) - Supply chain attestation

---

**Documentation Hub:** [docs/index.md](index.md) | **Project Home:** [README.md](../README.md)

**Last Updated:** February 2026
