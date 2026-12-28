# JMo Security + Claude Code Integration Guide

Complete guide for integrating JMo Security's MCP server with Claude Code
for AI-powered security remediation.

## Table of Contents

- [Overview](#overview)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Installation](#installation)
  - [Local Python Installation](#local-python-installation)
  - [Docker and WinGet](#docker-and-winget)
- [Configuration](#configuration)
- [Usage Examples](#usage-examples)
- [Troubleshooting](#troubleshooting)
- [Advanced Configuration](#advanced-configuration)

## Overview

JMo Security's MCP server enables Claude Code to:

- **Query security findings** from your scan results with filters
- **Analyze vulnerable code** with full source context
- **Suggest fixes** based on industry best practices
- **Track remediation status** across findings

**Architecture:**

```text
┌─────────────────┐     MCP Protocol      ┌──────────────────┐
│  Claude Code    │ ◄─────(stdio)───────► │  JMo MCP Server  │
│  (Terminal UI)  │                       │                  │
└─────────────────┘                       └──────────────────┘
                                                     │
                                                     ▼
                                          ┌──────────────────┐
                                          │  JMo Results     │
                                          │  - findings.json │
                                          │  - Source code   │
                                          └──────────────────┘
```

**Key Features:**

- **Terminal-native workflow** - Works seamlessly in your terminal with
  Claude Code

- **Context-aware suggestions** - AI analyzes 20 lines of context around
  each finding

- **Multi-framework compliance** - Maps findings to OWASP, CWE, NIST CSF,
  PCI DSS, CIS Controls, MITRE ATT&CK

- **Local or container scans** - The server runs from a local Python install and
  reads results that a local scan or a container scan wrote

## Prerequisites

### Required

1. **Claude Code CLI** - [Download from Anthropic](https://claude.ai/code)
2. **JMo Security scan results** - Run a scan first:

   ```bash
   # Run a scan to generate results
   jmo scan --repo .

   # Verify findings.json exists
   ls -la results/summaries/findings.json
   ```

3. **Python 3.12 to 3.14** with pip, or uv

### Verify Prerequisites

```bash
# Check Claude Code
claude --version
# Should show: claude-code v1.x.x or similar

# Check JMo results
ls results/summaries/findings.json
# Should exist after running a scan

# Check Python version (if using local installation)
python3 --version
# Should show: Python 3.12.x or higher
```

## Quick Start

**3-step setup for terminal-based AI remediation:**

1. **Install JMo Security** with MCP support (see below)
2. **Configure Claude Code** (add MCP server to config)
3. **Start using AI remediation** (query findings, get fixes)

## Installation

### Local Python Installation

**Using pip:**

```bash
# Install JMo Security with MCP support
pip install "jmo-security[mcp]"

# Verify installation
jmo --version
jmo mcp-server --help
```

**Using uv (recommended for faster installs):**

```bash
# Install uv if not already installed
curl -LsSf https://astral.sh/uv/install.sh | sh

# Create virtual environment and install
uv venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
uv pip install "jmo-security[mcp]"

# Verify installation
jmo mcp-server --help
```

**Configure Claude Code:**

Add to `.mcp.json` in your project's root:

```json
{
  "mcpServers": {
    "jmo-security": {
      "command": "jmo",
      "args": ["mcp-server", "--results-dir", "./results", "--repo-root", "."],
      "cwd": "${workspaceFolder}",
      "env": {
        "MCP_RESULTS_DIR": "${workspaceFolder}/results",
        "MCP_REPO_ROOT": "${workspaceFolder}"
      }
    }
  }
}
```

**Note:** Claude Code reads a project's servers from `.mcp.json` in the project's
root, under the key `mcpServers`. `claude_desktop_config.json` is the file of the
Claude Desktop app, another product.

### Docker and WinGet

**Docker:** The Docker image does not include MCP support. Install JMo with
`pip install "jmo-security[mcp]"` to run the MCP server; it can read results that
a container scan wrote:

```bash
# Scan in a container; the results land in ./results
docker run --rm \
  -v "$(pwd):/scan" \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results
```

**WinGet:** No release workflow of JMo submits a package to WinGet. On Windows,
install with pip or uv as above.

## Configuration

### Basic Configuration

**Minimal setup** (uses current directory):

```json
{
  "mcpServers": {
    "jmo-security": {
      "command": "jmo",
      "args": ["mcp-server"]
    }
  }
}
```

**Defaults:**

- `--results-dir` defaults to `./results`
- `--repo-root` defaults to `.` (current directory)
- JMo's messages are shown from `WARN` up; `--log-level INFO` or `DEBUG` shows more

### Custom Paths Configuration

**Custom results directory:**

```json
{
  "mcpServers": {
    "jmo-security": {
      "command": "jmo",
      "args": [
        "mcp-server",
        "--results-dir", "/path/to/custom/results",
        "--repo-root", "/path/to/your/repo"
      ]
    }
  }
}
```

### Environment Variables

**Available environment variables:**

| Variable | Description | Default |
|----------|-------------|---------|
| `MCP_RESULTS_DIR` | Path to results directory | `./results` |
| `MCP_REPO_ROOT` | Path to repository root | `.` |

JMo's log level is set with the option `--log-level`, not with a variable. The
rate limit is set with `JMO_MCP_RATE_LIMIT_*`: see
[MCP setup](../MCP_SETUP.md#environment-variables).

**Example with environment variables:**

```json
{
  "mcpServers": {
    "jmo-security": {
      "command": "jmo",
      "args": ["mcp-server", "--log-level", "DEBUG"],
      "env": {
        "MCP_RESULTS_DIR": "/custom/results",
        "MCP_REPO_ROOT": "/custom/repo"
      }
    }
  }
}
```

## Usage Examples

### Basic Workflow

**1. Run a security scan:**

```bash
# Navigate to your project
cd /path/to/your/project

# Run JMo scan
jmo scan --repo .

# Verify results
cat results/summaries/findings.json
```

**2. Start Claude Code:**

```bash
# Start Claude Code in your terminal
claude

# MCP server auto-connects
```

**3. Query findings in Claude Code:**

```text
You: Show me all HIGH security findings

Claude: [Uses JMo MCP server to query findings]

Found 3 HIGH findings:
1. SQL Injection in src/db.py:120
   - Tool: opengrep
   - CWE: CWE-89
   - Confidence: HIGH

2. Hardcoded AWS Credentials in config/settings.py:8
   - Tool: trufflehog
   - Rule: AWS
   - Verified: true

3. ...
```

### Advanced Queries

**Filter by severity:**

```text
You: Show HIGH and CRITICAL findings in the authentication module

Claude: [Queries with filters: severity=["HIGH", "CRITICAL"], path="auth/"]
```

**Get detailed finding context:**

````text
You: Show me the full context for finding fingerprint-abc123

Claude: [Uses finding:// resource to get source code + remediation]

Finding: CWE-79 XSS in src/app.js:42
Severity: HIGH
Tool: opengrep

Source Code Context (lines 22-62, shortened):
```javascript
app.get('/user', (req, res) => {
  const userInput = req.query.name;
  // Vulnerable line
  res.send(`<h1>Hello, ${userInput}!</h1>`);  // CWE-79: XSS
});
```

Remediation:

- Use a sanitization library like DOMPurify
- Encode user input before rendering
- Set Content-Security-Policy headers

References:

- <https://owasp.org/www-community/attacks/xss/>
- <https://cwe.mitre.org/data/definitions/79.html>

````

### Fix Suggestion Workflow

**Request AI-generated fix:**

```text
You: Suggest a fix for the XSS vulnerability in src/app.js:42

Claude: Here's a secure fix using output encoding:
```

```javascript
const escapeHtml = (unsafe) => {
  return unsafe
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
};

app.get('/user', (req, res) => {
  const userInput = req.query.name;
  const safeInput = escapeHtml(userInput);
  res.send(`<h1>Hello, ${safeInput}!</h1>`);
});
```

```text
This fix:

- Escapes HTML special characters
- Prevents script injection
- Maintains functionality
- Follows OWASP best practices

Confidence: 95%
```

### Bulk Analysis

**Analyze all findings by category:**

```text
You: Categorize all findings by OWASP Top 10 2021

Claude: [Queries all findings, groups by compliance.owaspTop10_2021]

OWASP Top 10 2021 Breakdown:
- A03:2021 (Injection): 12 findings
  - CWE-79 (XSS): 5 findings
  - CWE-89 (SQL Injection): 4 findings
  - CWE-78 (Command Injection): 3 findings

- A01:2021 (Broken Access Control): 8 findings
  - CWE-22 (Path Traversal): 5 findings
  - CWE-863 (Authorization Bypass): 3 findings

- A02:2021 (Cryptographic Failures): 6 findings
  - CWE-798 (Hardcoded Credentials): 4 findings
  - CWE-327 (Weak Crypto): 2 findings

Total: 26 findings across 3 OWASP categories
```

## Troubleshooting

### Connection Issues

**Problem:** Claude Code can't connect to MCP server

**Solutions:**

1. **Verify JMo installation:**

   ```bash
   jmo mcp-server --help
   # Should show usage without errors
   ```

2. **Check configuration file location:**

   ```bash
   # In your project's root
   cat .mcp.json
   ```

3. **Validate JSON syntax:**

   Use a JSON validator (e.g., `jq`) to check config:

   ```bash
   jq . < .mcp.json
   ```

4. **Test server manually:**

   ```bash
   jmo mcp-server --results-dir ./results --repo-root .
   # Should start without errors, press Ctrl+C to exit
   ```

### Missing Findings

**Problem:** "No findings found" but scan completed successfully

**Solutions:**

1. **Verify findings.json exists and has content:**

   ```bash
   cat results/summaries/findings.json
   # Should show a JSON object with "meta" and a "findings" list
   ```

2. **Check results directory path:**

   ```bash
   # In Claude Code config, verify paths match:
   ls -la ./results/summaries/findings.json
   ```

3. **Re-run scan:**

   ```bash
   jmo scan --repo . --human-logs
   ```

### Windows-Specific Issues

**Problem:** Path separators causing issues

**Solution:** Use forward slashes in config:

```json
{
  "args": ["mcp-server", "--results-dir", "./results", "--repo-root", "."]
}
```

**Problem:** WSL vs Windows paths

**Solution for WSL:**

```json
{
  "mcpServers": {
    "jmo-security": {
      "command": "wsl",
      "args": [
        "-e", "jmo", "mcp-server",
        "--results-dir", "/mnt/c/Users/You/projects/myapp/results",
        "--repo-root", "/mnt/c/Users/You/projects/myapp"
      ]
    }
  }
}
```

### Logging and Debugging

**Enable debug logging:**

```json
{
  "mcpServers": {
    "jmo-security": {
      "command": "jmo",
      "args": ["mcp-server", "--log-level", "DEBUG"]
    }
  }
}
```

**Check MCP server logs:**

```bash
# Logs go to stderr by default
jmo mcp-server 2> mcp-debug.log
```

## Advanced Configuration

### Multi-Repository Setup

**Managing multiple projects:**

Create project-specific configurations:

**Project 1 (web-app):**

```json
{
  "mcpServers": {
    "jmo-web-app": {
      "command": "jmo",
      "args": [
        "mcp-server",
        "--results-dir", "/path/to/web-app/results",
        "--repo-root", "/path/to/web-app"
      ]
    }
  }
}
```

**Project 2 (api-backend):**

```json
{
  "mcpServers": {
    "jmo-api-backend": {
      "command": "jmo",
      "args": [
        "mcp-server",
        "--results-dir", "/path/to/api-backend/results",
        "--repo-root", "/path/to/api-backend"
      ]
    }
  }
}
```

**Switch between projects in Claude Code:**

```text
You: Use jmo-web-app to show findings

Claude: [Connects to web-app MCP server]

You: Switch to jmo-api-backend

Claude: [Connects to api-backend MCP server]
```

### Authentication

The server does not authenticate callers, and no setting turns that on.
`jmo mcp-server --api-key <key>` registers a key that the server never checks. See
[Authentication](../MCP_SETUP.md#authentication--there-is-none).

### Custom Tool Selection

**Narrow the tool list before MCP analysis:**

```bash
# Set the tool list and per-tool options at the top level of jmo.yml
cat > jmo.yml <<EOF
tools: [opengrep, trufflehog, trivy]
threads: 8
timeout: 300
per_tool:
  opengrep:
    flags: ["--exclude", "tests/"]
EOF

# Run the scan (jmo.yml supplies the tool list)
jmo scan --repo .

# MCP server will use these results
```

### Continuous Scanning Workflow

**Automated scan + AI analysis:**

```bash
#!/bin/bash
# scan-and-analyze.sh

# 1. Run scan
jmo scan --repo .

# 2. Start Claude Code with MCP server
# (MCP server auto-starts via config)
claude

# 3. In Claude Code, run automated analysis:
# "Analyze all CRITICAL findings and suggest fixes"
```

### Integration with CI/CD

**GitHub Actions example:**

```yaml
name: Security Scan + AI Analysis

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Run JMo Security Scan
        run: |
          pip install "jmo-security[mcp]"
          jmo scan --repo .

      - name: Upload results
        uses: actions/upload-artifact@v7
        with:
          name: jmo-results
          path: results/summaries/

      - name: AI Analysis (Optional)
        run: |
          # Use Claude Code API (when available) to analyze findings
          # For now, results are available for manual review
          cat results/summaries/SUMMARY.md
```

## Next Steps

1. **Explore MCP Resources:**
   - [MCP Specification](https://spec.modelcontextprotocol.io/)
   - [Anthropic MCP SDK](https://github.com/anthropics/mcp-sdk-python)

2. **Customize Your Workflow:**
   - Narrow the tool list in `jmo.yml`
   - Set up automated scans
   - Integrate with your CI/CD pipeline

3. **Provide Feedback:**
   - Report issues: [GitHub Issues](https://github.com/jimmy058910/jmo-security-repo/issues)
   - Feature requests: [Discussions](https://github.com/jimmy058910/jmo-security-repo/discussions)

4. **Stay Updated:**
   - Follow [ROADMAP.md](../../ROADMAP.md) for upcoming features

---

**Related Documentation:**

- [GitHub Copilot Integration](./GITHUB_COPILOT.md) - Similar setup for VSCode users
- [User Guide](../USER_GUIDE.md) - Complete JMo Security reference
- [Docker Guide](../DOCKER_README.md) - Docker deployment deep-dive
- [Quick Start](../../QUICKSTART.md) - 5-minute setup guide
