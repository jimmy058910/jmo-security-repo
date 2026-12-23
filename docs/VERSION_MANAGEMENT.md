# Version Management Guide

**Status:** ✅ Implemented
**Related:** [ROADMAP.md](../ROADMAP.md), [Issue #46](https://github.com/jimmy058910/jmo-security-repo/issues/46), [Issue #12](https://github.com/jimmy058910/jmo-security-repo/issues/12)

## Table of Contents

- [Overview](#overview)
- [The 5-Layer System](#the-5-layer-system)
- [Unified CLI/Docker Versioning (v1.0.0)](#unified-clidocker-versioning-v100)
- [Quick Start](#quick-start)
- [Central Version Registry](#central-version-registry)
- [Automation Scripts](#automation-scripts)
- [CI/CD Integration](#cicd-integration)
- [Dependabot Configuration](#dependabot-configuration)
- [Monthly Update Workflow](#monthly-update-workflow)
- [Troubleshooting](#troubleshooting)

---

## Overview

JMo Security Suite uses a **5-layer version management system** to ensure Docker images and native installations always use the same tool versions. This prevents critical issues like the Trivy v0.58.1 → v0.67.2 discrepancy that caused 16 CVEs to be missed (see [ROADMAP.md](../ROADMAP.md)).

### Why This Matters

**Real-world impact:**

- **Before:** Docker Trivy v0.58.1 (9 weeks old) missed 1 CRITICAL + 7 HIGH CVEs
- **After:** Automated checks prevent version drift between the `Dockerfile` and the install scripts

### Key Components

1. **[versions.yaml](../versions.yaml)** — Single source of truth for all tool versions
2. **[update_versions.py](../scripts/dev/update_versions.py)** — Automation script for updates
3. **[maintenance.yml](../.github/workflows/maintenance.yml) (`check-versions` job)** — Weekly CI checks + issue creation
4. **[dependabot.yml](../.github/dependabot.yml)** — Python/Docker/Actions dependency updates
5. **Dockerfile sync** — Automated version propagation into the `Dockerfile`

---

## The 5-Layer System

### Layer 1: Central Version Registry

**[versions.yaml](../versions.yaml)** contains:

```yaml
python_tools:
  semgrep:
    version: "1.94.0"
    pypi_package: "semgrep"
    description: "Multi-language SAST scanner"
    critical: true

binary_tools:
  trivy:
    version: "0.67.2"
    github_repo: "aquasecurity/trivy"
    description: "Vulnerability/misconfig/secrets scanner"
    critical: true
```

**Fields:**

- `version`: Current pinned version (X.Y.Z format)
- `critical`: If `true`, updates required within 7 days
- `github_repo`: For binary releases (e.g., `owner/repo`)
- `pypi_package`: For Python packages
- `description`: Human-readable purpose
- `update_check`: Command to check for latest version

### Layer 2: Automated Version Checker

**[.github/workflows/maintenance.yml](../.github/workflows/maintenance.yml) (`check-versions` job)**

Runs weekly (Sunday 00:00 UTC) to:

- ✅ Check for latest tool versions via GitHub/PyPI APIs
- ✅ Detect Trivy version mismatches between the `Dockerfile` and `versions.yaml` (critical)
- ✅ Create GitHub issues for outdated CRITICAL tools (auto-labeled)
- ✅ Validate Dockerfile consistency (no hardcoded versions)

### Layer 3: Dockerfile Build-Time Variables

The `Dockerfile` uses parameterized versions:

```dockerfile
# ✅ CORRECT: Read from ARG/ENV
RUN TRIVY_VERSION="0.69.3" && \
    TRIVY_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "ARM64" || echo "64bit") && \
    sh /image-downloads/fetch_image_download.sh "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" \
    /tmp/trivy.tar.gz && \
    gzip -t /tmp/trivy.tar.gz && \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy

# ❌ WRONG: Hardcoded version
RUN curl -sSL "https://github.com/aquasecurity/trivy/releases/download/v0.67.2/..."
```

**Benefit:** Single command updates every pinned version in the `Dockerfile`

### Layer 4: Update Automation Script

**[scripts/dev/update_versions.py](../scripts/dev/update_versions.py)**

```bash
# Check for updates
python3 scripts/dev/update_versions.py --check-latest

# Update specific tool
python3 scripts/dev/update_versions.py --tool trivy --version 0.68.0

# Sync the Dockerfile
python3 scripts/dev/update_versions.py --sync

# Generate report
python3 scripts/dev/update_versions.py --report
```

### Layer 5: Dependabot Configuration

**[.github/dependabot.yml](../.github/dependabot.yml)**

Tracks:

- ✅ Python packages (via `pip` ecosystem)
- ✅ Docker base images (`ubuntu:22.04`)
- ✅ GitHub Actions versions

**Does NOT track:**

- ❌ Binary tools (trivy, trufflehog, syft) — use `update_versions.py` instead

---

## Unified CLI/Docker Versioning (v1.0.0)

Starting with v1.0.0, CLI and Docker tool installations use the **same pinned versions** from `versions.yaml`. This ensures reproducible scans regardless of installation method.

### What Changed

**Before v1.0.0:**

| Method | Tool Versions | Problem |
|--------|--------------|---------|
| Docker | Pinned (hardcoded in Dockerfile) | Deterministic |
| CLI (`jmo tools install`) | Latest from GitHub | Non-reproducible |

**After v1.0.0:**

| Method | Tool Versions | Benefit |
|--------|--------------|---------|
| Docker | Pinned from versions.yaml | Deterministic |
| CLI (`jmo tools install`) | Pinned from versions.yaml | **Now deterministic!** |

### Version Drift Detection

JMo now detects when installed tool versions don't match `versions.yaml`:

```bash
# Check version status
jmo tools check

# View drift details
jmo tools outdated

# Update tools to match versions.yaml
jmo tools update
```

### Pre-Scan Version Checks

JMo automatically checks for version drift before scans:

| Context | Behavior | Rationale |
|---------|----------|-----------|
| `jmo scan` (CLI) | **Warn** — logs warning, continues | Non-blocking for speed |
| `jmo wizard` | **Interactive** — prompts user | Users already in guided flow |
| `jmo ci --strict-versions` | **Fail** — exits with error | Reproducibility required |
| Docker container | **N/A** — tools baked in | Already deterministic |

**Example output (version drift detected):**

```text
WARNING: Version drift detected for 2 tool(s):
  trivy: installed=0.57.0 expected=0.67.2 [CRITICAL]
  semgrep: installed=1.90.0 expected=1.94.0

Run 'jmo tools update' to synchronize versions
```

### CI Strict Mode

For CI/CD pipelines requiring reproducibility:

```bash
# Fail if versions don't match versions.yaml
jmo ci --repo . --strict-versions --fail-on HIGH

# Example GitHub Actions usage
- name: Security Scan (Strict)
  run: jmo ci --repo . --strict-versions --fail-on HIGH
```

**Exit codes:**

- `0` — Scan completed, no findings above threshold
- `1` — Version drift detected (with `--strict-versions`) OR findings above threshold

### Migration from Pre-v1.0.0

If you installed tools before v1.0.0:

```bash
# Step 1: Check current state
jmo tools check

# Step 2: Update all tools to versions.yaml
jmo tools update

# Step 3: Verify
jmo tools check
```

---

## Quick Start

### Check Current Versions

```bash
# View all tool versions
python3 scripts/dev/update_versions.py --report

# Check for available updates
python3 scripts/dev/update_versions.py --check-latest
```

### Update a Tool

```bash
# 1. Update versions.yaml
python3 scripts/dev/update_versions.py --tool trivy --version 0.68.0

# 2. Sync the Dockerfile, and the sha256 of each file it downloads from a GitHub release
python3 scripts/dev/update_versions.py --sync

# 3. Verify changes
git diff Dockerfile scripts/dev/image_downloads.sha256

# 4. Test locally
make docker-build

# 5. Commit
git add versions.yaml Dockerfile scripts/dev/image_downloads.sha256
git commit -m "deps(tools): update trivy to v0.68.0"
```

**`--sync` writes the sha256 values too.** The image build compares each
program it downloads from a GitHub release with the sha256 that
[image_downloads.sha256](../scripts/dev/image_downloads.sha256) has for its URL, and stops
when the two differ or the URL has no line there. `--sync` writes that file from the
download steps of the `Dockerfile`: one line for each URL they give for amd64 and arm64.
A download step is written in one fixed form, as in the
[example above](#layer-3-dockerfile-build-time-variables), and `--sync` refuses a
`Dockerfile` in which a line that names a GitHub release file, the download script or the
table has another form. A URL that has a line keeps it. For a URL without one, after a new
version or for a new tool, it asks GitHub for the sha256, once per release, so it needs
the `gh` CLI, signed in; when every URL has a line, it asks for nothing. A line whose URL
no step gives is left out.

If `--sync` refuses a line of the `Dockerfile` or of the table, or cannot get a value, it
names the line or the URL, writes neither file, and exits 1. If it says that a release has
no file of that name, correct the URL in the download step and run it again. If a write
fails, it exits 1 as well: each of the two files is whole then, and has its old content
unless a message says that it has its new content. That message also names the file that
has the old one, if there was one.

**ShellCheck needs one more step.** Its project publishes no checksum file, so
`jmo tools install` checks the download against sha256 values pinned in
`PINNED_SHA256` ([install_config.py](../scripts/core/install_config.py)), by file name,
and each name carries the version. When `update_versions.py` changes the ShellCheck
version, it prints the files to hash; it writes no hashes itself, and `--sync` writes only
those of the image, into `image_downloads.sha256`. For that list it needs
`requests`, which the workflows install: without it, it changes the version, warns that it
could not read the pins, and prints no list. Until the new values are there,
`jmo tools install shellcheck` refuses the download, and
`tests/unit/test_tool_installer_checksums.py` is the test that fails.

The weekly update pull request does not move ShellCheck while its version is `0.x`: it
runs `--update-all --level=minor`, and the script counts every change of a `0.x` version
as major. ShellCheck moves when someone updates it by hand, as above, or runs
`--update-all` at its default level. Whoever does that adds the new values in the same
change.

The release preparation ([RELEASE.md](RELEASE.md)) runs `--update-all` at that level, so
its pull request moves ShellCheck when there is a newer release. It changes the version in
`versions.yaml` and the `Dockerfile` and leaves `PINNED_SHA256` as it was; the log of its
step "Update ALL tools to latest versions" lists the files to hash. Add the new values to
that pull request before you merge it: until then the test above fails on it. If the
latest version of any tool cannot be looked up, the preparation stops and opens no pull
request.

### Validate Consistency

```bash
# Dry-run check (CI uses this)
python3 scripts/dev/update_versions.py --sync --dry-run

# Exit code 0 = in sync, 1 = out of sync (or a workflow hard-codes a tool version)
echo $?
```

The GitHub workflows hold no tool versions to keep in sync: their install steps
read `versions.yaml` at run time through `scripts/dev/tool_pins.py`. The weekly
tool-update job cannot push changes to `.github/workflows/`, so a version copied
into a workflow is one it could never update.

---

## Central Version Registry

### File Structure

**[versions.yaml](../versions.yaml)** has 4 main sections:

```yaml
schema_version: "1.0"

# Python packages installed via pip/pipx
python_tools:
  semgrep: { version: "1.94.0", pypi_package: "semgrep", critical: true }
  checkov: { version: "3.2.255", pypi_package: "checkov", critical: true }
  ruff: { version: "0.14.0", pypi_package: "ruff", critical: false }

# Binary releases from GitHub
binary_tools:
  trufflehog:
    version: "3.84.2"
    github_repo: "trufflesecurity/trufflehog"
    release_pattern: "trufflehog_{version}_linux_{arch}.tar.gz"
    architectures: { amd64: "amd64", arm64: "arm64" }
    critical: true

  trivy:
    version: "0.67.2"
    github_repo: "aquasecurity/trivy"
    release_pattern: "trivy_{version}_Linux-{arch}.tar.gz"
    architectures: { amd64: "64bit", arm64: "ARM64" }
    critical: true
    notes: "CRITICAL: Outdated versions miss CVEs (ROADMAP #14)"

  syft: { version: "1.18.1", github_repo: "anchore/syft", critical: true }
  hadolint: { version: "2.12.0", github_repo: "hadolint/hadolint", critical: false }
  shfmt: { version: "3.8.0", github_repo: "mvdan/sh", critical: false }

# Special installation tools
special_tools:
  zap:
    version: "2.15.0"
    github_repo: "zaproxy/zaproxy"
    release_pattern: "ZAP_{version}_Linux.tar.gz"
    critical: true
    installation: "tar.gz with Java dependency"

# Docker base images
docker_images:
  ubuntu: { version: "22.04", registry: "docker.io", image: "ubuntu" }

# Update policies
update_policies:
  critical_tools: [trivy, trufflehog, semgrep, checkov, zap, syft]
  description: "Critical tools must be updated within 7 days of new release"
  automated_check_schedule: "Weekly (Sunday 00:00 UTC)"
  manual_review_schedule: "First Monday of each month"

# Audit trail
version_history:
  - date: "2025-01-16"
    action: "Initial version registry created"
    updated_by: "automation"
    notes: "Fixed Trivy 0.58.1 → 0.67.2 inconsistency"
```

### Critical vs. Non-Critical Tools

**Critical tools** (update within 7 days):

- Security scanners: trivy, trufflehog, semgrep, checkov, syft, zap
- Impact: Outdated versions miss vulnerabilities/secrets

**Non-critical tools** (update monthly):

- Linters: ruff, hadolint, shfmt
- Impact: Lower risk if outdated

---

## Automation Scripts

### update_versions.py Usage

```bash
# === Checking for Updates ===

# Check all tools for updates
python3 scripts/dev/update_versions.py --check-latest
# Exit 0 = every lookup that was tried succeeded; a warning names a tool with no source
# Exit 3 = a lookup failed; the last line names the tools

# Check outdated + create GitHub issues (CI uses this)
python3 scripts/dev/update_versions.py --check-outdated --create-issues

# === Updating Tools ===

# Update a single tool
python3 scripts/dev/update_versions.py --tool trivy --version 0.68.0
# Output: Updated trivy: 0.67.2 → 0.68.0

# Update multiple tools (run sequentially)
python3 scripts/dev/update_versions.py --tool semgrep --version 1.95.0
python3 scripts/dev/update_versions.py --tool checkov --version 3.2.260

# === Syncing the Dockerfile ===

# Apply versions.yaml to the Dockerfile
python3 scripts/dev/update_versions.py --sync
# Output: Updated Dockerfile

# Dry-run check (CI validation)
python3 scripts/dev/update_versions.py --sync --dry-run
# Exit 0 = in sync, 1 = out of sync

# === Reporting ===

# Generate version report
python3 scripts/dev/update_versions.py --report
```

**Output Example:**

```text
================================================================================
JMo Security Suite - Version Consistency Report
================================================================================

Python Tools:
--------------------------------------------------------------------------------
  semgrep         v1.94.0       🔴 CRITICAL
                → Multi-language SAST scanner
  checkov         v3.2.255      🔴 CRITICAL
                → IaC security scanner
  ruff            v0.14.0       ⚪ Normal
                → Python linter and formatter

Binary Tools:
--------------------------------------------------------------------------------
  trufflehog      v3.84.2       🔴 CRITICAL
                → Verified secrets scanner (primary)
  syft            v1.18.1       🔴 CRITICAL
                → SBOM generator
  trivy           v0.67.2       🔴 CRITICAL
                → Vulnerability/misconfig/secrets scanner
  hadolint        v2.12.0       ⚪ Normal
                → Dockerfile linter
```

### Exit Codes

- `0` — Success
- `1` — Validation errors or version mismatch detected
- `2` — Missing dependencies (PyYAML, gh CLI)

---

## CI/CD Integration

### Weekly Version Check Workflow

**[.github/workflows/maintenance.yml](../.github/workflows/maintenance.yml) (`check-versions` job)**

**Trigger:** Weekly (Sunday 00:00 UTC) + manual dispatch

**Jobs:**

1. **check-versions**
   - Checks latest versions via GitHub/PyPI APIs
   - Generates version report
   - Creates GitHub issues for outdated CRITICAL tools
   - Validates Dockerfile sync with versions.yaml

2. **check-dockerfile-consistency**
   - Scans for hardcoded versions in the `Dockerfile`
   - Checks the Trivy version in the `Dockerfile` (critical)
   - Fails on mismatch

3. **check-python-deps**
   - Checks PyPI for security tool updates (semgrep, checkov, ruff)
   - Creates notices for available updates

### Manual Trigger

```bash
# Trigger from GitHub UI: Actions → Version Consistency Check → Run workflow

# Or via GitHub CLI:
gh workflow run maintenance.yml -f task=check-versions
```

### CI Validation

All PRs automatically validate:

```bash
# In .github/workflows/ci.yml (quick-checks job)
python3 scripts/dev/update_versions.py --sync --dry-run || exit 1
```

### Strict Version Enforcement (v1.0.0)

For reproducible CI builds, use `--strict-versions`:

```yaml
# .github/workflows/security-scan.yml
- name: Security Scan (Reproducible)
  run: |
    jmo tools check
    jmo ci --repo . --strict-versions --fail-on HIGH
```

This ensures scans use exactly the versions specified in `versions.yaml`.

---

## Dependabot Configuration

**[.github/dependabot.yml](../.github/dependabot.yml)** handles:

### Python Dependencies

```yaml
- package-ecosystem: "pip"
  directory: "/"
  schedule:
    interval: "weekly"
    day: "monday"
  groups:
    development-dependencies:
      patterns: ["pytest*", "ruff*"]
      update-types: ["minor", "patch"]
```

**Tracks:** `pyproject.toml` + `uv.lock` (pytest, coverage, ruff, etc.)
**Does NOT track:** Security tools in the `Dockerfile` (use update_versions.py)

### Docker Base Images

```yaml
- package-ecosystem: "docker"
  directory: "/"
  schedule:
    interval: "weekly"
    day: "monday"
```

**Tracks:** `ubuntu:22.04` in FROM statements
**Does NOT track:** Binary tools installed in RUN layers

### GitHub Actions

```yaml
- package-ecosystem: "github-actions"
  directory: "/"
  schedule:
    interval: "weekly"
    day: "monday"
  groups:
    github-actions:
      patterns: ["*"]
      update-types: ["patch"]
```

**Tracks:** `actions/checkout@v7`, `actions/setup-python@v7`, etc.

### Review Process

1. Dependabot creates PR weekly (Monday 04:00 UTC)
2. Auto-labels: `dependencies`, `python|docker|ci`
3. Auto-requests review from `jimmy058910`
4. Groups minor/patch updates to reduce noise

---

## Monthly Update Workflow

**Recommended process** (first Monday of each month):

### Step 1: Check for Updates

```bash
# Get latest versions
python3 scripts/dev/update_versions.py --check-latest

# Example output:
# [warn] trivy: 0.67.2 → 0.68.0 (UPDATE AVAILABLE)
# [warn] semgrep: 1.94.0 → 1.95.1 (UPDATE AVAILABLE)
# [ok] trufflehog: 3.84.2 (latest)
```

### Step 2: Review Release Notes

For each outdated CRITICAL tool:

```bash
# Trivy
gh release view v0.68.0 --repo aquasecurity/trivy

# Semgrep
gh release view v1.95.1 --repo semgrep/semgrep

# Checkov
pip show checkov  # Check changelog URL
```

**Prioritize:**

- 🔴 Security fixes (CVE patches, false positive reductions)
- 🟡 New detection rules (SAST/secrets/IaC)
- ⚪ Features (new scan types, performance)

### Step 3: Update and Test

```bash
# Update critical tools first
python3 scripts/dev/update_versions.py --tool trivy --version 0.68.0
python3 scripts/dev/update_versions.py --tool semgrep --version 1.95.1

# Sync the Dockerfile
python3 scripts/dev/update_versions.py --sync

# Build and test locally
make docker-build

# Run smoke tests
docker run --rm ghcr.io/jimmy058910/jmo-security:latest --help
docker run --rm ghcr.io/jimmy058910/jmo-security:latest scan --help

# Test actual scanning
docker run --rm -v $(pwd):/scan \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results --tools trivy opengrep
```

### Step 4: Commit and Release

```bash
# Commit version updates
git add versions.yaml Dockerfile scripts/dev/image_downloads.sha256
git commit -m "deps(tools): update trivy v0.68.0, semgrep v1.95.1

- trivy: 0.67.2 → 0.68.0 (CVE database updates)
- semgrep: 1.94.0 → 1.95.1 (new SAST rules)

Related: ROADMAP #14, Issue #46"

# Push and create PR
git push origin feature/update-tools-jan-2025
gh pr create --title "deps(tools): monthly tool updates (Jan 2025)"
```

### Step 5: Monitor CI

Wait for:

- ✅ ci.yml's `quick-checks` runs `update_versions.py --sync --dry-run` (the `Dockerfile` against `versions.yaml`; maintenance.yml's `check-versions` runs it only on Sunday's cron, against `main`)
- ✅ ci.yml tests pass (Ubuntu/macOS/Windows × Python 3.12/3.13)
- ✅ Docker builds succeed (multi-arch: amd64, arm64)

---

## Troubleshooting

### "Dockerfile is out of sync with versions.yaml"

**Cause:** Manual edits to the `Dockerfile` without updating versions.yaml

**Fix:**

```bash
# Check what's out of sync
python3 scripts/dev/update_versions.py --sync --dry-run

# Apply versions.yaml to the Dockerfile
python3 scripts/dev/update_versions.py --sync
```

### "CRITICAL: Trivy version mismatch detected"

**Cause:** The Trivy version in the `Dockerfile` differs from `versions.yaml`

**Fix:**

```bash
# Check current state
grep "TRIVY_VERSION" Dockerfile

# Update versions.yaml
python3 scripts/dev/update_versions.py --tool trivy --version 0.68.0

# Sync the Dockerfile
python3 scripts/dev/update_versions.py --sync

# Verify
grep "TRIVY_VERSION" Dockerfile
```

### "Failed to check latest version"

**Cause:** GitHub rate limiting or missing `gh` CLI

**Fix:**

```bash
# Install GitHub CLI
brew install gh  # macOS
sudo apt install gh  # Ubuntu

# Authenticate
gh auth login

# Retry
python3 scripts/dev/update_versions.py --check-latest
```

### Dependabot PR Conflicts

**Cause:** Dependabot updated Python package, but versions.yaml outdated

**Fix:**

```bash
# Merge Dependabot PR first
gh pr merge <PR-number> --squash

# Update versions.yaml to match
python3 scripts/dev/update_versions.py --tool semgrep --version 1.95.0

# Sync the Dockerfile
python3 scripts/dev/update_versions.py --sync
```

---

## Related Documentation

- [ROADMAP.md](../ROADMAP.md) — Project roadmap and shipped features
- [Issue #46](https://github.com/jimmy058910/jmo-security-repo/issues/46) — Tool version consistency tracking
- [Issue #12](https://github.com/jimmy058910/jmo-security-repo/issues/12) — Dependency locking & updates
- [CLAUDE.md](../CLAUDE.md) — AI assistant development guidance

---

## Quick Reference

```bash
# === Daily Operations ===
python3 scripts/dev/update_versions.py --report          # View current versions
python3 scripts/dev/update_versions.py --check-latest    # Check for updates

# === CLI Tool Management (v1.0.0) ===
jmo tools check                                          # Check tool status
jmo tools outdated                                       # View version drift
jmo tools update                                         # Update to versions.yaml

# === Update Workflow ===
python3 scripts/dev/update_versions.py --tool <name> --version <X.Y.Z>
python3 scripts/dev/update_versions.py --sync
git add versions.yaml Dockerfile scripts/dev/image_downloads.sha256
git commit -m "deps(tools): update <name> to vX.Y.Z"

# === CI Validation ===
python3 scripts/dev/update_versions.py --sync --dry-run  # Check consistency
jmo ci --repo . --strict-versions --fail-on HIGH         # Reproducible CI scan

# === Advanced ===
python3 scripts/dev/update_versions.py --check-outdated --create-issues  # Auto-issue
```

---

**Last Updated:** February 2026
**Maintainer:** jimmy058910

**Documentation Hub:** [docs/index.md](index.md) | **Project Home:** [README.md](../README.md)
