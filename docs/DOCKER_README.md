# Docker Guide - Complete Reference

**Zero-installation security scanning using Docker containers.**

All security tools pre-installed and ready to use. Perfect for beginners, CI/CD pipelines, and production environments.

**Note:** Docker users do NOT need to use `jmo tools` commands to install any scanner - every tool binary is pre-installed in the image. The `jmo tools` command is for native/pip installations only. See [User Guide: Tool Management](USER_GUIDE.md#tool-management) for native tool management. **One exception:** osv-scanner's offline vulnerability databases are not baked into the image, so `jmo tools update` still has a job to do in a container - see [osv-scanner's Offline Databases](#osv-scanners-offline-databases) below.

---

## Table of Contents

- [Quick Start (Absolute Beginners)](#quick-start-absolute-beginners)
- [The Image](#the-image)
- [Basic Usage](#basic-usage)
- [CI/CD Integration](#cicd-integration)
- [Advanced Configuration](#advanced-configuration)
- [Docker Compose](#docker-compose)
- [Trend Analysis with Docker](#trend-analysis-with-docker)
- [Troubleshooting](#troubleshooting)
- [Building the Image from Source](#building-the-image-from-source)
- [Building Custom Images](#building-custom-images)
- [Security Considerations](#security-considerations)

---

## Quick Start (Absolute Beginners)

**Never used Docker or security scanners before? Follow these steps:**

### Step 1: Install Docker (One-Time Setup)

#### Windows

1. Download Docker Desktop: <https://www.docker.com/products/docker-desktop>
2. Run the installer and follow the wizard (accept defaults)
3. Restart your computer when prompted
4. Open Docker Desktop and wait for the green icon in taskbar
5. Verify in PowerShell or Command Prompt:

   ```powershell
   docker --version
   ```

   Expected: `Docker version XX.X.X`

#### macOS

1. Download Docker Desktop: <https://www.docker.com/products/docker-desktop>
2. Open the `.dmg` file and drag Docker to Applications
3. Launch Docker from Applications folder
4. Wait for Docker to start (whale icon in menu bar)
5. Verify in Terminal:

   ```bash
   docker --version
   ```

   Expected: `Docker version XX.X.X`

#### Linux (Ubuntu/Debian)

```bash
# Update package list
sudo apt-get update

# Install Docker
sudo apt-get install -y docker.io

# Add your user to docker group (avoid sudo)
sudo usermod -aG docker $USER

# Log out and log back in for changes to take effect
```

Verify after logging back in:

```bash
docker --version
```

Expected: `Docker version XX.X.X`

### Step 2: Pull the JMo Security Image (One-Time)

#### Registry Options

We publish to three Docker registries:

**Amazon ECR Public - Recommended for AWS Users:**

```bash
docker pull public.ecr.aws/m2d8u2k1/jmo-security:latest
```

- ✅ **Unlimited pulls** (no rate limits)
- ✅ **Best for AWS** (ECS/EKS native integration)
- ✅ **Faster pulls in AWS** (geographic distribution)
- ✅ **Multi-arch support** (amd64 + arm64)
- ✅ **Free for all users**

**GitHub Container Registry (GHCR) - Recommended for General Use:**

```bash
docker pull ghcr.io/jimmy058910/jmo-security:latest
```

- ✅ **Unlimited pulls** (no rate limits)
- ✅ **Best for CI/CD** (production-grade)
- ✅ **Multi-arch support** (amd64 + arm64)
- ✅ **Free for all users**

**Docker Hub:**

```bash
docker pull jmogaming/jmo-security:latest
```

- ✅ **Traditional registry** (familiar to Docker users)
- ✅ **Higher discoverability** (appears in Docker Hub search)
- ⚠️ **Rate limits:** 200 pulls per 6 hours (free tier)

**Recommendation:**

- **AWS users:** Use ECR Public for faster pulls and native AWS integration
- **General users:** Use GHCR for unlimited pulls without rate limits
- **Docker Hub users:** Use Docker Hub for familiarity and discoverability

**Download info:**

- Time: 1-3 minutes (depending on internet speed)
- Size: about 2 GB compressed, more once unpacked (2,033 MiB compressed, measured on the image of release 1.0.8 for linux/amd64, which carried more tools)
- One-time download - future runs are instant!

### Step 3: Run Your First Scan

#### Scan Current Directory (Easiest)

```bash
# Navigate to your project
cd /path/to/your/project

# Run the scan (Linux/macOS/WSL - use quoted $(pwd))
# Option 1: ECR Public (recommended for AWS users)
docker run --rm -v "$(pwd):/scan" public.ecr.aws/m2d8u2k1/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results --human-logs

# Option 2: GitHub Container Registry (recommended for general users)
docker run --rm -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results --human-logs
```

**What this command does:**

- `docker run` - Run a container
- `--rm` - Auto-remove container when done
- `-v "$(pwd):/scan"` - Mount current directory into container at `/scan` (quotes handle spaces in paths)
- `ghcr.io/jimmy058910/jmo-security:latest` - Our security image
- `scan` - Run a security scan
- `--repo /scan` - Scan the mounted directory
- `--results-dir /scan/results` - Save results to `results` folder
- `--human-logs` - Show readable progress messages

Every scanner in the image is considered, and the repository's content decides which ones run. See [Tools](TOOLS.md#when-each-tool-runs).

#### Windows PowerShell (Use This Syntax)

```powershell
docker run --rm -v "${PWD}:/scan" ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan --results-dir /scan/results --human-logs
```

**Important:** Windows users must use `${PWD}` (with curly braces) and quotes.

#### Cross-Platform Quick Reference

| Platform | Volume Mount Syntax | Example |
|----------|---------------------|---------|
| **Linux/macOS/WSL/Git Bash** | `"$(pwd):/scan"` | `docker run -v "$(pwd):/scan" ...` |
| **Windows PowerShell 5.1+** | `"${PWD}:/scan"` | `docker run -v "${PWD}:/scan" ...` |
| **Windows CMD** | `"%CD%:/scan"` | `docker run -v "%CD%:/scan" ...` |

#### Recommended: Use the jmo-docker Wrapper (Windows)

For the easiest experience on Windows, use our wrapper scripts that handle path conversion automatically:

**Download the wrapper (one-time setup):**

```powershell
# PowerShell - download to your PATH or project
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/jimmy058910/jmo-security-repo/main/packaging/scripts/jmo-docker.ps1" -OutFile "jmo-docker.ps1"

# Or for CMD users
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/jimmy058910/jmo-security-repo/main/packaging/scripts/jmo-docker.cmd" -OutFile "jmo-docker.cmd"
```

**Then simply run:**

```powershell
# PowerShell
.\jmo-docker.ps1 scan --repo /scan

# CMD
jmo-docker scan --repo /scan

# Git Bash (if you downloaded the bash version)
./jmo-docker scan --repo /scan
```

**What the wrapper does automatically:**

- Sets `MSYS_NO_PATHCONV=1` (fixes Git Bash path issues)
- Mounts your current directory to `/scan`
- Mounts `.jmo/` for scan history persistence
- Passes all your arguments to Docker

This gives you a CLI-like experience with zero path headaches!

**Why quotes matter:** Paths with spaces (e.g., `C:\My Projects\`) will fail without quotes.

### Step 4: View Your Results

After the scan completes (typically 2-5 minutes), open the results:

**HTML Dashboard (Interactive):**

```bash
# macOS
open results/summaries/dashboard.html

# Linux
xdg-open results/summaries/dashboard.html

# Windows
start results\summaries\dashboard.html
```

**Text Summary:**

```bash
# macOS/Linux
cat results/summaries/SUMMARY.md

# Windows
type results\summaries\SUMMARY.md
```

**Results Structure:**

```text
results/
├── individual-repos/
│   └── scan/                  # Named after the scanned folder, /scan
│       ├── trufflehog.json    # Secrets scan (working tree)
│       ├── opengrep.json      # SAST results
│       ├── trivy.json         # Vulnerabilities
│       └── ...
└── summaries/
    ├── dashboard.html         # Interactive dashboard
    ├── SUMMARY.md             # Text summary
    ├── findings.json          # Machine-readable
    └── findings.sarif         # For GitHub/GitLab
```

### Understanding Severity Levels

| Severity | Meaning | Action Required |
|----------|---------|-----------------|
| **CRITICAL** | Immediate security risk (e.g., a dependency with a critical known vulnerability) | Fix immediately |
| **HIGH** | Serious issue (e.g., a leaked secret, SQL injection, XSS) | Fix within 1 week |
| **MEDIUM** | Moderate risk (e.g., weak crypto) | Fix within 1 month |
| **LOW** | Minor issue (e.g., info disclosure) | Fix when convenient |
| **INFO** | Informational (e.g., deprecated APIs) | Optional improvement |

---

## The Image

JMo Security publishes **one Docker image**. It carries every scanner in the [tool matrix](TOOLS.md#the-tool-matrix) plus OPA, the policy engine, so there is no variant to choose and nothing to install.

| Registry | Image |
|----------|-------|
| GitHub Container Registry | `ghcr.io/jimmy058910/jmo-security:latest` |
| Docker Hub | `jmogaming/jmo-security:latest` |
| Amazon ECR Public | `public.ecr.aws/m2d8u2k1/jmo-security:latest` |

`:latest` follows the newest release. In CI, pin a version tag such as `:2.0.0` instead. The image is built from the repository's `Dockerfile`.

Carrying every scanner does not mean every scanner runs. The target's content decides: hadolint runs only when the repository has Dockerfiles, shellcheck only when it has shell scripts, and the DAST tools (ZAP, Nuclei) only on `--url` targets. See [When each tool runs](TOOLS.md#when-each-tool-runs). To narrow the list yourself, pass `--tools` or `--skip-tools`.

**Licences:** each scanner's licence files are in `/usr/share/doc/jmo-security/scanners/<tool>/`, with a `SOURCE.txt` naming the version and where its source code is for the four under copyleft licences (trufflehog, hadolint, shellcheck, opengrep). ZAP's are in `/opt/zaproxy/license/`.

**Tags from earlier releases:** until v2.0.0 the image came in four variants, tagged `:fast`, `:slim`, `:balanced` and `:deep` (with `:full` as an old alias) plus version-suffixed forms. Those tags are no longer built. Images already published under them are not deleted, but they receive no updates. Use `:latest` or a version tag.

### Image Optimizations

- **Multi-stage builds:** Separate builder and runtime stages keep download and build tooling out of the runtime image
- **Layer caching cleanup:** Aggressive removal of apt cache, pip cache, and Python bytecode
- **Volume mounting support:** Use `-v trivy-cache:/home/jmo/.cache/trivy` for persistent Trivy DB caching

**Note:** Trivy database pre-download was intentionally removed (adds 800MB to image) in favor of volume caching approach for better size/performance trade-off.

---

## Basic Usage

### Common Scanning Scenarios

#### Scan a Repository

```bash
docker run --rm -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results --human-logs
```

Every scanner in the image is considered; the ones the repository has content for run. See [When each tool runs](TOOLS.md#when-each-tool-runs).

#### Quick Check (Narrow the Tool List)

```bash
docker run --rm -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results --tools trufflehog opengrep trivy --human-logs
```

`--tools` replaces the list for this run; `--skip-tools zap nuclei` removes names from it instead.

### Scan Multiple Projects

```bash
# If ~/projects contains multiple repos
docker run --rm -v ~/projects:/repos ghcr.io/jimmy058910/jmo-security:latest \
  scan --repos-dir /repos --results-dir /repos/security-results --human-logs
```

### Scan with CI Gating

```bash
# Fail if HIGH or CRITICAL findings detected
docker run --rm -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  ci --repo /scan --fail-on HIGH --profile
```

**Exit codes:**

- `0` - Success (no findings at or above the threshold)
- `1` - Findings at or above the threshold, or a scan that did not finish (for example, no scanner ran successfully on a target)
- `2` - A usage error, or nothing was scanned

---

## CI/CD Integration

### GitHub Actions

#### Basic Scan

```yaml
name: Security Scan

on: [push, pull_request]

permissions:
  contents: read
  actions: read  # The SARIF upload needs it in a private repository
  security-events: write  # Required for the SARIF upload

jobs:
  security:
    runs-on: ubuntu-latest
    steps:

      - uses: actions/checkout@v7

      - name: Run Security Scan
        run: |
          # The image runs as uid 1000 and the runner as uid 1001:
          # make the folders the container writes, and open them
          mkdir -p results .jmo
          chmod 777 results .jmo
          docker run --rm \
            -v "$PWD:/scan" \
            -w /scan \
            ghcr.io/jimmy058910/jmo-security:latest \
            ci --repo . --results-dir /scan/results --fail-on HIGH --profile

      - name: Upload Results
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: security-results
          path: results/summaries/

      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: results/summaries/findings.sarif
```

#### Scheduled Full Scan

```yaml
name: Weekly Security Audit

on:
  schedule:

    - cron: '0 0 * * 0'  # Every Sunday at midnight

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:

      - uses: actions/checkout@v7

      - name: Full Scan
        run: |
          mkdir -p results .jmo
          chmod 777 results .jmo
          docker run --rm \
            -v "$PWD:/scan" \
            -w /scan \
            ghcr.io/jimmy058910/jmo-security:latest \
            ci --repo . --results-dir /scan/results

      - name: Upload Results
        uses: actions/upload-artifact@v7
        with:
          name: weekly-audit-results
          path: results/summaries/
```

#### Matrix Scanning (Multiple Repos)

```yaml
name: Multi-Repo Security

on: [push]

jobs:
  scan:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        repo: [repo1, repo2, repo3]
    steps:

      - uses: actions/checkout@v7
        with:
          repository: ${{ matrix.repo }}

      - name: Scan ${{ matrix.repo }}
        run: |
          mkdir -p results .jmo
          chmod 777 results .jmo
          docker run --rm \
            -v "$PWD:/scan" \
            -w /scan \
            ghcr.io/jimmy058910/jmo-security:latest \
            ci --repo . --results-dir /scan/results --fail-on HIGH
```

### GitLab CI

```yaml
security-scan:
  image:
    name: ghcr.io/jimmy058910/jmo-security:latest
    entrypoint: [""]  # The image starts jmo; GitLab's runner needs a shell
  script:

    - jmo ci --repo . --fail-on HIGH --profile
  artifacts:
    reports:
      sarif: results/summaries/findings.sarif
    paths:

      - results/summaries/
    when: always
    expire_in: 30 days
```

`reports: sarif:` needs GitLab 19.2 or newer on the Ultimate tier, and GitLab takes the findings in only when the job succeeds. On other tiers the file is kept as an ordinary artifact, through `paths:`.

### Jenkins

```groovy
pipeline {
    agent {
        docker {
            image 'ghcr.io/jimmy058910/jmo-security:latest'
            args '-v $WORKSPACE:/scan'
        }
    }
    stages {
        stage('Security Scan') {
            steps {
                sh 'jmo ci --repo /scan --fail-on HIGH --profile'
            }
        }
        stage('Archive Results') {
            steps {
                archiveArtifacts artifacts: 'results/summaries/**/*', allowEmptyArchive: false
            }
        }
    }
}
```

---

## Advanced Configuration

### Custom Configuration with jmo.yml

Mount a custom configuration file. Every setting is a top-level key; a `tools:` list narrows the scanners for every scan that reads this file:

```bash
# Create jmo.yml in your project
cat > jmo.yml <<EOF
tools: [trufflehog, opengrep, trivy]
timeout: 300
threads: 8
per_tool:
  opengrep:
    flags: ["--exclude", "node_modules", "--exclude", "*.test.js"]
  trivy:
    flags: ["--severity", "HIGH,CRITICAL"]
  zap:
    flags: ["-config", "api.disablekey=true"]
EOF

# Run with the mounted config (jmo.yml in the working directory /scan is read by default)
docker run --rm -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results --human-logs
```

### Trivy Database Caching

**Optimize scan performance with persistent Trivy vulnerability database caching:**

```bash
# First scan: Downloads Trivy DB to named volume (~30-60s for initial download)
docker run --rm \
  -v "$(pwd):/scan" \
  -v trivy-cache:/home/jmo/.cache/trivy \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan

# Subsequent scans: Reuses cached DB (30-60s faster - no download!)
docker run --rm \
  -v "$(pwd):/scan" \
  -v trivy-cache:/home/jmo/.cache/trivy \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan
```

**Benefits:**

- **First scan:** Downloads Trivy DB (~30-60s one-time cost per volume)
- **Subsequent scans:** Cached DB persists across containers (30-60s faster, no download)
- **CI/CD:** Reuse cache across pipeline runs for consistent performance
- **Multi-project scans:** Share cache across different projects
- **Image size:** Keeps images smaller (Trivy DB adds 800MB if pre-downloaded)

**Cache Management:**

```bash
# List all Docker volumes
docker volume ls

# Inspect Trivy cache volume
docker volume inspect trivy-cache

# Remove cache to force fresh download (e.g., after long periods)
docker volume rm trivy-cache
```

**CI/CD Example (GitHub Actions):**

```yaml
- name: Run security scan with caching
  run: |
    mkdir -p results .jmo
    chmod 777 results .jmo  # the image runs as uid 1000, the runner as uid 1001
    docker run --rm \
      -v ${{ github.workspace }}:/scan \
      -v trivy-cache:/home/jmo/.cache/trivy \
      ghcr.io/jimmy058910/jmo-security:latest \
      ci --repo /scan --fail-on HIGH
```

### osv-scanner's Offline Databases

osv-scanner reads dependency lockfiles against OSV's own offline vulnerability
databases, cached at `~/.jmo/osv-db` (eleven ecosystems, ~280 MB total: npm,
PyPI, Go, Maven, crates.io, RubyGems, Packagist, NuGet, Pub, Hex and
CRAN). **The image does not carry any of it** -- a scan never
downloads, and baking ~280 MB of data that goes stale daily into every image
build was not worth the size. A fresh container therefore has no database at
all, and osv-scanner's row reads `failed:offline database missing`, naming
the ecosystem and lockfile, until `jmo tools update` fills the cache.

```bash
# One-time, against a persistent ~/.jmo volume (note the container's HOME:
# the image runs as USER jmo, not root, so this is /home/jmo/.jmo).
docker run --rm \
  -v jmo-home:/home/jmo/.jmo \
  ghcr.io/jimmy058910/jmo-security:latest \
  tools update

# Every later scan against the same volume finds the cache already there:
docker run --rm \
  -v "$(pwd):/scan" \
  -v jmo-home:/home/jmo/.jmo \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results
```

Without that volume (or without ever running `tools update` inside it), every
container start is "fresh" again: the database never persisted, so
osv-scanner's row keeps reading `failed:offline database missing` on every
run. This is separate from the Trivy database above and from `.jmo/history.db`
below; a volume mounted at one of those paths does not cover this one, and
vice versa -- each needs its own `-v` if you want it to persist.

### YARA-X's Rules

Unlike osv-scanner's databases, YARA-X's rules **are** in the image, in
`/opt/jmo/yara-rules`: outside `~/.jmo`, so the `jmo-home` volume above does
not hide them, and `tools update` leaves them alone. `tools install yara-x` run
against that volume puts a copy in `/home/jmo/.jmo/yara-rules`, which is then
read instead of the image's, until you delete it from the volume
([Known limitations](KNOWN_LIMITATIONS.md#in-docker-a-jmo-volume-holding-older-yara-x-rules-overrides-the-images)).
A scanner installed into that volume is likewise run instead of the image's
([Known limitations](KNOWN_LIMITATIONS.md#in-docker-a-scanner-in-a-jmo-volume-is-run-instead-of-the-images)).

### Suppression File

Create `jmo.suppress.yml` to ignore false positives:

```yaml
suppressions:

  - id: "fingerprint-id-here"
    reason: "False positive - test file"

  - ruleId: "G101"
    path: "tests/*"
    reason: "Test secrets excluded"
```

### Running as Non-Root User

```bash
# Run as current user to avoid permission issues
docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp \
  -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results
```

Keep `-e HOME=/tmp` with `--user`. With a uid other than 1000 the container's `HOME` is `/`, which that uid cannot write. Opengrep 1.32.0 exited 2 there, unable to unpack itself (`failed to open '/.cache/opengrep/v1.32.0/opengrep.bin' for writing`, measured); 2.0.0 unpacks nothing and ran with an unwritable `HOME` outside the image, but the image has not been measured that way. Any writable directory will do.

### Resource Limits

```bash
# Limit memory and CPU
docker run --rm \
  --memory="2g" \
  --cpus="2.0" \
  -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results
```

---

## Docker Compose

Create `docker-compose.yml` in your project:

```yaml
version: '3.8'

services:
  # Basic scan
  scan:
    image: ghcr.io/jimmy058910/jmo-security:latest
    volumes:

      - .:/scan
    command:

      - scan
      - --repo
      - /scan
      - --results-dir
      - /scan/results
      - --human-logs

  # CI mode with gating
  ci:
    image: ghcr.io/jimmy058910/jmo-security:latest
    volumes:

      - .:/scan
    command:

      - ci
      - --repo
      - /scan
      - --fail-on
      - HIGH
      - --profile
```

**Usage:**

```bash
# Run a scan
docker compose run --rm scan

# Run CI mode
docker compose run --rm ci
```

---

## Trend Analysis with Docker

**Track security improvements over time using persistent SQLite history database.**

JMo Security includes comprehensive trend analysis capabilities that work seamlessly in Docker with proper volume mounting. This enables historical tracking and regression detection across container runs.

### Prerequisites

**CRITICAL: Volume persistence is REQUIRED for trend analysis.**

Trend analysis relies on a SQLite history database, `.jmo/history.db` under the working directory (`/scan` in the image), that must persist across container runs. Without volume mounting, each scan starts fresh with no historical data.

### Basic Trend Analysis Workflow

#### Step 1: Run First Scan with History Persistence

```bash
# Create the history directory first: a directory Docker creates for a bind
# mount is root's, and the image runs as the non-root user jmo
mkdir -p .jmo

# Run first scan (creates baseline in history database)
docker run --rm \
  -v "$(pwd):/scan" \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results-baseline
```

**What this does:**

- `-v "$(pwd)/.jmo:/scan/.jmo"` - Persists the history database. A scan stores it at
  `.jmo/history.db` under its working directory, which is `/scan` in the image, so it
  lands in your project's `.jmo/`
- Scan results automatically saved to history database
- Database location on the host: `./.jmo/history.db`

#### Step 2: Make Code Changes and Run Second Scan

```bash
# After fixing some security issues
docker run --rm \
  -v "$(pwd):/scan" \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results-current
```

#### Step 3: Analyze Trends

```bash
# View trend analysis for last 30 days
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends analyze --days 30
```

**Output includes:**

- Findings introduced, from the first scan of the window to the last
- Findings resolved, from the first scan of the window to the last
- Security score trends (0-100)
- With `--validate-statistics`: statistical significance (Mann-Kendall test, p < 0.05)

### Common Trend Commands

#### Show Recent Scan History

```bash
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  ghcr.io/jimmy058910/jmo-security:latest \
  history list --limit 10
```

#### Check for Regressions

```bash
# Rises from one scan to the next among the last 7: any in CRITICAL, 3 or more in HIGH
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends regressions --last 7
```

#### View Security Score

```bash
# Current security posture (0-100)
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends score
```

#### Compare Two Scans

```bash
# Two scans side by side: their ids are the ones `jmo history list` shows
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends compare SCAN_ID_1 SCAN_ID_2
```

### Exporting Trend Reports

Make the folder for the exports first, writable by the image's user (uid 1000): one that Docker creates is root's.

```bash
mkdir -p results
```

#### Export HTML Report (Interactive Dashboard)

```bash
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  -v "$(pwd)/results:/results" \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends analyze --export-html /results/trends-report.html
```

**Features:**

- Interactive Chart.js visualizations
- A chart of the findings by severity over time
- The security score with its grade
- The insights

#### Export JSON Data (Machine-Readable)

```bash
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  -v "$(pwd)/results:/results" \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends analyze --export-json /results/trends-data.json
```

#### Export CSV (Excel/BI Tools)

```bash
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  -v "$(pwd)/results:/results" \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends analyze --export-csv /results/trends-data.csv
```

#### Export Prometheus Metrics

```bash
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  -v "$(pwd)/results:/results" \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends analyze --export-prometheus /results/metrics.prom
```

**Metrics exposed:**

- `jmo_security_score` (0-100)
- `jmo_security_findings` (by severity)
- `jmo_remediation_rate` (findings resolved per step from one scan of the window to the next)
- `jmo_introduction_rate` (findings introduced per step from one scan of the window to the next)
- `jmo_findings_unchecked` (findings of the first scan that the last did not check)
- `jmo_trend_comparable` (1 when the first and the last scan were compared; while it is 0, the rates and `jmo_findings_unchecked` mean nothing)

### Docker Compose Workflow for Trends

**See `docker-compose.trends.yml` for comprehensive example.**

```bash
# Download docker-compose.trends.yml from repository
curl -O https://raw.githubusercontent.com/jimmy058910/jmo-security-repo/main/docs/examples/docker-compose.trends.yml

# Create the folders it mounts. The image writes them as uid 1000: if your
# own uid is another one, run chmod 777 .jmo results as well
mkdir -p .jmo results

# Run baseline scan
docker compose -f docker-compose.trends.yml run scan-baseline

# Run current scan (after code changes)
docker compose -f docker-compose.trends.yml run scan-current

# Analyze trends
docker compose -f docker-compose.trends.yml run analyze-trends

# Export HTML report
docker compose -f docker-compose.trends.yml run export-html

# Check for regressions
docker compose -f docker-compose.trends.yml run check-regressions
```

**Benefits of Docker Compose approach:**

- Named volumes for automatic persistence
- Service dependencies (scan → analyze → export)
- Consistent configuration across runs
- Easy integration with CI/CD pipelines

### CI/CD Integration with Trends

#### GitHub Actions Example

```yaml
name: Security Scan with Trends

on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0

      # Restore history database from cache
      - name: Restore history cache
        uses: actions/cache@v6
        with:
          path: .jmo
          key: jmo-history-${{ github.repository }}-${{ github.run_id }}
          restore-keys: jmo-history-${{ github.repository }}-

      # Run scan with trend analysis
      - name: Run security scan
        run: |
          mkdir -p .jmo results
          sudo chown -R 1000 .jmo results  # the image runs as uid 1000
          docker run --rm \
            -v ${{ github.workspace }}:/scan \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            scan --repo /scan --results-dir /scan/results

      # Check for regressions (fail on any rise in CRITICAL, or a rise of 3 or more in HIGH, since the scan before)
      - name: Check for regressions
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends regressions --last 2 --fail-on-any

      # Export trend report
      - name: Export trend report
        if: always()
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            -v ${{ github.workspace }}/results:/results \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends analyze --export-html /results/trends-report.html

      # Upload reports
      - name: Upload trend report
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: security-trends
          path: results/trends-report.html

      # The history database is readable by its owner alone: hand it back to
      # the runner's user, whose cache step reads it when the job ends
      - name: Hand the history back
        if: always()
        run: sudo chown -R "$(id -u)" .jmo
```

**Key points:**

- Use `actions/cache` to persist `.jmo` directory across runs
- Cache key tied to repository (separate history per project) and to the run: a saved cache is never changed, and none is saved under a key that exists already, so a key of its own lets a run save a new one. `restore-keys` finds the newest earlier one
- Regression checks can gate deployments with `--fail-on-any`

#### GitLab CI Example

```yaml
security-scan-with-trends:
  image: docker:latest
  services:
    - docker:dind
  variables:
    DOCKER_DRIVER: overlay2
  cache:
    key: jmo-history-${CI_PROJECT_ID}
    paths:
      - .jmo/
  script:
    - mkdir -p .jmo results
    - chown -R 1000 .jmo results  # the image runs as uid 1000
    # Run scan
    - |
      docker run --rm \
        -v $PWD:/scan \
        -v $PWD/.jmo:/scan/.jmo \
        ghcr.io/jimmy058910/jmo-security:latest \
        scan --repo /scan --results-dir /scan/results
    # Export HTML report
    - |
      docker run --rm \
        -v $PWD/.jmo:/scan/.jmo \
        -v $PWD/results:/results \
        ghcr.io/jimmy058910/jmo-security:latest \
        trends analyze --export-html /results/trends-report.html
    # Check regressions last: it ends the job when it finds one
    - |
      docker run --rm \
        -v $PWD/.jmo:/scan/.jmo \
        ghcr.io/jimmy058910/jmo-security:latest \
        trends regressions --last 2 --fail-on-any
  artifacts:
    when: always
    paths:
      - results/trends-report.html
    expire_in: 30 days
```

**Key points:**

- Cache `.jmo` directory with project-specific key
- DinD (Docker-in-Docker) service for nested containers
- Artifacts persist trend reports for review

### Another History Database or Log Level

The history database and the log level are flags, not environment variables:

```bash
docker run --rm \
  -v "$(pwd):/scan" \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --history-db /scan/.jmo/custom-history.db --log-level DEBUG
```

### Troubleshooting Trends in Docker

#### "History database not found" or "No scans found for the specified criteria"

**Problem:** Volume not mounted or database empty

**Solutions:**

1. Verify volume mount: `docker run --rm -v "$(pwd)/.jmo:/scan/.jmo" ...`
2. Check database exists: `ls -lh .jmo/history.db`
3. Run at least one scan first to populate database

#### "Permission denied" on .jmo directory

**Problem:** Container can't write to volume

**Solutions:**

```bash
# Fix permissions (the image runs as uid 1000)
chmod 777 .jmo

# Run as current user (-e HOME=/tmp: a writable HOME)
docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp \
  -v "$(pwd)/.jmo:/scan/.jmo" ...
```

#### Trend data persists after removing container

**Expected behavior:** This is by design!

Named volumes and bind mounts persist data intentionally. To reset:

```bash
# Remove history database
rm .jmo/history.db

# Or remove the project's entire .jmo directory
rm -rf .jmo
```

#### Cache not working in CI/CD

**Solutions:**

1. **GitHub Actions:** Use `actions/cache` with a key that is new for each run and a `restore-keys` prefix, as in the example above
2. **GitLab CI:** Ensure cache key is project-specific
3. **Jenkins:** Use Docker volumes or bind mounts in pipeline

**See `docker-compose.trends.yml` for complete working examples.**

---

## Troubleshooting

### Common Issues

#### "docker: command not found"

**Problem:** Docker is not installed or not in PATH

**Solution:**

- **Windows/macOS:** Launch Docker Desktop application
- **Linux:** Start Docker service: `sudo systemctl start docker`
- Verify: `docker --version`

#### "permission denied while trying to connect to Docker daemon"

**Problem:** User doesn't have Docker permissions

**Solution (Linux):**

```bash
sudo usermod -aG docker $USER
# Log out and log back in
```

**Solution (Windows/macOS):**

- Ensure Docker Desktop is running (check system tray/menu bar)

#### "Cannot connect to the Docker daemon"

**Problem:** Docker daemon not running

**Solution:**

- **Windows/macOS:** Launch Docker Desktop app
- **Linux:** `sudo systemctl start docker`

#### Scan takes too long

**Solution 1:** Run fewer tools

```bash
docker run --rm -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results --tools trufflehog opengrep trivy
```

**Solution 2:** Increase threads

```bash
# Add custom jmo.yml with more threads
echo "threads: 8" > jmo.yml
```

#### "invalid reference format" or path errors (Windows)

**Problem:** Path formatting issues

**Solution:** Use full path with forward slashes and quotes:

```powershell
docker run --rm -v "C:/Users/YourName/project:/scan" ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan --results-dir /scan/results
```

#### "No scan targets provided" when using Git Bash on Windows

**Problem:** Git Bash's MSYS layer automatically converts Unix-style paths (like `/scan/repo`) to Windows paths (like `C:/Program Files/Git/scan/repo`), breaking Docker volume mounts.

**Symptoms:**

- Error message: "No scan targets provided"
- Warning about MSYS PATH CONVERSION DETECTED
- Path in error looks like `C:/Program Files/Git/...`

**Solution 1 (Recommended):** Set `MSYS_NO_PATHCONV=1` environment variable:

```bash
MSYS_NO_PATHCONV=1 docker run --rm -v "C:\Projects\myrepo:/scan" \
  ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan
```

**Solution 2:** Use PowerShell or Command Prompt instead of Git Bash:

```powershell
# PowerShell (no path conversion issues)
docker run --rm -v "${PWD}:/scan" ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan
```

**Solution 3:** Use double-slash prefix to prevent MSYS conversion:

```bash
docker run --rm -v "C:\Projects\myrepo://scan" \
  ghcr.io/jimmy058910/jmo-security:latest scan --repo //scan
```

**Why this happens:** Git Bash includes MSYS/MinGW which tries to be helpful by converting paths that look like Unix paths to Windows paths. When you type `/scan`, MSYS assumes you mean a local Unix path and converts it to `C:/Program Files/Git/scan`.

#### Results folder not created

**Check:**

1. Scan completed successfully? Look for final success message
2. In correct directory? Run `pwd` (macOS/Linux) or `cd` (Windows)
3. Try with `--allow-missing-tools` flag:

   ```bash
   docker run --rm -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
     scan --repo /scan --results-dir /scan/results --allow-missing-tools
   ```

#### Permission errors on results files

**Problem:** The container runs as uid 1000. It writes files owned by uid 1000, and it cannot write to a folder that only another user may write to

**Solution:** Run as current user, with a writable `HOME` (with a uid other than 1000 the container's `HOME` is `/`, which that uid cannot write):

```bash
docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp \
  -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results
```

#### WSL2 Docker builds are very slow

**Problem:** Building Docker images on WSL2 takes 20-30 minutes due to slow filesystem I/O between WSL2 and Docker daemon.

**Solutions:**

**Solution 1:** Use the pre-built image (recommended)

```bash
# Pull from GHCR instead of building locally
docker pull ghcr.io/jimmy058910/jmo-security:latest
```

**Solution 2:** Enable Docker BuildKit

```bash
DOCKER_BUILDKIT=1 docker build -t jmo-security:latest .
```

**Solution 3:** Move project to Windows filesystem

```bash
# Better I/O performance than WSL2 home directory
cd /mnt/c/Projects/jmo-security-repo
docker build -t jmo-security:latest .
```

**Solution 4:** Use native Linux

- Native Linux builds are 3-5x faster than WSL2
- Consider a Linux VM or dual-boot for frequent Docker builds

**Root Cause:** WSL2 runs Docker in a separate VM, requiring cross-filesystem copying for build context. This is a WSL2 limitation, not a JMo Security issue.

---

## Building the Image from Source

To build the image yourself, run this from a clone of the repository. It passes the version in `pyproject.toml` as the build argument `JMO_VERSION`:

```bash
VERSION=$(python3 -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])')
docker build --build-arg JMO_VERSION="${VERSION:?could not read the version from pyproject.toml}" -t jmo-security:local .
```

The image's `org.opencontainers.image.version` label holds the value of `JMO_VERSION`. Built without `--build-arg JMO_VERSION=...`, the label is `unknown`, which says that no version was given. `make docker-build`, `make docker-build-local` and `jmo build` pass the version from `pyproject.toml` themselves. To read the label:

```bash
docker inspect --format '{{ index .Config.Labels "org.opencontainers.image.version" }}' jmo-security:local
```

---

## Building Custom Images

### Custom Dockerfile

```dockerfile
FROM ghcr.io/jimmy058910/jmo-security:latest

# Add custom tools
RUN pip install --break-system-packages my-custom-scanner

# Add custom configuration
COPY my-jmo.yml /opt/my-config/jmo.yml

# Add custom scripts
COPY my-scripts/ /app/scripts/
```

Build:

```bash
docker build -t my-custom-security:latest .
```

A scan reads `jmo.yml` from its working directory, `/scan`, where your project is mounted. To use the copy in the image instead, pass `--config /opt/my-config/jmo.yml` to the scan.

---

## Security Considerations

### Image Security

**Practices we follow:**

- Official base image (Ubuntu 24.04)
- Pinned tool versions (reproducible builds)
- Each program the build downloads from a GitHub release is compared with a sha256 recorded in the repository
- Trivy scan of each released image (HIGH and CRITICAL findings go to GitHub Security; the scan does not block the release)
- SBOM generation (transparency)
- Provenance attestations (supply chain security)

### Runtime Security Best Practices

**1. Run as non-root:**

```bash
docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp ...
```

**2. Use read-only volumes when possible:**

```bash
# With /scan read-only, the results go to a mount of their own
mkdir -p ~/jmo-results
docker run --rm -v "$(pwd):/scan:ro" -v ~/jmo-results:/results \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /results --no-store-history
```

The container runs as uid 1000, which has to be able to write `~/jmo-results`. If your own uid is another one, add `--user "$(id -u):$(id -g)" -e HOME=/tmp`, as above. `--no-store-history` is there because the history database would be written to `/scan/.jmo`.

**3. Limit network access for untrusted repos:**

```bash
docker run --rm --network none ...
```

**4. Use resource limits:**

```bash
docker run --rm --memory="2g" --cpus="2.0" ...
```

### Verifying Images

**Check image digest:**

```bash
docker pull ghcr.io/jimmy058910/jmo-security:latest
docker inspect ghcr.io/jimmy058910/jmo-security:latest | grep -A 3 RepoDigests
```

**Scan image for vulnerabilities:**

```bash
docker run --rm aquasec/trivy image ghcr.io/jimmy058910/jmo-security:latest
```

---

## Additional Resources

- **Main Documentation:** [README.md](../README.md)
- **Quick Start Guide:** [QUICKSTART.md](../QUICKSTART.md)
- **User Guide:** [USER_GUIDE.md](USER_GUIDE.md)
- **Wizard Examples:** [examples/wizard-examples.md](examples/wizard-examples.md)
- **GitHub Actions Examples:** [examples/github-actions-docker.yml](examples/github-actions-docker.yml)
- **GitHub Container Registry (Primary):** <https://ghcr.io/jimmy058910/jmo-security>
- **Docker Hub:** <https://hub.docker.com/r/jmogaming/jmo-security>

---

## 📬 Stay Updated

**Get security tips and updates delivered to your inbox:**

[![Newsletter](https://img.shields.io/badge/📧_Newsletter-Subscribe-667eea)](https://jmotools.com/subscribe.html)
[![Ko-fi](https://img.shields.io/badge/💚_Ko--fi-Support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/jmogaming)

- 🚀 New feature announcements
- 🔒 Weekly security best practices
- 💡 Real-world security case studies
- 🎁 Exclusive guides and early access

**[Subscribe to Newsletter](https://jmotools.com/subscribe.html)** | **[Support Full-Time Development](https://ko-fi.com/jmogaming)**

---

## Support

- **Issues:** <https://github.com/jimmy058910/jmo-security-repo/issues>
- **Discussions:** <https://github.com/jimmy058910/jmo-security-repo/discussions>
- **Email:** <general@jmogaming.com>
- **Website:** <https://jmotools.com>

---

Happy Scanning!

**Last Updated:** February 2026
