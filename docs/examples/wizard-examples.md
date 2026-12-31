# Interactive Wizard Examples

The JMo Security Wizard provides a guided, interactive experience for beginners to perform security scans without needing to know command-line flags.

> **🪟 Windows Users:** The wizard automatically detects Docker and recommends Docker mode for the best experience. WSL2 + Docker Desktop provides zero-installation scanning with full tool compatibility. See [Windows Setup](#windows-docker-mode) below.

## Table of Contents

- [Visual Interface](#visual-interface)
- [Tool Pre-Flight Check and Auto-Install](#tool-pre-flight-check-and-auto-install)
- [Basic Interactive Mode](#basic-interactive-mode)
- [Non-Interactive Mode](#non-interactive-mode)
- [Docker Mode (Zero Installation)](#docker-mode-zero-installation)
- [Windows Docker Mode](#windows-docker-mode)
- [Multi-Target Scanning](#multi-target-scanning)
- [Newsletter Integration](#newsletter-integration)
- [Artifact Generation](#artifact-generation)
- [Common Workflows](#common-workflows)

---

## Visual Interface

Enhanced visual interface with progress tracking, colored output, and structured information displays.

### Progress Tracking

The wizard now displays a 6-step progress bar during execution:

```text
→ [Step 1/6] Select Execution Mode  [███░░░░░░░░░░░░░░░░░] 16%
→ [Step 2/6] Select Scan Target Type  [██████░░░░░░░░░░░░░░] 33%
→ [Step 3/6] Configure Repository Target  [██████████░░░░░░░░░░] 50%
→ [Step 4/6] Advanced Configuration  [█████████████░░░░░░░] 66%
→ [Step 5/6] Review Configuration  [████████████████░░░░] 83%
→ [Step 6/6] Execute Scan  [████████████████████] 100%
```

Each line stands above the questions of its step. Step 3 names the target type you chose.

### Visual Elements

**Unicode Box Drawing:**

- Elegant headers with double-line borders: `╔═╗║╚╝`

**Progress Bars:**

- Filled blocks: `████` (completed)
- Empty blocks: `░░░░` (remaining)
- Percentage display: `[████████░░░░] 40%`

**Status Icons:**

- ✅ Success messages
- ⚠️ Warnings (such as a missing history database)
- ℹ️ Informational messages
- ✗ Error messages
- → Progress indicators
- • List bullet points

**Color Coding:**

- Cyan: Headers, borders, progress bars
- Green: Success messages, checkmarks
- Yellow: Warnings
- Red: Errors
- Magenta: Highlights
- Dim: Secondary information

### Benefits

- **Improved UX:** Clear visual hierarchy with borders and icons
- **Real-time feedback:** Progress bars reduce uncertainty during long scans
- **Time estimates:** Users can plan workflow with accurate time predictions
- **Accessibility:** Color-coded messages (green=success, yellow=warning, red=error)

---

## Tool Pre-Flight Check and Auto-Install

When running in native mode (non-Docker), the wizard performs a pre-flight tool check once you pick a target type, over the tools that target's scan runs, and offers to **automatically fix** any issues.

### Tool Status Display

```text
Checking the tools this scan runs: 12 tools

[OK] 10 tools ready
[!] 2 tool(s) need attention:

  [X] trivy: NOT INSTALLED
     Fix: jmo tools install trivy

  [X] hadolint: NOT INSTALLED
     Fix: jmo tools install hadolint
```

### Dependency Auto-Install

When tools require runtime dependencies (Java for ZAP), the wizard offers to **install them automatically**:

```text
⚠️  Some tools require runtime dependencies:
   - Java 17+ (required by: zap)

Install missing dependencies?
  [1] Yes, install automatically
  [2] No, skip tools requiring these dependencies
  [3] Cancel

Choice [1]: 1

[*] Installing java via chocolatey...
   ✅ Java 17+ installed: Installed via chocolatey
```

**Supported package managers:**

| Platform | Package Managers |
|----------|-----------------|
| Windows | Chocolatey, winget |
| Linux | apt, dnf |
| macOS | Homebrew |

### Auto-Fix Options

Below that list, the wizard offers these options. If you choose the first and one of the listed tools lacks a runtime dependency, the wizard asks about that dependency before it installs the tools:

```text
Options:
  [1] Auto-fix all issues (2 tools)
  [2] Continue with 10 working tools (skip: trivy, hadolint)
  [3] Show all fix commands (copy/paste manually)
  [4] Cancel wizard
```

**Option 1 (Recommended):** Installs tools in parallel using `jmo tools install`.

**Option 2:** Continues with available tools - useful when you don't need the missing tools.

**Option 3:** Shows copy-paste commands for manual installation.

---

## Basic Interactive Mode

The wizard guides you through six steps to configure and run a security scan.

### Starting the Wizard

```bash
jmo wizard
```

### Interactive Steps

There is no profile to choose: the scan considers the whole tool matrix, and each target's content decides which tools run (see [TOOLS.md](../TOOLS.md#when-each-tool-runs)).

#### Step 1: Select Execution Mode

Choose how to run the scan:

- **native**: Use locally installed security tools
- **docker**: Use pre-built Docker image (zero installation required)

The wizard automatically detects if Docker is installed and running.

#### Step 2: Select Target Type

Choose what type of asset to scan:

- **repo**: Repositories (local Git repos)
- **image**: Container images (Docker/OCI)
- **iac**: Infrastructure as Code (Terraform/CloudFormation/K8s)
- **url**: Web applications/APIs (DAST scanning)
- **gitlab**: GitLab repositories (with token)
- **k8s**: Kubernetes clusters (live clusters)

#### Step 3: Configure Target

Based on the target type selected, configure specific details:

**For Repositories:**

- **repo**: Single repository
- **repos-dir**: Directory containing multiple repos
- **targets**: File listing repo paths
- **tsv**: Clone repos from TSV file

**For Container Images:**

- Single image name or batch file with image list

**For IaC Files:**

- File path (auto-detects Terraform/CloudFormation/K8s)

**For Web URLs:**

- Single URL or batch file with URL list
- URL validation with reachability check

**For GitLab:**

- GitLab URL, token and one repository

**For Kubernetes:**

- Context, namespace, or all namespaces
- Context validation with kubectl

#### Step 4: Advanced Configuration

Optionally customize:

- **Threads**: Parallelism level. Left blank, the scan uses `jmo.yml`'s
  `threads` (`auto`, or none, sizes it from the CPU count); a number you type
  becomes `--threads`
- **Timeout**: Per-tool timeout in seconds. Left blank, the scan's default
  applies (`jmo.yml`'s `timeout`, else 600), and opengrep and zap keep their
  900 s minimum; the wizard shows both. A number you type becomes `--timeout`
  and applies to every tool, those two included
- **Fail-on**: Severity threshold for CI/CD (CRITICAL, HIGH, MEDIUM)

#### Step 5: Review Configuration

Review your choices and confirm before execution.

#### Step 6: Execute Scan

The wizard generates and displays the command, then prompts for execution.

---

## Non-Interactive Mode

Use defaults for automated workflows or scripting.

### Quick Scan with Defaults

```bash
# Scan the current directory with defaults
jmo wizard --yes
```

### With Custom Options

```bash
# Defaults, in Docker mode
jmo wizard --yes --docker

# Specific directory
cd /path/to/repos
jmo wizard --yes
```

**Note:** Non-interactive mode uses these defaults:

- Tools: the whole tool matrix (content decides which run)
- Target: current directory, as one repository, or as a directory of repositories when its subfolders are git repositories
- Mode: native. Pass `--docker` for Docker
- Results: `./results`

---

## Docker Mode (Zero Installation)

**✨ The wizard can use Docker for ZERO tool installation - perfect for Windows users!**

Benefits:

- ✅ **No scanners to install:** they are all in the image. The wizard itself is part of JMo, a Python program, which you install first
- ✅ **Cross-platform:** Works identically on Linux, macOS, and Windows (WSL2)
- ✅ **Consistent results:** Same tool versions everywhere
- ✅ **Isolated:** Doesn't affect your host system
- ✅ **Beginner-friendly:** Wizard auto-detects Docker and recommends it

### Interactive Docker Mode

```bash
jmo wizard
```

At Step 1, choose **docker** mode. The wizard will use `ghcr.io/jimmy058910/jmo-security:X.Y.Z`, the tag of the JMo release you run.

### Force Docker Mode

```bash
jmo wizard --docker
```

This skips the execution mode prompt and uses Docker directly (if available).

### Docker Mode Benefits

- Zero tool installation
- Consistent tool versions
- Portable across systems
- Immediate scanning capability

---

## Windows Docker Mode

**Recommended workflow for Windows users using WSL2 + Docker Desktop.**

### Prerequisites

1. **Install WSL2**

   ```powershell
   # Run in PowerShell as Administrator
   wsl --install
   ```

2. **Install Docker Desktop**
   - Download: [https://www.docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop)
   - Enable WSL2 backend in settings
   - Ensure Docker is running

### Running the Wizard on Windows

```bash
# Open WSL2 terminal (Ubuntu)
wsl

# Install JMo Security (if not already installed)
git clone https://github.com/jimmy058910/jmo-security-repo.git
cd jmo-security-repo
pip install -e .

# Run wizard with Docker auto-detection
jmo wizard --docker

# Wizard will:
# 1. Detect Docker is available
# 2. Guide you through target selection
# 3. Show the command and ask before it runs
# 4. Run the scan with docker run, in ghcr.io/jimmy058910/jmo-security at the tag of
#    the JMo release you run (Docker pulls the image then, if you do not have it)
# 5. Print where the results are
```

### Windows-Specific Tips

**Scanning Windows Files:**

```bash
# Access Windows drives via /mnt/
cd /mnt/c/Users/YourName/Projects/my-repo
jmo wizard --docker
```

**Opening Results:**

```bash
# After scan completes, open in Windows browser
explorer.exe results/summaries/dashboard.html

# Or use WSL default browser
wslview results/summaries/dashboard.html
```

**Performance Optimization:**

```bash
# Clone repos to WSL filesystem (2-3x faster)
cd ~
git clone https://github.com/your-org/your-repo.git
cd your-repo
jmo wizard --docker

# AVOID: /mnt/c/ (Windows mount) - much slower
```

### Troubleshooting Windows

**"Docker not found" error:**

```bash
# Ensure Docker Desktop is running
# Check Docker is accessible from WSL2
docker --version

# If not working, enable WSL2 integration:
# Docker Desktop → Settings → Resources → WSL Integration
# Enable integration for your WSL2 distro
```

**"Permission denied" error:**

```bash
# Add user to docker group
sudo usermod -aG docker $USER

# Log out and back in, or:
newgrp docker
```

**Slow scans on Windows:**

- ✅ **DO:** Clone repos to WSL2 filesystem (`~/repos`)
- ❌ **DON'T:** Scan Windows filesystem (`/mnt/c/`) - 2-3x slower

### Why WSL2 + Docker for Windows?

- ✅ **Full compatibility:** Every tool in the image works (several don't on native Windows)
- ✅ **Zero native installs:** No Python/git/tools on Windows required
- ✅ **Linux performance:** Scans run at native Linux speed
- ✅ **Easy file access:** Access Windows files via `/mnt/c/Users/...`
- ✅ **Wizard integration:** Auto-detects Docker, one-click scanning

---

## Multi-Target Scanning

The wizard supports 6 target types: repositories and five others.

### Container Image Scanning

Scan Docker/OCI container images for vulnerabilities:

```bash
jmo wizard
```

**Steps:**

1. Choose **docker** or **native** mode
2. Select target type: **image**
3. Enter image name: `nginx:latest` (or provide `images.txt` file)
4. Accept defaults for threads/timeout
5. Review and execute

**Generated Command:**

```bash
jmo scan --image nginx:latest --results-dir results --history-db .jmo/history.db --allow-missing-tools --human-logs
```

**Results:**

- Trivy vulnerability scan
- Syft SBOM generation
- Findings in `results/individual-images/nginx_latest/`

### Infrastructure as Code Scanning

Scan Terraform files, CloudFormation templates, or K8s manifests:

```bash
jmo wizard
```

**Steps:**

1. Choose **docker** or **native** mode
2. Select target type: **iac**
3. Enter file path: `./main.tf`
4. Wizard detects: **Terraform** (its answer for `main.tf`)
5. Review and execute

**Generated Command:**

```bash
jmo scan --terraform-state /home/user/project/main.tf --results-dir results --history-db .jmo/history.db --allow-missing-tools --human-logs
```

The wizard itself writes the start of the option's name, `--terraform`, which `jmo scan` reads as `--terraform-state`.

**Supported IaC Types:**

- **Terraform**: `*.tf`, `*.tfvars`
- **CloudFormation**: `*.yaml`, `*.yml`, `*.json` (with AWS resources)
- **Kubernetes**: `*.yaml`, `*.yml` (with K8s resources)

**Auto-Detection:**

The wizard automatically detects IaC type from:

- File name (`cloudformation` or `cfn` in it → CloudFormation)
- YAML content (`apiVersion:` with `kind:` → Kubernetes; `AWSTemplateFormatVersion:` or `Resources:` → CloudFormation; other YAML → Kubernetes); any other file → Terraform

### Web Application Scanning (DAST)

Scan live web applications and APIs:

```bash
jmo wizard
```

**Steps:**

1. Choose **docker** mode (ZAP works best in Docker)
2. Select target type: **url**
3. Enter URL: `https://example.com`
4. Wizard validates URL (HEAD request, 2s timeout)
5. Review and execute

**Generated Command:**

```bash
docker run --rm -v "$(pwd)/results:/results" -v "$(pwd)/.jmo:/history" \
  -e JMO_POLICY_ENABLED -e JMO_POLICY_AUTO_EVALUATE \
  -e JMO_POLICY_DEFAULT_POLICIES -e JMO_POLICY_FAIL_ON_VIOLATION \
  -e JMO_DEDUP_THRESHOLD \
  ghcr.io/jimmy058910/jmo-security:X.Y.Z \
  scan --url https://example.com --results-dir /results \
  --history-db /history/history.db --allow-missing-tools --human-logs
```

`X.Y.Z` is the JMo release you run. The wizard writes the two folders as full paths, and creates them before the scan.

**URL Validation:**

The wizard checks if URLs are reachable before scanning:

- ✅ Reachable: Proceeds with scan
- ❌ Unreachable: Shows warning, allows override

**Batch URL Scanning:**

Create `urls.txt`:

```text
https://app.example.com
https://api.example.com
https://admin.example.com
```

Run the wizard and select **batch** when prompted.

### GitLab Repository Scanning

Scan GitLab-hosted repositories with full tool suite:

```bash
jmo wizard
```

**Steps:**

1. Choose **native** or **docker** mode
2. Select target type: **gitlab**
3. GitLab URL: `https://gitlab.com` (default)
4. Token: Uses `$GITLAB_TOKEN` env var (or prompts)
5. Repo: `mygroup/myrepo` (one project; a whole group is not supported)
6. Review and execute

**Generated Command:**

```bash
export GITLAB_TOKEN=glpat-xxxxxxxxxxxxxxxxxxxx
jmo scan --gitlab-url https://gitlab.com --gitlab-repo mygroup/myrepo --results-dir results --history-db .jmo/history.db --allow-missing-tools --human-logs
```

The command never holds the token: `jmo scan` reads `GITLAB_TOKEN` from the environment.

**Token Security:**

- Wizard prefers `GITLAB_TOKEN` environment variable
- Never stores tokens in config files
- Token auto-redacted in logs/output

### Kubernetes Cluster Scanning

Scan live Kubernetes clusters for security issues:

```bash
jmo wizard
```

**Steps:**

1. Choose **native** mode (requires kubectl)
2. Select target type: **k8s**
3. Enter context: `prod` (or use current context)
4. Scope: **single** (then a namespace, `default` unless you type another) or **all**
5. Wizard validates context with kubectl
6. Review and execute

**Generated Command:**

```bash
jmo scan --k8s-context prod --k8s-namespace default --results-dir results --history-db .jmo/history.db --allow-missing-tools --human-logs
```

**Context Validation:**

The wizard validates Kubernetes context before scanning:

```bash
kubectl config get-contexts -o name
```

- ✅ Valid context: Proceeds
- ❌ Unknown context: Warns, and asks whether to use it anyway

**Scanning All Namespaces:**

```bash
jmo scan --k8s-context prod --k8s-all-namespaces --results-dir results
```

Trivy scans all workloads across all namespaces.

### Multi-Target Combined Scanning

One wizard run scans one target type. To scan several in one command, combine the commands yourself:

#### Example: Full Infrastructure Audit

Run wizard 6 times (once per target type), then combine commands:

```bash
# From wizard-generated commands
jmo scan \
  --repo ./backend \
  --image myapp:latest \
  --terraform-state main.tf \
  --url https://myapp.com \
  --gitlab-repo myorg/frontend \
  --k8s-context prod --k8s-namespace myapp \
  --results-dir ./comprehensive-audit
```

All findings deduplicated and aggregated to `comprehensive-audit/summaries/`.

---

## Newsletter Integration

The first scan at a terminal may ask for an optional newsletter signup:

```text
🎉 Welcome to JMo Security!

📧 Get notified about new features, updates, and security tips?
   (We'll never spam you. Unsubscribe anytime.)

   Enter email (or press Enter to skip):
```

**Newsletter features:**

- 100% optional
- No spam guarantee (announcements only)
- Unsubscribe anytime via email link
- Privacy-first (email never shared)

**Subscribe later:**

Visit [https://jmotools.com/subscribe.html](https://jmotools.com/subscribe.html)

---

## Trend Analysis Integration

The wizard offers interactive trend analysis after each scan, enabling statistical tracking of security posture improvements over time.

### Post-Scan Trend Prompt

After completing a scan with ≥2 historical scans stored, the wizard automatically offers trend analysis:

```text
📊 Trend Analysis Available

You have 5 scans in history.
Would you like to explore security trends?
  • View overall security trend
  • Identify regressions

Explore trends now? [y/N]: y
```

**Trigger Conditions:**

- ≥2 scans in history database (`.jmo/history.db`)
- The scan ended with exit code 0 or 1
- The wizard was run without `--yes`, without both `--target-type` and `--target`, and without the trend flags [below](#non-interactive-trend-flags)

### Interactive Trend Menu

Once you accept the trend prompt, the wizard displays a 7-option menu, and shows it again after each option until you choose the last one:

```text
📊 Trend Analysis Menu

  [1] Overall security trend (last 30 days)
  [2] Show regressions (new CRITICAL/HIGH findings)
  [3] Security score history (0-100 scale)
  [4] Compare two specific scans
  [5] Export trend report (HTML/JSON)
  [6] Explain metrics (help)
  [7] Back to main menu
```

### Menu Options Explained

- **Option 1** prints what `jmo trends analyze --days 30` prints: the security score, the count of each severity in the latest scan and its change, the findings resolved and introduced, the regressions and the insights.
- **Option 2** prints what `jmo trends regressions --last 30` prints. A regression is a rise from one scan to the next: any rise in the CRITICAL count, or a rise of 3 or more in the HIGH count. It compares counts, so it names the scan and not the findings.
- **Option 3** prints what `jmo trends score --last 30` prints: the current score and grade, and the score of each scan. The score is 100, less 10 for each CRITICAL finding, 3 for each HIGH and 1 for each MEDIUM, and never below 0. A grade is A from 90, B from 80, C from 70, D from 60 and F below that.
- **Option 4** lists the newest 20 scans, asks for the number of a baseline and of a current one, and prints what `jmo trends compare` prints for the two: the counts by severity, and how many findings are new, resolved, unchanged or not checked.
- **Option 5** asks for HTML or JSON and for a time range (the last 7, 30 or 90 days, or all), and writes `results/summaries/trend_report.html` or `results/summaries/trend_report.json`. The HTML report is one page with an interactive chart. It loads Chart.js from a CDN, so the chart needs a network connection. The wizard offers to open it in your browser.
- **Option 6** explains the metrics.

The command line has more than the menu:

```bash
# Mann-Kendall test of the CRITICAL and HIGH counts
jmo trends analyze --days 30 --validate-statistics

# Exports for a spreadsheet, Prometheus and Grafana
jmo trends analyze --days 30 --export-csv trends.csv
jmo trends analyze --days 30 --export-prometheus metrics.prom
jmo trends analyze --days 30 --export-grafana dashboard.json

# The insights alone, and the stored scans
jmo trends insights
jmo history list --limit 10
```

### Non-Interactive Trend Flags

For automation and CI/CD, use CLI flags instead of the interactive menu:

#### Analyze Trends After Scan

```bash
jmo wizard --yes --analyze-trends
```

**Workflow:**

1. Runs scan with defaults
2. After scan completes, automatically runs trend analysis when the history database holds at least 2 scans
3. Displays terminal report
4. Exits

#### Export Trends After Scan

```bash
jmo wizard --yes --export-trends-html
```

**Workflow:**

1. Runs scan
2. Exports the HTML trend report to `results/summaries/trend_report.html` when the history database holds at least 2 scans

#### Export JSON for CI/CD

```bash
jmo wizard --yes --export-trends-json
```

**Use case:** Store trend data as CI/CD artifact

```yaml
# GitHub Actions example
- name: Run scan with trends
  run: jmo wizard --yes --export-trends-json

- name: Upload trends
  uses: actions/upload-artifact@v7
  with:
    name: security-trends
    path: results/summaries/trend_report.json
```

The file is written only when the history database holds at least 2 scans, and this example has no step that keeps `.jmo/history.db` between runs.

#### Multiple Export Formats

```bash
jmo wizard --yes \
  --analyze-trends \
  --export-trends-html \
  --export-trends-json
```

### Docker Volume Mounting for Trends

**CRITICAL:** Trends require persistent `.jmo/history.db` across container runs.

#### Docker Workflow

```bash
# Create persistent .jmo directory
mkdir -p .jmo

# Run first scan (creates baseline)
docker run --rm \
  -v "$(pwd):/scan" \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results

# Run second scan (days/weeks later)
docker run --rm \
  -v "$(pwd):/scan" \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results

# Analyze trends (after ≥5 scans)
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends analyze --branch main --format terminal
```

**Key Points:**

- Volume mount `-v "$(pwd)/.jmo:/scan/.jmo"` persists the history database, which a scan stores in `.jmo/history.db` under its working folder, `/scan` in the image
- Branch isolation via `--branch main` (separate trends per branch)
- Requires ≥5 scans for Mann-Kendall statistical significance
- The image runs as the user `jmo` (uid 1000): these examples assume that the folders they mount can be written by uid 1000, and the CI example below gives its folders to that uid

### CI/CD Trend Integration

#### GitHub Actions with Cache

```yaml
name: Security Trends

on:
  push:
    branches: [main]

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
          key: jmo-history-${{ github.repository }}-main-${{ github.run_id }}
          restore-keys: jmo-history-${{ github.repository }}-main-

      # Run scan
      - name: Run security scan
        run: |
          mkdir -p .jmo results
          sudo chown -R 1000 .jmo results  # the image runs as uid 1000
          docker run --rm \
            -v ${{ github.workspace }}:/scan \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            scan --repo /scan --results-dir /scan/results

      # Analyze trends
      - name: Analyze trends
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends analyze --branch main --format terminal

      # Check regressions (fail on a rise in the CRITICAL count, or a rise of 3 or more in the HIGH count, between the two newest stored scans)
      - name: Check regressions
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends regressions --last 2 --fail-on-any

      # Export HTML report
      - name: Export trend report
        if: always()
        run: |
          mkdir -p reports
          sudo chown 1000 reports
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            -v ${{ github.workspace }}/reports:/reports \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends analyze --export-html /reports/trends.html

      # Upload report
      - name: Upload trends
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: security-trends
          path: reports/trends.html

      # The history database is readable by its owner alone: hand it back to
      # the runner's user, whose cache step reads it when the job ends
      - name: Hand the history back
        if: always()
        run: sudo chown -R "$(id -u)" .jmo
```

**Key Features:**

- `actions/cache` persists `.jmo/history.db` across runs. A saved cache is never changed, so the key ends in the run's id, and `restore-keys` finds the newest earlier one
- Branch-specific cache keys for isolation
- Regression gating with `--last 2 --fail-on-any`
- HTML report artifact upload

### Troubleshooting Trends

#### "Need at least 2 scans for trend analysis"

**Cause:** Less than 2 scans in history database

**Fix:**

```bash
# Run at least 2 scans with same branch
jmo scan --repo . --results-dir results/
# ... wait (days/weeks)
jmo scan --repo . --results-dir results/

# Now trends work
jmo trends analyze --branch main --format terminal
```

#### "Not significant" with `--validate-statistics`

**Cause:** Not enough scans, or findings genuinely stable

**Explanation:**

- Mann-Kendall requires 5-7+ scans for reliable results
- Consistent patterns needed (2 scans → not enough data points)

**Fix:**

- Continue running scans regularly for 2-4 weeks
- Trends will emerge with more data

### Trend Analysis Best Practices

1. **Consistent scanning:** Run scans on same schedule (weekly, post-fix, etc.)
2. **Branch isolation:** Use `--branch main` vs `--branch develop` for separate trends
3. **Sufficient data:** Wait for ≥5 scans before drawing conclusions
4. **Tool consistency:** Scan with the same tool list each time for trend accuracy
5. **Docker volume mounting:** Always mount `.jmo/` for persistence
6. **CI/CD caching:** Use `actions/cache` or `cache:` in GitLab CI

For complete documentation, see:

- [docs/USER_GUIDE.md — Trend Analysis](../USER_GUIDE.md#trend-analysis)
- [docs/API_REFERENCE.md — TrendAnalyzer API](../API_REFERENCE.md#trendanalyzer-api)
- [docs/examples/ci-cd-trends.md](./ci-cd-trends.md) - Complete CI/CD patterns

---

## Artifact Generation

Generate reusable artifacts without running a scan. The wizard asks its questions before it writes the artifact; add `--yes` to take the defaults instead.

For a repository target, a generated GitHub Actions workflow scans its own checkout, whichever repository or folder you chose. A batch file of URLs or images is not carried over into a workflow. Check the targets in its scan command before you commit it.

### Generate Makefile Target

```bash
jmo wizard --emit-make-target Makefile.security
```

**Output:**

```makefile
# JMo Security Scan Target (generated by wizard)
.PHONY: security-scan
security-scan:
	jmo scan --repos-dir /home/user/repos --results-dir results --history-db .jmo/history.db --allow-missing-tools --human-logs

.PHONY: security-report
security-report:
	jmo report ./results

.PHONY: security-clean
security-clean:
	rm -rf results/
```

**Usage:**

```bash
make -f Makefile.security security-scan
```

### Generate Shell Script

```bash
jmo wizard --emit-script scan.sh
```

**Output:**

```bash
#!/usr/bin/env bash
# JMo Security Scan Script (generated by wizard)
set -euo pipefail

jmo scan --repos-dir /home/user/repos --results-dir results --history-db .jmo/history.db --allow-missing-tools --human-logs
```

**Usage:**

```bash
chmod +x scan.sh
./scan.sh
```

### Generate GitHub Actions Workflow

#### Native Mode

```bash
jmo wizard --emit-gha .github/workflows/security.yml
```

**Output:**

```yaml
name: Security Scan
on:
  push:
    branches: [main]
  pull_request:
  schedule:

    - cron: '0 0 * * 0'  # Weekly

permissions:
  contents: read
  actions: read  # The SARIF upload needs it in a private repository
  security-events: write  # For the SARIF upload

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:

      - uses: actions/checkout@v7

      - name: Set up Python
        uses: actions/setup-python@v7
        with:
          python-version: '3.12'

      - name: Install JMo Security
        run: pip install "jmo-security[yara]"

      - name: Install Security Tools
        run: |
          # Install the tool matrix: jmo tools install
          # Tools: trufflehog, gitleaks, opengrep, syft, trivy, checkov, ...
          # See: https://github.com/jimmy058910/jmo-security-repo#tool-installation
          jmo tools install --yes

      - name: Run Security Scan
        run: |
          jmo scan \
            --repo . \
            --results-dir results

      - name: Upload Results
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: security-results
          path: results/summaries/

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: results/summaries/findings.sarif
```

#### Docker Mode Variant

```bash
jmo wizard --docker --emit-gha .github/workflows/security-docker.yml
```

**Output:**

```yaml
name: Security Scan
on:
  push:
    branches: [main]
  pull_request:
  schedule:

    - cron: '0 0 * * 0'  # Weekly

permissions:
  contents: read
  actions: read  # The SARIF upload needs it in a private repository
  security-events: write  # For the SARIF upload

jobs:
  security-scan:
    runs-on: ubuntu-latest
    container:
      image: ghcr.io/jimmy058910/jmo-security:<version>  # the jmo release that generated it
      # GitHub's own steps, such as the checkout, write their files as the job's
      # user. The image's own user cannot write them, so the container runs as root.
      options: --user root
    steps:

      - uses: actions/checkout@v7

      - name: Run Security Scan
        run: |
          jmo scan --results-dir results \
            --repo .

      - name: Upload Results
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: security-results
          path: results/summaries/

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: results/summaries/findings.sarif
```

---

## Common Workflows

### First-Time User (No Tools Installed)

```bash
# Use Docker mode to avoid tool installation
jmo wizard --docker
```

**Steps:**

1. Docker mode detected and enabled
2. Select target type: **repo**, then mode **repos-dir**
3. Enter repos directory path
4. Accept defaults for threads/timeout
5. Review and confirm
6. Execute scan

### CI/CD Integration Setup

```bash
# Generate GitHub Actions workflow with HIGH threshold
jmo wizard --emit-gha .github/workflows/security.yml
```

Then edit the generated workflow to gate on `--fail-on HIGH` (a `jmo ci` flag: scan, report and threshold in one step):

```yaml

- name: Run Security Scan
  run: |
    jmo ci --repo . --results-dir results \
      --fail-on HIGH
```

### Weekly Scheduled Scans

1. Generate a shell script:

   ```bash
   jmo wizard --emit-script ~/weekly-scan.sh
   ```

2. Add to crontab:

```bash
crontab -e
```

```cron
# Run security scan every Sunday at 2 AM
0 2 * * 0 cd /home/user/project && PATH=/home/user/.local/bin:$PATH /home/user/weekly-scan.sh
```

cron starts a job in your home folder with `PATH=/usr/bin:/bin`. The line enters the folder that `results` should be written in, and adds the folder that `command -v jmo` names.

### Multi-Repository Audit

1. Create a directory with repos:

   ```bash
   mkdir ~/security-audit
   cd ~/security-audit
   git clone https://github.com/org/repo1.git
   git clone https://github.com/org/repo2.git
   git clone https://github.com/org/repo3.git
   ```

2. Run wizard:

   ```bash
   jmo wizard
   ```

3. Select:
   - Mode: **native** or **docker**
   - Target: **repos-dir** → `/home/user/security-audit`
   - Threads: 2 (for long, full-matrix scans)

### Clone from TSV and Scan

1. Create TSV file (`repos.tsv`):

   ```tsv
   url
   https://github.com/org/repo1.git
   https://github.com/org/repo2.git
   https://github.com/org/repo3.git
   ```

2. Run wizard:

   ```bash
   jmo wizard
   ```

3. Select:
   - Mode: **docker** (recommended)
   - Target: **tsv** → `./repos.tsv`
   - Destination: `cloned-repos`

   The container has no git credentials, so only public repositories clone in Docker
   mode; run natively for private ones. See [Scan from TSV](scan_from_tsv.md).

### Quick Validation Before Commit

```bash
# Fast scan on current repo
cd /path/to/my-repo
jmo wizard --yes
```

Uses defaults:

- Tools: the whole tool matrix (content decides which run)
- Target: current directory
- Results: `./results`

Then check:

```bash
cat results/summaries/SUMMARY.md
open results/summaries/dashboard.html
```

---

## Tips and Tricks

### 1. Save Time with Non-Interactive Mode

If you're repeating scans with similar settings:

```bash
# Save the generated command from first run
jmo wizard --yes 2>&1 | grep "jmo scan"

# Run directly next time
jmo scan --repos-dir ~/repos --results-dir results
```

### 2. Docker Mode for Clean Environments

Use Docker mode for:

- CI/CD pipelines (consistent environment)
- Testing new tool versions
- Avoiding local tool installation
- Running on different machines

### 3. Generate Artifacts for Team

Share generated artifacts with your team:

```bash
# Generate Makefile for team
jmo wizard --emit-make-target Makefile.security
git add Makefile.security
git commit -m "Add security scan Makefile target"
```

Team members can then run:

```bash
make -f Makefile.security security-scan
```

### 4. Severity Threshold for CI

Set `--fail-on` based on your security posture:

- `CRITICAL`: Block only on critical findings, such as critical known vulnerabilities. Secrets are HIGH, so this does not stop on them
- `HIGH`: Block on detected secrets and serious vulnerabilities
- `MEDIUM`: Stricter gating for sensitive projects
- _(empty)_: Don't fail, just report (for monitoring)

---

## Troubleshooting

### Docker Not Found

If wizard shows "Docker not detected":

```bash
# Install Docker first
# See: https://docs.docker.com/get-docker/

# Verify installation
docker --version
docker info
```

### No Repositories Detected

If wizard warns "No git repositories detected" in repos-dir mode:

**Check:**

1. Path points to directory containing repos (not a single repo)
2. Each subdirectory has a `.git` folder

**Example correct structure:**

```text
~/my-repos/
├── repo1/
│   └── .git/
├── repo2/
│   └── .git/
└── repo3/
    └── .git/
```

### Wizard Cancelled

Press `Ctrl+C` at any time to cancel. The wizard is stateless and can be rerun.

---

## See Also

- [QUICKSTART.md](../../QUICKSTART.md) - Quick start guide
- [README.md](../../README.md) - Comprehensive documentation
- [DOCKER_README.md](../DOCKER_README.md) - Docker usage guide
- [github-actions-docker.yml](./github-actions-docker.yml) - GHA examples
