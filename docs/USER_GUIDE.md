# JMO Security Suite — User Guide

This guide walks you through everything from a 2‑minute quick start to advanced configuration. Simple tasks are at the top; deeper features follow.

Note: The CLI is available as the console command `jmo` (via PyPI) and also as a script at `scripts/cli/jmo.py` in this repo. The examples below use the `jmo` command, but you can replace it with `python3 scripts/cli/jmo.py` if running from source.

## Installation

### uv (recommended, macOS/Linux/Windows)

**One command, and no Python of your own: uv brings the one JMo runs on.**
[Install uv](https://docs.astral.sh/uv/getting-started/installation/) if you do not have it.

```bash
uv tool install --python 3.12 "jmo-security[yara]"
jmo --help
```

`--python 3.12` is the Python JMo is tested on. Without it, on a machine with no Python, uv
picks its newest, 3.15 today, where Checkov cannot install yet ([Known Limitations](KNOWN_LIMITATIONS.md#checkov-cannot-install-on-python-315)).

On Alpine and other musl Linux, Windows ARM64, glibc older than 2.28 or macOS 13, leave out `[yara]`: YARA-X has no wheel there, and JMo installs and runs without it ([Known Limitations](KNOWN_LIMITATIONS.md#the-yara-x-scanner-runs-only-where-yara-x-has-a-wheel)).

### WinGet (Windows 10+)

**One-command installation for Windows:**

```powershell
winget install jmo.jmo-security
jmo --help
```

**Benefits:**

- One-command install
- Bundled Python runtime
- System PATH integration
- Auto-updates via `winget upgrade`

**Complete packaging guide:** [packaging/README.md](../packaging/README.md)

## Quick start (2 minutes)

Prereqs: Linux, WSL, macOS or Windows. uv needs no Python of your own; pip and pipx need Python 3.12 to 3.14.

1. Install the CLI

### Option 1: uv (Recommended)

```bash
uv tool install --python 3.12 "jmo-security[yara]"
```

### Option 2: Python Package

```bash
# Preferred (isolated):
pipx install "jmo-security[yara]"

# Or using pip (user site):
pip install --user "jmo-security[yara]"
```

The `yara` extra is the engine of the YARA-X scanner. It has wheels only for Linux with glibc 2.28 or newer, macOS 14 or newer and Windows x64; elsewhere install `jmo-security` without it ([Known Limitations](KNOWN_LIMITATIONS.md#the-yara-x-scanner-runs-only-where-yara-x-has-a-wheel)).

1. Check tool status and install missing tools (or let the first scan install them: [Pre-Scan Tool Checks](#pre-scan-tool-checks))

```bash
jmo tools check
jmo tools install
```

2. Run a multi-repo scan + report in one step

```bash
# Scan all immediate subfolders under ~/repos with every applicable tool
jmo ci --repos-dir ~/repos --fail-on HIGH --profile --human-logs

# Open the dashboard
xdg-open results/summaries/dashboard.html  # Linux
open results/summaries/dashboard.html       # macOS
```

Outputs are written under `results/` by default, with unified summaries in `results/summaries/` (JSON/MD/YAML/HTML/SARIF). SARIF is enabled by default via `jmo.yml`.

## CLI Reference

For complete CLI documentation including all commands and flags, see [CLI_REFERENCE.md](CLI_REFERENCE.md).

### First-time setup

```bash
# Verify the tools, and optionally install what is missing (Linux/WSL/macOS)
jmo setup
jmo setup --auto-install
```

A Makefile shortcut is also available:

```bash
make setup             # jmo tools check (installs package if needed)
```

## Everyday basics

- Scan a single repo quickly

```bash
jmo scan --repo /path/to/repo --human-logs
```

- Scan a directory of repos with a narrowed tool list

```bash
jmo scan --repos-dir ~/repos --tools trufflehog opengrep trivy --human-logs
```

- Report/aggregate from existing results only

```bash
jmo report ./results --profile --human-logs
# or equivalently
jmo report --results-dir ./results --profile --human-logs
```

- Allow missing tools (generate empty stubs instead of failing)

```bash
jmo scan --repos-dir ~/repos --allow-missing-tools
```

- Use curated helpers to prepare repos

```bash
# Clone sample repos quickly (parallel, shallow)
./scripts/core/populate_targets.sh --dest ~/security-testing --parallel 8
```

Tip: You can also run `jmo tools install` to install the security scanners, and `jmo tools check` to verify your setup.

## Worked example: scanning a single Python package

This walkthrough scans a single local Python project end-to-end, then generates a report and opens the HTML dashboard. It assumes you already have JMo installed (see [Quick start](#quick-start-2-minutes)).

**1. Check that the required tools are installed**

```bash
jmo tools check
```

If any tools are missing, install them, or let the scan in step 2 install them ([Pre-Scan Tool Checks](#pre-scan-tool-checks)):

```bash
jmo tools install
```

**2. Scan the project**

Point `jmo scan` at your Python package directory. With no `--tools`, it considers every scanner in the [tool matrix](TOOLS.md#the-tool-matrix):

```bash
jmo scan --repo ~/projects/my-python-app --human-logs
```

**Which tools actually run on a Python project?**

Not every tool produces findings for every project. JMo uses content-triggered execution — some tools only fire when specific file types are present. For a typical Python package you can expect:

| Tool | Why it runs |
|------|-------------|
| **TruffleHog** | Scans for leaked secrets (API keys, tokens), in the tree and in git history |
| **Gitleaks** | A second secret scanner with its own rules, in the tree and in git history |
| **Opengrep** | Static analysis for security issues in source code (command injection, insecure deserialization, etc.), by the rule bundle that ships with JMo |
| **Syft** | Generates a Software Bill of Materials (SBOM) from `requirements.txt` / `pyproject.toml` |
| **Trivy** | Checks Python dependencies for known CVEs |
| **Checkov** | Scans any IaC files if present (Terraform, CloudFormation) |
| **YARA-X** | Matches malware patterns (web shells, hack tools, compromised npm packages) across the tree, `node_modules` and virtual environments included |
| **Hadolint** | Lints Dockerfiles — only fires if a Dockerfile (or a `Containerfile`) exists in the repo |
| **ShellCheck** | Analyses shell scripts — only fires if `.sh` files exist |
| **zizmor** | Audits GitHub Actions workflows — only fires if the repo has `.github/workflows`, an `action.yml` or a Dependabot config |
| **OSV-Scanner** | Checks the dependencies its lockfiles pin against an offline OSV database — only fires if the repo has a lockfile |
| **jmo-native** | JMo's own Next.js, Supabase and Firebase checks — skipped unless the repo has JS/TS source, a `.env` file, Firebase rules or Supabase migrations |
| **ZAP, Nuclei** | Skipped for local repos (they test a running application at a URL) |

Tools with nothing to scan are skipped for that repository, and reporting works the same either way. See [When each tool runs](TOOLS.md#when-each-tool-runs) for the full matrix. OPA, the policy engine, is not a scanner: it evaluates policies against the findings during the report phase.

**3. Generate the report**

Once the scan finishes, aggregate the raw tool outputs into unified summaries:

```bash
jmo report results/ --profile --human-logs
```

The `--profile` flag writes `summaries/timings.json`, which shows how long the report took to read and normalize each tool's output. It does not show how long the tools ran: the scan records that itself, in a `scan-timings.json` in each target's results folder, one row per tool. Look there to find a slow scanner.

**4. Inspect the results**

Raw tool output lands in `results/individual-repos/<repo>/` and unified summaries in `results/summaries/`. See [Output overview](#output-overview) for the full file list and format details.

**5. Open the dashboard**

```bash
# macOS
open results/summaries/dashboard.html

# Linux
xdg-open results/summaries/dashboard.html
```

The dashboard is a self-contained HTML file with sorting, filtering, severity badges, and expandable code context — no web server needed. See [HTML Dashboard v2](#html-dashboard-v2-enhanced-ux) for the full feature list.

**Putting it all together (copy-paste version):**

```bash
# Install tools, scan, report, and open dashboard — four commands
jmo tools install
jmo scan --repo ~/projects/my-python-app --human-logs
jmo report results/ --profile --human-logs
open results/summaries/dashboard.html   # macOS (use xdg-open on Linux)
```

## Tool Management

JMo Security orchestrates the security scanners in the [tool matrix](TOOLS.md#the-tool-matrix), plus OPA for policy-as-code. For native installations (non-Docker), use the `jmo tools` command to manage these tools.

**Docker users:** Skip this section for tool binaries - Docker images include all of them pre-installed. Tool management is for native/pip installations only. One exception: osv-scanner's offline vulnerability databases are not baked into the image, so `jmo tools update` still has a job to do in a container - see [Docker: osv-scanner's Offline Databases](DOCKER_README.md#osv-scanners-offline-databases).

### Checking Tool Status

```bash
# Show tool status (default)
jmo tools

# Check every tool in the matrix
jmo tools check

# Check specific tools
jmo tools check trivy opengrep checkov

# JSON output for automation
jmo tools check --json
```

The table lists the scanners; OPA, the policy engine, is reported on its own "Policy engine" line below it.

**Output shows:**

- Installation status (installed/missing)
- Installed vs expected versions
- Outdated indicators
- Platform-specific install hints

### Installing Tools

Tool installation is **parallel by default** (3-4x faster than sequential). Pip packages are batched, npm packages are batched, and binary downloads run concurrently.

```bash
# Interactive installation of the tool matrix plus OPA (parallel, prompts for confirmation)
jmo tools install

# Non-interactive (CI/CD)
jmo tools install --yes

# Install specific tools
jmo tools install trivy opengrep checkov

# Increase parallel workers (default: 4, max: 8)
jmo tools install --jobs 8

# Sequential mode (for debugging)
jmo tools install --sequential

# Dry-run (show what would be installed)
jmo tools install --dry-run

# Generate install script for review
jmo tools install --print-script > install-tools.sh
```

**Installation methods (platform-specific):**

| Platform | Methods (in priority order) |
|----------|----------------------------|
| Linux | pip, binary download |
| macOS | pip, binary download |
| Windows | pip, binary download |

**Binary downloads:** Most tools are pinned release binaries downloaded from GitHub to `~/.jmo/bin/`. Checkov goes into an isolated virtual environment. [TOOLS.md](TOOLS.md#installation) lists the method and location for every tool. JMo runs its own copy of a tool before one on your `PATH` ([which copy JMo runs](TOOLS.md#which-copy-jmo-runs)).

### Updating Tools

```bash
# Update all outdated tools
jmo tools update

# Update critical security tools only
jmo tools update --critical-only

# Update specific tool
jmo tools update trivy

# Non-interactive
jmo tools update --yes
```

**Critical tools** are flagged in `versions.yaml` and include tools where outdated versions may miss vulnerabilities (e.g., Trivy, TruffleHog).

A bare `jmo tools update` also refreshes osv-scanner's offline vulnerability databases (`~/.jmo/osv-db`, ~280 MB across eleven ecosystems), even when osv-scanner's own binary is already current - the databases are OSV's own daily data, not tied to the pinned version. `jmo tools install` fills them too, the first time osv-scanner is installed. See [Tools: OSV-Scanner](TOOLS.md#when-each-tool-runs).

### Viewing Outdated Tools

```bash
# Show all outdated tools
jmo tools outdated

# Show only critical outdated tools
jmo tools outdated --critical-only

# JSON output
jmo tools outdated --json
```

### Listing Tools

```bash
# List all available tools
jmo tools list

# JSON output
jmo tools list --json
```

### Uninstalling

```bash
# Remove JMo's data from ~/.jmo and keep the security tools
jmo tools uninstall

# Remove the whole ~/.jmo folder, the tools in it included
jmo tools uninstall --all

# Preview what would be removed
jmo tools uninstall --dry-run

# Skip confirmation
jmo tools uninstall --yes
```

Without `--all`, the command removes `config.yml`, `schedules.json`, `cache/` and `tmp/` from `~/.jmo`, keeps the security tools there (`bin/`, `tools/`, `yara-rules/`, `osv-db/`, `zap-home/`), and leaves every other entry, such as your `policies/` and `adapters/`, in place and names it. When nothing is left, `~/.jmo` itself goes, unless it is a link.

**What gets removed with `--all`:** the whole `~/.jmo/` directory — including JMo-managed tool binaries, isolated virtual environments under `~/.jmo/tools/`, and your `policies/` and `adapters/` — followed by the `jmo-security` package where pip shows it.

Both modes remove the `jmo-security` package where pip shows it as the final step, after `~/.jmo` cleanup completes. A scan writes its history to `.jmo/history.db` in the folder it ran in; a `history.db` in `~/.jmo` is left in place without `--all` and removed with it.

**What requires manual removal:**

- Pip-installed tool packages in your Python environment (run `pip uninstall <package>`)
- Homebrew-installed tools (run `brew uninstall <tool>`)
- System packages installed via apt

### Cleaning Isolated Venvs

Checkov has pip dependencies that would conflict with JMo's own, so it is automatically installed in an **isolated virtual environment** at `~/.jmo/tools/venvs/<tool>/`.

```bash
# Show what isolated venvs exist (dry run)
jmo tools clean

# Remove all isolated venvs
jmo tools clean --force
```

**When to use:**

- To fix corrupted tool installations
- To reclaim disk space
- Before reinstalling conflicting tools

**After cleaning**, reinstall the tools:

```bash
jmo tools install checkov
```

**Note:** Tools installed in isolated venvs are automatically discovered by `jmo tools check` and work transparently with all JMo commands.

### Pre-Scan Tool Checks

Before it scans, `jmo scan` checks the requested tools that read its targets, and so does `jmo ci`, which runs the same scan. A tool is missing when it is not installed. YARA-X is missing something too when its engine is installed and the pinned rules JMo fetches for it are not: the rules are fetched with the missing tools. (`jmo wizard` checks the tools of its scan itself, before it starts one.)

**At a terminal**, the scan lists what is missing and asks:

1. Install what is missing now. This is the default: Enter installs.
2. Continue. A missing tool is recorded as `failed:not installed`.
3. Cancel the scan, which exits 2.

Ctrl-C at the question, or while the tools install, ends the command with exit code 130.

**When nobody can answer**, the scan installs what is missing before it starts, and says so in a line that names `--no-install`. Nobody can answer when the input is not a terminal, when `CI` or `JMO_NON_INTERACTIVE` is set, or when the input ends at the question. So a pipeline, a script or a `jmo schedule` cron job on a machine without the scanners installs them on its first run, and on a machine that is thrown away after each run, it installs them every time.

**What the install costs.** Each tool is installed as `jmo tools install` installs it, one after another. On a machine with none of them, a repository scan downloads ten scanners, OSV-Scanner's offline databases (about 280 MB) and YARA-X's rules, which takes some minutes. Two of the ten, Opengrep and zizmor, are downloaded with no checksum to check them against, as `jmo tools install` downloads them, and the scan prints the installer's warning that they were not verified; so is ZAP, which a URL scan installs. The other release files are checked, and one that does not match is not installed: ShellCheck's against sha256 values that JMo carries, the rest against the checksum file their release publishes. YARA-X's rules are checked against the commit JMo pins. JMo checks no checksum for Checkov, which pip installs, or for OSV-Scanner's databases, which only have to be whole zip files. A tool whose install fails is named with the reason, and the scan goes on. A release binary whose install failed is not there, so the scan records it as `failed:not installed`. A ZAP install that fails leaves the ZAP that was there, if there was one; when it cannot put that one back, the old ZAP lies whole in `.jmo_earlier_zap` beside its place until the next install, or `jmo tools install zap --force`, puts it back ([Known limitations](KNOWN_LIMITATIONS.md#a-zap-install-that-is-killed-can-leave-no-zap-until-the-next-one)). When the scan finds a copy of a tool whose install failed, such as a ZAP on `PATH` under the name `zap`, it runs that copy, and the line about the failed install says so. The next scan tries again to install a tool that is missing, so leave out one that cannot install on this machine ([Checkov on Python 3.15](KNOWN_LIMITATIONS.md#checkov-cannot-install-on-python-315), for one) with `--skip-tools` or the `tools:` list in `jmo.yml`. YARA-X whose rules could not be fetched still runs, and fails without them.

**To install nothing**, pass `--no-install`. Nothing is installed or asked, and a missing tool is recorded as `failed:not installed`:

```bash
jmo scan --repo ./myapp --no-install
```

`--allow-missing-tools` also installs nothing and asks nothing, and records a missing tool as `skipped:not installed` instead. `jmo wizard` passes it to every scan it starts. `jmo schedule create` has no option for either flag: to keep a schedule's scans from installing, list only installed tools under `tools:` in the `jmo.yml` of the folder where you ran `jmo schedule install`, which is where its cron job runs. Inside the Docker image the check is skipped: the image carries the tools.

**Critical update warnings:**

- Non-blocking warning at scan start if critical tools are outdated
- Suggests `jmo tools update --critical-only`

### Platform Support

| Platform | Installation Methods | Notes |
|----------|---------------------|-------|
| Linux | pip, binary | - |
| macOS | pip, binary | - |
| Windows | pip, binary | Every tool in the matrix installs natively |

## Multi-Target Scanning

Scan beyond local repositories to cover your entire infrastructure.

### Supported Target Types

JMO Security now scans 6 target types in a single unified workflow:

1. **Repositories** (existing) - Local Git repositories
2. **Container Images** (NEW) - Docker/OCI images from registries
3. **IaC Files** (NEW) - Terraform, CloudFormation, Kubernetes manifests
4. **Web URLs** (NEW) - Live web applications and APIs (DAST)
5. **GitLab Repos** (NEW) - GitLab-hosted repositories
6. **Kubernetes Clusters** (NEW) - Live K8s clusters

### Quick Examples

```bash
# Scan a container image
jmo scan --image nginx:latest --tools trivy syft

# Scan multiple images from file
jmo scan --images-file images.txt --results-dir ./image-scan

# Scan a Terraform file
jmo scan --terraform-state main.tf --tools checkov trivy

# Scan CloudFormation template
jmo scan --cloudformation template.yml --tools checkov trivy

# Scan Kubernetes manifest
jmo scan --k8s-manifest deployment.yaml --tools checkov trivy

# Scan live web application (DAST)
jmo scan --url https://example.com --tools zap

# Scan multiple URLs from file
jmo scan --urls-file urls.txt --tools zap

# Scan GitLab repository
jmo scan --gitlab-repo mygroup/myrepo --gitlab-token TOKEN --tools trufflehog

# Scan Kubernetes cluster
jmo scan --k8s-context prod --k8s-namespace default --tools trivy

# Scan all namespaces in cluster
jmo scan --k8s-context prod --k8s-all-namespaces --tools trivy

# Scan multiple target types in one command
jmo scan \
  --repo ./myapp \
  --image myapp:latest \
  --terraform-state main.tf \
  --url https://myapp.com \
  --gitlab-repo myorg/backend \
  --k8s-context prod \
  --results-dir ./comprehensive-scan
```

### CLI Arguments Reference

#### Container Images

- `--image IMAGE`: Scan a container image (format: `registry/image:tag`). Repeat it to scan several; each gets its own results, and one given twice is scanned once
- `--images-file FILE`: File with one image per line (supports `#` comments)

**Example images.txt:**

```text
# Production images
nginx:latest
mysql:8.0
redis:7.2-alpine

# Custom images
myregistry.io/myapp:v1.2.3
ghcr.io/myorg/api:main
```

**Tools used:** Trivy (vulnerabilities, secrets, misconfigurations), Syft (SBOM generation)

#### IaC Files

- `--terraform-state FILE`: Terraform file to scan, such as main.tf (Terraform state is refused: no tool JMo runs reads it)
- `--cloudformation FILE`: CloudFormation template (JSON/YAML)
- `--k8s-manifest FILE`: Kubernetes manifest file

**Tools used:** Checkov (policy-as-code), Trivy (configuration scanning)

**Note:** Type detection is automatic based on flag used. All IaC files support both Checkov and Trivy scanning.

#### Web URLs (DAST)

- `--url URL`: Single web application URL to scan
- `--urls-file FILE`: File with URLs (one per line, supports `#` comments)
- `--api-spec FILE|URL`: an OpenAPI definition (a file, or the http(s) URL it is served from) for zap to import. It needs `--url`: zap sends every operation the definition lists to that address and never to the servers the definition names. The URL is kept as you typed it, because zap gives its path meaning: an empty path keeps the definition's base path, and any path, `/` included, replaces it. A definition that cannot be read is refused together with its `--url`. Nuclei scans `--url` as usual.

**Example urls.txt:**

```text
# Production endpoints
https://api.example.com
https://app.example.com
https://admin.example.com/login

# Staging environment
https://staging.example.com
```

**Tools used:**

- **OWASP ZAP:** Dynamic application security testing (DAST) with spider, active scanner
- **Nuclei:** Fast vulnerability scanner with 4000+ community templates (CVEs, misconfigurations, API security)

**URL schemes supported:** `http://`, `https://`, `file://` (for local HTML files)

**Tool Selection:**

- Use `--tools zap` for comprehensive DAST with active scanning (slower, thorough)
- Use `--tools nuclei` for fast template-based scanning (CVEs, known issues)
- Use `--tools zap nuclei` for both comprehensive + fast scanning (the default when `--tools` is omitted)

#### GitLab Integration

- `--gitlab-url URL`: GitLab instance URL (default: `https://gitlab.com`)
- `--gitlab-token TOKEN`: GitLab access token (or use `GITLAB_TOKEN` env var)
- `--gitlab-repo REPO`: The GitLab repository to scan (format: `group/repo`). JMo does not list a group's projects yet ([Known Limitations](KNOWN_LIMITATIONS.md#a-gitlab-group-cannot-be-scanned-as-a-whole))

**Tools used:** Full repository scanner (TruffleHog, Gitleaks, Syft, Trivy, YARA-X, plus Opengrep, Hadolint, ShellCheck, zizmor, OSV-Scanner, jmo-native and Checkov when their content is present)

**Architecture:** GitLab repos are cloned temporarily and scanned using the same repository scanner as local repos, providing comprehensive coverage instead of secrets-only scanning

**Authentication:**

```bash
# Via environment variable (recommended)
export GITLAB_TOKEN="glpat-xxxxxxxxxxxxxxxxxxxx"
jmo scan --gitlab-repo mygroup/myrepo

# Via CLI argument
jmo scan --gitlab-repo mygroup/myrepo --gitlab-token "glpat-xxxxxxxxxxxxxxxxxxxx"
```

**Permissions required:** `read_api`, `read_repository` scopes

#### Kubernetes Clusters

- `--k8s-context CONTEXT`: Kubernetes context to use (from kubeconfig)
- `--k8s-namespace NAMESPACE`: Specific namespace to scan
- `--k8s-all-namespaces`: Scan all namespaces (overrides `--k8s-namespace`)

**Tools used:** Trivy (K8s cluster vulnerabilities, misconfigurations)

**Prerequisites:**

- `kubectl` installed and configured
- Valid kubeconfig with cluster access
- Appropriate RBAC permissions (read-only sufficient)

**Examples:**

```bash
# Scan specific namespace
jmo scan --k8s-context prod --k8s-namespace default --tools trivy

# Scan all namespaces
jmo scan --k8s-context prod --k8s-all-namespaces --tools trivy

# Scan using current context
jmo scan --k8s-namespace kube-system --tools trivy
```

### Results Directory Structure

Multi-target scanning creates separate directories for each target type:

```text
results/
├── individual-repos/          # Repository scans (existing)
│   └── myapp/
│       ├── trufflehog.json
│       ├── opengrep.json
│       └── trivy.json
├── individual-images/         # Container image scans
│   └── nginx_latest/
│       ├── trivy.json
│       └── syft.json
├── individual-iac/            # IaC file scans
│   └── infrastructure/
│       ├── checkov.json
│       └── trivy.json
├── individual-web/            # Web URL scans
│   └── example_com/
│       └── zap.json
├── individual-gitlab/         # GitLab repository scans
│   └── mygroup_myrepo/
│       └── trufflehog.json
├── individual-k8s/            # Kubernetes cluster scans
│   └── prod_default/
│       └── trivy.json
└── summaries/                 # Unified aggregated reports
    ├── findings.json          # All findings from all target types
    ├── SUMMARY.md
    ├── dashboard.html
    ├── findings.sarif
    ├── COMPLIANCE_SUMMARY.md
    ├── PCI_DSS_COMPLIANCE.md
    └── attack-navigator.json
```

**Key points:**

- Each target type has its own `individual-{type}/` directory
- Target names are sanitized (special characters replaced with `_`)
- `summaries/` contains unified reports across all target types
- Findings are deduplicated by fingerprint ID across all targets
- The results directory holds matched source text (opengrep's debug log is in each target's `.opengrep/`), so treat it like the code it scanned, for example before uploading it as a CI artifact ([RESULTS_GUIDE.md](RESULTS_GUIDE.md#the-results-directory-structure))

### Multi-Target CI/CD Integration

Use multi-target scanning in CI pipelines:

```yaml
# GitHub Actions example
name: Comprehensive Security Scan
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Multi-Target Security Scan
        run: |
          # Scan repository code
          jmo scan --repo . --tools trufflehog opengrep trivy

          # Scan container images in docker-compose
          jmo scan \
            --image nginx:latest \
            --image redis:7.2 \
            --results-dir ./results

          # Scan IaC files
          jmo scan \
            --terraform-state main.tf \
            --k8s-manifest k8s/deployment.yaml \
            --results-dir ./results

          # Scan live staging environment
          jmo scan --url https://staging.example.com --tools zap --results-dir ./results

          # Generate unified reports
          jmo report ./results --fail-on HIGH --profile

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: results/summaries/findings.sarif

      - name: Upload Dashboard
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: security-dashboard
          path: results/summaries/dashboard.html
```

### Advanced Multi-Target Workflows

#### Scenario 1: Complete Infrastructure Audit

Scan all infrastructure components in one command:

```bash
jmo ci \
  --repo ./application-code \
  --image myregistry.io/app:v1.0.0 \
  --terraform-state ./infra/main.tf \
  --cloudformation ./infra/cloudformation.yml \
  --url https://app.example.com \
  --k8s-context prod \
  --k8s-all-namespaces \
  --fail-on HIGH \
  --profile \
  --results-dir ./full-audit
```

#### Scenario 2: Container Registry Audit

Scan all images in your registry:

```bash
# Create images list
docker images --format "{{.Repository}}:{{.Tag}}" > registry-images.txt

# Scan all images
jmo scan --images-file registry-images.txt --tools trivy syft --results-dir ./registry-audit

# Generate report
jmo report ./registry-audit --fail-on CRITICAL
```

#### Scenario 3: Multi-Environment DAST Scanning

Scan development, staging, and production:

```bash
# Create URLs file
cat > environments.txt <<EOF
https://dev.example.com
https://staging.example.com
https://prod.example.com
EOF

# Scan all environments
jmo scan --urls-file environments.txt --tools zap --results-dir ./dast-scan
```

#### Scenario 4: A Self-Hosted GitLab Repository

Scan a repository on your own GitLab instance (one `--gitlab-repo` per scan; JMo does not list a group's projects yet):

```bash
export GITLAB_TOKEN="glpat-xxxxxxxxxxxxxxxxxxxx"

jmo scan \
  --gitlab-url https://gitlab.company.com \
  --gitlab-repo engineering/api \
  --tools trufflehog \
  --results-dir ./gitlab-audit \
  --threads 4
```

### Performance Tips

**1. Parallel scanning with multiple targets:**

```bash
# Separate scans in parallel (faster but separate result dirs)
jmo scan --repo ./app1 --results-dir ./results/app1 &
jmo scan --image app1:latest --results-dir ./results/app1 &
wait

# Single unified scan (slower but single result dir)
jmo scan --repo ./app1 --image app1:latest --results-dir ./results
```

**2. Batch processing:**

```bash
# Process batches of images
split -l 10 all-images.txt batch-
for batch in batch-*; do
  jmo scan --images-file "$batch" --results-dir "./results/$(basename $batch)"
done
```

### Tool Compatibility Matrix

| Target Type | Trivy | Syft | Checkov | ZAP | TruffleHog | Opengrep |
|-------------|-------|------|---------|-----|------------|---------|
| Repositories | ✓ | ✓ | ✓ | - | ✓ | ✓ |
| Container Images | ✓ | ✓ | - | - | - | - |
| IaC Files | ✓ | - | ✓ | - | - | - |
| Web URLs | - | - | - | ✓ | - | - |
| GitLab Repos | ✓ | ✓ | ✓ | - | ✓ | ✓ |
| Kubernetes | ✓ | - | - | - | - | - |

The full mapping for every tool is in [TOOLS.md](TOOLS.md#target-types).

**Note:**

- **GitLab Repos** now run full repository scanner instead of TruffleHog-only
- **Web URLs** now include Nuclei (API security scanner) in addition to ZAP
- GitLab repos also scan each container image they name, as an image target of its own (results in `individual-images/<group>_<repo>__<image>/`), when a requested tool reads an image (Trivy, Syft); otherwise one INFO line says how many were found. The images are read from each Dockerfile's `FROM` instructions, the `image:` of each service that has no `build:` (compose builds that one) in a `docker-compose*` or `compose*` file, `.yml` or `.yaml`, and the `containers` and `initContainers` of each Kubernetes manifest: a YAML document with an `apiVersion` and a `kind`, whatever the file is called and whatever its kind is, read at its `spec` (a Pod), at `spec.template.spec` (a Deployment, StatefulSet, DaemonSet, Job, ReplicaSet or any other kind with a pod template) or at `spec.jobTemplate.spec.template.spec` (a CronJob). A compose file or manifest under `node_modules`, `vendor`, `.venv`, `venv` or `.git` is not read. A value that is not an image reference (`FROM {{ base }}`) is named in a WARNING and skipped. The image is pulled from its registry mid-scan, so one the scanner cannot pull is a failed image target, as it would be with `--image`
- Tool selection is automatic based on target type. Use `--tools` to override defaults.

### Troubleshooting Multi-Target Scans

**No targets found:**

- Verify file paths exist (IaC files, image lists, URL lists)
- Check GitLab token has correct permissions
- Ensure kubectl is configured for K8s scanning

**Image scan fails:**

- Verify Docker/Podman is running for local images
- Check registry authentication for private images
- Use `docker login` before scanning private registries

**ZAP scan timeout:**

- Each zap run is one automation plan, and `per_tool.zap.timeout` (default 900 s; a `--timeout` on the command line sets it too) is its whole budget: the spider gets a third of its minutes, the active scan the rest less two (the passive wait and startup), at least a minute each. zap stops itself and writes its report before JMo's timeout would kill it. Raise the timeout to scan deeper: `per_tool: {zap: {timeout: 1800}}`. Do not set it below 300 s: under about 180 s the plan's jobs, at least a minute each, cannot finish in time, and zap is killed before it writes its report
- `-config spider.maxDuration=N` in `zap.flags` limits nothing: the plan's spider reads its own limit, and the `-config` value is not read
- zap's Java heap is `per_tool.zap.heap`, 512m by default on every OS. A wide site can run it out (one did after about 13,000 requests); raise it with `per_tool: {zap: {heap: 2g}}`. Give a size with its unit (`768m`, `2g`): a bare number is bytes to java. A zap run reserves its heap plus 90 MB of the scan's memory budget (`--memory-budget`)

**Nuclei scan issues:**

- Ensure Nuclei templates are up to date: `nuclei -update-templates`
- For private/internal apps, use: `nuclei.flags: ["-rl", "150"]` to limit request rate
- Filter by severity: `nuclei.flags: ["-severity", "critical,high"]`
- Exclude specific templates: `nuclei.flags: ["-exclude-tags", "fuzzing,dos"]`

**GitLab scan fails:**

- Verify token: `curl -H "PRIVATE-TOKEN: $GITLAB_TOKEN" https://gitlab.com/api/v4/user`
- Check group/repo name format: `group/repo` or `group/subgroup/repo`
- Ensure token has `read_api` and `read_repository` scopes

**K8s scan fails:**

- Test kubectl access: `kubectl --context prod get pods -n default`
- Check RBAC permissions: `kubectl auth can-i list pods --all-namespaces`
- Verify Trivy supports your K8s version: `trivy k8s --help`

## Output overview

All output formats use a metadata wrapper structure `{"meta": {...}, "findings": [...]}`. See [RESULTS_GUIDE.md](RESULTS_GUIDE.md) for complete specification.

Unified summaries live in `results/summaries/`:

- **findings.json** — Machine‑readable normalized findings with metadata envelope
- **findings.csv** — Spreadsheet-friendly format with metadata header
- **SUMMARY.md** — Enhanced Markdown summary (see below)
- **findings.yaml** — Optional YAML (if PyYAML available, includes metadata)
- **dashboard.html** — Interactive dashboard with dual-mode support (inline ≤1000 findings, external >1000 findings)
- **findings.sarif** — SARIF 2.1.0 output (enabled by default)
- **timings.json** — Present when `jmo report --profile` is used
- **SUPPRESSIONS.md** — Summary of filtered IDs when suppressions are applied

**Metadata Structure:**

All JSON/YAML outputs now include scan metadata:

```json
{
  "meta": {
    "output_version": "1.0.0",
    "jmo_version": "1.0.0",
    "schema_version": "1.2.0",
    "timestamp": "2025-11-04T12:34:56Z",
    "scan_id": "scan-abc123",
    "tools": ["trivy", "semgrep", "trufflehog"],
    "target_count": 5,
    "finding_count": 42,
    "platform": "Linux"
  },
  "findings": [...]
}
```

Per‑repo raw tool output is under `results/individual-repos/<repo>/`.

### Enhanced Markdown Summary (SUMMARY.md)

**October 2025 Enhancement:** SUMMARY.md now provides actionable risk breakdown with remediation priorities.

**Key Features:**

- 📊 **Visual Indicators**: Emoji badges (🔴 CRITICAL/HIGH, 🟡 MEDIUM, ⚪ LOW, 🔵 INFO) for quick severity scanning
- 📁 **Top Risks by File**: Table showing top 10 files by risk with severity and most common issue
- 🔧 **By Tool**: Per-tool severity breakdown (e.g., `` `trufflehog`: 32 findings (🔴 32 HIGH) ``)
- ✅ **Remediation Priorities**: Top 3-5 actionable next steps prioritized by impact
- 🏷️ **By Category**: Findings grouped by type (Secrets, Vulnerabilities, IaC/Container, Code Quality) with percentages
- 📝 **Enhanced Top Rules**: Long rule IDs simplified with full name reference

**Example Output:**

```markdown
# Security Summary

Total findings: 57 | 🔴 36 HIGH | 🟡 20 MEDIUM | ⚪ 1 LOW

## Top Risks by File

| File | Findings | Severity | Top Issue |
|------|----------|----------|-----------|
| `secrets-demo.json` | 32 | 🔴 HIGH | `generic-api-key` (32×) |
| `docker-compose.yml` | 12 | 🟡 MEDIUM | `no-new-privileges` (6×) |
| `Dockerfile` | 2 | 🔴 HIGH | `missing-user-entrypoint` |

## Remediation Priorities

1. **Rotate 32 exposed secrets** (HIGH) → See findings for rotation guide
2. **Fix `missing-user`** (2 findings) → Review container security best practices
3. **Address 4 code security issues** → Review SAST findings

## By Category

- 🔑 Secrets: 32 findings (56% of total)
- 🔧 Code Quality: 25 findings (44% of total)
```

**Why It Matters:**

- **Executive value**: Risk breakdown and category percentages provide C-level visibility
- **Actionability**: Remediation priorities transform findings into clear next steps
- **Triage efficiency**: File breakdown shows where to focus effort first
- **Tool ROI**: Per-tool severity breakdown shows which tools contribute most value

Data model: Aggregated findings conform to a CommonFinding shape used by all reporters. See `docs/schemas/common_finding.v1.json` for the full schema. At a glance, each finding includes:

- id (stable fingerprint), ruleId, severity (CRITICAL|HIGH|MEDIUM|LOW|INFO)
- tool { name, version }, message, location { path, startLine, endLine? }
- optional: title, description, remediation, references, tags, cvss, context, raw

### EPSS/KEV Risk Prioritization

JMo Security automatically enriches CVE findings with EPSS (Exploit Prediction Scoring System) and CISA KEV (Known Exploited Vulnerabilities) data to help you prioritize remediation efforts based on real-world exploit activity.

**How It Works:**

When findings contain CVE identifiers, the system:

1. **Queries EPSS API** (FIRST.org) — Gets exploit probability (0.0-1.0) and percentile ranking
2. **Checks CISA KEV Catalog** — Identifies CVEs actively exploited in the wild
3. **Calculates Priority Score** (0-100) — Combines severity, EPSS, KEV status, and reachability

**Priority Formula:**

```text
severity_score = {CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 2, INFO: 1}
epss_multiplier = 1.0 + (epss_score × 4.0)  # Scale 0.0-1.0 → 1.0-5.0
kev_multiplier = 3.0 if is_kev else 1.0
reachability_multiplier = 1.0  # Placeholder for future enhancement

priority = (severity_score × epss_multiplier × kev_multiplier × reachability_multiplier) / 1.5
# Normalized to 0-100 scale, capped at 100
```

**Priority Thresholds:**

- **Critical (≥80)**: Immediate action required (KEV findings, high EPSS + CRITICAL severity)
- **High (60-79)**: Prioritize in next sprint (high EPSS or HIGH severity)
- **Medium (40-59)**: Address in upcoming release (moderate risk)
- **Low (<40)**: Backlog (low exploitability)

**Where You'll See It:**

1. **HTML Dashboard** — Priority column with color-coded badges, KEV indicator badges, sortable by priority
2. **SUMMARY.md** — Dedicated "Priority Analysis (EPSS/KEV)" section showing:
   - KEV findings (actively exploited CVEs)
   - High EPSS findings (>50% exploit probability in next 30 days)
   - Priority distribution (Critical/High/Medium/Low)
   - Top priority findings with score breakdown
3. **findings.json** — `priority` object with:
   - `priority`: float (0-100)
   - `epss`: float (0.0-1.0, probability of exploitation)
   - `epss_percentile`: float (0.0-1.0, ranking against all CVEs)
   - `is_kev`: boolean (true if CISA KEV)
   - `kev_due_date`: string (YYYY-MM-DD, federal agency deadline if KEV)
   - `components`: dict (severity_score, epss_multiplier, kev_multiplier, breakdown)

**Caching for Performance:**

- **EPSS**: SQLite cache with 7-day TTL (~/.jmo/cache/epss.db)
- **KEV**: JSON cache with 1-day TTL (~/.jmo/cache/kev_catalog.json)
- **Bulk API optimization**: Fetches all CVEs in single API call for speed

**Example Priority Section (SUMMARY.md):**

```markdown
## Priority Analysis (EPSS/KEV)

### ⚠️ CISA KEV: Actively Exploited (Immediate Action Required)

1. `CVE-2024-1234` (`lodash@4.17.19`)
   - Priority: 100/100 (CRITICAL + KEV)
   - EPSS: 0.95 (95% exploit probability, 99.9th percentile)
   - KEV Due Date: `2024-10-15`
   - Location: `package.json:12`

### 🔥 High EPSS (>50% Exploit Probability in Next 30 Days)

1. `CVE-2024-5678` (`express@4.17.1`)
   - Priority: 68/100 (HIGH)
   - EPSS: 0.76 (76% exploit probability, 92nd percentile)
   - Location: `package.json:15`

### Priority Distribution

- Critical Priority (≥80): 1 finding
- High Priority (60-79): 1 finding
- Medium Priority (40-59): 0 findings
- Low Priority (<40): 3 findings
```

**Example HTML Dashboard Priority Column:**

| Priority | Severity | Rule ID | File | KEV |
|----------|----------|---------|------|-----|
| **100** 🔴 | CRITICAL | CVE-2024-1234 | package.json | 🚨 KEV |
| **68** 🟠 | HIGH | CVE-2024-5678 | package.json | - |
| **35** 🟡 | MEDIUM | CVE-2024-9999 | Dockerfile | - |

**Graceful Degradation:**

- If EPSS/KEV APIs unavailable, prioritization falls back to severity-only scoring
- Non-CVE findings (secrets, code quality) still receive priority scores based on severity
- No configuration required — automatic enrichment when CVEs detected

**Use Cases:**

- **Triage**: Sort dashboard by priority to focus on highest-risk findings first
- **SLA Management**: Use KEV due dates for federal compliance or internal SLAs
- **Metrics**: Track "Critical Priority" count over time as a security KPI
- **Communication**: Share KEV count with executives ("3 actively exploited CVEs found")

## Cross-Tool Deduplication

JMo Security automatically clusters duplicate findings detected by multiple tools into a single consensus finding. How much this shrinks a report depends entirely on how much the tools that ran overlap; see [Known limitations](KNOWN_LIMITATIONS.md#deduplication) for what it measures on the corpora this repository can reproduce.

### How It Works

When multiple tools detect the same underlying issue, JMo clusters them into a single "consensus finding":

**Before (2 separate findings):**

- Trivy: HIGH - SQL Injection in app.py:42
- Semgrep: HIGH - SQL injection detected in app.py:42

**After (1 consensus finding):**

- Detected by 2 tools | MEDIUM CONFIDENCE
- Tools: trivy, semgrep
- SQL Injection vulnerability in query construction
- app.py:42

### Confidence Levels

- **HIGH:** 4+ tools agree (very likely true positive)
- **MEDIUM:** 2-3 tools agree (likely true positive)
- **LOW:** Single tool (requires validation)

### Configuration

```yaml
# jmo.yml
deduplication:
  similarity_threshold: 0.65   # Strictness (0.5-1.0, default: 0.65)
                               # Lower = more aggressive clustering (fewer duplicates shown)
                               # Higher = stricter matching (more findings shown)
```

**Environment Variable Override:**

```bash
# Override threshold for specific scans (useful in CI/CD)
export JMO_DEDUP_THRESHOLD=0.55  # More aggressive
jmo report results/

export JMO_DEDUP_THRESHOLD=0.80  # Stricter matching
jmo report results/
```

**Precedence:** Environment variable > jmo.yml > Default (0.65)

A threshold set to anything but a number from 0.5 to 1.0 is ignored with a warning and counts as not set.

**Clustering cannot be turned off.** `1.0` is the strictest value: two findings of different tools then match only when the comparison rates each part it looks at (location, message and metadata) as fully alike. They can match without holding the same text, because paths and messages are normalised before they are compared. Dependency findings, those that name a package and its version, are merged by identity, whatever the threshold is ([Known limitations](KNOWN_LIMITATIONS.md#deduplication)).

A `jmo.yml` written for an earlier version may hold a threshold that did nothing then and takes effect now, which can change the ids of merged findings, what a suppression covers and whether `--fail-on` passes ([Known limitations](KNOWN_LIMITATIONS.md#a-trend-over-several-scans-counts-what-each-scan-found)).

### Best Practices

1. **Trust HIGH confidence findings first** - Multiple tools agreeing is strong signal
2. **Validate MEDIUM confidence** - 2 tools may still have false positives
3. **Review LOW confidence carefully** - Single tool detections need scrutiny
4. **Check duplicate findings** - Expand duplicates in dashboard to see all detections

### How the Algorithm Works

Cross-tool deduplication uses a multi-dimensional similarity algorithm combining:

- **Location (50%):** Path + line range overlap (primary signal for same-issue detection)
- **Message (25%):** Fuzzy + token matching (e.g., "SQL injection" vs "SQL Injection vulnerability")
- **Metadata (25%):** CWE/CVE/Rule ID matching + rule equivalence mapping

Findings of different tools whose similarity reaches the configured threshold (0.65 unless set) can be merged into one consensus finding, which holds at most one finding of each tool. It merges every member: their CWEs, references, tags and compliance mappings are combined, the CVSS is the best any member reports (v3.x over v4.0 over v2.0, whatever the numbers, then the higher score within a version), and a KEV listing or a higher EPSS on any member carries over. The highest-severity member leads (a tie goes to the tool name, then the finding id, never to the order the tools' outputs loaded in): the consensus takes its id (`cluster-<id>`), location and message, and the others are attached as duplicates in `context.duplicates`, each with its own `raw`.

**Algorithm Selection:**

- **<500 findings:** Greedy algorithm (O(n×k), simpler overhead)
- **≥500 findings:** LSH algorithm (O(n log n), uses locality-sensitive hashing for scalability)

**Example Consensus Finding:**

```json
{
  "id": "cluster-abc123",
  "severity": "HIGH",
  "message": "SQL Injection vulnerability in query construction",
  "detected_by": [
    {"name": "trivy", "version": "0.50.0"},
    {"name": "semgrep", "version": "1.60.0"}
  ],
  "confidence": {
    "level": "MEDIUM",
    "tool_count": 2,
    "avg_similarity": 0.90
  },
  "context": {
    "duplicates": [
      {
        "id": "fp2",
        "tool": {"name": "semgrep"},
        "similarity_score": 0.90
      }
    ]
  }
}
```

### Performance Impact

- **Time:** <2 seconds for 1000 findings, <10 seconds for 10000 findings
- **Scalability:** LSH algorithm enables O(n log n) clustering for large scans
- **Reduction:** Depends on how much the tools that ran overlap — see [Known limitations](KNOWN_LIMITATIONS.md#deduplication)

## Configuration (jmo.yml)

`jmo.yml` controls what runs and how results are emitted. Every setting is a top‑level key; there are no profile blocks. Top‑level fields supported by the CLI include:

- tools: the scanners to consider. Optional: when it is absent, every scan considers the whole [tool matrix](TOOLS.md#the-tool-matrix), and the target's content decides which of them run. `--tools` on the command line overrides it
- outputs: [json, md, yaml, html, simple-html, sarif, csv, compliance, suppressions]
  - `compliance` gates `COMPLIANCE_SUMMARY.md`, `PCI_DSS_COMPLIANCE.md` and
    `attack-navigator.json`; `suppressions` gates `SUPPRESSIONS.md`. Both are on by
    default. Before #867 all four were written unconditionally, so `outputs: []`
    still produced them
  - Note: `outputs:` with no list items parses as `None`, not `[]`, so the **default**
    formats apply. Write `outputs: []` to request none
- fail_on: "CRITICAL|HIGH|MEDIUM|LOW|INFO" (empty means do not gate)
- threads: integer worker hint (auto if unset)
- include / exclude: repo name glob filters (applied when using --repos-dir or --targets)
- timeout: default per‑tool timeout seconds
- log_level: DEBUG|INFO|WARN|ERROR (defaults to INFO)
- retries: global retry count for flaky tool invocations (0 by default)
- per_tool: per‑tool overrides (`flags`, `timeout`, and tool-specific keys)
  - A flag JMo must control is dropped with a warning that names it and says why. Which flags
    those are is each tool's own (every one is listed in its row's `reserved_flags`, in
    `scripts/core/tool_descriptors.py`). They come in five kinds, for example:
    - Where it writes or in what format: trivy's and hadolint's `-f`, syft's `-o`
      and `--file`, opengrep's `-o`, `--text` and `--sarif`, nuclei's `-jsonl`, Gitleaks'
      `--report-format`, `--report-path`/`-r` and `--redact`
    - A flag JMo already passes to a tool that refuses one given twice, or whose second one
      would replace JMo's: zizmor's `--offline` (`-o`), TruffleHog's `--no-verification`
      (`verify: true` turns verification on) and `--exclude-paths`, and Gitleaks'
      `--config`/`-c` (a repository's own `.gitleaks.toml` is read instead; see
      [Known limitations](KNOWN_LIMITATIONS.md#gitleaks-extends-a-repositorys-own-gitleakstoml))
    - Its exit code, which JMo reads to tell a run that worked from one that did not:
      trivy's and Gitleaks' `--exit-code`, TruffleHog's `--fail`,
      Checkov's `--soft-fail` and hadolint's `--no-fail` (both exit 0 whatever they find).
      JMo's own `--fail-on` (`jmo ci`, `jmo report`) sets the failure threshold
    - Where JMo's own runners scan: yara-x's and jmo-native's `--target`
    - A download during the scan, which a scan never makes: OSV-Scanner's
      `--download-offline-databases` (`jmo tools update` fetches its databases)
  - A flag another tool spells the same way is left alone: opengrep's `-f` is `--config`, and
    shellcheck's `-o` is `--enable`
  - Each is dropped in every spelling the tool's own parser reads: a value attached (`-ftable`),
    after other short flags (`-qftable` is trivy's `-q -f table`), one dash or two for nuclei and
    OSV-Scanner (`-format table`), and an abbreviation for Checkov and ShellCheck (`--outp`)
  - On Windows, Checkov runs through a `.cmd` launcher, whose arguments cmd.exe
    reads again: a flag holding any of `& | ^ < > %`, or a line break, is dropped with a warning. Give a list
    comma-separated instead (`--skip-check CKV_AWS_1,CKV_AWS_2`); see
    [Known limitations](KNOWN_LIMITATIONS.md#on-windows-a-checkov-flag-cannot-hold-cmdexes-metacharacters).
    ZAP's flags are kept: JMo runs the java command `zap.bat` holds, not `zap.bat`
  - TruffleHog and Gitleaks run twice on a repository with history. `flags` reach the
    working-tree run and `history_flags` the git-history run, since each mode rejects flags the
    other needs (TruffleHog's `--since-commit` and `--branch` are history's). `history: false`
    keeps the tree's scan and skips history, and the tool's row says so
- policy: policy-as-code settings (see [POLICY_AS_CODE.md](POLICY_AS_CODE.md))
- memory_budget_mb: the most memory, in MB, the scan's tool runs hold at once. Each run is
  counted at its tool's measured cost (opengrep 550 MB, osv-scanner 650, nuclei 1,450), and
  one waits while the runs already going plus it would pass the budget; a run larger than the
  budget runs alone. Default: half the memory free when the scan starts, never below 700.
  `--memory-budget` overrides it. `threads` also bounds how many tool runs go at once

Example:

```yaml
tools: [trufflehog, opengrep, syft, trivy, checkov, hadolint, zap, nuclei]
outputs: [json, md, yaml, html, simple-html, sarif, csv, compliance, suppressions]
fail_on: ""
threads: 4
timeout: 600
retries: 0
include: ["*"]
exclude: ["big-monorepo*"]

per_tool:
  opengrep:
    flags: ["--exclude", "generated"]
  trufflehog:
    verify: true  # off by default: ask each issuer whether a secret is live
    history_flags: ["--since-commit", "main"]  # the git-history run only
  gitleaks:
    history: false  # read the working tree, not the history
  trivy:
    flags: ["--no-progress"]
  zap:
    flags: ["-config", "api.disablekey=true"]

policy:
  enabled: true
  auto_evaluate: true
  default_policies: [owasp-top-10, zero-secrets]
```

A `jmo.yml` written for v1.x may still carry `profiles:` or `default_profile:`. Those keys are no longer read: the file loads, a warning names the unknown key, and none of the profile's settings apply. Move what you need to the top level. See [UPGRADE.md](../UPGRADE.md#upgrading-to-v200).

Notes and precedence:

- Severity order is CRITICAL > HIGH > MEDIUM > LOW > INFO. Thresholds gate at and above the chosen level.
- CLI flags override `jmo.yml` where provided: `--tools` over `tools`, `--threads` over `threads`, `--timeout` over `timeout`, `--memory-budget` over `memory_budget_mb`.

## Plugin System

JMo Security uses a plugin-based architecture for all of its adapters, enabling hot-reload during development and community-contributed integrations.

**Key Benefits:**

- **Hot-Reload** - Edit adapter code without reinstalling JMo
- **Fast Development** - 4 hours → 1 hour per adapter (75% reduction)
- **Low-Risk Testing** - Test new tools in `~/.jmo/adapters/` without modifying core

**Quick Commands:**

```bash
# List all loaded plugins
jmo adapters list

# Validate custom adapter
jmo adapters validate ~/.jmo/adapters/custom_tool_adapter.py
```

**Plugin Search Paths (priority order):**

1. `~/.jmo/adapters/` - User plugins (highest priority)
2. `scripts/core/adapters/` - Built-in plugins

**Complete Guide:** [CONTRIBUTING.md — Adding Tool Adapters](../CONTRIBUTING.md#adding-tool-adapters-plugin-system)

## Schedule Management

### Automate recurring security scans with Kubernetes-inspired scheduling

JMo Security provides a comprehensive schedule management system for automated, recurring scans with:

- **Cron-based scheduling** with full cron syntax support
- **Local persistence** in `~/.jmo/schedules.json` with secure permissions (0o600)
- **Multiple backends**: GitLab CI, GitHub Actions, local cron
- **Slack notifications**: Success/failure alerts to team channels
- **Kubernetes-inspired API**: Familiar metadata/spec/status patterns for DevOps teams

### Quick Start

```python
from scripts.core.schedule_manager import (
    ScheduleManager, ScanSchedule, ScheduleMetadata,
    ScheduleSpec, BackendConfig, JobTemplateSpec
)

# Initialize manager
manager = ScheduleManager()

# Create weekly scan schedule
schedule = ScanSchedule(
    metadata=ScheduleMetadata(
        name="weekly-prod-scan",
        labels={"team": "security", "environment": "production"}
    ),
    spec=ScheduleSpec(
        schedule="0 2 * * 1",  # Every Monday at 2 AM UTC
        timezone="UTC",
        backend=BackendConfig(type="gitlab-ci"),
        jobTemplate=JobTemplateSpec(
            targets={"repos_dir": "/repos"},
            results={"dir": "/results"},
            options={"fail_on": "HIGH"},
            notifications={
                "enabled": True,
                "channels": [
                    {
                        "type": "slack",
                        "url": "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
                    }
                ]
            }
        )
    )
)

# Save schedule
manager.create(schedule)
print(f"✅ Created schedule: {schedule.metadata.name}")
print(f"📅 Next run: {schedule.status.nextScheduleTime}")
```

### Schedule CLI Commands

**Status:** Implemented for GitLab CI backend. GitHub Actions and local cron support in active development.

**Available commands:**

```bash
# Create schedule
jmo schedule create --name nightly-audit \
  --cron "0 2 * * *" \
  --repos-dir ~/repos \
  --backend gitlab-ci \
  --description "Nightly security audit"

# List all schedules
jmo schedule list

# Get specific schedule
jmo schedule get nightly-audit

# Update schedule
jmo schedule update nightly-audit --cron "0 3 * * *"

# Delete schedule
jmo schedule delete nightly-audit --force

# Export to GitLab CI
jmo schedule export nightly-audit --backend gitlab-ci > .gitlab-ci.yml

# Suspend/resume
jmo schedule update nightly-audit --suspend
jmo schedule update nightly-audit --resume
```

**Supported backends:**

| Backend | Status | Platform |
|---------|--------|----------|
| **gitlab-ci** | ✅ Complete | GitLab CI/CD |
| **github-actions** | 🚧 In development | GitHub Actions |
| **local-cron** | 🚧 Partial | Linux/macOS cron |

**Complete guide:** [docs/SCHEDULE_GUIDE.md](SCHEDULE_GUIDE.md)

**Python API:** For programmatic access, use the ScheduleManager API (see below)

### Managing Schedules

**List all schedules:**

```python
manager = ScheduleManager()

# List all
schedules = manager.list()
for s in schedules:
    print(f"{s.metadata.name}: {s.spec.schedule} (next: {s.status.nextScheduleTime})")

# Filter by labels
prod_schedules = manager.list(labels={"environment": "production"})
```

**Update existing schedule:**

```python
schedule = manager.get("weekly-scan")
schedule.spec.schedule = "0 3 * * *"  # Change to 3 AM
manager.update(schedule)
```

**Delete schedule:**

```python
success = manager.delete("weekly-scan")
```

### GitLab CI Integration

**Generate GitLab CI YAML:**

```python
from scripts.core.workflow_generators.gitlab_ci import GitLabCIGenerator

generator = GitLabCIGenerator()
schedule = manager.get("weekly-scan")
yaml_content = generator.generate(schedule)

# Write to .gitlab-ci.yml
with open(".gitlab-ci.yml", "w") as f:
    f.write(yaml_content)
```

**Generated YAML includes:**

- Profile-based scan job (fast/slim/balanced/deep)
- Multi-target support (all 6 target types)
- Slack success/failure notifications
- SARIF upload for GitLab security dashboard
- Artifact persistence

**GitLab schedule setup:**

1. Navigate to **CI/CD > Schedules** in GitLab
2. Create new schedule with cron syntax from `schedule.spec.schedule`
3. Set timezone to `UTC`
4. GitLab will run `.gitlab-ci.yml` on schedule

### Slack Notifications

**Setup webhook:**

1. Go to [Slack API: Incoming Webhooks](https://api.slack.com/messaging/webhooks)
2. Create app and enable Incoming Webhooks
3. Add webhook to workspace channel (e.g., `#security-alerts`)
4. Copy webhook URL: `https://hooks.slack.com/services/T00/B00/XXX`

**Configure in schedule:**

```python
notifications={
    "enabled": True,
    "channels": [
        {
            "type": "slack",
            "url": "https://hooks.slack.com/services/T00/B00/XXX"
        }
    ]
}
```

**Best practice:** Use environment variables or CI/CD secrets, never hardcode webhook URLs

**Multiple channels:**

```python
notifications={
    "enabled": True,
    "channels": [
        {"type": "slack", "url": os.environ["SLACK_SECURITY"]},  # #security
        {"type": "slack", "url": os.environ["SLACK_DEVOPS"]}     # #devops
    ]
}
```

### Cron Syntax Reference

Standard 5-field cron format:

```text
┌─ minute (0-59)
│ ┌─ hour (0-23)
│ │ ┌─ day of month (1-31)
│ │ │ ┌─ month (1-12)
│ │ │ │ ┌─ day of week (0-7, Sunday=0 or 7)
│ │ │ │ │
* * * * *
```

**Common patterns:**

```python
"0 2 * * *"      # Every day at 2 AM UTC
"0 2 * * 1"      # Every Monday at 2 AM UTC
"0 */6 * * *"    # Every 6 hours
"0 9 * * 1-5"    # Every weekday at 9 AM UTC
"0 0 1 * *"      # First day of month at midnight
"*/15 * * * *"   # Every 15 minutes (testing)
```

### Advanced Configuration

**Concurrency policies:**

```python
spec=ScheduleSpec(
    schedule="0 2 * * *",
    concurrencyPolicy="Forbid"  # Skip if previous still running
    # Options: "Forbid" (default), "Allow", "Replace"
)
```

**History limits:**

```python
spec=ScheduleSpec(
    schedule="0 2 * * *",
    successfulJobsHistoryLimit=30,  # Keep 30 successful runs
    failedJobsHistoryLimit=10       # Keep 10 failed runs
)
```

**Suspend schedule temporarily:**

```python
schedule = manager.get("weekly-scan")
schedule.spec.suspend = True  # Pause
manager.update(schedule)

schedule.spec.suspend = False  # Resume
manager.update(schedule)
```

### Complete Documentation

For comprehensive schedule management documentation, see:

- **[docs/SCHEDULE_GUIDE.md](SCHEDULE_GUIDE.md)** — Complete guide with examples
- **[docs/examples/slack-notifications.md](examples/slack-notifications.md)** — Slack integration patterns
- **[docs/examples/.gitlab-ci.yml](examples/.gitlab-ci.yml)** — GitLab CI examples

## Key CLI commands and flags

Subcommands: scan, report, ci, setup, wizard, history, trends, diff, schedule, adapters

### `jmo setup`

**Interactive setup wizard for first-time JMo Security configuration.**

```bash
jmo setup
```

**Description:**

Interactive setup wizard for first-time JMo Security configuration. Guides users through:

- Tool installation verification
- Configuration file creation (jmo.yml)
- Database initialization (.jmo/history.db)
- Environment validation

**Use Cases:**

- First-time installation
- Resetting configuration to defaults
- Verifying tool availability

**Example:**

```bash
# Run interactive setup
jmo setup

# Setup automatically:
# 1. Checks for installed security tools
# 2. Creates jmo.yml with recommended defaults
# 3. Initializes SQLite history database
# 4. Validates Python dependencies
```

**See Also:**

- `jmo wizard` - Full guided scanning workflow
- Installation - Manual installation steps

### Common flags

- --config jmo.yml: choose a config file (default: jmo.yml)
- --threads N: set workers (scan/report)
- --timeout SECS: default per‑tool timeout (scan)
- --tools ...: override tool list (scan/ci)
- --skip-tools ...: remove tools from the list (scan/ci)
- --fail-on SEVERITY: gate the exit code during report/ci
- --human-logs: color, human‑friendly logs on stderr (default logs are JSON)
- --allow-missing-tools: write empty JSON stubs if a tool is not found (scan/ci)
- --profile (report/ci): write timings.json with summary and per‑job timings

Notes on exit codes:

- Some tools intentionally return non‑zero to signal "findings." The CLI treats these as success codes internally (trufflehog/trivy/checkov: 0/1; zap: 0/1/2; opengrep accepts only 0) to avoid false failures.
- The overall exit code of report/ci can be gated by --fail-on or fail_on in config.

Graceful cancel:

- During scans, Ctrl‑C (SIGINT) stops the running scanners and ends the scan with exit code 130 and no report. `jmo scan --resume` with the same arguments continues it. A second Ctrl‑C ends JMo at once.

Environment variables:

- JMO_THREADS: when set, influences worker selection during scan; report also seeds this internally based on `--threads` or config to optimize aggregation.
- JMO_PROFILE: when set to 1, aggregation collects timing metadata; `--profile` toggles this automatically for report/ci and writes `timings.json`.

## Per‑tool overrides and retries

You can supply `per_tool` overrides at the top level of `jmo.yml`. Supported keys are free‑form; commonly used keys include `flags` (list of strings) and `timeout` (int).

Example:

```yaml
per_tool:
  trivy:
    flags: ["--ignore-unfixed"]
    timeout: 1200
  opengrep:
    # Your own rule files or directories. They replace the rule bundle that
    # ships with JMo (default: the bundle's files for the languages present).
    # A registry pack such as "p/python" would fetch its rules over the network.
    configs: ["./rules/mine.yml"]
    flags: ["--exclude", "generated"]
```

Default directory exclusions:

- JMo already excludes `.git`, `node_modules`, `vendor`, `.venv` and `venv` from
  the tools that read your source (opengrep, trivy, checkov), so a
  `--exclude` of those directories is not needed to get that effect. Your own
  `flags` are appended after JMo's, so anything you add still applies.
- The tools that *inventory* dependencies are deliberately exempt:
  `syft` still reads those directories, because a vendored
  tree is what they exist to look at.
- To scan a vendored directory with a SAST tool anyway, point JMo at it
  directly: `jmo scan --repo ./vendor/some-library`.
- **Your results directory is excluded too, when it is inside the repository
  being scanned.** `jmo scan . --out ./results` is the ordinary layout, and
  without this every tool reads JMo's own output back as findings — a "secret"
  inside a `syft.json` JMo wrote itself, a finding quoted verbatim in
  `summaries/findings.json`. They grow every time you scan. This applies to
  every tool that takes an exclusion.

  opengrep is given the directory's own path, so it still reads a second
  directory of the same name elsewhere in your source. The other tools that take
  an exclusion are given its **name**, because that is the only spelling their
  exclusion flags agree on — so those tools skip a second directory of the same
  name as well. If that matters, put your results somewhere
  outside the repository (`--results-dir ../scan-results`), which is also the
  usual CI setup and excludes nothing at all.

Retries:

- Set `retries: N` at the top level to automatically retry failing tool commands up to N times.
- Human logs will show attempts when > 1, e.g. `attempts={'opengrep': 2}`.

Threading and performance:

- Scan workers: precedence is CLI `--threads` > JMO_THREADS env > config `threads` > auto.
- Report workers: set via `--threads` (preferred) or config; the aggregator will also suggest `recommended_threads` in `timings.json` based on CPU count.

## Handling False Positives

Use `jmo.suppress.yml` when a scanner finding is known to be safe, accepted, or
outside the scope of the current audit. Keep this file in the repository root so
the same triage decisions apply to local scans, CI, and reviewer workflows. The
reporter also checks `<results_dir>/jmo.suppress.yml` first, then falls back to
`./jmo.suppress.yml` in the current working directory.

Every suppression should include a clear `reason`. Add `expires` for temporary
exceptions so old decisions are reviewed again.

```yaml
suppressions:
  # Suppress one exact finding fingerprint (16-char id from JSON/SARIF/dashboard).
  - id: "a1b2c3d4e5f6a7b8"
    reason: "False positive: package is only used by a non-deployed fixture"
    expires: "<FUTURE_DATE>"

  # Suppress everything under a path (glob).
  - path: ".venv/*"
    reason: "Third-party dependencies, vetted and not deployed"

  # Suppress one rule everywhere it fires.
  - ruleId: "DL3008"
    reason: "apt package versions are pinned by the base image digest"

  # Selectors combine with AND: this matches only these two lines,
  # of this rule, in this file.
  - path: ".github/workflows/e2e-comprehensive-tests.yml"
    ruleId: "*run-shell-injection*"
    line: [74, 86]
    reason: "Read-only display of commit messages in CI logs"
```

### Selectors

An entry needs **at least one** selector. When it declares several, a finding
must satisfy **all** of them.

| Key | Matches against | Form |
|---|---|---|
| `id` | the 16-char finding fingerprint | exact |
| `path` | `location.path` | glob |
| `ruleId` | the tool's rule identifier | glob |
| `severity` | `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO` | exact, case-insensitive |
| `line` | `location.startLine` | an integer, or a list of them |

Plus `reason` (always write one) and optional `expires: YYYY-MM-DD`.

Two behaviours are worth knowing before you write a pattern:

- **`path` matches at any depth.** Tools report the same file inconsistently —
  relative, absolute, and with either separator — so a pattern is compared
  against the path and against each of its directory-boundary suffixes.
  `iac/*` therefore matches `iac/main.tf`, `repo\iac\main.tf` and
  `/home/ci/repo/iac/main.tf` alike, but not `my-iac/main.tf`. Matching is
  **case-sensitive on every platform**, so a config behaves the same on your
  machine as in CI.
- **Rule identifiers differ sharply between tools.** hadolint emits `DL3008`,
  checkov `CKV_AWS_23`, and opengrep a long dotted path such as
  `yaml.github-actions.security.run-shell-injection.run-shell-injection`. Use a
  glob (`*run-shell-injection*`) unless you copied an exact id out of a report.

An entry that declares **no** selector, or that uses a key JMo does not
recognise, is reported at `WARNING` and ignored — it is never silently dropped.
A `jmo.suppress.yml` that cannot be parsed is reported at `ERROR` and **no**
suppressions are applied, so a broken config shows more findings, never fewer.

Prefer the narrowest entry that fits: an `id` for a single reviewed finding, a
`path` for a directory that is out of scope, and `expires` on anything you
intend to revisit.

Behavior:

- Active suppressions remove matching findings from outputs.
- A suppression summary (`SUPPRESSIONS.md`) is written alongside summaries listing the filtered IDs and the rule that caught each one.
- The tool automatically detects which key (`suppressions` or `suppress`) is present in your config.

For dashboard-based triage, use the [HTML dashboard triage workflow](#6-triage-workflow):
filter findings, select rows, use the bulk action to mark them as "False
Positive", add a reason, then export `triage.json`. Copy reviewed decisions into
`jmo.suppress.yml` when they should be versioned with the repository.

## SARIF and HTML dashboard

### SARIF 2.1.0 Output (Enriched)

- SARIF emission is enabled by default in this repo (`outputs: [json, md, yaml, html, simple-html, sarif, csv]`). If you remove `sarif` from outputs, SARIF won't be written.
- **Enhanced in Phase 1:** SARIF output now includes:
  - **Code snippets** in region context for better IDE integration
  - **CWE/OWASP/CVE taxonomy references** for security categorization
  - **CVSS scores and metadata** for vulnerability prioritization
  - **Richer rule descriptions** and fix suggestions
  - **Improved GitHub/GitLab code scanning integration**

### HTML Dashboard v2 (Enhanced UX)

The HTML dashboard (`dashboard.html`) is a fully self-contained, zero-dependency interactive interface for exploring findings. **October 2025 v2 redesign** transforms it into an actionable remediation platform.

#### Core Features

**Traditional Features:**

- Client-side sorting by any column (severity, tool, file, line, rule)
- Tool filtering dropdown with finding counts
- CSV/JSON export for external analysis
- Persisted filters/sort preferences (survives page reloads)
- Deep-linkable URLs for sharing specific filter/sort states
- Profiling panel (when `--profile` flag used during report/ci)

**New in v2 (October 2025):**

#### 1. Expandable Rows with Code Context

Click any finding row to expand and view:

- **Syntax-highlighted code snippet** (2-5 lines of context)
- **Line numbers** matching actual file locations
- **Highlighted match line** for quick visual identification
- **Language-aware coloring** (Dockerfile, Python, JavaScript, YAML, etc.)

**Why:** Eliminates IDE context-switching, enables triage directly from dashboard.

#### 2. Suggested Fixes Display

For tools that provide autofix suggestions (Opengrep):

- **"Suggested Fix" column** with collapsible content
- **One-click "Copy Fix" button** for instant remediation
- **Fix diffs** shown in code block format with proper escaping
- **Remediation steps** displayed as actionable checklist

**Example:** Opengrep's `missing-user-entrypoint` rule shows exact code to add (`USER non-root`) with copy button.

#### 3. Secrets Context Enhancement

For secrets detected by Gitleaks/TruffleHog:

- **Full secret value** displayed (NOT redacted) for rotation workflows
- **Entropy score** for randomness assessment
- **Git metadata**: `🔑 <secret> (entropy: 4.25) in commit <sha> by <author>`
- **"View in GitHub" button** linking directly to commit
- **Step-by-step rotation guide** in remediation section

**Why:** Streamlines secret rotation, provides full provenance for audit trails.

#### 4. Grouping Modes

**Group by selector:** None | File | Rule | Tool | Severity

- **Collapsible groups** with finding counts and severity indicators
- **Visual progress bars** showing severity distribution within groups
- **Nested findings** under each group with full expand/collapse
- **Example:**

  ```text
  ▼ /home/jimmy058910/jmo-security-repo/Dockerfile (3 findings) ████████████ HIGH
    ├─ missing-user-entrypoint (line 145) HIGH
    ├─ missing-user (line 148) HIGH
    └─ apt-get-no-fix-version (line 89) MEDIUM
  ```

**Why:** Reduces cognitive load, enables file-centric or rule-centric workflows.

#### 5. Enhanced Filters

**New filter types:**

- **CWE Filter**: Multi-select CWE identifiers with autocomplete (e.g., CWE-269, CWE-78)
- **OWASP Filter**: Filter by OWASP Top 10 categories (e.g., A04:2021, A03:2021)
- **Path Patterns**: Regex/glob filtering (e.g., `**/test/**`, `*.py`, `^src/`)
- **Multi-select Severity**: Checkboxes for CRITICAL + HIGH + MEDIUM (replaces single-select)
- **Tool Filter**: Enhanced with finding counts per tool

**Traditional filters still available:**

- Tool dropdown (trufflehog, opengrep, trivy, zap, etc.)
- Severity single-select (backward compatible)
- Search box (free text across all fields)

#### 6. Triage Workflow

**Bulk triage capabilities:**

- **Checkbox column** for multi-select
- **Bulk actions dropdown**: "Mark as: Fixed | False Positive | Accepted Risk | Needs Review"
- **Triage state persistence**: Saved in `localStorage` (survives page reloads)
- **Status badges**:
  - 🟢 Fixed
  - ❌ False Positive
  - ⚠️ Accepted Risk
  - 🔵 Needs Review
- **Export triage decisions** to `results/summaries/triage.json` for CI integration

**Workflow:**

1. Filter findings (e.g., "Show all HIGH in `src/`")
2. Select findings via checkboxes
3. Bulk mark as "False Positive" with reason
4. Export `triage.json` for CI gating

**Future:** CLI command `jmo triage` to manage triage state from command line.

#### 7. Risk Metadata Display

**CWE/OWASP badges:**

- **Tooltips** on badges showing full CWE/OWASP descriptions
- **Confidence indicators** (HIGH/MEDIUM/LOW) with color coding
- **Hover over severity badges** to see CWE identifiers and CVSS scores
- **Filterable by compliance frameworks** (OWASP, CWE, PCI-DSS)

**Example:** A Trivy finding shows:

```text
Severity: HIGH (CWE-269, OWASP A04:2021)
Confidence: MEDIUM
CVSS: 7.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)
```

#### Security Enhancements

- **XSS vulnerability patched** (Phase 1): Comprehensive HTML escaping covering all dangerous characters (`&`, `<`, `>`, `"`, `'`)
- **Safe rendering** of user-controlled data (file paths, messages, code snippets)
- **No external dependencies**: Fully self-contained HTML file (works offline)

#### Dashboard Architecture

**All extended fields are optional**: Dashboard gracefully handles missing fields with progressive enhancement.

#### Dual-Mode Architecture

The HTML dashboard automatically switches between two rendering modes based on dataset size to optimize performance and prevent browser freezing.

**Inline Mode (≤1000 findings):**

- **Behavior**: Findings embedded directly in HTML file
- **File**: Single self-contained `dashboard.html` (~800 KB for 1000 findings)
- **Loading**: Instant (<100ms)
- **Benefits**: Portable (single file), works offline, easy to share
- **Best For**: Small to medium scans, sharing via email/Slack

**External Mode (>1000 findings):**

- **Behavior**: Findings loaded asynchronously from `findings.json`
- **Files**: `dashboard.html` (63 KB) + `findings.json` (variable size)
- **Loading**: Async fetch with professional loading UI (spinner, progress)
- **Benefits**: Fast page load, supports massive datasets (10,000+ findings)
- **Best For**: Large scans, enterprise environments, CI/CD pipelines

**Automatic Threshold:**

- **Switch Point**: 1000 findings (`INLINE_THRESHOLD = 1000`)
- **No Configuration Needed**: Automatically activates based on finding count
- **Performance Impact**: 95% reduction in load time for >1000 findings (30-60s → <2s)

**Loading UI (External Mode):**

```text
┌─────────────────────────────────────┐
│                                     │
│         [Loading Spinner]           │
│   Loading Security Findings...      │
│   Please wait while we fetch data   │
│                                     │
└─────────────────────────────────────┘
```

**Error Handling:**

If `findings.json` fails to load (network error, missing file):

```text
┌─────────────────────────────────────┐
│    ⚠️ Loading Failed                 │
│                                     │
│  Could not load findings.json       │
│  Make sure findings.json is in      │
│  the same directory as this HTML.   │
└─────────────────────────────────────┘
```

**File Size Comparison (1500 findings):**

| Mode | dashboard.html | findings.json | Total | Load Time |
|------|----------------|---------------|-------|-----------|
| Inline (≤1000 findings) | ~84 KB (100 findings) | N/A | ~84 KB | <100ms |
| External (>1000 findings) | 63 KB | 448 KB | 511 KB | <2s |

**Performance Benefits:** External mode prevents browser freeze and supports massive datasets (10,000+ findings) with professional loading UX.

### CSV Reporter

Export findings to spreadsheet-friendly CSV format for Excel, Google Sheets, or data analysis workflows.

**Output File:** `results/summaries/findings.csv`

**Features:**

- **Metadata Header**: Scan information in comment rows (lines starting with `#`)
- **Standard CSV Format**: RFC 4180 compliant
- **UTF-8 Encoding**: Full Unicode support for international characters
- **Column Headers**: Priority, KEV, EPSS, Severity, RuleID, Target, Path, Line, Message, Tool, Detected By, Triaged
- **Triage Status**: Integrates with `jmo.suppress.yml` to show which findings have been reviewed

**Columns Explained:**

| Column | Description |
|--------|-------------|
| `priority` | Composite priority score (0-10) |
| `kev` | YES/NO - Is this a Known Exploited Vulnerability? |
| `epss` | EPSS exploitation probability percentage |
| `severity` | CRITICAL, HIGH, MEDIUM, LOW, INFO |
| `ruleId` | Rule or CVE identifier |
| `target` | The scan target the path is relative to (a repository's directory name) |
| `path` | File path, relative to the target |
| `line` | Line number |
| `message` | Finding description |
| `tool` | Primary detecting tool |
| `detected_by` | All tools that detected this finding (for consensus findings) |
| `triaged` | YES/NO - A suppression rule matches this finding but has EXPIRED |

**Example Output:**

```csv
priority,kev,epss,severity,ruleId,target,path,line,message,tool,detected_by,triaged
8.5,NO,,CRITICAL,github,app-one,config.py,15,GitHub Personal Access Token detected,trufflehog,trufflehog,NO
7.2,YES,45.32%,HIGH,CVE-2024-1234,app-one,package.json,0,Vulnerability in lodash,trivy,"trivy, osv-scanner",YES
3.5,NO,0.12%,MEDIUM,python.lang.security.audit.dangerous-code-exec,app-two,app.py,42,Use of exec() detected,semgrep,semgrep,NO
```

**Triage Status Integration:**

The `triaged` column shows "YES" when a suppression rule in `jmo.suppress.yml`
matches the finding but has **expired** -- it was triaged, and that decision has
lapsed, so the finding is back in the report.

> It cannot mean "has an *active* rule", which is what this section used to say.
> An active rule removes the finding from the report entirely, so such a row can
> never appear in the CSV -- measured on a real scan, every one of 242 rows read
> `NO` (#857).

```yaml
# jmo.suppress.yml
suppressions:
  - id: "trivy|CVE-2024-1234|package.json|0|abc123"
    reason: "Accepted risk - not exploitable in our context"
    expires: 2025-12-31
```

This enables filtering triaged vs. untriaged findings in Excel/Google Sheets for:

- Progress tracking on security remediation
- Compliance documentation
- Team handoffs

**Enable CSV in jmo.yml:**

```yaml
outputs:
  - json       # Default
  - md         # Default
  - html       # Default
  - sarif      # Default
  - csv
```

**Then write the reports from the folder that holds that `jmo.yml`.** The `outputs` list replaces the built-in list of report formats, so no file is written for a format it leaves out:

```bash
jmo report results/
```

**Use Cases:**

1. **Excel Analysis:**
   - Import CSV, create pivot tables by severity/tool
   - Filter findings by path patterns
   - Calculate severity distribution percentages

2. **Non-Technical Stakeholder Reports:**
   - Convert to formatted Excel with conditional formatting
   - Add charts for executive dashboards
   - Share via email (smaller than HTML)

3. **Compliance Auditing:**
   - Export findings for audit trails
   - Track remediation over time (compare CSVs)
   - Generate compliance metrics (OWASP, CWE counts)

4. **Data Science Workflows:**
   - Load into pandas/R for statistical analysis
   - Build ML models for false positive prediction
   - Trend analysis across multiple scans

**Performance:**

- <500ms for 10,000 findings
- ~200 KB file size for 1000 findings (vs ~500 KB JSON)
- Instant Excel import (no parsing delay)

## AI Integration

JMo Security integrates with AI assistants (GitHub Copilot, Claude Code) to accelerate vulnerability remediation via Model Context Protocol (MCP).

**Key Benefits:**

- **Query findings** by severity, tool, CWE, OWASP, or path patterns
- **Get full context** - AI reads vulnerable code, compliance mappings
- **Suggest fixes** - AI generates remediation code based on best practices
- **Track resolution** - Mark findings as fixed, false positive, or accepted risk

**Quick Start:**

```bash
# Start MCP server
jmo mcp-server --results-dir ./results

# Configure AI assistant (VS Code settings.json or Claude config)
{
  "mcpServers": {
    "jmo-security": {
      "command": "jmo",
      "args": ["mcp-server", "--results-dir", "./results"]
    }
  }
}
```

**MCP Tools Available:**

| Tool | Purpose |
|------|---------|
| `get_security_findings` | Query findings with filters |
| `apply_fix` | **Preview** AI-suggested remediation (applying is not implemented) |
| `mark_resolved` | Record a resolution as an expiring `jmo.suppress.yml` entry |
| `query_findings_db` | Read-only SQL (SELECT / EXPLAIN / WITH) against the scan history database |
| `get_server_info` | Server status and metadata |

**Complete Guide:** [MCP_SETUP.md](MCP_SETUP.md)

## Historical Storage

Track security scans over time for trend analysis, regression detection, and compliance reporting using SQLite-based persistent storage.

**Key Features:**

- **SQLite Database** - Zero-configuration file-based storage (`.jmo/history.db`)
- **Full Finding History** - Stores all CommonFinding v1.2.0 fields
- **Git Integration** - Tracks commit hash, branch, tag, dirty status
- **Privacy-First** - Hostname/username collection opt-in only

**Quick Start:**

```bash
# Store scan results automatically
jmo scan --repo ./myapp

# View scan history
jmo history list

# Query stored findings: the CRITICAL ones of every stored scan
jmo history query "SELECT scan_id, rule_id, path, start_line FROM findings WHERE severity = 'CRITICAL'"
```

**CLI Commands:**

| Command | Purpose |
|---------|---------|
| `jmo history store` | Store scan results in database |
| `jmo history list` | List all stored scans |
| `jmo history show` | Show details for a specific scan |
| `jmo history query` | Query findings from history |
| `jmo history diff` | Compare two scans side-by-side |
| `jmo history export` | Export to JSON/CSV |
| `jmo history verify` | Verify database integrity |
| `jmo history optimize` | Optimize database (VACUUM + ANALYZE) |
| `jmo history prune` | Delete old scans |

**Complete Guide:** [HISTORY_GUIDE.md](HISTORY_GUIDE.md)

## Trend Analysis

Analyze security scan trends over time using statistical methods and detect regressions.

**Key Features:**

- **Statistical Trend Detection** - Mann-Kendall test (p < 0.05) for significant trends
- **Regression Detection** - Identify a rise in the CRITICAL count, or a rise of 3 or more in the HIGH count, between consecutive scans
- **Security Score** - Quantify security posture (0-100 scale) with letter grades (A-F)

**Quick Start:**

```bash
# Run trend analysis (insights and regressions need 2+ stored scans)
jmo trends analyze

# Analyze specific time period
jmo trends analyze --days 30

# Export to JSON
jmo trends analyze --export-json trends.json
```

**CLI Commands:**

| Command | Purpose |
|---------|---------|
| `jmo trends analyze` | Run trend analysis |
| `jmo trends show` | Show scan context window |
| `jmo trends regressions` | Detect security regressions |
| `jmo trends score` | Get security score |
| `jmo trends compare` | Compare two specific scans |
| `jmo trends insights` | Get automated insights |
| `jmo trends explain` | Explain terminology (Mann-Kendall, etc.) |

**Complete Guide:** [TRENDS_GUIDE.md](TRENDS_GUIDE.md)

## Machine-Readable Diffs

**Compare two security scans to identify new, resolved, and modified findings.**

The `jmo diff` command enables intelligent comparison of scan results using fingerprint-based matching, supporting PR reviews, CI/CD gates, remediation tracking, and trend analysis.

**Key Features:**

- **Fingerprint Matching**: O(n) performance with stable finding IDs
- **Five Classifications**: NEW, RESOLVED, NOT CHECKED (a scanner that reported it did not check its target again), UNCHANGED, MODIFIED
- **Modification Detection**: Tracks severity upgrades, compliance changes, priority shifts
- **Four Output Formats**: JSON, Markdown (PR comments), HTML (interactive), SARIF 2.1.0

**Quick Start:**

```bash
# Compare two scan result directories
jmo diff baseline-results/ current-results/ --format md --output pr-diff.md

# Compare historical scans from SQLite database
jmo diff --scan abc123-baseline --scan def456-current --format json

# Only the new findings, as JSON on standard output; jmo diff exits 0 whatever it finds
jmo diff baseline/ current/ --format json --only new
```

**CLI Commands:**

| Command | Purpose |
|---------|---------|
| `jmo diff <baseline> <current>` | Compare two result directories |
| `jmo diff --scan ID1 --scan ID2` | Compare historical scans from database |
| `--format md\|json\|html\|sarif` | Output format selection |
| `--only new\|resolved\|modified` | Filter by change category |

**Complete Guide:** [DIFF_GUIDE.md](DIFF_GUIDE.md)


## SLSA Attestation

**Supply chain attestation using SLSA provenance and Sigstore keyless signing.**

Records the digests of a scan's findings file, when `jmo attest` ran, and the tools you name to it - making scan results tamper-evident and verifiable, with optional Sigstore signatures to show who signed. Target compliance: SLSA Level 2.

**Key Benefits:**

- **Tamper Evidence**: Detect if scan results were modified after generation
- **Audit Trail**: Provenance recording the tools named to `jmo attest`, JMo and Python versions, a builder ID, and the `HEAD` commit when a single git repository is passed via `--scan-args`
- **Compliance**: Meet SOC 2, ISO 27001, PCI DSS supply chain requirements
- **Keyless Signing**: Sigstore OIDC - no key management, uses GitHub/GitLab identity
- **Public Transparency**: Rekor transparency log provides independent verification

**Quick Start:**

```bash
# Generate attestation
jmo attest results/summaries/findings.json

# Sign with Sigstore (needs: pip install "jmo-security[attestation]"; CI OIDC or browser OAuth locally)
jmo attest results/summaries/findings.json --sign

# Verify attestation
jmo verify results/summaries/findings.json

# Verify with signature and Rekor check
jmo verify results/summaries/findings.json \
  --cert-identity you@example.com \
  --cert-oidc-issuer https://oauth2.sigstore.dev/auth \
  --rekor-check
```

**CLI Commands:**

| Command | Purpose |
|---------|---------|
| `jmo attest <file>` | Generate SLSA provenance attestation |
| `jmo attest <file> --sign` | Generate and sign with Sigstore (needs `jmo-security[attestation]`) |
| `jmo verify <file>` | Verify attestation digest, structure, and built-in tamper checks |
| `--signature` / `--cert-identity` / `--cert-oidc-issuer` | Verify Sigstore signature bundle (`--signature` defaults to `<attestation>.sigstore.json`) |
| `--rekor-check` | Verify bundle entry against Rekor transparency log (requires signature check) |

**Complete Guide:** [SLSA_GUIDE.md](SLSA_GUIDE.md)


## OS notes (installing tools)

**Recommended:** Use `jmo tools` for cross-platform tool management:

```bash
# Check what's installed/missing
jmo tools check

# Install missing tools (cross-platform, automatic method selection)
jmo tools install

# Update outdated tools
jmo tools update
```

See [Tool Management](#tool-management) for complete documentation.

**Alternative methods:**

- macOS: `brew install trivy syft checkov hadolint && brew install --cask owasp-zap && brew install trufflesecurity/trufflehog/trufflehog`; opengrep has no Homebrew formula, so use `jmo tools install opengrep`
- Linux: use apt/yum/pacman for basics; use official install scripts for trivy/syft; use pipx for Python-based tools like checkov; opengrep is a static binary (`jmo tools install opengrep`)

You can run with `--allow-missing-tools` to generate empty stubs for any tools you haven't installed yet.

**SHA256 Verification for Homebrew (macOS):**

JMo provides defense-in-depth for macOS developer environments by verifying the Homebrew installer before execution:

1. Downloads Homebrew installer to temp file (no immediate execution)
2. Displays SHA256 hash for manual verification
3. Provides verification link: <https://github.com/Homebrew/install/blob/HEAD/install.sh>
4. Validates downloaded file is not empty
5. Only executes after verification

**Why this matters:** Mitigates supply chain risks by ensuring Homebrew installer hasn't been tampered with during transit or by a compromised mirror.

**Example output during `jmo tools install` on macOS:**

```bash
Homebrew not found. Installing Homebrew...
Download SHA256: a1b2c3d4e5f6g7h8...
Verify at: https://github.com/Homebrew/install/blob/HEAD/install.sh
Press Enter to continue after verifying, or Ctrl+C to cancel...
```

## CI and local verification

- Local “CI” bundle: `make verify` runs lint, tests, and a basic security sweep where configured.
- One‑shot CI flow: `jmo ci` combines scan + report and gates on `--fail-on`. Example:

```bash
jmo ci --repos-dir ~/repos --fail-on HIGH --profile
```

A leaked secret is graded HIGH, verified or not, so `--fail-on HIGH` stops on it. TruffleHog
verifies only with `per_tool.trufflehog.verify: true`. Secrets in git history are read only from
a full clone, so check out with `fetch-depth: 0` in CI. See
[Known limitations](KNOWN_LIMITATIONS.md#trufflehog-does-not-verify-secrets-by-default).

Outputs include: `summaries/findings.json`, `SUMMARY.md`, `findings.yaml`, `findings.sarif`, `dashboard.html`, and `timings.json` (when profiling).

### CI/CD Pipeline Integration Strategy

**Recommended multi-stage approach for security scanning in CI/CD pipelines:**

#### Stage 1: Pre-Commit (Local Developer Workflow)

**Goal:** Fast feedback (< 30 seconds) to catch issues before commit

**Tools:**

- TruffleHog pre-commit hook (verified secrets only)
- Semgrep IDE plugins (real-time SAST)
- Hadolint pre-commit for Dockerfiles

**Setup:**

```bash
# Install pre-commit hooks
pip install pre-commit
pre-commit install

# .pre-commit-config.yaml example
repos:
  - repo: https://github.com/trufflesecurity/trufflehog
    rev: v3.84.2
    hooks:
      - id: trufflehog
        args: ['--only-verified', 'filesystem', '.']

  - repo: https://github.com/hadolint/hadolint
    rev: v2.12.0
    hooks:
      - id: hadolint
        args: ['--ignore', 'DL3008']
```

**Why:** Prevents secrets and obvious issues from entering the repository

---

#### Stage 2: PR Checks (Fast Feedback)

**Goal:** Quick validation on every pull request

Narrow the tool list with `--tools` so the check stays fast. Secrets, SAST and dependency CVEs cover most of what a single change can introduce. The narrowing lives on the command line, so the nightly scan below reads the same `jmo.yml` and still gets the whole matrix.

**Configuration (shared with the nightly scan):**

```yaml
# jmo.yml
threads: 4
timeout: 600
per_tool:
  opengrep:
    flags: ["--exclude", "generated"]
  trivy:
    flags: ["--no-progress"]
```

**CI Workflow (GitHub Actions):**

```yaml
name: Security PR Check
on: [pull_request]
jobs:
  security-pr:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7

      - name: Run PR Security Scan
        run: |
          pip install jmo-security
          jmo tools install trufflehog opengrep trivy --yes
          jmo ci --repo . --tools trufflehog opengrep trivy --fail-on HIGH --human-logs

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: results/summaries/findings.sarif
```

**Failure Criteria:** CRITICAL or HIGH severity findings

---

#### Stage 3: Nightly Full Scan

**Goal:** Complete coverage on a schedule

With no `--tools`, `jmo ci` considers every tool in the [tool matrix](TOOLS.md#the-tool-matrix), and the repository's content decides which of them run. ZAP and Nuclei test a running application, so they run only if you also pass `--url` (for example `--url https://staging.example.com`).

**CI Workflow (Scheduled):**

```yaml
name: Security Nightly Scan
on:
  schedule:
    - cron: '0 2 * * *'  # Nightly 2 AM UTC
  workflow_dispatch:      # Manual trigger
jobs:
  security-nightly:
    runs-on: ubuntu-latest
    timeout-minutes: 90
    steps:
      - uses: actions/checkout@v7

      - name: Run Full Security Scan
        run: |
          pip install "jmo-security[yara]"
          jmo tools install --yes
          jmo ci --repo . --fail-on HIGH --profile --human-logs

      - name: Upload Results as Artifacts
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: security-results
          path: |
            results/summaries/findings.json
            results/summaries/dashboard.html
            results/summaries/SUMMARY.md

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: results/summaries/findings.sarif
```

To skip the install step, run the job in the Docker image instead (`container: ghcr.io/jimmy058910/jmo-security:latest`), which carries every tool. See [Docker Guide: CI/CD](DOCKER_README.md#cicd-integration).

**Failure Criteria:** HIGH severity findings (configurable)

---

#### Performance Optimization Tips

**1. Caching Strategy:**

```yaml
# Cache tool installations between runs
- name: Cache Security Tools
  uses: actions/cache@v6
  with:
    path: |
      ~/.local/bin
      ~/.cache/trivy
    key: security-tools-${{ runner.os }}-${{ hashFiles('.tool-versions') }}
```

**2. Narrow the Tool List on PRs:**

```bash
# Run only the tools a PR most needs; the nightly scan runs the rest
jmo scan --repo . --tools trufflehog opengrep trivy
```

**3. Parallel Execution:**

```yaml
# Run scans in parallel (independent stages)
jobs:
  sast:
    runs-on: ubuntu-latest
    steps:
      - run: jmo scan --repo . --tools opengrep

  secrets:
    runs-on: ubuntu-latest
    steps:
      - run: jmo scan --repo . --tools trufflehog

  containers:
    runs-on: ubuntu-latest
    steps:
      - run: jmo scan --repo . --tools trivy
```

---

#### Summary Table

| Stage | Tools | Trigger | Fail On |
|-------|-------|---------|------------|
| **Pre-commit** | TruffleHog, Semgrep IDE, Hadolint | Local commit | Any finding |
| **PR checks** | `--tools trufflehog opengrep trivy` | Pull request | HIGH+ |
| **Nightly** | The whole tool matrix | Schedule, manual | HIGH+ |

**Key Principle:** Fail fast with a narrowed tool list on pull requests, and run the whole matrix nightly.

---

#### GitLab CI Quick Start

**See [docs/examples/.gitlab-ci.yml](examples/.gitlab-ci.yml) for complete configuration.**

Quick example for GitLab CI:

```yaml
# .gitlab-ci.yml
variables:
  JMO_FAIL_ON: "HIGH"

security:scan:
  image: jmogaming/jmo-security:latest
  stage: security
  script:
    - jmo scan --repo . --results-dir results --human-logs
    - jmo report results --fail-on ${JMO_FAIL_ON} --profile --human-logs
  artifacts:
    when: always
    paths:
      - results/summaries/
    reports:
      sast: results/summaries/findings.sarif
    expire_in: 30 days
```

**Key features:**

- Docker-based scanning (zero installation)
- SARIF upload for GitLab Security Dashboard
- Multi-target support (repositories, containers, IaC, URLs)

---

#### Jenkins Quick Start

**See [docs/examples/Jenkinsfile](examples/Jenkinsfile) for complete configuration.**

Quick example for Jenkins:

```groovy
// Jenkinsfile
pipeline {
    agent any
    environment {
        JMO_IMAGE = 'jmogaming/jmo-security:latest'
        JMO_FAIL_ON = 'HIGH'
    }
    stages {
        stage('Security Scan') {
            agent {
                docker {
                    image "${JMO_IMAGE}"
                    args '-v $WORKSPACE:/workspace -w /workspace'
                }
            }
            steps {
                sh """
                    jmo scan --repo . --results-dir results --human-logs
                    jmo report results --fail-on ${JMO_FAIL_ON} --profile --human-logs
                """
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'results/summaries/**/*', allowEmptyArchive: true
            publishHTML([
                reportDir: 'results/summaries',
                reportFiles: 'dashboard.html',
                reportName: 'JMo Security Dashboard'
            ])
        }
    }
}
```

**Key features:**

- Docker-based execution for zero-installation
- HTML dashboard publishing in Jenkins UI
- Artifact archiving with 30-day retention
- Multi-target scanning support

---

### Interpreting CI failures (deeper guide)

Common failure modes in `.github/workflows/tests.yml` and how to fix them:

- Workflow validation (actionlint)
  - Symptom: step “Validate GitHub workflows (actionlint)” fails early.
  - Why: Invalid `uses:` reference, missing version tag, or schema errors.
  - Fix locally: run `pre-commit run actionlint --all-files`. See the action: <https://github.com/rhysd/actionlint> and our workflow at `.github/workflows/tests.yml`.

- Pre-commit hooks (YAML/format/lint)
  - Symptom: pre-commit step fails on YAML (`yamllint`), markdownlint, ruff, or shell checks.
  - Fix locally: `make pre-commit-run` or run individual hooks. Config lives in `.pre-commit-config.yaml`; YAML rules in `.yamllint.yaml`; ruff use defaults in this repo. Docs: <https://pre-commit.com/>

- Test coverage threshold not met
  - Symptom: Tests pass, but the coverage job fails with `Coverage N% is below 85% CI threshold` (`coverage-aggregate`'s "Verify coverage threshold" step — the only enforced floor).
  - Fix locally: run `pytest -q --maxfail=1 --disable-warnings --cov=. --cov-report=term-missing` to identify gaps, then add tests. High‑leverage areas include adapters' malformed/empty JSON handling and reporters' edge cases. Pytest‑cov docs: <https://pytest-cov.readthedocs.io/>

- Codecov upload warnings (tokenless OIDC)
  - Symptom: Codecov step asks for a token or indicates OIDC not enabled.
  - Context: Public repos usually don’t require `CODECOV_TOKEN`. This repo uses tokenless OIDC with `codecov/codecov-action` and minimal permissions (`contents: read`).
  - Fix: Ensure `coverage.xml` exists (the tests step emits it) and confirm OIDC is enabled in your Codecov org/repo. Action docs: <https://github.com/codecov/codecov-action> and OIDC docs: <https://docs.codecov.com/docs/tokenless-uploads>

- Canceled runs (concurrency)
  - Symptom: A run is marked “canceled.”
  - Why: Concurrency is enabled to cancel in‑progress runs on rapid pushes. Re‑run or push again once ready.

- Matrix differences (Ubuntu vs macOS)
  - Symptom: Step passes on one OS but fails on another.
  - Tips: Confirm tool availability/paths on macOS (Homebrew), line endings, and case‑sensitive paths. Use conditional install steps if needed.

If the failure isn't listed, expand the step logs in GitHub Actions for detailed stderr/stdout. When opening an issue, include the exact failing step and error snippet.

## General Troubleshooting

### Enhanced Debug Logging

JMo provides comprehensive exception logging for faster troubleshooting. Enable with `--log-level DEBUG`:

```bash
jmo scan --repos-dir ~/repos --log-level DEBUG
```

**What you get:**

- **GitLab scanner:** Clone failures, token errors, image scan errors, cleanup errors
- **Adapters:** JSON parse failures with fallback behavior (Nuclei, TruffleHog)
- **Detailed stack traces:** Full exception context for all errors

**Example output:**

```text
[DEBUG] GitLab clone failed for mygroup/myrepo: HTTPError 401 (Invalid token)
[DEBUG] Nuclei: Skipped empty line at index 42
[DEBUG] TruffleHog: JSON parse failed, falling back to NDJSON
```

**When to use:**

- Scans failing with unclear errors
- Tools returning no findings unexpectedly
- Investigating timeouts or hangs
- Troubleshooting multi-target scanning

Tools not found

- Run `jmo tools check` to see tool status, then `jmo tools install` to install; use `--allow-missing-tools` for exploratory runs.

No repositories to scan

- Ensure you passed `--repo`, `--repos-dir`, or `--targets`; when using `--repos-dir`, only immediate subfolders are considered.

Slow scans

- Reduce the toolset with `--tools` or `--skip-tools`, or increase threads. Each target's `scan-timings.json` shows how long every tool ran; `report --profile` times only the report's parsing.

YAML reporter missing

- If PyYAML isn’t installed, YAML output is skipped with a DEBUG log; install `pyyaml` to enable.

Permission denied on scripts

- Ensure scripts are executable: `find scripts -type f -name "*.sh" -exec chmod +x {} +`

Hadolint shows no results

- Hadolint only runs when the repo contains a Dockerfile (`Dockerfile` or `Containerfile`, alone or with a variant joined by `.`, `-` or `_`, such as `Dockerfile.dev`, `Dockerfile-dev` or `prod-Dockerfile`, at any depth, spelled with that case; a document such as `Dockerfile.md`, a template such as `Dockerfile.j2`, a script such as `Dockerfile.sh` or `Dockerfile_test.go` and `Dockerfile.dockerignore` are not one); this is expected. With `--allow-missing-tools`, a stub may be created when appropriate so reporting still works.

TruffleHog output looks empty

- Depending on flags and repo history, TruffleHog may stream JSON objects rather than a single array. The CLI captures and writes this stream verbatim; empty output is valid if no secrets are detected.

## CLI Commands Quick Reference

For complete CLI documentation with all flags and options, see **[CLI_REFERENCE.md](CLI_REFERENCE.md)**.

### Command Overview

| Command | Purpose |
|---------|---------|
| `jmo wizard` | Interactive guided scanning |
| `jmo scan` | Scan with full control |
| `jmo report` | Generate reports from scan results |
| `jmo ci` | Scan + report for CI/CD pipelines |
| `jmo diff` | Compare two scans |
| `jmo tools` | Manage security tool installation |
| `jmo history` | Manage scan history database |
| `jmo trends` | Analyze security trends |
| `jmo schedule` | Manage scheduled scans |
| `jmo policy` | Policy-as-Code management |
| `jmo attest` | Generate SLSA attestations |
| `jmo verify` | Verify attestations |
| `jmo build` | Build Docker images |
| `jmo mcp-server` | Start AI remediation server |
| `jmo setup` | First-time setup |
| `jmo adapters` | Manage adapter plugins |

### Quick Examples

```bash
# Interactive wizard (recommended for beginners)
jmo wizard

# Scan a single repository
jmo scan --repo ./myapp

# Scan multiple repositories
jmo scan --repos-dir ~/repos --human-logs

# CI/CD pipeline with failure threshold
jmo ci --repo . --fail-on HIGH

# Compare two scans
jmo diff baseline-results/ current-results/

# Check tool installation status
jmo tools check
```

---

Happy scanning!

**Last Updated:** February 2026
