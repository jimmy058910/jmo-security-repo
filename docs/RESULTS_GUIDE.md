# JMo Security Results Guide

*The Complete Guide to Understanding, Triaging, and Acting on Your Security Scan Results*

## Table of Contents

1. [Quick Start: Understanding Your Results](#quick-start-understanding-your-results)
2. [The Results Directory Structure](#the-results-directory-structure)
3. [Reading the Summary Report](#reading-the-summary-report)
4. [Understanding Compliance Reports](#understanding-compliance-reports)
5. [Triage Workflow: What to Fix First](#triage-workflow-what-to-fix-first)
6. [Working with Findings Data](#working-with-findings-data)
7. [Using the Interactive Dashboard](#using-the-interactive-dashboard)
8. [Suppressing False Positives](#suppressing-false-positives)
9. [Integrating with Your Workflow](#integrating-with-your-workflow)
10. [Advanced: SARIF and CI/CD Integration](#advanced-sarif-and-cicd-integration)
11. [EPSS/KEV Risk Prioritization](#epsskev-risk-prioritization)
12. [Cross-Tool Deduplication](#cross-tool-deduplication)
13. [Output Format Reference](#output-format-reference)
14. [Related Documentation](#related-documentation)

---

## Quick Start: Understanding Your Results

After running a JMo Security scan, you'll get multiple output formats. Here's where to start:

### 1. Start with the Summary (30 seconds)

```bash
cat results/summaries/SUMMARY.md
```
**What you'll see:**

- Total findings count with severity breakdown (CRITICAL/HIGH/MEDIUM/LOW/INFO)
- Top files with the most findings
- Which tools found what
- Quick remediation priorities

**Example:**
```text
Total findings: 8058 | 🔴 3 CRITICAL | 🔴 91 HIGH | 🟡 280 MEDIUM | ⚪ 7391 LOW
```
**What this means:** Most findings are LOW severity (common for code quality checks). Focus on the 3 CRITICAL and 91 HIGH first.

### 2. Open the Interactive Dashboard (2 minutes)

```bash

# Linux/WSL

xdg-open results/summaries/dashboard.html

# macOS

open results/summaries/dashboard.html

# Windows

start results/summaries/dashboard.html
```
**What you'll see:**

- Visual charts showing severity distribution
- Filterable table of all findings
- The path of each finding with its line number, or a `?` for a finding that has no line
- Compliance framework mappings

**Pro Tip:** Use the dashboard's search/filter to focus on specific file paths, rule IDs, or severities.

### 3. Check Compliance Requirements (1 minute)

```bash
cat results/summaries/COMPLIANCE_SUMMARY.md
```
**What you'll see:**

- Which OWASP Top 10 categories are affected
- CWE Top 25 coverage
- NIST CSF, PCI DSS, CIS Controls, MITRE ATT&CK mappings

**Example:**
```text
| **OWASP Top 10 2021** | 4/10 categories |

| Category | Findings |
|----------|----------|
| A02:2021 | 102 |
| A03:2021 | 301 |
```
**What this means:** If you need SOC 2, PCI DSS, or ISO 27001 compliance, these reports show exactly which security findings map to which requirements.

---

## The Results Directory Structure

After a scan, you'll have this directory structure:

```text
results/
├── individual-repos/          # Raw tool outputs per repository
│   └── <repo-name>/
│       ├── trivy.json
│       ├── opengrep.json         # code scanner (SAST)
│       ├── .opengrep/            # opengrep's debug log
│       ├── trufflehog.json
│       ├── trufflehog.git.json   # git history, when the repository has a .git
│       ├── gitleaks.json
│       ├── gitleaks.git.json
│       ├── zizmor.json           # GitHub Actions audit
│       ├── jmo-native.json       # JMo's own Next.js, Supabase and Firebase checks
│       ├── osv-scanner.json      # Dependency vulnerabilities, from lockfiles
│       ├── osv-scanner.part1.json  # one per lockfile, when one could not be read
│       └── ...
├── individual-images/         # Raw outputs per container image (v0.6.0+)
│   └── <image-name>/
│       ├── trivy.json
│       └── syft.json
├── individual-iac/            # Raw outputs per IaC file (v0.6.0+)
│   └── <file-name>/
│       └── checkov.json
├── individual-web/            # Raw outputs per web URL (v0.6.0+)
│   └── <domain>/
│       ├── zap.json
│       └── nuclei.json
├── individual-gitlab/         # Raw outputs per GitLab repo (v0.6.0+)
│   └── <group>_<repo>/
│       └── trufflehog.json
├── individual-k8s/            # Raw outputs per K8s cluster (v0.6.0+)
│   └── <context>_<namespace>/
│       └── trivy.json
└── summaries/                 # Aggregated, normalized outputs
    ├── findings.json          # All findings in CommonFinding schema
    ├── findings.yaml          # The same in YAML
    ├── findings.csv           # Spreadsheet format (only with `csv` in `outputs:`)
    ├── findings.sarif         # SARIF 2.1.0 for CI/CD integration
    ├── SUMMARY.md             # Human-readable summary
    ├── COMPLIANCE_SUMMARY.md  # Multi-framework compliance report
    ├── PCI_DSS_COMPLIANCE.md  # Detailed PCI DSS report
    ├── attack-navigator.json  # MITRE ATT&CK Navigator visualization
    ├── SUPPRESSIONS.md        # What jmo.suppress.yml suppressed (only when it has rules)
    ├── dashboard.html         # Interactive web dashboard
    ├── dashboard-data.json    # The dashboard's data (only above 1,000 findings)
    ├── simple-report.html     # Static report (only with `simple-html` in `outputs:`)
    └── timings.json           # Performance profiling (if --profile used)
```

**Treat the results directory like the code it scanned.** It holds source text.
`opengrep.json` in a target's folder can quote the lines that a rule matched.
opengrep's debug log is `.opengrep/semgrep.log` beside it. A scan keeps the log
there, in the scan's own scratch, and nothing of it lands in your home. A version
check (`opengrep --version`, JMo's version probe) still creates an empty
`~/.opengrep/semgrep.log`. Before you upload a results directory as a CI artifact,
treat it as you would the code itself.

**The secret scanners' raw outputs hold every secret they found until a report
reads them.** That is `trufflehog.json`, `gitleaks.json` and, from git history,
`trufflehog.git.json` and `gitleaks.git.json`, deleted secrets included. The report
that `jmo scan`, `jmo ci` and `jmo report` each run then replaces each secret in them
with a stand-in, `jmo-redacted:` and a digest keyed for that target and report alone.
Equal secrets get equal stand-ins, so a later report still pairs each secret's tree and
history findings. A run stopped before its report, interrupted or failed, leaves them
as the tools wrote them. Upload `summaries/`,
never the whole results directory.

**A report that could not rewrite every output leaves its key behind.** Before its
first rewrite in a target's folder, the report saves that target's key there as
`.jmo-redaction-key` (mode 0600 on Linux and macOS; on Windows it takes the folder's
permissions), and deletes it once every output is rewritten. When an output is locked,
the disk is full or the run stops between two rewrites, the key stays, and a failed
rewrite's warnings name the output and the key. The next report rewrites the rest with the same key before it
reads them, so the secret's tree and history findings still pair, and then deletes the
key. Until then, treat the key as a secret: with it, a guess at a secret can be checked
against its stand-in. It stays only while an output beside it still holds raw secrets.

**A finding whose rule matches a secret's value quotes no code.** For an opengrep rule
listed in `scripts/core/secret_value_rules.py` as matching a credential's value (a
hard-coded JWT key, a password default, a Kubernetes Secret), or one carrying a
hard-coded-credential CWE (798, 259 or 321), the finding has no snippet, its `raw`
keeps no matched lines or metavariables, and a message that quoted the value says
`[redacted]` instead. opengrep reports several rules for one region, so another rule's
finding over the same lines keeps no code either, and one whose snippet would reach them
has none. The report rewrites those results in `opengrep.json` the same way and replaces
their secrets in `.opengrep/semgrep.log`. Every other finding still quotes the lines
around it, and a secret no listed rule matched can sit in one of them, so `summaries/`
holds source text: treat it as you would the code.

Each target's folder is unique within its type. When two targets would share a
folder name, they are told apart: repositories each by their parent folder
(`alice__app`, `bob__app`), IaC files each by their type (`cloudformation__main`,
`k8s__main`), and images and URLs by a number on the second
(`staging.example.com-2`). The folder's `scan-timings.json` names the
target it holds (`nginx:latest`, `https://staging.example.com/app2`), under the
same name `.scan_metadata.json` and `jmo history show` use. A cluster scan with
neither `--k8s-namespace` nor `--k8s-all-namespaces` writes to
`<context>_default` (a `/` in the context becomes `_`, and a `*` becomes
`all`), as a scan of the namespace `default` does: the first is named
`<context>/*` there, the second `<context>:default`.

### Which Files to Use When

| Task | File to Use | Why |
|------|-------------|-----|
| **Quick overview** | `SUMMARY.md` | Human-readable, shows priorities |
| **Deep investigation** | `dashboard.html` | Interactive filtering and sorting |
| **Compliance audit** | `COMPLIANCE_SUMMARY.md`, `PCI_DSS_COMPLIANCE.md` | Framework-specific reports |
| **CI/CD integration** | `findings.sarif` | Standard format for GitHub/GitLab/Azure DevOps |
| **Custom scripting** | `findings.json` | Machine-readable, stable schema |
| **Threat modeling** | `attack-navigator.json` | Import into MITRE ATT&CK Navigator |
| **Tool-specific deep dive** | `individual-*/tool.json` | Original tool output (before normalization) |

---

## Reading the Summary Report

The `SUMMARY.md` file is your starting point for triage. Here's how to read it:

### Section 1: Headline Stats

```markdown
Total findings: 8058 | 🔴 3 CRITICAL | 🔴 91 HIGH | 🟡 280 MEDIUM | ⚪ 7391 LOW
```
**What to look for:**

- **CRITICAL/HIGH count** - Your immediate priority
- **Total vs. actionable** - If you have 8000 findings but only 94 are HIGH+, most are noise or low-priority code quality issues

### Section 2: Top Risks by File

```markdown
| File | Findings | Severity | Top Issue |
|------|----------|----------|-----------|
| `tests/e2e/fixtures/iac/aws-s3-public.tf` | 19 | 🔴 CRITICAL | `AWS-0124` (3×) |
| `Dockerfile.alpine` | 6 | 🔴 CRITICAL | `DS-0001` (2×) |
```
The last column shows the file's most common rule id. Of a dotted id it shows only the last part, and it adds a count when the rule occurs more than once.

**What to do:**

1. **Check if it's production code** - Test fixtures, examples, archived code can often be suppressed
2. **Assess real-world impact** - "Unrestricted egress" (`AWS-0104`) is critical for production, not for a demo repo
3. **Prioritize by exposure** - Public-facing code (web apps, APIs) > internal tools > test code

### Section 3: By Tool

```markdown

- `trivy`: 81 findings (🔴 3 CRITICAL, 🔴 28 HIGH)
- `gitleaks`: 50 findings (🔴 50 HIGH)
- `opengrep`: 32 findings (🔴 6 HIGH, 🟡 24 MEDIUM)
- `trufflehog`: 7 findings (🔴 7 HIGH)
```
**What this tells you:**

- **Trivy found CRITICAL** - Likely container or dependency vulnerabilities (CVEs)
- **Opengrep found HIGH** - Code security issues (SQL injection, XSS, command injection)
- **TruffleHog and Gitleaks found HIGH** - Potential secrets (unverified by default)

**Tool-Specific Context:**

- **TruffleHog HIGH = a secret, verified or not** - An unverified one may be a false positive (test keys, examples)
- **Trivy CRITICAL** = a vulnerability (its rule id is usually a CVE) or a serious misconfiguration (`AWS-…`, `DS-…`, `KSV-…`)
- **ShellCheck/Hadolint LOW = style warnings** - Code quality, not security risk

### Section 4: Remediation Priorities

```markdown

1. **Fix `DS-0002`** (5 findings) → Review container security best practices
2. **Address 63 code security issues** → Review SAST findings
```
**How to use this:**

- Start with **systemic issues** (same fix applies to multiple findings)
- The line names the rule id; the findings carry its title. Example: trivy's `DS-0002` ("Image user should not be 'root'") in 5 Dockerfiles → One fix (add `USER jmo` to base Dockerfile template)

### Section 5: By Category

```markdown

- 📦 Other: 7673 findings (95% of total)
- 🛡️ Vulnerabilities: 79 findings (1% of total)
- 🔑 Secrets: 57 findings (1% of total)
```
**What this means:**

- **95% Other** - ShellCheck's style warnings above all (LOW priority); zizmor's, Syft's and YARA-X's findings are counted here too
- **1% Vulnerabilities** - CVEs in dependencies (CRITICAL/HIGH priority)
- **1% Secrets** - Verify that the 57 findings aren't real credentials

**🔧 Code Quality** is what the code scanners (Opengrep and jmo-native) report. Hadolint's and Checkov's findings are under **🐳 IaC/Container**.

---

## Understanding Compliance Reports

JMo Security auto-enriches findings with 6 compliance frameworks. Here's how to use each:

### 1. OWASP Top 10 2021

**File:** `COMPLIANCE_SUMMARY.md` → OWASP section

**Example:**
```markdown
| Category | Findings |
|----------|----------|
| A02:2021 | 102 |
| A03:2021 | 301 |
```
**What it means:**

- **A02:2021 - Cryptographic Failures:** 102 findings related to weak crypto, missing encryption, insecure storage
- **A03:2021 - Injection:** 301 findings related to SQL/command/code injection

**When to use:**

- **Web app security audits** - OWASP is the standard for web application risks
- **Developer training** - Show devs which OWASP categories they're triggering
- **Compliance:** Required for PCI DSS 6.2.4, SOC 2

### 2. CWE Top 25 2024

**File:** `COMPLIANCE_SUMMARY.md` → CWE section

**Example:**
```markdown
| CWE ID | Rank | Findings |
|--------|------|----------|
| CWE-798 | 18 | 57 |
```
**What it means:**

- **CWE-798:** Use of Hard-coded Credentials - 57 findings
- **Rank:** Position in MITRE's "Most Dangerous Software Weaknesses" list (1 = worst). JMo prints 18 for CWE-798, which is its rank in the 2023 list; in the 2024 list it is 22

**When to use:**

- **CVE remediation** - CWEs are referenced in CVE descriptions
- **Secure coding standards** - Map your findings to industry-recognized weakness categories
- **Vendor assessments** - Customers often ask "Do you scan for CWE Top 25?"

### 3. NIST Cybersecurity Framework 2.0

**File:** `COMPLIANCE_SUMMARY.md` → NIST CSF section

**Example:**
```markdown
| Function | Findings |
|----------|----------|
| GOVERN   | 374 |
| IDENTIFY | 8047 |
| PROTECT  | 22 |
```
**What it means:**

- **GOVERN:** Findings related to policies, risk management, supply chain (CWE-798, dependency issues)
- **IDENTIFY:** Asset management, vulnerability discovery (most SBOM findings)
- **PROTECT:** Access control, secure configuration (Dockerfile USER, file permissions)

JMo's mapping uses these three functions; it never reports DETECT, RESPOND or RECOVER.

**When to use:**

- **Enterprise risk management** - Map security findings to business risk functions
- **Compliance:** Required for NIST 800-53, FISMA, some government contracts
- **Executive reporting** - CISOs understand NIST CSF better than CWE IDs

### 4. PCI DSS 4.0

**File:** `PCI_DSS_COMPLIANCE.md` (dedicated report)

**Example:**
```markdown

### Requirement 6.2.4: Bespoke and custom software are developed securely (attacks prevented)

**Priority:** CRITICAL
**Findings:** 7673
```
**What it means:**

- **Requirement 6.2.4:** All custom code must be scanned for vulnerabilities
- **7673 findings:** Includes code quality (many LOW), but also HIGH findings like SQL injection

**When to use:**

- **Payment processing apps** - Required if you handle credit cards
- **Compliance audits** - Auditors want evidence of secure development
- **Merchant onboarding** - Payment processors require PCI DSS evidence

**Pro Tip:** Filter by HIGH/CRITICAL only for audit reports. Auditors care about exploitable vulnerabilities, not `assert` statements.

### 5. CIS Controls v8.1

**File:** `COMPLIANCE_SUMMARY.md` → CIS section

**Example:**
```markdown
| Framework | Coverage |
|-----------|----------|
| CIS Controls v8.1 | 14 controls |
```
**What it means:**

- **14 controls** - Your findings map to 14 CIS safeguards (such as 4.1 or 7.4), which can belong to fewer of the 18 top-level controls
- **Implementation Groups (IG1/IG2/IG3):** IG1 = basic cyber hygiene, IG3 = advanced controls

**When to use:**

- **Cyber insurance** - Insurers often require CIS Controls compliance
- **Benchmarking** - Compare your posture against CIS benchmarks
- **Prioritization** - Focus on IG1 controls first (foundational)

### 6. MITRE ATT&CK

**Files:**

- `COMPLIANCE_SUMMARY.md` → MITRE ATT&CK section
- `attack-navigator.json` → Import into [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)

**Example:**
```markdown
**Top 5 Techniques:**

1. **T1195** - Supply Chain Compromise (374 findings)
2. **T1552** - Unsecured Credentials (57 findings)
```
**What it means:**

- **T1195 - Supply Chain Compromise:** Findings in dependencies, SBOM packages (Syft detected 374 packages)
- **T1552 - Unsecured Credentials:** Hardcoded secrets, weak crypto

**When to use:**

- **Threat modeling** - Map findings to attacker tactics (Initial Access, Persistence, etc.)
- **Purple team exercises** - Focus defensive controls on detected techniques
- **SOC analysis** - Help SOC analysts understand attack paths

**How to visualize:**

1. Open [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
2. Upload `attack-navigator.json`
3. See heatmap of which techniques your findings map to

---

## Triage Workflow: What to Fix First

You've got 8000 findings. Here's how to prioritize them in 30 minutes:

### Step 1: Filter by Severity (5 minutes)

```bash

# Extract only CRITICAL and HIGH findings

jq '[.findings[] | select(.severity == "CRITICAL" or .severity == "HIGH")]' \
  results/summaries/findings.json > critical-high.json

# Count them

jq 'length' critical-high.json

# Output: 94

```
**Result:** You now have 94 findings to review instead of 8058.

### Step 2: Categorize by Location (10 minutes)

```bash

# Group by file path pattern

jq 'group_by(.location.path | split("/")[0:3] | join("/"))' critical-high.json > grouped.json
```
**Categories to look for:**

1. **Production code** (`src/`, `scripts/`, root files)
2. **Test code** (`tests/`, `fixtures/`, `samples/`)
3. **Dependencies** (`.venv/`, `node_modules/`, `vendor/`; of JMo's scanners only Syft and YARA-X read these)
4. **CI/CD** (`.github/`, `Dockerfile`, `docker-compose.yml`)

**Triage decision tree:**

```text
Is it in production code?
  YES → Priority 1 (fix immediately)
  NO → Is it in dependencies?
    YES → Priority 3 (check if exploitable in production)
    NO → Is it a test fixture?
      YES → Priority 4 (suppress or document as intentional)
      NO → Priority 2 (CI/CD hardening)
```

### Step 3: Check for False Positives (10 minutes)

**Common false positives:**

| Tool | Rule | False Positive Pattern | How to Verify |
|------|------|------------------------|---------------|
| Gitleaks | `generic-api-key` | Test tokens in `tests/` | Check whether the value is a real key |
| Syft, YARA-X | Any rule | Findings inside installed packages | Check path is under `.venv/` or `node_modules/` |
| Opengrep | `run-shell-injection` | GitHub Actions `${{ github.* }}` in echo statements | Check it's not used in script execution |
| TruffleHog | Generic secrets | Example credentials in docs/README | Check for comments like `# Example (not real)` |
| Trivy | CVEs in test dependencies | Vulnerable packages only imported in tests | Check if imported in production code |

### Example: Findings in test files

```bash

# Count the CRITICAL and HIGH findings under tests/

jq '.[] | select(.location.path | startswith("tests/"))' \
  critical-high.json | jq -s 'length'

# Output: 87

```
**Decision:** 50 of them are Gitleaks' `generic-api-key` on test tokens. Once you have checked that none is a real key, suppress that rule for test files

### Step 4: Identify Systemic Issues (5 minutes)

**What to look for:**

```bash

# Top 5 most common rules

jq '[.[] | .ruleId] | group_by(.) | map({rule: .[0], count: length}) | sort_by(.count) | reverse | .[0:5]' \
  critical-high.json
```
**Example output:**
```json
[
  {"rule": "generic-api-key", "count": 50},
  {"rule": "CVE-2023-12345", "count": 15},
  {"rule": "root-user", "count": 5}
]
```
**What this means:**

1. **generic-api-key (50 occurrences)** - Systemic pattern (likely test tokens) → One suppression rule covers all 50
2. **CVE-2023-12345 (15 occurrences)** - Same vulnerable dependency in 15 places → One `pip install --upgrade` fixes all 15
3. **root-user (5 occurrences)** - 5 Dockerfiles missing `USER` statement → One template fix

**Time savings:** Fixing 3 root causes eliminates 70 findings (74% of the 94 CRITICAL and HIGH findings).

---

## Working with Findings Data

All findings follow the **CommonFinding schema v1.2.0**. Here's how to query them:

### Schema Overview

```jsonc
{
  "schemaVersion": "1.2.0",
  "id": "ca88e028c8a99735",               // Unique fingerprint
  "ruleId": "DL3018",                      // Tool-specific rule ID
  "severity": "MEDIUM",                    // CRITICAL/HIGH/MEDIUM/LOW/INFO
  "title": "DL3018",
  "message": "Pin versions in apk add. Instead of `apk add <package>` use `apk add <package>=<version>`",
  "tool": {
    "name": "hadolint",
    "version": "2.15.1"
  },
  "location": {
    "path": "Dockerfile.alpine",           // Relative to the target
    "startLine": 14
  },
  "target": {"type": "repo", "name": "<folder>"},  // Kind of target, and its results folder's name
  "compliance": {                          // Only the frameworks that the finding maps to
    "cisControlsV8_1": [{"control": "4.1", "implementationGroup": "IG1"}],
    "nistCsf2_0": [{"function": "PROTECT", "category": "PR.PS", "subcategory": "PR.PS-01"}],
    "pciDss4_0": [{"requirement": "2.2.1", "priority": "HIGH"}]
  }
}
```

### Common Queries

#### 1. Find All Secrets

```bash
jq '[.findings[] | select(any(.tags[]?; . == "secret" or . == "secrets") or (.ruleId | contains("secret")))]' \
  results/summaries/findings.json > secrets.json
```

This lists what TruffleHog, Gitleaks and Trivy tag as a secret, and the findings of rules with `secret` in their id; any other hard-coded secret that only a code scanner such as OpenGrep finds is listed under its rule and not here.

#### 2. Find Exploitable CVEs (CVSS ≥7.0)

```bash
jq '[.findings[] | select(.cvss? and (.cvss.score >= 7.0))]' \
  results/summaries/findings.json > exploitable-cves.json
```

#### 3. Find All SQL Injection Issues

```bash
jq '[.findings[] | select((.ruleId | contains("sql")) or (.message | ascii_downcase | contains("sql injection")))]' \
  results/summaries/findings.json > sql-injection.json
```

#### 4. Get OWASP A03 (Injection) Findings

```bash
jq '[.findings[] | select(.compliance.owaspTop10_2021[]? == "A03:2021")]' \
  results/summaries/findings.json > owasp-a03.json
```

#### 5. Find Findings in Production Code Only

```bash
jq '[.findings[] | select(.location.path | contains("tests/") | not)
           | select(.location.path | contains(".venv/") | not)
           | select(.location.path | contains("fixtures/") | not)]' \
  results/summaries/findings.json > production-only.json
```

#### 6. Group Findings by File

```bash
jq '.findings | group_by(.location.path)
    | map({path: .[0].location.path, count: length, severities: [.[] | .severity] | unique})
    | sort_by(.count) | reverse' \
  results/summaries/findings.json > by-file.json
```
---

## Using the Interactive Dashboard

The HTML dashboard is the fastest way to explore findings visually.

### Features

1. **Analytics Tab**
   - Bar chart: Findings by severity
   - The ten tools with the most findings
   - For trends over several scans, use `jmo trends` ([Trend Analysis Guide](TRENDS_GUIDE.md))

2. **Filterable Table**
   - Click column headers to sort
   - Use search box to filter by file path, rule ID, message
   - Click a severity badge to hide or show that severity (all are shown at first)

3. **Finding Details**
   - Click a row to see the finding's description and, where it has them, its code snippet, remediation and references

4. **Compliance Tab**
   - The share of findings that map to each of the six frameworks
   - For the counts in each framework, read `COMPLIANCE_SUMMARY.md`; for the top findings of each PCI DSS requirement, `PCI_DSS_COMPLIANCE.md`

### Tips for Effective Use

**1. Start with Severity Filter**

- Click the MEDIUM, LOW and INFO badges to hide them, so that only CRITICAL and HIGH findings are left
- Review each finding's remediation field for fix guidance

**2. Use Path Filters to Focus**

- Search for `src/` to see only production code
- Search for `Dockerfile` to see container issues
- Search for `.tf` to see IaC findings

**3. Export Filtered Results**

- After filtering, use the **Export** button to save the findings that are left as JSON or CSV
- Open the CSV in Excel/Sheets for team review

**4. Share with Non-Technical Stakeholders**

- Up to 1,000 findings the dashboard is one self-contained file: it can be emailed or uploaded to an internal wiki, and it works offline
- Above that it needs `dashboard-data.json` beside it and a web server ([HTML Dashboard Modes](#html-dashboard-modes))

---

## Suppressing False Positives

Once you've identified false positives, suppress them to reduce noise in future scans.

### Method 1: Create `jmo.suppress.yml`

Create `jmo.suppress.yml` in your repo root:

```yaml
suppressions:
  # Suppress by fingerprint ID (most specific)

  - id: "ca88e028c8a99735"
    reason: "Accepted risk: Using alpine:latest for faster builds"

  # Suppress by rule + path pattern

  - ruleId: "generic-api-key"
    path: "tests/*"
    reason: "Test tokens, not real keys"

  # Suppress by path only (all findings in directory)

  - path: ".venv/*"
    reason: "Third-party dependencies vetted by PyPI"

  # Suppress by rule + line number (very specific)

  - ruleId: "*run-shell-injection"

    line: 74
    reason: "Read-only echo of commit message in CI logs"
```

### Method 2: Update Scan Configuration

Edit `jmo.yml`:

```yaml

# Leave out whole repositories, by folder name.
# `exclude` does not leave out a directory inside a repository: use a tool's
# own flags for that, as below, or a `path:` entry in jmo.suppress.yml.

exclude:

  - "legacy-app*"

# Per-tool configuration

per_tool:
  opengrep:
    flags:

      - "--exclude"
      - "tests/e2e/fixtures/"
      - "--exclude"
      - "docs/archive/"
```

### Method 3: Tool-Specific Configuration

Some tools have their own config files:

**Opengrep** (`.semgrepignore`, the name it still reads):
```text
.venv/
tests/e2e/fixtures/
docs/archive/
```

### Viewing Suppressed Findings

After adding suppressions, re-run the scan:

```bash
jmo ci --repo .
cat results/summaries/SUPPRESSIONS.md
```
**Example output:**
```markdown
# Suppressions Applied

**Suppression debt: 2 findings (2 HIGH)**

Suppression rate: 50.0% (2/4 findings)

### Severity Breakdown

| Severity | Suppressed |
|----------|-----------|
| HIGH | 2 |

The following findings were suppressed:

| Fingerprint | Reason | Expires | Active | Rule |
|-------------|--------|---------|--------|------|
| `38f9904e46f01238` | Test setup |  | yes | `path=tests/*` |
| `4110ec1b6d6f85f4` | Test setup |  | yes | `path=tests/*` |
```
---

## Integrating with Your Workflow

### Scenario 1: Pre-Commit Hooks

**Goal:** Catch HIGH/CRITICAL issues before committing

**Setup:**

1. Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: local
    hooks:
      - id: jmo-security-scan
        name: JMo Security scan
        entry: bash -c 'jmo ci --repo . --tools trufflehog opengrep trivy && [ $(jq "[.findings[] | select(.severity == \"HIGH\" or .severity == \"CRITICAL\")] | length" results/summaries/findings.json) -eq 0 ]'
        language: system
        pass_filenames: false
        always_run: true
```
1. Install: `pre-commit install`

**Result:** Commits are blocked if HIGH/CRITICAL findings exist.

### Scenario 2: CI/CD Pipeline (GitHub Actions)

**Goal:** Gate deployments on security scan results

**Setup:**

Add to `.github/workflows/security-scan.yml`:

```yaml
name: Security Scan

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions:
  contents: read
  actions: read  # The SARIF upload needs it in a private repository
  security-events: write  # Required for SARIF upload

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:

      - uses: actions/checkout@v7

      - name: Run JMo Security Scan
        run: |
          docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
            -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
            scan --repo /scan --results-dir /scan/results --human-logs

      - name: Check for HIGH/CRITICAL findings
        run: |
          HIGH_COUNT=$(jq '[.findings[] | select(.severity == "HIGH" or .severity == "CRITICAL")] | length' \
            results/summaries/findings.json)

          if [ "$HIGH_COUNT" -gt 0 ]; then
            echo "❌ Found $HIGH_COUNT HIGH/CRITICAL findings"
            cat results/summaries/SUMMARY.md
            exit 1
          fi

      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: results/summaries/findings.sarif

      - name: Archive Results
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: security-scan-results
          path: results/summaries/
```
**Result:** PRs are blocked if HIGH/CRITICAL findings exist, and results appear in GitHub Security tab.

### Scenario 3: Weekly Scheduled Scans

**Goal:** Track security posture over time

**Setup:**

Add to `.github/workflows/weekly-scan.yml`:

```yaml
name: Weekly Security Audit

on:
  schedule:

    - cron: '0 10 * * 1'  # Every Monday at 10 AM UTC
  workflow_dispatch:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:

      - uses: actions/checkout@v7

      - name: Run Full Scan
        run: |
          docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
            -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
            scan --repo /scan --results-dir /scan/results --human-logs

      - name: Write the HIGH count and the last artifact's id to the job summary
        run: |
          CURRENT_HIGH=$(jq '[.findings[] | select(.severity == "HIGH")] | length' results/summaries/findings.json)
          # As written for a public repository: a private one needs a token here
          PREVIOUS_ID=$(curl -s "https://api.github.com/repos/${{ github.repository }}/actions/artifacts" \
            | jq '.artifacts[] | select(.name == "weekly-scan-results") | .id' | head -1)

          {
            echo "## Weekly Security Scan"
            echo "**Current HIGH findings:** $CURRENT_HIGH"
            echo "**Artifact of an earlier run:** ${PREVIOUS_ID:-none found}"
          } >> "$GITHUB_STEP_SUMMARY"

      - name: Upload Results
        uses: actions/upload-artifact@v7
        with:
          name: weekly-scan-results
          path: results/summaries/
          retention-days: 90
```
**Result:** A weekly audit, with each run's reports kept for 90 days.

### Scenario 4: Slack/Email Notifications

**Goal:** Alert team when new HIGH findings appear

**Setup:**

```yaml

- name: Send Slack Alert

  uses: slackapi/slack-github-action@v4
  with:
    webhook: ${{ secrets.SLACK_WEBHOOK }}
    webhook-type: incoming-webhook
    payload: |
      {
        "text": "⚠️ Security Scan Failed",
        "blocks": [
          {
            "type": "section",
            "text": {
              "type": "mrkdwn",
              "text": "*Security scan found HIGH/CRITICAL findings*\n\nView results: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}"
            }
          }
        ]
      }
```
---

## Advanced: SARIF and CI/CD Integration

### What is SARIF?

**SARIF (Static Analysis Results Interchange Format)** is an industry-standard JSON format for security findings, supported by:

- GitHub Code Scanning
- GitLab (19.2 or newer, Ultimate tier)
- Azure DevOps
- SonarQube
- Visual Studio Code

JMo Security outputs `findings.sarif` (SARIF 2.1.0) for seamless integration.

### GitHub Code Scanning Integration

**Upload findings to GitHub Security tab:**

```yaml

- name: Upload SARIF to GitHub
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: results/summaries/findings.sarif
    category: jmo-security-scan
```
**What you get:**

- Findings appear in **Security → Code scanning** tab
- Pull requests show findings as annotations
- Auto-dismiss findings when fixed
- Track trends over time

**The address of a finding:** In `findings.sarif` and in the SARIF file of `jmo diff`, an address (`artifactLocation.uri`) is a relative URI. Characters that it cannot hold are percent-encoded, so decoding it once gives the finding's `location.path`. The packages of an image, for example, have the address `alpine%3A3.20%20(alpine%203.20.10)` for the path `alpine:3.20 (alpine 3.20.10)`. A finding without a place has the address `unknown`. An image's packages, a URL and a cluster resource are not files of your repository.

**Required permissions:**

```yaml
permissions:
  security-events: write  # Required for SARIF upload
  contents: read
  actions: read  # The SARIF upload needs it in a private repository
```

### GitLab SAST Integration

**Upload to GitLab Security Dashboard:**

```yaml
security-scan:
  stage: test
  script:
    - |
      docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
        scan --repo /scan --results-dir /scan/results
  artifacts:
    paths:
      - results/summaries/
    reports:
      sarif: results/summaries/findings.sarif
```
**Result:** With GitLab 19.2 or newer on the Ultimate tier, the findings appear in the GitLab Security Dashboard and the Merge Request widget when the job succeeds. On other tiers the file is kept as an ordinary artifact.

### Azure DevOps Integration

**Upload to Azure DevOps Security tab:**

```yaml

- task: PublishBuildArtifacts@1
  inputs:
    pathtoPublish: 'results/summaries/findings.sarif'
    artifactName: 'CodeAnalysisLogs'
    publishLocation: 'Container'
```
---

## Real-World Triage Examples

### Example 1: You Have 8058 Findings (Like Our Sample)

**Initial Reaction:** Overwhelming! Where do I start?

**Triage Process:**

1. **Check the breakdown:**
   - 3 CRITICAL
   - 91 HIGH
   - 280 MEDIUM
   - 7,391 LOW
   - 293 INFO

2. **Focus on CRITICAL (3 findings):**
   - 2 in test fixtures (`tests/e2e/fixtures/iac/aws-s3-public.tf`)
   - 1 in sample code (`samples/fixtures/infra-demo/`)
   - **Decision:** Suppress (not production code)

3. **Triage HIGH (91 findings):**
   - 50 in `tests/` (test tokens)
   - 35 in `tests/e2e/fixtures/` (intentional vulnerabilities)
   - 6 in `.github/workflows/` (false positive: echo statements)
   - **Decision:** Suppress all 91

4. **Result:**
   - **0 findings in production code requiring fixes**
   - 15 minutes to triage
   - 5 minutes to add suppressions

**Lesson:** Most findings in large scans are noise. Use systematic triage to find the signal.

### Example 2: You Have 50 CRITICAL Findings

**Initial Reaction:** Panic! Are we insecure?

**Triage Process:**

1. **Group by tool:**
   - Trivy: 40 CRITICAL (CVEs in dependencies)
   - Checkov: 10 CRITICAL (IaC misconfigurations)

2. **Investigate Trivy CVEs:**

   ```bash
   jq '[.findings[] | select(.tool.name == "trivy" and .severity == "CRITICAL")]' findings.json
   ```

   **Example finding:**

   ```json
   {
     "ruleId": "CVE-2023-12345",
     "message": "SQL injection in package XYZ <1.2.3",
     "cvss": {"score": 9.8},
     "remediation": "Upgrade to XYZ >=1.2.4"
   }
   ```

1. **Check if exploitable:**
   - Is the vulnerable function actually used in our code?
   - Use `grep -r "vulnerable_function" src/` to check

2. **Fix strategy:**
   - **Immediate:** Upgrade dependencies with known exploits
   - **Short-term:** Add suppressions for unused vulnerable code paths
   - **Long-term:** Remove unused dependencies

3. **Result:**
   - 40 CVEs → 8 actually exploitable
   - Fixed with 2 `pip install --upgrade` commands
   - Took 1 hour

**Lesson:** Not all CRITICAL findings are equally critical. Context matters.

---

## Using the Reports in a Compliance Program

Framework tags are a reference to help you find related requirements. They are not an official compliance assessment or certification. The reports point you to the findings that relate to a requirement. They do not show that you meet SOC 2, PCI DSS or any other standard.

### SOC 2

1. **SUMMARY.md** - Your findings and how you triaged them
2. **COMPLIANCE_SUMMARY.md** - The NIST CSF entries your findings relate to
3. **SUPPRESSIONS.md** - The false positives you documented
4. **Your scan schedule** - How often you scan

**Pro Tip:** Keep a dated copy of each scan's reports:

```bash
mkdir -p compliance/soc2/
cp results/summaries/SUMMARY.md compliance/soc2/scan-$(date +%Y-%m-%d).md
cp results/summaries/COMPLIANCE_SUMMARY.md compliance/soc2/
```

### PCI DSS

1. **Read PCI_DSS_COMPLIANCE.md** - Your findings grouped by the PCI DSS 4.0 requirements they relate to, such as Requirement 6.2.4 for custom code
2. **Filter to show only production code:**

   ```bash
   jq '[.findings[] | select(.location.path | contains("tests/") | not)]' findings.json > production-findings.json
   ```

1. **Document remediation:**
   - HIGH findings fixed within 30 days
   - MEDIUM findings fixed within 90 days

**Pro Tip:** Use `--fail-on HIGH` in CI to prevent merging code with HIGH findings:

```bash
jmo ci --repo . --fail-on HIGH
```
---

## Troubleshooting Common Issues

### Issue 1: "Too many LOW findings - can't find real issues"

**Solution:** Filter aggressively

```bash

# Create a "findings-priority.json" with only actionable items

jq '[.findings[] | select(.severity == "CRITICAL" or .severity == "HIGH")
         | select(.location.path | contains("tests/") | not)
         | select(.location.path | contains(".venv/") | not)]' \
  findings.json > findings-priority.json
```

### Issue 2: "Same CVE appears in 50 different locations"

**Solution:** Group by ruleId to see systemic issues

```bash
jq '.findings | group_by(.ruleId) | map({rule: .[0].ruleId, count: length, severity: .[0].severity})
    | sort_by(.count) | reverse' findings.json
```
**Example output:**
```json
[
  {"rule": "CVE-2023-12345", "count": 50, "severity": "HIGH"}
]
```
**Fix:** One `pip install --upgrade vulnerable-package` fixes all 50.

### Issue 3: "Dashboard won't open / shows blank page"

**Cause:** Above 1,000 findings the dashboard loads its data from `dashboard-data.json`, and browsers block that for a file opened from disk. The page then says "Loading Failed"

**Solution:**

1. **Use a local web server:**

   ```bash
   cd results/summaries
   python3 -m http.server 8000
   # Open http://localhost:8000/dashboard.html
   ```

1. **Or use `file://` with Chrome flag:**

   ```bash
   google-chrome --allow-file-access-from-files dashboard.html
   ```

### Issue 4: "Compliance report shows 0 mappings"

**Cause:** Using an old version of JMo Security (pre-v0.5.1)

**Solution:** Upgrade to v0.6.2+:

```bash
pip install --upgrade jmo-security
```
Compliance auto-enrichment was added in v0.5.1.

---

## Quick Reference

### Essential Commands

```bash

# View summary

cat results/summaries/SUMMARY.md

# Count HIGH/CRITICAL findings

jq '[.findings[] | select(.severity == "HIGH" or .severity == "CRITICAL")] | length' results/summaries/findings.json

# Find secrets by the tag of TruffleHog, Gitleaks and Trivy (one that only a code scanner such as OpenGrep finds is listed under its rule and not here)

jq '[.findings[] | select(any(.tags[]?; . == "secret" or . == "secrets"))]' results/summaries/findings.json

# Group by file

jq '.findings | group_by(.location.path) | map({file: .[0].location.path, count: length})' results/summaries/findings.json

# Get OWASP A03 findings

jq '[.findings[] | select(.compliance.owaspTop10_2021[]? == "A03:2021")]' results/summaries/findings.json

# Filter production code only

jq '[.findings[] | select(.location.path | contains("tests/") or contains(".venv/") | not)]' results/summaries/findings.json
```

### File Quick Reference

| File | What It Is | When to Use |
|------|------------|-------------|
| `SUMMARY.md` | Human-readable overview | First stop for triage |
| `dashboard.html` | Interactive web UI | Deep investigation |
| `findings.json` | Machine-readable findings | Scripting, custom analysis |
| `findings.sarif` | SARIF 2.1.0 format | CI/CD, GitHub/GitLab integration |
| `COMPLIANCE_SUMMARY.md` | Multi-framework report | Compliance audits |
| `PCI_DSS_COMPLIANCE.md` | PCI DSS-specific report | Payment compliance |
| `attack-navigator.json` | MITRE ATT&CK heatmap | Threat modeling |

---

## EPSS/KEV Risk Prioritization

JMo Security automatically enriches CVE findings with EPSS (Exploit Prediction Scoring System) and CISA KEV (Known Exploited Vulnerabilities) data to help you prioritize remediation efforts based on real-world exploit activity.

### How It Works

When findings contain CVE identifiers, the system:

1. **Queries EPSS API** (FIRST.org) - Gets exploit probability (0.0-1.0) and percentile ranking
2. **Checks CISA KEV Catalog** - Identifies CVEs actively exploited in the wild
3. **Calculates Priority Score** (0-100) - Combines severity, EPSS, KEV status, and reachability

### Priority Formula

```text
severity_score = {CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 2, INFO: 1}
epss_multiplier = 1.0 + (epss_score * 4.0)  # Scale 0.0-1.0 -> 1.0-5.0
kev_multiplier = 3.0 if is_kev else 1.0
reachability_multiplier = 1.0  # Placeholder for future enhancement

priority = min(100, (severity_score * epss_multiplier * kev_multiplier * reachability_multiplier) / 1.5 * 5)
```

### Priority Thresholds

| Priority Range | Classification | Action |
|----------------|----------------|--------|
| **>=80** | Critical | Immediate action required (for example a CRITICAL finding in the KEV catalog, or a CRITICAL finding with an EPSS above 0.35) |
| **60-79** | High | Prioritize in next sprint (for example a HIGH finding in the KEV catalog with an EPSS of 0.01, or a HIGH finding outside it with an EPSS of 0.5) |
| **40-59** | Medium | Address in upcoming release (moderate risk) |
| **<40** | Low | Backlog (low exploitability) |

Without EPSS or KEV data a CRITICAL finding scores 33 and a HIGH one 23, so read the severity as well.

### Where You'll See It

1. **HTML Dashboard** - Priority column with the score and a red KEV badge, sortable by priority (KEV findings always come first)
2. **SUMMARY.md** - Dedicated "Priority Analysis (EPSS/KEV)" section showing:
   - KEV findings (actively exploited CVEs)
   - High EPSS findings (>50% exploit probability in next 30 days)
   - Priority distribution (Critical/High/Medium/Low)
3. **findings.json** - `priority` object with:
   - `priority`: float (0-100)
   - `epss`: float (0.0-1.0, probability of exploitation), or null when there is none
   - `epss_percentile`: float (0.0-1.0, ranking against all CVEs), or null when there is none
   - `is_kev`: boolean (true if CISA KEV)
   - `kev_due_date`: string (YYYY-MM-DD, federal agency deadline if KEV), or null when there is none
   - `components`: dict (severity_score, epss_multiplier, kev_multiplier, reachability_multiplier)

### Example SUMMARY.md Output

```markdown
## Priority Analysis (EPSS/KEV)

Real-world exploit intelligence to focus on actual threats:

### ⚠️ CISA KEV: 1 Actively Exploited

These CVEs are being exploited in the wild **right now**:

- 🔴 `CVE-2024-1234` (Priority: 100/100, Due: `2024-10-15`)
  - File: `package-lock.json`

### 📊 High Exploit Probability: 1 CVEs

CVEs with >50% probability of being exploited in the next 30 days:

- 🔴 `CVE-2024-5678` (EPSS: 76.0%, 99th percentile)
  - File: `package-lock.json`

### Priority Distribution

- 🔴 Critical Priority (≥80): 2
- 🟠 High Priority (60-79): 0
- 🟡 Medium Priority (40-59): 0
- ⚪ Low Priority (<40): 14
```

### Caching for Performance

- **EPSS**: SQLite cache with 7-day TTL (~/.jmo/cache/epss_scores.db)
- **KEV**: JSON cache with 1-day TTL (~/.jmo/cache/kev_catalog.json)
- **Bulk API optimization**: Fetches CVEs in batches of up to 100 per API call

### Graceful Degradation

- If EPSS/KEV APIs unavailable, prioritization falls back to severity-only scoring
- Non-CVE findings (secrets, code quality) still receive priority scores based on severity
- No configuration required - automatic enrichment when CVEs detected

### Recommendations

- **Triage**: Sort dashboard by priority to focus on highest-risk findings first
- **SLA Management**: Use KEV due dates for federal compliance or internal SLAs
- **Metrics**: Track "Critical Priority" count over time as a security KPI
- **Communication**: Share KEV count with executives ("3 actively exploited CVEs found")

---

## Cross-Tool Deduplication

JMo Security automatically clusters duplicate findings detected by multiple tools into a single consensus finding. How much this shrinks a report depends entirely on how much the tools that ran overlap; see [Known limitations](KNOWN_LIMITATIONS.md#deduplication) for what it measures on the corpora this repository can reproduce.

### How It Works

When multiple tools detect the same underlying issue, JMo clusters them into a single "consensus finding":

**Before (2 separate findings):**

- Trivy: HIGH - Image user should not be 'root' in Dockerfile:12
- Hadolint: MEDIUM - Last USER should not be root in Dockerfile:12

**After (1 consensus finding):**

- Detected by 2 tools | MEDIUM CONFIDENCE
- Tools: trivy, hadolint
- Image user should not be 'root'
- Dockerfile:12

### Confidence Levels

| Level | Tool Count | Interpretation |
|-------|------------|----------------|
| **HIGH** | 4+ tools | Very likely true positive |
| **MEDIUM** | 2-3 tools | Likely true positive |
| **LOW** | 1 tool | Requires validation |

### Configuration

```yaml
# jmo.yml
deduplication:
  similarity_threshold: 0.65   # Strictness (0.5-1.0, default: 0.65)
```

The environment variable `JMO_DEDUP_THRESHOLD` overrides `jmo.yml`. A threshold set to anything but a number from 0.5 to 1.0 is ignored with a warning and counts as not set.

**Clustering cannot be turned off.** `1.0` is the strictest value: two findings of different tools then match only when the comparison rates each part it looks at (location, message and metadata) as fully alike. They can match without holding the same text, because paths and messages are normalised before they are compared. Dependency findings, those that name a package and its version, are merged by identity, whatever the threshold is ([Known limitations](KNOWN_LIMITATIONS.md#deduplication)).

A `jmo.yml` written for an earlier version may hold a threshold that did nothing then and takes effect now, which can change the ids of merged findings, what a suppression covers and whether `--fail-on` passes ([Known limitations](KNOWN_LIMITATIONS.md#a-trend-over-several-scans-counts-what-each-scan-found)).

### The Algorithm

Cross-tool deduplication uses a multi-dimensional similarity algorithm combining:

- **Location (50%):** Path + line range overlap (primary signal for same-issue detection)
- **Message (25%):** Fuzzy + token matching (e.g., "SQL injection" vs "SQL Injection vulnerability")
- **Metadata (25%):** CWE/CVE/Rule ID matching + rule equivalence mapping

Findings of different tools whose similarity reaches the configured threshold (0.65 unless set) can be merged into one consensus finding, which holds at most one finding of each tool. It merges every member: their CWEs, references, tags and compliance mappings are combined, the CVSS is the best any member reports (v3.x over v4.0 over v2.0, whatever the numbers, then the higher score within a version), and a KEV listing or a higher EPSS on any member carries over. The highest-severity member leads (a tie goes to the tool name, then the finding id, never to the order the tools' outputs loaded in): the consensus takes its id (`cluster-<id>`), location and message, and the others are attached as duplicates in `context.duplicates`, each with its own `raw`.

**Algorithm Selection:**

- **<500 findings:** Greedy algorithm (O(n×k), simpler overhead)
- **≥500 findings:** LSH algorithm (O(n log n), uses locality-sensitive hashing for scalability)

### Example Consensus Finding

```json
{
  "id": "cluster-abc123",
  "severity": "HIGH",
  "message": "Image user should not be 'root'",
  "detected_by": [
    {"name": "trivy", "version": "0.50.0"},
    {"name": "checkov", "version": "3.2.0"},
    {"name": "hadolint", "version": "2.12.0"}
  ],
  "confidence": {
    "level": "MEDIUM",
    "tool_count": 3,
    "avg_similarity": 0.87
  },
  "context": {
    "duplicates": [
      {
        "id": "fp2",
        "tool": {"name": "checkov"},
        "similarity_score": 0.90
      },
      {
        "id": "fp3",
        "tool": {"name": "hadolint"},
        "similarity_score": 0.85
      }
    ]
  }
}
```

### Performance

| Metric | Value |
|--------|-------|
| Time | <2 seconds for 1000 findings, <10 seconds for 10000 findings |
| Scalability | LSH algorithm enables O(n log n) clustering for large scans |
| Reduction | Depends on how much the tools that ran overlap — see [Known limitations](KNOWN_LIMITATIONS.md#deduplication) |

### Best Practices

1. **Trust HIGH confidence findings first** - Multiple tools agreeing is strong signal
2. **Validate MEDIUM confidence** - 2 tools may still have false positives
3. **Review LOW confidence carefully** - Single tool detections need scrutiny
4. **Check duplicate findings** - Read `detected_by` and `context.duplicates` in `findings.json`, or the "Cross-Tool Consensus" section of `SUMMARY.md`

---

## Output Format Reference

JMo Security supports 7 output formats:

### Metadata Envelope

`findings.json` and `findings.yaml` start with a metadata block, and the findings follow it. Here is a scan of five targets that found nothing:

```json
{
  "meta": {
    "output_version": "1.0.0",
    "jmo_version": "1.0.0",
    "schema_version": "1.2.0",
    "timestamp": "2025-11-04T12:34:56Z",
    "scan_id": "5f0c2a1e-7b3d-4c58-9e41-2d6a8b7c9f10",
    "tools": ["opengrep", "trivy", "trufflehog"],
    "target_count": 5,
    "finding_count": 0,
    "platform": "Linux",
    "compliance_notice": "Framework tags are a reference to help you find related requirements. They are not an official compliance assessment or certification.",
    "scan_unfinished": false
  },
  "findings": []
}
```

When a tool read a configuration file of the scanned target's own (`zizmor.yml`,
`osv-scanner.toml`, `.checkov.yaml`, `.gitleaks.toml`, `.shellcheckrc`,
`.hadolint.yaml`, `trivy.yaml`, `.trivyignore`), which can switch rules off or ignore
vulnerabilities, `meta.own_config` lists each one, so fewer findings can be told apart
from a cleaner target. The key is absent when no tool read one:

```json
"own_config": [
  {
    "target": "my-repo",
    "target_type": "repo",
    "tool": "osv-scanner",
    "file": "osv-scanner.toml",
    "detail": "1 ignored vulnerability and 0 ignored packages suppress findings"
  }
]
```

In `findings.json` and `findings.yaml`, `meta.scan_unfinished` is `true` when the report
treats the scan as unfinished, and `false` when it treats it as finished. When it is `true`,
results of scanners and targets that the scan had not reached can be missing, or can be an
earlier scan's. `meta.tools` then names only scanners that have a finding in the report, and
`meta.own_config` is absent. The key is absent when the file was written by something that
did not ask, such as `normalize_and_report.py` run by itself or an earlier version of JMo.
[Known limitations](KNOWN_LIMITATIONS.md#a-scan-that-did-not-finish-is-known-by-a-file-it-leaves)
says when a scan counts as unfinished.

A results directory that is used again keeps the target folders of the earlier scan. The report
that `jmo scan` or `jmo ci` makes leaves them out, and `meta.left_out_folders` in `findings.json`
and `findings.yaml` lists them, for example `["individual-repos/unknown"]`. `SUMMARY.md` lists
them under "Results folders left out". The key is absent when no folder was left out. `jmo report`
by itself reads every folder, so it never writes the key.

When JMo has no adapter for a tool output, such as the `semgrep.json` of a v1.x scan, the report
lacks what the file holds, and `meta.unread_outputs` in `findings.json` and `findings.yaml` lists
it with its `target`, `target_type`, `tool`, `file` and `reason`, which is `no adapter`. An output
that has an adapter is listed there too, with the reason `could not be read`, when JMo could not
open it, when it is empty or damaged, or when it is JSON of a form that JMo does not read, such as
that of another version of the scanner. A part of its findings can then be in the report
([Known limitations](KNOWN_LIMITATIONS.md#no-gate-passes-on-a-tool-output-that-jmo-could-not-read)).
Here `target` is the name of the results folder, while in `meta.own_config` it is the target's
label, and the key is absent when there is no output of either kind.

When a target of the report counts as failed, `meta.failed_targets` in `findings.json` and
`findings.yaml` lists it with its `target` and `target_type`, for example
`[{"target": "app", "target_type": "repo"}]`. Here too, `target` is the name of the results
folder. The key is absent when no target of the report counts as failed.
[Known limitations](KNOWN_LIMITATIONS.md#no-gate-passes-on-a-target-that-counts-as-failed) says
when a target does.

### Format Summary

| Format | File | Use Case | Size (1000 findings) |
|--------|------|----------|---------------------|
| **JSON** | `findings.json` | Machine parsing, CI/CD automation | 3-10 MB |
| **YAML** | `findings.yaml` | Configuration management, human review | 1-9 MB |
| **CSV** | `findings.csv` | Excel/Sheets analysis, stakeholder reports | 100-450 KB |
| **Markdown** | `SUMMARY.md` | Documentation, quick review | a few KB |
| **HTML** | `dashboard.html` | Interactive exploration | 3-10 MB (inline) |
| **Simple HTML** | `simple-report.html` | Email reports, offline viewing | about 1 MB |
| **SARIF** | `findings.sarif` | GitHub/GitLab Security, code scanning | 0.7-6 MB |

The sizes are measured on reports of 1,000 findings of one scanner (ShellCheck, Opengrep, zizmor and OSV-Scanner, each on its own). Yours depend on which scanners reported and how much each writes into a finding.

### HTML Dashboard Modes

The HTML dashboard automatically selects the optimal mode:

- **Inline Mode (≤1000 findings):** JSON embedded in HTML, self-contained
- **External Mode (>1000 findings):** JSON loaded via fetch(), prevents browser freeze

**Inline Mode Features:**

- Self-contained single file
- No external dependencies
- Instant loading (<500ms)
- Easy to share (drag-and-drop)

**External Mode Features:**

- React app + separate `dashboard-data.json`
- Prevents 50-100 MB files
- Loading spinner with error handling
- Tested up to 10,000+ findings

**Troubleshooting External Mode:**

If the page says "Loading Failed":

```bash
# Serve via HTTP server
cd results/summaries
python3 -m http.server 8000
# Open http://localhost:8000/dashboard.html
```

### Simple HTML for Email

The simple HTML reporter (`simple-report.html`) generates static HTML compatible with email clients:

- No JavaScript required
- Inline CSS (Gmail, Outlook, Apple Mail compatible)
- Severity color-coding
- Summary statistics

### SARIF for Code Scanning

SARIF 2.1.0 format for CI/CD integration:

```yaml
# GitHub Actions. The job's permissions need contents: read, actions: read and security-events: write
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: results/summaries/findings.sarif
```

```yaml
# GitLab CI (19.2 or newer, Ultimate tier; elsewhere the file is an ordinary artifact)
artifacts:
  paths:
    - results/summaries/findings.sarif
  reports:
    sarif: results/summaries/findings.sarif
```

### Configuration

Enable/disable formats in `jmo.yml`:

```yaml
outputs:
  - json       # Needed to compare results directories, and to import one into the history by hand
  - md         # Summary markdown
  - yaml       # Optional (requires PyYAML)
  - html       # Interactive dashboard
  - sarif      # Code scanning platforms
  - csv        # Spreadsheet analysis
  - simple-html  # Email-compatible report
  - compliance    # COMPLIANCE_SUMMARY.md, PCI_DSS_COMPLIANCE.md, attack-navigator.json
  - suppressions  # SUPPRESSIONS.md, when jmo.suppress.yml has rules
```

A format that is not in the list is not written. Without an `outputs:` list JMo writes all of these but `csv` and `simple-html`.

---

## Next Steps

1. **Start with SUMMARY.md** - Get the big picture
2. **Open dashboard.html** - Explore interactively
3. **Triage HIGH/CRITICAL** - Focus on production code
4. **Suppress false positives** - Create `jmo.suppress.yml`
5. **Integrate with CI/CD** - Add to GitHub Actions
6. **Track trends** - Run weekly scans

**Questions?**

- [GitHub Discussions](https://github.com/jimmy058910/jmo-security-repo/discussions)
- [Documentation](https://github.com/jimmy058910/jmo-security-repo/tree/main/docs)
- [Open an Issue](https://github.com/jimmy058910/jmo-security-repo/issues)

---

## Related Documentation

**Core Guides:**

- [User Guide](USER_GUIDE.md) - Complete reference documentation
- [Quick Start](../QUICKSTART.md) - 5-minute setup
- [Tools](TOOLS.md) - The tool matrix, when each tool runs, and dependencies

**Historical and Comparison:**

- [Historical Storage Guide](HISTORY_GUIDE.md) - SQLite database for scan persistence
- [Trend Analysis Guide](TRENDS_GUIDE.md) - Statistical trend analysis over time
- [Machine-Readable Diffs Guide](DIFF_GUIDE.md) - Compare two scans

**Supply Chain and Compliance:**

- [SLSA Attestation Guide](SLSA_GUIDE.md) - Provenance and tamper detection
- [Policy as Code](POLICY_AS_CODE.md) - Compliance framework mappings

**Integration:**

- [MCP Setup Guide](MCP_SETUP.md) - AI remediation orchestration
- [CI/CD Integration](USER_GUIDE.md#cicd-pipeline-integration-strategy) - CI/CD integration help
- [Docker Guide](DOCKER_README.md) - Container deployment

---

**Documentation Hub:** [docs/index.md](index.md) | **Project Home:** [README.md](../README.md)

**Last Updated:** February 2026
