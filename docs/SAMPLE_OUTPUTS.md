# Sample Output Examples

**Version:** v1.0.0+ (December 2025)

These examples demonstrate JMo Security output formats. The samples are what `jmo report` writes, shortened, for the scanner outputs recorded in `tests/fixtures/golden/`: Trivy, Checkov, Hadolint, Syft and TruffleHog over this project's own test samples, put together as one repository named `myapp`. The scan below reads another target, so its findings differ.

---

## Quick Start

```bash
# Scan a target
jmo scan --repo samples/fixtures/infra-demo --results-dir /tmp/jmo-demo

# View results
cat /tmp/jmo-demo/summaries/SUMMARY.md
open /tmp/jmo-demo/summaries/dashboard.html
```

---

## Output Formats (v1.0.0)

In v1.0.0+, `findings.json` and `findings.yaml` use a standardized metadata wrapper:

```json
{
  "meta": {
    "output_version": "1.0.0",
    "jmo_version": "1.0.0",
    "schema_version": "1.2.0",
    "timestamp": "2025-12-22T10:30:00Z",
    "scan_id": "123e4567-e89b-42d3-a456-426614174000",
    "tools": ["checkov", "hadolint", "syft", "trivy", "trufflehog"],
    "target_count": 1,
    "finding_count": 123,
    "platform": "Linux",
    "compliance_notice": "Framework tags are a reference to help you find related requirements. They are not an official compliance assessment or certification.",
    "scan_unfinished": false
  },
  "findings": [
    { "...": "CommonFinding objects" }
  ]
}
```

### Available Formats

| File | Format | Use Case |
|------|--------|----------|
| `findings.json` | JSON | Machine processing, API integration |
| `findings.sarif` | SARIF 2.1.0 | GitHub/GitLab code scanning |
| `findings.csv` | CSV | Excel, compliance reporting |
| `SUMMARY.md` | Markdown | PR comments, documentation |
| `dashboard.html` | HTML | Interactive browser viewing |
| `simple-report.html` | HTML | Email-compatible static report |

---

## Aggregated Summary (`summaries/SUMMARY.md`)

```markdown
# Security Summary

Total findings: 123 | 🔴 1 CRITICAL | 🔴 30 HIGH | 🟡 63 MEDIUM | ⚪ 22 LOW

## Top Risks by File

| File | Findings | Severity | Top Issue |
|------|----------|----------|-----------|
| `main.tf` | 57 | 🔴 CRITICAL | `AWS-0124` (3×) |
| `requirements.txt` | 30 | 🔴 HIGH | `PACKAGE` (5×) |
| `pod.yaml` | 19 | 🔴 HIGH | `KSV-0014` |
| `Dockerfile` | 16 | 🔴 HIGH | `DS-0029` (2×) |
| `deploy.pem` | 1 | 🔴 HIGH | `PrivateKey` |

## By Severity

- 🔴 CRITICAL: 1
- 🔴 HIGH: 30
- 🟡 MEDIUM: 63
- ⚪ LOW: 22
- 🔵 INFO: 7

## Priority Analysis (EPSS/KEV)

Real-world exploit intelligence to focus on actual threats:

### Priority Distribution

- 🔴 Critical Priority (≥80): 0
- 🟠 High Priority (60-79): 0
- 🟡 Medium Priority (40-59): 0
- ⚪ Low Priority (<40): 123

## Cross-Tool Consensus

Found 6 issues confirmed by multiple tools (Phase 2 deduplication):

- 🔴 `DL3020` (HIGH) - detected by 2 tools: `hadolint`, `trivy`
  - File: `Dockerfile`
- 🔴 `AWS-0107` (HIGH) - detected by 2 tools: `trivy`, `checkov`
  - File: `main.tf`
- ...

## By Tool

- `trivy`: 74 findings (🔴 1 CRITICAL, 🔴 29 HIGH, 🟡 22 MEDIUM, ⚪ 22 LOW)
- `checkov`: 37 findings (🔴 2 HIGH, 🟡 35 MEDIUM)
- `hadolint`: 12 findings (🔴 1 HIGH, 🟡 9 MEDIUM, 🔵 2 INFO)
- `syft`: 5 findings (🔵 5 INFO)
- `trufflehog`: 1 finding (🔴 1 HIGH)

## Remediation Priorities

1. **Rotate 1 exposed secret** (HIGH) → See findings for rotation guide
2. **Fix `AWS-0107`** (2 findings) → Review container security best practices
3. **Harden IaC configurations** (2 findings) → Apply security templates
4. **Update vulnerable dependencies** (11 CRITICAL/HIGH CVEs) → Run package updates

## By Category

- 🛡️ Vulnerabilities: 68 findings (55% of total)
- 🐳 IaC/Container: 49 findings (40% of total)
- 📦 Other: 5 findings (4% of total)
- 🔑 Secrets: 1 finding (1% of total)

## Top Rules

- `SBOM.PACKAGE`: 5
- `AWS-0124`: 3
- `AWS-0107`: 2
- ...
```

---

## Individual Tool Outputs (`individual-repos/*/`)

| Tool | Findings | Notes |
|------|----------|-------|
| trivy | 74 | Vulnerable Python packages; Terraform, Kubernetes and Dockerfile misconfigurations |
| checkov | 37 | Terraform misconfigurations |
| hadolint | 12 | Dockerfile linting (image tags, package pinning, `COPY` instead of `ADD`) |
| syft | 5 | SBOM packages, graded INFO |
| trufflehog | 1 | A private key, graded HIGH, not verified |

Six issues were reported by two tools each. Each of the six is one finding in the total of 123.

---

## HTML Dashboard (`summaries/dashboard.html`)

Interactive React dashboard with:

- Severity cards with counts
- Filterable findings table
- Tool breakdown charts
- KEV-first sorting for critical vulnerabilities
- Dual-mode loading (inline for <=1000 findings, external JSON for larger scans)

---

## CSV Export (`summaries/findings.csv`)

```csv
priority,kev,epss,severity,ruleId,target,path,line,message,tool,detected_by,triaged
33.3,NO,,CRITICAL,AWS-0104,myapp,main.tf,73,A security group rule should not allow unrestricted egress to any IP address.,trivy,trivy,NO
23.3,NO,,HIGH,DL3020,myapp,Dockerfile,18,Use COPY instead of ADD for files and folders,hadolint,"hadolint, trivy",NO
23.3,NO,,HIGH,PrivateKey,myapp,deploy.pem,1,PrivateKey secret detected,trufflehog,trufflehog,NO
...
```

---

## Simple HTML Report (`summaries/simple-report.html`)

Email-compatible static HTML with inline CSS. Tested in:

- Gmail, Outlook, Apple Mail
- Thunderbird, Yahoo Mail, ProtonMail

Use case: Sending scan results to stakeholders who don't have dashboard access.

---

## SARIF Output (`summaries/findings.sarif`)

SARIF 2.1.0 compliant output for code scanning integration, here with one result and without the driver's `rules`:

```json
{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "jmo-security",
          "informationUri": "https://github.com/jimmy058910/jmo-security-repo",
          "version": "1.0.0"
        }
      },
      "results": [
        {
          "ruleId": "AWS-0104",
          "message": {
            "text": "A security group rule should not allow unrestricted egress to any IP address."
          },
          "level": "error",
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "main.tf" },
                "region": { "startLine": 73, "endLine": 73 }
              }
            }
          ],
          "properties": {
            "target": { "type": "repo", "name": "myapp" },
            "remediation": "https://avd.aquasec.com/misconfig/aws-0104"
          }
        }
      ]
    }
  ]
}
```

Upload to GitHub: the `github/codeql-action/upload-sarif` action ([README example](../README.md#github-actions)), or `codeql github upload-results`.

---

## Quick Reference

| Need | File |
|------|------|
| Machine-readable findings | `findings.json` |
| GitHub code scanning | `findings.sarif` |
| Excel/spreadsheet | `findings.csv` |
| PR comments | `SUMMARY.md` |
| Interactive viewing | `dashboard.html` |
| Email reports | `simple-report.html` |
| Suppression tracking | `SUPPRESSIONS.md` |

---

**Documentation:** [docs/RESULTS_GUIDE.md](RESULTS_GUIDE.md) for complete output format specification.
