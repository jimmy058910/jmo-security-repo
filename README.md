# JMo Security Audit Tool Suite

![JMo Security Audit Tool Suite](https://raw.githubusercontent.com/jimmy058910/jmo-security-repo/main/assets/jmo-logo.png)

[![Docs](https://img.shields.io/badge/docs-docs.jmotools.com-2b6cb0)](https://docs.jmotools.com)
[![Tests](https://github.com/jimmy058910/jmo-security-repo/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jimmy058910/jmo-security-repo/actions/workflows/ci.yml?query=branch%3Amain)
[![codecov](https://codecov.io/gh/jimmy058910/jmo-security-repo/branch/main/graph/badge.svg)](https://app.codecov.io/gh/jimmy058910/jmo-security-repo)
[![PyPI version](https://img.shields.io/pypi/v/jmo-security.svg)](https://pypi.org/project/jmo-security/)
[![Python Versions](https://img.shields.io/pypi/pyversions/jmo-security.svg)](https://pypi.org/project/jmo-security/)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](https://opensource.org/licenses/MIT)
[![Docker Pulls](https://img.shields.io/docker/pulls/jmogaming/jmo-security)](https://hub.docker.com/r/jmogaming/jmo-security)
[![GitHub Stars](https://img.shields.io/github/stars/jimmy058910/jmo-security-repo?style=social)](https://github.com/jimmy058910/jmo-security-repo)

**v1.1.1** | A terminal-first security audit toolkit orchestrating 14 scanners with unified CLI, normalized outputs, and interactive HTML dashboard.

[![Newsletter](https://img.shields.io/badge/Newsletter-Subscribe-667eea)](https://jmotools.com/subscribe.html)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/jmogaming)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub-ea4aaa?logo=github&logoColor=white)](https://github.com/sponsors/jimmy058910)
[![Discussions](https://img.shields.io/badge/GitHub-Discussions-5865f2?logo=github&logoColor=white)](https://github.com/jimmy058910/jmo-security-repo/discussions)

---

## Overview

JMo Security is an automated security audit framework for scanning code repositories, container images, infrastructure-as-code, web applications, GitLab repos, and Kubernetes clusters. It orchestrates multiple industry-standard security tools with unified reporting and cross-tool deduplication.

> **Origin Story:** Built as my capstone project for **Institute of Data x Michigan Tech University's Cybersecurity Bootcamp** (graduated October 2025). Now a production-grade security platform.

---

## Key Features

- **14 Security Scanners** - Secrets, SAST, SBOM, SCA, IaC, DAST, and more
- **6 Target Types** - Repos, images, IaC files, URLs, GitLab, Kubernetes
- **Unified Output** - JSON, SARIF, Markdown, CSV export, dual-mode HTML dashboard
- **Cross-Tool Deduplication** - Findings several tools report for the same issue collapse into one consensus finding
- **SQLite Historical Storage** - Track security posture over time with persistent history
- **Machine-Readable Diffs** - Compare scans, detect regressions
- **Trend Analysis** - Mann-Kendall statistical analysis, security scores
- **Policy-as-Code** - OPA-based security policies
- **AI Remediation** - MCP integration for Copilot/Claude
- **SLSA Attestation** - Supply chain security compliance
- **6 Compliance Frameworks** - OWASP, CWE, NIST, PCI DSS, CIS, MITRE

Framework tags are a reference to help you find related requirements. They are not an official compliance assessment or certification.

---

## Get Started

| Goal | Action |
|------|--------|
| **Scan now (Docker)** | `docker run --rm -v $(pwd):/scan ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan` |
| **Install CLI** | `uv tool install --python 3.12 "jmo-security[yara]"` |
| **Guided setup** | `jmo wizard` |
| **Full guide** | [QUICKSTART.md](QUICKSTART.md) |

### Quick Example

```bash
# Install (or, from Python 3.12 to 3.14: pip install "jmo-security[yara]")
uv tool install --python 3.12 "jmo-security[yara]"

# Scan a repository
jmo scan --repo ./myapp --human-logs

# View results
cat results/summaries/SUMMARY.md
open results/summaries/dashboard.html
```

### Docker (Zero Installation)

```bash
docker pull ghcr.io/jimmy058910/jmo-security:latest
docker run --rm -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results --human-logs
```

> **Registries:** GHCR (primary — `ghcr.io/jimmy058910/jmo-security`), Docker Hub (replicated — `jmogaming/jmo-security`), and ECR Public (replicated — `public.ecr.aws/m2d8u2k1/jmo-security`). See [docs/DOCKER_README.md](docs/DOCKER_README.md) for registry selection guidance.

---

## Security Tools

14 scanners, one list. `jmo scan` considers all of them, and the target's content decides which run:

| Category | Tools |
|----------|-------|
| **Secrets** | TruffleHog, Gitleaks (working tree and git history) |
| **SAST** | Opengrep |
| **SBOM** | Syft |
| **SCA** | Trivy, OSV-Scanner |
| **IaC** | Checkov, Trivy |
| **Kubernetes** | Trivy |
| **DAST** | OWASP ZAP, Nuclei |
| **Dockerfile/Shell** | Hadolint, ShellCheck |
| **GitHub Actions** | zizmor |
| **Malware** | YARA-X |
| **Next.js, Supabase, Firebase** | jmo-native (JMo's own checks) |

Hadolint runs only when Dockerfiles are present, ShellCheck only with shell scripts, zizmor only with GitHub Actions workflows or actions, a Dependabot config or a pre-commit config, OSV-Scanner only with lockfiles, jmo-native only with JS/TS source, `.env` files, Firebase rules or Supabase migrations, and ZAP and Nuclei only on `--url` targets. Narrow the list with `--tools`, `--skip-tools`, or a top-level `tools:` list in `jmo.yml`.

> **Policy engine:** OPA evaluates policy-as-code in the report phase. `jmo tools install` installs it and the Docker image carries it, but it is not a scanner.

**Tool details:** [docs/TOOLS.md](docs/TOOLS.md)

---

## Output Formats

All findings normalized to CommonFinding schema v1.2.0:

| Format | File | Use Case |
|--------|------|----------|
| HTML | `dashboard.html` | Interactive visual dashboard |
| Markdown | `SUMMARY.md` | Human-readable overview |
| JSON | `findings.json` | Automation, scripting |
| SARIF | `findings.sarif` | GitHub/GitLab Code Scanning |
| YAML | `findings.yaml` | Alternative data format |

**Sample outputs:** [SAMPLE_OUTPUTS.md](docs/SAMPLE_OUTPUTS.md)

---

## Multi-Target Scanning

Scan 6 target types in one unified workflow:

```bash
# Repository
jmo scan --repo ./myapp

# Container image
jmo scan --image nginx:latest

# IaC files
jmo scan --terraform-state main.tf

# Live web app
jmo scan --url https://example.com --tools zap

# A GitLab repository
jmo scan --gitlab-repo myorg/myrepo --gitlab-token $TOKEN

# Kubernetes cluster
jmo scan --k8s-context prod --k8s-all-namespaces

# Everything at once
jmo scan --repo . --image myapp:latest --url https://myapp.com
```

**Complete guide:** [docs/USER_GUIDE.md#multi-target-scanning](docs/USER_GUIDE.md#multi-target-scanning)

---

## Key Commands

```bash
# Interactive wizard
jmo wizard

# Scan a directory of repositories
jmo scan --repos-dir ~/repos

# CI mode (scan + gate)
jmo ci --repo . --fail-on HIGH

# Tool management (native installs)
jmo tools check  # Check tool status
jmo tools install  # Install missing tools
jmo tools update --critical-only  # Update critical tools
jmo tools outdated  # Show outdated tools

# Compare scans
jmo diff baseline/ current/ --format md

# View history
jmo history list

# Analyze trends
jmo trends analyze --days 30

# Generate reports
jmo report ./results
```

**Full CLI reference:** [docs/USER_GUIDE.md](docs/USER_GUIDE.md)

---

## CI/CD Integration

### GitHub Actions

```yaml
- name: Security Scan
  run: |
    # The image runs as uid 1000 and the runner as uid 1001:
    # make the folders the container writes, and open them
    mkdir -p results .jmo
    chmod 777 results .jmo
    docker run --rm -v ${{ github.workspace }}:/scan \
      ghcr.io/jimmy058910/jmo-security:latest \
      ci --repo /scan --fail-on HIGH

# The job's permissions need contents: read, actions: read and security-events: write
- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: results/summaries/findings.sarif
```

### GitLab CI

```yaml
security_scan:
  image:
    name: ghcr.io/jimmy058910/jmo-security:latest
    entrypoint: [""]
  script:
    - jmo ci --repo . --fail-on HIGH
  artifacts:
    paths:
      - results/summaries/findings.sarif
    reports:
      sarif: results/summaries/findings.sarif
```

`reports: sarif` needs GitLab 19.2 or newer on the Ultimate tier, and GitLab takes the findings in only when the job succeeds. On other tiers the file is kept as an ordinary artifact (`paths:`).

**More examples:** [docs/examples/](docs/examples/)

---

## Documentation

### Getting Started

| Document | Purpose |
|----------|---------|
| [docs.jmotools.com](https://docs.jmotools.com) | The documentation site: everything under `docs/`, rendered and searchable |
| [QUICKSTART.md](QUICKSTART.md) | 5-minute installation guide |
| [docs/DOCKER_README.md](docs/DOCKER_README.md) | Docker usage guide |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Comprehensive reference |

### Features

| Document | Purpose |
|----------|---------|
| [docs/RESULTS_GUIDE.md](docs/RESULTS_GUIDE.md) | Understanding findings |
| [docs/POLICY_AS_CODE.md](docs/POLICY_AS_CODE.md) | OPA security policies |
| [docs/SCHEDULE_GUIDE.md](docs/SCHEDULE_GUIDE.md) | Automated scheduling |
| [docs/MCP_SETUP.md](docs/MCP_SETUP.md) | AI remediation setup |

### Reference

| Document | Purpose |
|----------|---------|
| [docs/RESULTS_GUIDE.md](docs/RESULTS_GUIDE.md) | Results and output formats |
| [docs/API_REFERENCE.md](docs/API_REFERENCE.md) | Python API docs |
| [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) | Deliberate and environment-bound behaviour |
| [CHANGELOG.md](CHANGELOG.md) | Version history |
| [ROADMAP.md](ROADMAP.md) | Future plans |

### Contributing

| Document | Purpose |
|----------|---------|
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup |
| [TEST.md](TEST.md) | Testing guide |
| [docs/RELEASE.md](docs/RELEASE.md) | Release process |

**Documentation hub:** [docs/index.md](docs/index.md)

---

## Results Structure

```text
results/
├── individual-repos/      # Repository scans
├── individual-images/     # Container scans
├── individual-iac/        # IaC scans
├── individual-web/        # DAST scans
├── individual-gitlab/     # GitLab scans
├── individual-k8s/        # K8s scans
└── summaries/             # Unified reports
    ├── findings.json
    ├── SUMMARY.md
    ├── dashboard.html
    └── findings.sarif
```

---

## Severity Levels

| Level | Meaning | Action |
|-------|---------|--------|
| **CRITICAL** | Critical CVEs, RCE, known malicious packages | Fix immediately |
| **HIGH** | Leaked secrets, SQL injection, XSS | Fix within 1 week |
| **MEDIUM** | Weak crypto, misconfig | Fix within 1 month |
| **LOW** | Info disclosure | Fix when convenient |

---

## Compliance Frameworks

Findings are tagged with the requirements they map to, from 6 frameworks:

- **OWASP Top 10 2021** - Web security categories
- **CWE Top 25 2024** - Common weakness types
- **NIST CSF 2.0** - Risk management
- **PCI DSS 4.0** - Payment security
- **CIS Controls v8.1** - Security best practices
- **MITRE ATT&CK** - Attack techniques

Framework tags are a reference to help you find related requirements. They are not an official compliance assessment or certification.

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Tools not found | `jmo tools check` then `jmo tools install` |
| Tool outdated | `jmo tools update` |
| Permission denied | `chmod +x scripts/**/*.sh` |
| Docker issues | [docs/DOCKER_README.md#troubleshooting](docs/DOCKER_README.md#troubleshooting) |
| CI failures | [CONTRIBUTING.md#ci-troubleshooting](CONTRIBUTING.md#ci-troubleshooting) |

---

## Contributing

Contributions welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and standards.

```bash
git clone https://github.com/jimmy058910/jmo-security-repo.git
cd jmo-security-repo
pip install -e .
make dev-deps
make pre-commit-install
make test
```

---

## Support

If this toolkit saves you time, consider supporting development:

- **Ko-fi:** <https://ko-fi.com/jmogaming>
- **GitHub Sponsors:** <https://github.com/sponsors/jimmy058910>

---

## License

Dual licensed under [MIT](LICENSE-MIT) OR [Apache 2.0](LICENSE-APACHE).

---

## Related Resources

- [TruffleHog](https://github.com/trufflesecurity/trufflehog) - Secrets scanning
- [Gitleaks](https://github.com/gitleaks/gitleaks) - Secrets scanning
- [zizmor](https://github.com/zizmorcore/zizmor) - GitHub Actions auditing
- [OSV-Scanner](https://github.com/google/osv-scanner) - Dependency vulnerabilities from lockfiles
- [Opengrep](https://github.com/opengrep/opengrep) - Multi-language SAST
- [Trivy](https://aquasecurity.github.io/trivy/) - Vulnerability scanning
- [OWASP ZAP](https://www.zaproxy.org/) - DAST scanning

---

**Author:** James Moceri
**Project:** <https://jmotools.com> | [GitHub](https://github.com/jimmy058910/jmo-security-repo)
**Last Updated:** September 2026 (v1.1.1)
