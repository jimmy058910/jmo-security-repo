# JMo Security Policy Marketplace

This directory contains **OPA (Open Policy Agent) policies** for automated security policy enforcement in JMo Security scans.

## Directory Structure

```text
policies/
├── builtin/                    # Official JMo policies (shipped with v1.0.0+)
│   ├── zero-secrets.rego       # Zero-tolerance verified secrets policy
│   ├── owasp-top-10.rego       # OWASP Top 10 2021 compliance
│   ├── pci-dss.rego            # PCI DSS 4.0 compliance
│   ├── production-hardening.rego  # Production deployment best practices
│   └── hipaa-compliance.rego   # HIPAA compliance policy
└── README.md                   # This file
```

**User Policies:** Install custom policies to `~/.jmo/policies/` (auto-discovered during evaluation)

## Built-in Policies Overview

### 1. Zero Secrets (`zero-secrets.rego`)

**Purpose:** Zero-tolerance policy for verified secrets in source code.

**Enforcement:**

- ❌ FAIL: Any verified secret detected by TruffleHog
- ✅ PASS: Zero verified secrets found

**Severity:** HIGH for the finding. The policy's report lists each violation as CRITICAL

**Use Cases:**

- Pre-commit hooks
- CI/CD gates
- Production deployments
- Security audits

**Example Violation:**

```python
# config.py
API_KEY = "sk-1234567890abcdef"  # ❌ Verified secret detected
```

**Remediation:**

1. Rotate credentials immediately
2. Remove from Git history (`git filter-repo`, `BFG Repo-Cleaner`)
3. Use environment variables or secret managers (AWS Secrets Manager, HashiCorp Vault, 1Password)

### 2. OWASP Top 10 (`owasp-top-10.rego`)

**Purpose:** Enforce OWASP Top 10 2021 compliance.

**Enforcement:**

- ❌ FAIL: any finding mapped to an OWASP Top 10 category, whatever its severity
- ✅ PASS: no finding mapped to an OWASP Top 10 category

**Covered Categories:**

- A01:2021 - Broken Access Control
- A02:2021 - Cryptographic Failures
- A03:2021 - Injection (SQL, XSS, Command Injection)
- A04:2021 - Insecure Design
- A05:2021 - Security Misconfiguration
- A06:2021 - Vulnerable and Outdated Components
- A07:2021 - Identification and Authentication Failures
- A08:2021 - Software and Data Integrity Failures
- A09:2021 - Security Logging and Monitoring Failures
- A10:2021 - Server-Side Request Forgery (SSRF)

**Use Cases:**

- Web application security
- PCI DSS Requirement 6.5 compliance
- Security audits
- DevSecOps integration

### 3. PCI DSS 4.0 (`pci-dss.rego`)

**Purpose:** Payment Card Industry Data Security Standard v4.0 compliance.

**Enforcement:**

- ❌ FAIL: a CRITICAL or HIGH finding mapped to one of **five** critical
  requirements — and only those five:

  | Requirement | Subject |
  |---|---|
  | 2.2.4 | System security parameters |
  | 3.5.1 | Cryptographic key protection |
  | 4.2.1 | Strong cryptography for transmission |
  | 6.2.4 | Software security vulnerabilities |
  | 8.3.6 | Password/passphrase strength |

- ⚠️ WARN: a **MEDIUM or LOW** finding mapped to any PCI DSS requirement
- ✅ PASS: no CRITICAL or HIGH finding maps to one of the five

**A HIGH finding mapped to any other requirement produces neither a violation
nor a warning.** The warning rule matches MEDIUM and LOW only, so the gate is
narrower than "any finding mapped to PCI DSS" in both directions.

**Use Cases:**

- E-commerce platforms
- Payment processing systems
- Financial services
- Compliance audits (QSA reviews)

### 4. Production Hardening (`production-hardening.rego`)

**Purpose:** Enforce production deployment best practices.

**Enforcement:**

- ❌ FAIL: any CRITICAL or HIGH finding. The policy does not read EPSS or CISA KEV
- ✅ PASS: no CRITICAL or HIGH finding

**Use Cases:**

- Pre-deployment validation gates
- Release pipelines
- Canary deployments
- Production security baselines

### 5. HIPAA Compliance (`hipaa-compliance.rego`)

**Purpose:** Health Insurance Portability and Accountability Act compliance.

**Enforcement:**

- ❌ FAIL: a CRITICAL or HIGH finding whose `risk.cwe` holds one of ten
  HIPAA-critical CWEs, reported against the 45 CFR 164.312 technical safeguard
  it breaches:

  | Safeguard | CWEs |
  |---|---|
  | 164.312(a)(1) Access Control | CWE-22, CWE-79, CWE-89, CWE-200, CWE-284 |
  | 164.312(a)(2)(i) Unique User ID | CWE-798 |
  | 164.312(a)(2)(iv) Encryption | CWE-326, CWE-327 |
  | 164.312(d) Person/Entity Authentication | CWE-306 |
  | 164.312(e)(1) Transmission Security | CWE-319 |

- ✅ PASS: no CRITICAL or HIGH finding carries any of those CWEs

**This gate reads `risk.cwe` and nothing else.** It does not consult
`compliance.nistCsf2_0`, so a HIGH finding tagged only with a NIST CSF control
passes, and a HIGH finding carrying `CWE-79` fails whether or not it has any
NIST mapping. Violations are counted per breached safeguard, so one finding
matching two mapped CWEs is two violations.

**Use Cases:**

- Healthcare applications (EMR, EHR, patient portals)
- PHI (Protected Health Information) handling systems
- HIPAA audits and assessments
- Business Associate Agreement (BAA) compliance

## Custom Policy Development Guide

### Prerequisites

1. **Install OPA 1.0+** (Rego v1 syntax):

   ```bash
   # Linux/WSL
   jmo tools install opa
   export PATH="$HOME/.jmo/bin:$PATH"

   # macOS (Homebrew)
   brew install opa

   # Verify
   opa version  # Expected: 1.0.0 or newer
   ```

2. **Understand CommonFinding schema** (v1.2.0):

   See [docs/schemas/common_finding.v1.json](../docs/schemas/common_finding.v1.json) for complete schema reference.

   **Key Fields:**

   - `schemaVersion`: "1.2.0"
   - `id`: Fingerprint (stable across scans)
   - `severity`: CRITICAL/HIGH/MEDIUM/LOW/INFO
   - `tool`: {name, version}
   - `location`: {path, startLine, endLine}
   - `message`: Human-readable description
   - `compliance`: {owaspTop10_2021, cweTop25_2024, cisControlsV8_1, nistCsf2_0, pciDss4_0, mitreAttack}

### Policy Structure Template

```rego
# Rename `my_policy`: a letter first, then letters, digits and underscores
package jmo.policy.my_policy

import future.keywords.if
import future.keywords.in

# Policy metadata (required)
metadata := {
    "name": "Policy Display Name",
    "version": "1.0.0",
    "description": "Brief description of what this policy enforces",
    "author": "Your Name or Organization",
    "tags": ["tag1", "tag2"],
    "frameworks": ["OWASP", "NIST CSF", "CIS Controls"],
}

# Default deny (required)
default allow := false

# Allow condition (required)
allow if {
    count(violations) == 0
}

# Violations collection (required)
violations contains violation if {
    finding := input.findings[_]

    # Add your filtering logic here
    finding.severity in ["CRITICAL", "HIGH"]

    # Create violation object. Read an optional field with `object.get`, because a
    # missing one drops the violation and the scan can pass
    violation := {
        "fingerprint": finding.id,
        "severity": finding.severity,
        "tool": finding.tool.name,
        "path": finding.location.path,
        "line": object.get(finding.location, "startLine", 0),
        "message": finding.message,
        "remediation": "Remediation steps here",
    }
}

# Policy message (required)
message := msg if {
    count(violations) > 0
    msg := sprintf("Policy FAILED: %d violations found", [count(violations)])
} else := "Policy PASSED: No violations found"
```

### Example Policies

#### Example 1: Block Container Vulnerabilities

This policy blocks a HIGH or CRITICAL vulnerability that Trivy or Syft reports in an
image or a Kubernetes cluster. A secret, a misconfiguration or a vulnerable package in a
repository is not blocked here.

```rego
package jmo.policy.container_security

import future.keywords.if
import future.keywords.in

metadata := {
    "name": "Container Vulnerability Policy",
    "version": "1.1.0",
    "description": "Block HIGH/CRITICAL container vulnerabilities reported by Trivy or Syft",
    "author": "DevSecOps Team",
    "tags": ["container", "docker", "kubernetes"],
}

default allow := false

allow if {
    count(violations) == 0
}

container_vulnerabilities contains finding if {
    finding := input.findings[_]
    finding.severity in ["CRITICAL", "HIGH"]

    # Filter container scanning tools. JMo merges several tools' reports of one
    # issue into one finding, and `detected_by` lists them all.
    some tool in array.concat([finding.tool], object.get(finding, "detected_by", []))
    tool.name in ["trivy", "syft"]

    # Leave out their secrets and misconfigurations
    "vulnerability" in finding.tags

    # Leave out what these tools found in a repository
    object.get(finding, ["target", "type"], "image") in ["image", "k8s"]
}

violations contains violation if {
    finding := container_vulnerabilities[_]
    violation := {
        "fingerprint": finding.id,
        "severity": finding.severity,
        "tool": finding.tool.name,
        "path": finding.location.path,
        "line": object.get(finding.location, "startLine", 0),
        "message": sprintf("Container vulnerability: %s", [finding.message]),
        "remediation": "Update base image or patch vulnerable package",
    }
}

message := msg if {
    count(violations) > 0
    msg := sprintf("🚨 BLOCKED: %d HIGH/CRITICAL container vulnerabilities reported by Trivy or Syft", [count(violations)])
} else := "✅ No HIGH/CRITICAL container vulnerabilities reported by Trivy or Syft"
```

#### Example 2: Enforce CWE Top 25 Compliance

```rego
package jmo.policy.cwe_top_25

import future.keywords.if
import future.keywords.in

metadata := {
    "name": "CWE Top 25 Policy",
    "version": "1.1.0",
    "description": "Block HIGH/CRITICAL CWE Top 25 2024 vulnerabilities",
    "author": "Security Team",
    "tags": ["cwe", "compliance"],
}

default allow := false

allow if {
    count(violations) == 0
}

cwe_top_25_findings contains finding if {
    finding := input.findings[_]
    finding.severity in ["CRITICAL", "HIGH"]

    # Check if finding has CWE Top 25 mapping
    count(finding.compliance.cweTop25_2024) > 0
}

violations contains violation if {
    finding := cwe_top_25_findings[_]

    # Extract CWE ids. An entry is {"id": "CWE-79", "rank": 1, "category": "Injection"}.
    cwe_list := concat(", ", [entry.id | some entry in finding.compliance.cweTop25_2024])

    violation := {
        "fingerprint": finding.id,
        "severity": finding.severity,
        "tool": finding.tool.name,
        "path": finding.location.path,
        "line": object.get(finding.location, "startLine", 0),
        "message": sprintf("CWE Top 25 violation: %s (Mapped to: %s)", [finding.message, cwe_list]),
        "remediation": object.get(finding, "remediation", ""),
    }
}

message := msg if {
    count(violations) > 0
    msg := sprintf("❌ FAILED: %d HIGH/CRITICAL CWE Top 25 2024 violations", [count(violations)])
} else := "✅ PASSED: No HIGH/CRITICAL CWE Top 25 2024 violations"
```

### Development Workflow

1. **Create policy file:**

   ```bash
   mkdir -p ~/.jmo/policies
   vim ~/.jmo/policies/my-policy.rego
   ```

2. **Validate syntax:**

   ```bash
   opa check ~/.jmo/policies/my-policy.rego
   ```

3. **Test with sample findings:**

   ```bash
   # Create test findings file
   jmo scan --repo /path/to/test-repo
   jmo report results/ --policy my-policy

   # OR use jmo policy test command
   jmo policy test my-policy --findings-file results/summaries/findings.json
   ```

4. **Benchmark performance:**

   ```bash
   # In a checkout of the JMo repository. It runs the built-in policy names: a policy of the same
   # name in ~/.jmo/policies/ is timed instead of the built-in one, and one with a new name is not timed.
   # Budget for one policy and 2 findings: under 500 ms, median of 3 runs
   pytest tests/performance/test_policy_performance.py -v -s
   ```

5. **Integrate into CI/CD:**

   ```bash
   jmo ci --repo . --policy my-policy --fail-on-policy-violation
   ```

## Policy Contribution Guidelines

### Submission Requirements

To contribute a policy to the official JMo policy marketplace:

1. **Policy Quality Standards:**
   - ✅ Use Rego v1 syntax (`import future.keywords.if`, `import future.keywords.in`)
   - ✅ Include complete metadata block
   - ✅ Pass `opa check` validation
   - ✅ Include remediation guidance in violations
   - ✅ Performance: within the budget of `tests/performance/test_policy_performance.py`

2. **Documentation:**
   - ✅ Policy purpose and use cases
   - ✅ Enforcement criteria (FAIL/PASS conditions)
   - ✅ Example violations
   - ✅ Remediation steps
   - ✅ Target frameworks (OWASP, NIST CSF, PCI DSS, etc.)

3. **Testing:**
   - ✅ Unit tests with sample findings
   - ✅ Integration tests with JMo CLI
   - ✅ Performance benchmarks

4. **Real-World Validation:**
   - ✅ Tested on 3+ real codebases
   - ✅ Reviewed for false positives against those codebases
   - ✅ No false negatives on known vulnerable code

### Submission Process

1. Fork [jmo-security-repo](https://github.com/jimmy058910/jmo-security-repo)
2. Add policy to `policies/builtin/`
3. Add tests to `tests/policies/`
4. Update `docs/POLICY_AS_CODE.md` with policy documentation
5. Create pull request with:
   - Policy rationale
   - Test coverage report
   - Performance benchmark results
   - Real-world validation summary

### Review Criteria

Pull requests will be reviewed for:

- **Security correctness:** Does the policy accurately detect violations?
- **Performance:** Does it stay within the budget of `tests/performance/test_policy_performance.py`?
- **Usability:** Is the policy easy to understand and use?
- **Documentation:** Is the policy well-documented?
- **Compatibility:** Does it work with all JMo scan modes (CLI, Docker, Wizard)?

### Community Policies

Policies not yet accepted into `policies/builtin/` can be shared via:

- **GitHub Gist:** Share policy as gist, add to [Community Policy Index](https://github.com/jimmy058910/jmo-security-repo/wiki/Community-Policies)
- **User repositories:** Create `~/.jmo/policies/` directory and install manually

## Performance Best Practices

### Optimization Techniques

1. **Use set comprehensions instead of loops:**

   ```rego
   # ❌ SLOW: Nested loops
   violation := input.findings[i]
   count([x | x := input.findings[j]; x.severity == "HIGH"]) > 0

   # ✅ FAST: Set comprehension
   high_findings := {f | f := input.findings[_]; f.severity == "HIGH"}
   ```

2. **Avoid redundant computations:**

   ```rego
   # ❌ SLOW: Re-compute secret_tools in every iteration
   violations contains violation if {
       finding := input.findings[_]
       finding.tool.name in ["trufflehog", "trivy"]
   }

   # ✅ FAST: Define once at module level
   secret_tools := ["trufflehog", "trivy"]

   violations contains violation if {
       finding := input.findings[_]
       finding.tool.name in secret_tools
   }
   ```

3. **Filter early, compute late:**

   ```rego
   # ❌ SLOW: Compute compliance checks on all findings
   violations contains violation if {
       finding := input.findings[_]
       cwe_entries := concat(", ", [entry.id | some entry in finding.compliance.cweTop25_2024])
       finding.severity in ["CRITICAL", "HIGH"]  # Filter too late
       violation := {"fingerprint": finding.id, "message": cwe_entries}
   }

   # ✅ FAST: Filter first, then compute
   violations contains violation if {
       finding := input.findings[_]
       finding.severity in ["CRITICAL", "HIGH"]  # Filter early
       cwe_entries := concat(", ", [entry.id | some entry in finding.compliance.cweTop25_2024])
       violation := {"fingerprint": finding.id, "message": cwe_entries}
   }
   ```

### Performance Benchmarks

Run benchmarks to validate performance, in a checkout of the JMo repository with OPA installed:

```bash
pytest tests/performance/test_policy_performance.py -v -s
```

It runs the built-in policy names, prints the time of each (the median of 3 runs) and their average, and fails when the slowest takes 500 ms or more. A policy of the same name in `~/.jmo/policies/` is timed instead of the built-in one, and a policy with a new name is not timed.

## Additional Resources

- [OPA Documentation](https://www.openpolicyagent.org/docs/latest/)
- [Rego v1 Migration Guide](https://www.openpolicyagent.org/docs/latest/policy-language/#rego-v1)
- [JMo Policy-as-Code Guide](../docs/POLICY_AS_CODE.md)
- [CommonFinding Schema Reference](../docs/schemas/common_finding.v1.json)
- [Policy Workflow Examples](../docs/examples/policy-workflows.md)
- [Custom Policy Examples](../docs/examples/custom-policy-examples.md)

## Support

- **GitHub Issues:** [jmo-security-repo/issues](https://github.com/jimmy058910/jmo-security-repo/issues)
- **Community Forum:** [GitHub Discussions](https://github.com/jimmy058910/jmo-security-repo/discussions)
- **Policy Contributions:** [Contributing Guide](../CONTRIBUTING.md)
