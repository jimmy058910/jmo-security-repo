# Policy-as-Code

JMo Security includes **Policy-as-Code** integration using [Open Policy Agent (OPA)](https://www.openpolicyagent.org/) for automated security policy enforcement.

## Quick Start (5 Minutes)

### 1. Verify OPA Installation

```bash
opa version
# Expected: Version: 1.0.0 or newer (Rego v1 syntax)
```

If OPA is not installed:

```bash
# Linux/WSL
jmo tools install opa
export PATH="$HOME/.jmo/bin:$PATH"

# macOS (Homebrew)
brew install opa

# Verify
opa version
```

### 2. Run Scan with Policy Evaluation

```bash
# Scan with automatic policy evaluation
jmo scan --repo .
jmo report results/ --policy zero-secrets

# Or use wizard mode
jmo wizard --policy zero-secrets --policy owasp-top-10
```

### 3. View Policy Results

Policy results are written to `results/summaries/`:

- `POLICY_REPORT.md` — Human-readable policy summary
- `policy_results.json` — Machine-readable policy results
- `POLICY_SUMMARY.md` — Executive summary (pass/fail counts)

```bash
# View policy report
cat results/summaries/POLICY_REPORT.md

# Example output (shortened):
# # Policy-as-Code Evaluation Report
#
# Evaluated 2 policies against security findings.
#
# ## Summary
#
# | Policy | Status | Violations | Warnings | Message |
# |--------|--------|-----------|----------|---------|
# | `owasp-top-10` | ❌ FAILED | 3 | 0 | `❌ Found 3 OWASP Top 10 violations` |
# | `zero-secrets` | ✅ PASSED | 0 | 0 | `✅ No verified secrets detected` |
#
# After the table, each policy with violations or warnings has a section that lists them
```

### 4. Enable CI Policy Gating

```bash
# Fail CI if policy violations found
jmo ci --repo . --policy zero-secrets --fail-on-policy-violation

# Exit codes:
#   0 = All policies passed
#   1 = Policy violations found (when --fail-on-policy-violation set). With that
#       flag also when all policies passed, but the report lacks a tool output
#       that JMo could not read
#   2 = Errors occurred, including a requested policy that could not be
#       evaluated (OPA missing, unknown name, a user policy that cannot be
#       read, evaluation error) when --fail-on-policy-violation is set
```

## Built-in Policies

JMo Security includes **5 built-in policies** for common security scenarios:

### 1. Zero Secrets (`zero-secrets`)

**Purpose:** Zero-tolerance policy for verified secrets in source code.

**Criteria:**

- ❌ FAIL: Any verified secret detected by TruffleHog
- ✅ PASS: Zero verified secrets found

Since v2.0.0 TruffleHog does not verify unless `jmo.yml` asks it to, so without
`per_tool.trufflehog.verify: true` nothing is verified and this policy passes. See
[Known limitations](KNOWN_LIMITATIONS.md#trufflehog-does-not-verify-secrets-by-default).

**Use Case:** Pre-commit hooks, CI/CD gate, production deployments

**Example Violation:**

```python
# config.py
API_KEY = "sk-1234567890abcdef"  # ❌ Verified secret
```

**Remediation:**

1. Rotate credentials immediately
2. Remove from version control history (`git filter-repo`, `BFG Repo-Cleaner`)
3. Use environment variables or secret managers (AWS Secrets Manager, HashiCorp Vault)

### 2. OWASP Top 10 (`owasp-top-10`)

**Purpose:** Enforce OWASP Top 10 2021 compliance.

**Criteria:**

- ❌ FAIL: any finding mapped to an OWASP Top 10 category, whatever its severity
- ✅ PASS: no finding mapped to an OWASP Top 10 category

**Covered Categories:**

- A01:2021 - Broken Access Control
- A02:2021 - Cryptographic Failures
- A03:2021 - Injection
- A04:2021 - Insecure Design
- A05:2021 - Security Misconfiguration
- A06:2021 - Vulnerable and Outdated Components
- A07:2021 - Identification and Authentication Failures
- A08:2021 - Software and Data Integrity Failures
- A09:2021 - Security Logging and Monitoring Failures
- A10:2021 - Server-Side Request Forgery (SSRF)

**Use Case:** Web application security, compliance audits, PCI DSS requirement 6.5

### 3. PCI DSS 4.0 (`pci-dss`)

**Purpose:** Payment Card Industry Data Security Standard compliance.

**Criteria:**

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

**Use Case:** E-commerce, payment processing, financial services

### 4. Production Hardening (`production-hardening`)

**Purpose:** Enforce production deployment best practices.

**Criteria:**

- ❌ FAIL: any CRITICAL or HIGH finding. The policy does not read EPSS or CISA KEV
- ✅ PASS: no CRITICAL or HIGH finding

**Use Case:** Pre-deployment validation, release gates, canary deployments

### 5. HIPAA Compliance (`hipaa-compliance`)

**Purpose:** Health Insurance Portability and Accountability Act compliance.

**Criteria:**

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

**Use Case:** Healthcare applications, PHI handling, HIPAA audits

## Custom Policy Authoring

### Rego v1 Syntax Basics

JMo policies use **Rego v1** (OPA 1.0+). Key differences from legacy Rego:

```rego
# Import keywords explicitly
import future.keywords.if
import future.keywords.in

# Use 'if' keyword for rules
allow if {
    count(violations) == 0
}

# Use 'in' for membership tests
finding.severity in ["CRITICAL", "HIGH"]
```

### Fields Available to a Policy

`input.findings[_]` is a CommonFinding v1.2.0 object
(`docs/schemas/common_finding.v1.json`). **Reading a field that is not there
is not an error in Rego -- the expression becomes undefined, the rule
silently does not match, and the policy answers PASS.** Two shipped policies
were inert for exactly this reason before v1.1.0, so the four traps below
are worth reading before writing a rule.

**Always present** (schema `required`):

| Field | Type | Notes |
|---|---|---|
| `id` | string | the dedup fingerprint; policies use it as `fingerprint` |
| `ruleId` | string | the tool's own rule identifier |
| `severity` | string | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO`, upper-case |
| `tool.name`, `tool.version` | string | |
| `location.path` | string | |
| `message` | string | |
| `schemaVersion` | string | |

**Optional -- may be absent entirely.** `Finding.to_dict()` drops `None`
values, so an unset optional field has no key at all. Read these with
`object.get`, or a violation object that mentions one will be undefined and
the finding will vanish from `violations`. When `allow` counts `violations`,
the scan then passes, unless another violation is left. When `allow` counts
another list, it still fails, and nothing says which finding failed it:

```rego
# WRONG -- drops the whole violation when the finding has no remediation
violation := {"rule": finding.ruleId, "remediation": finding.remediation}

# RIGHT
violation := {"rule": finding.ruleId,
             "remediation": object.get(finding, "remediation", "")}
```

`remediation`, `title`, `description`, `references`, `tags`, `cvss`, `risk`,
`compliance`, `context`, `raw`, and `location.startLine` / `location.endLine`
are all optional.

**Four traps:**

1. **`risk.cwe` is an array of strings, in two spellings.** Adapters store
   either the bare id (`["CWE-798"]`) or the id with its description
   appended (`["CWE-79: Improper Neutralization ..."]`). Match on the
   prefix, never with `sprintf("CWE-%d", ...)` -- Go's `%d` on a non-integer
   produces `CWE-%!d(string=...)`, which matches nothing and turns the rule
   into a permanent PASS.

2. **`raw` is the tool's own record, unnormalised.** Field names there are
   the tool's, not JMo's: TruffleHog writes `Verified` with a capital V.
   Prefer the normalised field where one exists -- the same signal is on
   `tags` as `"verified"` / `"unverified"`.

3. **`compliance.*` is added by the report phase, not by adapters.** Its
   sub-objects are `owaspTop10_2021` (array of strings such as `A03:2021`),
   `pciDss4_0` (array of objects with `requirement`, `priority`,
   `description`), `cisControlsV8_1`, `nistCsf2_0`, `mitreAttack` and
   `cweTop25_2024`. A findings file assembled by hand rather than by
   `jmo report` will not have them.

4. **`tool.name` names one reporter of a consensus finding.** When several
   tools report one issue, the report merges them into one finding whose
   `tool` is its lead's (highest severity, then the first tool by name) and
   whose `detected_by` lists every tool, as `{name, version}` objects; each
   other tool's own `raw` is in its `context.duplicates` entry. A rule that
   selects findings by tool must read both, as the builtin `zero-secrets` and
   `production-hardening` do, or a TruffleHog secret that gitleaks also
   reported is not a TruffleHog finding to it:

   ```rego
   reported_by(finding, tools) if finding.tool.name in tools

   reported_by(finding, tools) if {
       some reporter in finding.detected_by
       reporter.name in tools
   }
   ```

> **Check a new rule against a findings file you know contains a violation
> and one you know does not.** A PASS over an input the rule cannot match is
> byte-identical to a PASS over a clean repository.

### Policy Template

```rego
package jmo.policy.custom

import future.keywords.if
import future.keywords.in

metadata := {
    "name": "My Custom Policy",
    "version": "1.0.0",
    "description": "Enforce custom security requirements",
    "author": "Your Name",
    "tags": ["custom", "security"],
    "frameworks": ["NIST CSF"],
}

default allow := false

# Define your allow condition
allow if {
    count(violations) == 0
}

# Collect violations
violations contains violation if {
    finding := input.findings[_]
    finding.severity in ["CRITICAL", "HIGH"]
    # Add custom conditions here

    # Read an optional field with `object.get`, because a missing one drops the
    # violation and the scan can pass
    violation := {
        "fingerprint": finding.id,
        "severity": finding.severity,
        "tool": finding.tool.name,
        "path": finding.location.path,
        "line": object.get(finding.location, "startLine", 0),
        "message": finding.message,
        "remediation": "Custom remediation steps",
    }
}

# Policy message
message := msg if {
    count(violations) > 0
    msg := sprintf("Found %d violations", [count(violations)])
} else := "All checks passed"
```

### Example: Block SQL Injection (CWE-89)

This policy blocks every finding that JMo maps to CWE-89, whatever its severity. A
finding with another CWE or none passes, even when its message or rule id says SQL
injection. The [SQL Injection Blocker](examples/custom-policy-examples.md#1-sql-injection-blocker)
reads those and CWE-564 too.

```rego
package jmo.policy.sql_injection

import future.keywords.if
import future.keywords.in

metadata := {
    "name": "CWE-89 (SQL Injection) Blocker",
    "version": "1.1.0",
    "description": "Block findings that JMo maps to CWE-89 (SQL injection)",
    "author": "Security Team",
    "tags": ["sql", "injection", "owasp-a03"],
}

default allow := false

allow if {
    count(violations) == 0
}

sql_injection_findings contains finding if {
    finding := input.findings[_]

    # `jmo report` writes a finding's CWE Top 25 entries here, each id in one spelling
    some entry in finding.compliance.cweTop25_2024
    entry.id == "CWE-89"
}

violations contains violation if {
    finding := sql_injection_findings[_]
    violation := {
        "fingerprint": finding.id,
        "severity": finding.severity,
        "tool": finding.tool.name,
        "path": finding.location.path,
        "line": object.get(finding.location, "startLine", 0),
        "message": sprintf("SQL Injection: %s", [finding.message]),
        "remediation": "Use parameterized queries or prepared statements",
    }
}

message := msg if {
    count(violations) > 0
    msg := sprintf("🚨 BLOCKED: %d findings mapped to CWE-89 (SQL injection)", [count(violations)])
} else := "✅ No findings mapped to CWE-89 (SQL injection)"
```

### Installing Custom Policies

```bash
# Create user policies directory
mkdir -p ~/.jmo/policies

# Copy your policy
cp my-policy.rego ~/.jmo/policies/

# Validate policy syntax
jmo policy validate my-policy

# Test policy with sample findings
jmo policy test my-policy --findings-file results/summaries/findings.json

# Use in scans
jmo scan --repo .
jmo report results/ --policy my-policy
```

### Overriding a Built-in Policy

A policy in `~/.jmo/policies/` with the name of a built-in one is used instead
of it. `jmo policy install zero-secrets` copies the built-in policy there for
you to edit. `jmo report`, `jmo ci`, `jmo policy` and the wizard all use yours.

With no `~/.jmo`, no `~/.jmo/policies`, or no policy of that name there, the
built-in policy is used. **If JMo cannot read your policy, or cannot tell
whether you have one, it does not use the built-in policy instead.** The policy
you asked for then has no verdict, and the error names the path and the cause:

```text
Policy 'zero-secrets' could not be evaluated: cannot tell whether there is a
user policy of this name: Permission denied: /home/jmo/.jmo/policies
```

| What is there | What happens |
|---|---|
| Your policy cannot be read, is not a regular file, or is a link that does not lead to a file | That policy has no verdict. Other policies are evaluated as usual |
| `policies/` can be listed, but its files cannot be opened (mode `0400`) | A policy whose name is listed has no verdict. For any other, the built-in policy is used |
| `policies/` cannot be listed, but its files can be opened by name (mode `0100`) | JMo looks for each policy by name. Yours is used if it is there, and otherwise the built-in policy |
| `policies/` cannot be listed or searched, or `~/.jmo` cannot be searched | No policy has a verdict |
| `policies` or `~/.jmo` is a file, or a link that does not lead to a directory (an unmounted share, for example). Or your home directory is such a link | No policy has a verdict |

An empty `policies/` means you have no policy of your own. If a share should be
mounted on that folder and is not, the folder is simply empty. JMo cannot tell
the difference, so the built-in policy is used.

| Command | With no verdict |
|---|---|
| `jmo report`, `jmo ci` | With `fail_on_violation: true` or `--fail-on-policy-violation`, exit 2, even if another policy failed (its violations are still reported). Otherwise, an error line and no change to the exit code |
| `jmo policy test`, `validate`, `show` | Exit 2 |
| `jmo policy list` | If `policies/` cannot be listed, an error, then only the built-in policies, and exit 1. With OPA installed, if it can be listed but its files cannot be opened (mode `0400`), a `PermissionError` traceback and exit 1, on Python 3.12 |
| `jmo wizard` | An `ERROR` line for that policy |

**Some commands stop earlier when `~/.jmo` cannot be searched**, because JMo
looks there for more than policies. No gate passes, and no policy has a verdict:

- On Python 3.12 and 3.13, `jmo ci` ends with a `PermissionError` traceback and
  exit 1. So does `jmo report`, when the results hold a tool's output.
- On Python 3.12 and 3.13, `jmo policy list` ends that way too, after its error.
  The wizard shows one error for the whole policy step.
- On Python 3.14, if OPA is installed only in `~/.jmo/bin`, `jmo policy list`
  and the wizard say that OPA is not installed. `jmo policy list` gives its own
  error first, and exits 1.

## CI/CD Integration

### GitHub Actions

```yaml
name: Security Scan with Policy Gating

on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Install JMo Security and OPA
        run: |
          pip install jmo-security
          jmo tools install opa --yes

      - name: Run JMo Security Scan
        run: |
          jmo ci \
            --repo . \
            --policy zero-secrets \
            --policy owasp-top-10 \
            --fail-on-policy-violation

      - name: Upload Policy Results
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: policy-results
          path: |
            results/summaries/POLICY_REPORT.md
            results/summaries/policy_results.json
```

### GitLab CI

```yaml
security-scan:
  image: python:3.12
  before_script:
    - pip install jmo-security
    - jmo tools install opa --yes
  script:
    - |
      jmo ci \
        --repo . \
        --policy zero-secrets \
        --policy production-hardening \
        --fail-on-policy-violation
  artifacts:
    paths:
      - results/summaries/
    expire_in: 30 days
  only:
    - merge_requests
    - main
```

### Jenkins

```groovy
pipeline {
    agent any

    stages {
        stage('Install JMo Security and OPA') {
            steps {
                sh '''
                    pip install jmo-security
                    jmo tools install opa --yes
                '''
            }
        }

        stage('Security Scan') {
            steps {
                sh '''
                    jmo ci \
                      --repo . \
                      --policy zero-secrets \
                      --policy owasp-top-10 \
                      --fail-on-policy-violation
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'results/summaries/*', fingerprint: true
        }
    }
}
```

## Configuration Reference

### jmo.yml Policy Section

```yaml
policy:
  # Enable policy evaluation
  enabled: true

  # Auto-evaluate policies after every report
  auto_evaluate: true

  # Default policies to evaluate (when no --policy flags)
  default_policies:
    - zero-secrets
    - owasp-top-10

  # Fail CI/CD on policy violations (default: false)
  fail_on_violation: false

  opa:
    # Seconds each policy evaluation may take (default: 30)
    timeout: 30
```

`policy.opa.timeout` is how many seconds `jmo scan`, `jmo ci` and `jmo report` let OPA
take over each policy, from 1 to 3600. A policy that takes longer has no verdict, which
exits 2 when the verdict is enforced. Any other value is ignored, and 30 is used.
`jmo policy` keeps 30. No other key under `opa:` is read, and a `binary` or a `version`
there makes `jmo scan`, `jmo ci` and `jmo report` exit 2.

### Environment Variables

Override policy configuration via environment variables:

```bash
# Enable/disable policy evaluation
export JMO_POLICY_ENABLED=true

# Auto-evaluate policies
export JMO_POLICY_AUTO_EVALUATE=true

# Default policies (comma-separated)
export JMO_POLICY_DEFAULT_POLICIES="zero-secrets,owasp-top-10"

# Fail on violations
export JMO_POLICY_FAIL_ON_VIOLATION=true
```

**Priority:** CLI flags > Environment variables > jmo.yml config

### Accepted Values

`jmo.yml` and the environment variables accept the same values. Upper and lower
case are the same, and spaces around a value are ignored.

| Setting | Accepted |
|---|---|
| `enabled`, `auto_evaluate`, `fail_on_violation` | On: `true`, `1`, `yes`, `on`. Off: `false`, `0`, `no`, `off` |
| `default_policies` | One string with commas between the names (`zero-secrets` or `zero-secrets,owasp-top-10`). In `jmo.yml`, also a list of names, where an empty list (`[]`) asks for no policies |

A blank value counts as not set. A blank variable leaves the value from
`jmo.yml` in place, and a blank setting in `jmo.yml` keeps its default.

**Any other value is refused.** So is a `policy:` section that is not made of
`setting: value` lines, and a key in it that is not one of its settings, such as
`fail_on_violations`. `jmo scan`, `jmo ci` and `jmo report` exit 2 before they
start, with an error for each setting they cannot read. For example:

> JMO_POLICY_FAIL_ON_VIOLATION is 'ture', which is neither on nor off. Use true,
> 1, yes or on, or false, 0, no or off

That setting might be the one that turns your gate on, so JMo does not guess.
This applies even if a CLI flag or an environment variable would override the
setting.

**A key written more than once is refused too.** JMo would use only one copy of an
ordinary key, usually the last, so a later line could turn your gate off. This covers:

- a second `policy:` section
- any key repeated inside `policy:`, including under `opa:`
- `<<` written more than once inside `policy:`
- `<<` written more than once elsewhere, when more than one brings in a `policy:`
  section that JMo could use

If JMo refuses a repeated `policy:` or `<<`, don't just delete one. That could drop the
settings your gate needs.

- **More than one `policy:` section**, whether you wrote it twice or `<<` brings in
  more than one: at most one of them is used, and they are not combined. Write one
  `policy:` section at the top level of the file, with every setting you need. It
  replaces any that `<<` brings in.
- **`<<` more than once inside `policy:`**: every `<<` applies, but only one value is
  used where they set the same key. Use one `<<` with a list, such as `[*a, *b]`, and
  set each key they share yourself, next to that `<<`. Don't set them in a new `policy:` section at the top level, because it
  would replace this one.

For any other repeated key, keep the one you want.

The error names the key and gives the first and last line it was found on. If more
than 10 keys are repeated, the first 10 are named and the rest are counted. You can
still set a key yourself to override a merged one. Other repeated keys in `jmo.yml`
are not checked, apart from `fail_on`, which is refused when it is written more than
once at the top level of the file or in a mapping that `<<` merges into it.

## Troubleshooting

### OPA Not Found

**Error:** `OPA not installed. Install via: jmo tools install opa or download from https://www.openpolicyagent.org/docs/latest/#running-opa`

**Solution:**

```bash
# Verify OPA installation
which opa

# Install OPA if missing (see Quick Start)
# OR put the folder that holds opa on PATH
export PATH="/custom/path/to:$PATH"
```

### Your Policy Cannot Be Read

**Error:** `Policy 'zero-secrets' could not be evaluated: ...` (from
`jmo policy`, `could not be used: ...`), followed by one of:

- `the user policy cannot be read: ...`
- `the user policy is not a file: ...`
- `cannot tell whether there is a user policy of this name: ...`

The built-in policy was not used instead: see
[Overriding a Built-in Policy](#overriding-a-built-in-policy). The end of the
message names the path and the cause.

**Solution:**

```bash
# Who owns the folder and the policies in it, and what may be read?
ls -ld ~/.jmo ~/.jmo/policies
ls -l ~/.jmo/policies

# Make them readable again
chmod u+rwx ~/.jmo ~/.jmo/policies
chmod u+r ~/.jmo/policies/*.rego
```

- In a container, the usual cause is a mounted `~/.jmo` that belongs to another
  uid.
- For `(a link to ...)`, put back what the link points to, or delete the link.
- To use the built-in policy, move yours out of `~/.jmo/policies`.

### Policy Syntax Errors

**Error:** `Failed to evaluate policy 'my-policy': Policy evaluation error:`, with no reason after it (see
[Known limitations](KNOWN_LIMITATIONS.md#when-opa-cannot-evaluate-a-policy-jmo-does-not-say-why)).
`jmo policy validate` shows OPA's own message.

**Solution:**

```bash
# Validate policy syntax
jmo policy validate my-policy

# Common issues:
# - Missing 'import future.keywords.if' statement
# - Using legacy Rego syntax (omit 'if' keyword)
# - No 'package' line, or a package name with other characters than letters,
#   digits, '_' and '.'
```

### No Violations Detected (False Negative)

**Issue:** Policy passes but findings exist

**Debug Steps:**

1. **Check policy criteria:**

   ```bash
   # Test policy with sample findings
   jmo policy test zero-secrets --findings-file results/summaries/findings.json
   ```

2. **Verify finding schema:**

   ```bash
   # Ensure findings have required fields
   cat results/summaries/findings.json | jq '.findings[0]'
   # Required: schemaVersion, id, ruleId, severity, tool, location, message
   ```

3. **Check severity filtering:**

   ```rego
   # Policy may only check HIGH/CRITICAL findings
   finding.severity in ["CRITICAL", "HIGH"]
   ```
4. **Check every field the rule dereferences actually exists.** This is the
   most common cause and it is silent: an undefined dereference makes the
   rule not match, so the policy reports PASS with no error and no warning.

   ```bash
   # `jmo policy show zero-secrets` prints the policy's path, which goes after -d
   # Ask OPA what the rule body binds, one expression at a time
   opa eval -d /path/to/zero-secrets.rego -i results/summaries/findings.json --format pretty 'input.findings[0].raw'
   ```

   See [Fields Available to a Policy](#fields-available-to-a-policy) for the
   optional fields and the `risk.cwe` / `raw` traps.

### Performance Issues

**Issue:** Policy evaluation is slower than the benchmark's budget (one policy, median of 3 runs: under 500 ms for
2 findings, under 600 ms for 1,000)

**Solutions:**

1. **Optimize Rego queries:**

   ```rego
   # ❌ SLOW: Nested loops
   violation := input.findings[i]
   count([x | x := input.findings[j]; x.severity == "HIGH"]) > 0

   # ✅ FAST: Set comprehensions
   high_findings := {f | f := input.findings[_]; f.severity == "HIGH"}
   ```

2. **Run performance benchmarks:**

   ```bash
   # In a checkout of the JMo repository. It runs the built-in policy names: a policy of the same
   # name in ~/.jmo/policies/ is timed instead of the built-in one, and one with a new name is not timed
   pytest tests/performance/test_policy_performance.py -v -s
   ```

3. **Check OPA version:**

   ```bash
   # OPA 1.0+ (Rego v1) is 2-3x faster than 0.x
   opa version
   ```

## Performance Characteristics

**Most of the cost is process creation, not policy evaluation.** When at
least one requested policy is found, each call to `evaluate_policies` spawns
one OPA process as a version probe when the engine is constructed, and then
normally one `opa eval` for each such policy, however often it is named. A
policy of your own that cannot be read is left out before the probe; a
built-in file that cannot be read fails after it. With no policy left, no OPA
process is started. So with one policy the floor is whatever your platform
charges for starting a process twice, and it dominates.

Measured on Windows 11, opa 1.18.2, 15 runs per case, machine otherwise idle:

| Case | min | median | p90 | max |
|---|---:|---:|---:|---:|
| Small (2 findings, one policy) | 77 ms | 79 ms | 103 ms | 105 ms |
| Large (1000 findings, one policy) | 98 ms | 115 ms | 131 ms | 136 ms |
| One bare `opa version` spawn | - | 35 ms | - | - |

So ~70 ms of that 79 ms median is two process spawns, and going from 2
findings to 1000 costs only ~36 ms. **Scaling with finding count is cheap;
the per-invocation floor is not.** If you evaluate several policies, expect
roughly half that floor again for each further policy.

Process creation is markedly cheaper on Linux and macOS, so these figures
are an upper bound rather than a universal characteristic. This section
previously reported 20-25 ms per policy and an average of 21.81 ms against a
`<100 ms` target -- numbers that cannot have come from Windows, and that the
benchmark suite could not have contradicted, because it was silently
skipping (it looked for `opa` on `PATH` only, and `jmo tools install opa`
writes to `~/.jmo/bin/`).

Run your own benchmarks, in a checkout of the JMo repository:

```bash
pytest tests/performance/test_policy_performance.py -v -s
```

## Additional Resources

- [OPA Documentation](https://www.openpolicyagent.org/docs/latest/)
- [Rego v1 Migration Guide](https://www.openpolicyagent.org/docs/latest/policy-language/#rego-v1)
- [JMo Security User Guide](USER_GUIDE.md)
- [Policy Workflow Examples](examples/policy-workflows.md)
- [Custom Policy Examples](examples/custom-policy-examples.md)

## Next Steps

1. [Install OPA](#1-verify-opa-installation) and validate version
2. [Run your first policy scan](#2-run-scan-with-policy-evaluation)
3. [Enable CI policy gating](#4-enable-ci-policy-gating)
4. [Write a custom policy](#custom-policy-authoring)
5. [Integrate with your CI/CD pipeline](#cicd-integration)

## Windows Troubleshooting

### OPA not on PATH after installation

On Windows, `choco install opa` or a manual binary install may not refresh the current shell's PATH. Symptoms: `opa version` returns "command not found" even though the binary exists.

```powershell
# Close the current terminal and open a new one, OR
refreshenv                    # chocolatey helper
# OR put the folder that holds opa.exe on PATH in this terminal:
$env:PATH = "C:\Program Files\opa;$env:PATH"
jmo ci --repo . --policy zero-secrets
```

### Rego file encoding issues

If a custom `.rego` policy file fails to parse with "unexpected character" errors on Windows, check that the file uses LF line endings and UTF-8 encoding (not UTF-8-BOM):

```powershell
# Normalize line endings in PowerShell
(Get-Content policies/custom.rego -Raw) -replace "`r`n","`n" | Set-Content -NoNewline -Encoding UTF8 policies/custom.rego
```

A `.gitattributes` line `*.rego text eol=lf` makes git check these files out with LF line endings in the first place.

---

**Last Updated:** August 2026 | **JMo Security v1.1.1**
