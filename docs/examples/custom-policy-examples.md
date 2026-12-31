# Custom Policy Examples

This guide provides **4 real-world custom policy examples** for JMo Security Policy-as-Code integration.

## Table of Contents

1. [SQL Injection Blocker](#1-sql-injection-blocker)
2. [Container Vulnerability Gate](#2-container-vulnerability-gate)
3. [CWE Top 25 Compliance](#3-cwe-top-25-compliance)
4. [Cloud Misconfiguration Blocker](#4-cloud-misconfiguration-blocker)

Each policy takes its verdict and its message from one list, `violations`, so none of the
three can contradict another. A finding's source line and remediation are optional, so
the policies read them with `object.get`: read directly, a missing one drops the finding
from the list. See
[Fields Available to a Policy](../POLICY_AS_CODE.md#fields-available-to-a-policy).

---

## 1. SQL Injection Blocker

**Purpose:** Block all SQL injection vulnerabilities (CWE-89, and CWE-564 for Hibernate),
whatever their severity.

A finding is SQL injection when one of its CWEs is CWE-89 or CWE-564. It is also SQL
injection when its rule id names it, whatever its CWE, because some rules that find SQL
injection carry another CWE. A finding that has no CWE is SQL injection when its message
says so, in the two words "SQL injection" or by naming CWE-89 or CWE-564.

The policy reads a rule id as words, in lower case. A word ends at each character that is
neither a letter nor a decimal digit, so also at a sign such as `½`. Mixed case ends one too:
before a capital that follows a lower-case letter or a decimal digit, and before the last of
several capitals when a lower-case letter follows it. So `TaintedSqlURL` and `TaintedSQLUrl` are
both read as "tainted sql url". `SQL` with a lower-case letter after it is not cut, so `SQLi` and
`SQLite` stay one word.

Some of these words are then joined again:

- "my" or "postgre" and a next word that begins with "sql" are one word. `MySQLi` and `my-sqli`
  are both read as "mysqli", the name of a PHP extension, and `PostgreSQL` as "postgresql". Any
  other name that mixed case cuts stays two words: `MsSql` is read as "ms sql".
- "no" and a next word that begins with "sql" are one word too. That is NoSQL, and a word that
  holds "nosql" does not count as SQL. An id in which "no" is plain English, such as
  `ensure-no-sql-injection`, is read as NoSQL as well. Such an id alone does not name SQL
  injection: the finding's CWE decides, and for a finding with no CWE its message does.

An id names SQL injection when its words have one of these five forms:

- The word `sqli`, as in `audit.sqli.query`.
- A word that ends in `sql`, `sqli` or `sqlite`, then the word `injection` or `injections`, as in
  `mysql-injection`.
- The word `injection`, then a word that ends in `sql`, as in `injection.sql`.
- The word `tainted`, `formatted` or `raw`, then a word that ends in `sql`, with at most one
  word between them, as in `tainted-sql-string`.
- A word that ends in `sql`, then the word `formatted`, as in `sql-formatted-string`.

In the last four, the two parts can also be one word, such as `sqlinjection` or `rawsql`. A word
that begins with `injection`, `tainted`, `formatted` or `raw` and ends in `sql` counts whatever
stands between, such as `rawmysql`.

These forms cover every SQL injection rule of JMo's own rule bundle that does not carry
CWE-89. An id in any other form is not read as SQL injection, so give a rule of your own
CWE-89 or CWE-564 in its metadata, which always decides.

In a message, a name written as one word, such as `sqli` or `sql-injection`, does not count,
because it may be the name of a package. NoSQL does not count either. Words end in a message as
they do in a rule id, and a word that holds "nosql" is left out as a whole, as in "NoSQL
injection" and "nosql2sql injection". One character that ends a word can stand between "no" and
"sql", as in "no-sql injection", but not white space: "no SQL injection" counts, because there
"no" is plain English. "NoSQL and SQL injection" counts too, because its second "SQL" is a word
of its own.

The OWASP category does not decide, because JMo maps cross-site scripting and command
injection to A03:2021 too. Nor does the severity: JMo reports many SQL injection rules as
MEDIUM.

**Use Case:** Web applications, API backends, database integrations.

### Policy (`sql-injection-blocker.rego`)

```rego
package jmo.policy.sql_injection

import future.keywords.if
import future.keywords.in

metadata := {
    "name": "SQL Injection Blocker",
    "version": "1.1.0",
    "description": "Block all SQL injection vulnerabilities (CWE-89, CWE-564)",
    "author": "Security Team",
    "tags": ["sql", "injection", "owasp-a03"],
    "frameworks": ["OWASP Top 10", "CWE Top 25"],
}

default allow := false

allow if {
    count(violations) == 0
}

# CWE-89, and CWE-564: SQL injection through Hibernate
sql_injection_cwes := {"89", "564"}

# The five forms in which the words of a rule id name it
sql_injection_ids := {
    `(^| )sqli( |$)`,
    `sql(i|ite)? ?injections?( |$)`,
    `(^| )injection ?[^ ]*sql( |$)`,
    `(^| )(tainted|formatted|raw)( [^ ]+)? ?[^ ]*sql( |$)`,
    `sql ?formatted( |$)`,
}

# How a message names it: in two words, with any Unicode white space between them. OPA's
# `\s` is ASCII only. Only ASCII letters spell a word, in either case. `(?i:...)` stands
# around letters alone, because it changes what `\pL` takes, and never around an "s",
# because it takes the long s "ſ" for one.
sql_injection_words := `[Ss](?i:ql)[\s\v\x1c-\x1f\x{85}\p{Z}]+(?i:injection)`

# A whole word that holds "nosql", in a message. One character can stand between "no" and
# "sql", but not white space, because "no SQL injection" is plain English. A word is a run of
# letters and decimal digits. `\pN` would take in signs such as "½", which end a word.
nosql_words := concat("|", [
    `(^|[^\pL\p{Nd}])(?i:no)[^\pL\p{Nd}\s\v\x1c-\x1f\x{85}\p{Z}]?[Ss](?i:ql)[\pL\p{Nd}]*`,
    `[\pL\p{Nd}]*(?i:no)[Ss](?i:ql)[\pL\p{Nd}]*`,
])

sql_injection_findings contains finding if {
    finding := input.findings[_]
    count(cwes(finding) & sql_injection_cwes) > 0
}

# JMo merges several tools' reports of one issue into one finding, and keeps the other
# reports in `context.duplicates`. The next two rules read them all.
sql_injection_findings contains finding if {
    finding := input.findings[_]
    others := [other.raw.check_id | some other in finding.context.duplicates]
    some rule in array.concat([finding.ruleId], others)
    some form in sql_injection_ids
    regex.match(form, words(rule))
}

sql_injection_findings contains finding if {
    finding := input.findings[_]
    not has_cwe(finding)
    others := [other.message | some other in finding.context.duplicates]
    some text in array.concat([finding.message], others)
    says_sql_injection(text)
}

says_sql_injection(text) if {
    # NoSQL injection is another flaw. A mark ends a word, so the marks stay until such a
    # word is out. Then they go, because "SQl" holds one. The word leaves a hyphen, which
    # spells nothing. A "no" could: "INJECTIONnosql" is cut before its last capital, and
    # "INJECTIO" with "no" says "injection".
    rest := regex.replace(mark_joints(text), nosql_words, "${1}-")
    regex.match(sql_injection_words, replace(rest, "\u0000", ""))
}

says_sql_injection(text) if count(cwe_numbers(text) & sql_injection_cwes) > 0

# The words of a rule id, in lower case with a space between them. NoSQL is not SQL, so a
# word that holds "nosql" becomes "no".
words(id) := trim_space(regex.replace(joined, `[^ ]*nosql[^ ]*`, "no")) if {
    spaced := lower(regex.replace(mark_joints(id), `[^\pL\p{Nd}]+`, " "))

    # "NoSQL", "MySQLi" and "PostgreSQL" are one word each, also when mixed case cuts them
    joined := regex.replace(spaced, `(^| )(no|my|postgre) sql`, "${1}${2}sql")
}

# The text with a U+0000 wherever mixed case joins two words: "taintedSql", "SQLInjection".
# A U+0000 of the text itself becomes a U+0001, which ends a word as a hyphen does and is
# not taken for a mark.
mark_joints(text) := regex.replace(marked, `(\p{Lu})(\p{Lu}\p{Ll})`, "$1\u0000$2") if {
    unmarked := replace(text, "\u0000", "\u0001")

    # The capitals of "SQLi" and "SQLite" must not cut the name
    whole := regex.replace(unmarked, `SQL(\p{Ll})`, "Sql$1")
    marked := regex.replace(whole, `([\p{Ll}\p{Nd}])(\p{Lu})`, "$1\u0000$2")
}

has_cwe(finding) if count(cwes(finding)) > 0

has_cwe(finding) if count(finding.compliance.cweTop25_2024) > 0

# The numbers of a finding's CWEs. An entry of `risk.cwe` is what the tool wrote: a text, a
# whole number, or a mapping or a list. Every text in it is read, the keys of a mapping too.
cwes(finding) := texts | numbers | mapped if {
    texts := {number |
        walk(finding.risk.cwe, [path, value])
        some text in array.concat(path, [value])
        some number in cwe_numbers(text)
    }
    numbers := {format_int(cwe, 10) |
        some cwe in finding.risk.cwe
        is_number(cwe)
        cwe == floor(cwe)
    }
    mapped := {number |
        some entry in finding.compliance.cweTop25_2024
        some number in cwe_numbers(entry.id)
    }
}

# The numbers of all the CWEs a text names: "CWE-89", "cwe_89", "CWE 089: SQL Injection"
cwe_numbers(text) := {found[1] |
    some reading in cwe_readings
    some found in regex.find_all_string_submatch_n(reading, text, -1)
} if is_string(text)

# Every text is read in both ways, because OPA and the Python that runs JMo can differ on
# which characters are digits
cwe_readings := {
    # Ends at the last ASCII digit: a digit after it that only OPA knows must not hide CWE-89
    `(?i:cwe)[^\p{Nd}A-Za-z]*0*([0-9]+)`,
    # In the digits of any script: a CWE too, but none that JMo knows
    `(?i:cwe)[^\p{Nd}A-Za-z]*0*(\p{Nd}+)`,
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
        "remediation": "Use parameterized queries or prepared statements. Never concatenate user input into SQL strings.",
    }
}

message := msg if {
    count(violations) > 0
    msg := sprintf("🚨 BLOCKED: %d SQL injection vulnerabilities detected", [count(violations)])
} else := "✅ No SQL injection vulnerabilities detected"
```

### Usage

```bash
# Install policy
mkdir -p ~/.jmo/policies
cp sql-injection-blocker.rego ~/.jmo/policies/

# Validate syntax
jmo policy validate sql-injection-blocker

# Use in scans
jmo ci --repo . --policy sql-injection-blocker --fail-on-policy-violation
```

### Example Violation

```python
# Vulnerable code (app.py)
user_id = request.GET.get('user_id')
query = f"SELECT * FROM users WHERE id = {user_id}"  # ❌ SQL Injection
cursor.execute(query)
```

**Remediation:**

```python
# Fixed code
user_id = request.GET.get('user_id')
query = "SELECT * FROM users WHERE id = ?"
cursor.execute(query, (user_id,))  # ✅ Parameterized query
```

---

## 2. Container Vulnerability Gate

**Purpose:** Block HIGH/CRITICAL container vulnerabilities with EPSS ≥ 0.1.

When JMo writes the report, it looks up the EPSS score of every CVE it finds in a finding,
and gives the finding the score of the first one. It reads the CVE fields of the tool's raw
output first, then the rule id, then the message. A CVE that is only among the finding's
aliases is not looked up. A finding that JMo merged from several tools' reports keeps the
highest of their scores.
A vulnerability with no score passes: JMo found no CVE, EPSS does not list it, or the
lookup failed, which the report logs as a warning.

**Use Case:** Kubernetes deployments, Docker images, container registries.

### Policy (`container-vulnerability-gate.rego`)

```rego
package jmo.policy.container_security

import future.keywords.if
import future.keywords.in

metadata := {
    "name": "Container Vulnerability Gate",
    "version": "1.1.0",
    "description": "Block HIGH/CRITICAL container vulnerabilities with high exploitability (EPSS ≥ 0.1)",
    "author": "DevSecOps Team",
    "tags": ["container", "docker", "kubernetes", "epss"],
    "frameworks": ["NIST CSF", "CIS Controls"],
}

default allow := false

allow if {
    count(violations) == 0
}

# Container scanning tools
container_tools := ["trivy", "syft"]

container_vulnerabilities contains finding if {
    finding := input.findings[_]
    finding.severity in ["CRITICAL", "HIGH"]

    # Filter container scanning tools. JMo merges several tools' reports of one
    # issue into one finding, and `detected_by` lists them all.
    some tool in array.concat([finding.tool], object.get(finding, "detected_by", []))
    tool.name in container_tools

    # Leave out what these tools found in a repository
    object.get(finding, ["target", "type"], "image") in ["image", "k8s"]

    # Check EPSS score (exploitability)
    finding.priority.epss >= 0.1
}

violations contains violation if {
    finding := container_vulnerabilities[_]
    violation := {
        "fingerprint": finding.id,
        "severity": finding.severity,
        "tool": finding.tool.name,
        "path": finding.location.path,
        "line": object.get(finding.location, "startLine", 0),
        "message": sprintf("Container vulnerability (EPSS %v): %s", [finding.priority.epss, finding.message]),
        "remediation": "Update base image or patch vulnerable package. Check EPSS score for exploitation likelihood.",
    }
}

message := msg if {
    count(violations) > 0
    msg := sprintf("🚨 BLOCKED: %d high-risk container vulnerabilities (EPSS ≥ 0.1)", [count(violations)])
} else := "✅ No high-risk container vulnerabilities detected"
```

### Usage

```bash
# Install policy
mkdir -p ~/.jmo/policies
cp container-vulnerability-gate.rego ~/.jmo/policies/

# Validate syntax
jmo policy validate container-vulnerability-gate

# Scan container image
jmo scan --image nginx:latest
jmo report results/ --policy container-vulnerability-gate --fail-on-policy-violation
```

### Example Violation

```dockerfile
# Vulnerable Dockerfile
# ❌ CRITICAL: Outdated base image with HIGH/CRITICAL CVEs
FROM ubuntu:18.04
# ❌ Vulnerable package
RUN apt-get update && apt-get install -y openssl
```

**Remediation:**

```dockerfile
# Fixed Dockerfile
# ✅ A supported LTS base image
FROM ubuntu:24.04
# ✅ Latest patched version
RUN apt-get update && apt-get install -y openssl
```

---

## 3. CWE Top 25 Compliance

**Purpose:** Enforce CWE Top 25 2024 compliance: block HIGH/CRITICAL findings that map to it.

**Use Case:** Compliance audits, secure coding standards, vulnerability management.

### Policy (`cwe-top-25.rego`)

```rego
package jmo.policy.cwe_top_25

import future.keywords.if
import future.keywords.in

metadata := {
    "name": "CWE Top 25 Compliance Policy",
    "version": "1.1.0",
    "description": "Block HIGH/CRITICAL CWE Top 25 2024 vulnerabilities",
    "author": "Security Team",
    "tags": ["cwe", "compliance", "vulnerability-management"],
    "frameworks": ["CWE Top 25", "MITRE"],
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
    msg := sprintf("❌ FAILED: %d HIGH/CRITICAL CWE Top 25 2024 violations detected", [count(violations)])
} else := "✅ PASSED: No HIGH/CRITICAL CWE Top 25 2024 violations detected"
```

### Usage

```bash
# Install policy
mkdir -p ~/.jmo/policies
cp cwe-top-25.rego ~/.jmo/policies/

# Validate syntax
jmo policy validate cwe-top-25

# Scan with CWE Top 25 policy
jmo ci --repo . --policy cwe-top-25 --fail-on-policy-violation
```

---

## 4. Cloud Misconfiguration Blocker

**Purpose:** Block HIGH/CRITICAL cloud misconfigurations (AWS, Azure, GCP, K8s, Dockerfiles)
detected by Checkov, Trivy or JMo's OpenGrep rules.

JMo tags Trivy's misconfigurations `misconfig` and Checkov's `iac`. Its OpenGrep rules for
Terraform, Kubernetes, Dockerfiles, AWS JSON files and AWS CDK code have no such tag, so the
policy knows them by the start of their rule id. JMo runs OpenGrep on repositories, not on
the single files scanned below. JMo tags Checkov's secret checks `iac` as well, so a secret
that Checkov finds is blocked here too.

No other OpenGrep rule of JMo's counts: not those for docker-compose and Bicep files, which
report MEDIUM, not those for web server configuration such as nginx, and not those for program
code and scripts, whatever file holds them (Lambda handlers, code that calls Docker, scripts
in CI and workflow definitions such as GitHub Actions and Argo Workflows). The CWE Top 25
example blocks a HIGH command injection (CWE-78) in such code.

**Use Case:** IaC deployments, cloud security, DevSecOps.

### Policy (`cloud-misconfiguration-blocker.rego`)

```rego
package jmo.policy.cloud_misconfiguration

import future.keywords.if
import future.keywords.in

metadata := {
    "name": "Cloud Misconfiguration Blocker",
    "version": "1.1.0",
    "description": "Block HIGH/CRITICAL cloud misconfigurations (AWS, Azure, GCP, K8s, Dockerfiles) detected by Checkov, Trivy or JMo's OpenGrep rules",
    "author": "Cloud Security Team",
    "tags": ["cloud", "aws", "azure", "gcp", "kubernetes", "iac"],
    "frameworks": ["CIS Controls", "NIST CSF", "Cloud Security"],
}

default allow := false

allow if {
    count(violations) == 0
}

# Cloud/IaC scanning tools, and the tags JMo gives their misconfigurations
cloud_tools := ["checkov", "trivy"]
cloud_tags := ["iac", "misconfig"]

# How the ids of JMo's OpenGrep rules for these files begin
cloud_rules := `^(terraform|yaml\.kubernetes|dockerfile|json\.aws|typescript\.aws-cdk)\.`

cloud_misconfigurations contains finding if {
    finding := input.findings[_]
    finding.severity in ["CRITICAL", "HIGH"]
    is_cloud(finding)
}

# JMo merges several tools' reports of one issue into one finding. It then has all their
# tags, `detected_by` lists the tools, and `context.duplicates` keeps the other reports.
is_cloud(finding) if {
    some tool in array.concat([finding.tool], object.get(finding, "detected_by", []))
    tool.name in cloud_tools
    some tag in finding.tags
    tag in cloud_tags
}

is_cloud(finding) if {
    others := [other.raw.check_id | some other in finding.context.duplicates]
    some rule in array.concat([finding.ruleId], others)
    regex.match(cloud_rules, rule)
}

# " (CIS Controls: 4.1, 4.2)", or nothing for a finding with no CIS mapping
cis_controls(finding) := sprintf(" (CIS Controls: %s)", [concat(", ", controls)]) if {
    controls := [entry.control | some entry in finding.compliance.cisControlsV8_1]
    count(controls) > 0
} else := ""

violations contains violation if {
    finding := cloud_misconfigurations[_]
    violation := {
        "fingerprint": finding.id,
        "severity": finding.severity,
        "tool": finding.tool.name,
        "path": finding.location.path,
        "line": object.get(finding.location, "startLine", 0),
        "message": sprintf("Cloud misconfiguration: %s%s", [finding.message, cis_controls(finding)]),
        "remediation": object.get(finding, "remediation", ""),
    }
}

message := msg if {
    count(violations) > 0
    msg := sprintf("🚨 BLOCKED: %d HIGH/CRITICAL cloud misconfigurations detected by Checkov, Trivy or OpenGrep", [count(violations)])
} else := "✅ No HIGH/CRITICAL cloud misconfigurations detected by Checkov, Trivy or OpenGrep"
```

### Usage

```bash
# Install policy
mkdir -p ~/.jmo/policies
cp cloud-misconfiguration-blocker.rego ~/.jmo/policies/

# Validate syntax
jmo policy validate cloud-misconfiguration-blocker

# Scan Terraform
jmo scan --terraform-state main.tf
jmo report results/ --policy cloud-misconfiguration-blocker --fail-on-policy-violation

# Scan Kubernetes manifests
jmo scan --k8s-manifest deployment.yaml
jmo report results/ --policy cloud-misconfiguration-blocker --fail-on-policy-violation
```

### Example Violation

```yaml
# Vulnerable Kubernetes deployment (deployment.yaml)
apiVersion: apps/v1
kind: Deployment
metadata:
  name: myapp
spec:
  selector:
    matchLabels:
      app: myapp
  template:
    metadata:
      labels:
        app: myapp
    spec:
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: true  # ❌ CRITICAL: Privileged container
```

**Remediation:**

```yaml
# Fixed deployment
apiVersion: apps/v1
kind: Deployment
metadata:
  name: myapp
spec:
  selector:
    matchLabels:
      app: myapp
  template:
    metadata:
      labels:
        app: myapp
    spec:
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: false  # ✅ Non-privileged
            runAsNonRoot: true
            readOnlyRootFilesystem: true
```

---

## Testing Custom Policies

### Test Workflow

1. **Create test findings file:**

   ```bash
   jmo scan --repo /path/to/test-repo --tools trufflehog opengrep trivy
   cp results/summaries/findings.json test-findings.json
   ```

2. **Test policy:**

   ```bash
   # Test with jmo policy test command
   jmo policy test my-custom-policy --findings-file test-findings.json
   ```

3. **Validate syntax:**

   ```bash
   # Validate policy syntax
   jmo policy validate my-custom-policy
   ```

4. **Benchmark performance:**

   ```bash
   # In a checkout of the JMo repository. It runs the built-in policy names: a policy of the same
   # name in ~/.jmo/policies/ is timed instead of the built-in one, and one with a new name is not timed
   pytest tests/performance/test_policy_performance.py -v -s
   ```

### Unit Test Example

The test needs OPA, and the policy of [example 1](#1-sql-injection-blocker) saved as
`~/.jmo/policies/sql-injection-blocker.rego`. Create `tests/policies/test_custom_policy.py`:

```python
import json
from pathlib import Path
import pytest
from scripts.core.reporters.policy_reporter import evaluate_policies

def test_sql_injection_blocker():
    """Test SQL injection blocker policy."""
    findings = [
        {
            "schemaVersion": "1.2.0",
            "id": "finding-1",
            "ruleId": "sql-injection",
            "severity": "HIGH",
            "tool": {"name": "opengrep", "version": "1.0.0"},
            "location": {"path": "app.py", "startLine": 10},
            "message": "SQL injection vulnerability detected",
            "compliance": {"owaspTop10_2021": ["A03:2021"]},
        }
    ]

    builtin_dir = Path("policies/builtin")
    user_dir = Path.home() / ".jmo" / "policies"

    results = evaluate_policies(findings, ["sql-injection-blocker"], builtin_dir, user_dir)

    # Should fail (violations detected)
    assert "sql-injection-blocker" in results
    assert not results["sql-injection-blocker"].passed
    assert len(results["sql-injection-blocker"].violations) > 0
```

Run test:

```bash
pytest tests/policies/test_custom_policy.py -v
```

---

## Additional Resources

- [Policy-as-Code Guide](../POLICY_AS_CODE.md)
- [Policy Workflow Examples](policy-workflows.md)
- [Built-in Policies Reference](../../policies/README.md)
- [OPA Documentation](https://www.openpolicyagent.org/docs/latest/)
- [Rego v1 Syntax](https://www.openpolicyagent.org/docs/latest/policy-language/#rego-v1)

---

## Support

- **GitHub Issues:** [jmo-security-repo/issues](https://github.com/jimmy058910/jmo-security-repo/issues)
- **Community Forum:** [GitHub Discussions](https://github.com/jimmy058910/jmo-security-repo/discussions)
