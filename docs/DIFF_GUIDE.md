# Machine-Readable Diffs Guide

**Compare two security scans to identify new, resolved, and modified findings, and the ones the second scan did not check.**

The `jmo diff` command enables intelligent comparison of scan results using fingerprint-based matching, supporting PR reviews, CI/CD gates, remediation tracking, and trend analysis.

---

## Table of Contents

- [Key Features](#key-features)
- [Two Comparison Modes](#two-comparison-modes)
  - [Directory Mode (Primary)](#1-directory-mode-primary)
  - [SQLite Mode (Historical)](#2-sqlite-mode-historical)
- [Resolved and Not Checked](#resolved-and-not-checked)
- [CLI Reference](#cli-reference)
- [Output Formats](#output-formats)
  - [JSON (Machine-Readable)](#json-machine-readable)
  - [Markdown (PR Comments)](#markdown-pr-comments)
  - [HTML (Interactive Dashboard)](#html-interactive-dashboard)
  - [SARIF 2.1.0 (Code Scanning)](#sarif-210-code-scanning)
- [Modification Detection](#modification-detection)
- [CI/CD Integration Examples](#cicd-integration-examples)
  - [GitHub Actions (PR Comments)](#github-actions-pr-comments)
  - [GitLab CI (Merge Request Comments)](#gitlab-ci-merge-request-comments)
- [Common Workflows](#common-workflows)
- [Performance](#performance)
- [Troubleshooting](#troubleshooting)
- [Related Documentation](#related-documentation)

---

## Key Features

| Feature | Description |
|---------|-------------|
| **Fingerprint Matching** | O(n) performance with stable finding IDs |
| **Five Classifications** | NEW, RESOLVED, NOT CHECKED, UNCHANGED, MODIFIED |
| **Modification Detection** | Tracks severity upgrades, compliance changes, priority shifts |
| **Four Output Formats** | JSON, Markdown (PR comments), HTML (interactive), SARIF 2.1.0 |
| **Flexible Filtering** | By severity, tool, category, or combination |
| **CI/CD Ready** | GitHub Actions and GitLab CI examples included |

---

## Two Comparison Modes

### 1. Directory Mode (Primary)

Compare findings from two results directories:

```bash
# Basic comparison
jmo diff baseline-results/ current-results/ --format md --output pr-diff.md

# With filtering
jmo diff baseline/ current/ \
  --format json \
  --severity CRITICAL,HIGH \
  --only new \
  --output critical-findings.json
```

**Use Cases:**

- PR reviews: Compare main branch vs feature branch
- Release validation: Compare previous release vs current
- Sprint tracking: Compare sprint start vs sprint end

### 2. SQLite Mode (Historical)

Compare two scan IDs from history database:

```bash
# Compare historical scans
jmo diff \
  --scan abc123-baseline \
  --scan def456-current \
  --format md \
  --output diff.md

# Custom database location
jmo diff \
  --scan scan-id-1 \
  --scan scan-id-2 \
  --history-db /custom/path/history.db \
  --format json
```

**Use Cases:**

- Long-term trend analysis
- Quarterly compliance reporting
- Regression detection across releases

---

## Resolved and Not Checked

A finding of the first scan that has no match in the second is one of two things:

- **Resolved**: every scanner that reported it checked its target again, and none of them reports it any more.
- **Not checked**: a scanner that reported it did not check its target again, so nobody knows whether the finding is still there. It is listed apart with the reason, and it counts neither as resolved nor towards the net change and the trend.

A finding that several scanners reported (`detected_by`) is resolved only when all of them checked. The reason names the ones that did not.

The second scan's own record of its scanners decides. In a results directory that is `.scan_metadata.json`, which a scan writes when it ends, and the `scan-timings.json` in each target's folder. A scanner checked a target when no part of the record that is there says otherwise. Either part alone is enough when the other is missing, and both are asked when both are there: in a directory that is used again, a `scan-timings.json` can be left from an earlier scan. Without `.scan_metadata.json`, a folder of the target's type whose `scan-timings.json` is missing, cannot be read or is of JMo v1.x may be the target's own, so no finding of a target of that type is resolved; a repository needs only its own folder. Both parts count only for a scan that finished ([below](#when-a-scan-did-not-finish)). The history database has one row per target and scanner (`jmo history show <scan-id> --json` prints them all).

**Whether a scanner checked is decided target by target.** A target is known by its type and by the label the scan recorded for it: the name of a repository's results folder, `nginx:1.27`, `terraform:main.tf`, a GitLab project's path, a cluster's `<context>:<namespace>`, or a whole URL. So `http` and `https`, an added `/` at the end, or another query string make another target of a URL.

**Whether two findings are the same one is decided by their ids, and a finding's id holds the name of its target's results folder.** Two URLs on one host have the same folder name, so the scan numbers them in the order they are given: `example.org` and `example.org-2`. In another order a URL gets another folder, and its findings are listed as resolved and as new, although nothing changed and the scanner ran both times. Give the targets in the same order each time.

| What the second scan recorded | The finding is | Reason shown |
|---|---|---|
| The scanner ran | resolved | |
| The scanner was skipped because the target holds none of the files it reads: `no Dockerfiles`, `no shell scripts`, `no GitHub Actions workflows`, `no lockfile`, `no JS/TS, .env, Firebase rules or Supabase migrations` | resolved: deleting the only Dockerfile does resolve its findings | |
| The scanner was skipped for any other reason | not checked | the row's reason, for example `not installed` |
| The scanner failed, also when a part of it worked and kept findings | not checked | the row's reason, for example `timed out` or `unaccepted exit code` |
| The scanner was not asked for on that target (`--tools`, `--skip-tools`) | not checked | `not requested` |
| The finding was read from git history, and the second scan did not read it (a shallow clone, usual in CI) | not checked | `git history not read` |
| The scan gave the target up before its scanners ran, for example because its clone failed | not checked | `target not scanned` |
| The target is not part of the second scan | not checked | `target not in the second scan` |
| The scanner's row is damaged | not checked | `its row in the second scan's record could not be read` |
| The first results directory does not say which target the finding is from | not checked | `the first scan has no record of this target` |
| The second scan was stopped before its end | not checked | `the second scan did not finish` |
| The first scan was stopped before its end | not checked | `the first scan did not finish` |
| There is no record, or it cannot be read | not checked | `the second scan has no record of which scanners ran` |
| The finding names no target (JMo v1.x wrote it) | not checked | `the finding names no target` |

Two skips look like the second row of the table and are not. `no files in a language the rule bundle reads` (opengrep) and `no IaC files` (checkov) can both apply while a file the scanner reported on is still there: opengrep has rules that read any file, and checkov reads files that the skip does not look for when you give it a `--framework` of your own, and may read a CloudFormation template that JMo itself could not open or read.

**When the second scan has no record**, every finding without a match is not checked. That is the case for a results directory of JMo v1.x, for one whose `.scan_metadata.json` as a whole cannot be read, for a scan stored in the history database before v2.0.0, and for a directory that holds only `summaries/`, such as a CI artifact. One damaged row in a `.scan_metadata.json` that can be read does not take the record away. When the row says which target and which scanner it is for, it concerns only those, and the other rows still decide. When it does not say which target it is for, it may be any target's: a target that the metadata does not list then has the reason `its row in the second scan's record could not be read`, and not `target not in the second scan`. Compare two full results directories in the job that made them, as [the examples below](#cicd-integration-examples) do. Do not upload the full directory to get around it: it holds the tools' raw output ([Results Guide](RESULTS_GUIDE.md#the-results-directory-structure)).

**A baseline of `summaries/` alone** is enough for repositories. For images, IaC files, URLs, GitLab projects and clusters it resolves nothing: the label of such a target is in its folder's `scan-timings.json`, which `summaries/` does not hold.

**Comparing two scans from the history database** is stricter, because the database stores neither a finding's target nor every scanner that reported it. A finding is resolved only when its scanner checked every target it had in the first scan, and a merged finding only when every scanner of the first scan did. If the first scan has no rows, the reason is `the first scan has no record of the targets it checked`.

**A results directory that is used again** can keep fixed findings on the not-checked list. A folder of an earlier scan stays in it, and when its `scan-timings.json` names the same target with other scanners, the finding's scanner reads as `not requested` there. Scan into an empty directory when you want to compare.

**Keep both results directories outside the repository you scan.** A scan leaves out only its own results directory, so the second scan also reads the first one's files and can report findings in them.

### When a scan did not finish

A scan that was stopped with Ctrl-C, was killed, or raised an error before its end has checked only a part of its targets, and in a directory that was used before, the record there is still the earlier scan's. So nothing is resolved against such a scan, whether it is the first or the second of the two: every finding without a match is not checked. A scan that ran to its end did finish, also when it exits with 1, for example because one target produced nothing.

`jmo scan` keeps a file `.scan_session.json` in the results directory from before its first target until its end, and `jmo diff` goes by that file. Finish the scan with `jmo scan --resume` and the same arguments, or scan again. If the stopped scan had completed a target, and the place of one of its repositories or IaC files could not be determined when it started, it cannot be resumed; `--no-resume` starts afresh. When `--resume` has a completed target to skip, it refuses other targets, and also the same ones where one would get another results folder, as two URLs on one host do in another order. What makes two targets the same is in [Known limitations](KNOWN_LIMITATIONS.md#a-scan-that-did-not-finish-is-known-by-a-file-it-leaves).

A scan that you store in the history database from such a directory (`jmo history store`) is stored with its findings, but without its targets and without its scanner rows, which are the record of what ran. `jmo history show` then has no "Tool Runs" part for it. It and `jmo history list --json` still name the scan's tools, because those names come from the findings. A comparison gives the reason `the second scan has no record of which scanners ran` or `the first scan has no record of the targets it checked`.

What the record cannot show is in [Known limitations](KNOWN_LIMITATIONS.md#a-scanner-that-ran-may-not-have-read-everything).

---

## CLI Reference

```bash
jmo diff [OPTIONS] [BASELINE] [CURRENT]
```

### Positional Arguments (Directory Mode)

| Argument | Description |
|----------|-------------|
| `BASELINE` | Baseline results directory |
| `CURRENT` | Current results directory |

### SQLite Mode Options

| Option | Description |
|--------|-------------|
| `--scan SCAN_ID` | Scan ID (provide twice: baseline, current) |
| `--history-db PATH` | History database path (default: `.jmo/history.db`) |

### Output Options

| Option | Description |
|--------|-------------|
| `--output PATH` | Output file, used as given: no extension is added. Without it, `json` and `md` go to stdout, `html` to `diff-report.html` and `sarif` to `diff.sarif`; with `--auto`, every format goes to `diff-report.<format>` |
| `--format FORMAT` | `json`, `md`, `html`, `sarif` (one for each run) |

### Filtering Options

| Option | Description |
|--------|-------------|
| `--severity SEV[,SEV...]` | CRITICAL, HIGH, MEDIUM, LOW, INFO |
| `--tool TOOL[,TOOL...]` | Filter by tool names. A finding several tools reported is matched by its lead, the one in `tool.name` |
| `--only CATEGORY` | `new`, `resolved`, `modified`. Each leaves the not-checked findings out |
| `--no-modifications` | Skip modification detection, which compares the findings that are in both scans |

### Other Options

| Option | Description |
|--------|-------------|
| `--auto` | Find the two results directories by name in the current folder: the first of `baseline-results/`, `results-baseline/`, `baseline/` and `main-results/`, and the first of `current-results/`, `results-current/`, `current/` and `results/`, that holds `summaries/findings.json`. Without `--format`, the Git context picks the format |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN` or `ERROR` (default: from config) |
| `--human-logs` | Emit human-friendly colored logs instead of JSON |

---

## Output Formats

### JSON (Machine-Readable)

Schema with metadata wrapper:

```json
{
  "meta": {
    "diff_version": "1.0.0",
    "jmo_version": "1.0.0",
    "timestamp": "2025-11-05T10:30:00Z",
    "baseline": {},
    "current": {}
  },
  "statistics": {
    "total_new": 12,
    "total_resolved": 20,
    "total_unchanged": 120,
    "total_modified": 2,
    "net_change": -8,
    "trend": "improving",
    "new_by_severity": {},
    "resolved_by_severity": {},
    "total_unchecked": 3,
    "unchecked_by_severity": {}
  },
  "new_findings": [],
  "resolved_findings": [],
  "modified_findings": [],
  "unchecked_findings": [
    {
      "id": "abc123...",
      "ruleId": "DL3006",
      "not_checked": [
        {"tool": "hadolint", "state": "failed", "reason": "unaccepted exit code"}
      ]
    }
  ]
}
```

Each entry of `unchecked_findings` is the finding as the first scan reported it, plus `not_checked`: every scanner that did not check, the state of its row (`ran`, `skipped`, `failed`, or `null` when it has none) and the reason. With `--scan` it is the finding as the history database stores it. JMo's own `target`, `schemaVersion` and `raw` are not stored. The keys of the scanner's own output for the finding stand beside the stored ones, so a key of one of these names, if there is one, is the scanner's.

**Use Case:** CI/CD automation, programmatic analysis

---

### Markdown (PR Comments)

Human-readable format with collapsible details:

```markdown
# 🔍 Security Diff Report

**Baseline:** `/work/baseline-results` (`2025-11-05`)
**Current:** `/work/current-results` (`2025-11-05`)

---

## 📊 Summary

| Metric | Count | Change |
|--------|-------|--------|
| **New Findings** | 12 | 🔴 +12 |
| **Resolved Findings** | 20 | ✅ -20 |
| **Not Checked Findings** | 3 | ❔ 3 |
| **Modified Findings** | 2 | ⚠️ 2 |
| **Net Change** | -8 | ✅ Improving |

## ⚠️ New Findings (12)

### 🟡 MEDIUM (12)

<details>
<summary><code>Detected possible formatted SQL query. Use parameterized queries instead.</code></summary>

**Rule:** `python.lang.security.audit.formatted-sql-query.formatted-sql-query`
**File:** `src/database.py:127`
**Tool:** `opengrep v2.1.0`

**Message:**

    Detected possible formatted SQL query. Use parameterized queries instead.

</details>

## ❔ Not Checked Findings (3)

### `hadolint: unaccepted exit code` (3)

- 🟡 MEDIUM `Last USER should not be root` in `Dockerfile:2` (`hadolint`, `DL3002`)
```

**Use Case:** GitHub/GitLab PR comments, team reviews

---

### HTML (Interactive Dashboard)

Self-contained interactive dashboard with:

- Severity filtering
- Search/filter by rule, tool, path
- Side-by-side comparison for modified findings
- Collapsible finding cards
- Dark mode support

**Use Case:** Visual exploration, management reporting

---

### SARIF 2.1.0 (Code Scanning)

GitHub/GitLab Code Scanning integration with `baselineState` annotations:

```json
{
  "runs": [{
    "results": [{
      "level": "error",
      "baselineState": "new",
      "properties": {
        "diff_category": "new",
        "baseline_scan": "/work/baseline-results",
        "current_scan": "/work/current-results",
        "tool": {"name": "opengrep", "version": "2.1.0"}
      }
    }]
  }]
}
```

A finding without a line, such as one in a package, an image or a URL, has no `region`.

| `baselineState` | Finding |
|-----------------|---------|
| `new` | New |
| `absent`, with a suppression | Resolved. A code-scanning service closes the alert |
| `updated` | Modified |
| `unchanged`, `diff_category` `unchecked` | Not checked. The alert stays open, and the message ends with `(NOT CHECKED in current scan: <scanner>: <reason>)` |

Findings that are in both scans and did not change are not written.

**Use Case:** GitHub Security tab, or GitLab's `artifacts:reports:sarif` (GitLab 19.2 or newer on the Ultimate tier)

---

## Modification Detection

**Enabled by default** - detects 5 types of changes:

| Change Type | Description |
|-------------|-------------|
| **Severity Changes** | MEDIUM -> HIGH (upgrade/downgrade) |
| **Priority Changes** | CVSS score × 10, or a fixed value for each severity when there is no CVSS score; a change of more than 5 is listed |
| **Compliance Changes** | New framework mappings added |
| **CWE Changes** | CWE classification updates |
| **Message Changes** | Finding description updates |

**Example:**

```json
{
  "fingerprint": "abc123...",
  "changes": {
    "severity": ["MEDIUM", "HIGH"],
    "priority": [50, 70],
    "compliance_added": [
      "owaspTop10_2021:A01:2021",
      "cweTop25_2024:CWE-276"
    ]
  }
}
```

**Disable for performance:**

```bash
jmo diff baseline/ current/ --no-modifications  # can save time when many findings are in both scans
```

---

## CI/CD Integration Examples

### GitHub Actions (PR Comments)

```yaml
name: Security Diff on PR

on:
  pull_request:
    branches: [main]

permissions:
  contents: read
  pull-requests: write  # Post PR comments

jobs:
  security-diff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0

      - name: Install JMo Security
        run: pip install jmo-security

      # Both results directories are outside the checkout, so neither is scanned

      # Scan baseline (main branch)
      - name: Checkout main
        run: git checkout main

      - name: Scan main branch
        run: jmo scan --results-dir "$RUNNER_TEMP/baseline-results" --repo .

      # Scan current PR
      - name: Checkout PR
        run: git checkout ${{ github.event.pull_request.head.sha }}

      - name: Scan PR branch
        run: jmo scan --results-dir "$RUNNER_TEMP/current-results" --repo .

      # Generate diff
      - name: Generate diff
        run: |
          jmo diff "$RUNNER_TEMP/baseline-results" "$RUNNER_TEMP/current-results" \
            --format md \
            --output pr-diff.md

      # Post PR comment
      - name: Post PR comment
        if: always()
        uses: actions/github-script@v9
        with:
          script: |
            const fs = require('fs');
            const diff = fs.readFileSync('pr-diff.md', 'utf8');

            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: diff
            });
```

Both scans and the comparison are in one job, on the two full results directories. A later `jmo diff` on two downloaded `summaries/` artifacts has no record of which scanners ran, and lists every finding without a match as [not checked](#resolved-and-not-checked).

**Complete example:** [docs/examples/github-actions-diff.yml](examples/github-actions-diff.yml)

---

### GitLab CI (Merge Request Comments)

```yaml
security-diff:
  stage: test
  image: python:3.12-slim
  before_script:
    - apt-get update && apt-get install -y git curl
    - pip install jmo-security
  script:
    # Scan baseline (both results directories are outside the checkout)
    - git checkout $CI_MERGE_REQUEST_TARGET_BRANCH_NAME
    - jmo scan --repo . --results-dir /tmp/baseline/

    # Scan current
    - git checkout $CI_COMMIT_SHA
    - jmo scan --repo . --results-dir /tmp/current/

    # Generate diff
    - jmo diff /tmp/baseline/ /tmp/current/ --format md --output diff.md

    # Post MR comment via GitLab API
    - |
      curl --request POST \
        --header "PRIVATE-TOKEN: $GITLAB_TOKEN" \
        --data-urlencode "body@diff.md" \
        "$CI_API_V4_URL/projects/$CI_PROJECT_ID/merge_requests/$CI_MERGE_REQUEST_IID/notes"
  only:
    - merge_requests
```

**Complete example:** [docs/examples/gitlab-ci-diff.yml](examples/gitlab-ci-diff.yml)

---

## Common Workflows

### 1. PR Review (Show Only New Issues)

```bash
# Compare branches
jmo diff baseline/ current/ --format md --only new --severity HIGH,CRITICAL

# CI gate: Block if new HIGH/CRITICAL
jmo diff baseline/ current/ --format json --output diff.json
NEW_COUNT=$(jq '(.statistics.new_by_severity.CRITICAL // 0) + (.statistics.new_by_severity.HIGH // 0)' diff.json)
[ "$NEW_COUNT" -eq 0 ] || exit 1
```

### 2. Sprint Remediation Tracking

```bash
# Track fixes between sprint start and end
jmo diff \
  --scan sprint-start-abc123 \
  --scan sprint-end-def456 \
  --format json \
  --output sprint-kpis.json

# Extract remediation stats
jq '.statistics.resolved_by_severity' sprint-kpis.json
```

Read `.statistics.total_unchecked` beside it: a finding whose scanner did not run at the end of the sprint is there, and not among the resolved.

### 3. Release Validation

```bash
# Compare previous release vs current
jmo diff \
  --scan v0.9.0-scan-id \
  --scan v1.0.0-scan-id \
  --format html \
  --output release-validation.html

# Generate JSON for the gate
jmo diff \
  --scan v0.9.0-scan-id \
  --scan v1.0.0-scan-id \
  --format json \
  --output release-validation.json

# Fail if regression (more new than resolved)
NET=$(jq '.statistics.net_change' release-validation.json)
[ "$NET" -le 0 ] || exit 1
```

### 4. Compliance Regression Detection

```bash
# Check if PR introduces new OWASP Top 10 findings
jmo diff baseline/ current/ --format json --only new --output diff.json
jq '[.new_findings[] | select(.compliance.owaspTop10_2021 != null)]' diff.json

# Fail if any OWASP findings
COUNT=$(jq '[.new_findings[] | select(.compliance.owaspTop10_2021 != null)] | length' diff.json)
[ "$COUNT" -eq 0 ] || exit 1
```

---

## Performance

**Targets:**

| Metric | Target |
|--------|--------|
| 1,000 findings diff | <500ms |
| 10,000 findings diff | <2s |
| Complexity | O(n) fingerprint set operations |

**Optimization Tips:**

- Use `--no-modifications` when many findings are in both scans: it can save the time of comparing them
- Filter early: `--severity HIGH,CRITICAL` reduces processing
- SQLite mode is slightly faster (indexed queries)

---

## Troubleshooting

### "Baseline directory not found"

- Ensure `baseline-results/` exists and contains `summaries/findings.json`
- Run `jmo scan` to generate baseline first

### "Baseline scan not found" or "Current scan not found"

- List available scans: `jmo history list`
- Check database path: `--history-db .jmo/history.db`

### "No findings in diff output"

- Check filtering: Remove `--severity` or `--only` flags
- Verify scans actually differ: `diff baseline/summaries/findings.json current/summaries/findings.json`

### "Findings are listed as not checked"

- The reason beside them says what the second scan recorded. `jmo tools check` names a scanner that is `not installed`; `jmo history show <scan-id> --json` prints every row.
- `the second scan has no record of which scanners ran`: compare full results directories, not `summaries/` alone, and scans made by v2.0.0 or later. A scan stored from a directory whose scan [did not finish](#when-a-scan-did-not-finish) has no record either, nor has one whose record could not be read in full when it was stored.
- `the second scan did not finish` or `the first scan did not finish`: finish it with `jmo scan --resume`, or scan again. If the scan itself logged `Wrote reports to`, it did finish. Then look whether `.scan_session.json` is in its results directory. If it is, the scan could not remove it: remove it yourself. If it is not, `jmo diff` could not ask for it: check that you may read the directory and, on a network drive, that it can be reached.
- `not requested`, though the scanner ran: the results directory was used before. Scan into an empty one.

### "Modified findings not detected"

- Ensure `--no-modifications` not set
- Modification detection requires same fingerprint with different metadata

### "Diff taking too long"

- Use `--no-modifications`, which can save time when many findings are in both scans
- Filter by severity: `--severity CRITICAL,HIGH`
- Check scan sizes: `wc -l baseline/summaries/findings.json`

---

## Related Documentation

- [Trend Analysis Guide](TRENDS_GUIDE.md) - Statistical trend analysis over time
- [Historical Storage Guide](HISTORY_GUIDE.md) - Database storage for scan results
- [Results Guide](RESULTS_GUIDE.md) - Understanding scan output formats
- [CI/CD Integration](USER_GUIDE.md#cicd-pipeline-integration-strategy) - CI/CD integration help
- [Diff Workflows Examples](examples/diff-workflows.md) - Complete workflow examples
- [User Guide](USER_GUIDE.md) - Complete reference documentation
