# Trend Analysis Guide

**Analyze security scan trends over time using statistical methods and detect regressions.**

---

## Table of Contents

- [Overview](#overview)
- [Quick Start](#quick-start)
- [CLI Commands](#cli-commands)
  - [jmo trends analyze](#jmo-trends-analyze)
  - [jmo trends show](#jmo-trends-show)
  - [jmo trends regressions](#jmo-trends-regressions)
  - [jmo trends score](#jmo-trends-score)
  - [jmo trends compare](#jmo-trends-compare)
  - [jmo trends insights](#jmo-trends-insights)
  - [jmo trends explain](#jmo-trends-explain)
- [Export Formats](#export-formats)
  - [CSV Export](#csv-export)
  - [Prometheus Export](#prometheus-export)
  - [Grafana Dashboard JSON Export](#grafana-dashboard-json-export)
  - [Dashboard JSON Export](#dashboard-json-export)
- [Wizard Integration](#wizard-integration)
- [CI/CD Integration](#cicd-integration)
  - [GitHub Actions Example](#github-actions-example)
  - [GitLab CI Example](#gitlab-ci-example)
- [Docker Usage](#docker-usage)
- [Best Practices](#best-practices)
- [Troubleshooting](#troubleshooting)
- [Statistical Methods Reference](#statistical-methods-reference)
  - [Mann-Kendall Trend Test](#mann-kendall-trend-test)
- [Future Enhancements](#future-enhancements)
- [Related Documentation](#related-documentation)

---

## Overview

The Trend Analysis feature provides powerful tools to understand how your security posture evolves over time. Built on the [Historical Storage](HISTORY_GUIDE.md) foundation, it compares the stored scans to show trends, detect regressions, and measure security improvements, and it can test a trend with the Mann-Kendall statistical test.

### Key Features

| Feature | Description |
|---------|-------------|
| **Statistical Trend Detection** | Mann-Kendall test (p < 0.05) for statistically significant trends, with `--validate-statistics` |
| **Regression Detection** | Identify a rise in the CRITICAL count, or a rise of 3 or more in the HIGH count, between scans |
| **Security Score** | Quantify security posture (0-100 scale) with letter grades (A-F) |
| **Automated Insights** | Short statements about the trend, regressions and scan frequency, made by fixed rules |
| **Multiple Export Formats** | CSV, Prometheus, Grafana, Dashboard JSON |
| **Rich Output Formats** | Terminal tables, JSON, interactive HTML reports |

### What Makes It Unique

Unlike simple diff tools, Trend Analysis can test a trend: with `--validate-statistics`, `jmo trends analyze` runs the Mann-Kendall test and says whether the CRITICAL and the HIGH counts changed significantly (p < 0.05) over the scans. The trend it reports (improving, stable or degrading) does not use that test: it is a weighted comparison of the first and the last scan.

---

## Quick Start

### Prerequisites

Trend analysis reads the scans stored in the history database; insights and regressions need at least 2. A scan in which at least one tool ran is stored in `.jmo/history.db` under the folder `jmo` runs in, and `jmo trends` reads that file by default, so run both from the same folder:

```bash
# First scan (baseline)
jmo scan --repo ./myapp

# Make changes, then run second scan
jmo scan --repo ./myapp

# Analyze trends
jmo trends analyze
```

### Basic Workflow

```bash
# 1. Run initial baseline scan
jmo scan --repo ./myapp

# 2. Run periodic scans (daily/weekly)
jmo scan --repo ./myapp

# 3. View trend analysis
jmo trends analyze

# 4. Check for regressions
jmo trends regressions

# 5. View security score
jmo trends score
```

---

## CLI Commands

### jmo trends analyze

**Perform comprehensive trend analysis across stored scans.**

```bash
jmo trends analyze [OPTIONS]
```

#### Options

| Option | Description |
|--------|-------------|
| `--days N` | Number of days to analyze |
| `--last N` | Last N scans to analyze |
| `--scan-ids ID [ID ...]` | Specific scan IDs to analyze |
| `--validate-statistics` | Run Mann-Kendall statistical validation |
| `--format FORMAT` | Output format: `terminal` (default) or `json` |
| `--verbose` | Show detailed output (top rules, etc.) |
| `--export-json FILE` | Export analysis to JSON file |
| `--export-html FILE` | Export analysis to HTML file |
| `--export-csv FILE` | Export analysis to CSV file (Excel, Google Sheets) |
| `--export-prometheus FILE` | Export analysis as Prometheus metrics (.prom) |
| `--export-grafana FILE` | Export a Grafana dashboard definition (JSON) |
| `--export-dashboard FILE` | Export trend data to a JSON file |
| `--history-db PATH` | Path to the history database (default: `.jmo/history.db`) |
| `--branch NAME` | Git branch to analyze (default: every branch; a branch filter skips scans whose branch is unknown) |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN` or `ERROR` (default: from config) |
| `--human-logs` | Emit human-friendly colored logs instead of JSON |

#### Examples

```bash
# Basic analysis (last 30 days, all branches)
jmo trends analyze

# Analyze last 10 scans on main branch
jmo trends analyze --branch main --last 10

# Analyze scans from last 30 days
jmo trends analyze --days 30

# Generate HTML report
jmo trends analyze --export-html trend-report.html

# Export to Prometheus metrics
jmo trends analyze --export-prometheus metrics.prom

# Export to Grafana JSON dashboard
jmo trends analyze --export-grafana dashboard.json
```

#### Terminal Output

The terminal report shows the number of scans and the period analyzed, the security score with its grade and trend, each severity's latest count, change and trend, the findings resolved, introduced and not checked, the number of regressions found, if any, and the severity of up to 10 of them, and the insights; the Mann-Kendall test is printed only with `--validate-statistics`.

#### Findings that were not checked

The improvement metrics compare the first scan of the window with the last. A finding that is gone from the last scan counts as resolved only when its scanner checked again there. When the scanner failed, was not installed or was not asked for, the finding is **not checked**, and it **counts as still open**: the net change, the change of each severity, the percentage and the trend are computed as if it were still there. The report says how many there are and why, and names their scanners in an insight. The rule and the reasons are in the [Diff Guide](DIFF_GUIDE.md#resolved-and-not-checked).

In the JSON report, `improvement_metrics` has these keys for them:

| Key | Holds |
|-----|-------|
| `unchecked` | How many findings of the first scan the last did not check |
| `unchecked_by_severity` | The same for each of the five severities |
| `unchecked_reasons` | A list of `tool`, `reason` and `findings`, most findings first |

A finding that two scanners did not check is in two entries of `unchecked_reasons`, so the entries can add up to more than `unchecked`.

**When the two scans cannot be compared**, `trend` is `insufficient_data`, every change is 0, and `message` says why. That is so in these cases:

- The window has one scan. (A window without any scan has no `improvement_metrics` at all: `metadata.status` is `no_data`.)
- The first or the last scan has no record of which scanners ran, because JMo v1.x stored it, because it was stored from a scan that did not finish, or because a part of that record could not be read, or a finding of the scan could not be stored, when it was stored. After an upgrade from v1.x, choose a window that begins with the first scan of the new version, for example with `--last N`.
- The comparison could not account for each finding of the two scans. A finding whose id is only the prefix `cluster-` cannot be compared, and one whose own scanner output names other findings under `context.duplicates` is taken for all of them. `message` says how many findings of which scan it was.
- A finding of the first or the last scan has a severity that JMo does not know, which only a change to the database can give it. `message` says how many findings of which scan have one.
- The two scans cannot be read from the database, or what it holds of one of them is damaged: for example two rows for one scanner and target, two findings with one id, or a finding whose stored scanner output is not text.

**`counted` is `false` when `resolved` and `introduced` were not counted.** Both are then 0, the terminal report prints "not counted" for them, and `improvement_metrics` has the key only then. That is so when nothing was compared (the first and the last case above), and whenever the comparison could not account for a finding: the same finding in the other scan would count as resolved or as introduced. When a scan has no record of its scanners, or a severity is one that JMo does not know, and every finding has its place, the two counts are what the comparison found. `unchecked` is told whenever the two scans were compared.

`jmo history diff`, `jmo trends compare` and `jmo diff --scan` compare two scans that you name. When a finding of either has no usable id in the database, or what it holds of one of them is damaged, they print one line that says so and exit with 1. For a row on a finding that SQLite cannot decode it is SQLite's own message, which can have more than one line.

A record of the scanners that someone changed, and that still reads as one, is believed. What makes JMo decline is listed there too ([Known limitations](KNOWN_LIMITATIONS.md#a-record-of-the-scanners-that-was-changed-is-believed-when-it-still-reads-as-one)).

**The trend and the total can go opposite ways.** The trend gives CRITICAL and HIGH findings more weight than the others (`jmo trends explain trend` shows the formula). One CRITICAL fixed and two LOW new is `improving` with a net change of +1, and the first insight then says "IMPROVING by severity" with the change of the total beside it. When the first scan has no findings, the percentage is 0.0 whatever was added, so the insight can read "3 more findings (0.0% increase)".

**Choose a window whose first scan is complete as well as its last.** When a scanner failed in the first scan and ran in the last, the findings that the first scan missed appear as new: they count as introduced, and the trend can read `degrading` although nothing changed. Nothing in the metrics tells such findings from new ones. `jmo history show SCAN_ID` lists what a scan ran.

**Keep the similarity threshold the same across the scans of a window:** `deduplication.similarity_threshold` in `jmo.yml`, and the environment variable `JMO_DEDUP_THRESHOLD`, which overrides it. It sets how alike two findings of different tools must be to match by similarity. Two scans made with different values can store the same findings under different ids, and the comparison can then show resolved and new findings although every scanner ran both times.

**Everything else in the report is a count of what each scan found:** the security score, the severity trends, the regressions and the Mann-Kendall test, and so are `jmo trends show`, `score` and `regressions`. A scan in which a scanner did not run has fewer findings there, and can read as an improvement ([Known limitations](KNOWN_LIMITATIONS.md#a-trend-over-several-scans-counts-what-each-scan-found)).

---

### jmo trends show

**Show scan context window (N scans before/after a specific scan).**

```bash
jmo trends show SCAN_ID [OPTIONS]
```

#### Arguments

| Argument | Description |
|----------|-------------|
| `SCAN_ID` | Full or partial UUID; partial must match one scan (required) |

#### Options

| Option | Description |
|--------|-------------|
| `--context N` | Number of scans before/after to show (default: 5) |
| `--history-db PATH` | Path to the history database (default: `.jmo/history.db`) |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN` or `ERROR` (default: from config) |
| `--human-logs` | Emit human-friendly colored logs instead of JSON |

#### Examples

```bash
# SCAN_ID is a scan id as `jmo history list` shows it, without the trailing dots;
# the list starts with the newest scan

# Show the latest scan and up to 5 scans of its branch before it
# (SCAN_ID is the id of the newest scan; if its branch shows as N/A, the scans are of every branch)
jmo trends show SCAN_ID

# Show context for specific scan
jmo trends show SCAN_ID --context 3

# Show last 10 scans on main branch: SCAN_ID is the id of the newest scan of main
# (the first row of `jmo history list --branch main`), and --context N shows up to
# N scans before and N after that scan, of that scan's own branch
jmo trends show SCAN_ID --context 9
```

---

### jmo trends regressions

**Detect regressions (a rise in the CRITICAL count, or a rise of 3 or more in the HIGH count) between consecutive scans.**

```bash
jmo trends regressions [OPTIONS]
```

#### Options

| Option | Description |
|--------|-------------|
| `--last N` | Last N scans to analyze |
| `--severity LEVEL` | Filter by severity: `CRITICAL` or `HIGH` |
| `--fail-on-any` | Exit with error code 1 if any regressions found (for CI) |
| `--history-db PATH` | Path to the history database (default: `.jmo/history.db`) |
| `--branch NAME` | Git branch to analyze (default: every branch; a branch filter skips scans whose branch is unknown) |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN` or `ERROR` (default: from config) |
| `--human-logs` | Emit human-friendly colored logs instead of JSON |

#### Examples

```bash
# Detect regressions between consecutive scans of the last 30 days
jmo trends regressions

# Show CRITICAL regressions only
jmo trends regressions --severity CRITICAL

# Check regressions on staging branch
jmo trends regressions --branch staging
```

---

### jmo trends score

**Calculate and display security score (0-100) with letter grades.**

```bash
jmo trends score [OPTIONS]
```

#### Options

| Option | Description |
|--------|-------------|
| `--last N` | Last N scans to analyze |
| `--days N` | Number of days to analyze |
| `--history-db PATH` | Path to the history database (default: `.jmo/history.db`) |
| `--branch NAME` | Git branch to analyze (default: every branch; a branch filter skips scans whose branch is unknown) |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN` or `ERROR` (default: from config) |
| `--human-logs` | Emit human-friendly colored logs instead of JSON |

#### Score Calculation

```text
Score = 100 - (critical_count * 10) - (high_count * 3) - (medium_count * 1)
Score = max(0, Score)  # Floor at 0

Grades:
  A: 90-100
  B: 80-89
  C: 70-79
  D: 60-69
  F: <60
```

#### Examples

```bash
# Show current security score
jmo trends score

# Show score history for last 10 scans
jmo trends score --last 10

# Score for specific branch
jmo trends score --branch main
```

---

### jmo trends compare

**Side-by-side comparison of two scans.**

```bash
jmo trends compare SCAN_ID_1 SCAN_ID_2 [OPTIONS]
```

#### Arguments

| Argument | Description |
|----------|-------------|
| `SCAN_ID_1` | First scan ID (full or partial UUID; partial must match one scan) |
| `SCAN_ID_2` | Second scan ID (full or partial UUID; partial must match one scan) |

#### Options

| Option | Description |
|--------|-------------|
| `--verbose` | Show sample findings from the comparison |
| `--history-db PATH` | Database path (default: `.jmo/history.db`) |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN` or `ERROR` (default: from config) |
| `--human-logs` | Emit human-friendly colored logs instead of JSON |

#### Examples

```bash
# Compare two specific scans
jmo trends compare abc123 def456

# Compare the previous scan with the latest: both ids come from `jmo history list`,
# which starts with the newest scan, and SCAN_ID_1 is the older one
jmo trends compare SCAN_ID_1 SCAN_ID_2
```

The change summary counts the findings that are new, resolved, not checked and unchanged. A finding is **not checked** when its scanner did not check again in the second scan, and it is not counted as resolved ([Diff Guide](DIFF_GUIDE.md#resolved-and-not-checked)). The severity table above it shows each scan's own counts, so its Change column counts such a finding as gone; a line under the table says how many there are. With `--verbose`, the command also lists up to 10 each of the new, the resolved and the not-checked findings, the last with their reasons. Each list begins with the most severe finding and says how many are left out.

---

### jmo trends insights

**Generate automated insights and recommendations based on trends.**

```bash
jmo trends insights [OPTIONS]
```

#### Options

| Option | Description |
|--------|-------------|
| `--last N` | Last N scans to analyze |
| `--history-db PATH` | Path to the history database (default: `.jmo/history.db`) |
| `--branch NAME` | Git branch to analyze (default: every branch; a branch filter skips scans whose branch is unknown) |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN` or `ERROR` (default: from config) |
| `--human-logs` | Emit human-friendly colored logs instead of JSON |

#### Examples

```bash
# Generate insights for the scans of the last 30 days
jmo trends insights

# Insights for last 10 scans on main
jmo trends insights --branch main --last 10
```

---

### jmo trends explain

**Explain trend terminology and statistical methods.**

```bash
jmo trends explain [TOPIC]
```

#### Available Topics

| Topic | Description |
|-------|-------------|
| `score` | Security score calculation |
| `mann-kendall` | Mann-Kendall statistical test |
| `regressions` | Regression detection logic |
| `trend` | Trend classification (improving/stable/degrading) |
| `all` | Show all explanations (the default) |

#### Examples

```bash
# Explain Mann-Kendall test
jmo trends explain mann-kendall

# Explain security score formula
jmo trends explain score

# Show all explanations
jmo trends explain all
```

---

## Export Formats

Trend analysis supports 6 export formats: JSON, HTML and the four below.

### CSV Export

**Use case:** Excel, Google Sheets, data analysis

```bash
jmo trends analyze --export-csv trends.csv
```

**The header the file starts with:**

```csv
Timestamp,Scan ID,CRITICAL,HIGH,MEDIUM,LOW,INFO,Total,Security Score,Score Trend,Remediation Rate
```

`Remediation Rate`, in the last row, is the number of resolved findings divided by the number of scans after the first, as `jmo_remediation_rate` is in the Prometheus file. It is empty when the first and the last scan [could not be compared](#findings-that-were-not-checked).

---

### Prometheus Export

**Use case:** Monitoring, alerting, Grafana dashboards

```bash
jmo trends analyze --export-prometheus metrics.prom
```

**Metrics the file holds:** `jmo_security_findings` (label `severity`), `jmo_security_score`, `jmo_remediation_rate`, `jmo_introduction_rate`, `jmo_net_remediation`, `jmo_findings_unchecked`, `jmo_trend_comparable`, `jmo_scan_count`, and `jmo_rule_findings` (label `rule`) when the analyzed scans have findings. `jmo_net_remediation` is the change in the number of findings from the first scan to the last, with those not checked counted as still open: it is below 0 when findings fell. The Grafana panel "Net Remediation" shows it with the opposite sign, so a fall is above 0 there.

`jmo_trend_comparable` is 1 when the first and the last scan were compared, and 0 when they [could not be](#findings-that-were-not-checked). While it is 0, `jmo_remediation_rate`, `jmo_introduction_rate`, `jmo_net_remediation` and `jmo_findings_unchecked` mean nothing: a 0 there does not say that nothing changed or that everything was checked. Alert on them only together with it, for example `jmo_findings_unchecked > 0 and jmo_trend_comparable == 1`, and alert on `jmo_trend_comparable == 0` by itself.

A selection that matches no scan writes no file, and the command exits 0. A file from an earlier run then stays as it was, `jmo_trend_comparable` included. Remove the file before each run, or alert on its age.

---

### Grafana Dashboard JSON Export

**Use case:** A Grafana dashboard definition

```bash
jmo trends analyze --export-grafana dashboard.json
```

**What the file holds:** a JSON object with the keys `dashboard` and `overwrite`. The dashboard has six panels, titled "Security Score", "Severity Timeline", "Remediation Rate", "Net Remediation", "Not Checked" and "Top Rules". "Remediation Rate", "Net Remediation" and "Not Checked" show a number only while `jmo_trend_comparable` is 1, and "cannot compare" otherwise.

---

### Dashboard JSON Export

```bash
jmo trends analyze --export-dashboard dashboard.json
```

**Top-level keys of the file:** `version`, `generated_at`, `security_score`, `score_trend`, `score_grade`, `metadata`, `severity_trends`, `insights`, `regressions`, `improvement_metrics`, `top_rules`. `improvement_metrics` has the `trend`, a `message` when that is `insufficient_data`, and `counted`, which is `false`, when `resolved` and `introduced` [were not counted](#findings-that-were-not-checked).

---

## Wizard Integration

After a scan, when the history holds at least 2 scans, the interactive wizard offers trend analysis. Answering `y` opens a menu:

```text
============================================================
📊 Trend Analysis Available
============================================================

You have 12 scans in history.
Would you like to explore security trends?
  • View overall security trend
  • Identify regressions

Explore trends now? [y/N]: y

============================================================
📊 Trend Analysis Menu
============================================================

  [1] Overall security trend (last 30 days)
  [2] Show regressions (new CRITICAL/HIGH findings)
  [3] Security score history (0-100 scale)
  [4] Compare two specific scans
  [5] Export trend report (HTML/JSON)
  [6] Explain metrics (help)
  [7] Back to main menu
```

---

## CI/CD Integration

### GitHub Actions Example

```yaml
name: Security Scan with Trends

on:
  push:
    branches: [main, staging]
  schedule:
    - cron: '0 2 * * 1'  # Weekly Monday 2 AM

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Install JMo Security
        run: pip install jmo-security

      # A saved cache never changes, so each run saves under a key of its own and
      # starts from the newest earlier cache of the branch
      - name: Restore history database
        uses: actions/cache@v6
        with:
          path: .jmo/history.db
          key: jmo-history-${{ github.repository }}-${{ github.ref_name }}-${{ github.run_id }}
          restore-keys: |
            jmo-history-${{ github.repository }}-${{ github.ref_name }}-

      - name: Run security scan
        run: |
          jmo scan --repo .

      - name: Analyze trends
        run: |
          jmo trends analyze --export-json trends.json
          jmo trends regressions
          jmo trends score

      - name: Export metrics for Grafana
        run: |
          jmo trends analyze --export-prometheus metrics.prom

      - name: Check for critical regressions
        run: |
          # Fail if the newest stored scan has more CRITICAL findings than the stored scan before it
          jmo trends regressions --severity CRITICAL --last 2 --fail-on-any

      - name: Upload artifacts
        uses: actions/upload-artifact@v7
        with:
          name: security-trends
          path: |
            trends.json
            metrics.prom
            .jmo/history.db
```

### GitLab CI Example

```yaml
stages:
  - security

security_trends:
  stage: security
  image: python:3.12
  script:
    - pip install jmo-security
    - jmo scan --repo . --history-db scans.db
    - jmo trends analyze --history-db scans.db --export-html trends.html
    - jmo trends regressions --history-db scans.db
    - jmo trends score --history-db scans.db
    - jmo trends analyze --history-db scans.db --export-grafana dashboard.json
  artifacts:
    paths:
      - scans.db
      - trends.html
      - dashboard.json
    expire_in: 90 days
  cache:
    key: history-$CI_COMMIT_REF_NAME
    paths:
      - scans.db
```

---

## Docker Usage

**Volume mounting for history persistence:**

```bash
# Create persistent history directory
mkdir -p $PWD/.jmo

# Run scan with history
docker run --rm \
  -v $PWD:/scan \
  -v $PWD/.jmo:/scan/.jmo \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan

# Analyze trends
docker run --rm \
  -v $PWD/.jmo:/scan/.jmo \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends analyze --history-db /scan/.jmo/history.db
```

**Docker Compose Example:**

See [docker-compose.trends.yml](examples/docker-compose.trends.yml) for complete example with volume persistence and multi-stage workflows.

---

## Best Practices

| Practice | Recommendation |
|----------|----------------|
| **Regular Scanning** | Run scans at consistent intervals (daily/weekly) for reliable trend detection |
| **Minimum Scans** | Need at least 5-7 scans for statistically meaningful trends |
| **Consistent Tool Sets** | Compare scans run with the same tools (the same `--tools` or `jmo.yml` `tools:` list) |
| **Branch Strategy** | Track trends separately per branch (main, staging, dev) |
| **CI/CD Cache** | Use GitHub Actions cache or GitLab artifacts to persist history database |
| **Export Metrics** | Push Prometheus metrics to monitoring systems for alerting |
| **Regression Gating** | Fail CI on a rise in the CRITICAL count, or a rise of 3 or more in the HIGH count |

---

## Troubleshooting

### Issue: "Need at least 2 scans to generate meaningful insights"

- **Cause:** Only one stored scan among those analyzed (the last 30 days by default)
- **Fix:** Run at least 2 scans, from the folder you run `jmo trends` in, before analyzing trends

```bash
# Solution
jmo scan --repo ./myapp
# ... make changes ...
jmo scan --repo ./myapp
jmo trends analyze
```

### Issue: "[X] Not significant" with `--validate-statistics`

- **Cause:** Not enough scans, or findings are genuinely stable
- **Explanation:** Mann-Kendall test requires sufficient data points (5-7+ scans) and consistent patterns to detect trends
- **Fix:** Continue running scans regularly for 2-4 weeks to establish trend patterns

### Issue: Trends show "stable" when findings clearly changed

- **Cause:** The weighted change between the first and the last scan is between -5 and +5
- **Explanation:** The weighted change is (CRITICAL change × 10) + (HIGH change × 3) + the change of the total; `jmo trends explain trend` shows the formula
- **Fix:** None is needed. Read the change of each severity, or choose another window with `--last` or `--days`

---

## Statistical Methods Reference

### Mann-Kendall Trend Test

**What it detects:** Monotonic trends (consistent increase or decrease) in time series data

**Null Hypothesis (H0):** No trend exists (data is randomly ordered)

**Alternative Hypothesis (H1):** A trend exists (data has consistent increase or decrease)

#### Test Statistic (S)

```text
S = sum of sgn(xj - xi) for all pairs i < j

where sgn(x) = {
   1  if x > 0
   0  if x = 0
  -1  if x < 0
}
```

#### Kendall's Tau

```text
tau = S / (n(n-1)/2)

where n = number of data points
```

#### Variance (for p-value calculation)

```text
Var(S) = n(n-1)(2n+5) / 18
```

#### Z-statistic

```text
Z = {
  (S - 1) / sqrt(Var(S))    if S > 0
   0                        if S = 0
  (S + 1) / sqrt(Var(S))    if S < 0
}
```

**p-value:** Probability from standard normal distribution

#### Decision Rule

- If p < 0.05 (alpha=0.05): Reject H0, trend is significant
- If p >= 0.05: Fail to reject H0, no significant trend

#### Trend Classification

```text
fewer than 3 scans:      "insufficient_data"
p < 0.05 and tau > 0:    "increasing"
p < 0.05 and tau < 0:    "decreasing"
otherwise:               "no_trend"
```

#### Advantages

- Non-parametric (no distribution assumptions)
- Robust to outliers
- Works with non-linear trends
- Handles missing data gracefully

#### Limitations

- Runs from 3 data points, but fewer than 5 can never be significant (we recommend 5-7)
- Assumes independence of observations
- Detects monotonic trends only (not cyclical patterns)

---

## Future Enhancements

| Feature | Description |
|---------|-------------|
| **Threshold Alerting** | Slack/email notifications when trends degrade |
| **Interactive Web Dashboard** | React-based time-series visualizations |
| **AI-Powered Insights** | LLM-based remediation suggestions |
| **Predictive Analytics** | Forecast future finding counts using ARIMA models |
| **Custom Metrics** | Define custom aggregations and KPIs |
| **Automated Baselines** | Auto-detect "good" baseline scans for comparison |
| **Import Historical Data** | Import scans from other security tools |

---

## Related Documentation

- [Historical Storage Guide](HISTORY_GUIDE.md) - Database storage for scan results
- [Machine-Readable Diffs Guide](DIFF_GUIDE.md) - Compare two scans
- [Results Guide](RESULTS_GUIDE.md) - Understanding scan output formats
- [CI/CD Integration](USER_GUIDE.md#cicd-pipeline-integration-strategy) - CI/CD integration help
- [User Guide](USER_GUIDE.md) - Complete reference documentation
