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

The Trend Analysis feature provides powerful tools to understand how your security posture evolves over time. Built on the [Historical Storage](HISTORY_GUIDE.md) foundation, it uses the Mann-Kendall statistical test and other advanced analytics to identify meaningful trends, detect regressions, and measure security improvements.

### Key Features

| Feature | Description |
|---------|-------------|
| **Statistical Trend Detection** | Mann-Kendall test (p < 0.05) for statistically significant trends |
| **Regression Detection** | Identify new CRITICAL/HIGH findings between scans |
| **Security Score** | Quantify security posture (0-100 scale) with letter grades (A-F) |
| **Automated Insights** | AI-powered recommendations based on trend patterns |
| **Multiple Export Formats** | CSV, Prometheus, Grafana, Dashboard JSON |
| **Rich Output Formats** | Terminal tables, JSON, interactive HTML reports |

### What Makes It Unique

Unlike simple diff tools, Trend Analysis uses rigorous statistical methods to distinguish real trends from noise. The Mann-Kendall test ensures trends are statistically significant (p < 0.05), not just random fluctuations.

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

The terminal report shows the number of scans and the period analyzed, the security score with its grade and trend, each severity's latest count, change and trend, the findings resolved and introduced, the number of regressions found, if any, and the severity of up to 10 of them, and the insights; the Mann-Kendall test is printed only with `--validate-statistics`.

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
| `--format FORMAT` | Output format: `terminal` (default), `json` |
| `--history-db PATH` | Database path (default: `.jmo/history.db`) |

#### Examples

```bash
# Compare two specific scans
jmo trends compare abc123 def456

# Compare latest scan with previous
jmo trends compare latest previous
```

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

---

### Prometheus Export

**Use case:** Monitoring, alerting, Grafana dashboards

```bash
jmo trends analyze --export-prometheus metrics.prom
```

**Metrics the file holds:** `jmo_security_findings` (label `severity`), `jmo_security_score`, `jmo_remediation_rate`, `jmo_introduction_rate`, `jmo_net_remediation`, `jmo_scan_count`, and `jmo_rule_findings` (label `rule`) when the analyzed scans have findings.

---

### Grafana Dashboard JSON Export

**Use case:** A Grafana dashboard definition

```bash
jmo trends analyze --export-grafana dashboard.json
```

**What the file holds:** a JSON object with the keys `dashboard` and `overwrite`. The dashboard has five panels, titled "Security Score", "Severity Timeline", "Remediation Rate", "Net Remediation" and "Tool Effectiveness".

---

### Dashboard JSON Export

```bash
jmo trends analyze --export-dashboard dashboard.json
```

**Top-level keys of the file:** `version`, `generated_at`, `security_score`, `score_trend`, `score_grade`, `metadata`, `severity_trends`, `insights`, `regressions`, `improvement_metrics`, `top_rules`.

---

## Wizard Integration

The interactive wizard includes trend analysis prompts after scans:

```text
+====================================================================+
|                   Scan Complete!                                   |
+====================================================================+

Results: ./results/summaries/dashboard.html
Findings: 67 total (2 CRITICAL, 10 HIGH, 20 MEDIUM)

Trend Analysis Available

You have 12 scans in history. Would you like to view trend analysis?

  1) View full trend analysis
  2) Check for regressions
  3) View security score
  4) Skip

Your choice [1-4]: 1

[Launches jmo trends analyze with formatted terminal output]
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
      - uses: actions/checkout@v4

      - name: Restore history database
        uses: actions/cache@v4
        with:
          path: .jmo/history.db
          key: jmo-history-${{ github.ref_name }}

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
        uses: actions/upload-artifact@v4
        with:
          name: security-trends
          path: |
            trends.json
            metrics.prom
            .jmo/history.db
```

### GitLab CI Example

```yaml
security_trends:
  stage: security
  script:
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
  jmo-security:latest \
  scan --repo /scan

# Analyze trends
docker run --rm \
  -v $PWD/.jmo:/scan/.jmo \
  jmo-security:latest \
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
| **Regression Gating** | Fail CI if new CRITICAL/HIGH findings detected |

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

### Issue: "No significant trends detected"

- **Cause:** Not enough scans, or findings are genuinely stable
- **Explanation:** Mann-Kendall test requires sufficient data points (5-7+ scans) and consistent patterns to detect trends
- **Fix:** Continue running scans regularly for 2-4 weeks to establish trend patterns

### Issue: Trends show "stable" when findings clearly changed

- **Cause:** Statistical significance threshold (p < 0.05) not met
- **Explanation:** Changes may be real but not statistically significant due to high variance or small sample size
- **Fix:** Accumulate more scans (10-15+) or reduce variance by scanning with a consistent tool set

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
if p < 0.05 and tau < -0.3: "improving" (significant decrease)
elif p < 0.05 and tau > 0.3: "degrading" (significant increase)
else: "stable" (no significant trend)
```

#### Advantages

- Non-parametric (no distribution assumptions)
- Robust to outliers
- Works with non-linear trends
- Handles missing data gracefully

#### Limitations

- Requires minimum 4-5 data points (we recommend 5-7)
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
