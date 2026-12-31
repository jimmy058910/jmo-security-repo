# JMo Security API Reference

**Programmatic access to trend analysis, MCP server, export functionality, and the history database.**

This document provides comprehensive API documentation for developers who want to integrate JMo Security's programmatic capabilities into custom applications, dashboards, IDE integrations, or automation workflows.

## v1.0 API Stability

All public APIs documented here are stable under semver for the v1.x line. Breaking changes will bump the major version. Additions (new methods, new optional parameters, new module-level helpers) may land in minor releases.

## Table of Contents

1. [TrendAnalyzer API](#trendanalyzer-api)
2. [Trend Exporters API](#trend-exporters-api)
3. [Statistical Functions](#statistical-functions)
4. [MCP Server API](#mcp-server-api)
5. [History DB Query API](#history-db-query-api)
6. [Usage Examples](#usage-examples)

---

## TrendAnalyzer API

**Module:** `scripts.core.trend_analyzer`

**Purpose:** Analyze security scan trends using statistical methods (Mann-Kendall test), detect regressions, calculate security scores, and generate insights.

### Class: `TrendAnalyzer`

Main class for performing comprehensive trend analysis on historical scan data.

#### Constructor

```python
TrendAnalyzer(db_path: Path = Path(".jmo/history.db"))
```

**Parameters:**

- `db_path` (Path): Path to the SQLite history database (default: `.jmo/history.db`)

**Example:**

```python
from pathlib import Path
from scripts.core.trend_analyzer import TrendAnalyzer

# Use default database location
analyzer = TrendAnalyzer()

# Use custom database location
analyzer = TrendAnalyzer(db_path=Path("/path/to/scans.db"))
```

#### Context Manager Support

TrendAnalyzer supports context manager protocol for automatic resource cleanup:

```python
with TrendAnalyzer() as analyzer:
    results = analyzer.analyze_trends()
    # Database connection automatically closed
```

#### Methods

##### `analyze_trends()`

Perform comprehensive trend analysis across stored scans.

```python
def analyze_trends(
    self,
    branch: str | None = None,
    days: int | None = None,
    scan_ids: list[str] | None = None,
    last_n: int | None = None,
    all_time: bool = False,
) -> dict[str, Any]
```

**Parameters:**

- `branch` (str, optional): Restrict to one Git branch. `None` (the default)
  analyses every branch. A branch filter cannot match a scan whose branch could
  not be determined and is stored NULL, so passing one always narrows to less
  than the whole database.
- `days` (int, optional): Analyse the last N days. Must be >= 1. Defaults to 30
  when none of `days`, `scan_ids`, `last_n` and `all_time` is given. Returns every
  scan in the window -- there is no hidden result cap.
- `scan_ids` (list[str], optional): Analyse exactly these scans. A list that is
  not empty takes precedence over `branch`, `days` and `last_n`; an empty list
  falls back to them.
- `last_n` (int, optional): Analyse the last N scans. Must be >= 1.
- `all_time` (bool, optional): Analyse every scan, however old. It can be
  combined with `branch` only.

**Raises:** `ValueError` if `days` or `last_n` is less than 1, or if `all_time`
is combined with `days`, `scan_ids` or `last_n`.

**Returns:** Dictionary containing:

```python
{
    "metadata": {
        "scan_count": 3,
        "date_range": {                       # a mapping, not a pair
            "start": "2026-12-08T21:58:28+00:00",
            "end": "2026-12-22T21:58:28+00:00"
        },
        "branch": None,                       # None when no branch filter applied
        "analysis_timestamp": "2026-12-23T21:58:28+00:00"
    },
    "severity_trends": {
        "by_severity": {                      # UPPERCASE keys, each a list of
            "CRITICAL": [2, 1, 2],            # per-scan counts oldest-first
            "HIGH": [...],
            "MEDIUM": [...],
            "LOW": [...],
            "INFO": [...]
        },
        "total": [...],                       # per-scan totals
        "timestamps": [...]                   # ISO timestamps, same order
    },
    "improvement_metrics": {                  # the first scan against the last
        "trend": "insufficient_data",         # or "improving" | "degrading" | "stable"
        "resolved": 0,
        "introduced": 0,
        "counted": False,                     # only when the two above were not
                                              # counted; both are then 0
        "message": "...",                     # only with "insufficient_data": why
        ...                                   # the changes, and what was not checked
    },
    "top_rules": [                            # at most 10, counted over all these scans
        {"rule_id": "DL3006", "severity": "MEDIUM", "tool": "hadolint", "count": 14},
        ...
    ],
    "security_score": {                       # 0-100
        "current_score": 74,
        "historical_scores": [62, 79, 74],    # one per scan, oldest first
        "grade": "C",                         # "A" | "B" | "C" | "D" | "F"
        "trend": "improving"                  # or "degrading" | "stable" | "insufficient_data"
    },
    "regressions": [                          # a list: rises from one scan to the next
        {
            "scan_id": "ea0fb72a-ed55-445a-bcb6-ac2d654ecf73",
            "timestamp": "2026-12-22T21:58:28+00:00",
            "severity": "CRITICAL",           # or "HIGH", for a rise of 3 or more
            "previous_count": 1,
            "current_count": 2,
            "increase": 1
        }
    ],
    "insights": [                             # plain strings
        ...,
        "⛔ 1 CRITICAL regression(s) detected"
    ],
    "scans": [                                # one per scan, oldest first
        ...,
        {
            "id": "ea0fb72a-ed55-445a-bcb6-ac2d654ecf73",
            "timestamp": "2026-12-22T21:58:28+00:00",
            "total_findings": 10,
            "critical_count": 2,
            "high_count": 1,
            "medium_count": 3,
            "low_count": 4,
            "info_count": 0
        }
    ]
}
```

When no scan matches, nothing is raised. The result then has only `metadata`,
with `"scan_count": 0`, `"status": "no_data"` and a `message`, and an empty
`scans`.

**Also raises:**

- `RuntimeError`: If the analyzer is not used as a context manager (`with`)
- `sqlite3.OperationalError`: If the database has no scan tables

**Example:**

```python
from scripts.core.trend_analyzer import TrendAnalyzer, validate_trend_significance

with TrendAnalyzer() as analyzer:
    # Analyze last 10 scans on main branch
    results = analyzer.analyze_trends(branch="main", last_n=10)

# Check for statistically significant trends
if results["metadata"]["scan_count"] >= 5:
    checked = validate_trend_significance(results["severity_trends"]["by_severity"])
    critical = checked["CRITICAL"]
    if critical["significant"] and critical["trend"] == "decreasing":
        print(f"✓ Critical findings decreasing (τ={critical['tau']:.3f}, p={critical['p_value']:.3f})")
```

---

### Statistical Functions

Module-level functions for Mann-Kendall trend testing and statistical utilities.

#### `mann_kendall_test()`

Perform Mann-Kendall trend test on time series data.

```python
def mann_kendall_test(data: List[float]) -> Tuple[str, float, float]
```

**Parameters:**

- `data` (List[float]): Time series data (chronological order)

**Returns:** Tuple of `(trend, tau, p_value)`:

- `trend` (str): "increasing" | "decreasing" | "no_trend", or
  "insufficient_data" for fewer than 3 points
- `tau` (float): Kendall's Tau coefficient (-1 to +1)
- `p_value` (float): Statistical significance (p < 0.05 = significant)

**Algorithm:**

1. Computes test statistic `S = Σ sgn(xⱼ - xᵢ)` for all pairs i < j
2. Calculates Kendall's Tau: `τ = S / (n(n-1)/2)`
3. Computes variance: `Var(S) = n(n-1)(2n+5) / 18`
4. Calculates Z-statistic and p-value from standard normal distribution
5. Classifies trend based on τ and p-value

**Example:**

```python
from scripts.core.trend_analyzer import mann_kendall_test

# Historical CRITICAL finding counts (newest last)
critical_counts = [6, 5, 4, 4, 3, 2, 2, 1]

trend, tau, p_value = mann_kendall_test(critical_counts)

print(f"Trend: {trend}")               # "decreasing"
print(f"Kendall's Tau: {tau:.3f}")     # -0.929
print(f"p-value: {p_value:.4f}")       # 0.002
print(f"Significant: {p_value < 0.05}") # True
```

#### `validate_trend_significance()`

Validate whether a trend is statistically significant and classify it.

```python
def validate_trend_significance(
    severity_trends: dict[str, list[int]],
) -> dict[str, dict[str, Any]]
```

**Parameters:**

- `severity_trends` (dict): The `by_severity` mapping from
  `analyze_trends()["severity_trends"]` -- severity name to a list of per-scan
  counts. It runs the Mann-Kendall test itself rather than taking a
  pre-computed tau and p-value.

**Returns:** one entry per severity, e.g.

```python
{
    "CRITICAL": {
        "trend": "no_trend",   # "increasing" | "decreasing" | "no_trend", or
                               # "insufficient_data" for fewer than 3 scans
        "tau": -0.03,          # Kendall's Tau (-1 to +1)
        "p_value": 0.2843,
        "significant": False,  # p < 0.05
        "confidence": "low"
    },
    "HIGH": {...}
}
```

**Example:**

```python
from scripts.core.trend_analyzer import validate_trend_significance

# Historical CRITICAL finding counts (newest last)
results = validate_trend_significance({"CRITICAL": [6, 5, 4, 4, 3, 2, 2, 1]})

critical = results["CRITICAL"]
print(critical["trend"])        # "decreasing"
print(critical["tau"])          # -0.929
print(critical["p_value"])      # 0.002
print(critical["significant"])  # True
print(critical["confidence"])   # "high"
```

---

## Trend Exporters API

**Module:** `scripts.core.trend_exporters`

**Purpose:** Export trend analysis results to various formats for integration with external systems.

### Functions

#### `export_to_csv()`

Export trend analysis to CSV format (Excel, Google Sheets).

```python
def export_to_csv(analysis: Dict[str, Any], output_path: Path) -> None
```

**Parameters:**

- `analysis` (Dict): Output from `TrendAnalyzer.analyze_trends()`
- `output_path` (Path): Path to write CSV file

**CSV Format:**

```csv
Timestamp,Scan ID,CRITICAL,HIGH,MEDIUM,LOW,INFO,Total,Security Score,Score Trend,Remediation Rate
2026-08-16T05:38:51+00:00,e65298d2-38c7-4ac7-bbca-7dc3480ce716,2,28,81,6,146,263,0,,
2026-08-18T19:06:17+00:00,ea0fb72a-ed55-445a-bcb6-ac2d654ecf73,2,28,81,6,146,263,0,stable,4.00
```

One row per scan, oldest first. `Score Trend` and `Remediation Rate` describe
the window as a whole and are written on the **last row only**; earlier rows
leave them blank by design.

**Example:**

```python
from pathlib import Path
from scripts.core.trend_analyzer import TrendAnalyzer
from scripts.core.trend_exporters import export_to_csv

with TrendAnalyzer() as analyzer:
    analysis = analyzer.analyze_trends()
    export_to_csv(analysis, Path("trends.csv"))
```

#### `export_to_prometheus()`

Export trend analysis to Prometheus metrics format.

```python
def export_to_prometheus(analysis: Dict[str, Any], output_path: Path) -> None
```

**Parameters:**

- `analysis` (Dict): Output from `TrendAnalyzer.analyze_trends()`
- `output_path` (Path): Path to write Prometheus metrics file (`.prom`)

**Prometheus Metrics:**

```prometheus
# HELP jmo_security_findings Total security findings by severity
# TYPE jmo_security_findings gauge
jmo_security_findings{severity="critical"} 2
jmo_security_findings{severity="high"} 28

# HELP jmo_security_score Security posture score (0-100)
# TYPE jmo_security_score gauge
jmo_security_score 0

# HELP jmo_remediation_rate Findings resolved per step from one scan to the next, from the first scan to the last
# TYPE jmo_remediation_rate gauge
jmo_remediation_rate 4.95
```

Nine metrics are emitted: `jmo_security_findings` (labelled by `severity`),
`jmo_security_score`, `jmo_remediation_rate`, `jmo_introduction_rate`,
`jmo_net_remediation`, `jmo_findings_unchecked` (the findings of the first scan
that the last did not check), `jmo_trend_comparable` (1 when the first and the last
scan were compared, otherwise 0), `jmo_scan_count`, and `jmo_rule_findings` (labelled by
`rule`, the rule ID with each `-` and `.` written as `_`, for at most 10 rules; left out when
the scans have no findings). There are no `branch` or `profile` labels. The rates, the net
remediation and the not-checked count mean nothing while `jmo_trend_comparable` is 0.
Both rates are 0 when `improvement_metrics["counted"]` is false.

**Example:**

```python
from scripts.core.trend_exporters import export_to_prometheus

with TrendAnalyzer() as analyzer:
    analysis = analyzer.analyze_trends()
    export_to_prometheus(analysis, Path("metrics.prom"))
```

**Grafana Integration:**

```promql
# Show CRITICAL findings over time
jmo_security_findings{severity="critical"}

# Alert on regressions
delta(jmo_security_findings{severity="critical"}[1h]) > 0
```

#### `export_to_grafana()`

Export pre-built Grafana dashboard JSON.

```python
def export_to_grafana(analysis: Dict[str, Any], output_path: Path) -> None
```

**Parameters:**

- `analysis` (Dict): Output from `TrendAnalyzer.analyze_trends()`
- `output_path` (Path): Path to write Grafana dashboard JSON

The dashboard has six panels, titled "Security Score", "Severity Timeline", "Remediation Rate", "Net Remediation", "Not Checked" and "Top Rules".

**Import to Grafana:**

1. Navigate to Dashboards → Import
2. Upload generated `dashboard.json`
3. Configure Prometheus data source
4. Dashboard ready to use

**Example:**

```python
from scripts.core.trend_exporters import export_to_grafana

with TrendAnalyzer() as analyzer:
    analysis = analyzer.analyze_trends()
    export_to_grafana(analysis, Path("grafana-dashboard.json"))
```

#### `export_for_dashboard()`

Export trend data for custom React dashboards.

```python
def export_for_dashboard(analysis: Dict[str, Any], output_path: Path) -> None
```

**Parameters:**

- `analysis` (Dict): Output from `TrendAnalyzer.analyze_trends()`
- `output_path` (Path): Path to write dashboard JSON

> **Do not name this file `dashboard-data.json` inside a results directory.** That name is already taken: `html_reporter.py` writes the HTML dashboard's **findings** there in external mode, and the dashboard fetches it expecting `{meta, findings}` or a bare array. This function emits a trend object, so writing it to that path replaces the dashboard's data with a shape it cannot read. The examples here use `trend-dashboard.json`.

**JSON Structure** (a real file, shortened to one insight and two rules):

```json
{
  "version": "1.0.0",
  "generated_at": "2026-12-23T21:58:28.971095+00:00",
  "security_score": 74,
  "score_trend": "improving",
  "score_grade": "C",
  "metadata": {
    "branch": "main",
    "scan_count": 3,
    "date_range": {
      "start": "2026-12-08T21:58:28+00:00",
      "end": "2026-12-22T21:58:28+00:00"
    }
  },
  "severity_trends": {
    "by_severity": {
      "CRITICAL": [2, 1, 2],
      "HIGH": [4, 2, 1],
      "MEDIUM": [6, 5, 3],
      "LOW": [3, 3, 4],
      "INFO": [0, 0, 0]
    },
    "total": [15, 11, 10],
    "timestamps": ["2026-12-08T21:58:28+00:00", "2026-12-15T21:58:28+00:00", "2026-12-22T21:58:28+00:00"]
  },
  "insights": [
    {
      "category": "",
      "severity": "",
      "priority": "",
      "icon": "",
      "message": "\u26d4 1 CRITICAL regression(s) detected",
      "details": "",
      "recommended_action": ""
    }
  ],
  "regressions": [
    {"severity": "CRITICAL", "current_value": 2, "previous_value": 1}
  ],
  "improvement_metrics": {
    "trend": "improving",
    "net_change": -5,
    "resolved": 6,
    "introduced": 1,
    "unchecked": 0,
    "unchecked_reasons": [],
    "percent_change": -33.33,
    "by_severity": {"CRITICAL": 0, "HIGH": -3, "MEDIUM": -3, "LOW": 1, "INFO": 0}
  },
  "top_rules": [
    {"rule_id": "DL3006", "severity": "MEDIUM", "tool": "hadolint", "count": 14},
    {"rule_id": "SC2086", "severity": "LOW", "tool": "shellcheck", "count": 9}
  ]
}
```

`improvement_metrics` also has a `message` when `trend` is `insufficient_data`, and `counted`, which is `false`, when `resolved` and `introduced` [were not counted](TRENDS_GUIDE.md#findings-that-were-not-checked).

**Example:**

```python
from scripts.core.trend_exporters import export_for_dashboard

with TrendAnalyzer() as analyzer:
    analysis = analyzer.analyze_trends()
    export_for_dashboard(analysis, Path("trend-dashboard.json"))
```

---

## MCP Server API

**Module:** `scripts.jmo_mcp.jmo_server`

**Purpose:** Expose JMo Security findings and operations to AI assistants (GitHub Copilot, Claude Code, Cline, etc.) via the [Model Context Protocol](https://modelcontextprotocol.io/).

**Transport:** stdio only. Run the server with:

```bash
pip install "jmo-security[mcp]"
jmo mcp-server              # stdio (the only mode, for IDE integrations)
```

> This said "stdio, HTTP, SSE" and offered `jmo mcp-server --http 8080` as a
> copy-pasteable command. `--http` is not a flag this subcommand defines:
> argparse rejects it with `unrecognized arguments: --http 8080`. `mcp.run()`
> is called with no arguments, which selects stdio, and nothing in the package
> starts an HTTP or SSE listener.

### Tools Exposed

AI clients call these as MCP tools. Each is annotated with `@mcp.tool()` in `scripts/jmo_mcp/jmo_server.py` and documented here with its public contract.

#### `get_security_findings(severity, tool, rule_id, path, limit=100, offset=0)`

Retrieve findings from the most recent scan, with optional filters.

**Parameters:**
- `severity` (list[str], optional): Filter by any of `CRITICAL`, `HIGH`,
  `MEDIUM`, `LOW`, `INFO` — a **list**, e.g. `["HIGH", "CRITICAL"]`
- `tool` (str, optional): Filter by tool name, exact match (e.g., `trivy`,
  `opengrep`)
- `rule_id` (str, optional): Filter by the scanner's `ruleId`, exact match (e.g.,
  `DL3006`). A CWE mapping alone does not match.
- `path` (str, optional): Filter by file path substring
- `limit` (int, optional): Max findings to return (default: **100**, capped at
  1000). Must not be negative.
- `offset` (int, optional): Pagination offset (default: 0). Must not be
  negative.

**Returns:** `{"findings": [...], "total": N, "limit": L, "offset": O}` — a
dict, not a list. `limit` is the limit **applied**, so paginate with
`offset += result["limit"]`.

> This documented four of six parameters, typed `severity` as a string, gave
> `limit` a default of 50 (it is 100), and described the return as a list.

**Example (Claude Code):**

```text
Use jmo-security to show the first 10 HIGH findings from opengrep
```

#### `apply_fix(finding_id, patch, confidence, explanation, dry_run=False)`

Validate and preview an AI-suggested patch. **Applying is not implemented.**

**Parameters:**
- `finding_id` (str, required): Fingerprint of the finding to fix
- `patch` (str, required): Unified diff. Must contain a hunk header
  (`@@ -n,m +n,m @@`) or `ValueError` is raised.
- `confidence` (float, required): 0.0–1.0 inclusive; out of range raises
  `ValueError`
- `explanation` (str, required): Human-readable explanation of the fix
- `dry_run` (bool, default **`False`**): If True, preview without writing

**Returns:** Dict with `success` and either `dry_run` + `dry_run_preview`
(preview) or `error` (write path, always `success: False`).

**Safety:** `dry_run` defaults to `False`, not `True`. Pass it explicitly.
The write path currently changes nothing regardless.

> This entry documented the signature as `(finding_id, patch, dry_run)` with
> `dry_run` defaulting to `True`, and a return of `files_changed` /
> `diff_preview`. `confidence` and `explanation` are required and have no
> defaults, so a call written from the old entry raised `TypeError`; neither
> named return key exists; and the documented default inverted the safety of
> the one that does.

#### `mark_resolved(finding_id, resolution, comment=None, expires_days=90)`

Record a resolution decision by appending a suppression entry to
`jmo.suppress.yml` under `MCP_REPO_ROOT`, keyed on the finding's fingerprint.
The report phase reads that file when it is run from the repository root, and the
finding is then filtered. If the results directory contains a `jmo.suppress.yml`,
that file is read instead.

**Parameters:**
- `finding_id` (str, required): Fingerprint of the finding. Must exist.
- `resolution` (str, required): One of `fixed`, `false_positive`, `wont_fix`,
  `risk_accepted`
- `comment` (str, optional): Human-readable explanation, recorded as `reason`
- `expires_days` (int, optional): 1-365, default 90. Out of range raises
  `ValueError` — there is no permanent suppression through this tool.

**Returns:** `success`, `suppressed`, `config_path`, `expires`, `finding_id`,
`resolution`, `timestamp`; plus `already_suppressed: True` when an entry for
this `finding_id` that JMo can use existed already, also one that has expired,
which is not renewed and suppresses nothing; and `error` whenever `success` is
`False`.

**`resolution="fixed"` deliberately writes nothing** and returns
`success: False`. A suppressed finding and a fixed one produce identical scan
output, so suppressing a "fix" destroys the evidence that a fix did not take.

> The parameters were documented as `status` and `reason`; the code has never
> accepted those names. `risk_accepted` was missing from the list, and `reason`
> was described as "stored for audit" while nothing was stored at all. That
> last one is now true rather than aspirational — see
> [MCP_SETUP.md](MCP_SETUP.md#3-mark_resolved--records-the-decision-as-a-suppression).

#### `query_findings_db(query, params=None)`

Execute a read-only SQL query against the history database.

**Parameters:**
- `query` (str, required): SQL. `SELECT` / `EXPLAIN` / `WITH` and an allowlist
  of `PRAGMA`s only. **Named `query`, not `sql`.**
- `params` (list, optional): Bind values for `?` placeholders

**Returns:** `{"columns": [...], "rows": [[...], ...], "row_count": N,
"truncated": bool}` — rows are **lists**, not dicts, capped at 500.

**Use case:** aggregate queries across multiple scans (e.g., "findings that reappeared 3+ scans in a row").

**Safety:** two independent layers — the connection is opened `mode=ro`, and
the statement is validated against a forbidden-keyword, multi-statement and
unsafe-`PRAGMA` policy. The keyword scan ignores string literals and comments,
so a search for the text `DROP` runs.

#### `get_server_info()`

Returns `version` (the version of the JMo that is running, the one
`jmo --version` prints), `results_dir`, `repo_root`, `total_findings`,
`severity_distribution`, `available_tools`, and `authentication_enforced`
(always `false`).

> This said "loaded scan ID, supported transports, feature flags". None of
> those keys exist.

### Resources Exposed

MCP resources are read-only URIs the AI can dereference for context.

#### `finding://{finding_id}`

Get comprehensive context for a specific finding: full description, source code context (±20 lines around the location), CWE/OWASP mappings, and remediation guidance.

`related_findings` is present in the response and is **always an empty list** —
finding it is not implemented. This entry listed it as content.

**Use case:** the AI sees a finding ID in a `get_security_findings` response and fetches `finding://<id>` to get enough context to propose a fix.

### Security

**The MCP server does not authenticate callers, and there is no setting that
makes it.** Rate limiting is real and enforced (`JMO_MCP_RATE_LIMIT_*`), with
one bucket per authenticated principal. stdio supplies no identity, so there all
requests to one server process share a single bucket. `JMO_MCP_API_KEYS` is hashed
at startup and never compared against anything. Ask `get_server_info()` for
`authentication_enforced` rather than inferring it from configuration.

Transport is **stdio only** — `mcp.run()` takes no arguments and there is no
HTTP or SSE listener. stdio trusts the parent process, which is the whole of
the security model.

> This section described "token-based auth for HTTP mode (see
> `scripts/jmo_mcp/utils/security.py`)". That module does not exist, and
> neither does the HTTP mode.

See [MCP_SETUP.md](MCP_SETUP.md) for client configuration and
[KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) for what this means in practice.

---

## History DB Query API

**Module:** `scripts.core.history_db`

**Purpose:** Read and write the SQLite history database that stores scan results across runs. Used internally by `jmo history`, `jmo diff`, `jmo trends`, and the MCP server's `query_findings_db` tool. Also callable directly by user scripts.

**Default location:** `.jmo/history.db` (relative to the current working directory).

### Core Functions

#### `get_connection(db_path)`

Open a connection to the history database. Creates the file if it doesn't exist, but no tables: call `init_database(db_path)` first for a new database.

```python
from pathlib import Path
from scripts.core.history_db import get_connection, init_database

db_path = Path(".jmo/history.db")
if not db_path.exists():
    init_database(db_path)

conn = get_connection(db_path)
```

Returns a `sqlite3.Connection` with `row_factory = sqlite3.Row` so rows are dict-accessible.

#### `get_findings_for_scan(conn, scan_id)`

Retrieve all findings for a specific scan.

```python
from scripts.core.history_db import get_findings_for_scan

findings = get_findings_for_scan(conn, scan_id="ea0fb72a-ed55-445a-bcb6-ac2d654ecf73")
for f in findings:
    print(f["severity"], f["rule_id"], f["path"])
```

`scan_id` is the whole ID: a shortened one matches no scan, and the list is empty.

**Returns:** `List[Dict[str, Any]]` — each dict is one row of the `findings` table (severity, rule_id, tool, path, start_line, message, fingerprint, etc.).

### Schema Overview

The DB has four primary tables:

- `scans` — one row per scan invocation (id, timestamp, branch, tools, targets, severity counts)
- `scan_tool_runs` — one row per target and tool (target, target_type, tool, state, reason, seconds, own_config)
- `findings` — normalized findings from each scan (scan_id FK, severity, rule_id, fingerprint, location, raw_finding JSON blob)
- `scan_metadata` — key-value metadata per scan (the results folder, as `results_dir`). The commit, the user and the CI build are columns of `scans` (`commit_hash`, `username`, `ci_build_id`)

For schema evolution notes and migration steps, see [HISTORY_GUIDE.md](HISTORY_GUIDE.md).

### Custom Queries

Use the `conn` object directly for ad-hoc queries:

```python
import sqlite3
from scripts.core.history_db import get_connection

conn = get_connection()
cursor = conn.execute(
    "SELECT severity, COUNT(*) FROM findings WHERE scan_id = ? GROUP BY severity",
    ("ea0fb72a-ed55-445a-bcb6-ac2d654ecf73",),
)
for severity, count in cursor.fetchall():
    print(f"{severity}: {count}")
```

Always use parameterized queries — the library intentionally does not expose a string-interpolation API.

### Safety

- The DB is single-writer: only one `jmo` process should hold a write lock at a time. If you see "database is locked", another process has the DB open. See [TROUBLESHOOTING.md](TROUBLESHOOTING.md#sqlite-database-is-locked).
- Backups: `sqlite3 .jmo/history.db .backup /path/to/backup.db` before major operations.
- Don't edit the DB with a general-purpose SQLite client while `jmo` is running.

---

## Usage Examples

### Example 1: Automated Regression Detection

```python
from pathlib import Path
from scripts.core.trend_analyzer import TrendAnalyzer

def check_for_regressions(branch="main"):
    """Check latest scan for CRITICAL/HIGH regressions, exit 1 if found."""
    with TrendAnalyzer() as analyzer:
        analysis = analyzer.analyze_trends(branch=branch, last_n=2)

    if analysis["metadata"]["scan_count"] < 2:
        print("Need two stored scans to compare")
        exit(0)

    # A rise in the number of findings; HIGH is listed for a rise of 3 or more
    regressions = analysis["regressions"]
    critical_new = sum(r["increase"] for r in regressions if r["severity"] == "CRITICAL")
    high_new = sum(r["increase"] for r in regressions if r["severity"] == "HIGH")

    if critical_new > 0 or high_new > 0:
        print(f"❌ Regressions detected: {critical_new} CRITICAL, {high_new} HIGH")
        exit(1)

    print("✓ No regressions detected")
    exit(0)

if __name__ == "__main__":
    check_for_regressions()
```

### Example 2: Security Posture Tracking

```python
from pathlib import Path
from scripts.core.trend_analyzer import TrendAnalyzer
from scripts.core.trend_exporters import export_to_prometheus

def track_security_posture():
    """Generate Prometheus metrics and send to pushgateway."""
    import requests

    with TrendAnalyzer() as analyzer:
        analysis = analyzer.analyze_trends()
        if analysis["metadata"]["scan_count"] == 0:
            print("No stored scan in the last 30 days")
            return

        # Export to Prometheus format
        metrics_path = Path("/tmp/jmo-metrics.prom")
        export_to_prometheus(analysis, metrics_path)

        # Push to Prometheus Pushgateway
        with open(metrics_path) as f:
            requests.post(
                "http://pushgateway:9091/metrics/job/jmo-security",
                data=f.read()
            )

        print(f"✓ Pushed security metrics (score: {analysis['security_score']['current_score']})")

if __name__ == "__main__":
    track_security_posture()
```

### Example 3: Custom Dashboard Data Pipeline

```python
from pathlib import Path
from scripts.core.trend_analyzer import TrendAnalyzer, validate_trend_significance
from scripts.core.trend_exporters import export_for_dashboard

def refresh_dashboard_data():
    """Refresh dashboard data for React frontend."""
    with TrendAnalyzer() as analyzer:
        # Analyze all scans
        analysis = analyzer.analyze_trends(all_time=True)
        if analysis["metadata"]["scan_count"] == 0:
            print("No stored scans")
            return

        # Export for dashboard
        export_for_dashboard(analysis, Path("/var/www/dashboard/data.json"))

        # Print summary
        score = analysis["security_score"]["current_score"]
        grade = analysis["security_score"]["grade"]
        checked = validate_trend_significance(analysis["severity_trends"]["by_severity"])
        trend_summary = [
            f"{sev}: {info['trend']}" for sev, info in checked.items() if info["significant"]
        ]

        print(f"✓ Dashboard data refreshed")
        print(f"  Score: {score} ({grade})")
        print(f"  Significant trends: {', '.join(trend_summary)}")

if __name__ == "__main__":
    refresh_dashboard_data()
```

### Example 4: Statistical Validation

```python
from scripts.core.trend_analyzer import validate_trend_significance

def analyze_custom_metric(data: list[float], metric_name: str):
    """Analyze custom security metric using Mann-Kendall test."""
    # Perform the trend test; the result has one entry for each name
    validation = validate_trend_significance({metric_name: data})[metric_name]

    print(f"Metric: {metric_name}")
    print(f"  Trend: {validation['trend']}")
    print(f"  Kendall's Tau: {validation['tau']:.3f}")
    print(f"  p-value: {validation['p_value']:.4f}")
    print(f"  Significant: {validation['significant']}")
    print(f"  Confidence: {validation['confidence']}")

if __name__ == "__main__":
    # Example: Track custom metric (API security score)
    api_security_scores = [45, 52, 58, 62, 68, 71, 75, 78, 80, 82]
    analyze_custom_metric(api_security_scores, "API Security Score")
```

---

## Best Practices

1. **Use Context Managers**: Always use `with TrendAnalyzer() as analyzer:` to ensure proper resource cleanup
2. **Error Handling**: Wrap API calls in try/except blocks to handle database errors gracefully
3. **Minimum Scans**: Require at least 5-7 scans for statistically meaningful trend detection
4. **Consistent Tool Sets**: Only compare scans run with the same tools (the same `--tools` or `jmo.yml` `tools:` list)
5. **Branch Isolation**: Track trends separately per branch (main, staging, dev)
6. **Database Backups**: Back up `.jmo/history.db` before major schema changes
7. **Statistical Validation**: Always check `p_value < 0.05` before trusting trend classifications

---

## Further Reading

- [User Guide - Trend Analysis](USER_GUIDE.md#trend-analysis): CLI usage and examples
- [User Guide - Historical Storage](USER_GUIDE.md#historical-storage): Database schema and query API
- [CHANGELOG.md](../CHANGELOG.md): Feature #5 implementation details
- [Source Code](../scripts/core/): Complete implementation with docstrings
