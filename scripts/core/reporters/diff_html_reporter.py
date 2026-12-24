"""HTML Reporter for Security Scan Diff Results.

Generates interactive HTML dashboard visualizing security scan differences,
with support for React-based dashboard or self-contained vanilla JS fallback.

Output Format:
    - **DIFF.html**: Interactive HTML dashboard with:
      - Summary cards (new/resolved/not checked/modified counts)
      - Severity distribution badges
      - Searchable/filterable findings tables
      - Side-by-side comparison for modified findings
      - Dark mode toggle
      - Responsive design

Rendering Modes:
    1. **React Dashboard** (Primary): Uses pre-built React dashboard from
       scripts/dashboard/dist/index.html with diff data injection via
       window.__DIFF_DATA__ global.
    2. **Vanilla JS** (Fallback): Self-contained HTML with embedded CSS/JS,
       no external dependencies. Used when React build is not available.

v1.0.0 Metadata:
    Both modes include standardized diff metadata:
    - diff_version: "1.0.0"
    - baseline/current source info (path, timestamp, findings count)
    - statistics (totals, net change, trend)

Data Modes (Vanilla JS):
    - **Inline** (<=1000 findings): JSON embedded in <script> tag
    - **External** (>1000 findings): Separate diff-data.json file loaded via fetch()

Features:
    - Dark mode with localStorage persistence
    - Real-time search/filter by text and severity
    - Color-coded severity badges (CRITICAL/HIGH/MEDIUM/LOW/INFO)
    - Risk delta visualization for modified findings
    - Change type badges (severity/priority/compliance/cwe/message)
    - CSP-compliant (no CDN dependencies)

Usage:
    >>> from scripts.core.reporters.diff_html_reporter import write_html_diff
    >>> from scripts.core.diff_engine import DiffEngine
    >>>
    >>> # Run diff engine
    >>> engine = DiffEngine()
    >>> diff = engine.compare(baseline_findings, current_findings)
    >>>
    >>> # Generate HTML report
    >>> write_html_diff(diff, Path("results/summaries/DIFF.html"))

Functions:
    write_html_diff: Generate HTML diff dashboard (auto-selects React or vanilla)

See Also:
    - scripts/dashboard/ for React dashboard source
    - diff_json_reporter.py for machine-readable JSON format
    - diff_sarif_reporter.py for SARIF format (GitHub/GitLab integration)
"""

import json
import logging
from pathlib import Path

from scripts.core.diff_engine import DiffResult
from scripts.core.reporters.atomic_write import atomic_write_text
from scripts.core.reporters.html_reporter import escape_json_for_script

# Threshold for inline vs external JSON mode
INLINE_THRESHOLD = 1000

logger = logging.getLogger(__name__)


def write_html_diff(diff: DiffResult, out_path: Path) -> None:
    """
    Generate the self-contained HTML diff dashboard.

    There is one renderer. A second path used to try the built React dashboard
    first, injecting the diff into a `window.__DIFF_DATA__` placeholder -- but
    that placeholder exists in no template and no dashboard source, so the
    branch could not complete. Measured against a real 757,857-byte build:
    `__DIFF_DATA__` occurred 0 times, the reporter logged
    "Using React dashboard for diff visualization" at INFO, then
    "React template missing placeholder" at WARNING, and produced this page
    anyway. The warning fired on every HTML diff for anyone who had built the
    dashboard, and no build could ever satisfy it.

    Nor was it a wiring gap a placeholder would close: the dashboard's own diff
    view (`useDiffMode`/`DiffView`) computes its diff in the browser from two
    findings lists fetched by scan id, and has no consumer for a precomputed
    DiffResult. Supplying one is a dashboard feature, not a repair, so the dead
    branch is removed rather than fed (#863).

    Args:
        diff: DiffResult object from DiffEngine
        out_path: Output file path for HTML
    """
    return _write_html_diff_vanilla(diff, out_path)


def _write_html_diff_vanilla(diff: DiffResult, out_path: Path) -> None:
    """
    Vanilla JS diff dashboard (fallback when React not built).

    Features:
    - Before/after comparison table
    - New/not checked/resolved/modified findings sections
    - Severity distribution badges
    - Search and filter
    - Dark mode
    - Self-contained HTML (no CDN dependencies)
    """
    # Calculate totals for mode selection
    total_findings = (
        len(diff.new) + len(diff.resolved) + len(diff.modified) + len(diff.unchecked)
    )
    use_inline = total_findings <= INLINE_THRESHOLD

    # Prepare diff data
    diff_data = {
        "meta": {
            "diff_version": "1.0.0",
            "baseline": {
                "source_type": diff.baseline_source.source_type,
                "path": diff.baseline_source.path,
                "timestamp": diff.baseline_source.timestamp,
                "total_findings": diff.baseline_source.total_findings,
            },
            "current": {
                "source_type": diff.current_source.source_type,
                "path": diff.current_source.path,
                "timestamp": diff.current_source.timestamp,
                "total_findings": diff.current_source.total_findings,
            },
        },
        "statistics": diff.statistics,
        "new": diff.new,
        "resolved": diff.resolved,
        "modified": [
            {
                "fingerprint": m.fingerprint,
                "changes": m.changes,
                "baseline": m.baseline,
                "current": m.current,
                "risk_delta": m.risk_delta,
            }
            for m in diff.modified
        ],
        "unchecked": [u.to_dict() for u in diff.unchecked],
    }

    if use_inline:
        # Inline mode: Embed JSON directly
        # Escape characters that could break out of the <script> tag
        diff_json = escape_json_for_script(json.dumps(diff_data))
        data_injection = f"window.DIFF_DATA = {diff_json};"
    else:
        # External mode: Load JSON via fetch()
        diff_json_path = out_path.parent / "diff-data.json"
        atomic_write_text(diff_json_path, json.dumps(diff_data, indent=2))
        data_injection = """Promise.resolve().then(() => fetch("diff-data.json")).then(r => {
      // A file read from disk has no HTTP status: some browsers give 0, not "ok".
      if (!r.ok && r.status !== 0) throw new Error('no data file');
      return r.json();
    }).then(
      d => { window.DIFF_DATA = d; renderDiff(); },
      () => {
        document.getElementById('loading').textContent =
          'The data file of this report could not be read. This page and diff-data.json must be in the same folder. A browser may refuse to read the file for a page that is opened from disk: then serve the folder with a web server and open the page there.';
      }
    );"""

    # Generate HTML template
    html_template = _generate_vanilla_template(data_injection, use_inline)

    # Write to output
    out_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(out_path, html_template)


def _generate_vanilla_template(data_injection: str, use_inline: bool) -> str:
    """Generate self-contained HTML template for vanilla diff dashboard."""
    # Determine initialization code
    init_code = "renderDiff();" if use_inline else ""

    template = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<!-- CSP: 'unsafe-inline' required because this is a self-contained HTML file
     with embedded script and style tags. No external server to provide
     nonces, and hash-based CSP would break on any template change. -->
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline' 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none';" />
<meta http-equiv="X-Frame-Options" content="DENY" />
<meta http-equiv="X-Content-Type-Options" content="nosniff" />
<meta name="referrer" content="no-referrer" />
<meta name="robots" content="noindex, nofollow" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>🔍 Security Diff Report</title>
<style>
/* Base Styles */
body {{
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
  margin: 0;
  padding: 20px;
  font-size: 14px;
  line-height: 1.6;
  background: #ffffff;
  color: #212121;
  transition: background 0.3s, color 0.3s;
}}

h1, h2, h3 {{
  margin: 0 0 12px 0;
  font-weight: 600;
}}

h1 {{ font-size: 28px; }}
h2 {{ font-size: 22px; margin-top: 24px; }}
h3 {{ font-size: 18px; margin-top: 16px; }}

/* Header */
.header {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 24px;
  padding-bottom: 16px;
  border-bottom: 2px solid #e0e0e0;
}}

.header-info {{
  font-size: 13px;
  color: #757575;
}}

/* Dark Mode Toggle */
.dark-mode-toggle {{
  background: #424242;
  color: #fff;
  border: none;
  padding: 8px 16px;
  border-radius: 4px;
  cursor: pointer;
  font-size: 14px;
  transition: background 0.3s;
}}

.dark-mode-toggle:hover {{
  background: #616161;
}}

/* Badges */
.badge {{
  display: inline-block;
  padding: 4px 12px;
  border-radius: 12px;
  background: #e0e0e0;
  margin-right: 8px;
  font-size: 13px;
  font-weight: 500;
}}

.badge-new {{ background: #ffebee; color: #c62828; }}
.badge-resolved {{ background: #e8f5e9; color: #2e7d32; }}
.badge-modified {{ background: #fff3e0; color: #ef6c00; }}
.badge-worsening {{ background: #ffebee; color: #c62828; }}
.badge-improving {{ background: #e8f5e9; color: #2e7d32; }}
.badge-stable {{ background: #e3f2fd; color: #1565c0; }}

.sev-CRITICAL {{ color: #b71c1c; font-weight: bold; }}
.sev-HIGH {{ color: #e65100; font-weight: bold; }}
.sev-MEDIUM {{ color: #f57f17; }}
.sev-LOW {{ color: #558b2f; }}
.sev-INFO {{ color: #616161; }}

/* Summary Grid */
.summary-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 16px;
  margin-bottom: 24px;
}}

.summary-card {{
  background: #f5f5f5;
  padding: 16px;
  border-radius: 8px;
  border-left: 4px solid #9e9e9e;
}}

.summary-card.new {{ border-left-color: #c62828; }}
.summary-card.resolved {{ border-left-color: #2e7d32; }}
.summary-card.unchecked {{ border-left-color: #6a1b9a; }}
.summary-card.modified {{ border-left-color: #ef6c00; }}

.summary-card h3 {{
  margin: 0 0 8px 0;
  font-size: 16px;
}}

.summary-card .count {{
  font-size: 32px;
  font-weight: bold;
  margin: 8px 0;
}}

/* Filters */
.filters {{
  display: flex;
  gap: 12px;
  margin-bottom: 16px;
  flex-wrap: wrap;
}}

.filters input,
.filters select {{
  padding: 8px 12px;
  border: 1px solid #ccc;
  border-radius: 4px;
  font-size: 14px;
  background: #fff;
}}

/* Findings Section */
.findings-section {{
  margin-top: 32px;
}}

.finding-card {{
  background: #fafafa;
  border: 1px solid #e0e0e0;
  border-radius: 6px;
  padding: 16px;
  margin-bottom: 12px;
  transition: box-shadow 0.2s;
}}

.finding-card:hover {{
  box-shadow: 0 2px 8px rgba(0,0,0,0.1);
}}

.finding-header {{
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  margin-bottom: 12px;
}}

.finding-title {{
  font-weight: 600;
  font-size: 15px;
  margin: 0 0 4px 0;
}}

.finding-meta {{
  font-size: 13px;
  color: #757575;
}}

.finding-location {{
  font-family: "Courier New", monospace;
  font-size: 12px;
  background: #eeeeee;
  padding: 2px 6px;
  border-radius: 3px;
}}

/* Modified Finding Comparison */
.modification-card {{
  background: #fff8e1;
  border-left: 4px solid #f57f17;
}}

.comparison {{
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
  margin-top: 12px;
}}

.comparison-column {{
  background: #fff;
  padding: 12px;
  border-radius: 4px;
}}

.comparison-column h4 {{
  margin: 0 0 8px 0;
  font-size: 14px;
  color: #757575;
}}

.change-badge {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 3px;
  font-size: 12px;
  font-weight: 500;
  margin-right: 6px;
}}

.change-severity {{ background: #ffebee; color: #c62828; }}
.change-priority {{ background: #fff3e0; color: #ef6c00; }}
.change-compliance {{ background: #e8f5e9; color: #2e7d32; }}
.change-cwe {{ background: #e3f2fd; color: #1565c0; }}
.change-message {{ background: #f3e5f5; color: #6a1b9a; }}

/* Dark Mode */
body.dark-mode {{
  background: #121212;
  color: #e0e0e0;
}}

body.dark-mode .header {{
  border-bottom-color: #424242;
}}

body.dark-mode .summary-card {{
  background: #1e1e1e;
  color: #e0e0e0;
}}

body.dark-mode .finding-card {{
  background: #1e1e1e;
  border-color: #424242;
}}

body.dark-mode .finding-location {{
  background: #2e2e2e;
}}

body.dark-mode .comparison-column {{
  background: #2e2e2e;
}}

body.dark-mode .filters input,
body.dark-mode .filters select {{
  background: #2e2e2e;
  border-color: #424242;
  color: #e0e0e0;
}}

/* Loading Spinner */
.loading {{
  text-align: center;
  padding: 40px;
  font-size: 16px;
  color: #757575;
}}

/* Responsive */
@media (max-width: 768px) {{
  .comparison {{
    grid-template-columns: 1fr;
  }}
  .summary-grid {{
    grid-template-columns: 1fr;
  }}
}}
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>🔍 Security Diff Report</h1>
      <div class="header-info" id="diff-meta"></div>
    </div>
    <button class="dark-mode-toggle" onclick="toggleDarkMode()">🌙 Dark Mode</button>
  </div>

  <div id="app">
    <div id="summary"></div>
    <div id="filters"></div>
    <div id="new-findings" class="findings-section"></div>
    <div id="unchecked-findings" class="findings-section"></div>
    <div id="resolved-findings" class="findings-section"></div>
    <div id="modified-findings" class="findings-section"></div>
  </div>

  <div id="loading" class="loading">Loading diff data...</div>

  <script>
    // The words that have a class of their own, by the class's prefix.
    // A const stands before every statement: one that throws would leave it unset.
    const CLASSES = {{
      sev: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'],
      badge: ['worsening', 'improving', 'stable'],
    }};

    {data_injection}

    // Dark mode toggle
    function toggleDarkMode() {{
      document.body.classList.toggle('dark-mode');
      try {{
        localStorage.setItem('darkMode', document.body.classList.contains('dark-mode'));
      }} catch (error) {{
        // The browser refuses to store it: it holds for this visit.
      }}
    }}

    // Restore dark mode preference
    try {{
      if (localStorage.getItem('darkMode') === 'true') {{
        document.body.classList.add('dark-mode');
      }}
    }} catch (error) {{
      // One that cannot be read is no preference: the page stays light.
    }}

    // A value of the comparison as a string: '' for null and undefined, JSON
    // for an object or a list. It never throws: JSON.stringify does for a value
    // that is nested too deep.
    function asString(value) {{
      if (value === null || value === undefined) return '';
      try {{
        return typeof value === 'object' ? JSON.stringify(value) : String(value);
      }} catch (error) {{
        return '[unreadable value]';
      }}
    }}

    // A value as HTML text, for use between tags and in a quoted attribute.
    // Every interpolation in this script is one call of this function, or of a
    // function named render..., which returns markup built the same way.
    // split and join are in every engine. A quote in a regular expression would
    // break the test that reads this script.
    function escapeHtml(value) {{
      return asString(value)
        .split('&').join('&amp;')
        .split('<').join('&lt;')
        .split('>').join('&gt;')
        .split('"').join('&quot;')
        .split("'").join('&#x27;');
    }}

    // The class for a value, from a fixed set, or '' when it has none. A kind of
    // change has one when it is made of lower-case letters, digits, _ and -.
    function renderClass(prefix, value) {{
      const letters = 'abcdefghijklmnopqrstuvwxyz0123456789_-';
      const known = prefix === 'change'
        ? value !== '' && asString(value).split('').every(c => letters.includes(c))
        : CLASSES[prefix].includes(value);
      if (!known) return '';
      return `${{escapeHtml(prefix)}}-${{escapeHtml(asString(value).replace('_', '-'))}}`;
    }}

    // A fixed word where a missing or blank value would read as a statement.
    function orWord(value, word) {{
      return asString(value).trim() === '' ? word : value;
    }}

    // A value of an unexpected type counts as empty.
    function asObject(value) {{
      return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : {{}};
    }}

    function asList(value) {{
      return Array.isArray(value) ? value : [];
    }}

    function isAboveZero(value) {{
      return Number(asString(value)) > 0;
    }}

    // Draws one part of the page. One that cannot be drawn says so in its place,
    // and the parts after it are drawn.
    function drawPart(id, draw) {{
      try {{
        draw();
      }} catch (error) {{
        document.getElementById(id).textContent = 'This part of the report could not be shown';
      }}
    }}

    // Render diff dashboard
    function renderDiff() {{
      const data = window.DIFF_DATA;
      if (!data) {{
        document.getElementById('loading').textContent = 'Error: No diff data loaded';
        return;
      }}

      document.getElementById('loading').style.display = 'none';

      // Render metadata
      drawPart('diff-meta', () => {{
        renderMeta(data.meta);
      }});

      // Render summary
      drawPart('summary', () => {{
        renderSummary(data.statistics);
      }});

      // Render filters
      drawPart('filters', () => {{
        renderFilters(data);
      }});

      // Render findings sections
      drawPart('new-findings', () => {{
        renderNewFindings(data.new);
      }});
      drawPart('unchecked-findings', () => {{
        renderUncheckedFindings(data.unchecked);
      }});
      drawPart('resolved-findings', () => {{
        renderResolvedFindings(data.resolved);
      }});
      drawPart('modified-findings', () => {{
        renderModifiedFindings(data.modified);
      }});
    }}

    function renderMeta(value) {{
      const meta = asObject(value);
      const baseline = asObject(meta.baseline);
      const current = asObject(meta.current);
      document.getElementById('diff-meta').innerHTML = `
        <strong>Baseline:</strong> ${{escapeHtml(baseline.path)}} (${{escapeHtml(asString(baseline.timestamp).split('T')[0])}}, ${{escapeHtml(baseline.total_findings)}} findings)<br>
        <strong>Current:</strong> ${{escapeHtml(current.path)}} (${{escapeHtml(asString(current.timestamp).split('T')[0])}}, ${{escapeHtml(current.total_findings)}} findings)
      `;
    }}

    function renderSummary(statistics) {{
      const stats = asObject(statistics);

      document.getElementById('summary').innerHTML = `
        <div class="summary-grid">
          <div class="summary-card new">
            <h3>🔴 New Findings</h3>
            <div class="count">${{escapeHtml(orWord(stats.total_new, '?'))}}</div>
            <div>${{renderSeverityBreakdown(asObject(stats.new_by_severity))}}</div>
          </div>
          <div class="summary-card resolved">
            <h3>✅ Resolved Findings</h3>
            <div class="count">${{escapeHtml(orWord(stats.total_resolved, '?'))}}</div>
            <div>${{renderSeverityBreakdown(asObject(stats.resolved_by_severity))}}</div>
          </div>
          <div class="summary-card unchecked">
            <h3>❔ Not Checked Findings</h3>
            <div class="count">${{escapeHtml(orWord(stats.total_unchecked, '?'))}}</div>
            <div>${{renderSeverityBreakdown(asObject(stats.unchecked_by_severity))}}</div>
          </div>
          <div class="summary-card modified">
            <h3>🔄 Modified Findings</h3>
            <div class="count">${{escapeHtml(orWord(stats.total_modified, '?'))}}</div>
            <div>${{renderModificationBreakdown(asObject(stats.modifications_by_type))}}</div>
          </div>
        </div>
        <div style="margin-top: 16px;">
          <span class="badge"><strong>Net Change:</strong> ${{escapeHtml(isAboveZero(stats.net_change) ? '+' : '')}}${{escapeHtml(stats.net_change)}}</span>
          <span class="badge ${{renderClass('badge', stats.trend)}}"><strong>Trend:</strong> ${{escapeHtml(orWord(stats.trend, 'unknown'))}}</span>
        </div>
      `;
    }}

    function renderSeverityBreakdown(sevCounts) {{
      if (Object.keys(sevCounts).length === 0) return '<span style="color: #9e9e9e;">None</span>';

      return CLASSES.sev
        .filter(s => isAboveZero(sevCounts[s]))
        .map(s => `<span class="${{renderClass('sev', s)}}">${{escapeHtml(s)}}: ${{escapeHtml(sevCounts[s])}}</span>`)
        .join(', ');
    }}

    function renderModificationBreakdown(modTypes) {{
      if (Object.keys(modTypes).length === 0) return '<span style="color: #9e9e9e;">None</span>';

      return Object.entries(modTypes)
        .map(([type, count]) => `${{escapeHtml(type)}}: ${{escapeHtml(count)}}`)
        .join(', ');
    }}

    function renderFilters(data) {{
      // Simple search filter
      document.getElementById('filters').innerHTML = `
        <div class="filters">
          <input type="text" id="search-input" placeholder="Search findings..." onkeyup="filterFindings()">
          <select id="severity-filter" onchange="filterFindings()">
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFO">INFO</option>
          </select>
        </div>
      `;
    }}

    function filterFindings() {{
      const search = document.getElementById('search-input').value.toLowerCase();
      const severity = document.getElementById('severity-filter').value;

      document.querySelectorAll('.finding-card').forEach(card => {{
        const text = card.textContent.toLowerCase();
        const cardSev = card.dataset.severity || '';

        const matchesSearch = !search || text.includes(search);
        const matchesSeverity = !severity || cardSev === severity;

        card.style.display = matchesSearch && matchesSeverity ? 'block' : 'none';
      }});
    }}

    // Draws one card. One that cannot be drawn is a fixed line, which no filter
    // hides, and the cards after it are drawn.
    function renderCard(draw) {{
      try {{
        return draw();
      }} catch (error) {{
        return '<p>This finding could not be shown</p>';
      }}
    }}

    function renderCards(findings, type) {{
      return findings.map(f => renderCard(() => renderFindingCard(asObject(f), type))).join('');
    }}

    function renderNewFindings(value) {{
      const findings = asList(value);
      if (findings.length === 0) {{
        document.getElementById('new-findings').innerHTML = '';
        return;
      }}

      document.getElementById('new-findings').innerHTML = `
        <h2>🔴 New Findings (${{escapeHtml(findings.length)}})</h2>
        ${{renderCards(findings, 'new')}}
      `;
    }}

    function renderUncheckedFindings(value) {{
      const findings = asList(value);
      if (findings.length === 0) {{
        document.getElementById('unchecked-findings').innerHTML = '';
        return;
      }}

      document.getElementById('unchecked-findings').innerHTML = `
        <h2>❔ Not Checked Findings (${{escapeHtml(findings.length)}})</h2>
        <p>The baseline has these findings and the current scan does not, but a scanner that reported them did not check their target again, so they are not counted as resolved.</p>
        ${{renderCards(findings, 'unchecked')}}
      `;
    }}

    function renderNotChecked(entries) {{
      if (!entries) return '';
      return `<div class="finding-meta">Not checked: ${{renderReasons(asList(entries))}}</div>`;
    }}

    // The reasons name scanners as findings.json spells them. Each stands once, as
    // `reasons_text` in scan_record.py writes them.
    function renderReasons(entries) {{
      return entries
        .map(asObject)
        .map(n => `${{escapeHtml(n.tool)}}: ${{escapeHtml(n.reason)}}`)
        .filter((part, i, parts) => parts.indexOf(part) === i)
        .join('; ');
    }}

    function renderResolvedFindings(value) {{
      const findings = asList(value);
      if (findings.length === 0) {{
        document.getElementById('resolved-findings').innerHTML = '';
        return;
      }}

      document.getElementById('resolved-findings').innerHTML = `
        <h2>✅ Resolved Findings (${{escapeHtml(findings.length)}})</h2>
        ${{renderCards(findings, 'resolved')}}
      `;
    }}

    function renderModificationCards(modifications) {{
      return modifications.map(m => renderCard(() => renderModificationCard(asObject(m)))).join('');
    }}

    function renderModifiedFindings(value) {{
      const modifications = asList(value);
      if (modifications.length === 0) {{
        document.getElementById('modified-findings').innerHTML = '';
        return;
      }}

      document.getElementById('modified-findings').innerHTML = `
        <h2>🔄 Modified Findings (${{escapeHtml(modifications.length)}})</h2>
        ${{renderModificationCards(modifications)}}
      `;
    }}

    function renderFindingCard(finding, type) {{
      const severity = orWord(finding.severity, '') || 'INFO';
      const location = asObject(finding.location);
      const tool = asObject(finding.tool);

      return `
        <div class="finding-card" data-severity="${{escapeHtml(severity)}}">
          <div class="finding-header">
            <div>
              <div class="finding-title ${{renderClass('sev', severity)}}">${{escapeHtml(severity)}}</div>
              <div class="finding-meta">
                <span class="finding-location">${{escapeHtml(location.path || 'unknown')}}:${{escapeHtml(location.startLine || '?')}}</span>
                <span> • ${{escapeHtml(tool.name || 'unknown')}}</span>
                <span> • ${{escapeHtml(finding.ruleId || 'unknown')}}</span>
              </div>
            </div>
          </div>
          <div>${{escapeHtml(finding.message || 'No message')}}</div>
          ${{renderNotChecked(finding.not_checked)}}
        </div>
      `;
    }}

    function renderChangeTypes(changes) {{
      return Object.keys(changes)
        .map(type => `<span class="change-badge ${{renderClass('change', type)}}">${{escapeHtml(type)}}</span>`)
        .join('');
    }}

    function renderModificationCard(mod) {{
      const current = asObject(mod.current);
      const baseline = asObject(mod.baseline);
      const severity = orWord(current.severity, '') || orWord(baseline.severity, '') || 'INFO';
      const location = asObject(current.location || baseline.location);

      return `
        <div class="finding-card modification-card" data-severity="${{escapeHtml(severity)}}">
          <div class="finding-header">
            <div>
              <div class="finding-title">
                <span class="${{renderClass('sev', severity)}}">${{escapeHtml(current.ruleId || baseline.ruleId || 'unknown')}}</span>
              </div>
              <div class="finding-meta">
                <span class="finding-location">${{escapeHtml(location.path || 'unknown')}}:${{escapeHtml(location.startLine || '?')}}</span>
                <span> • Risk: ${{escapeHtml(mod.risk_delta)}}</span>
              </div>
            </div>
          </div>
          <div style="margin-bottom: 12px;">
            <strong>Changes:</strong> ${{renderChangeTypes(asObject(mod.changes))}}
          </div>
          <div class="comparison">
            <div class="comparison-column">
              <h4>📋 Baseline</h4>
              <div><strong>Severity:</strong> <span class="${{renderClass('sev', baseline.severity)}}">${{escapeHtml(orWord(baseline.severity, 'unknown'))}}</span></div>
              <div><strong>Message:</strong> ${{escapeHtml(asString(baseline.message).substring(0, 100))}}...</div>
            </div>
            <div class="comparison-column">
              <h4>📋 Current</h4>
              <div><strong>Severity:</strong> <span class="${{renderClass('sev', current.severity)}}">${{escapeHtml(orWord(current.severity, 'unknown'))}}</span></div>
              <div><strong>Message:</strong> ${{escapeHtml(asString(current.message).substring(0, 100))}}...</div>
            </div>
          </div>
        </div>
      `;
    }}

    // Initialize on load
    {init_code}
  </script>
</body>
</html>
"""
    return template
