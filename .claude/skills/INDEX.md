# JMo Security - AI Tooling Ecosystem

JMo Security ships an **MCP server** for AI-assisted security development, the
**`verify`** skill for adversarial CLI checks, and no custom agents. Everything
listed here is in the repository, so a fresh clone gets working tooling.

## What is here, and what is not

This directory is scoped to **contributors**. The twelve older contributor
skills were retired in 2026-10 because they were unused and out of date; their
useful reference content moved to where it is read:

- adding an adapter: CONTRIBUTING.md's "Adding Tool Adapters" section and
  [adapters.rules.md](../rules/adapters.rules.md)
- which docs a change touches: CONTRIBUTING.md's "Docs a change touches" section
- which docs exist and who reads them: [docs/index.md](../../docs/index.md)
- `scan-timings.json` versus `timings.json`:
  [docs/SCAN_OPTIMIZATION.md](../../docs/SCAN_OPTIMIZATION.md)

Maintainer workflows -- issue and PR triage, dependency sweeps, merges, releases,
marketing -- are deliberately **not** published. They need `gh` write access or
push rights to `main`, so they would be unusable to a contributor even if present.
They live on the maintainer's machine under this same directory, untracked.

The split is mechanical, not a matter of memory: `.gitignore` carries an explicit
per-skill allowlist under `.claude/`, and `scripts/dev/check_doc_links.py` fails CI
and pre-commit if any tracked file links to a path a clone does not receive.

## Skills

| Skill | File | Purpose |
|-------|------|---------|
| `verify` | [verify/SKILL.md](verify/SKILL.md) | Adversarial CLI verification against real fixtures, fail-closed exit codes, and Windows encoding hazards |

## MCP Server (Security Findings API)

The JMo Security MCP server provides programmatic access to security findings for AI-assisted remediation.

### Available Tools

| Tool | Purpose | Key Parameters |
|------|---------|----------------|
| `get_security_findings` | Query findings with filters | `severity`, `tool`, `path`, `rule_id`, `limit` |
| `apply_fix` | **Preview** an AI patch; applying is not implemented | `finding_id`, `patch`, `confidence`, `explanation`, `dry_run` |
| `mark_resolved` | Record a resolution as a `jmo.suppress.yml` entry | `finding_id`, `resolution`, `comment`, `expires_days` |
| `query_findings_db` | Read-only SQL against the scan history database (`mode=ro` plus statement validation) | `query`, `params` |
| `get_server_info` | Server metadata | (none) |

### Usage Examples

```python
# Query high/critical findings
get_security_findings(severity=["HIGH", "CRITICAL"], limit=10)

# Preview a fix. There is no apply step yet: dry_run=False writes nothing
# and returns success=False. `confidence` and `explanation` are REQUIRED.
apply_fix(
    finding_id="fingerprint-abc123",
    patch="--- a/src/app.js\n+++ b/src/app.js\n@@ -42,1 +42,1 @@\n-old\n+new\n",
    confidence=0.95,
    explanation="Added input sanitization",
    dry_run=True,
)

# Mark as false positive -> appends an entry to jmo.suppress.yml that
# expires in 90 days (365 max; there is no permanent option here).
mark_resolved(
    finding_id="fingerprint-abc123",
    resolution="false_positive",
    comment="Test file, not production",
)
```

### Resolution Types

- `fixed` - Vulnerability remediated. **Writes no suppression**: re-scan to
  confirm it is gone, because hiding it would mask a fix that did not take.
- `false_positive` - Not a real vulnerability
- `wont_fix` - Accepted risk (document why)
- `risk_accepted` - Business decision to accept

For MCP setup, see [docs/MCP_SETUP.md](../../docs/MCP_SETUP.md).

---

## Agents

The repository ships no custom agents. The seven persona agents that used to live
under `.claude/agents/` were removed in 2026-12: they were not being used, and
several described a release process, adapters and dependencies that no longer
exist. Claude Code's built-in Explore subagent, `/code-review` and
`/security-review` cover exploration and review, and the checks the agents
described run in CI (`scripts/dev/check_doc_links.py`,
`scripts/dev/check_import_direction.py`, the coverage threshold). The release
procedure is [docs/RELEASE.md](../../docs/RELEASE.md).

---

## Shared References

- [AGENTS.md](../../AGENTS.md) — Repo-root AI tooling summary
- [CLAUDE.md](../../CLAUDE.md) — Full development guide
- [docs/THREAT_MODEL.md](../../docs/THREAT_MODEL.md) — Trust boundaries and security invariants
- [REVIEW.md](../../REVIEW.md) — Code review checklist

---

**Skills:** 1 | **Agents:** 0 | **MCP Tools:** 5
