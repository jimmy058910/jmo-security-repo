# AGENTS.md

AI tooling documentation for JMo Security. This file describes the MCP server and the conventions available for AI-assisted development.

## Project

JMo Security is a terminal-first security audit toolkit orchestrating 14 scanners with unified CLI, normalized outputs (CommonFinding schema v1.2.0), and HTML dashboard. Two-phase architecture: scan (invoke tools) → report (normalize, dedupe, output).

## Build / Test / Lint

```bash
make fmt          # Format (ruff format + shfmt)
make lint         # Lint checks
make test-fast    # Parallel tests, no coverage (fastest)
make test         # Sequential tests with coverage
```

## Agents

No custom agents ship with the repository: the seven persona agents were removed in
2026-12. See [.claude/skills/INDEX.md](.claude/skills/INDEX.md) for what covers
their ground.

## Skills

| Skill | Purpose |
|-------|---------|
| [verify](.claude/skills/verify/SKILL.md) | Adversarial CLI verification against real fixtures, fail-closed exit codes, and Windows encoding hazards |

Maintainer-only workflows (triage, merges, releases, marketing) are deliberately
not published. See [.claude/skills/INDEX.md](.claude/skills/INDEX.md) for the
public/private boundary and tooling inventory.

## MCP Server

The JMo Security MCP server provides programmatic access to security scan results.

| Tool | Purpose |
|------|---------|
| `get_security_findings` | Query findings with filters (severity, tool, path) |
| `apply_fix` | **Preview** an AI-suggested patch. Applying is not implemented |
| `mark_resolved` | Record a resolution as an expiring `jmo.suppress.yml` entry |
| `query_findings_db` | Read-only SQL (SELECT / EXPLAIN / WITH) against the scan history database |
| `get_server_info` | Server metadata and scan summary |

Setup: [docs/MCP_SETUP.md](docs/MCP_SETUP.md)

## Key Conventions

- **Subprocess security:** Never use `shell=True` — always pass command as list
- **Adapter naming:** `PluginMetadata.name` uses underscores matching filename
- **Compliance enrichment:** Handled centrally in `normalize_and_report.py`, not in adapters
- **Test coverage:** CI's only enforced floor is **85%** (`coverage-aggregate`'s "Verify coverage threshold" step). Nothing sets `--cov-fail-under` anywhere (#756)
- **Conventional commits:** `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, `ci:`

## Documentation

- [CLAUDE.md](CLAUDE.md) — Full development guide
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — Trust boundaries and security invariants
- [REVIEW.md](REVIEW.md) — Code review checklist
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — User, developer, and CI troubleshooting
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contribution workflow
- [TEST.md](TEST.md) — Testing guide
- [docs/USER_GUIDE.md](docs/USER_GUIDE.md) — User documentation
- [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) — Deliberate and environment-bound behaviour
