# CLAUDE.md

Guidance for Claude Code when working with the JMo Security Audit Tool Suite repository.

> **Path-scoped rules** in [`.claude/rules/`](.claude/rules/) load when touching matching `paths:`; keep `paths:` narrow, since a rule scoped to `scripts/**/*.py` loads on every source file.

## Project Overview

JMo Security is a terminal-first security audit toolkit orchestrating 14 scanners with unified CLI, normalized outputs, and HTML dashboard.

**Version:** v1.1.1 (latest released — see [CHANGELOG.md](CHANGELOG.md)) · **Philosophy:** Two-phase architecture: scan (invoke tools) → report (normalize, dedupe, output).

## Mandatory Guardrails

1. **One formatter:** `ruff format` (Black left with #1179). The `ruff` lint hook runs before `ruff-format` in `.pre-commit-config.yaml`; never add a second formatter.
2. **Test Coverage:** CI's only enforced floor is **85%** (`coverage-aggregate`'s "Verify coverage threshold" step, on the marker-filtered suite excluding smoke/requires_tools/docker/benchmark/stress). Nothing sets `--cov-fail-under` locally (`make test`, `pyproject.toml`). Cite the step, never a line number (#756); measure current coverage rather than quoting a figure from this file.
3. **Conventional Commits:** `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, `perf:`, `ci:`. **No AI-attribution markers** in commit messages or PR bodies: no `Co-Authored-By: Claude`, no `Generated with Claude Code`, no `Claude-Session:` link (decided 2026-09-11). Stated here because this repo is public and contributor/cloud/maintenance sessions do not read local user settings.
4. **Git Configuration:** Ask before modifying identity (`user.*`), signing (`commit.gpgsign`, `gpg.*`), commit templates (`commit.template`), or merge/rebase behavior (`pull.rebase`, `merge.*`, `rebase.*`). **Permitted to unblock tooling:** routine repo-local unsets restoring default behavior (e.g. `git config --unset core.hooksPath` when pointing to `.git/hooks` so `pre-commit install` proceeds). When in doubt, ask first.

Subprocess safety (never `shell=True`), path-traversal validation, and cross-platform test requirements are enforced in [python-safety.rules.md](.claude/rules/python-safety.rules.md) and [testing.cross-platform.rules.md](.claude/rules/testing.cross-platform.rules.md). Security boundaries: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Review checklist: [REVIEW.md](REVIEW.md).

### Before Every Commit

```bash
make fmt && make lint && make test
```

### Merge Authorization: an Evidence Gate, not a Second Approval

In an **attended session** (user present and approved shipping), merge is gated on evidence rather than a second approval:

1. **Name** the specific verification that catches *this* change's failure mode **and that CI cannot provide**.
2. **Run it**, and put the **actual numbers** in the PR description.
3. Merge only if that passes **and** CI is green.

**Stop and ask** if the gate cannot run, is inconclusive, or scope expanded. For changes where CI genuinely suffices (e.g. a dependency bump), say so and merge. On PR #695, CI went green before a native-console run caught 3 regressions — verifying what CI structurally cannot observe is what protects `main`. Unattended weekly-maintenance auto-merge is a separate, narrower carve-out outside this repo.

**Two standing verifications** (see [testing.cross-platform.rules.md](.claude/rules/testing.cross-platform.rules.md)):
- **Diff failing-test ID *sets*, never counts.** Fixing N tests while breaking N others leaves counts identical (#695).
- **Read Windows job logs, not only check ticks.** On PRs, sum skip counts across `Windows native console encoding shard` jobs (shifted totals turn nothing red). On `dev`/`main` pushes, `Test windows-2022 Shard 1/1` is `continue-on-error: true` and reports green over exit-code-1 failures.

### Plans Are Hypotheses Until Measured

A plan written without running anything is a set of predictions, not a spec. The #694 encoding plan had **8 measured-false claims** (fixing all 153 `PLW1514` sites fixed **0** real failures). **Spend the first hour measuring, then plan.** Verify central claims before building on them, and fix a wrong premise instead of working around it.

### Where Deferred Work Goes

No fourth option (a gitignored `.claude/` notes file was removed because nothing ever closed stale entries):

| Kind of thing | Goes to | Why there |
|---|---|---|
| Anything with a plausible fix | **GitHub issue** (`technical-debt` / `enhancement`, `priority:*` proposed by agent, confirmed by maintainer) + `# TODO(issue-#):` at the site | Closeable, assignable, and searchable. |
| Behaviour a *user* can hit and we intend to keep | [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) | Ships in the repo for users without reading the tracker. |
| A trap that only bites *developers* | Matching [`.claude/rules/*.md`](.claude/rules/) | Loads automatically when touching those paths. |

### Plan Mode Format

Be concise: present a single recommended approach, include exact file paths (e.g. `scripts/core/adapters/foo.py:45`), and end with unresolved questions if ambiguity remains.

## Quick Reference

### Development Setup

```bash
uv sync --group dev                    # Install dev deps + project (editable) from uv.lock
make pre-commit-install                # Setup pre-commit hooks
jmo tools install                      # Install security tools
make test-fast                         # Parallel tests, no coverage (3-5x faster than make test)
```

### Essential Commands

Subcommands and flags: [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md). Make targets: `make help` (test targets in [TEST.md](TEST.md)). Before `jmo wizard`, run `python scripts/dev/test_wizard_tools.py` to test wizard tool detection non-interactively (isolated venvs, version detection, Java dependency).

### Version Management

```bash
python3 scripts/dev/update_versions.py --check-latest  # Check updates
python3 scripts/dev/update_versions.py --sync          # Sync Dockerfiles
```

Never hand-edit tool versions in Dockerfiles: `versions.yaml` is the single source of truth ([docs/VERSION_MANAGEMENT.md](docs/VERSION_MANAGEMENT.md)).

## AI Tooling Ecosystem

JMo Security ships an MCP server ([mcp.rules.md](.claude/rules/mcp.rules.md)), the adversarial CLI [verify](.claude/skills/verify/SKILL.md) skill, and path-scoped rules (no custom agents). Full index: [.claude/skills/INDEX.md](.claude/skills/INDEX.md).

**Public/private boundary:** `.claude/` is scoped to contributors — shared rules and allowlisted skills are tracked, while maintainer workflows (triage, dependency sweeps, merges, releases, marketing) stay untracked under `.claude/skills/`. Enforced mechanically by `.gitignore`'s per-skill allowlist and `scripts/dev/check_doc_links.py` (fails CI and pre-commit on links to untracked paths). **Anything linked here must be tracked.**

## Architecture Overview

Phase walkthrough and key-files map: [CONTRIBUTING.md](CONTRIBUTING.md#architecture-and-key-files). Compliance enrichment happens once, centrally, in `scripts/core/normalize_and_report.py` — **adapters return raw findings and never enrich**.

## Path-Scoped Rules

Their `paths:` frontmatter is load-bearing — widening it taxes every turn touching those files.

| Rule File | Applies To | Key Topics |
|-----------|-----------|-----------|
| [adapters.rules.md](.claude/rules/adapters.rules.md) | `scripts/core/adapters/`, `tests/adapters/` | New tool adapters, naming conventions, compliance enrichment |
| [reporters.rules.md](.claude/rules/reporters.rules.md) | `scripts/core/reporters/`, `tests/reporters/` | Output reporters, CommonFinding normalization |
| [python-safety.rules.md](.claude/rules/python-safety.rules.md) | All Python code | Subprocess security (CWE-78), secrets, logging |
| [mcp.rules.md](.claude/rules/mcp.rules.md) | `scripts/jmo_mcp/` | MCP entry points and their measured state |
| [windows-encoding.rules.md](.claude/rules/windows-encoding.rules.md) | CLI, reporters, dev scripts, `tests/` | Console codecs, `PYTHONUTF8` blind spot, newline translation |
| [testing.rules.md](.claude/rules/testing.rules.md) | `tests/**/*.py`, `Makefile` | Test organization, pytest patterns, mocking, coverage |
| [testing.cross-platform.rules.md](.claude/rules/testing.cross-platform.rules.md) | `tests/`, `ci.yml` | Windows hangs, platform skips, Docker UID, marker filters |
| [release.rules.md](.claude/rules/release.rules.md) | `.github/workflows/`, `update_versions.py` | CI/CD pipelines, version management, release troubleshooting |
| [docker.rules.md](.claude/rules/docker.rules.md) | `Dockerfile*`, container code | Volumes, multi-arch, registries, arm64 limitations |

## Configuration

| File | Purpose |
|------|---------|
| `pyproject.toml` | Single declaration of runtime deps, extras, and `[dependency-groups] dev` (PEP 735) |
| `uv.lock` | Universal tracked lockfile (regenerate with `make deps-lock`; do not hand-edit) |
| `versions.yaml` | Single source of truth for tool versions (change via `update_versions.py`, not by hand) |

`jmo.yml` reference: shipped `jmo.yml` and [docs/USER_GUIDE.md](docs/USER_GUIDE.md). Note: there is **no `email` key, no `schedule` key, and no SMTP** — email uses the Resend HTTP API (`scripts/core/email_service.py`) and schedules live in `~/.jmo/schedules.json` (`jmo schedule`).

## Troubleshooting

Developer, CI, Docker, uv, SQLite, and Windows encoding quick lookup: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md#developer-and-ci-troubleshooting). Release-specific troubleshooting: [release.rules.md](.claude/rules/release.rules.md). Contributor CI guide: [CONTRIBUTING.md#ci-troubleshooting](CONTRIBUTING.md#ci-troubleshooting).

## Documentation References

- **Core:** [README.md](README.md) | [QUICKSTART.md](QUICKSTART.md) | [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) | [CONTRIBUTING.md](CONTRIBUTING.md) | [TEST.md](TEST.md)
- **Security & Review:** [SECURITY.md](SECURITY.md) | [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | [REVIEW.md](REVIEW.md) | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)
- **Features:** [docs/TOOLS.md](docs/TOOLS.md) | [docs/VERSION_MANAGEMENT.md](docs/VERSION_MANAGEMENT.md) | [docs/DOCKER_README.md](docs/DOCKER_README.md) | [docs/RESULTS_GUIDE.md](docs/RESULTS_GUIDE.md)
- **Operations:** [docs/RELEASE.md](docs/RELEASE.md) | [docs/SCHEDULE_GUIDE.md](docs/SCHEDULE_GUIDE.md) | [docs/POLICY_AS_CODE.md](docs/POLICY_AS_CODE.md) | [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md)
- **Internal (Dev-Only):** `dev-only/` — plans, archive, and internal documentation (not published)

## Notes

- Agent threads reset cwd between bash calls — use absolute paths; avoid emojis unless explicitly requested.
- Only create documentation with long-term value; use `.claude/` for temporary untracked work.
- **Scope Discipline:** stay strictly within bounded tasks; do not expand to adjacent directories, related systems, or unrequested reorganizations.
