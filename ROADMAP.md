# JMo Security Suite — Roadmap

**Strategic Focus:** Community growth, developer experience, enterprise adoption

---

## Current Status

**Latest Stable Release:** v1.1.1 (September 2026)

v1.1.0 **shipped on 2026-09-05** — PyPI, the GitHub Release and all four Docker
variants — as the outcome of a pre-release fix program (Phases 0-13, tracked in
[its plan](docs/superpowers/plans/2026-08-22-v1.1.0-pre-release-fix-program.md))
that fixed every open defect before the tag. v1.1.1 **shipped on 2026-09-11** as
the first patch after it: seven fixes and one removal across eleven issues.

**Next: v2.0.0.** Two measured reviews (2026-09-09, 2026-09-11) found that 19 of the
29 advertised tools execute on Windows, that the SAST rules cannot legally ship, and
that a class of findings (Actions workflows) was invisible. v2.0.0 prunes the matrix to
14 tools plus a JMo-native check pack, removes v1's four scan profiles, collapses its
four Docker images to one, ships an offline rule bundle, and imports SARIF. Scope:
[the design](docs/superpowers/specs/2026-09-12-v2.0.0-program-design.md); sequence and
gates: [the program plan](docs/superpowers/plans/2026-09-12-v2.0.0-program.md).

v1.0 delivers the full production scanning platform:

- Security scanners orchestrated through one unified CLI
- SQLite historical storage with trend analysis
- Machine-readable diffs for CI/CD integration
- Policy-as-Code (OPA integration)
- SLSA attestation for supply chain security
- MCP server for AI-assisted remediation
- React dashboard with interactive filtering
- Cross-tool deduplication (similarity clustering into consensus findings)

**Documentation:** [CHANGELOG.md](CHANGELOG.md) is the authoritative record of
what shipped in which release. This file covers only what has *not* shipped yet.

---

## Planned

**Theme:** Developer experience and extensibility

| Feature | Priority | GitHub Issue |
|---------|----------|--------------|
| Plugin system for custom adapters | High | [#34](https://github.com/jimmy058910/jmo-security-repo/issues/34) |
| Homebrew + Winget packaging | High | TBD |
| Confirmed fixes in `jmo diff`: a finding counts as fixed only if its scanner ran again | High | TBD, after v2.0.0; builds on [#1979](https://github.com/jimmy058910/jmo-security-repo/issues/1979) |
| IDE integration (LSP) | Medium | [#52](https://github.com/jimmy058910/jmo-security-repo/issues/52) |
| Docker image optimization | Medium | [#48](https://github.com/jimmy058910/jmo-security-repo/issues/48) |
| SSVC decision (Track, Track\*, Attend or Act) for findings with a CVE | Medium | [#1980](https://github.com/jimmy058910/jmo-security-repo/issues/1980), after v2.0.0 |
| AI code review results (SARIF) as an input, deduplicated against scanner findings | Medium | [#1248](https://github.com/jimmy058910/jmo-security-repo/issues/1248), after v2.0.0 |
| Remediation adapter framework | Low | [#53](https://github.com/jimmy058910/jmo-security-repo/issues/53) |
| Web UI for results viewing | Low | [#38](https://github.com/jimmy058910/jmo-security-repo/issues/38) |

---

## Future

**Theme:** Enterprise and advanced features. Larger than a patch — these need a
design pass before they are schedulable.

| Feature | GitHub Issue |
|---------|--------------|
| GitHub App integration | [#37](https://github.com/jimmy058910/jmo-security-repo/issues/37) |
| Contextual security education | [#54](https://github.com/jimmy058910/jmo-security-repo/issues/54) |
| Secret management integration | [#55](https://github.com/jimmy058910/jmo-security-repo/issues/55) |
| Cryptography inventory (libraries, algorithms, certificates) for post-quantum migration | After v2.0.0 |
| `jmo fix` CLI (AI remediation) | Deferred from v1.0.0 |
| SLSA Level 3 compliance | Hardware attestation, FedRAMP path |
| Fly.io dashboard deployment | Cloud-hosted results viewing |

---

## Completed Features

Every shipped feature lives in [CHANGELOG.md](CHANGELOG.md), release by release —
it is not duplicated here, so there is nothing to keep in sync.

Highlights of the v1.0 line:

- **Unified CLI** — Security scanners orchestrated across 6 scan types
- **Metadata wrapper** — Standardized `{"meta": {...}, "findings": [...]}` output
- **CSV reporter** — Spreadsheet-friendly export for compliance workflows
- **HTML dashboard dual-mode** — Inline (<=1000) or external JSON (>1000 findings)
- **Machine-readable diffs** — JSON/MD/HTML/SARIF diff formats
- **Trend analysis** — Mann-Kendall statistical trends, security scoring
- **SLSA attestation** — Sigstore keyless signing, Rekor transparency log
- **Policy-as-Code** — OPA 1.0+ with Rego v1 syntax
- **AI remediation** — MCP server for Copilot/Claude integration
- **Cross-tool deduplication** — Similarity clustering into consensus findings
- **Scan accounting** — every declared tool lands in exactly one accounted state,
  so a tool can no longer vanish between running and reporting (v1.0.8)

---

## Contributing

Want to help? Check out:

- **Good First Issues:** [github.com/jimmy058910/jmo-security-repo/labels/good first issue](https://github.com/jimmy058910/jmo-security-repo/labels/good%20first%20issue)
- **Help Wanted:** [github.com/jimmy058910/jmo-security-repo/labels/help wanted](https://github.com/jimmy058910/jmo-security-repo/labels/help%20wanted)
- **Contributing Guide:** [CONTRIBUTING.md](CONTRIBUTING.md)

---

## Feedback

- **GitHub Discussions:** Share feedback and ideas
- **Feature Requests:** Open an issue with the `enhancement` label

---

**Last Updated:** September 2026 (v1.1.0 shipped)
**Maintained By:** Jimmy ([@jimmy058910](https://github.com/jimmy058910))
