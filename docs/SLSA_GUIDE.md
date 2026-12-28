# SLSA Attestation Guide

**Supply chain attestation using SLSA provenance and Sigstore keyless signing. `jmo attest`, run after a scan, records the digests of its findings file, when the attestation was made, and the tools you name to it - so that a later change to the findings file can be detected, and a signature shows who signed.**

---

## Table of Contents

- [Overview](#overview)
- [Quick Start](#quick-start)
- [CLI Commands](#cli-commands)
  - [jmo attest](#jmo-attest)
  - [jmo verify](#jmo-verify)
- [Configuration](#configuration)
- [Provenance Format](#provenance-format)
- [Tamper Detection](#tamper-detection)
- [Keyless Signing (Sigstore)](#keyless-signing-sigstore)
- [Docker Integration](#docker-integration)
- [Use Cases](#use-cases)
- [Performance](#performance)
- [Troubleshooting](#troubleshooting)
- [Related Documentation](#related-documentation)

---

## Overview

**Target compliance:** SLSA Level 2 (signed provenance with tamper detection)

### Why SLSA Attestation Matters

| Benefit | Description |
|---------|-------------|
| **Tamper Evidence** | Detect if scan results were modified after generation |
| **Audit Trail** | Provenance: the tools named to `jmo attest`, the JMo and Python versions, a builder ID and, under the conditions in [Provenance Format](#provenance-format), the commit of `HEAD` when `jmo attest` runs |
| **Compliance** | Meet SOC 2, ISO 27001, PCI DSS supply chain requirements |
| **Keyless Signing** | Sigstore OIDC - no key management, uses GitHub/GitLab identity |
| **Public Transparency** | Rekor transparency log provides independent verification |

---

## Quick Start

### Generate Attestation Manually

```bash
# Scan and attest (creates findings.json.att.json)
jmo scan --repo ./myapp
jmo attest results/summaries/findings.json

# Sign with Sigstore
# Signing needs JMo installed with: pip install "jmo-security[attestation]"
jmo attest results/summaries/findings.json --sign

# Verify attestation
jmo verify results/summaries/findings.json
```

Run each `jmo attest` line only after the scan succeeded, and only when the `results` folder was not there before the scan: a scan does not clear its results folder, and writes `summaries/findings.json` only when `json` is among its outputs (it is by default), so an older `findings.json` could be attested otherwise.

### Scan and Attest in CI (Recommended)

```yaml
# .github/workflows/security-scan.yml
name: Security Scan

on: [push]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write  # Required for Sigstore OIDC
    steps:
      - uses: actions/checkout@v7

      - name: Install JMo Security
        run: |
          pip install --user "jmo-security[attestation]"
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Run JMo scan, then attest and sign
        run: |
          [ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }
          jmo scan --repo .
          jmo attest results/summaries/findings.json --sign

      - name: Upload attestations
        uses: actions/upload-artifact@v7
        with:
          name: attestations
          path: |
            results/summaries/findings.json.att.json
            results/summaries/findings.json.att.json.sigstore.json
```

The first line of the scan step stops the job when a `results` folder came with the checkout: a scan does not clear its results folder, and writes `summaries/findings.json` only when `json` is among its outputs, so without that line `jmo attest` could sign a findings file that this scan did not write.

---

## CLI Commands

### jmo attest

**Generate SLSA provenance attestation.**

```bash
# Generate attestation
jmo attest results/summaries/findings.json
# Output: results/summaries/findings.json.att.json

# With signing
# Signing needs JMo installed with: pip install "jmo-security[attestation]"
jmo attest results/summaries/findings.json --sign
# Output:
#   results/summaries/findings.json.att.json
#   results/summaries/findings.json.att.json.sigstore.json
#   results/summaries/findings.json.att.json.sig
#   results/summaries/findings.json.att.json.crt

# Custom output path and tools (--sign uploads to Sigstore Rekor automatically)
jmo attest results/summaries/findings.json \
  --output custom.att.json \
  --tools trivy opengrep \
  --sign
```

---

### jmo verify

**Verify attestation integrity and signatures.**

```bash
# Basic verification (reads results/summaries/findings.json.att.json by default;
# digest, statement structure, and timestamp/pattern tamper checks run automatically)
jmo verify results/summaries/findings.json

# With an explicit attestation path (digest and tamper checks run automatically)
jmo verify results/summaries/findings.json \
  --attestation results/summaries/findings.json.att.json

# With signature verification (requires .att.json.sigstore.json bundle,
# --cert-identity, and --cert-oidc-issuer; needs jmo-security[attestation])
jmo verify results/summaries/findings.json \
  --signature results/summaries/findings.json.att.json.sigstore.json \
  --cert-identity you@example.com \
  --cert-oidc-issuer https://oauth2.sigstore.dev/auth

# Check Rekor transparency log (--signature defaults to
# results/summaries/findings.json.att.json.sigstore.json)
jmo verify results/summaries/findings.json \
  --cert-identity you@example.com \
  --cert-oidc-issuer https://oauth2.sigstore.dev/auth \
  --rekor-check
```

Digest, statement-structure, timestamp-anomaly, and suspicious-pattern tamper checks always run by default on `jmo verify`. Signature verification runs when both `--cert-identity` and `--cert-oidc-issuer` are provided; omitting all signature-related flags logs `Signature: NOT CHECKED`, while passing `--signature`, `--rekor-check`, or only one of `--cert-identity`/`--cert-oidc-issuer` exits 2. Cross-run builder-consistency and tool-rollback checks are not exposed on the CLI; they require passing `historical_attestations=[...]` to `AttestationVerifier().verify(...)` in the Python API (see [Tamper Detection](#tamper-detection)). Both `jmo attest` and `jmo verify` write logs to `stderr` (JSON lines by default; pass `--human-logs` for human-readable log lines).

---

## Configuration

Attestation has no settings in `jmo.yml`, and no environment variable or scan option turns it on: a scan never writes an attestation by itself. Run `jmo attest` on the scan's findings file after the scan, as in [Quick Start](#quick-start).

---

## Provenance Format

### SLSA v1.0 in-toto Statement

What `jmo attest results/summaries/findings.json --tools trivy opengrep trufflehog` wrote with `GITHUB_ACTIONS=true` and `GITHUB_REPOSITORY=myorg/myrepo` set, as they are in GitHub Actions, with the digests shortened:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "findings.json",
      "digest": {
        "sha256": "c6ffb909...",
        "sha384": "a07d4d59...",
        "sha512": "5b82f331..."
      }
    }
  ],
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://jmotools.com/jmo-scan/v1@slsa/v1",
      "externalParameters": {
        "tools": ["trivy", "opengrep", "trufflehog"],
        "targets": []
      },
      "internalParameters": {
        "version": "1.1.1"
      },
      "resolvedDependencies": [
        {
          "name": "trivy",
          "uri": "https://github.com/aquasecurity/trivy",
          "annotations": {"version": "0.74.0", "category": "binary_tools", "critical": true}
        },
        {
          "name": "opengrep",
          "uri": "https://github.com/opengrep/opengrep",
          "annotations": {"version": "2.1.0", "category": "binary_tools", "critical": true}
        },
        {
          "name": "trufflehog",
          "uri": "https://github.com/trufflesecurity/trufflehog",
          "annotations": {"version": "3.100.1", "category": "binary_tools", "critical": true}
        }
      ]
    },
    "runDetails": {
      "builder": {
        "id": "https://github.com/myorg/myrepo",
        "version": {
          "jmo": "1.1.1",
          "python": "3.12.15"
        }
      },
      "metadata": {
        "invocationId": "24a6a009-b0a8-4967-b23a-c3e5ae213387",
        "startedOn": "2026-12-07T13:00:48.161161+00:00",
        "finishedOn": "2026-12-07T13:00:48.161174+00:00"
      }
    }
  }
}
```

In this file:

- `tools` is the list given to `--tools`, or the `tools` of a JSON file given to `--scan-args`; without either it is empty. `targets`, `threads` and `timeout` are filled only from the `repos`, `threads` and `timeout` of such a file.
- `resolvedDependencies` gives scanners such as these three the version that JMo pins for them in `versions.yaml`, whether or not that version is installed or was run.
- `startedOn` and `finishedOn` are the moments `jmo attest` ran, not the scan's.
- This example records no commit. `jmo attest` records a commit, that of `HEAD` at the moment `jmo attest` runs, only when `--scan-args` names a JSON file whose `repos` holds exactly one entry, and that entry is a folder for which `git -C <folder> rev-parse HEAD` prints a SHA-1 commit (a repository that uses SHA-256 records none), with a relative path read from the folder where `jmo attest` runs. `resolvedDependencies` then gains an entry such as `{"name": "scanned-source", "uri": "file://repo1", "digest": {"gitCommit": "ca0a311a57f693fe8807c76a226e450cb725951b"}}` for the commit of `HEAD`, and `externalParameters.source` holds the `branch` (`HEAD` when the checkout is detached) and, when a tag points at `HEAD`, the `tag`. With two entries in `repos`, a folder outside any repository, a repository without a commit, a name that is no folder, or without `--scan-args`, no commit is recorded, also with `GITHUB_ACTIONS=true` or `GITLAB_CI=true` set.
- `builder.id` is `https://github.com/` followed by the value of `GITHUB_REPOSITORY` when `GITHUB_ACTIONS=true` (`https://github.com/unknown/unknown` when that variable is missing); otherwise the value of `CI_PROJECT_URL` when `GITLAB_CI=true` (`https://gitlab.com/unknown/unknown` when that variable is missing); and otherwise JMo's own repository URL, `https://github.com/jimmy058910/jmo-security-repo`.

---

## Tamper Detection

**Advanced verification with multiple strategies:**

Timestamp anomaly and suspicious-pattern checks run automatically on every `jmo verify` invocation. Builder consistency and tool version rollback checks compare against prior runs and run only when `historical_attestations` is passed to `AttestationVerifier().verify(...)` in the Python API (not exposed on the CLI).

### Timestamp Anomaly Detection

| Anomaly | Description |
|---------|-------------|
| Future timestamps | Clock manipulation |
| Finish-before-start | Impossible condition |
| Impossible duration | >24h default |
| Stale attestations | >90 days default |

### Builder Consistency Checks

*Python API only — runs when `historical_attestations` is passed to `AttestationVerifier().verify(...)`.*

| Check | Detects |
|-------|---------|
| CI platform changes | GitHub -> GitLab |
| Builder version changes | Version mismatch (when configured with `TamperDetector(allow_builder_version_change=False)`) |
| Repository URL changes | Repo tampering |

### Tool Version Rollback Detection

*Python API only — runs when `historical_attestations` is passed to `AttestationVerifier().verify(...)`.*

- Critical tool downgrades (trivy, opengrep, trufflehog, syft)
- Bypass attack detection (reverting to vulnerable versions)

### Suspicious Patterns

- Empty findings with many tools run
- Findings count mismatch: the attestation declares another number of findings than the findings file holds. The check runs only when the attestation declares `externalParameters.findings_count`, and `jmo attest` does not write one
- Path traversal in subject names
- Missing required fields
- Localhost builder IDs

### Severity Levels

| Level | Meaning | Action |
|-------|---------|--------|
| CRITICAL | Definite attack | Fail verification immediately |
| HIGH | Strong indicator | Logged, verification continues |
| MEDIUM | Suspicious pattern | Logged |
| LOW | Minor anomaly | Logged |

### Example Verification Output

```bash
$ jmo verify findings.json --human-logs
INFO  13:00:48 ✅ Attestation verified successfully
INFO  13:00:48   Subject: findings.json
INFO  13:00:48   SHA256: c6ffb909...
INFO  13:00:48   Builder: https://github.com/myorg/myrepo
INFO  13:00:48   Build time: 2026-12-07T13:00:48.161174+00:00
WARN  13:00:48   Signature: NOT CHECKED - pass --cert-identity and --cert-oidc-issuer to check one
```

Output is written to `stderr` (JSON lines by default; `--human-logs` prints human-readable log lines). Non-CRITICAL tamper indicators are logged as `WARN` lines (for example `[MEDIUM] Attestation is 120 days old (possible replay attack)`); any `CRITICAL` indicator fails verification with exit code `1`.

---

## Keyless Signing (Sigstore)

### How It Works

1. **OIDC Token**: GitHub Actions/GitLab CI provides identity token
2. **Fulcio CA**: Issues short-lived certificate (10 minutes)
3. **Signing**: Creates signature bundle with certificate
4. **Rekor Log**: Uploads signature to public transparency log
5. **Verification**: Check signature + Rekor entry

### Requirements

- In CI: GitHub Actions with `id-token: write` permission
- In CI: GitLab CI with an `id_tokens:` entry that puts a token for the audience `sigstore` in `SIGSTORE_ID_TOKEN`
- JMo installed with the `attestation` extra: `pip install "jmo-security[attestation]"`
- No long-lived keys needed (keyless!)

### GitHub Actions Setup

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    if: github.event_name == 'push'
    permissions:
      contents: read
      id-token: write  # CRITICAL for Sigstore
    steps:
      - uses: actions/checkout@v7

      - name: Install JMo Security
        run: |
          pip install --user "jmo-security[attestation]"
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Scan with attestation
        run: |
          [ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }
          jmo scan --repo .
          jmo attest results/summaries/findings.json --sign
```

### GitLab CI Setup

```yaml
security-scan:
  image: python:3.12-slim
  id_tokens:
    SIGSTORE_ID_TOKEN:  # Required for Sigstore OIDC
      aud: sigstore
  before_script:
    - pip install "jmo-security[attestation]"
  script:
    - '[ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }'
    - jmo scan --repo .
    - jmo attest results/summaries/findings.json --sign
  artifacts:
    paths:
      - results/summaries/findings.json.att.json
      - results/summaries/findings.json.att.json.sigstore.json
    expire_in: 30 days
  only:
    - main
```

### Verification Workflow

```bash
# Verify signature + Rekor entry (--signature defaults to findings.json.att.json.sigstore.json)
jmo verify findings.json \
  --cert-identity you@example.com \
  --cert-oidc-issuer https://oauth2.sigstore.dev/auth \
  --rekor-check

# Output on stderr (with --human-logs; JSON lines by default):
# INFO  13:00:48 ✅ Attestation verified successfully
# INFO  13:00:48   Subject: findings.json
# INFO  13:00:48   SHA256: c6ffb909...
# INFO  13:00:48   Builder: https://github.com/myorg/myrepo
# INFO  13:00:48   Build time: 2026-12-07T13:00:48.161174+00:00
# INFO  13:00:48   Signature: verified (findings.json.att.json.sigstore.json)
# INFO  13:00:48   Rekor entry: https://rekor.sigstore.dev/api/v1/log/entries?logIndex=<log_index>
```

---

## Docker Integration

In the image the working folder is `/scan`, and each `docker run` runs one `jmo` command: scanning and attesting are two runs. A scan does not clear its results folder, and writes `summaries/findings.json` only when `json` is among its outputs (it is by default), so start these examples with a new or empty `results` folder: then the file you attest is this scan's.

### Volume Mounts (Critical)

```bash
# The scan writes /scan/results, which is $PWD/results on the host
docker run --rm \
  -v $PWD:/scan \
  ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan && \
docker run --rm \
  -v $PWD:/scan \
  ghcr.io/jimmy058910/jmo-security:latest attest /scan/results/summaries/findings.json

# Attestation written to: $PWD/results/summaries/findings.json.att.json
```

### Docker with a Project jmo.yml (No Signing)

```bash
# jmo.yml in project root: the scan reads it as /scan/jmo.yml.
# If it sets outputs, they must include json, or no findings.json is written to attest.
docker run --rm \
  -v $PWD:/scan \
  ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan && \
docker run --rm \
  -v $PWD:/scan \
  ghcr.io/jimmy058910/jmo-security:latest attest /scan/results/summaries/findings.json

# No jmo.yml setting writes an attestation: the second docker run does
```

### Docker in GitHub Actions (No Signing)

```yaml
- name: Scan with Docker + attestation
  run: |
    [ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }
    # The runner's user is not the image's (uid 1000), which could not write into the checkout
    docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp \
      -v $PWD:/scan \
      ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan
    docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp \
      -v $PWD:/scan \
      ghcr.io/jimmy058910/jmo-security:latest attest /scan/results/summaries/findings.json
```

The image does not hold the `sigstore` package that `--sign` needs, so the attestation it writes is unsigned. To sign, install JMo with `pip install "jmo-security[attestation]"` and run `jmo attest` with `--sign` outside the container, as in the [workflow examples](examples/attestation-workflows.md#github-actions-workflows).

---

## Use Cases

These examples are run by hand, and signing needs JMo installed with `pip install "jmo-security[attestation]"`. A scan does not clear its results folder, and writes `summaries/findings.json` only when `json` is among its outputs (it is by default), so run them with a new or empty `results` folder: then the file you attest is this scan's.

### 1. Compliance Audits (SOC 2, ISO 27001)

```bash
# Scan, then attest and sign the findings, then package the findings and attestations for auditors
jmo scan --repo . && \
  jmo attest results/summaries/findings.json --sign && \
  tar czf attestations-q4-2025.tar.gz results/summaries/findings.json results/summaries/*.att.json results/summaries/*.sigstore.json

# Auditor verification (independent, after extracting the archive)
jmo verify results/summaries/findings.json \
  --cert-identity you@example.com \
  --cert-oidc-issuer https://oauth2.sigstore.dev/auth \
  --rekor-check
```

### 2. Supply Chain Security (SBOM + Attestation)

```bash
# Scan the image with syft + trivy, then attest and sign the findings
jmo scan --image myapp:latest --tools syft trivy && \
  jmo attest results/summaries/findings.json --tools syft trivy --sign

# The attestation records:
#   - When jmo attest ran (startedOn, finishedOn), not when the scan ran
#   - The tools named to jmo attest (syft, trivy), with the versions JMo pins for them
#   - The findings file by its digests (subject), not the image
# The signature bundle adds who signed (the identity in its Sigstore certificate)
```

### 3. Regression Prevention (Historical Comparison)

The `jmo verify` CLI validates a single attestation only. To compare against prior attestations for builder changes or tool rollbacks, call `AttestationVerifier().verify(...)` with `historical_attestations`:

```python
import sys

from scripts.core.attestation.verifier import AttestationVerifier

result = AttestationVerifier().verify(
    "findings.json",
    "findings.json.att.json",
    historical_attestations=["previous-scans/prev.att.json"],
)

if not result.is_valid:
    print(result.error_message, file=sys.stderr)
    for indicator in result.tamper_indicators:
        print(f"{indicator.severity.value}: {indicator.description}", file=sys.stderr)
    sys.exit(1)

# Detects (in addition to single-attestation digest, timestamp, and pattern checks):
#   - Tool rollback attacks (trivy, opengrep, trufflehog, syft downgrades)
#   - Builder ID changes (GitHub -> GitLab)
```

### 4. Multi-Organization Trust (Open Source Projects)

```bash
# Maintainer generates attestation (review findings.json before you commit it: it can hold paths of the machine that made it)
jmo scan --repo . && \
  jmo attest results/summaries/findings.json --sign && \
  git add results/summaries/findings.json results/summaries/findings.json.att.json results/summaries/findings.json.att.json.sigstore.json && \
  git commit -m "chore: add scan attestation"

# Downstream consumer verifies
git clone https://github.com/org/project
cd project
jmo verify results/summaries/findings.json \
  --cert-identity maintainer@example.com \
  --cert-oidc-issuer https://oauth2.sigstore.dev/auth \
  --rekor-check

# Rekor provides:
#   - Independent timestamp proof
#   - Non-repudiation (cannot backdate)
#   - Public audit log
```

A checkout that holds these committed files has a `results` folder, so the check line of the CI jobs above stops the job there.

---

## Performance

### Attestation Generation

| Operation | Time |
|-----------|------|
| Provenance only, no tools named | <50ms for a findings file of about 100 KB; a larger file takes longer to hash (0.16-0.24s for 18 MB) |
| Provenance only, three tools named | 0.14-0.9s on a busy machine, of which 0.07-0.2s is processor time: JMo then reads its tool registry |
| With Sigstore signing | <5s |
| Overhead | ~2% of total scan time |

### Verification

| Operation | Time |
|-----------|------|
| Digest verification | <10ms |
| Full verification | <100ms |
| With Rekor check | <500ms (network latency) |
| Tamper detection (cross-run) | <200ms (Python API only; requires `historical_attestations`) |

Cross-run builder-consistency and tool-rollback checks require passing `historical_attestations=[...]` to `AttestationVerifier().verify(...)` in the Python API and are not available through the `jmo verify` CLI (which always runs single-attestation digest, statement-structure, timestamp-anomaly, and suspicious-pattern checks).

### Storage

| Item | Size |
|------|------|
| Attestation file | ~1-5 KB (provenance): about 1 KB with no tools named, 2 KB with three, 5 KB with fourteen |
| Signature bundle | ~10-20 KB (certificate chain) |
| Multi-hash digests | 3x hash algorithms (defense-in-depth) |

---

## Troubleshooting

### "Signing failed"

- Ensure `id-token: write` permission in GitHub Actions
- Ensure the `id_tokens:` entry for `SIGSTORE_ID_TOKEN` in the GitLab CI job, as in [GitLab CI Setup](#gitlab-ci-setup)

### "Rekor check could not complete"

- Check Rekor status: `https://status.sigstore.dev`
- Retry once the service recovers (`jmo attest` and `jmo verify` use the production Rekor endpoint)
- Skip live Rekor lookup: omit `--rekor-check` (offline bundle verification still checks the bundle's embedded certificate chain and log entry)

### "Signature verification failed"

- Ensure signature bundle path is correct (`--signature findings.json.att.json.sigstore.json`, the default when omitted)
- Confirm `--cert-identity` and `--cert-oidc-issuer` match the signer's certificate (Fulcio certificates are short-lived and verified against the Rekor timestamp, not the current clock)
- Verify with Sigstore directly: `sigstore verify identity --offline --bundle findings.json.att.json.sigstore.json --cert-identity <IDENTITY> --cert-oidc-issuer <ISSUER> findings.json.att.json`

### "CRITICAL tamper detected"

| Indicator | Meaning |
|-----------|---------|
| Digest mismatch (printed as `Subject digest mismatch`) | findings.json modified after attestation |
| Finish-before-start | Clock manipulation or corrupted attestation |
| Tool rollback | Security bypass attempt (critical tool downgraded; Python API with `historical_attestations`) |
| Builder change | CI environment inconsistency (Python API with `historical_attestations`) |

### "Attestation not found"

- Check output path: `ls results/summaries/*.att.json`
- A scan never writes an attestation by itself: run `jmo attest` on its findings file after it
- Docker: by default a scan writes `/scan/results`, which is `results` in the folder mounted at `/scan`

---

## Related Documentation

- [Historical Storage Guide](HISTORY_GUIDE.md) - Database storage for scan results
- [Trend Analysis Guide](TRENDS_GUIDE.md) - Statistical trend analysis over time
- [Machine-Readable Diffs Guide](DIFF_GUIDE.md) - Compare two scans
- [Results Guide](RESULTS_GUIDE.md) - Understanding scan output formats
- [CI/CD Integration](USER_GUIDE.md#cicd-pipeline-integration-strategy) - CI/CD integration help
- [Attestation Workflows Examples](examples/attestation-workflows.md) - Complete workflow examples
- [User Guide](USER_GUIDE.md) - Complete reference documentation
