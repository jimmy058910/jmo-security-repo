# SLSA Attestation Workflows

Complete examples for SLSA attestation in different deployment scenarios.

## Table of Contents

- [GitHub Actions Workflows](#github-actions-workflows)
- [GitLab CI Workflows](#gitlab-ci-workflows)
- [Docker Workflows](#docker-workflows)
- [Multi-Stage Pipelines](#multi-stage-pipelines)
- [Compliance Scenarios](#compliance-scenarios)
- [Verification Workflows](#verification-workflows)

## GitHub Actions Workflows

### Basic Scan with Attestation

```yaml
# .github/workflows/security-scan.yml
name: Security Scan

on:
  push:
    branches: [main, develop]
  schedule:
    - cron: '0 2 * * 1'  # Weekly on Monday 2 AM

jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write  # CRITICAL for Sigstore OIDC

    steps:
      - name: Checkout code
        uses: actions/checkout@v7
        with:
          fetch-depth: 0  # Full history for attribution

      - name: Install JMo Security
        run: |
          pip install --user "jmo-security[attestation]"
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Run security scan
        run: |
          [ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }
          jmo scan --repo .
          jmo attest results/summaries/findings.json --sign

      - name: Upload attestations
        uses: actions/upload-artifact@v7
        with:
          name: security-attestations-${{ github.sha }}
          path: |
            results/summaries/findings.json
            results/summaries/findings.json.att.json
            results/summaries/findings.json.att.json.sigstore.json
          retention-days: 90

      - name: Upload scan results
        uses: actions/upload-artifact@v7
        with:
          name: security-results-${{ github.sha }}
          path: results/summaries/
          retention-days: 30
```

The first line of the scan step stops the job when a `results` folder came with the checkout: a scan does not clear its results folder, and writes `summaries/findings.json` only when `json` is among its outputs, so without that line `jmo attest` could sign a findings file that this scan did not write.

### Multi-Target Scan with Attestation

```yaml
# .github/workflows/comprehensive-security.yml
name: Comprehensive Security Scan

on:
  push:
    branches: [main]
  workflow_dispatch:

jobs:
  comprehensive-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      packages: read  # For pulling private images

    steps:
      - name: Checkout code
        uses: actions/checkout@v7

      - name: Log in to GitHub Container Registry
        uses: docker/login-action@v4
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}

      - name: Install JMo Security
        run: |
          pip install --user "jmo-security[attestation]"
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Scan repository + images + IaC
        run: |
          [ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }
          jmo scan \
            --repo . \
            --image ghcr.io/${{ github.repository }}/app:latest \
            --terraform-state infrastructure/main.tf \
            --url https://staging.example.com
          jmo attest results/summaries/findings.json --sign

      - name: Verify attestations
        env:
          CERT_IDENTITY: https://github.com/${{ github.workflow_ref }}
        run: |
          jmo verify \
            results/summaries/findings.json \
            --cert-identity "$CERT_IDENTITY" \
            --cert-oidc-issuer https://token.actions.githubusercontent.com \
            --rekor-check

      - name: Store attestations long-term
        uses: actions/upload-artifact@v7
        with:
          name: attestations-${{ github.sha }}
          path: |
            results/summaries/*.att.json
            results/summaries/*.sigstore.json
          retention-days: 180  # 6 months, in a private repository: a public one keeps at most 90 days
```

### PR Comment with Attestation Verification

The workflow has two jobs: `scan` checks out the pull request and scans it with read access only, and `security-check`, the job that asks for the signing permission, never checks out the pull request's files but signs the findings file that `scan` uploaded.

```yaml
# .github/workflows/pr-security-check.yml
name: PR Security Check

on:
  pull_request:
    branches: [main]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read

    steps:
      - name: Checkout PR branch
        uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}

      - name: Install JMo Security
        run: |
          pip install --user jmo-security
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Scan PR branch
        run: |
          [ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }
          jmo scan --repo . --tools trufflehog opengrep trivy

      - name: Upload findings
        uses: actions/upload-artifact@v7
        with:
          name: pr-findings
          path: results/summaries/findings.json

  security-check:
    needs: scan
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      pull-requests: write  # For PR comments

    steps:
      - name: Install JMo Security
        run: |
          pip install --user "jmo-security[attestation]"
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Download findings
        uses: actions/download-artifact@v8
        with:
          name: pr-findings
          path: results/summaries/

      - name: Attest and sign the findings
        run: |
          jmo attest results/summaries/findings.json --tools trufflehog opengrep trivy --sign

      - name: Verify attestation
        id: verify
        env:
          CERT_IDENTITY: https://github.com/${{ github.workflow_ref }}
        run: |
          set -o pipefail
          jmo verify \
            results/summaries/findings.json \
            --cert-identity "$CERT_IDENTITY" \
            --cert-oidc-issuer https://token.actions.githubusercontent.com \
            --rekor-check 2>&1 | tee verification-result.txt

      - name: Upload attestation
        uses: actions/upload-artifact@v7
        with:
          name: pr-attestation
          path: |
            results/summaries/findings.json.att.json
            results/summaries/findings.json.att.json.sigstore.json
          retention-days: 90

      - name: Post verification status to PR
        uses: actions/github-script@v9
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          script: |
            const fs = require('fs');
            const verification = fs.readFileSync('verification-result.txt', 'utf8');
            const bundle = JSON.parse(
              fs.readFileSync('results/summaries/findings.json.att.json.sigstore.json', 'utf8')
            );
            const logIndex = bundle.verificationMaterial.tlogEntries[0].logIndex;

            const body = `## 🔒 Security Scan Attestation

            **Status:** ✅ Verified

            \`\`\`
            ${verification}
            \`\`\`

            **Rekor Entry:** https://rekor.sigstore.dev/api/v1/log/entries?logIndex=${logIndex}
            **Builder:** \`https://github.com/${{ github.repository }}\`
            **Commit:** \`${{ github.event.pull_request.head.sha }}\`

            📦 Attestation artifacts stored for 90 days.
            `;

            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: body
            });
```

## GitLab CI Workflows

### Basic Scan with Attestation

```yaml
# .gitlab-ci.yml
security-scan:
  stage: test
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
      - results/summaries/findings.json
      - results/summaries/findings.json.att.json
      - results/summaries/findings.json.att.json.sigstore.json
      - results/summaries/findings.sarif
    reports:
      sarif: results/summaries/findings.sarif
    expire_in: 90 days
  only:
    - main
```

The `sarif:` report needs GitLab 19.2 or newer on the Ultimate tier. On other tiers the file is kept as an ordinary artifact, by `paths:`.

### Multi-Stage with Verification

```yaml
# .gitlab-ci.yml
stages:
  - scan
  - verify
  - deploy

security-scan:
  stage: scan
  image: python:3.12-slim
  id_tokens:
    SIGSTORE_ID_TOKEN:  # Required for Sigstore OIDC
      aud: sigstore
  before_script:
    - pip install "jmo-security[attestation]"
  script:
    - '[ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }'
    - |
      jmo scan \
        --repo . \
        --image $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
    - jmo attest results/summaries/findings.json --sign
  artifacts:
    paths:
      - results/summaries/
    expire_in: 30 days

attestation-verify:
  stage: verify
  image: python:3.12-slim
  dependencies:
    - security-scan
  before_script:
    - pip install "jmo-security[attestation]"
  script:
    # GitLab OIDC signing/verification was not tested live; replace --cert-identity
    # with the ci_config_ref_uri claim from your GitLab OIDC token.
    - |
      jmo verify \
        results/summaries/findings.json \
        --cert-identity "https://gitlab.com/ORG/REPO//.gitlab-ci.yml@refs/heads/main" \
        --cert-oidc-issuer https://gitlab.com \
        --rekor-check
  only:
    - main

deploy:
  stage: deploy
  dependencies:
    - attestation-verify
  script:
    - echo "Deploying with verified attestation..."
    - ./deploy.sh
  only:
    - main
  when: on_success
```

## Docker Workflows

In the image the working folder is `/scan`, so a scan of the folder mounted there writes `/scan/results`, which is `results` in that folder on the host. Each `docker run` runs one `jmo` command: scanning and attesting are two runs. A scan does not clear its results folder, and writes `summaries/findings.json` only when `json` is among its outputs (it is by default), so run these examples with a new or empty `results` folder: then the file you attest is this scan's.

### Standalone Docker Scan

```bash
#!/bin/bash
# scan-with-attestation.sh
set -e

docker run --rm \
  -v $PWD:/scan \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan

docker run --rm \
  -v $PWD:/scan \
  ghcr.io/jimmy058910/jmo-security:latest \
  attest /scan/results/summaries/findings.json

echo "Attestation generated: results/summaries/findings.json.att.json"

# Verify locally
docker run --rm \
  -v $PWD/results:/results \
  ghcr.io/jimmy058910/jmo-security:latest \
  verify /results/summaries/findings.json
```

### Docker in CI (No Signing)

```bash
#!/bin/bash
# github-actions-docker-scan.sh
set -e

[ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }

# A GitHub runner's user is not the image's (uid 1000), which could not write into the checkout
docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp \
  -v $PWD:/scan \
  ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan

docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp \
  -v $PWD:/scan \
  ghcr.io/jimmy058910/jmo-security:latest \
  attest /scan/results/summaries/findings.json

echo "Unsigned attestation: results/summaries/findings.json.att.json"
```

The image does not hold the `sigstore` package that `--sign` needs, so the attestation it writes is unsigned. To sign, install JMo with `pip install "jmo-security[attestation]"` and run `jmo attest` with `--sign` outside the container, as in the [GitHub Actions workflows](#github-actions-workflows) above.

### Docker Compose with Attestation

```yaml
# docker-compose.security.yml
version: '3.8'

services:
  jmo-scan:
    image: ghcr.io/jimmy058910/jmo-security:latest
    command: scan --repo /scan
    volumes:
      - ./:/scan
```

A compose service runs one `jmo` command, so this service only scans. Run it, then write the attestation with a second command in the same service:

```bash
docker compose -f docker-compose.security.yml run --rm jmo-scan && \
  docker compose -f docker-compose.security.yml run --rm jmo-scan attest /scan/results/summaries/findings.json
```

## Multi-Stage Pipelines

### Nightly Scan with Attestation Archive

The `jmo verify` CLI verifies the current attestation (digest, signature, Rekor entry, and built-in timestamp/pattern checks). For cross-run builder-consistency or tool-rollback comparison against archived attestations, call `AttestationVerifier().verify(..., historical_attestations=[...])` via the Python API.

```yaml
# .github/workflows/nightly-scan.yml
name: Nightly Security Scan

on:
  schedule:
    - cron: '0 2 * * *'  # Daily at 2 AM
  workflow_dispatch:

jobs:
  nightly-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      issues: write  # For the issue on a failure

    steps:
      - name: Checkout code
        uses: actions/checkout@v7

      - name: Install JMo Security
        run: |
          pip install --user "jmo-security[attestation]"
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Run scan
        run: |
          [ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }
          jmo scan --repo .
          jmo attest results/summaries/findings.json --sign

      - name: Verify attestation
        env:
          CERT_IDENTITY: https://github.com/${{ github.workflow_ref }}
        run: |
          jmo verify \
            results/summaries/findings.json \
            --cert-identity "$CERT_IDENTITY" \
            --cert-oidc-issuer https://token.actions.githubusercontent.com \
            --rekor-check

      - name: Archive attestation
        run: |
          mkdir -p attestation-history
          cp results/summaries/findings.json.att.json \
             attestation-history/$(date +%Y-%m-%d).att.json

      - name: Upload archived attestations
        uses: actions/upload-artifact@v7
        with:
          name: attestation-history
          path: attestation-history/
          retention-days: 365  # In a private repository: a public one keeps at most 90 days

      - name: Send notification on verification failure
        if: failure()
        uses: actions/github-script@v9
        with:
          script: |
            github.rest.issues.create({
              owner: context.repo.owner,
              repo: context.repo.repo,
              title: '🚨 CRITICAL: Security scan attestation verification failed',
              body: 'Nightly scan attestation verification failed. Review workflow logs immediately.',
              labels: ['security', 'critical']
            })
```

### Release Pipeline with Attestation

````yaml
# .github/workflows/release.yml
name: Release with Attestation

on:
  push:
    tags:
      - 'v*'

jobs:
  security-audit:
    runs-on: ubuntu-latest
    permissions:
      contents: write  # To create the release
      id-token: write

    steps:
      - name: Checkout tag
        uses: actions/checkout@v7
        with:
          ref: ${{ github.ref }}

      - name: Install JMo Security
        run: |
          pip install --user "jmo-security[attestation]"
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Run release security audit
        run: |
          [ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }
          jmo scan \
            --repo . \
            --image ghcr.io/${{ github.repository }}:${{ github.ref_name }}
          jmo attest results/summaries/findings.json --sign

      - name: Verify attestation
        env:
          CERT_IDENTITY: https://github.com/${{ github.workflow_ref }}
        run: |
          jmo verify \
            results/summaries/findings.json \
            --cert-identity "$CERT_IDENTITY" \
            --cert-oidc-issuer https://token.actions.githubusercontent.com \
            --rekor-check

      - name: Create release with attestation
        uses: softprops/action-gh-release@v3
        with:
          files: |
            results/summaries/findings.json
            results/summaries/findings.json.att.json
            results/summaries/findings.json.att.json.sigstore.json
          body: |
            ## Security Attestation

            This release includes SLSA Level 2 attestation:

            - **Provenance:** [findings.json.att.json](./findings.json.att.json)
            - **Signature Bundle:** [findings.json.att.json.sigstore.json](./findings.json.att.json.sigstore.json)
            - **Rekor Entry:** https://rekor.sigstore.dev/api/v1/log/entries?logIndex=<log_index>

            Verify with:
            ```bash
            jmo verify findings.json \
              --cert-identity "https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/tags/v1.0.0" \
              --cert-oidc-issuer https://token.actions.githubusercontent.com \
              --rekor-check
            ```

````

## Compliance Scenarios

### SOC 2 Audit Trail

The script stops at the first command that fails (`set -e`), and its signing needs JMo installed with `pip install "jmo-security[attestation]"`. A scan does not clear its results folder, and writes `summaries/findings.json` only when `json` is among its outputs (it is by default), so start with no `compliance-scans` folder, or an empty one: then each file attested is this run's scan.

```bash
#!/bin/bash
# quarterly-compliance-audit.sh
set -e

# Generate attestations for Q4 2025
for repo in project-a project-b project-c; do
  echo "Scanning $repo..."

  jmo scan \
    --repo ~/repos/$repo \
    --results-dir compliance-scans/$repo
  jmo attest compliance-scans/$repo/summaries/findings.json --sign

  # Verify immediately
  jmo verify \
    compliance-scans/$repo/summaries/findings.json \
    --cert-identity you@example.com \
    --cert-oidc-issuer https://oauth2.sigstore.dev/auth \
    --rekor-check
done

# Package for auditors
tar czf attestations-q4-2025.tar.gz \
  compliance-scans/*/summaries/findings.json \
  compliance-scans/*/summaries/findings.json.att.json \
  compliance-scans/*/summaries/findings.json.att.json.sigstore.json

echo "Compliance package: attestations-q4-2025.tar.gz"
echo "Auditors can verify independently with jmo verify"
```

### PCI DSS Supply Chain Verification

```yaml
# .github/workflows/pci-compliance.yml
name: PCI DSS Supply Chain Compliance

on:
  schedule:
    - cron: '0 0 1 * *'  # Monthly on 1st
  workflow_dispatch:

jobs:
  pci-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write

    steps:
      - name: Checkout code
        uses: actions/checkout@v7

      - name: Install JMo Security
        run: |
          pip install --user "jmo-security[attestation]"
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Run PCI-focused scan
        run: |
          [ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }
          jmo scan \
            --repo . \
            --image ${{ secrets.PAYMENT_APP_IMAGE }} \
            --url https://payment-api.example.com
          jmo attest results/summaries/findings.json --sign

      - name: Verify attestation
        env:
          CERT_IDENTITY: https://github.com/${{ github.workflow_ref }}
        run: |
          jmo verify \
            results/summaries/findings.json \
            --cert-identity "$CERT_IDENTITY" \
            --cert-oidc-issuer https://token.actions.githubusercontent.com \
            --rekor-check

      - name: Extract PCI DSS report
        run: |
          # PCI_DSS_COMPLIANCE.md generated by jmo report
          cat results/summaries/PCI_DSS_COMPLIANCE.md > pci-compliance-report.md

      - name: Store compliance evidence
        uses: actions/upload-artifact@v7
        with:
          name: pci-compliance-${{ github.run_number }}
          path: |
            results/summaries/findings.json
            results/summaries/findings.json.att.json
            results/summaries/findings.json.att.json.sigstore.json
            pci-compliance-report.md
          retention-days: 400  # The most GitHub keeps, in a private repository: a public one keeps at most 90 days
```

To keep the evidence longer than that, copy it to storage of your own.

## Verification Workflows

### Independent Third-Party Verification

```bash
#!/bin/bash
# verify-vendor-scan.sh
set -e

# Download attestations from vendor
curl -fsSLO https://vendor.example.com/scans/findings.json
curl -fsSLO https://vendor.example.com/scans/findings.json.att.json
curl -fsSLO https://vendor.example.com/scans/findings.json.att.json.sigstore.json

# Verify attestation integrity, signature, and Rekor log entry
jmo verify \
  findings.json \
  --cert-identity security@vendor.example.com \
  --cert-oidc-issuer https://oauth2.sigstore.dev/auth \
  --rekor-check

# Check Rekor transparency log independently
REKOR_LOG_INDEX=$(jq -er '.verificationMaterial.tlogEntries[0].logIndex' findings.json.att.json.sigstore.json)
curl -fsS "https://rekor.sigstore.dev/api/v1/log/entries?logIndex=${REKOR_LOG_INDEX}"

echo "✅ Vendor attestation verified independently"
```

### Automated Regression Detection

As in the pull request example above, the workflow has two jobs: `scan` checks out the pull request and scans it with read access only, and `regression-check`, the job that asks for the signing permission, never checks out the pull request's files but signs the findings file that `scan` uploaded.

The rollback check compares with an attestation from the `main` branch. For that, change two things in [`security-scan.yml`](#basic-scan-with-attestation) above. Name the tools when it attests, because that workflow's attestation otherwise holds no tool versions:

```bash
jmo attest results/summaries/findings.json --sign --tools trufflehog opengrep trivy
```

And add a step that uploads the attestation under the name that the check downloads:

```yaml
      - name: Upload baseline attestation
        uses: actions/upload-artifact@v7
        with:
          name: main-branch-attestation
          path: results/summaries/findings.json.att.json
```

The workflow for pull requests:

```yaml
# .github/workflows/regression-detection.yml
name: Security Regression Detection

on:
  pull_request:
    branches: [main]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read

    steps:
      - name: Checkout PR branch
        uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}

      - name: Install JMo Security
        run: |
          pip install --user jmo-security
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Scan PR branch
        run: |
          [ ! -e results ] || { echo "results/ exists before the scan, refusing to attest it"; exit 1; }
          jmo scan --repo .

      - name: Upload findings
        uses: actions/upload-artifact@v7
        with:
          name: pr-findings
          path: results/summaries/findings.json

  regression-check:
    needs: scan
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      pull-requests: write

    steps:
      - name: Install JMo Security
        run: |
          pip install --user "jmo-security[attestation]"
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Download findings
        uses: actions/download-artifact@v8
        with:
          name: pr-findings
          path: results/summaries/

      - name: Attest and sign the findings
        run: |
          jmo attest results/summaries/findings.json --sign --tools trufflehog opengrep trivy

      - name: Download main branch attestation
        uses: dawidd6/action-download-artifact@v28
        with:
          workflow: security-scan.yml
          branch: main
          name: main-branch-attestation
          path: baseline-attestations/

      - name: Verify current attestation
        id: verify
        env:
          CERT_IDENTITY: https://github.com/${{ github.workflow_ref }}
        run: |
          set -o pipefail
          # jmo verify validates the current attestation only; cross-run tool
          # version comparison runs in the next step (or via the Python API).
          jmo verify \
            results/summaries/findings.json \
            --cert-identity "$CERT_IDENTITY" \
            --cert-oidc-issuer https://token.actions.githubusercontent.com \
            --rekor-check 2>&1 | tee regression-report.txt

      - name: Check for tool rollback
        run: |
          # Extract tool versions from current attestation
          CURRENT_TRIVY=$(jq -r '.predicate.buildDefinition.resolvedDependencies[] | select(.name == "trivy") | .annotations.version // empty' results/summaries/findings.json.att.json)

          # Extract tool versions from baseline
          BASELINE_TRIVY=$(jq -r '.predicate.buildDefinition.resolvedDependencies[] | select(.name == "trivy") | .annotations.version // empty' baseline-attestations/findings.json.att.json)

          echo "Current: ${CURRENT_TRIVY:-none}"
          echo "Baseline: ${BASELINE_TRIVY:-none}"

          # Compare versions (simplified - use semver in production)
          if [[ -n "$CURRENT_TRIVY" && -n "$BASELINE_TRIVY" && "$CURRENT_TRIVY" < "$BASELINE_TRIVY" ]]; then
            echo "::error::Tool rollback detected: trivy downgraded"
            exit 1
          fi

      - name: Post regression analysis to PR
        uses: actions/github-script@v9
        with:
          script: |
            const fs = require('fs');
            const report = fs.readFileSync('regression-report.txt', 'utf8');

            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: `## 🔍 Security Regression Analysis\n\n\`\`\`\n${report}\n\`\`\`\n\n✅ No tool rollback detected.`
            });
```

## Additional Resources

- **SLSA Specification:** <https://slsa.dev>
- **Sigstore Documentation:** <https://docs.sigstore.dev>
- **Rekor Transparency Log:** <https://rekor.sigstore.dev>
- **in-toto Attestation Framework:** <https://in-toto.io>
- **JMo Security USER_GUIDE.md:** [SLSA Attestation Section](../USER_GUIDE.md#slsa-attestation)
