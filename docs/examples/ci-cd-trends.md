# CI/CD Integration with Trend Analysis

This guide demonstrates how to integrate JMo Security trend analysis into various CI/CD platforms for continuous security monitoring.

## Table of Contents

- [Overview](#overview)
- [GitHub Actions](#github-actions)
  - [Basic Workflow](#basic-workflow)
  - [Multi-Branch Strategy](#multi-branch-strategy)
  - [Regression Gating](#regression-gating)
  - [Scheduled Audits](#scheduled-audits)
- [GitLab CI](#gitlab-ci)
  - [Basic Pipeline](#basic-pipeline)
  - [Merge Request Integration](#merge-request-integration)
  - [Environment-Specific Scans](#environment-specific-scans)
- [Jenkins](#jenkins)
  - [Declarative Pipeline](#declarative-pipeline)
  - [Scripted Pipeline](#scripted-pipeline)
  - [Multibranch Pipeline](#multibranch-pipeline)
- [Azure Pipelines](#azure-pipelines)
- [CircleCI](#circleci)
- [Best Practices](#best-practices)
- [Troubleshooting](#troubleshooting)

---

## Overview

Trend analysis in CI/CD enables:

- **Regression detection** - Block deployments on a rise in the CRITICAL count, or a rise of 3 or more in the HIGH count
- **Historical tracking** - Build security posture trends over time
- **Compliance reporting** - Generate audit-ready trend reports

**Key Requirements:**

1. **History database persistence** - Use caching or artifacts to preserve `.jmo/history.db`
2. **Branch isolation** - Separate trend data by branch to avoid contamination

The examples run JMo's image, which runs as the user `jmo` (uid 1000): uid 1000 must be able to write to each folder that a container writes to. JMo makes `.jmo/history.db` readable and writable by its owner only (mode `0600`), so a step that runs as another user cannot read it, a step that saves the folder in a cache included.

- The GitHub, Azure and CircleCI examples hand these folders to uid 1000 before the first container, and back to the user the job runs as before a step of the job reads them.
- The GitLab examples hand them to uid 1000 with `chown`, which their jobs can run as root, the user of the image `docker:latest`.
- The Jenkins examples each say what they assume.
- The single commands under [Best Practices](#best-practices) and [Troubleshooting](#troubleshooting) assume that uid 1000 can read and write the folders they mount.

The examples that pass `--branch` assume that the job checks out a named branch: a scan stores the branch that git reports for the scanned checkout, and `--branch` matches only the scans stored under that name. A detached checkout, which has a commit checked out and no branch, is stored under the name `HEAD`. Where your job makes one, leave `--branch` out if its history holds the scans of one branch only, as the first two GitHub examples and the GitLab examples do.

---

## GitHub Actions

### Basic Workflow

Scan on every push with trend analysis:

```yaml
name: Security Scan with Trends

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]

jobs:
  security:
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v7
        with:
          fetch-depth: 0

      # Restore history database from cache. A saved cache never changes, so each run
      # saves under a key of its own and starts from the newest earlier one of the branch
      - name: Restore JMo history cache
        uses: actions/cache@v6
        with:
          path: .jmo
          key: jmo-history-${{ github.repository }}-${{ github.ref_name }}-${{ github.run_id }}
          restore-keys: |
            jmo-history-${{ github.repository }}-${{ github.ref_name }}-

      # Run security scan
      - name: Run JMo Security scan
        run: |
          mkdir -p .jmo results reports
          sudo chown -R 1000 .jmo results reports  # the image runs as uid 1000
          docker run --rm \
            -v ${{ github.workspace }}:/scan \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            scan --repo /scan --results-dir /scan/results

      # Analyze trends
      - name: Analyze security trends
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends analyze --format terminal

      # Check for regressions (fail on a rise in the CRITICAL count, or a rise of 3 or more in the HIGH count, between the two newest stored scans)
      - name: Check for regressions
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends regressions --last 2 --fail-on-any

      # Export trend report
      - name: Export trend report
        if: always()
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            -v ${{ github.workspace }}/reports:/reports \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends analyze --export-html /reports/trends-report.html

      # The history database is readable by its owner alone: hand the folders back to
      # the runner's user, whose cache step reads it when the job ends. The upload
      # below reads the reports
      - name: Hand the folders back
        if: always()
        run: sudo chown -R "$(id -u)" .jmo results reports

      # Upload reports as artifacts
      - name: Upload trend report
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: security-trends-${{ github.ref_name }}
          path: reports/trends-report.html
          retention-days: 30
```

**Key Features:**

- Branch-specific cache keys for isolated trend data
- Full git history with `fetch-depth: 0`
- Regression gating with `--last 2 --fail-on-any`
- HTML report generation and artifact upload

### Multi-Branch Strategy

Track trends separately for `main`, `develop`, and feature branches:

```yaml
name: Multi-Branch Security Trends

on:
  push:
    branches: ['**']  # All branches
  pull_request:
    branches: [main, develop]

jobs:
  security:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0

      # Branch-specific cache
      - name: Restore history cache
        uses: actions/cache@v6
        with:
          path: .jmo
          key: jmo-history-${{ github.repository }}-${{ github.ref_name }}-${{ github.run_id }}
          restore-keys: |
            jmo-history-${{ github.repository }}-${{ github.ref_name }}-

      - name: Run scan
        run: |
          mkdir -p .jmo results
          sudo chown -R 1000 .jmo results  # the image runs as uid 1000
          docker run --rm \
            -v ${{ github.workspace }}:/scan \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            scan --repo /scan --results-dir /scan/results

      # Analyze the scans in this branch's cache
      - name: Analyze trends
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends analyze --last 10 --format terminal

      # Score history of this branch
      - name: Branch score history
        if: github.ref != 'refs/heads/main'
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends score

      # The history database is readable by its owner alone: hand the folders back to
      # the runner's user, whose cache step reads it when the job ends
      - name: Hand the folders back
        if: always()
        run: sudo chown -R "$(id -u)" .jmo results
```

**Cache Strategy:**

- **Primary key:** `jmo-history-{repo}-{branch}-{run id}` (new for each run: GitHub never changes a saved cache, so a fixed key would keep the first run's history only)
- **Restore keys:** Fallback to the branch's newest cache
- **Benefit:** Prevents cross-contamination between branches

### Regression Gating

Block deployments if security trends worsen:

```yaml
name: Security Gate

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  security-gate:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0

      - name: Restore history
        uses: actions/cache@v6
        with:
          path: .jmo
          key: jmo-history-${{ github.repository }}-main-${{ github.run_id }}
          restore-keys: |
            jmo-history-${{ github.repository }}-main-

      - name: Run scan
        run: |
          mkdir -p .jmo results
          sudo chown -R 1000 .jmo results  # the image runs as uid 1000
          docker run --rm \
            -v ${{ github.workspace }}:/scan \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            scan --repo /scan --results-dir /scan/results

      # CRITICAL: Fail on a rise in the CRITICAL count, or a rise of 3 or more in the HIGH count, between the two newest stored scans
      - name: Regression gate
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends regressions --last 2 --fail-on-any
        continue-on-error: false  # Fail build on regressions

      # Calculate security score (informational)
      - name: Security score
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends score --branch main --last 5 > score.txt

      # Post results to PR
      - name: Comment on PR
        if: github.event_name == 'pull_request'
        uses: actions/github-script@v9
        with:
          script: |
            const fs = require('fs');
            const score = fs.readFileSync('score.txt', 'utf8');
            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: `## 🔒 Security Trends\n\n${score}`
            });

      # The history database is readable by its owner alone: hand the folders back to
      # the runner's user, whose cache step reads it when the job ends
      - name: Hand the folders back
        if: always()
        run: sudo chown -R "$(id -u)" .jmo results
```

**Deployment Gate Logic:**

1. Run security scan
2. Check regressions with `trends regressions`
3. **FAIL build** on a rise in the CRITICAL count, or a rise of 3 or more in the HIGH count, between the two newest stored scans
4. Calculate security score (informational)
5. Post results to PR (optional)

### Scheduled Audits

Weekly trend analysis for compliance reporting:

```yaml
name: Weekly Security Audit

on:
  schedule:
    - cron: '0 2 * * 1'  # Every Monday at 2 AM UTC
  workflow_dispatch:  # Manual trigger

jobs:
  audit:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0

      - name: Restore history
        uses: actions/cache@v6
        with:
          path: .jmo
          key: jmo-history-${{ github.repository }}-main-${{ github.run_id }}
          restore-keys: |
            jmo-history-${{ github.repository }}-main-

      - name: Run comprehensive scan
        run: |
          mkdir -p .jmo results reports
          sudo chown -R 1000 .jmo results reports  # the image runs as uid 1000
          docker run --rm \
            -v ${{ github.workspace }}:/scan \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            ghcr.io/jimmy058910/jmo-security:latest \
            scan --repo /scan --results-dir /scan/results

      # Generate comprehensive trend analysis
      - name: Generate trend report
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            -v ${{ github.workspace }}/reports:/reports \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends analyze --branch main --days 365 --export-html /reports/weekly-audit.html

      # Export for monitoring systems
      - name: Export Prometheus metrics
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/.jmo:/scan/.jmo \
            -v ${{ github.workspace }}/reports:/reports \
            ghcr.io/jimmy058910/jmo-security:latest \
            trends analyze --export-prometheus /reports/metrics.prom

      # The history database is readable by its owner alone: hand the folders back to
      # the runner's user, whose cache step reads it when the job ends. The upload
      # below reads the reports
      - name: Hand the folders back
        if: always()
        run: sudo chown -R "$(id -u)" .jmo results reports

      # Upload comprehensive audit package
      - name: Upload audit reports
        uses: actions/upload-artifact@v7
        with:
          name: weekly-security-audit-${{ github.run_number }}
          path: reports/
          retention-days: 365  # Keep for 1 year (compliance): private repositories only, a public one allows 90 at most
```

**Audit Features:**

- Weekly schedule (adjustable)
- Full scan (every applicable scanner)
- 52-week trend analysis (1 year)
- Prometheus metrics export
- 365-day artifact retention (private repositories; GitHub allows 90 days at most in a public one)

---

## GitLab CI

### Basic Pipeline

`.gitlab-ci.yml`:

```yaml
stages:
  - scan
  - analyze

variables:
  DOCKER_DRIVER: overlay2
  JMO_IMAGE: ghcr.io/jimmy058910/jmo-security:latest

security-scan:
  stage: scan
  image: docker:latest
  services:
    - docker:dind
  cache:
    key: jmo-history-${CI_PROJECT_ID}-${CI_COMMIT_REF_NAME}
    paths:
      - .jmo/
  script:
    - mkdir -p .jmo results
    - chown -R 1000 .jmo results  # the image runs as uid 1000
    # Run scan
    - |
      docker run --rm \
        -v $PWD:/scan \
        -v $PWD/.jmo:/scan/.jmo \
        $JMO_IMAGE \
        scan --repo /scan --results-dir /scan/results
  artifacts:
    paths:
      - results/summaries/
    expire_in: 30 days

trend-analysis:
  stage: analyze
  image: docker:latest
  services:
    - docker:dind
  dependencies:
    - security-scan
  cache:
    key: jmo-history-${CI_PROJECT_ID}-${CI_COMMIT_REF_NAME}
    paths:
      - .jmo/
    policy: pull  # Read-only
  script:
    - mkdir -p .jmo reports
    - chown -R 1000 .jmo reports  # the image runs as uid 1000
    # Analyze trends
    - |
      docker run --rm \
        -v $PWD/.jmo:/scan/.jmo \
        $JMO_IMAGE \
        trends analyze --format terminal
    # Check regressions
    - |
      docker run --rm \
        -v $PWD/.jmo:/scan/.jmo \
        $JMO_IMAGE \
        trends regressions --last 2 --fail-on-any
    # Export HTML report
    - |
      docker run --rm \
        -v $PWD/.jmo:/scan/.jmo \
        -v $PWD/reports:/reports \
        $JMO_IMAGE \
        trends analyze --export-html /reports/trends.html
  artifacts:
    paths:
      - reports/trends.html
    expire_in: 90 days
```

**GitLab Features:**

- Two-stage pipeline (scan → analyze)
- Project-specific cache keys
- DinD (Docker-in-Docker) for nested containers
- 90-day trend report retention

### Merge Request Integration

Add MR-specific trend analysis:

```yaml
mr-security-check:
  stage: analyze
  image: docker:latest
  services:
    - docker:dind
  only:
    - merge_requests
  cache:
    key: jmo-history-${CI_PROJECT_ID}-${CI_MERGE_REQUEST_TARGET_BRANCH_NAME}
    paths:
      - .jmo/
    policy: pull
  script:
    - apk add --no-cache curl jq  # the image docker:latest has neither
    - mkdir -p .jmo
    - chown -R 1000 .jmo  # the image runs as uid 1000
    # Score history of the target branch, from its cache (this job runs no scan)
    - |
      docker run --rm \
        -v $PWD/.jmo:/scan/.jmo \
        $JMO_IMAGE \
        trends score
    # Post results to MR (requires GitLab API token)
    - |
      SCORE=$(docker run --rm -v $PWD/.jmo:/scan/.jmo $JMO_IMAGE \
        trends analyze --format json | jq -er '.security_score.current_score')
      curl -X POST \
        "${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/merge_requests/${CI_MERGE_REQUEST_IID}/notes" \
        -H "PRIVATE-TOKEN: ${GITLAB_API_TOKEN}" \
        -d "body=Security Score of ${CI_MERGE_REQUEST_TARGET_BRANCH_NAME}: ${SCORE}/100"
```

### Environment-Specific Scans

Track trends per environment (dev/staging/prod):

```yaml
.scan_template: &scan_template
  stage: scan
  image: docker:latest
  services:
    - docker:dind
  script:
    - mkdir -p .jmo results-${ENVIRONMENT}
    - chown -R 1000 .jmo results-${ENVIRONMENT}  # the image runs as uid 1000
    - |
      docker run --rm \
        -v $PWD:/scan \
        -v $PWD/.jmo:/scan/.jmo \
        ghcr.io/jimmy058910/jmo-security:latest \
        scan --repo /scan --results-dir /scan/results-${ENVIRONMENT}
    - |
      docker run --rm \
        -v $PWD/.jmo:/scan/.jmo \
        ghcr.io/jimmy058910/jmo-security:latest \
        trends analyze --format terminal

scan-dev:
  <<: *scan_template
  variables:
    ENVIRONMENT: dev
  cache:
    key: jmo-${CI_PROJECT_ID}-dev
    paths:
      - .jmo/
  only:
    - develop

scan-staging:
  <<: *scan_template
  variables:
    ENVIRONMENT: staging
  cache:
    key: jmo-${CI_PROJECT_ID}-staging
    paths:
      - .jmo/
  only:
    - staging

scan-prod:
  <<: *scan_template
  variables:
    ENVIRONMENT: prod
  cache:
    key: jmo-${CI_PROJECT_ID}-prod
    paths:
      - .jmo/
  only:
    - main
```

---

## Jenkins

### Declarative Pipeline

This pipeline assumes that uid 1000 can write to the workspace; where the agent runs as another user, make `.jmo`, `results` and `reports` before the scan and run `sudo chown -R 1000` on them.

`Jenkinsfile`:

```groovy
pipeline {
    agent any

    environment {
        JMO_IMAGE = 'ghcr.io/jimmy058910/jmo-security:latest'
        JMO_CACHE = "${WORKSPACE}/.jmo"
    }

    stages {
        stage('Restore History') {
            steps {
                script {
                    // Restore from Jenkins workspace cache
                    sh "mkdir -p ${JMO_CACHE}"
                }
            }
        }

        stage('Security Scan') {
            steps {
                sh """
                    docker run --rm \
                        -v ${WORKSPACE}:/scan \
                        -v ${JMO_CACHE}:/scan/.jmo \
                        ${JMO_IMAGE} \
                        scan --repo /scan --results-dir /scan/results
                """
            }
        }

        stage('Trend Analysis') {
            steps {
                sh """
                    docker run --rm \
                        -v ${JMO_CACHE}:/scan/.jmo \
                        ${JMO_IMAGE} \
                        trends analyze --branch ${BRANCH_NAME} --format terminal
                """
            }
        }

        stage('Regression Check') {
            steps {
                script {
                    def exitCode = sh(
                        script: """
                            docker run --rm \
                                -v ${JMO_CACHE}:/scan/.jmo \
                                ${JMO_IMAGE} \
                                trends regressions --last 2 --fail-on-any
                        """,
                        returnStatus: true
                    )
                    if (exitCode != 0) {
                        error("Security regressions detected!")
                    }
                }
            }
        }

        stage('Generate Report') {
            steps {
                sh """
                    mkdir -p reports
                    docker run --rm \
                        -v ${JMO_CACHE}:/scan/.jmo \
                        -v ${WORKSPACE}/reports:/reports \
                        ${JMO_IMAGE} \
                        trends analyze --export-html /reports/trends.html
                """
            }
        }
    }

    post {
        always {
            // Archive trend report
            archiveArtifacts artifacts: 'reports/trends.html', allowEmptyArchive: true

            // Publish HTML report
            publishHTML([
                allowMissing: false,
                alwaysLinkToLastBuild: true,
                keepAll: true,
                reportDir: 'reports',
                reportFiles: 'trends.html',
                reportName: 'Security Trends'
            ])
        }
    }
}
```

### Scripted Pipeline

For complex workflows. This pipeline assumes that the user its containers run as, which is uid 1000 when nothing sets another, can write to the workspace:

```groovy
node {
    def jmoImage = 'ghcr.io/jimmy058910/jmo-security:latest'
    def jmoCache = "${WORKSPACE}/.jmo"

    stage('Checkout') {
        checkout scm
    }

    stage('Restore Cache') {
        sh "mkdir -p ${jmoCache}"
    }

    // JMo stores its history in .jmo/history.db under the folder the steps run in, and reads it from there
    stage('Security Scan') {
        docker.image(jmoImage).inside("-v ${WORKSPACE}:/scan") {
            sh "jmo scan --repo /scan --results-dir /scan/results"
        }
    }

    stage('Trend Analysis') {
        docker.image(jmoImage).inside {
            sh "jmo trends analyze --branch ${BRANCH_NAME} --format terminal"
        }
    }

    stage('Check Regressions') {
        try {
            docker.image(jmoImage).inside {
                sh "jmo trends regressions --last 2 --fail-on-any"
            }
        } catch (Exception e) {
            currentBuild.result = 'FAILURE'
            error("Security regressions detected: ${e.message}")
        }
    }

    stage('Export Reports') {
        sh "mkdir -p reports"
        docker.image(jmoImage).inside("-v ${WORKSPACE}/reports:/reports") {
            sh "jmo trends analyze --export-html /reports/trends.html"
            sh "jmo trends analyze --export-prometheus /reports/metrics.prom"
        }
    }

    stage('Publish') {
        archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
        publishHTML([
            allowMissing: false,
            alwaysLinkToLastBuild: true,
            keepAll: true,
            reportDir: 'reports',
            reportFiles: 'trends.html',
            reportName: 'Security Trends'
        ])
    }
}
```

### Multibranch Pipeline

Track trends per branch automatically. This pipeline assumes that uid 1000 can write to `JMO_CACHE` and to the workspace; where the agent runs as another user, make `JMO_CACHE`, `results` and `reports` before the scan and run `sudo chown -R 1000` on them:

```groovy
pipeline {
    agent any

    environment {
        JMO_IMAGE = 'ghcr.io/jimmy058910/jmo-security:latest'
        JMO_CACHE = "${JENKINS_HOME}/jmo-cache/${JOB_NAME}/${BRANCH_NAME}"
    }

    stages {
        stage('Setup') {
            steps {
                sh "mkdir -p ${JMO_CACHE}"
            }
        }

        stage('Scan') {
            steps {
                sh """
                    docker run --rm \
                        -v ${WORKSPACE}:/scan \
                        -v ${JMO_CACHE}:/scan/.jmo \
                        ${JMO_IMAGE} \
                        scan --repo /scan --results-dir /scan/results
                """
            }
        }

        stage('Analyze') {
            steps {
                sh """
                    docker run --rm \
                        -v ${JMO_CACHE}:/scan/.jmo \
                        ${JMO_IMAGE} \
                        trends analyze --branch ${BRANCH_NAME} --last 10 --format terminal
                """
            }
        }

        stage('Branch Score History') {
            when {
                not { branch 'main' }
            }
            steps {
                sh """
                    docker run --rm \
                        -v ${JMO_CACHE}:/scan/.jmo \
                        ${JMO_IMAGE} \
                        trends score --branch ${BRANCH_NAME}
                """
            }
        }
    }

    post {
        always {
            sh """
                mkdir -p reports
                docker run --rm \
                    -v ${JMO_CACHE}:/scan/.jmo \
                    -v ${WORKSPACE}/reports:/reports \
                    ${JMO_IMAGE} \
                    trends analyze --export-html /reports/trends-${BRANCH_NAME}.html
            """
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
        }
    }
}
```

---

## Azure Pipelines

`azure-pipelines.yml`:

```yaml
trigger:
  branches:
    include:
      - main
      - develop

pool:
  vmImage: 'ubuntu-latest'

variables:
  JMO_IMAGE: 'ghcr.io/jimmy058910/jmo-security:latest'
  JMO_CACHE: '$(Pipeline.Workspace)/.jmo'

steps:
  # Restore history cache
  - task: Cache@2
    inputs:
      key: 'jmo-history | "$(Build.Repository.Name)" | "$(Build.SourceBranchName)" | "$(Build.BuildId)"'
      restoreKeys: |
        jmo-history | "$(Build.Repository.Name)" | "$(Build.SourceBranchName)"
      path: $(JMO_CACHE)
    displayName: 'Restore JMo history cache'

  # Checkout repository
  - checkout: self
    fetchDepth: 0

  # Run security scan
  - script: |
      mkdir -p $(JMO_CACHE) $(Build.SourcesDirectory)/results $(Build.ArtifactStagingDirectory)/reports
      # The image runs as uid 1000
      sudo chown -R 1000 $(JMO_CACHE) $(Build.SourcesDirectory)/results $(Build.ArtifactStagingDirectory)/reports
      docker run --rm \
        -v $(Build.SourcesDirectory):/scan \
        -v $(JMO_CACHE):/scan/.jmo \
        $(JMO_IMAGE) \
        scan --repo /scan --results-dir /scan/results
    displayName: 'Run security scan'

  # Analyze trends
  - script: |
      docker run --rm \
        -v $(JMO_CACHE):/scan/.jmo \
        $(JMO_IMAGE) \
        trends analyze --branch $(Build.SourceBranchName) --format terminal
    displayName: 'Analyze security trends'

  # Check regressions
  - script: |
      docker run --rm \
        -v $(JMO_CACHE):/scan/.jmo \
        $(JMO_IMAGE) \
        trends regressions --last 2 --fail-on-any
    displayName: 'Check for regressions'
    continueOnError: false

  # Export trend report
  - script: |
      docker run --rm \
        -v $(JMO_CACHE):/scan/.jmo \
        -v $(Build.ArtifactStagingDirectory)/reports:/reports \
        $(JMO_IMAGE) \
        trends analyze --export-html /reports/trends.html
    displayName: 'Generate trend report'
    condition: always()

  # The history database is readable by its owner alone: hand the folders back to
  # the agent's user, whose cache task reads it when the job ends. The publish task
  # below reads the reports
  - script: sudo chown -R "$(id -u)" $(JMO_CACHE) $(Build.SourcesDirectory)/results $(Build.ArtifactStagingDirectory)/reports
    displayName: 'Hand the folders back'
    condition: always()

  # Publish reports
  - task: PublishBuildArtifacts@1
    inputs:
      PathtoPublish: '$(Build.ArtifactStagingDirectory)/reports'
      ArtifactName: 'security-trends'
      publishLocation: 'Container'
    displayName: 'Publish trend report'
    condition: always()
```

---

## CircleCI

This pipeline needs the machine executor, because with the Docker executor a folder of the job cannot be mounted into a container.

`.circleci/config.yml`:

```yaml
version: 2.1

executors:
  machine-executor:
    machine:
      image: ubuntu-2404:current

jobs:
  security-scan:
    executor: machine-executor
    steps:
      - checkout

      # Restore history cache
      - restore_cache:
          keys:
            - jmo-history-{{ .Branch }}-{{ .BuildNum }}
            - jmo-history-{{ .Branch }}-

      # Run scan
      - run:
          name: Run security scan
          command: |
            mkdir -p .jmo results reports
            sudo chown -R 1000 .jmo results reports  # the image runs as uid 1000
            docker run --rm \
              -v $(pwd):/scan \
              -v $(pwd)/.jmo:/scan/.jmo \
              ghcr.io/jimmy058910/jmo-security:latest \
              scan --repo /scan --results-dir /scan/results

      # Analyze trends
      - run:
          name: Analyze trends
          command: |
            docker run --rm \
              -v $(pwd)/.jmo:/scan/.jmo \
              ghcr.io/jimmy058910/jmo-security:latest \
              trends analyze --branch ${CIRCLE_BRANCH} --format terminal

      # Check regressions
      - run:
          name: Check regressions
          command: |
            docker run --rm \
              -v $(pwd)/.jmo:/scan/.jmo \
              ghcr.io/jimmy058910/jmo-security:latest \
              trends regressions --last 2 --fail-on-any

      # Export report
      - run:
          name: Generate trend report
          command: |
            docker run --rm \
              -v $(pwd)/.jmo:/scan/.jmo \
              -v $(pwd)/reports:/reports \
              ghcr.io/jimmy058910/jmo-security:latest \
              trends analyze --export-html /reports/trends.html
          when: always

      # The history database is readable by its owner alone: hand the folders back to
      # the job's user, whose steps below save the history and store the report
      - run:
          name: Hand the folders back
          command: sudo chown -R "$(id -u)" .jmo results reports
          when: always

      # Save cache
      - save_cache:
          key: jmo-history-{{ .Branch }}-{{ .BuildNum }}
          paths:
            - .jmo

      # Store artifacts
      - store_artifacts:
          path: reports/trends.html
          destination: security-trends

workflows:
  security:
    jobs:
      - security-scan:
          filters:
            branches:
              only:
                - main
                - develop
```

---

## Best Practices

### 1. Branch Isolation

**Problem:** Cross-contamination of trend data between branches

**Solution:** Use branch-specific cache keys

```yaml
# GitHub Actions (inputs of actions/cache): a new key for each run, and a prefix
# that finds the branch's newest cache
key: jmo-history-${{ github.repository }}-${{ github.ref_name }}-${{ github.run_id }}
restore-keys: |
  jmo-history-${{ github.repository }}-${{ github.ref_name }}-
```

```yaml
# GitLab CI
cache:
  key: jmo-history-${CI_PROJECT_ID}-${CI_COMMIT_REF_NAME}
```

```groovy
// Jenkins
JMO_CACHE = "${JENKINS_HOME}/jmo-cache/${JOB_NAME}/${BRANCH_NAME}"
```

### 2. Cache Invalidation Strategy

These are for GitHub Actions. A prefix that matches no saved cache starts an empty history, so the first scan with it has no earlier scan to be compared with.

**Option 1: Time-based (recommended for main branch)**

```yaml
# Start a new history each week (force fresh baseline)
# A step before the cache step
- id: week
  run: echo "week=$(date -u +%G-%V)" >> "$GITHUB_OUTPUT"

# The cache step
- uses: actions/cache@v6
  with:
    path: .jmo
    key: jmo-history-${{ github.repository }}-main-${{ steps.week.outputs.week }}-${{ github.run_id }}
    restore-keys: |
      jmo-history-${{ github.repository }}-main-${{ steps.week.outputs.week }}-
```

**Option 2: Content-based**

```yaml
# Keep a separate history for each content of jmo.yml. Going back to earlier content
# can take up that earlier history again, if its cache still exists
key: jmo-history-${{ github.repository }}-${{ github.ref_name }}-${{ hashFiles('jmo.yml') }}-${{ github.run_id }}
restore-keys: |
  jmo-history-${{ github.repository }}-${{ github.ref_name }}-${{ hashFiles('jmo.yml') }}-
```

**Option 3: Manual invalidation**

```bash
# Delete cache from CI platform UI or API
gh cache list  # GitHub CLI: shows the keys
# Each cache whose key begins with the branch's prefix, by its whole key
gh cache delete "jmo-history-OWNER/REPO-main-RUN_ID"
```

### 3. Regression Severity Thresholds

**Recommended thresholds by environment:**

- **Production deployments:** `--last 2 --fail-on-any` (block on a rise in the CRITICAL count, or a rise of 3 or more in the HIGH count, between the two newest stored scans)
- **Staging deployments:** `--last 2` without `--fail-on-any` (prints regressions; a regression does not fail the build)
- **Development branches:** No gating (informational only)

```yaml
# Production
trends regressions --last 2 --fail-on-any

# Staging
trends regressions --last 2 || true

# Development
trends regressions || true  # Never fail
```

### 4. Artifact Retention

**Retention guidelines:**

- **Compliance audits:** 365+ days (1 year minimum)
- **Release branches:** 90 days
- **Feature branches:** 30 days
- **PR branches:** 7 days

GitHub keeps an artifact for at most 90 days in a public repository and 400 days in a private one.

```yaml
# GitHub Actions
retention-days: 365  # Compliance

# GitLab CI
expire_in: 90 days  # Release branches

# Jenkins
archiveArtifacts artifacts: 'reports/**', daysToKeepStr: '30'
```

### 5. Export to Monitoring Systems

**A Prometheus metrics file:**

```bash
# Prometheus metrics
mkdir -p metrics
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  -v $(pwd)/metrics:/metrics \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends analyze --export-prometheus /metrics/jmo.prom
```

**A Grafana dashboard definition:**

```bash
# Export a Grafana dashboard definition (JSON)
mkdir -p dashboards
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  -v $(pwd)/dashboards:/dashboards \
  ghcr.io/jimmy058910/jmo-security:latest \
  trends analyze --export-grafana /dashboards/jmo.json
```

The file is a JSON object with the keys `dashboard` and `overwrite`. The dashboard has six panels, titled "Security Score", "Severity Timeline", "Remediation Rate", "Net Remediation", "Not Checked" and "Top Rules".

---

## Troubleshooting

### Cache Not Persisting

**Symptoms:** "History database not found" or "No scans found for the specified criteria" on every run

**Causes:**

1. **Cache key mismatch** - A prefix that matches no saved cache starts an empty history, and with a fixed key GitHub keeps the first run's history only
2. **Cache size limit** - Some platforms have cache size limits
3. **Permission issues** - Container can't write to cache directory

**Solutions:**

1. **Verify cache key consistency:**

   ```yaml
   # A key that is new for each run, and a stable prefix that finds the newest earlier one
   key: jmo-history-${{ github.repository }}-${{ github.ref_name }}-${{ github.run_id }}
   restore-keys: |
     jmo-history-${{ github.repository }}-${{ github.ref_name }}-
   ```

2. **Check cache size:**

   ```bash
   # GitHub Actions: Check cache size (max 10 GB per repo)
   gh cache list

   # Make the history database smaller if needed
   docker run --rm -v "$(pwd)/.jmo:/scan/.jmo" \
     ghcr.io/jimmy058910/jmo-security:latest \
     history prune --older-than 90d --force
   docker run --rm -v "$(pwd)/.jmo:/scan/.jmo" \
     ghcr.io/jimmy058910/jmo-security:latest \
     history optimize
   ```

3. **Fix permissions:**

   ```bash
   # Ensure cache directory is writable
   mkdir -p .jmo
   chmod 777 .jmo  # the image runs as uid 1000, which is not the folder's owner on most CI runners
   ```

### Trends Not Showing Statistical Significance

**Symptoms:** "[X] Not significant" with `--validate-statistics` despite multiple scans

**Causes:**

1. **Insufficient scan history** - The Mann-Kendall test runs from 3 scans, but fewer than 5 can never be significant
2. **No actual trend** - Data is stable (not improving/worsening)
3. **High variability** - Noisy data obscures trends

**Solutions:**

1. **Check scan count:**

   ```bash
   docker run --rm -v "$(pwd)/.jmo:/scan/.jmo" \
     ghcr.io/jimmy058910/jmo-security:latest \
     history stats
   # Prints the number of scans, and under "Scans by Branch:" the number of scans of each branch
   ```

2. **Lower p-value threshold (use with caution):**

   ```bash
   # Default: p < 0.05 (95% confidence)
   # More sensitive: p < 0.10 (90% confidence)
   # NOTE: Not configurable, use insights for interpretation
   ```

3. **Analyze insights:**

   ```bash
   docker run --rm -v "$(pwd)/.jmo:/scan/.jmo" \
     ghcr.io/jimmy058910/jmo-security:latest \
     trends insights --branch main
   ```

### Regression False Positives

**Symptoms:** Build fails on "regressions" that aren't real issues

**Causes:**

1. **Tool version changes** - Different tool versions find different issues
2. **Tool set changes** - Adding tools with `--tools` or jmo.yml `tools:` adds findings
3. **Codebase growth** - More code = more findings (not a regression)

**Solutions:**

1. **Baseline reset after tool updates:**

   ```bash
   # Delete history after upgrading tools
   rm .jmo/history.db

   # Or use a branch-specific baseline: scan a new git branch (here main-v2.0) after the upgrade, and analyze only its scans
   docker run --rm -v "$(pwd)/.jmo:/scan/.jmo" \
     ghcr.io/jimmy058910/jmo-security:latest \
     trends analyze --branch main-v2.0 --format terminal
   ```

2. **Use a consistent tool set:**

   ```bash
   # Always scan with the same tools for trend analysis
   mkdir -p .jmo
   docker run --rm \
     -v $(pwd):/scan \
     -v "$(pwd)/.jmo:/scan/.jmo" \
     ghcr.io/jimmy058910/jmo-security:latest \
     scan --repo /scan --tools trufflehog opengrep trivy
   ```

3. **Normalize by codebase size:**

   ```bash
   # Calculate findings per 1000 lines of code
   LOC=$(cloc --json . | jq -r '.SUM.code')
   FINDINGS=$(jq '.findings | length' results/summaries/findings.json)
   NORMALIZED=$(echo "scale=2; $FINDINGS * 1000 / $LOC" | bc)
   echo "Findings per 1000 LOC: $NORMALIZED"
   ```

### CI Timeout on Large Repositories

**Symptoms:** CI job times out during trend analysis

**Causes:**

1. **Large history database** - 100+ scans with millions of findings
2. **Export formats** - HTML generation with embedded data

**Solutions:**

1. **Limit scan window:**

   ```bash
   # Analyze the last 20 scans only (the default is the last 30 days)
   docker run --rm -v "$(pwd)/.jmo:/scan/.jmo" \
     ghcr.io/jimmy058910/jmo-security:latest \
     trends analyze --last 20 --format terminal
   ```

2. **Use lightweight exports:**

   ```bash
   # JSON export (no HTML rendering)
   mkdir -p reports
   docker run --rm -v "$(pwd)/.jmo:/scan/.jmo" -v $(pwd)/reports:/reports \
     ghcr.io/jimmy058910/jmo-security:latest \
     trends analyze --export-json /reports/trends.json
   ```

---

## Additional Resources

- **Main Documentation:** [README.md](../../README.md)
- **User Guide:** [USER_GUIDE.md](../USER_GUIDE.md)
- **Docker Guide:** [DOCKER_README.md](../DOCKER_README.md)
- **Quick Start:** [QUICKSTART.md](../../QUICKSTART.md)
- **API Reference:** [API_REFERENCE.md](../API_REFERENCE.md)
- **Wizard Examples:** [wizard-examples.md](wizard-examples.md)
