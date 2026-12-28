# Scan Speed Optimization Guide

Comprehensive guide for optimizing JMo Security scan performance without sacrificing security coverage.

## Overview

`jmo scan` considers every scanner in the tool matrix, and the target's content decides which ones run (see [TOOLS.md](TOOLS.md#when-each-tool-runs)). On a large repository that can take tens of minutes. This guide covers strategies to reduce scan times by 30-60% while maintaining thorough security coverage.

## Quick Wins (Immediate Impact)

### 1. Increase Thread Count

Without a setting, JMo uses 75% of the CPU cores (at least 2, at most 16). A `threads:` in `jmo.yml` replaces that.

**In this repository's own `jmo.yml`:**

```yaml
threads: 4      # Top-level setting; can increase
```

**Recommended settings based on CPU cores:**

| CPU Cores | threads |
|-----------|---------|
| 4 cores | 3 |
| 8 cores | 6 |
| 16 cores | 8 |
| 32+ cores | 10 |

**How to apply:**

```yaml
# In jmo.yml:
threads: 6  # Increase from 4 to 6 for 8-core CPU
```

Or use the `--threads` CLI flag:

```bash
jmo scan --repo . --threads 6
```

Or set an environment variable, which counts only when neither `--threads` nor a `threads:` in `jmo.yml` is given:

```bash
export JMO_THREADS=6
jmo scan --repo .
```

### 2. Pre-warm Vulnerability Database Caches

Several tools download vulnerability databases on first run. Pre-caching eliminates this delay.

**Tools with databases:**

| Tool | Cache Location | Size | Update Command |
|------|---------------|------|----------------|
| trivy | `~/.cache/trivy/` | ~900 MB | `trivy image --download-db-only` |
| nuclei | `~/nuclei-templates/` | ~200 MB | `nuclei -update-templates` |

**Pre-warm script:**

```bash
#!/bin/bash
# scripts/pre-warm-caches.sh

echo "Pre-warming security tool caches..."

# Trivy vulnerability database
echo "[1/2] Updating Trivy database..."
trivy image --download-db-only 2>/dev/null

# Nuclei templates
echo "[2/2] Updating Nuclei templates..."
nuclei -update-templates -silent 2>/dev/null

echo "Cache pre-warming complete!"
```

**Run before scans:**

```bash
# One-time setup or weekly refresh
./scripts/pre-warm-caches.sh

# Then run your scan
jmo scan --repo .
```

### 3. Narrow the Tool List for Quick Checks

A quick check does not need every scanner. Narrow the list with `--tools` (or `--skip-tools`) and keep the full matrix for nightly and release scans:

| Use Case | Tools |
|----------|-------|
| Pre-commit hook | `--tools trufflehog opengrep` |
| PR validation | `--tools trufflehog opengrep trivy` |
| Nightly CI/CD | all (no `--tools`) |
| Release or compliance audit | all (no `--tools`) |

```bash
# Quick pre-commit check
jmo scan --repo . --tools trufflehog opengrep

# Full production scan
jmo scan --repo .
```

## Tool-Specific Optimizations

### 4. Opengrep Optimizations

Opengrep's cost is its rule count as much as the size of the tree: it loads every rule of every config file before it scans a file. JMo hands it only the bundle's files for the languages the repository has, plus `generic.yaml`, and already excludes `.git`, `node_modules`, `vendor`, `.venv` and `venv`. To cut further, exclude more or swap in a smaller rule set.

**In `jmo.yml`:**

```yaml
per_tool:
  opengrep:
    timeout: 300
    # Your own, smaller rule set. It replaces the bundle.
    configs: ["./rules/mine.yml"]
    flags:
      # Exclude large/generated directories
      - --exclude
      - generated
      - --exclude
      - "*.min.js"
```

**For incremental scans (git repos only):**

Opengrep's `--baseline-commit` reports only what a commit introduced, and reads only the files changed since it. Pass it as an opengrep flag, so JMo still picks the rule files and finds the bundle itself, whichever way JMo was installed:

```yaml
# jmo.yml
per_tool:
  opengrep:
    flags: [--baseline-commit, HEAD~1]
```

```bash
# Only report what the last commit introduced
jmo scan --repo . --tools opengrep --config jmo.yml
```

The baseline has to exist: a clone without `HEAD~1` (a CI checkout of depth 1) fails the row as `failed:unaccepted exit code`, opengrep's exit code 2. Fetch at least two commits (`actions/checkout` with `fetch-depth: 2`).

A commit that changes no file opengrep reads (it only deletes files, or touches only paths its default ignore list skips: `tests/`, `test/`, `*_test.go`, `build/`, `dist/`, `*.min.js`) leaves it nothing to scan. That row reads `skipped:no changed file opengrep reads since the baseline commit`, and the scan still exits 0. A commit that changes only a README or other documentation is still read: `generic.yaml`'s two catch-all rules apply to any file, and the row is `ran`. A scan of a target that read nothing without `--baseline-commit` is still `failed:examined 0 files`.

### 5. Trivy Optimizations

On a repository, trivy already runs `--scanners vuln,misconfig --include-dev-deps
--offline-scan`: it reads vulnerabilities (dev dependencies included) and misconfigurations,
and carries no secret pass there, since gitleaks and TruffleHog already read a repository's
secrets (see [TOOLS.md](TOOLS.md#when-each-tool-runs)). The image scan keeps
`--scanners vuln,secret,misconfig`, since nothing else reads an image's layers.

**`--scanners` accumulates, it never replaces.** trivy treats a repeated `--scanners` flag as
the union of every occurrence, not the last one. A `per_tool.trivy.flags` entry adding
`--scanners secret` on a repository does not select secrets *instead of* JMo's own choice --
it adds trivy's own (redundant) secret pass on top of `vuln,misconfig`. There is no flag that
narrows which scanners run; `--severity` below is what actually changes trivy's work. The
`timeout:` key only sets how long JMo waits for trivy
([Known limitations](KNOWN_LIMITATIONS.md#trivy-stops-after-five-minutes-whatever-jmos-timeout-is)).

**In `jmo.yml`:**

```yaml
per_tool:
  trivy:
    timeout: 300
    flags:
      - --no-progress
      # Skip unfixed vulnerabilities (optional)
      # - --ignore-unfixed
      # Set severity threshold (does not change which scanners run)
      - --severity
      - CRITICAL,HIGH,MEDIUM
```

**For container image scans**, the same accumulation applies: adding `--scanners vuln` here
does not drop `secret` or `misconfig` from the image invocation's own
`vuln,secret,misconfig`. Narrow with `--severity` instead:

```yaml
per_tool:
  trivy:
    flags:
      - --no-progress
      - --severity
      - CRITICAL,HIGH
```

### 6. Nuclei Optimizations

Nuclei has 7000+ templates. Running all is slow. Focus on severity and category.

**In `jmo.yml`:**

```yaml
per_tool:
  nuclei:
    timeout: 300
    flags:
      # Limit by severity (critical+high is usually sufficient)
      - -severity
      - critical,high
      # nuclei's own rate limit is 150 requests/second; `-rl` sets another
      - -c
      - "25"   # Concurrency: 25 parallel templates
      # Exclude slow/noisy templates
      - -exclude-tags
      - dos,fuzz
```

**For web scanning only:**

```yaml
per_tool:
  nuclei:
    flags:
      - -severity
      - critical,high,medium
      - -tags
      - cve,exposure,misconfiguration
```

### 7. Checkov Optimizations

Checkov scans IaC files. Skip the checks that are too noisy for you.

**In `jmo.yml`:**

```yaml
per_tool:
  checkov:
    timeout: 300
    flags:
      - --quiet
      - --compact
      # Skip specific checks if too noisy
      # - --skip-check
      # - CKV_DOCKER_2,CKV_DOCKER_3
```

On a repository, Checkov already reads only Terraform and CloudFormation. A
`--framework` of your own is added to these, so the scan reads more, not less.
See [When each tool runs](TOOLS.md#when-each-tool-runs).

### 8. ZAP Optimizations

ZAP (DAST) can be very slow. Limit its time: one timeout bounds the spider and
the active scan.

**In `jmo.yml`:**

```yaml
per_tool:
  zap:
    # The whole budget of zap's automation plan: the spider gets a third of its
    # minutes, the active scan the rest less two. zap stops itself in time.
    timeout: 600
    flags:
      - -config
      - api.disablekey=true
      # The spider's time limit is its plan job's own: `-config
      # spider.maxDuration` is stored and not read (measured for that key
      # only).
      # Disable slow passive scanners
      - -config
      - pscans.enableAllPassiveScanners=false
```

## Advanced Optimizations

### 9. Parallel Target Scanning

When scanning multiple repositories, JMo scans them in parallel.

```bash
# Scan multiple repos efficiently
jmo scan --repos-dir ./projects --threads 8

# Or use a targets file
jmo scan --targets repos.txt --threads 8
```

**Example `repos.txt`:**

```text
/path/to/repo1
/path/to/repo2
/path/to/repo3
```

### 10. Skip Tools Based on Target Type

Not all tools are relevant for all targets, and JMo already skips the ones that are not: hadolint runs only when Dockerfiles are present, shellcheck only with shell scripts, opengrep only with files that its rule bundle has rules for (unless `configs` names rules of your own), zizmor only with GitHub Actions workflows or actions, a Dependabot config or a `.pre-commit-config.yaml`, osv-scanner only with dependency lockfiles, jmo-native only with JS/TS source, `.env` files, Firebase rules or Supabase migrations, checkov only with Terraform or CloudFormation, and zap and nuclei only on `--url` targets. To narrow further, name the tools:

```bash
# Python project: secrets, SAST, dependencies, IaC
jmo scan --repo ./python-app --tools trufflehog opengrep trivy checkov

# Container image only
jmo scan --image nginx:latest --tools trivy syft

# IaC only
jmo scan --repo ./infra --tools checkov trivy
```

To make a narrower list the default for a project, set a top-level `tools:` list in its `jmo.yml`:

```yaml
tools:
  - trufflehog
  - opengrep
  - trivy
  - checkov
threads: 6
timeout: 300
per_tool:
  opengrep:
    configs: ["./rules/mine.yml"]
```

### 11. Incremental/Differential Scanning

For CI/CD, only report what the last commit introduced. Opengrep supports this natively, through the same `--baseline-commit` flag as in section 4 (the baseline commit has to exist, so fetch at least two):

```bash
cat > jmo-incremental.yml <<'EOF'
per_tool:
  opengrep:
    flags: [--baseline-commit, HEAD~1]
EOF
jmo scan --repo . --tools opengrep --config jmo-incremental.yml
```

A commit that changes nothing opengrep reads (a test-only or deletion-only commit) is `skipped:no changed file opengrep reads since the baseline commit`, and the scan exits 0. When opengrep is the only tool, no tool ran, so the scan is not stored in the history database either.

**CI/CD example (GitHub Actions):**

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 2  # the commit before this one, to compare with

- name: Run security scan when a relevant file changed
  run: |
    if git diff --name-only HEAD~1 | grep -qE '\.(py|js|ts|go|java|yaml|yml|tf|json)$'; then
      jmo scan --repo . --tools trufflehog opengrep trivy
    fi
```

### 12. Cache Management

Large caches can slow down scans. Manage them periodically:

**Check cache sizes:**

```bash
du -sh ~/.cache/trivy/
du -sh ~/nuclei-templates/
```

**Clean old caches:**

```bash
# Remove every Trivy cache, the current vulnerability database too, and download that again
trivy clean --all
trivy image --download-db-only

# Nuclei - update templates
nuclei -update-templates
```

**Recommended schedule:**

| Cache | Refresh Frequency | Command |
|-------|------------------|---------|
| Trivy DB | Weekly | `trivy image --download-db-only` |
| Nuclei templates | Weekly | `nuclei -update-templates` |

## Performance Monitoring

### 13. Measure Scan Performance

Track which tools are slowest:

```bash
# Enable timing output
time jmo scan --repo . 2>&1 | tee scan.log

# Per-tool run time, from each target's scan-timings.json (tool, state, seconds)
jq -r '.tools[] | [input_filename, .tool, .state, .seconds] | @tsv' results/individual-*/*/scan-timings.json
```

**Which file has which timings.** Two files record timings, written by different phases:

- `<results-dir>/individual-*/<target>/scan-timings.json`, written by `jmo scan`: one row per requested tool on that target, whether it ran, was skipped or failed (`tool`, `state`, `reason`, `seconds`, `exit_code`, `attempts`). The same rows reach the history database's `scan_tool_runs` table. **Tool run times, timeouts and failures live here.** `scripts/core/scan_timings.py` defines the shape; check `schema_version` before reading it.
- `<results-dir>/summaries/timings.json`, written by `jmo report --profile`: `aggregate_seconds` covers gathering the results, and each `jobs[]` entry times one adapter parsing one tool's output. It measures how long JMo took to read and normalize tool output, not how long the tools ran. Do not infer tool runtime, timeouts or failures from it.

**Add custom timing wrapper:**

```bash
#!/bin/bash
# scripts/timed-scan.sh

start_time=$(date +%s)

jmo scan "$@"

end_time=$(date +%s)
duration=$((end_time - start_time))

echo ""
echo "=== Scan Performance ==="
echo "Total duration: ${duration}s ($(($duration / 60))m $(($duration % 60))s)"
```

### 14. Timeouts and Retries

Set one default timeout at the top level of `jmo.yml`, and give the slow tools more room in `per_tool`:

```yaml
timeout: 600      # 10 minutes max per tool
retries: 1        # Retry once on timeout
per_tool:
  opengrep:
    timeout: 900  # 15 minutes for a large codebase
```

For a one-off quick run, `--timeout` overrides the default. Given on the command line it also lowers opengrep's and zap's 900 s minimum, which `jmo.yml`'s `timeout` cannot; a tool's own `per_tool` timeout still wins:

```bash
jmo scan --repo . --tools trufflehog opengrep --timeout 300
```

## Docker Optimizations

### 15. Use Pre-built Images

The JMo Docker image carries every scanner and YARA-X's rules, but no vulnerability database. Keep Trivy's in a volume (next section), and OSV-Scanner's as [the Docker guide](DOCKER_README.md#osv-scanners-offline-databases) says:

```bash
# One image carries every scanner
docker run -v $PWD:/scan ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan
```

### 16. Mount Cache Volumes

Persist caches between Docker runs:

```bash
docker run \
  -v $PWD:/scan \
  -v jmo-trivy-cache:/home/jmo/.cache/trivy \
  ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan
```

## Optimization Checklist

Before running a scan, verify these settings:

- [ ] Tool list narrowed with `--tools` for quick checks
- [ ] Thread count matches available CPU cores
- [ ] Vulnerability databases are pre-cached
- [ ] Tool exclusions are configured (node_modules, .git, vendor)
- [ ] Timeouts are set appropriately
- [ ] Unnecessary tools are excluded for target type

## Troubleshooting Slow Scans

### Identify Bottlenecks

1. **Check which tool is slow:**

   ```bash
   # Scan, then list the seconds, tool and state of each run, the slowest first
   jmo scan --repo .
   jq -r '.tools[] | [.seconds, .tool, .state] | @tsv' results/individual-*/*/scan-timings.json | sort -rn
   ```

2. **Check resource usage:**

   ```bash
   # Monitor during scan
   htop  # or top
   ```

3. **Check network latency:**

   ```bash
   # Test connectivity to vulnerability databases
   curl -I https://ghcr.io/v2/
   curl -I https://nvd.nist.gov/
   ```

### Common Issues

| Symptom | Cause | Solution |
|---------|-------|----------|
| Trivy stuck downloading | Slow network | Pre-cache with `trivy image --download-db-only` |
| Opengrep timeout | Large codebase, or many rules | Add more exclusions, hand it a smaller rule set with `configs`, increase timeout |
| Nuclei slow | Too many templates | Limit severity: `-severity critical,high` |
| High memory usage | Too many threads | Reduce thread count |
| ZAP slow | Deep spidering | Lower `per_tool.zap.timeout`, the plan's whole budget (spider a third) |

## Summary

**Top 5 optimizations for immediate impact:**

1. **Increase threads** to match CPU cores (biggest impact)
2. **Pre-cache vulnerability databases** before scans
3. **Narrow the tool list** with `--tools` for PRs and pre-commit; run everything nightly
4. **Configure tool exclusions** (node_modules, .git, vendor)
5. **Set severity filters** for nuclei and trivy

## See Also

- [TOOLS.md](TOOLS.md) - The tool matrix and when each tool runs
- [USER_GUIDE.md](USER_GUIDE.md) - Complete configuration reference
- [DOCKER_README.md](DOCKER_README.md) - Docker-specific optimizations
