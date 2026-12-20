#!/usr/bin/env bash
# Audit the project's locked dependencies for known CVEs (OSV database).
#
# Single implementation shared by .github/workflows/ci.yml and
# .pre-commit-config.yaml. Previously each inlined its own `pip-audit -r
# requirements-dev.txt` call, and their explanatory comments had already
# drifted apart. Keep it that way: one script, two callers.
#
# pip-audit needs a requirements file, and uv.lock is not one, so we export an
# ephemeral requirements.txt to a temp path. It is deliberately NOT committed --
# any tracked requirements*.txt is a file Dependabot would try to manage, which
# is the exact second-writer problem this migration removed.
#
# Ignored advisories -- an ignore is only justified when there is nothing to
# adopt. Verify that is still true before adding one, and drop it the moment a
# fix becomes reachable (see the tuf note below for why that matters).
#
#   PYSEC-2025-183 (CVE-2025-45768) "pyjwt weak encryption" -- DISPUTED by the
#     maintainer ("key length is chosen by the application that uses the
#     library"). No fix version exists, so there is nothing to upgrade to.
#     pyjwt is a transitive dev-only dep via `mcp`, not used in production
#     paths. Not currently firing at pyjwt 2.15.1, but kept because the ignore
#     remains the only available lever if a future resolve lands on a version
#     the advisory covers.
#     https://api.osv.dev/v1/vulns/PYSEC-2025-183
#
# Removed 2026-07-29 (issue #539): GHSA-qp9x-wp8f-qgjj (tuf delegation path
# matching). It was adopted when every sigstore release capped tuf<7.0.0,
# making the fix unreachable. sigstore 4.5.0 lifted that cap and the lock now
# resolves tuf 7.0.0 -- the fixed version -- so the ignore had stopped
# protecting anything and started masking regressions instead. Verified: with
# `tuf<7` forced back into the lock, pip-audit reports the advisory with fix
# version 7.0.0 available. Do NOT re-add it; if it fires, upgrade tuf.
#
# Usage: scripts/dev/audit_deps.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

REQ_FILE="$(mktemp -t jmo-audit-XXXXXX.txt)"
LOG_FILE="$(mktemp -t jmo-audit-log-XXXXXX)"
trap 'rm -f "$REQ_FILE" "$LOG_FILE"' EXIT

# --frozen: audit the lock as committed. Lock freshness is a separate gate
#           (`uv lock --check`), so this never double-reports a stale lock.
# --no-emit-project: the project itself is not a PyPI dependency to audit.
# --no-hashes: pip-audit resolves names/versions; hashes add nothing here.
# --all-groups: the default is `dev` alone, which would leave out what the
#           release and maintenance workflows install.
# --quiet: uv export echoes the requirements to stdout even with an output
#          file, which buries pip-audit's actual findings in ~250 lines of noise.
#
# The export is universal, so the audited set includes platform-conditional
# entries such as `pywin32==312 ; sys_platform == 'win32'` regardless of which
# OS the audit runs on. A Linux-only audit would silently skip Windows deps.
uv export \
  --frozen \
  --quiet \
  --format requirements.txt \
  --all-groups \
  --no-emit-project \
  --no-hashes \
  --output-file "$REQ_FILE"

# pip-audit exits 1 for a finding and for an audit that never finished alike.
# One pypi.org read timeout (its default is 15 s) turned quick-checks red with
# no advisory found or missed, and a rerun passed unchanged (dev push
# 43664484350, #1642). So: a 60 s socket timeout, and an audit that did not
# print its "Found N known vulnerabilities" summary is retried, up to
# JMO_AUDIT_ATTEMPTS times. A finding fails at once, never retried. Kept to
# bash 3.2, which macOS still ships.
attempts="${JMO_AUDIT_ATTEMPTS:-3}"
retry_delay_s="${JMO_AUDIT_RETRY_DELAY_S:-20}"
attempt=1
while :; do
  rc=0
  pip-audit -r "$REQ_FILE" --progress-spinner=off --timeout 60 \
    --ignore-vuln PYSEC-2025-183 >"$LOG_FILE" 2>&1 || rc=$?
  cat "$LOG_FILE"
  if [ "$rc" -eq 0 ]; then
    exit 0
  fi
  if grep -Eq 'Found [0-9]+ known vulnerabilit' "$LOG_FILE"; then
    exit "$rc"
  fi
  if [ "$attempt" -ge "$attempts" ]; then
    echo "pip-audit did not finish in ${attempts} attempts (exit ${rc})." >&2
    exit "$rc"
  fi
  wait_s=$((retry_delay_s * attempt))
  echo "pip-audit did not finish (exit ${rc}); attempt ${attempt} of ${attempts}," \
    "retrying in ${wait_s} s." >&2
  sleep "$wait_s"
  attempt=$((attempt + 1))
done
