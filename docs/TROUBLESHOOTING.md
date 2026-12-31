# Troubleshooting

Common problems and fixes, organized by symptom. Each entry follows a **symptom → cause → fix** pattern so you can search for what you see.

For questions that aren't problems (e.g., "should I use pip or Docker?"), see [FAQ.md](FAQ.md).

## Installation

### "Tool not found" or "command not found: trivy"

**Symptom:** A scan reports a specific tool isn't installed, even though `pip install jmo-security` succeeded.

**Cause:** `jmo-security` the CLI is separate from the underlying scanners. pip doesn't install them automatically. A scan normally offers to install missing tools, and installs them without asking when nobody can answer (in CI, for example); with `--no-install` or `--allow-missing-tools` it installs nothing. If a tool is still reported missing, read the install messages and check where the tool is: `jmo tools check` can find a copy in a folder that a scan does not search ([which copy JMo runs](TOOLS.md#which-copy-jmo-runs)). Put that folder on your `PATH`.

**Fix:**

```bash
jmo tools check                         # list missing tools
jmo tools install                       # install every missing tool
jmo tools install trivy                 # install one specific tool
```

Docker users don't hit this — all scanners are pre-installed in the image.

### `jmo tools install` fails with pip conflicts

**Symptom:** Installing a pip-based tool fails because its dependencies conflict with another installed Python package.

**Cause:** Some tools (e.g., `checkov`) pin versions of packages you may have installed elsewhere. JMo isolates these in dedicated venvs, but a previous install may have leaked.

**Fix:**

```bash
jmo tools clean --force        # remove isolated venvs
jmo tools install <tool>       # reinstall fresh
```

### Permission denied on shell scripts

**Symptom:** `bash: ./scripts/foo.sh: Permission denied` after cloning.

**Cause:** The execute bit is lost on some clones (especially on Windows-to-Unix transfer).

**Fix:**

```bash
find scripts -type f -name "*.sh" -exec chmod +x {} +
```

---

## Scanning

### Scan hangs indefinitely

**Symptom:** A scan doesn't complete; CPU usage drops to zero.

**Causes and fixes:**

1. **Tool waiting on a prompt:** Some tools (older versions) prompt for input. Run the failing tool manually with `-v` to see if it's asking something. Report via Issues if so.
2. **Docker daemon unreachable:** Tools that use Docker (e.g., Trivy with image scans) may hang if Docker isn't running. `docker info` to check.
3. **Large network downloads:** Trivy fetches its vulnerability DB on first run (~50–100 MB). Wait it out once; subsequent runs are cached.

Set the per-tool timeout, in seconds:

```bash
jmo scan --repo . --timeout 1800    # 30 minutes per tool, not for the whole scan
```

### "SQLite database is locked"

**Symptom:** Scan fails to write history with "database is locked".

**Cause:** Another JMo process is writing to the DB. A scan that crashed holds no lock: it goes when the process ends.

**Fix:** Let the other `jmo` process finish, or stop it, then run the command again. `jmo history optimize` does not release a lock.

If the problem persists, rename `.jmo/history.db` to `.jmo/history.db.old` and re-run — a fresh DB will initialize.

### Scan finds nothing / zero findings

**Symptom:** Scan exits 0 with "0 findings" on code you know has issues.

**Causes:**

1. **Narrowed tool list:** `--tools`, `--skip-tools` or a `tools:` list in `jmo.yml` may leave out the scanner that covers your code. Drop the narrowing and re-run. Some tools also run only when their content is present (hadolint needs a Dockerfile, shellcheck needs shell scripts); see [When each tool runs](TOOLS.md#when-each-tool-runs).
2. **Target misidentified:** If JMo treats your directory as non-scannable, check `jmo scan --repo . --human-logs` for detection output.
3. **Suppression rules:** Check `jmo.suppress.yml` at your repo root for accidental over-suppression.

---

## Docker

### "Permission denied" mounting a volume

**Symptom:** `docker run -v $(pwd):/scan ...` fails with permission errors on the results directory.

**Cause:** The container runs as a non-root user by default; your host's `./results` directory is owned by root or a different UID.

**Fix:**

```bash
mkdir -p results .jmo
chmod 777 results .jmo   # permissive; restrict in production
```

Or run as your host UID:

```bash
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest ...
```

Keep `-e HOME=/tmp`: your UID may have no writable home in the container ([Docker Guide](DOCKER_README.md#running-as-non-root-user)).

### History doesn't persist between Docker runs

**Symptom:** `jmo history list` is empty inside the container, even though you ran scans earlier.

**Cause:** History is written to `/scan/.jmo` in the container. It is lost with the container when no host folder is mounted at `/scan`.

**Fix:** Mount your project at `/scan`. If you mount it elsewhere, mount `.jmo/` at `/scan/.jmo` explicitly. This command does both:

```bash
# Make .jmo first, writable by the image's user (uid 1000): one that Docker creates is root's
mkdir -p .jmo
docker run --rm \
  -v "$(pwd)/.jmo:/scan/.jmo" \
  -v "$(pwd):/scan" \
  ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan
```

### arm64 image is missing a tool

**Symptom:** On Apple Silicon or ARM servers, `jmo tools check` shows a tool as missing that exists on amd64.

**Cause:** A tool whose upstream does not publish an arm64 build. Before v2.0.0 that was `scancode-toolkit` (`extractcode-7z` has no `linux/aarch64` wheel); it was removed in v2.0.0, and every scanner the image installs now has an arm64 build step in the `Dockerfile`, so a tool missing on arm64 is worth reporting as a bug.

**Fix:** Accept the gap or fall back to amd64 emulation via `--platform linux/amd64` (slower). See [Platform differences](TOOLS.md#installation) for the tools without a Windows arm64 build.

---

## CI/CD

### CI fails with "quick-checks" badge verification error

**Symptom:** A release-prep PR fails `verify_badges.sh` with "Version mismatch: Local 1.0.X, PyPI 1.0.Y".

**Cause:** `verify_badges.sh` blocks when local pyproject is ahead of PyPI. For release-prep branches, this is expected.

**Fix:** Branch `dev`, and any branch whose name starts with `feature/`, `refactor/`, `hotfix/`, `dependabot/`, `chore/`, `docs/`, `release/` or `release-prep/`, bypasses the check. If your branch doesn't match, add its prefix to the list in `scripts/dev/verify_badges.sh` (search for `release-prep`).

### Scheduled e2e jobs fail silently with "no test results"

**Symptom:** GitHub Actions scheduled workflow completes but `pytest-json-report` produces empty output.

**Cause:** Missing dev-dependency install step. `pytest-json-report` isn't in the runtime image.

**Fix:** Add to your workflow job:

```yaml
- name: Install dev dependencies
  run: uv sync --locked --group dev
```

Compare against the `e2e-tool-integration` job pattern in `.github/workflows/scheduled.yml`.

### Docker amd64 build fails with apt-get errors

**Symptom:** Release pipeline Docker build fails with `Connection failed [IP: ...]` or `W: Some index files failed to download`.

**Cause:** Transient Ubuntu mirror outage. Not your code.

**Fix:** Re-run failed jobs:

```bash
gh run rerun <run-id> --failed --repo jimmy058910/jmo-security-repo
```

Usually resolves on retry within 5–10 minutes.

---

## Windows

### Tools report "command not found" on native Windows

**Symptom:** `jmo tools check` says a tool is installed but scans report it as missing.

**Cause:** The tool installed via chocolatey/scoop adds to PATH in a new shell only. Current shell didn't pick up the update.

**Fix:** Close and reopen your terminal. Or run `refreshenv` (chocolatey helper).

### ZAP fails to start on Windows

**Symptom:** ZAP DAST scan fails immediately on launch.

**Cause:** ZAP requires Java 17+ and a GUI subsystem on Windows even in headless mode.

**Fix:** Install Java 17: `choco install openjdk17` (or `winget install EclipseAdoptium.Temurin.17.JDK`). For headless CI, prefer running ZAP through Docker.

### Line ending issues (pre-commit fails)

**Symptom:** `pre-commit` reports "mixed line endings" on files you didn't touch.

**Fix:**

```bash
git config core.autocrlf false
```

See [packaging/WINDOWS_COMPATIBILITY.md](../packaging/WINDOWS_COMPATIBILITY.md) for more Windows-specific guidance.

---

## Output and reports

### Dashboard HTML shows "No data" in browser

**Symptom:** `open results/summaries/dashboard.html` loads but the charts are empty.

**Cause:** With more than 1,000 findings, the dashboard loads them from `dashboard-data.json` in the same directory, which works only over HTTP. If you moved `dashboard.html` alone, or opened it as a local file, the page has no data. With 1,000 findings or fewer, the data is inside `dashboard.html`.

**Fix:** Keep `dashboard.html` and `dashboard-data.json` together, and serve them over HTTP:

```bash
python -m http.server 8080 -d results/summaries/
# open http://localhost:8080/dashboard.html
```

### SARIF upload to GitHub fails with "Invalid SARIF"

**Symptom:** `github/codeql-action/upload-sarif@v4` rejects the SARIF file.

**Cause:** Usually the SARIF file is truncated (scan was killed mid-write) or contains adapter-emitted findings that don't round-trip through the schema validator.

Another cause is a file that v1.1.1 wrote for an image or a URL. It held the scanner's name for them as the address, such as `alpine:3.20 (alpine 3.20.10)`. GitHub refuses such a file whole, with `SARIF URI scheme "alpine" did not match the checkout URI scheme "file"`.

**Fix:**

```bash
python -m json.tool results/summaries/findings.sarif > /dev/null    # validate JSON
```

A file with such an address passes this check. Write it again with a newer version of JMo.

If validation passes locally but GitHub rejects it, open an Issue with the full SARIF and the GitHub error.

---

## Developer and CI Troubleshooting

Quick lookup for contributor, local venv, Docker build, Windows encoding, and CI issues.

| Issue | Solution |
|-------|----------|
| Tests failing | `make test` (already carries `--maxfail=1` via `TEST_FLAGS`). No local coverage gate exists — CI's floor is 85%, in `coverage-aggregate`'s "Verify coverage threshold" step (#756) |
| Tool not found, or tool startup crash | `jmo tools check`, then `jmo tools install`; for a crash, `jmo tools clean --force && jmo tools install <tool>` |
| Pre-commit fails | `make fmt`, `make lint` |
| `No module named pytest` when the venv demonstrably has it | You are on a different interpreter. On Windows the venv is `.venv/Scripts/python.exe`, never `.venv/bin/python`, and `chmod +x` is a no-op there — so `[ -x .venv/bin/python ]` is false *whatever* exists, and PATH `python3` wins. Use `.venv/Scripts/python.exe -m pytest` or `uv run pytest` (resolves the project venv everywhere — note it syncs against `uv.lock` first). The Makefile's `PY` probe tries both layouts (#722) |
| `uv.lock needs to be updated, but --check was provided` | Deps changed in `pyproject.toml` without relocking. `make deps-lock && git add uv.lock`. Local `uv sync` refreshes a stale lock silently; CI and pre-commit hard-fail — that asymmetry is deliberate |
| SQLite locked | Let the other `jmo` process that is writing `.jmo/history.db` finish, or stop it, then retry |
| Docker persistence | Mount `.jmo/` volume |
| Daily nightly fails, and the visible failure count is exactly 20 | `--maxfail=20` truncation. The run's Summary tab lists every caught failure; fix them, re-dispatch with `gh workflow run scheduled.yml --ref main -f task=nightly`, repeat. See [testing.rules.md](../.claude/rules/testing.rules.md) "Bug Archeology" |
| Code on main works but Docker images don't | Container code is whatever shipped in the last release tag. `scripts/cli/` and `scripts/core/` fixes don't propagate until the next `v*` tag triggers `release.yml` and rebuilds GHCR images. `tests/` fixes ARE effective immediately — pytest runs on the host |
| `PermissionError: [Errno 13]` from `Path.exists()` inside a container | Python 3.12 and 3.13 raise it; 3.14's `exists()`, `is_dir()` and `is_file()` return False, so the path reads as missing and an `except OSError` never runs (#1747). UID mismatch on a bind mount (host 1001 vs container `USER jmo` 1000). In a test: `os.chmod(tmp_path, 0o777)` before `docker run`. In code: where unreadable must not pass for missing, use `scripts/core/stat_probe.py`, which raises on every version, and handle the `OSError`; where it may, `try/except OSError` around the `Path` method. See [testing.cross-platform.rules.md](../.claude/rules/testing.cross-platform.rules.md) |
| `expected_tools` count off by one after a `TOOL_MATRIX` change | Don't edit a number: `tests/e2e/test_docker_workflows.py` and `.github/workflows/scheduled.yml`'s `validate-image` job both ask the image for the `TOOL_MATRIX` it was built with. A mismatch means the image and the matrix disagree, so add or remove the tool in `Dockerfile` (versions via `update_versions.py`) |
| Docker build fails with `tar: not in gzip format` / `gzip: stdin: not in gzip format` | A download that was added without `scripts/dev/fetch_image_download.sh`, with a plain `curl -sSL`, which exits 0 on an HTTP error, returned an HTML error page or partial body. A program from a GitHub release is downloaded in `Dockerfile` with `scripts/dev/fetch_image_download.sh`, which has the right flags and compares the file with its sha256 in `scripts/dev/image_downloads.sha256`: a file that is not the pinned one stops the build there, before it is unpacked, with a message that names the URL. Every other download there MUST use `curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600`. An archive also gets a `gzip -t`/`xz -t`/`unzip -t` integrity check before extraction. See [docker.rules.md](../.claude/rules/docker.rules.md) |
| `UnicodeEncodeError` / `UnicodeDecodeError` locally on Windows but CI is green | CI's test steps set `PYTHONUTF8: "1"` (`ci.yml`), forcing UTF-8 for `open()`, `read_text()` **and** stdio — an environment no real user has. Reproduce with `PYTHONUTF8` unset. See [windows-encoding.rules.md](../.claude/rules/windows-encoding.rules.md) |
| `ruff --select PLW1514` says "All checks passed" on a file that demonstrably fails to decode | It flags `p.read_text()` only when it can prove the receiver is a `Path`; it cannot type `(tmp_path / "x").read_text()` — the dominant pytest idiom. 153 flagged vs 1198 real sites. Treat the lint count as a **lower bound**, never the sole guard |
| A commit shows thousands of changed lines for a small edit | `Path.write_text()` on Windows translates `\n` → `\r\n` (`newline=None` → `os.linesep`), converting a whole LF file. Use `write_bytes()`. A file the Write tool or a script *creates* is LF, so a renamed or recreated CRLF file flips too. `scripts/dev/check_eol_flips.py` catches both (the `eol-flips` pre-commit hook and CI job; by hand, `--base origin/dev`); it diffs the whole tree because a per-file `-- "$f"` check cannot pair a rename. `grep -c $'\r'` is NOT reliable under MSYS |
| CI failures generally | Check matrix tests, coverage, pre-commit. Release-specific: [release.rules.md](../.claude/rules/release.rules.md) (~25 entries). Contributor-facing: [CONTRIBUTING.md#ci-troubleshooting](../CONTRIBUTING.md#ci-troubleshooting) |

---

## Still stuck?

1. **Check your version:** `jmo --version` — is it current?
2. **Check the CHANGELOG** — recent fixes may match your symptom.
3. **Search existing Issues:** [github.com/jimmy058910/jmo-security-repo/issues](https://github.com/jimmy058910/jmo-security-repo/issues?q=is%3Aissue)
4. **Open a new Issue** with:
   - `jmo --version` output
   - Your OS and Python version
   - The full command that failed
   - Full output with `--human-logs`
5. **For security issues**, use [GitHub Security Advisories](https://github.com/jimmy058910/jmo-security-repo/security/advisories/new) instead.

---

**Last Updated:** August 2026 | **JMo Security v1.1.1**
