---
title: Cross-Platform Testing (Windows/macOS/Linux)
paths:
  - tests/**/*.py
  - .github/workflows/ci.yml
references:
  - testing.rules.md (test infrastructure)
  - TEST.md (complete testing guide)
---

# Cross-Platform Testing & Windows Hang Prevention

**What this covers:** Path handling, platform-specific test skips, and critical rules to prevent Windows CI hangs that have historically plagued this project.

## Encoding & line endings — moved

Console-codec and newline-translation rules now live in
[windows-encoding.rules.md](windows-encoding.rules.md), scoped to the code that
writes output or rewrites files. They used to load on **every** `scripts/**/*.py`
read, which is why this file was 23 KB on an adapter touch.

## Home Directory (Platform-Aware)

```python
# WRONG: Only works on Unix (HOME not set on Windows)
monkeypatch.setenv("HOME", str(tmp_path))

# CORRECT: Works on Windows, macOS, Linux
from pathlib import Path
monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
```

## Platform Detection & Skips

```python
from tests.conftest import IS_WINDOWS, IS_LINUX, IS_MACOS
from tests.conftest import skip_on_windows, unix_only

@skip_on_windows  # Skips with clear reason
def test_unix_permissions():
    pass

@unix_only        # Alias for skip_on_windows
def test_symlinks():
    pass

if IS_WINDOWS:
    # Skip certain assertions on Windows
    pass
```

## Command-Not-Found Error Matching (Cross-Platform)

```python
from tests.conftest import is_command_not_found_error

# Works on all platforms (different error messages per OS)
assert is_command_not_found_error(stderr)  # True if "not found" on Unix, "cannot find" on Windows
```

## Common Cross-Platform Issues

| Issue | Windows | Solution |
|-------|---------|----------|
| `chmod` permissions | No effect (no Unix execute bits) | Skip with `@skip_on_windows` |
| File locking | More aggressive | Close files before deletion |
| Process spawning | Different error codes | Test `!= 0`, not specific codes |
| TEMP directory | Uses `%TEMP%` | `Path.home() / "AppData" / "Local" / "Temp"` |
| Directory listing order | NTFS lists sorted, ext4 by hash, tmpfs newest first, so CI's order is not yours. #1633 installed the checksum file as the binary: the first `rglob` match, on CI only | Never take the first match of `rglob`/`glob`/`iterdir`/`listdir`; sort it or select by exact name. `make platform-check` forces both orders |
| Long `--basetemp` | git object paths pass 260 chars: `test_clone_from_tsv.py`'s two push tests failed at a 238-char basetemp, 66 passed at a short one (2026-10-17) | Keep `--basetemp` short |
| A path searched for inside serialized text | `json.dumps` escapes each `\` as `\\`, so `str(path) in text` is False for every Windows path. On #1676 windows-2022 showed a green tick over that one failure (2026-11-18); `make platform-check` does not cover path separators | Parse the text and compare `Path` values, or search for `json.dumps(str(path))[1:-1]` |

## Windows CI Architecture

**Pinned configuration:**

- `windows-2022` (stable, D: drive for fast I/O).
- `TEMP=D:\Temp` set via a CI step (30% I/O speedup).
- `-p no:xdist -p no:rerunfailures` (disables plugins that cause socket deadlocks).
- `--timeout=60` per test (halved from 120s for faster failure detection).
- `-m "not smoke and not requires_tools and not docker and not slow and not benchmark and not stress"`.
- Post-test cleanup: `Stop-Process` kills orphan processes.
- `timeout-minutes: 25` on the test step of the advisory Windows entry in `test-sharded`,
  inside the job's 30. The native groups have only their job's 30. The serial suite took
  633-908 s of step time on 2026-11-16, and at 15 minutes slow runners cut it off under a
  green tick in 7 of the 111 most recent jobs (#1637). Size this limit from the slowest run
  plus the runner spread (about 240 s on one tree), not from the average.
- **A green `windows-2022` check that did not pass carries a `failure`-level annotation; a
  passing one carries none.** `gh api repos/{owner}/{repo}/check-runs/<job id>/annotations`
  tells them apart in one call; read `annotation_level`, not the count, because a passing
  job can carry a `notice` (every ubuntu-latest job carried a runner-image migration notice
  on 2026-11-16). `has timed out after` is a cut-off, `Process completed with exit code 1`
  is failing tests, `exit code 2` a collection error. A `cancelled` job annotated
  `Canceling since a higher priority waiting request` is the concurrency rule, not a
  failure. Measured 2026-11-16 over 111 jobs: 7 cut off, 4 exit 1, 2 exit 2, every one
  under a green tick. The annotation says only that it did not pass; the counts still come
  from the step's `N passed, N skipped` line.

## CRITICAL: Windows Test Hang Prevention

This project has a documented history of Windows CI hangs. These rules are **mandatory**:

| Rule | Why | Example |
|------|-----|---------|
| **Always pass `timeout=` to `subprocess.run`** | No-timeout calls become orphan processes | `subprocess.run(cmd, timeout=60)` |
| **Always mock `ToolInstaller`** | Real installs spawn `cmd.exe`/`node.exe` that hang | `@patch("scripts.cli.tool_installer.ToolInstaller")` |
| **Use `-p no:xdist` on Windows/macOS CI** | pytest-rerunfailures 16.x + xdist deadlocks with pytest-timeout thread cleanup | CI sets `-p no:xdist` in `ci.yml` |
| **Use `join(timeout=N)` on threads** | Bare `.join()` blocks forever if the thread hangs | `thread.join(timeout=10)` |
| **Don't spawn >100 threads in tests** | Windows thread creation is expensive | Use `concurrent.futures` with `max_workers` |
| **Mark real-tool tests `@pytest.mark.requires_tools`** | CI excludes them; tools aren't installed | `-m "not requires_tools"` in `ci.yml` |

## Root Cause: pytest-timeout Thread Method on Windows

pytest-timeout uses `timeout_method = "thread"` on Windows (signal-based doesn't work). When a subprocess hangs:

1. The thread method can kill the Python test thread.
2. But NOT the child process (which becomes an orphan).
3. `--reruns` then retries the test, multiplying hang time.

### Symptom: a local suite half suddenly takes much longer than its recorded time

The same orphan mechanism bites **locally**, and it looks like a performance
regression in whatever you just changed. Measured 2026-08-15: a suite half that
had just run in **391 s** blew past a 600 s cap on the next run, and the cause
was orphaned workers from *earlier* runs — several still accumulating CPU at
**850-1020 CPU-seconds**. Killing a foreground run (timeout, Ctrl-C, tool cap)
reliably leaves its `-n 8` workers behind.

**Check before concluding your change is slow:**

```powershell
Get-Process python* | Select-Object Id, CPU, StartTime | Sort-Object StartTime
```

Old `StartTime` values with large `CPU` are orphans. Do **not** blanket-kill
while a run is in flight — you cannot tell its workers from the strays by name,
and you will sabotage the run you are trying to measure. Either wait for the
current run to finish and then clear them, or start the run in the background and
accept the slower wall clock. This is why CI has a post-test `Stop-Process`
cleanup step.

**If Windows CI hangs:**

1. Check for missing `timeout=` in subprocess calls.
2. Check for missing mocks on `ToolInstaller` / `subprocess.run`.
3. Check for bare `.join()` on threads (must use `timeout=N`).
4. Check for tests spawning real tools without `@pytest.mark.requires_tools`.
5. If all else fails, verify `shell=False` explicitly in subprocess calls.

## Subprocess Testing Rules

1. **Always mock `subprocess.run`** for tests calling external commands.
2. **Never assume tools exist** — mock `tool_exists()` and `find_tool()` together.
3. **Use `shell=False`** in production code (security requirement).
4. **Verify mock signatures** — test `shell=False` explicitly.

## Docker Bind-Mount UID Mismatch (Linux CI)

GitHub Actions runners use **UID 1001**. JMo Docker containers run as **`USER jmo` (UID 1000)** by default. Bind-mounted host directories preserve host ownership, so:

- pytest's `tmp_path` is owned by UID 1001 with mode `0o700` (pytest default).
- Container code runs as UID 1000, treated as "other" relative to host UID.
- Without world-rwx bits, the container can't even `stat` mounted files → `EACCES`.
- **What `Path.exists()`, `is_dir()` and `is_file()` do then depends on the Python** (measured on 3.12.15, 3.13.5 and 3.14.10). 3.12 and 3.13 raise `PermissionError`, which crashes a caller that does not catch it. 3.14 returns `False`: unreadable reads as missing, and an `except OSError` around the check, or around a call that makes one, never runs. `jmo report --fail-on HIGH` wrote 0 findings and exited 0 that way (#1747). Where the two need different answers, use `scripts/core/stat_probe.py`, which raises on every version.
- **A directory that lists but cannot be searched (mode `0o400`) is the case that hides.** `iterdir()` works and the check of each entry fails, so on 3.14 `[p for p in d.iterdir() if p.is_dir()]` is empty. With `0o000`, `iterdir()` itself raises on every version.
- **Test this with real permissions** (`needs_permissions` and `path_mode` in `tests/conftest.py`). A test that patches a `Path` method to raise shows what the code does with an error, not that Python raises one: the ones for these checks passed on 3.14. Keep one for Windows, where `chmod` takes nothing away.

**Fix pattern** for tests that bind-mount pytest `tmp_path`:

```python
def test_docker_thing(self, tmp_path: Path):
    # Create test fixtures under tmp_path...
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "app.py").write_text("...")

    # UID-mismatch fix (mirrors scheduled.yml:1083 pattern):
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(str(tmp_path), 0o777)
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(str(src_dir), 0o777)

    result = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{tmp_path}:/scan", ...],
        ...
    )
```

**Why `0o777` and not something tighter:**

- `0o755` doesn't include write for "other" → container can't create result subdirs.
- `0o757` works but visually unusual.
- `0o777` is the established convention (matches `scheduled.yml:1083`).
- Marked with `# nosemgrep:` because it's intentional test infrastructure on a run-scoped tmp dir.

**Alternative when test doesn't fundamentally need non-root**: pass `--user 0:0` to docker run (run as root, traversal not blocked).

**Variant: arbitrary UID (`--user $(id -u):$(id -g)`)** — semgrep and other tools that write to `~/.cache` will fail because no `/etc/passwd` entry exists for that UID, so `HOME` resolves to `/`. Set `-e HOME=/tmp` explicitly so the container has a writable home.

**A container-written `individual-*` directory is 0o700 on purpose, and a host-side glob against it fails silently.** `scan_orchestrator.setup_results_directories` (and each scan job's own `out_dir.mkdir`) creates `results/individual-repos/` and its siblings with `mode=0o700` — raw scanner output can hold secrets. A test running as a *different* uid than the container's `jmo` (CI: 1001 vs 1000) cannot even traverse that directory, and `Path.rglob`/`glob` swallow the resulting `PermissionError` and return `[]` rather than raising — indistinguishable from "the file was never written" (measured: `test_docker_workflows.py`'s osv-scanner test read `[]` in CI while the container had written the row fine; 0 matches at `--user 1001`, 1 at `--user 1000`, same directory). Read such a file back *through a second container run*, as the image's own user, instead of globbing it from the host — see `container_find`/`read_file_via_container` in `tests/e2e/test_docker_workflows.py`. Reads under `summaries/` (created with no explicit `mode`, so default `0o755`) are unaffected.

## Containers a Test Starts

Start every JMo container with `run_container` (`tests/conftest.py`), from a
`docker`-marked test, never with `subprocess.run(["docker", "run", ...])`:

- **It names and labels the container and removes it on any exception.** `--rm`
  removes a container that exits. One whose `docker run` client is killed between
  create and start (a subprocess `TimeoutExpired`, Ctrl-C) never exits, so it stays
  in "created" for good, holding its anonymous volumes. A run's own sweep, and the
  next run's removal of runs whose process is gone, find containers by label only.
  Label a volume a test creates with `docker_test_labels()`.
- **It mounts the run's cache volume on `/home/jmo/.cache`,** the image user's
  cache directory, where trivy keeps its database. Without it every scan
  container downloaded trivy's database into its own layer: one download per
  scan container, against one per run with the volume (measured serially
  against the published image, 2026-11-27). A test that mounts something of its
  own under that directory passes `cache=False`.
- **The `docker` marker takes a machine-wide lock**, outside pytest-timeout's
  timer, so Docker tests run one at a time under any `-n` and across concurrent
  runs. `xdist_group` would do nothing without `--dist loadgroup`, which no job or
  Makefile target passes.
- **Give a Docker class a timeout marker above its tests' subprocess budgets**
  (`SETUP_BUDGET` plus the longest test's). pyproject's 120 s default sat
  below most of them, and pytest-timeout's thread method ends the process with no
  `finally`, so the container outlived the run.

## Workflow Marker Filter Convention

Pytest invocations in CI workflows use these filter sets. Each filter is tuned to match the runner environment's actual capabilities (which tools/packages are installed).

| Workflow:Job | Filter | Rationale |
|---|---|---|
| `ci.yml` test-sharded — Ubuntu ×4 | `-m "not smoke and not requires_tools and not docker and not benchmark and not stress"` | **The only job that produces coverage** (`--cov=scripts`). `coverage-aggregate` merges the four shard XMLs and enforces the 85% floor. `slow` included. |
| `ci.yml` test-sharded — macOS (not on a pull request) | `-m "not smoke and not requires_tools and not docker and not benchmark and not stress"` | Same suite, **no coverage** — the step is literally named "Run tests (macOS, no coverage)". |
| `ci.yml` test-sharded — Windows (not on a pull request) | `-m "not smoke and not requires_tools and not docker and not slow and not benchmark and not stress"` | Adds `not slow` for runtime; also `-p no:xdist -p no:rerunfailures`, `--timeout=60`. **No coverage.** |
| `ci.yml` windows-native-collect, steps "Assert the suite still collects" and "Assert the optional-dependency packages still collect" | `-m "not smoke and not requires_tools and not docker and not slow and not benchmark and not stress"` | `--collect-only` count guards. The first fails under 17700 collected: 99% of the count on Windows (17882: 17915 on 2026-12-23, less the 38 tests that #1901 took out, plus its 5 new ones), rounded down to a full hundred. The second fails under 319 in `tests/jmo_mcp`: collected (323) minus one less than its smallest file (5). A count more than 5% above its floor prints a notice to raise it. Not a test run; no coverage. |
| `ci.yml` windows-native-shard, step "Run this group of the suite on a native (non-UTF-8) console" | `-m "not smoke and not requires_tools and not docker and not slow and not benchmark and not stress"` | **The one Windows run of the suite on a pull request** (#1902), in two groups (`--splits`/`--group`, `least_duration`). The flags of the Windows row above, and no `PYTHONUTF8`. `windows-native-encoding`, the check `main` requires, runs no test: it is red unless the floors and every group succeeded. No coverage. |
| `ci.yml` tool-contract-tests | `-m "requires_tools"` | Tools installed via the `Install tools` step earlier in the job. |
| `ci.yml` windows-opengrep | `-m "requires_tools"` | The one Windows job that runs `requires_tools`: opengrep installed by `jmo tools install`, three test files, `-p no:xdist -p no:rerunfailures`, no `PYTHONUTF8`. The step fails on any skip (read from the junit file) and under a floor of 37 tests. |
| `scheduled.yml` Nightly Extended | `-m "not requires_tools and not smoke"` | Includes the slow tests and the timing tests (`benchmark`, `stress`) intentionally, since nightly has the time budget. Excludes real-tool tests because the runner installs only TruffleHog and Bandit, not the scanners that the tests marked `requires_tools` need, and smoke tests because they would only skip: the job names no release to test (`JMO_SMOKE_VERSION`). |
| `scheduled.yml` Tool Output Contract Tests | `-m "requires_tools"`, then the answer-key files with no filter | The contract selection, then `generate_golden.py --check` (all 14 tools), then the six answer-key files after their keys and the OSV databases are fetched. `require_passed.py` fails the step on 0 passed, and the answer-key step on any skip. Replaced the juice-shop smoke job, which read green on 0 passed (#1349). |
| `scheduled.yml` Integration matrix | `-m "integration and not slow"` | Per-component integration tests; `not slow` keeps matrix runtime bounded. |
| `scheduled.yml` E2E (×2 jobs) | `-m "not docker"` | E2E tests that don't require local Docker daemon (Released Package + general E2E). Each job then fails unless the skipped node ids are exactly its list in `tests/e2e/expected-skips.yml` (`scripts/dev/check_skip_set.py`). |
| `scheduled.yml` e2e-ubuntu real-tool integration | `-m "requires_tools"`, ten named `tests/integration/` files and `test_linux_specific.py` | The scanners `make tools` installed; no xdist (zap's proxy port, trivy's cache lock). `require_passed.py --max-skipped 0`. Selected by no job until 2026-11; `test_requires_tools_reachable.py` now checks every `requires_tools` test per test, not per file. |
| `scheduled.yml` E2E real-tool scans | `-m "requires_tools"` | Real-tool tests after installing the tool matrix. |
| `scheduled.yml` Tool Integration matrix | `-m "requires_tools"` | Same as E2E real-tool scans, sharded. |
| `release.yml` released-package-smoke | `-m smoke` on `tests/smoke`; a dry run adds `-k "not TestPyPIMetadata"` | The only job that runs the smoke tests (#1731). They install the version they are told to test and pull its image; without `JMO_SMOKE_VERSION` they skip. `require_passed.py --min 11 --max-skipped 0` fails the job on any skip (`--min 9` in a dry run). |

**Why the filter matters**: Nightly Extended Tests fixes from 2026-04-26 added `-m "not requires_tools and not smoke"` after `pytest tests/` was running EVERY test including ones that need real tools (the Nightly runner installs only TruffleHog and Bandit, not the scanners that the tests marked `requires_tools` need). Without the filter, `test_advanced_targets.test_deep_profile_scan` (now `test_full_matrix_scan`; requires real scanners) would fail by design. The smoke tests, such as `test_released_package.test_cli_help_works`, are in the filter for another reason: any `-m` replaces the `-m 'not smoke'` of `addopts`, so a bare `-m "not requires_tools"` would select them, and without `JMO_SMOKE_VERSION` they skip.

**Pull requests do not run the timing tests (#1901).** A timing test is a test that is about
speed or memory: what it is there to show is that something is fast enough or small enough, by
a bound on elapsed time, on a rate or on memory. Mark it `benchmark`, on the test itself
(`stress` where it carries that already). These are not timing tests and get no marker,
although they hold a number of seconds or bytes: a test of behaviour with a generous bound as
a safety net beside its real assertion; a lower bound; a bound that tells a linear algorithm
from a runaway one, or a store that stays small from one that grows without end; a test of a
timing helper itself; a test that is only long, which is `slow`.

- **A pull request, and a push to `dev` or `main`:** every run of the general suite in `ci.yml`
  deselects `smoke`, `requires_tools`, `docker`, `benchmark` and `stress`. The Windows jobs
  deselect `slow` too. The Linux shards, and macOS on a push, run the slow tests.
- **The nightly runs them all:** `nightly-extended-tests` runs the whole suite, slow and
  timing tests included, with `-m "not requires_tools and not smoke"`, then the folder
  `tests/performance/` with no filter.
- **One exception:** `policy-gate` in `ci.yml` runs
  `tests/performance/test_policy_performance.py` by its path on every pull request. Its four
  timing tests need OPA, which the nightly job does not install, so there they skip.
- **The wheel tests** (`tests/integration/test_wheel_install.py`) are slow tests of behaviour,
  so they stay on pull requests.

`tests/unit/test_timing_tests_run_nightly.py` pins this.

**Convention rules-of-thumb**:

- **Always exclude `requires_tools`** unless the runner explicitly installs the real tool binaries, **and `smoke`** unless the job sets `JMO_SMOKE_VERSION`. The smoke tests install that release themselves, and skip when none is named.
- **Always exclude `docker`** unless the runner has a Docker daemon (Linux runners do; macOS/Windows runners require setup).
- **`slow` is NOT excluded from PR-time CI.** The **Ubuntu** shards, and macOS on a push, run `-m "not smoke and not requires_tools and not docker and not benchmark and not stress"` — slow tests included. The Windows jobs (`windows-native-shard`, the floors in `windows-native-collect`, and `test-sharded`'s Windows entry on a push) add `and not slow`; so do the steps "Run unit tests" and "Run CLI tests" of `nightly-cross-platform`, which lives in **`scheduled.yml`**, not `ci.yml`. Exclude it when the job's budget is tight, not because it is PR-time.
- **There is no "Quick coverage check" job.** The table above used to list one, with a `≥70% threshold` it did not have, citing `:352` — which is the Windows shard, a step named "no coverage". `ci.yml` has exactly one coverage gate: the `Verify coverage threshold` step of `coverage-aggregate`. If you are hunting a coverage failure, that is the only place it can come from.
- **Use `-m "<marker>"` to RUN only that marker**'s tests after installing prerequisites; use `-m "not <marker>"` to EXCLUDE.

### Reproducing a shard locally

**Use the sharded filter, not the coverage filter.** They are not the same suite,
and the coverage one is strictly smaller:

```bash
# What the shards actually run -- this is the one to reproduce
pytest tests/ -p no:xdist -m "not smoke and not requires_tools and not docker and not benchmark and not stress"
```

Verifying with `and not slow` appended is verifying against fewer tests than gate
the PR. Measured on #722: a full local `tests/unit tests/cli` sweep came back
**4552 passed, 0 failed** with the coverage filter, while shard 3 failed on
`tests/integration/test_scan_accounting.py` — a `@pytest.mark.slow` test the
local filter had deselected. Two independent gaps compounded: the wrong marker
filter *and* omitting `tests/integration/` from the path list.

The bullet above this one used to say slow was excluded in PR-time CI, which is
what produced that run. It contradicted the table in this same section — when
they disagree, the table is generated from the workflows and wins.
