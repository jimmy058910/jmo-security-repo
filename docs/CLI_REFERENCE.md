# JMo Security CLI Reference

Complete reference for all CLI commands and flags. Run `jmo <command> --help` for the latest options.

**Version:** 1.1.1 — tracks `__version__` in `scripts/core/jmo_version.py` and `version`
in `pyproject.toml`. A release bumps those two by hand, and this line with them.
**Last Updated:** 2026-08-22

---

## Quick Reference

| Command | Purpose |
|---------|---------|
| `jmo wizard` | Interactive guided scanning |
| `jmo scan` | Scan with full control |
| `jmo report` | Generate reports from scan results |
| `jmo ci` | Scan + report for CI/CD pipelines |
| `jmo diff` | Compare two scans |
| `jmo tools` | Manage security tool installation |
| `jmo history` | Manage scan history database |
| `jmo trends` | Analyze security trends |
| `jmo schedule` | Manage scheduled scans |
| `jmo policy` | Policy-as-Code management |
| `jmo attest` | Generate SLSA attestations |
| `jmo verify` | Verify attestations |
| `jmo build` | Build Docker images |
| `jmo mcp-server` | Start AI remediation server |
| `jmo setup` | First-time setup |
| `jmo adapters` | Manage adapter plugins |
| `jmo validate` | Run JMo's pre-release checks (from a checkout of its repository) |

---

## Common Flags

These flags are shared across multiple commands:

| Flag | Description | Used By |
|------|-------------|---------|
| `--config FILE` | Config file (default: `jmo.yml`) | scan, report, ci |
| `--human-logs` | Human-friendly colored logs instead of JSON | scan, report, ci, setup, diff, history, trends, policy, attest, verify, mcp-server |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN`, `ERROR` | scan, report, ci, setup, diff, history, trends, policy, attest, verify, mcp-server |
| `--results-dir DIR` | Results directory | scan, ci, report, wizard, history store, mcp-server |
| `--history-db PATH` | SQLite database path (default: `.jmo/history.db`) | scan, ci, history, trends (not `explain`), diff, wizard |
| `--threads N` | Worker thread count | scan, report, ci, wizard |
| `--timeout SECS` | Per-tool timeout | scan, ci, wizard |
| `--memory-budget MB` | Most memory the scan's tool runs hold at once | scan, ci |
| `--tools TOOL...` | Override tool list (space- or comma-separated; an unknown name exits 2) | scan, ci |
| `--skip-tools TOOL...` | Remove tools from the list (same rules) | scan, ci |
| `--fail-on SEV` | Severity threshold for exit code | report, ci, wizard |
| `--allow-missing-tools` | Skip missing tools instead of failing; installs nothing | scan, ci |
| `--no-install` | Install nothing and ask nothing before the scan | scan, ci |

The tables of `jmo diff`, `jmo history`, `jmo trends` and `jmo policy` below leave out
`--human-logs` and `--log-level`, which each of their subcommands also takes. `jmo --version`
prints JMo's version.

---

## Exit Codes

`jmo` commands use the same three codes. Individual command sections
below say what each code *means* for that command, but never introduce a
fourth. The exception is `130`, which some commands give for Ctrl-C. `jmo scan`
and `jmo ci` do when it stops a scan, or is pressed at the install prompt or
during the install.

| Code | Meaning | Examples |
|-----:|---------|----------|
| `0` | Success. The command ran and the answer is affirmative. | Scan completed; `validate` verdict GO; policy passed; `--help`; `--version` |
| `1` | The command ran, and the answer is negative — **or** it hit a runtime error. | Findings at or above `--fail-on`; `validate` verdict NO-GO; a policy FAILED; verification failed; `opa` not installed, for a `jmo policy` subcommand that needs it |
| `2` | **Usage error, or nothing to check.** The command was invoked incorrectly, or had nothing to check, and did not run. | Unknown flag or subcommand; missing required argument; mutually exclusive flags; an unknown name or a path that does not exist; a scan left with no tool (`--skip-tools` naming every one, or `tools: []`); a [policy setting](POLICY_AS_CODE.md#accepted-values) JMo cannot read; a severity threshold (`--fail-on`, or `fail_on` in `jmo.yml`) that is not a severity; `opa` not installed when `jmo report` or `jmo ci` must fail on a policy violation; a scan with no usable target, and six more cases (below) |

Some commands exit `1` where this table says `2`: `jmo diff` (a missing argument, folder or
scan ID), `jmo schedule` (an unknown schedule, or `create` without a target), `jmo history`
(an unknown scan ID, or a results folder that is not there), `jmo trends show` and
`jmo trends compare` (an unknown `SCAN_ID`), a `jmo history` or `jmo trends` subcommand that
needs a history database and finds none, `jmo adapters validate` (a file that is not there),
`jmo tools check` (an unknown tool) and `jmo tools debug` without a tool. Leaving out an
argument that the table of a command below calls required still exits `2`.

The distinction that matters is **1 vs 2**. `1` means the check ran and
reported a problem; `2` means nothing was checked. A CI gate that treats every
non-zero code as "blocked" is safe, but a gate that treats `1` as "the scan
found something" must not also receive `1` for "you typo'd the policy name" —
that run proved nothing while looking like a working gate.

Consequently, in most commands, naming something that does not exist is a usage error:

```console
$ jmo policy test does-not-exist --findings-file results/summaries/findings.json
ERROR  Policy not found: does-not-exist
$ echo $?
2                     # usage error - nothing was evaluated

$ jmo policy test owasp-top-10 --findings-file results/summaries/findings.json
...
❌ FAILED
...
Violations: 101
...
$ echo $?
1                     # the policy ran and failed - block the release
```

> **Changed in v1.1.0.** `jmo policy test`, `validate`, `show` and `install`
> previously returned `1` for both cases, and `jmo history` / `jmo trends` with
> no subcommand printed a usage error but exited `1`. Scripts that keyed on `1`
> meaning "any problem" are unaffected; scripts that need to tell a failed gate
> from a broken invocation now can.

`jmo scan` and `jmo ci` also exit `2` in seven cases where they stop before
scanning anything. They write no results, store nothing in history, and leave an
earlier scan's results as they were. What `--tsv` cloned or updated under `--dest`
stays, also when `--dest` lies inside the results directory:

- **No usable target.** None was given, or every one was rejected: a path that
  does not exist, an empty `--repos-dir`, a `--tsv` whose every clone failed.
- **The install prompt was answered with `[3] Cancel scan`.** Ctrl-C at that
  prompt exits `130` instead.
- **Nothing to scan with.** `--allow-missing-tools` was given, and none of the
  requested tools that read these targets is installed.
- **`--resume` with other targets, or under another file-system encoding.** The
  targets are not those of the stopped scan, or one would get another results folder
  than it had there. And a scan is resumed only under the file-system encoding it was
  stopped under, because a name can mean another file under another one. The locale
  and Python's UTF-8 mode (`PYTHONUTF8`, `-X utf8`) set that encoding. The message
  names the differences. Nothing is installed, and the stopped scan can still be
  resumed with its own targets under its own encoding, with one exception: if it had
  completed a target, and the place of one of its repositories or IaC files could not
  be determined when it started, it cannot be resumed, and `--no-resume` starts
  afresh. All this is asked only when the stopped scan had the same configuration and
  had completed a target. When it had not, or when the encoding is the same and the
  results of its completed targets are gone, the scan skips nothing and starts fresh
  with the targets it is given.
- **A target's place or the stopped scan's results cannot be looked at.** The system
  gives an error for the path of a repository or an IaC file, or for the results
  directory or a folder in it, so JMo cannot tell whether this scan may go on from
  the stopped one. This holds only where the results directory has a stopped scan
  with the same configuration, the same file-system encoding and at least one
  completed target, and there it holds without `--resume` too. The message names the
  path and the reason. `--no-resume` passes this comparison by.
- **The results directory cannot be made.** JMo may not write there, or a file
  has the name of one of its folders. The message names the folder and the reason.
- **The session file of a new scan cannot be written.** `.scan_session.json` in the
  results directory is the sign of a scan that has not finished. Without it, a
  stopped scan could not be told from a finished one. A resumed scan goes on with
  the file that is there.

A scan that ran keeps its own code, even when some of its targets were rejected:
`1` if no tool ran successfully on one of its targets, which includes a scan
with none installed when it starts scanning and no `--allow-missing-tools`: under
`--no-install`, after the answer `[2]` at the install prompt, or when the install
failed. A scan that raised an error also exits `1`.

> **Changed in v2.0.0.** Both commands exited `1` in the first three cases (no
> usable target, the scan cancelled at the install prompt, nothing to scan with),
> and for Ctrl-C at the install prompt (measured on v1.1.1). A script that checked
> for `1` to catch them must check for `2`, or `130` for Ctrl-C.

---

## Commands

### jmo scan

Run security scans against repositories, images, URLs, and infrastructure.

**Target Selection (mutually exclusive for repos):**

| Flag | Description |
|------|-------------|
| `--repo PATH` | Path to a single repository to scan |
| `--repos-dir DIR` | Directory whose immediate subfolders are repos to scan |
| `--targets FILE` | File listing repo paths (one per line) |
| `--tsv FILE` | TSV with a `url` or `full_name` column: clone each repository into `--dest`, then scan the clones ([guide](examples/scan_from_tsv.md)) |
| `--dest DIR` | Where `--tsv` clones to (required with it) |

`--dest DIR` is required with `--tsv`, and without `--tsv` it is a usage error (exit 2). Clones land at `<dest>/<owner>/<repo>`, and an
existing clone of the same URL is fast-forwarded. Only `https://`, `ssh://` and
`git@host:` URLs are cloned. `jmo.yml`'s `include`/`exclude` patterns match the
repository name in each URL, so a row they drop is never cloned.

Every repository gets its own folder under `individual-repos/`, whatever the target
flag. Two with the same folder name (`alice/app` and `bob/app`, a common case with
`--tsv`) are named after their parents, `alice__app` and `bob__app`.

**Additional Targets (can combine with repo targets):**

| Flag | Description |
|------|-------------|
| `--image IMAGE` | Container image to scan (format: `registry/image:tag`; repeatable) |
| `--images-file FILE` | File with one image per line |
| `--url URL` | Web application URL to scan (repeatable) |
| `--urls-file FILE` | File with URLs (one per line) |
| `--api-spec FILE\|URL` | OpenAPI definition (a file, or the http(s) URL it is served from) for zap to import. Needs `--url`, the API zap sends its operations to; without it, exit 2 |
| `--terraform-state FILE` | Terraform file to scan, such as main.tf (Terraform state is refused: no tool JMo runs reads it) |
| `--cloudformation FILE` | CloudFormation template to scan |
| `--k8s-manifest FILE` | Kubernetes manifest file to scan |

**GitLab Integration:**

| Flag | Description |
|------|-------------|
| `--gitlab-url URL` | GitLab instance URL (e.g., `https://gitlab.com`) |
| `--gitlab-token TOKEN` | GitLab access token (or use `GITLAB_TOKEN` env var) |
| `--gitlab-repo REPO` | Single GitLab repo (format: `group/repo`) |

**Kubernetes Live Cluster:**

| Flag | Description |
|------|-------------|
| `--k8s-context CONTEXT` | Kubernetes context to scan |
| `--k8s-namespace NS` | Kubernetes namespace to scan (without it: every namespace). Needs `--k8s-context`; use `current` for the current context |
| `--k8s-all-namespaces` | Scan all namespaces |

**Scan Configuration:**

| Flag | Description |
|------|-------------|
| `--results-dir DIR` | Base results directory (default: `results`) |
| `--config FILE` | Config file (default: `jmo.yml`) |
| `--tools TOOL [TOOL ...]` | Override tools list from config (default: the [tool matrix](TOOLS.md#the-tool-matrix)). `--tools trivy opengrep` and `--tools trivy,opengrep` are the same. A name that is not in the matrix is a usage error (exit 2) naming it, and a tool removed in v2.0.0 says so |
| `--skip-tools TOOL [TOOL ...]` | Remove tools from the list (same splitting and checking) |
| `--timeout SECS` | Per-tool timeout in seconds (default: `jmo.yml`'s `timeout`, else 600). Given here, it also wins over a tool's minimum (opengrep and zap: 900 s), where `jmo.yml`'s cannot lower one; a `per_tool.<tool>.timeout` wins over both |
| `--threads N` | Concurrent repos to scan (default: auto), and the most tool runs at once across the scan |
| `--memory-budget MB` | Most memory, in MB, the scan's tool runs hold at once (default: `jmo.yml`'s `memory_budget_mb`, else half the memory free at scan start, never below 700). Each tool's run is counted at its measured cost; a run larger than the budget runs alone |
| `--allow-missing-tools` | Skip missing tools instead of failing (creates empty JSON). With none of the tools that read the targets installed, nothing is scanned (exit 2). Installs nothing and asks nothing; with `--no-install` too, it wins |
| `--no-install` | Install nothing and ask nothing before the scan: a missing tool is recorded as `failed:not installed`, and the exit code is the scan's own. Without it, a scan installs the tools it is missing (and YARA-X's pinned rules) when nobody can answer, and asks at a terminal, where Install is the default: see [Pre-Scan Tool Checks](USER_GUIDE.md#pre-scan-tool-checks) for what that downloads |
| `--resume` | Resume the stopped scan in the results directory without asking. With no stopped scan there, the scan starts fresh; when it exits 2 is under [Exit Codes](#exit-codes) |
| `--no-resume` | Start a fresh scan and discard the stopped scan's session. Not together with `--resume` |

**History Storage:**

| Flag | Description |
|------|-------------|
| `--no-store-history` | Disable automatic history storage (enabled by default) |
| `--fail-on-store-error` | Exit non-zero if the scan could not be recorded in history. Off by default: storage is enabled unless `--no-store-history`, so a failed write would otherwise redden scans run purely for their findings. The failure is always reported at `ERROR` regardless of this flag |
| `--history-db PATH` | Path to history database (default: `.jmo/history.db`) |
| `--no-store-raw-findings` | Don't store raw findings (security: prevents secret persistence) |
| `--encrypt-findings` | Encrypt findings in database (requires the `JMO_ENCRYPTION_KEY` env var and the `cryptography` package; without either, exit 2 before anything is scanned) |
| `--collect-metadata` | Collect hostname/username metadata (default: disabled for privacy) |

**Logging:**

| Flag | Description |
|------|-------------|
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN`, `ERROR` |
| `--human-logs` | Human-friendly colored logs instead of JSON |

---

### jmo report

Generate reports from the results of a scan. When the scan counts as unfinished, the command warns and still writes the report. [Known limitations](KNOWN_LIMITATIONS.md#a-scan-that-did-not-finish-is-known-by-a-file-it-leaves) says when that is so, and what the report then holds.

| Flag | Description |
|------|-------------|
| `RESULTS_DIR` | Directory a scan wrote: it holds `.scan_metadata.json` or a target folder under `individual-repos/` (or another `individual-*` folder). A path that does not exist, is not a directory, or holds neither exits 2 and writes nothing (positional) |
| `--results-dir DIR` | Same as positional argument (optional form) |
| `--out DIR` | Output directory (default: `<results_dir>/summaries`) |
| `--config FILE` | Config file (default: `jmo.yml`) |
| `--fail-on SEV` | Exit non-zero if findings at severity or above (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, in upper or lower case). Any other word exits 2 and writes no report; an empty value is no threshold, also when `jmo.yml` sets `fail_on`. When the scan counts as unfinished, the report lacks a tool output that JMo has no adapter for or could not read, or a target [counts as failed](KNOWN_LIMITATIONS.md#no-gate-passes-on-a-target-that-counts-as-failed), each of these thresholds also turns an exit code of 0 into 1 |
| `--profile` | Write `timings.json`: per-adapter parse timing for the report phase (tool run times are in each target's `scan-timings.json`, written by scan) |
| `--threads N` | Worker threads for aggregation (default: auto) |
| `--policy NAME` | Policy to evaluate (repeatable: `--policy owasp-top-10 --policy zero-secrets`) |
| `--fail-on-policy-violation` | Exit code 2 if there is no policy to evaluate, or if any requested policy could not be evaluated (OPA missing, unknown name, a user policy that cannot be read, evaluation error); otherwise 1 if an evaluated policy fails (its `allow` is false), if the scan counts as unfinished, if the report lacks a tool output that JMo has no adapter for or could not read, or if a target [counts as failed](KNOWN_LIMITATIONS.md#no-gate-passes-on-a-target-that-counts-as-failed) |
| `--allow-missing-tools` | Accepted for compatibility; reporting tolerates missing tool outputs by default |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN`, `ERROR` |
| `--human-logs` | Human-friendly colored logs instead of JSON |

---

### jmo ci

Combined scan + report for CI/CD pipelines. Supports all `jmo scan` flags plus
the ones below. In a pipeline nobody can answer, so on a runner without the
scanners its scan installs them first, on every run if the runner is new each
time; `--no-install` turns that off ([Pre-Scan Tool Checks](USER_GUIDE.md#pre-scan-tool-checks)).

| Flag | Description |
|------|-------------|
| `--fail-on SEV` | Exit non-zero if findings at severity or above (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, in upper or lower case). Any other word exits 2 before anything is scanned; an empty value is no threshold, also when `jmo.yml` sets `fail_on`. When the report lacks a tool output that JMo could not read, each of these thresholds also turns an exit code of 0 into 1 |
| `--profile` | Write `timings.json`: report-phase parse timing, as for `jmo report` |
| `--policy NAME` | Policy to evaluate (repeatable: `--policy owasp-top-10 --policy zero-secrets`) |
| `--fail-on-policy-violation` | Exit code 1 if any policy violations found; 2 if there is no policy to evaluate, or if a requested policy could not be evaluated (OPA missing, unknown name, a user policy that cannot be read, evaluation error). When the report lacks a tool output that JMo could not read, this also turns an exit code of 0 into 1 |
| `--strict-versions` | Fail if a tool is older than its version in `versions.yaml`, or its version is unknown (for reproducible builds). A newer one passes |

---

### jmo wizard

Interactive setup wizard for guided security scanning.

| Flag | Description |
|------|-------------|
| `--yes` | Non-interactive mode with defaults |
| `--mode MODE` | `scan` (default) or `diff`, which compares two scans |
| `--baseline DIR` | With `--mode diff`: the baseline results directory. `--mode diff --yes` needs it and `--current` |
| `--current DIR` | With `--mode diff`: the current results directory |
| `--target-type TYPE` | Target type to scan: `repo`, `image`, `iac`, `url`. Counts only together with `--target`; with both, the wizard asks no questions |
| `--target VALUE` | Target to scan: a repository path, an image name, an IaC path or a URL. Counts only together with `--target-type` |
| `--threads N` | Number of parallel threads for scanning (*) |
| `--timeout SECONDS` | Per-tool timeout in seconds (*) |
| `--fail-on SEV` | Severity threshold: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` (*) |
| `--results-dir DIR` | Output directory for scan results (default: `results`) (*) |
| `--auto-fix` | Install the missing tools of the target's scan without prompting. Only the non-interactive wizard reads it: with `--yes`, or with both `--target-type` and `--target` |
| `--install-deps` | With `--auto-fix`, also install Java for a URL scan when the wizard finds none |
| `--native` | Force native execution mode (skip Docker check) (*) |
| `--docker` | Use Docker execution mode, with the tools of the image. Not together with `--native` (*) |
| `--emit-script [FILE]` | Generate shell script (default: `jmo-scan.sh`) |
| `--emit-make-target [FILE]` | Generate Makefile target (default: `Makefile.jmo`) |
| `--emit-gha [FILE]` | Generate GitHub Actions workflow (default: `.github/workflows/jmo-security.yml`). It carries the `--policy` names, in Docker mode too: its scan step is then `jmo ci` with each name, which evaluates them with JMo's built-in policies, in place of the policies that `jmo.yml` or a `JMO_POLICY_*` variable names. A failed policy fails the job only where the repository's `jmo.yml` enforces policies (`fail_on_violation`) |
| `--policy NAME` | Policy to evaluate after scan (repeatable) |
| `--skip-policies` | Ignore the `--policy` names, and do not offer policy evaluation after the scan. The scan still evaluates the policies that `jmo.yml` or a `JMO_POLICY_*` variable turns on. In Docker mode it gets no `JMO_POLICY_*` variable, and evaluates those of the `jmo.yml` inside the container: for a repository target the target's own, and where nothing is mounted at `/scan`, as for an image or a URL, the one in JMo's image |
| `--history-db PATH` | Path to the history database (default: `.jmo/history.db`, as for `jmo scan`) |
| `--analyze-trends` | After the scan, analyze the trend of the last 30 stored scans. Needs two stored scans |
| `--export-trends-html` | After the scan, write that analysis to `summaries/trend_report.html` in the results directory. Needs two stored scans |
| `--export-trends-json` | After the scan, write that analysis to `summaries/trend_report.json` in the results directory. Needs two stored scans |

(*) Only the non-interactive wizard reads it: with `--yes`, or with both `--target-type` and
`--target`. The interactive one offers the choice of execution mode when Docker is running,
asks for the advanced settings if you choose to customise them, and uses `results` without
asking for a results directory.

**Tool Pre-flight Check:**

Once you pick a target type, the wizard checks the tools a scan of that type runs, from the [tool matrix](TOOLS.md#the-tool-matrix), and reports which are ready and which are missing or outdated: a URL scan checks zap and nuclei, a repository scan neither. `--yes` and full presets check their target's tools the same way. Missing tools can be installed with `jmo tools install <tool-name>`.

Use `--auto-fix` to automatically install missing tools, or use Docker mode for full tool coverage. `--auto-fix` alone installs no Java, which zap needs to run. `--auto-fix --install-deps` installs Java for a URL scan when the wizard finds none, whether zap is installed yet or not.

---

### jmo setup

Verify tool installation and optionally auto-install missing tools.

| Flag | Description |
|------|-------------|
| `--auto-install` | Attempt to auto-install missing tools |
| `--print-commands` | Print installation commands without executing |
| `--force-reinstall` | Reinstall the installed tools too, and install the missing ones, as `jmo tools install --force` does. Needs `--auto-install`, or `--print-commands`, which only prints the commands; without either, exit 2 |
| `--strict` | Exit with error if any tools are missing |
| `--human-logs` | Human-friendly logs |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN`, `ERROR` |

---

### jmo diff

Compare two scans to identify new, resolved, and modified findings. A finding whose scanner did not check its target in the second scan is listed as not checked, not as resolved ([Diff Guide](DIFF_GUIDE.md#resolved-and-not-checked)).

**Modes:**

1. **Auto mode:** Find the two results folders by name in the current folder (`--auto`)
2. **Directory mode:** Compare scan result directories (positional arguments)
3. **SQLite mode:** Compare historical scan IDs (`--scan abc --scan def`)

| Flag | Description |
|------|-------------|
| `BASELINE CURRENT` | Two directories to compare (positional) |
| `--auto` | Find the two results folders by name in the current folder: the baseline in `baseline-results`, `results-baseline`, `baseline` or `main-results`, the current one in `current-results`, `results-current`, `current` or `results`. The first that holds `summaries/findings.json` counts. Git context chooses only the format |
| `--scan ID` | SQLite scan ID (use twice: `--scan abc --scan def`) |
| `--format FORMAT` | Output: `json`, `md`, `html`, `sarif` (default: `md`; with `--auto`, `html`, or in a pull or merge request `sarif` on GitHub and `md` elsewhere) |
| `--output FILE` | Output file path (default: stdout for md/json, `diff-report.html` for html, `diff.sarif` for sarif; with `--auto`, `diff-report.<format>`) |
| `--no-modifications` | Disable modification detection (faster) |
| `--severity SEV` | Filter by severity (comma-separated: `CRITICAL,HIGH`) |
| `--tool TOOL` | Filter by tool (comma-separated: `opengrep,trivy`) |
| `--only TYPE` | Show only: `new`, `resolved`, `modified` |
| `--history-db PATH` | Path to the history database (default: `.jmo/history.db`) |

---

### jmo attest

Generate SLSA provenance attestation for scan results.

| Flag | Description |
|------|-------------|
| `SUBJECT` | File to attest, e.g., `findings.json` (positional, required) |
| `--output`, `-o FILE` | Output path (default: `<subject>.att.json`) |
| `--sign` | Sign attestation with Sigstore keyless signing. In CI (GitHub Actions, GitLab CI), uses automatic OIDC. Locally, opens a browser for OAuth. |
| `--rekor` | Upload to Rekor transparency log. **Requires `--sign`** — signing is what uploads; alone it is a usage error (exit 2) |
| `--scan-args FILE` | JSON file with original scan arguments |
| `--tools TOOL [...]` | Tools used in scan (e.g., `trivy opengrep`) |
| `--human-logs` | Human-friendly logs |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN`, `ERROR` |

---

### jmo verify

Verify cryptographic attestation and detect tampering.

| Flag | Description |
|------|-------------|
| `SUBJECT` | File to verify, e.g., `findings.json` (positional, required) |
| `--attestation`, `-a FILE` | Attestation file (default: `<subject>.att.json`) |
| `--signature`, `-s FILE` | Sigstore bundle (default: `<attestation>.sigstore.json`) |
| `--cert-identity IDENTITY` | Expected signer identity in the certificate SAN. **Required to check a signature** |
| `--cert-oidc-issuer URL` | Expected OIDC issuer in the certificate. **Required to check a signature** |
| `--rekor-check` | Confirm the bundle's Rekor transparency log entry exists. Requires a signature check; makes a network request |
| `--human-logs` | Human-friendly logs |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN`, `ERROR` |

**What actually gets checked.** The digest, the attestation's shape and its
tamper indicators run on every invocation. The signature runs **only** when
`--cert-identity` and `--cert-oidc-issuer` are both given; otherwise the output
says `Signature: NOT CHECKED` rather than counting the skip as a pass. Keyless
signing proves *who* signed, so a bundle checked against no expected signer
establishes only that somebody signed it.

> `--policy FILE` used to be listed here. `verify()` accepted the argument and
> referenced it nowhere in its body, so it was a documented verification rule
> that never ran. It has been removed rather than left silently inert — see
> [#943](https://github.com/jimmy058910/jmo-security-repo/issues/943) for
> attestation policy as a feature.

**Exit codes:** the standard three (see [Exit Codes](#exit-codes)).

- `0` - Verification succeeded
- `1` - Verification ran and failed, or tampering was detected
- `2` - A path does not exist, or a required flag is missing, so nothing was verified

---

### jmo policy

Manage OPA-based policies for security governance.

**Policy Locations:**

- Built-in: `policies/builtin/`
- User: `~/.jmo/policies/`

A user policy overrides the built-in one of the same name. If it cannot be read,
or JMo cannot tell whether there is one, the built-in policy is not used in its
place: `test`, `validate` and `show` exit 2 and say why. See
[Overriding a Built-in Policy](POLICY_AS_CODE.md#overriding-a-built-in-policy).

**jmo policy list**

List all available policies (builtin + user). It has no flags beyond the common
logging ones. It needs OPA, as
`validate`, `test` and `show` do: without it, each exits 1. Exits 1 if the user
policies cannot be listed: it says why, and lists only the built-in ones.

**jmo policy validate**

| Flag | Description |
|------|-------------|
| `POLICY` | Policy name without `.rego` extension (positional, required) |

**jmo policy test**

| Flag | Description |
|------|-------------|
| `POLICY` | Policy name without `.rego` extension (positional, required) |
| `--findings-file FILE` | Path to JSON file with findings (required) |

**jmo policy show**

| Flag | Description |
|------|-------------|
| `POLICY` | Policy name without `.rego` extension (positional, required) |

**jmo policy install**

| Flag | Description |
|------|-------------|
| `POLICY` | Policy name to install (positional, required) |
| `--force` | Overwrite existing policy if already installed. A link of that name counts as installed, even if it leads nowhere |

---

### jmo tools

Manage security tool installation and updates.

**jmo tools check**

| Flag | Description |
|------|-------------|
| `[TOOLS ...]` | Specific tools to check (positional; default: the [tool matrix](TOOLS.md#the-tool-matrix)) |
| `--json` | Output as JSON |

The table lists the scanners. Below it, a separate **Policy engine** line reports OPA, which policy-as-code needs but which is not a scanner (see [Policy engine (OPA)](TOOLS.md#policy-engine-opa)).

**Tool Status Categories:**

| Status | Description |
|--------|-------------|
| OK | Installed and able to run |
| OUTDATED | Older than the version JMo pins; `[!]` marks a critical tool |
| NOT READY | Installed but cannot run, for example ZAP without Java |
| MISSING | Not installed |

Example output:

```text
Tool             Status         Installed     Expected
----------------------------------------------------------
trivy            MISSING        -             0.74.0
  -> jmo tools install trivy | Note: CRITICAL: Outdated versions miss CVEs (see ROADMAP.md #14)
jmo-native       OK             1.1.1         1.1.1

1 tool(s) missing
Run `jmo tools install` to install
```

**JSON output structure** (`--json`):

The tools are under `tools`, by name. When you name no tool, OPA is reported beside it, under `policy_engine`. Each tool carries:

| Field | Type | Description |
|-------|------|-------------|
| `installed` | bool | Binary found: JMo's own copy, else one on PATH, else one in a folder that `jmo tools` also looks in ([which copy JMo runs](TOOLS.md#which-copy-jmo-runs)) |
| `installed_version` | string \| null | Detected version |
| `expected_version` | string \| null | Pinned expected version from `versions.yaml` |
| `is_outdated` | bool | Installed version is older than expected |
| `is_critical` | bool | Tool is marked `critical` in `versions.yaml` |
| `execution_ready` | bool | The tool can run |
| `execution_warning` | string \| null | Why it cannot run, when it cannot |
| `binary_path` | string \| null | Absolute path to the discovered binary. A scan does not find one in `~/.local/bin` or `/usr/local/bin` unless that folder is on PATH |

**jmo tools install**

| Flag | Description |
|------|-------------|
| `[TOOLS ...]` | Specific tools to install (positional; default: the tool matrix plus OPA) |
| `--yes`, `-y` | Non-interactive mode |
| `--dry-run` | Show what would be installed |
| `--print-script` | Print install script |
| `--sequential`, `-S` | Install sequentially (slower, for debugging) |
| `--jobs N`, `-j N` | Parallel jobs (default: 4, max: 8) |
| `--force` | Reinstall a named tool even if already present (repairs an incomplete install). With no tool named, reinstall each installed tool that a bare `jmo tools install` covers and install each missing one, one at a time whatever `--jobs` says |

A name JMo does not know, or one v2.0.0 removed, exits 2 and nothing is
installed, not even the other tools named. The error for an unknown name lists
the names JMo accepts. This applies with `--dry-run` and `--print-script` too.
See [Exit Codes](#exit-codes).

**jmo tools update**

| Flag | Description |
|------|-------------|
| `[TOOLS ...]` | Specific tools to update (positional) |
| `--critical-only` | Update only critical tools |
| `--yes`, `-y` | Non-interactive mode |

**jmo tools list**

| Flag | Description |
|------|-------------|
| `--json` | Output as JSON |

**jmo tools outdated**

| Flag | Description |
|------|-------------|
| `--critical-only` | Only show critical tools |
| `--json` | Output as JSON |

**jmo tools uninstall**

| Flag | Description |
|------|-------------|
| `--all`, `-a` | Remove the whole `~/.jmo` folder (including JMo-managed tools and isolated venvs; pip-installed tools in your Python environment require manual removal) |
| `--dry-run` | Show what would be removed without removing |
| `--yes`, `-y` | Skip confirmation prompt |

**jmo tools debug**

Debug version detection for specific tools.

| Flag | Description |
|------|-------------|
| `[TOOLS ...]` | Tools to debug (positional) |
| `--all`, `-a` | Debug every tool in the tool matrix |

**jmo tools clean**

Clean isolated virtual environments (for tools with pip conflicts).

| Flag | Description |
|------|-------------|
| `--force`, `-f` | Actually remove (default is dry run) |

---

### jmo history

Manage SQLite scan history database.

**Database Location:** `.jmo/history.db` (default)

**jmo history store**

Manually store a completed scan.

| Flag | Description |
|------|-------------|
| `--results-dir DIR` | Path to results directory (required) |
| `--commit HASH` | Git commit hash (auto-detected if not provided) |
| `--branch NAME` | Git branch name (auto-detected if not provided) |
| `--tag TAG` | Git tag (auto-detected if not provided) |
| `--history-db PATH` | Path to SQLite database (default: `.jmo/history.db`) |

**jmo history list**

| Flag | Description |
|------|-------------|
| `--branch NAME` | Filter by branch name |
| `--since DELTA` | Filter by time delta (e.g., `7d`, `30d`, `90d`) |
| `--limit N` | Maximum number of results (default: 50) |
| `--json` | Output as JSON |
| `--history-db PATH` | Path to SQLite database |

**jmo history show**

Prints the scan's summary, then a "Tool Runs" section: each target's tools with their
seconds and `ran`, `skipped:<reason>` or `failed:<reason>`. Tools that do not read that
kind of target are counted, not listed; `--json` lists every row as `tool_runs`.
Scans stored before v2.0.0 have no rows.

| Flag | Description |
|------|-------------|
| `SCAN_ID` | Scan UUID, full or partial; partial must match one scan (positional, required) |
| `--findings` | Include all findings in output |
| `--json` | Output as JSON |
| `--history-db PATH` | Path to SQLite database |

**jmo history query**

Execute custom SQL query.

| Flag | Description |
|------|-------------|
| `QUERY` | SQL query to execute (positional, required) |
| `--format FORMAT` | Output format: `table`, `json`, `csv` (default: `table`) |
| `--history-db PATH` | Path to SQLite database |

**jmo history prune**

Delete old scans.

| Flag | Description |
|------|-------------|
| `--older-than DELTA` | Delete scans older than time delta (e.g., `30d`, `90d`, `180d`) (required) |
| `--dry-run` | Show what would be deleted without deleting |
| `--force` | Skip confirmation prompt |
| `--history-db PATH` | Path to SQLite database |

**jmo history export**

Export scans to JSON/CSV.

| Flag | Description |
|------|-------------|
| `--scan-id ID` | Export specific scan by UUID |
| `--since DELTA` | Export scans from time delta (e.g., `30d`) |
| `--format FORMAT` | Output format: `json`, `csv` (default: `json`) |
| `--history-db PATH` | Path to SQLite database |

**jmo history stats**

Show database statistics.

| Flag | Description |
|------|-------------|
| `--json` | Output as JSON |
| `--history-db PATH` | Path to SQLite database |

**jmo history diff**

Compare two scans. A finding whose scanner did not check again in the second scan is listed as not checked, with the reason, and not as resolved ([Diff Guide](DIFF_GUIDE.md#resolved-and-not-checked)). The JSON has the keys `new`, `resolved`, `unchanged` and `unchecked`.

| Flag | Description |
|------|-------------|
| `SCAN_ID_1` | First scan ID (baseline) (positional, required) |
| `SCAN_ID_2` | Second scan ID (comparison) (positional, required) |
| `--json` | Output as JSON |
| `--history-db PATH` | Path to SQLite database |

**jmo history trends**

Show security trends over time for a branch. The trend and the changes compare the first scan of the window with the last, and count a finding that the last scan did not check as still open; "Not checked" says how many there are. When one of the two scans has no record of which scanners ran (JMo v1.x stored it, or it did not finish), when the comparison could not account for each of their findings, or when they cannot be read, the trend is "INSUFFICIENT DATA" with the reason, and every change is 0.

| Flag | Description |
|------|-------------|
| `--branch NAME` | Branch name (default: every branch) |
| `--days N` | Number of days to analyze (default: 30) |
| `--json` | Output as JSON |
| `--history-db PATH` | Path to SQLite database |

**jmo history optimize**

Optimize database performance (VACUUM, ANALYZE).

| Flag | Description |
|------|-------------|
| `--json` | Output results as JSON |
| `--history-db PATH` | Path to SQLite database |

**jmo history migrate**

Apply pending database schema migrations.

| Flag | Description |
|------|-------------|
| `--target-version VERSION` | Target schema version (default: apply all pending) |
| `--json` | Output results as JSON |
| `--history-db PATH` | Path to SQLite database |

**jmo history verify**

Verify database integrity (PRAGMA checks).

| Flag | Description |
|------|-------------|
| `--json` | Output results as JSON |
| `--history-db PATH` | Path to SQLite database |

**jmo history repair**

Repair corrupted database (dump/reimport).

| Flag | Description |
|------|-------------|
| `--force` | Skip confirmation prompt |
| `--json` | Output results as JSON |
| `--history-db PATH` | Path to SQLite database |

It first copies the database's files beside the database, under the first free name of `<db>.backup`, `<db>.backup.2` and so on. No earlier backup is replaced. In the JSON, `backup_path` is the main file of this backup, or `null` when none was made. `backup_files` lists every file of it: the main file, then `<backup>-wal` and `<backup>-journal` if the database had them. `database_replaced` is `true` from the moment the old database is deleted. When it is `true` and `success` is `false`, the new database can be empty or incomplete: [how to put a backup back](KNOWN_LIMITATIONS.md#a-repaired-history-database-can-lack-the-record-of-a-scans-scanners).

---

### jmo trends

Statistical trend analysis using historical scan data.

**Scan selection.** With no filters, a subcommand analyses every scan from the last 30 days, on every branch. `--branch` narrows to one branch and `--days` / `--last` change the window; `--days N` returns every scan in that window, with no hidden cap. A scan whose branch could not be determined is stored with no branch at all, and **no value of `--branch` can match it** — so a branch filter always narrows to less than the whole database. A query that legitimately matches nothing exits **0**, like `jmo history list`; a missing database or an unknown scan ID exits 1.

**jmo trends analyze**

Analyze security trends with flexible filters.

| Flag | Description |
|------|-------------|
| `--days N` | Number of days to analyze |
| `--last N` | Last N scans to analyze |
| `--scan-ids ID [ID ...]` | Specific scan IDs to analyze |
| `--branch NAME` | Git branch to analyze (default: every branch) |
| `--validate-statistics` | Run Mann-Kendall statistical validation |
| `--format FORMAT` | Output format: `terminal`, `json` (default: `terminal`) |
| `--verbose` | Show detailed output (top rules, etc.) |
| `--export-json FILE` | Export analysis to JSON file |
| `--export-html FILE` | Export analysis to HTML file |
| `--export-csv FILE` | Export analysis to CSV file (Excel, Google Sheets) |
| `--export-prometheus FILE` | Export analysis as Prometheus metrics (`.prom`) |
| `--export-grafana FILE` | Export a Grafana dashboard definition (JSON) |
| `--export-dashboard FILE` | Export a summary of the analysis to a JSON file. The HTML dashboard shows no trends from it |
| `--history-db PATH` | Path to SQLite database |

**jmo trends show**

Show trend context for a specific scan.

| Flag | Description |
|------|-------------|
| `SCAN_ID` | Scan ID to show context for (positional, required) |
| `--context N` | Number of scans before/after to show (default: 5) |
| `--history-db PATH` | Path to SQLite database |

**jmo trends regressions**

List all detected regressions.

| Flag | Description |
|------|-------------|
| `--last N` | Last N scans to analyze |
| `--severity SEV` | Filter by severity: `CRITICAL`, `HIGH` |
| `--fail-on-any` | Exit with error code 1 if any regressions found (for CI) |
| `--branch NAME` | Git branch to analyze (default: every branch) |
| `--history-db PATH` | Path to SQLite database |

**jmo trends score**

Show security posture score history.

| Flag | Description |
|------|-------------|
| `--last N` | Last N scans to analyze |
| `--days N` | Number of days to analyze |
| `--branch NAME` | Git branch to analyze (default: every branch) |
| `--history-db PATH` | Path to SQLite database |

**jmo trends compare**

Compare two specific scans side-by-side. "Not checked" counts the findings of the first scan whose scanner did not check again in the second; they are not counted as resolved. The severity table shows each scan's own counts, so its Change column does count them as gone, and a line under the table says so.

| Flag | Description |
|------|-------------|
| `SCAN_ID_1` | First scan ID (positional, required) |
| `SCAN_ID_2` | Second scan ID (positional, required) |
| `--verbose` | Show sample findings from diff |
| `--history-db PATH` | Path to SQLite database |

**jmo trends insights**

List all automated insights.

| Flag | Description |
|------|-------------|
| `--last N` | Last N scans to analyze |
| `--branch NAME` | Git branch to analyze (default: every branch) |
| `--history-db PATH` | Path to SQLite database |

**jmo trends explain**

Explain how trend metrics are calculated.

| Flag | Description |
|------|-------------|
| `METRIC` | Metric to explain: `score`, `mann-kendall`, `regressions`, `trend`, `all` (positional, default: `all`) |

---

### jmo schedule

Manage scheduled scans using CI/CD or local cron.

**jmo schedule create**

Create a new schedule.

| Flag | Description |
|------|-------------|
| `--name NAME` | Schedule name (required) |
| `--cron EXPR` | Cron expression, e.g., `0 2 * * *` (required) |
| `--repos-dir DIR` | Repository directory to scan |
| `--image IMAGE` | Container image to scan (repeatable) |
| `--url URL` | Web URL to scan (repeatable) |
| `--backend BACKEND` | Backend: `github-actions`, `gitlab-ci`, `local-cron` |
| `--timezone TZ` | Timezone for schedule (default: UTC). **GitHub Actions has no timezone setting** — its cron is always UTC, so a non-UTC value is recorded but cannot be honoured on that backend, and `create`/`export` warn when you set one. GitLab CI surfaces it in the generated setup instructions. |
| `--description TEXT` | Human-readable description |
| `--label KEY=VALUE` | Label in KEY=VALUE format (repeatable) |
| `--slack-webhook URL` | Slack webhook URL for notifications. An exported file does not hold it: define it as `SLACK_WEBHOOK_URL`, a masked CI/CD variable in GitLab or a repository secret in GitHub. The local cron job sends no notification |

**jmo schedule list**

| Flag | Description |
|------|-------------|
| `--format FORMAT` | Output format: `table`, `json`, `yaml` |
| `--label KEY=VALUE` | Filter by label |

**jmo schedule get**

| Flag | Description |
|------|-------------|
| `NAME` | Schedule name (positional, required) |
| `--format FORMAT` | Output format: `json`, `yaml` |

**jmo schedule update**

| Flag | Description |
|------|-------------|
| `NAME` | Schedule name (positional, required) |
| `--cron EXPR` | New cron expression |
| `--suspend` | Mark the schedule as suspended in `jmo schedule list` (mutually exclusive with `--resume`). It stops nothing: use `jmo schedule uninstall`, or disable the workflow or the pipeline schedule |
| `--resume` | Mark it as active again (mutually exclusive with `--suspend`) |

At least one of these three flags is required; `jmo schedule update NAME` with
none of them exits 1 rather than reporting a successful no-op.

`--cron` is validated with `croniter`, which accepts more than either backend
does. A 6-field expression or an `@daily`-style shorthand is accepted and
stored, but GitHub Actions requires five POSIX fields and `jmo schedule install`
rejects both — so `create`, `update` and `validate` all warn when they see one.

**jmo schedule export**

Export workflow file.

| Flag | Description |
|------|-------------|
| `NAME` | Schedule name (positional, required) |
| `--backend BACKEND` | Override backend: `github-actions`, `gitlab-ci` |
| `--output`, `-o FILE` | Output file (default: stdout) |

**jmo schedule delete**

| Flag | Description |
|------|-------------|
| `NAME` | Schedule name (positional, required) |
| `--force` | Skip confirmation prompt |

**jmo schedule validate**

Validate schedule configuration.

| Flag | Description |
|------|-------------|
| `NAME` | Schedule name (positional, required) |

**jmo schedule install**

Install to local cron (Linux/macOS only).

| Flag | Description |
|------|-------------|
| `NAME` | Schedule name (positional, required) |

**jmo schedule uninstall**

Remove from local cron.

| Flag | Description |
|------|-------------|
| `NAME` | Schedule name (positional, required) |

---

### jmo build

Build the JMo Security Docker image from the repository's `Dockerfile`. There is one image; it carries every tool in the [tool matrix](TOOLS.md#the-tool-matrix) plus OPA.

| Flag | Description |
|------|-------------|
| `--local` | Use a local tag for testing |
| `--tag TAG` | Image tag (default: `latest`) |
| `--registry REGISTRY` | Docker registry (default: `ghcr.io`) |
| `--org ORG` | Docker organization (default: `jimmy058910`) |
| `--push` | Push images to registry after building |
| `--no-cache` | Build without using cache |
| `--skip-validate` | Skip version validation before building |
| `--platform PLATFORM` | Target platform: `amd64`, `arm64` (default: auto-detect) |

**jmo build validate**

Validate tool versions exist upstream (GitHub, PyPI, npm). No flags.

**jmo build test**

Test a built Docker image.

| Flag | Description |
|------|-------------|
| `--local` | Test local-tagged image |
| `--registry REGISTRY` | Docker registry (default: `ghcr.io`) |
| `--org ORG` | Docker organization (default: `jimmy058910`) |
| `--tag TAG` | Image tag (default: `latest`) |

---

### jmo mcp-server

Start MCP server for AI-powered remediation orchestration.

The MCP server provides a standardized interface for AI tools to query security findings and suggest fixes. Supports GitHub Copilot, Claude Code, OpenAI Codex, and any MCP-compatible client.

| Flag | Description |
|------|-------------|
| `--results-dir DIR` | Path to results directory (default: `MCP_RESULTS_DIR` if set, else `./results`) |
| `--repo-root PATH` | Path to repository root (default: `MCP_REPO_ROOT` if set, else the current directory) |
| `--api-key KEY` | Registers a key by setting `JMO_MCP_API_KEYS`. **Does not enable authentication** — nothing enforces access control (see below). The server warns at startup |
| `--log-level LEVEL` | Log level: `DEBUG`, `INFO`, `WARN`, `ERROR` |
| `--human-logs` | Terser, human-friendly log format |

**Environment Variables:**

| Variable | Description |
|----------|-------------|
| `MCP_RESULTS_DIR` | Path to results directory (used when `--results-dir` is not given) |
| `MCP_REPO_ROOT` | Path to repository root (used when `--repo-root` is not given) |
| `JMO_MCP_API_KEYS` | Comma-separated API keys. Hashed at import and **never compared against anything** — setting this grants and denies nothing |
| `MCP_LOG_LEVEL` | Log level (set by `--log-level`) |
| `MCP_HUMAN_LOGS` | Terse log format (set by `--human-logs`) |

> **The MCP server does not authenticate callers, and no setting turns it on.**
> Rate limiting is enforced; access control is not, because stdio transport
> supplies no caller identity to check a key against. Every client that can
> reach the process is trusted — run it as a subprocess of the client that
> needs it, and do not expose it to anything you would not give a shell to.
> `get_server_info()` reports `authentication_enforced: false`. See
> [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md#the-server-does-not-authenticate-callers-at-all).

---

### jmo adapters

Manage adapter plugins.

**jmo adapters list**

List all loaded adapter plugins. No flags.

**jmo adapters validate**

Validate an adapter plugin file.

| Flag | Description |
|------|-------------|
| `FILE` | Path to adapter plugin file (positional, required) |

### jmo validate

Pre-release validation system with GO/NO-GO scorecard. Runs 243 checks across 4
categories (271 with `--tier full`), measured on the current CLI surface.

Run it from a checkout of JMo's repository with the development tools installed. From an
installed package it reports NO-GO, because the files it checks are not there.

```text
jmo validate [OPTIONS]
```

| Flag | Description |
|------|-------------|
| `--tier {quick,full}` | Validation tier (default: quick). Quick runs no scanner; full runs real tools. |
| `--category CAT[,CAT]` | Run specific categories only. Values: cli, scans, platform, release |
| `--verbose, -v` | Show individual check details per category |
| `--fail-fast` | Stop after first category with failures |
| `--json` | Machine-readable JSON output |

**Categories:**

| Category | Quick Checks | Full Checks | What It Validates |
|----------|-------------|-------------|-------------------|
| CLI Completeness | 97 | 105 | Subcommand --help, arg validation, exit codes, version |
| Scan Correctness | 67 | 79 | Adapter parsing, dedup, compliance, reporters, schema |
| Cross-Platform | 33 | 38 | Path handling, subprocess security, SQLite, env vars |
| Release Artifacts | 46 | 49 | Version consistency, docs, git hygiene, code quality |
| **Total** | **243** | **271** | |

The CLI Completeness row is sized by the parser: it runs one `--help` check per
top-level subcommand and one per nested subcommand, so adding a command adds
checks here automatically.

**Exit codes:** 0 = GO (all checks that ran passed), 1 = NO-GO (a check failed,
errored, **or nothing ran at all**), 2 = usage error — for example an unknown
`--category` value. See [Exit Codes](#exit-codes).

> A `GO` covers only the checks that ran. `--tier full` degrades to `SKIP` when
> a prerequisite is missing — with no Docker daemon, all four `docker-build-*`
> checks skip — so the scorecard prints the skipped count alongside the verdict.

**Examples:**

```bash
# Quick validation (no scanner needed; run it in a checkout)
jmo validate

# Full validation with real tool checks
jmo validate --tier full

# Only check CLI completeness
jmo validate --category cli -v

# JSON output for CI/automation
jmo validate --json

# Stop on first failing category
jmo validate --fail-fast
```

---

## Examples

### Basic Scanning

```bash
# Scan a single repository
jmo scan --repo ./myapp

# Quick scan with a narrowed tool list
jmo scan --repo ./myapp --tools trufflehog opengrep trivy

# Scan multiple repositories
jmo scan --repos-dir ~/repos --human-logs

# CI/CD pipeline with failure threshold
jmo ci --repo . --fail-on HIGH
```

### Multi-Target Scanning

```bash
# Scan container image
jmo scan --image nginx:latest --tools trivy syft

# Scan web application
jmo scan --url https://example.com --tools zap nuclei

# Comprehensive scan combining all target types
jmo scan \
  --repo ./myapp \
  --image myapp:latest \
  --terraform-state main.tf \
  --url https://myapp.com
```

### History and Trends

```bash
# View recent scans
jmo history list --limit 10

# Analyze trends over last 30 days
jmo trends analyze --days 30 --validate-statistics

# Check for regressions (fail CI if any found)
jmo trends regressions --fail-on-any
```

### Diff and Comparisons

```bash
# Compare two scan directories
jmo diff baseline-results/ current-results/ --format md

# Compare baseline-results/ and results/, found by their names
jmo diff --auto

# Compare historical scans from database
jmo diff --scan abc123 --scan def456
```

### Tool Management

```bash
# Check tool status
jmo tools check

# Install tools (parallel, interactive)
jmo tools install

# Update critical tools only
jmo tools update --critical-only --yes
```

### Docker Builds

```bash
# Build the image locally
jmo build --local

# Build and push to registry
jmo build --push --tag v1.0.0

# Test a built image
jmo build test --local
```

---

## See Also

- [USER_GUIDE.md](USER_GUIDE.md) - Comprehensive tutorial and configuration guide
- [TOOLS.md](TOOLS.md) - The tool matrix, when each tool runs, installation
- [DOCKER_README.md](DOCKER_README.md) - Docker usage guide
- [POLICY_AS_CODE.md](POLICY_AS_CODE.md) - OPA policy documentation
- [HISTORY_GUIDE.md](HISTORY_GUIDE.md) - SQLite history and persistence
- [TRENDS_GUIDE.md](TRENDS_GUIDE.md) - Trend analysis documentation
