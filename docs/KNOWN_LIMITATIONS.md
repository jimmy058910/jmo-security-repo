# Known Limitations

Behaviour that is deliberate, unfinished, or environment-bound, and that you may
reasonably hit while using JMo Security. Each entry says what happens, why, and
what to do instead.

This file covers **limitations we intend to keep documenting**. Defects with a
fix planned are GitHub issues instead — a file has no close mechanism, so
anything trackable belongs where it can be closed. Search the
[issue tracker](https://github.com/jimmy058910/jmo-security-repo/issues) before
assuming something here is unfixable.

---

## Attestation

### Local signing needs a browser; CI signing does not

`jmo attest --sign` uses Sigstore keyless signing, which authenticates through an
OIDC redirect. In CI (GitHub Actions, GitLab CI) the ambient OIDC token is picked
up automatically and signing works unattended. Run locally, it opens a browser
for the OAuth redirect. When it can open none (on a headless server, over SSH, or
inside a container), sigstore prints a link and waits for a code, and JMo shows
neither. The command seems to hang, and after 5 minutes it exits 1 with a message
that ends in `timed out after 300 seconds`. With no input to read, it exits 1 at
once instead, with sigstore's output, which ends in an `EOFError`.

> This paragraph used to promise "a `RuntimeError` naming the missing browser".
> That exception lived in `SigstoreSigner._get_local_oidc_token`, which
> **nothing called** — `sign()` shells out to `sigstore sign` and lets sigstore
> run its own OIDC. The documented failure mode belonged to unreachable code,
> and that code has since been deleted (#944). The error you see after 5 minutes
> is JMo's own time limit.

**What to do:** sign in CI, where the token is ambient. If you must sign on a
headless machine, run the command somewhere with a browser and transfer the
resulting bundle. Either way, signing needs sigstore, which is in an optional
extra: `pip install "jmo-security[attestation]"`.

---

### Verifying a signature requires naming the signer you expect

`jmo verify` checks the subject digest, the attestation's shape and its tamper
indicators on every run. It checks the **signature** only when you pass both
`--cert-identity` and `--cert-oidc-issuer`; otherwise it prints
`Signature: NOT CHECKED` and says so in the output.

That is deliberate. Keyless signing proves *who* signed, so a bundle validated
without an expected signer establishes only that somebody signed it — which is
not a security property, and reporting it as "verified" would be worse than
reporting nothing. A bundle sitting next to an attestation is not evidence on
its own.

```bash
jmo verify results/summaries/findings.json \
  --cert-identity you@example.com \
  --cert-oidc-issuer https://oauth2.sigstore.dev/auth
```

---

## MCP server

### The server does not authenticate callers at all

**There is no way to turn authentication on.** Every client that can reach the
server process is trusted, and setting `JMO_MCP_API_KEYS` does not change that.

This section used to say the opposite — that setting `JMO_MCP_API_KEYS` would
"enable it" and that "keys are compared as SHA-256 hashes". The keys *are*
hashed at startup, and then nothing ever compares them against anything. MCP's
stdio transport hands the tool functions no request context, so there is no
caller credential to check a key against.

The startup line said `Authentication: enabled` in that state. It now says:

```text
WARNING  Authentication: NOT ENFORCED -- 1 key(s) configured via
         JMO_MCP_API_KEYS, but no transport supplies a caller credential to
         compare them against. EVERY caller is trusted. Do not expose this
         server to anything you do not already trust.
```

`get_server_info()` reports the same thing as `authentication_enforced: false`,
which is the machine-readable form for a client to check.

**What to do:** treat the server the way you would treat a shell. Run it as a
subprocess of the client that needs it (the normal MCP arrangement — see
[MCP_SETUP.md](MCP_SETUP.md)), and do not expose the process to anything you
would not give a shell to. `JMO_MCP_RATE_LIMIT_*` works and is enforced; it is
a throttle, not an access control, and it uses one shared bucket for all
callers.

**One tool writes to your repository.** `mark_resolved` appends a suppression
entry to `jmo.suppress.yml`, so an unauthenticated caller can stop a security
finding being reported. Two things bound it, and neither is authentication:
every entry it writes **expires** (90 days by default, 365 at most — there is
no permanent option through the tool), and `jmo.suppress.yml` is a tracked
file, so the change shows up in `git diff` and in review like any other. No
other tool writes anything.

### `apply_fix` cannot apply a fix

`apply_fix` validates a patch and returns it for review. `dry_run=False` writes
nothing and returns `success: False`. Applying a patch needs traversal
validation, backup-and-rollback, and a post-apply test run — a patch-writing
subsystem, deliberately not built during an audit release. Tracked as
[#951](https://github.com/jimmy058910/jmo-security-repo/issues/951) and
deferred past v1.1.0.

**What to do:** treat it as a reviewer, not an applier. Take `dry_run_preview`
and apply it with `git apply` yourself.

### One client at a time

MCP's stdio transport is a single stdin/stdout pipe, so one server process serves
exactly one client. This is the transport's design, not a JMo restriction.

**What to do:** run one server instance per client.

### Memory use over long sessions is unmeasured

The server starts, serves and shuts down cleanly, and that path is tested — but
no extended profiling has been run, so there is no measured figure for growth
over a session lasting hours. Because stdio is single-client and sessions are
normally short, this has not mattered in practice; it is untested rather than
known-good.

**What to do:** if you keep a server alive for a long-running client, watch its
RSS and restart it between large batches. Report anything that grows without
bound — that would be a defect, not this limitation.

---

## Scanning

### Concurrent scans on Windows are not verified

Two scans writing into the same results directory or history database at once has
not been tested on Windows. SQLite provides its own locking and scan output files
are write-once, so the risk is low — but it is untested, not proven.

**What to do:** on Windows, give concurrent scans separate `--results-dir` paths.

### A GitLab group cannot be scanned as a whole

JMo scans one GitLab repository per `--gitlab-repo`. Up to v1.x, `--gitlab-group`
was accepted but never listed the group's projects: it cloned
`<instance>/group:<name>.git`, which is not a project, so the clone failed and
nothing was scanned. v2.0.0 removed the flag, the wizard's "Entire group" choice
and the schedule key `gitlab.group` (a stored schedule that still has it is
refused by name) until JMo lists a group's projects through the GitLab API.

**What to do:** scan each project with its own `--gitlab-repo group/project`.

### Secret scanning skips `.git/`, `.jmo/` and vendored trees

TruffleHog and Gitleaks read the working tree with `.git/` and `.jmo/` excluded,
and the vendored trees every source reader but YARA-X skips: `node_modules/`,
`vendor/`, `.venv/` and `venv/`, at any depth. They also skip the results directory when it
sits inside the scanned tree. A key committed inside a vendored package is
therefore not reported. This was measured on a real Next.js application: 253
TruffleHog findings before, 222 of them in `node_modules`, and a run of 281 s; 31
findings after, none in `node_modules`, in 12 s.

These exclusions are deliberate. A finding at `.git/objects/03/f8eab...` or
`.git/logs/HEAD` names no commit and no source file, so there is nothing to act
on, and the reflog's 40-character commit ids trip detectors that look for 40
characters of `[A-Za-z0-9_-]` — measured as 41 findings across five
repositories, every one of them a false positive. `.jmo/` is JMo's own state
directory: `history.db` stores raw findings, so scanning it re-reports every
secret JMo has previously recorded, and each scan feeds the next. On this
repository that was 394 of 773 findings.

Git history is read separately, and it names the commit (v2.0.0). When the scanned
repository has a `.git` of its own, both tools also run in git mode, with the same
exclusions. A secret that was committed and later removed is reported with the
commit that added it, its author and its date. A secret still in the tree is
reported once per tool, not twice: its history record is folded into the tree
finding, which gains the commit. Measured on this repository (1,258 commits), the
two secret scanners took 4 s without history and 17 s with it.

What history mode does not see:

- **A directory that is not a repository's root.** History is read only when the
  target itself holds `.git`, so `--repo some/subdir` scans that tree alone.
- **A shallow clone's history, at all.** Its oldest commit holds the whole tree, so both
  tools would name that commit, and its author, as having added every secret in it:
  whoever wrote the latest commit of a `--depth 1` clone. The scan reads the tree, logs a
  WARNING, and says `history not read` on the two tools' rows. GitLab targets are
  cloned with `--depth 1`, and `actions/checkout` fetches one commit unless told
  otherwise (`fetch-depth: 0`).
- **A repository git cannot read**: for example a worktree whose gitdir is not mounted,
  or, outside JMo's image, "dubious ownership" of a repository another user owns. The
  same WARNING and row detail name git's own message. JMo's Docker image sets
  `safe.directory '*'`, because a mounted repository always belongs to another UID
  there. So in the image git trusts every repository it is given, and honours that
  repository's own `.git/config`. Scan repositories you trust.
- **A multi-line key replaced in place.** Replacing a PEM key's body leaves its
  `BEGIN` and `END` lines unchanged, so the commit's diff never holds a whole key.
  The old key is reported from history, at the commit that added it; the new one
  is reported from the tree, with no commit (measured with both tools).

`.github/` is **not** excluded.

**What to do:** to audit a vendored tree, run TruffleHog or Gitleaks on that
directory directly. To read history for a subdirectory, scan the repository's
root. To read a shallow clone's history, fetch all of it first
(`git fetch --unshallow`). A history too large or too noisy to read can be
bounded with `per_tool.<tool>.history_flags` (TruffleHog's `--since-commit`,
Gitleaks' `--log-opts`), or skipped with `per_tool.<tool>.history: false`.

### Gitleaks extends a repository's own `.gitleaks.toml`

JMo passes Gitleaks a config of its own, to carry its exclusions, and Gitleaks
then reads no other. When the scanned repository has a `.gitleaks.toml`, JMo's
config extends it, so its rules and allowlists apply as they do when Gitleaks
runs alone (and the default rules, if it asks for them). Two consequences:

- **A repository's config narrows the audit.** A path or secret it allowlists
  is not reported by Gitleaks, and a config that does not ask for the default
  rules (`[extend] useDefault = true`) runs only its own. TruffleHog still reads
  everything. `.gitleaksignore` and inline `gitleaks:allow` comments already
  worked this way. JMo says at WARNING that Gitleaks reads the repository's
  `.gitleaks.toml`, records it on Gitleaks' row as `own_config` (in
  `findings.json`'s metadata and in history too), and warns again when that
  config leaves the default rules out.
- **One level of extension is lost.** Gitleaks follows `[extend]` only so deep,
  and JMo's config is one level above the repository's. If the repository's
  config extends another file that itself extends further (the default rules, or
  a third file), that last level is not loaded, with no error (measured, 8.30.1).
  JMo logs a WARNING naming the file when it sees this.

`--config` in `per_tool.gitleaks.flags` is dropped with a warning: it would
replace the config that carries JMo's exclusions.

### TruffleHog does not verify secrets by default

Verification sends each candidate secret to the service that issued it, to ask
whether it is live. Since v2.0.0, JMo passes `--no-verification`: a scan should
not send what it finds to third parties unasked, and git history multiplies the
candidates. A secret is graded HIGH whether or not it was verified, as a Gitleaks
one is, so `--fail-on HIGH` stops on any of them; the tags (`verified` or
`unverified`) and `risk.confidence` say which. The built-in `zero-secrets`
policy blocks **verified** secrets only, so without verification it blocks
nothing. Gitleaks never verifies. The policy says so: its message, a warning in
`POLICY_REPORT.md`, and the report's log line count the secrets it passed
because nothing verified them.

**What to do:** set `per_tool.trufflehog.verify: true` in `jmo.yml` to verify,
and `zero-secrets` then blocks the live ones. `--only-verified`, or `--results`
naming `verified`, in TruffleHog's flags counts as asking to verify.

### A secret's findings stay split while one of its tool's outputs cannot be rewritten

A report replaces the secrets in TruffleHog's and Gitleaks' raw outputs with
stand-ins, and pairs a secret's working-tree finding with its git-history one through
them. If one of a tool's two outputs cannot be rewritten (a file another program holds
open on Windows, a full disk), the report keeps the target's key in
`.jmo-redaction-key` so the next report can finish with the same stand-ins. Each report
that still cannot rewrite it reads one output's stand-in beside the other's raw secret,
so that secret is reported twice, as a tree finding with no commit and a history
finding, and the folder keeps both the raw secret and the key. A warning names the
file each time. The first report that can rewrite it pairs the findings again and
deletes the key. Real Windows file locks have not been exercised; the tests simulate
the failure.

**What to do:** close whatever holds the named file and run `jmo report` again. Do not
upload the results directory while the warning stands.

### An opengrep message in history.db can quote the code it matched

`.jmo/history.db` stores an opengrep finding without the code it matched, but keeps its
message. Some rules put part of the match in the message. A name such as a function's or
a variable's is the usual case, but it can be a whole expression. A secret in that part is
stored in the `message` column, and in the copy of the message in `raw_finding`. Of the
1,456 bundled rules, at most 139 that do not look for secrets have such a message. The
bundled rules that match a secret's value store their message without it. A rule of your
own does too if it has CWE-798, CWE-259 or CWE-321.

The message is kept because it says what the finding is, and `jmo diff` compares it.
`--no-store-raw-findings` and `--encrypt-findings` cover `raw_finding` only, so neither
covers the `message` column.

**What to do:** keep `history.db` as private as the code it describes. It is readable
only by its owner on Linux and macOS. `--no-store-history` stores nothing from a scan.

### Most of the rule bundle is a frozen snapshot, JavaScript and TypeScript included

JMo's code scanner, opengrep, reads the rule bundle in `scripts/jmo_rules/`
([RULE_BUNDLE.md](RULE_BUNDLE.md)), and 1,286 of its 1,456 rules come from one
snapshot of opengrep-rules whose commit is dated 2025-01-26. Nothing refreshes
it: a rule written since is not in the bundle until someone moves the pin and
rebuilds. GitLab's `lgpl-cc` rules (v2.10.1, 100 rules) are maintained and
cover Java, Ruby, PHP and Python, with one rule each for JavaScript, YAML and
`.properties` files. Every other language is the snapshot's alone.

That includes JavaScript and TypeScript: `javascript.yaml` holds 176 snapshot
rules and 1 from GitLab, and `typescript.yaml` holds 18 snapshot rules. GitLab's
maintained JavaScript set, `rules/lgpl`, is not in the bundle. It is LGPL-3.0,
and its rules are to be scored one at a time after v2.0.0
([#1750](https://github.com/jimmy058910/jmo-security-repo/issues/1750)).
jmo-native runs beside the bundle, but it reads only Next.js, Supabase,
Firebase and browser LLM keys ([TOOLS.md](TOOLS.md#jmo-native)).

**What to do:** read an empty code-scanner result on JavaScript or TypeScript as
"nothing matched rules as of January 2025", not as current coverage. Dependency
scanning is separate and is not affected. To take newer rules, move a source's
pin in `scripts/dev/build_rule_bundle.py` and rebuild
([RULE_BUNDLE.md](RULE_BUNDLE.md#rebuilding)).

### Opengrep also skips tests, build output and vendored code

Opengrep brings its own ignore list, as Semgrep did. When the scanned directory
has no `.semgrepignore` (opengrep still reads that name), it skips `tests/` and
`test/` at any depth, `build/`, `dist/` and `node_modules/`, and two kinds of file by
name: Go test files (`*_test.go`) and minified JavaScript (`*.min.js`). JMo's own
exclusions are passed on top of it, so a flaw that lives only in test code is not
reported by opengrep.

Measured with opengrep 1.32.0, 2.0.0 and 2.1.0 on a fixture with one Python file
in each of `tests/`, `test/`, `deep/tests/`, `build/`, `dist/` and `node_modules/` and
two others (`src/`, `docs/`): it scanned the two others and none of these. Given
`main.go`, `main_test.go`, `app.js`, `app.min.js`, `x_test.py` and `test_x.py`, it
skipped `main_test.go` and `app.min.js` and read the rest, so the Go convention is the
only test file name on the list. A repository whose only files are of the skipped kinds
(Go test files and nothing else) examines 0 files, and its row reads
`failed:examined 0 files`; under `--baseline-commit` the same result is
`skipped:no changed file opengrep reads since the baseline commit`
([SCAN_OPTIMIZATION.md](SCAN_OPTIMIZATION.md)). The list is matched against the
path opengrep is handed, so JMo runs it from inside the target and names the target
`.`: a repository checked out under a directory called `build/` or `tests/` is scanned
all the same.

When the target is a folder *inside* a git repository, opengrep 2.1.0 no longer applies
the list to the folder itself: it is scanned even under `tests/`, `test/`, `build/` or
`dist/`, and the list still applies to the folders below it. Two other kinds of pattern
are matched against a file's path from the repository's root, not from the folder, so
they reach it from above:

- JMo's own exclusions. A folder under a directory named `vendor/`, `node_modules/`,
  `venv/` or `.venv/`, such as `<repository>/vendor/app`, examines 0 files and its row
  reads `failed:examined 0 files`.
- A rule's `paths:` filter. A rule that leaves out a path does not report in a folder
  whose path from the root matches it. In the rule bundle, five Apex rules exclude
  `*test*`, which matches any directory whose name holds `test` (`tests/`, `latest/`),
  and one Android rule excludes `sources/`.

The same folder outside any repository is scanned in full. Measured with 2.1.0 on
2026-11-27: the folders through JMo's scan loop, and the `paths:` filter with a rule of
the same shape, which reported outside the repository and not under its `tests/`.
(opengrep 2.0.0 examined 0 files in a folder under any of the eight names.)

JMo leaves the list on: it does not pass the flag that turns it off.

When the scanned directory lies inside a git work tree, opengrep reads the files git
lists, so it honours that repository's `.gitignore` and reads every file git tracks,
including one a `.gitignore` pattern matches. A target that is itself gitignored and
untracked, such as a `dist/` or `vendor/` folder scanned on its own, examines 0 files,
and its row reads `failed:examined 0 files`; scanning the whole repository leaves the
same folder out. Measured with opengrep 1.32.0 in a scratch git repository whose
`.gitignore` lists `gen/`: a scan of `gen/` read `failed:examined 0 files`, and a scan
of the repository read `src/a.py` and not `gen/a.py`; 2.0.0 and 2.1.0 read the same.

When git cannot list the files (git is not installed, or refuses a repository another
user owns), opengrep walks the folder instead and prints a warning, so gitignored files
are read as well. Measured with 2.1.0 on 2026-11-27: with git off PATH, a repository
whose `.gitignore` lists `gen/` read `gen/a.py` beside `src/a.py`.

**What to do:** to have opengrep read the directories above, either put an empty
`.semgrepignore` at the root of the scanned repository, or add
`--x-ignore-semgrepignore-files` to `per_tool.opengrep.flags` in `jmo.yml`, which
changes nothing in the repository. Measured on 2.0.0 and 2.1.0 with the fixture above:
with either, every file but `app.min.js` was scanned (1.32.0 read that one too). JMo
still keeps the vendored trees and its results directory out through its own flags. For
a folder under one of those trees inside a repository, scan a copy of it from outside
the repository.

For a gitignored target, add `--no-git-ignore` to `per_tool.opengrep.flags`. Measured
on 1.32.0 through JMo's scan loop, which runs opengrep from inside the target: the
`gen/` scan above went from 0 files to 1, and the row from `failed` to `ran`; 2.1.0 does
the same. The flag reads gitignored files for every repository that config scans
(nested checkouts, caches and build output among them), so set it for the one scan that
needs it.

### The yara-x scanner runs only where YARA-X has a wheel

YARA-X, the engine behind the yara-x scanner, publishes prebuilt wheels only for
Linux with glibc 2.28 or newer on x86_64 and arm64, macOS 14 or newer, and Windows
on x64 and ARM64, so it is the optional extra `jmo-security[yara]`, which the
documented install includes. On any other platform that install fails: Alpine and
other musl-based Linux, Linux with glibc older than 2.28 (Ubuntu 18.04, RHEL 7) and
macOS 13 or older. Since 1.23.0 YARA-X also publishes a
source package, so pip and uv try to build it there instead. The build fetches Rust
by itself but needs a C toolchain, and on a stock Alpine 3.22 it failed for want of
one (`libgcc_s.so.1`), with uv and with pip alike (measured 2026-11-25). Python's
platform markers cannot tell musl from glibc, nor one glibc or macOS version from
another, so the extra cannot be skipped there automatically. Installed without it,
`jmo-security` works on those platforms: `jmo tools check`, `jmo tools install
yara-x` and a scan's yara-x row say the engine is missing and why.

**What to do:** on those platforms, install `jmo-security` without `[yara]`, and run
the image when you need yara-x: it carries the engine and its rules.

### YARA-X runs only the rules JMo may redistribute

signature-base is under the Detection Rule License 1.1, but not all of it: some
files open with a header naming another license, and some rules carry a
`license` line of their own. JMo installs only the DRL rules, decided when the
bundle is fetched. At the current pin, 209 rules in 35 files are left out: files
whose header names Apache-2.0, CC BY-NC 4.0, BSD-2-Clause, MIT, GPL or a vendor's
own terms, and rules whose `license` line names one of those.
`manifest.json` in the rules directory lists every left-out rule with its file
and the reason. A new pin that brings a file whose header mentions a license
nobody has reviewed fails the fetch, naming the file, rather than installing it.

**What to do:** to run rules JMo leaves out, where their license allows your
use, put them in a directory of your own beside the bundle's and point
`per_tool.yara-x.rules_path` at it.

### YARA-X cannot tell a Mach-O binary, a Python script or an LSASS dump by its type

signature-base is written for LOKI, which sets a `filetype` variable from a
table of file signatures. JMo sets it as LOKI does, from a file's first bytes,
for every entry of that table whose type a rule JMo installs tests: EXE, ELF,
RTF, minidumps, PHP, JSP, VBS, batch files and base64-encoded executables. So a
PHP, JSP or VBS script renamed to `.jpg` is reported as disguised. One rule
also tests for Mach-O binaries, Python scripts, LSASS dumps and PowerShell
scripts, which the table has no entry for, so neither LOKI nor JMo sets those,
and a `.jpg` that is really one of them is not reported. (An ASP page is
labelled JSP, as LOKI labels it, since the table's `<%` comes before its ASP
signatures; renamed, it is still reported.) LOKI's other variables, `filename`, `filepath`,
`extension` and `owner`, are set for every file; `owner` is empty on Windows.

**What to do:** read a clean YARA-X result as saying nothing about Mach-O
binaries, Python or PowerShell scripts, or LSASS dumps renamed to look like
images.

### YARA-X does not follow symlinks

A symlinked file is counted and not scanned, and a symlinked directory is not
entered. The run's summary says how many links it did not follow. A Python
virtual environment's interpreter is one (`.venv/bin/python` points at the
system's), and `node_modules/.bin` holds links into the packages: measured, 33
in one application's `node_modules` and 3 in a Linux `.venv`. A file that is
reachable only through a link is not read.

**What to do:** when a link points outside the tree, scan its target directly.

### In Docker, a `~/.jmo` volume holding older YARA-X rules overrides the image's

The image keeps its rules in `/opt/jmo/yara-rules`, outside `~/.jmo`, so a
volume mounted on `~/.jmo` does not hide them. But `~/.jmo/yara-rules` is
where `jmo tools install yara-x` puts the rules a user installs, and when it
exists it is read instead. A volume that kept rules installed under an earlier
image, or v1's ReversingLabs bundle, therefore wins over a newer image's. When
they are not at the pin the image expects, `jmo tools check` reports YARA-X not
ready and says to re-install: it does not quietly fall back to the image's
rules, which would hide that the volume's copy is stale.

**What to do:** run `jmo tools install yara-x` in a container with the volume
mounted, or delete `yara-rules` from the volume to use the image's rules.

### In Docker, a scanner in a `~/.jmo` volume is run instead of the image's

The image's scanners are on `PATH`, outside `~/.jmo`, so a volume mounted on
`/home/jmo/.jmo` does not hide them. But JMo runs its own copy of a tool, in
`~/.jmo/bin`, before one on `PATH`
([which copy JMo runs](TOOLS.md#which-copy-jmo-runs)), and with such a volume that
folder is in the volume. A scanner once installed there, for example with
`jmo tools install --force trivy`, is therefore still run after you move to a newer
image, whose own copy is newer. `jmo tools check` in the container then shows it as
outdated. `tools update`, the command that fills OSV-Scanner's databases, also replaces
such an older copy, in the volume.

Mounting the `~/.jmo` of your own machine does the same with that machine's scanners.
The native programs of a Mac, or of a machine with another processor, cannot start in
the container, so each such tool fails.

**What to do:** give the container a volume of its own for `/home/jmo/.jmo`, a named one
as in `-v jmo-home:/home/jmo/.jmo`
([DOCKER_README.md](DOCKER_README.md#osv-scanners-offline-databases)). Do not mount
a `~/.jmo` that another kind of machine installed into. For a volume that already holds
scanners, there are two ways out:

- Run `jmo tools update` in a container with the volume mounted. It replaces the scanners
  that report an older version. One that cannot start reports none, so it stays as it is;
  `jmo tools install --force <tool>` replaces it. If the volume is a folder of your
  machine, both write the container's Linux programs into that machine's own `~/.jmo`.
- Delete `bin` from the volume, and the image's scanners are used. A Checkov that JMo
  installed into the volume is in `tools/venvs/checkov`, and is used until that folder is
  deleted too. If the volume is a folder of your machine, this deletes the tools JMo
  installed on that machine.

### On Windows, an Opengrep install that does not finish can leave a mix of two versions

Opengrep for Windows is a program with DLLs beside it. `jmo tools install` and `jmo tools
update` first ask whether the earlier program can be written to. Then they replace the
DLLs one file at a time, and the program last. Nothing is put back. An install that fails
after the first DLL leaves new DLLs beside the earlier `opengrep.exe`, which may then not
start. Its error names the files that are already new.

An install that is killed between two files, or two installs at the same time, can leave
the same mix with no message. A killed one also leaves a folder `.jmo_install_*` in
`~/.jmo/bin`, which you can delete.

**What to do:** close whatever runs Opengrep, then run `jmo tools install opengrep --force`.
`jmo tools update` repairs it by itself only while the earlier program still starts.

### A ZAP install that is killed can leave no ZAP until the next one

A new ZAP takes its place in two renames. The one in `~/.jmo/bin/zap` is first renamed to
`.jmo_earlier_zap` beside it, and then the new one gets the name `zap`. An install that is
killed between the two leaves no ZAP at that place. So does one that fails there and
cannot put the earlier ZAP back; its message says so. In both cases the earlier ZAP lies
whole in `~/.jmo/bin/.jmo_earlier_zap`. The next install of ZAP puts it back before it
downloads anything. When JMo finds another ZAP, on `PATH` for example, an install without
`--force` says that ZAP is already installed and puts nothing back.

A killed install can also leave a folder `.jmo_install_*` in `~/.jmo/bin`, which you can
delete when no install is running.

**What to do:** run `jmo tools install zap --force`.

### On Windows, JMo uses its own copy of a tool even when you may not run it

On Linux and macOS, JMo passes over a file in `~/.jmo/bin` without permission to run when
`PATH` holds the tool. On Windows it cannot ask that: a file's access rules can forbid
running it, and JMo sees only that the file is there. So it uses that copy, and not a
working one on `PATH`. The tool then fails.

ZAP is an exception on Linux and macOS, in one case. When `~/.jmo/bin/zap/zap.sh` has no
permission to run and `PATH` holds ZAP only as `zap`, and not as `zap.sh`, a scan and
`jmo tools` still take that script.

**What to do:** run `jmo tools install <tool> --force`, or remove the file from
`~/.jmo/bin`.

### zizmor runs offline, so its online audits never run

JMo runs zizmor with `--offline`. zizmor reads `GH_TOKEN` and `GITHUB_TOKEN` from the
environment, and with a token set its online audits call GitHub's API. With
`--no-online-audits` instead, it still looked a commit up on GitHub (measured, zizmor
1.30.1). A scan makes no network call it was not asked to make, so the audits that need
GitHub, `ref-confusion` among them, do not run, whether or not a token is set.

**What to do:** for those audits, run zizmor yourself with a token.

### A known-vulnerable GitHub Action is not reported offline

An action version with a published advisory (a compromised `tj-actions/changed-files`
release, for example) is not reported as vulnerable. grype, which left the scanner set in
v2.0.0, reported these from its GitHub Actions cataloger. OSV-Scanner finds no package in
a workflow file, and zizmor's known-vulnerable-actions audit is one of the online audits
a scan does not run (see the entry above). Measured on github-actions-goat (2026-10-29):
grype reported 71 findings in 14 workflow files, 7 distinct (action, advisory) pairs;
OSV-Scanner 2.7.0 reported none ("No package sources found"), and zizmor `--offline`
flagged the same three `tj-actions/changed-files` uses as `unpinned-uses`, not as
vulnerable.

**What to do:** pin each action to a full commit sha, which zizmor's `unpinned-uses`
already asks for. That closes the class where a tag is moved to a malicious commit, as
happened to `tj-actions/changed-files`; it does not tell you that the commit you pinned
has an advisory. For that, run zizmor yourself with a token, or turn on Dependabot's
alerts for GitHub Actions. An offline check against OSV's GitHub Actions database is
tracked in #1507.

### OSV-Scanner reads pom.xml and requirements.txt for direct dependencies only

JMo runs OSV-Scanner with `--no-resolve`. Without it, OSV-Scanner resolves a
`pom.xml` or a `requirements.txt` transitively through deps.dev, a network call, even
with `--offline-vulnerabilities` (measured, OSV-Scanner 2.6.0: under an unreachable
proxy it reported "failed resolution"). A scan makes no network call, so only the
dependencies those two files name are matched: two pinned packages in a
`requirements.txt` gave 18 findings, against 38 when resolved online. Lockfiles
(`package-lock.json`, `poetry.lock`, `gradle.lockfile` and the rest) already list
every dependency and lose nothing.

**What to do:** commit a file that lists every dependency (a `requirements.txt`
written by `pip-compile` or `uv pip compile`, a `uv.lock`, a `poetry.lock`, Gradle
dependency locking), or run OSV-Scanner yourself without `--no-resolve`.

**Conan lockfiles are not read at all.** OSV publishes no ConanCenter vulnerability
database, so JMo does not hand OSV-Scanner a `conan.lock` (the lockfiles it does read
are listed in [TOOLS.md](TOOLS.md#when-each-tool-runs)); a repository whose only
lockfile is a Conan one reads `skipped:no lockfile`.

### A dependency installed from git is not checked for known vulnerabilities

OSV-Scanner looks up a dependency that was installed from git, and not from a registry, in
OSV's `GIT` database. JMo does not download that database, so a scan cannot say whether
such a dependency has a known vulnerability. The other packages of the lockfile are checked,
and the `osv-scanner` row stays `ran`.

The scan names each one, with its version, its lockfile and its source: in a warning, in
`SUMMARY.md` under "Files that could not be analysed", and on the row as `left_out`
([What a scan records](TOOLS.md#what-a-scan-records)). It is not a finding, so `--fail-on`
does not count it. Of an address that can hold a password or a token, only a part without
one is shown, or nothing.

OSV-Scanner says that there is such a dependency, and not which. JMo takes the names from
the lockfile, and that has limits:

- **Names are read only from npm's `package-lock.json` and `npm-shrinkwrap.json`,** and
  only for an address that starts with `git+` or `git:` or, in a version 1 lockfile, with
  `github:`. When no name is found, the lockfiles whose names JMo cannot read are named
  themselves, as ones that may hold such a dependency. When there are none, every lockfile
  of the run is.
- **A git dependency in another lockfile beside one that was named is not mentioned.** With
  one named in a `package-lock.json`, nothing is said of one in a `yarn.lock` that was read
  in the same run.

**What to do:** use a release from the registry where there is one. Otherwise look at the
security advisories of the dependency's own repository, or run OSV-Scanner yourself without
`--offline-vulnerabilities`, which asks OSV over the network; what that finds for a git
dependency has not been measured here.

### Checkov cannot install on Python 3.15

`jmo tools install` builds Checkov's own venv from the Python JMo runs on.
Checkov 3.4.6 needs `aiodns<4`, which needs `pycares<5`, and pycares 4.11.0 has no
wheel for Python 3.15 on any platform (nor has orjson 3.13.0 on Linux), so pip tries
to build them from source and fails. The install reports `[FAIL] checkov` and a
scan's checkov row reads `failed:not installed`. On Python 3.12, 3.13 and 3.14 every
package Checkov needs has a wheel on Linux, macOS and Windows (resolved 2026-11-27).
On a machine with no Python, `uv tool install` with no `--python` picks uv's newest,
3.15 today, and a `requires-python` cap in JMo would not stop it: uv 0.13.10 installed
a wheel that declares `<3.15` on 3.15.2 with no warning (measured 2026-11-27).

**What to do:** install with `uv tool install --python 3.12 "jmo-security[yara]"`, as
the install guides do, or with pip or pipx from Python 3.12 to 3.14. To move an
existing install, run `uv tool install --force --python 3.12 "jmo-security[yara]"`;
the next `jmo tools install checkov` rebuilds Checkov's venv on the new Python.

### Checkov's repository run misses several CI/CD and IaC dialects

On a repository, Checkov reads only Terraform and CloudFormation
(`--framework terraform terraform_json cloudformation`). Its other frameworks
never run there unless a `--framework` of your own adds them, so by default
GitLab CI, CircleCI, Azure Pipelines, Bitbucket Pipelines, ARM, Bicep, Ansible
and serverless configs are read by no JMo tool on a repository scan. It bites
hardest on a GitLab target, since a `.gitlab-ci.yml` is exactly what a
GitLab-cloned repository has and no repository tool checks it.

An `--iac` single-file target (`--terraform-state`, `--cloudformation`,
`--k8s-manifest`) is unaffected: Checkov keeps every framework there, so a
Kubernetes manifest given directly is still checked in full.

**What to do:** for one of the dropped dialects, run Checkov yourself with
`--framework <name>` outside JMo. See
[When each tool runs](TOOLS.md#when-each-tool-runs).

### On Windows, a Checkov flag cannot hold cmd.exe's metacharacters

On Windows, Checkov is installed as `checkov.cmd`. Windows starts it through
`cmd.exe`, which reads the whole command line again and treats `& | ^ < > %`
as its own: `--skip-check A|B` would pipe into a command named `B`. A line
break ends its command line, dropping every argument after it. No quoting
survives that second reading, so a `per_tool.<tool>.flags` entry holding one of
the six or a line break, for a tool that resolved to a `.cmd` or `.bat`
launcher, is dropped (with its value, or its flag when the value is a token of
its own) and named in a WARNING. ZAP's launcher is `zap.bat`, but JMo runs the
java command `zap.bat` holds rather than `zap.bat` itself, so ZAP's flags are
kept.

The paths JMo builds stay off those command lines: Checkov runs from the
repository it scans, and ZAP's plan and home go to java. One cannot: an IaC
file (`--terraform-state`, `--cloudformation`, `--k8s-manifest`) whose own
name holds one of the six must be named to Checkov, so Checkov's row fails as
`could not be run`, naming it, and Checkov does not run. Linux and macOS are
unaffected.

ShellCheck, Syft, Hadolint and TruffleHog are handed the repository or its files
by the full path, with `--repo .` too. If JMo finds one of them as a `.cmd` or
`.bat` file and that path holds one of the six (a folder named `R&D`), the
scanner does not run and its row fails as `could not be run`, naming the path.
Install the scanner as an `.exe`, or scan from a folder path without them.

**What to do:** where the tool takes a list, give it comma-separated:
`--skip-check CKV_AWS_1,CKV_AWS_2` for Checkov. Rename an IaC file whose name
holds one of the six.

### On Windows, Checkov cannot scan a UNC path

A repository or IaC file on a UNC path (`\\server\share\...`, or a WSL
directory as `\\wsl.localhost\<distro>\...`) cannot be scanned by
`checkov.cmd`. cmd.exe will not start in a UNC directory (it starts in
`C:\Windows` instead), and Checkov started on another drive fails on the path
(exit 2). So Checkov's row fails as `could not be run`, naming the path, and
Checkov does not run.

**What to do:** map the share to a drive letter (`net use Z: \\server\share`)
and scan `Z:\...`, or scan a local copy. From WSL, run JMo inside WSL.

### JMo sets ZAP's heap itself, 512 MB unless you change it

JMo gives ZAP its Java heap on the command line on every OS, `-Xmx512m` by default.
A heap set in ZAP's own `.ZAP_JVM.properties` therefore does not apply to a scan. On
Windows, `zap.bat` reads that file from `%USERPROFILE%\ZAP\.ZAP_JVM.properties`, and
JMo does not run `zap.bat` (see the entry on cmd.exe's metacharacters above): it runs
the same java command itself. On Linux and macOS JMo runs `zap.sh`, where an `-Xmx`
argument overrides the file.

**What to do:** for a site too large for 512 MB, set the heap in `jmo.yml`:

```yaml
per_tool:
  zap:
    heap: 2g
```

Give the size with its unit (`768m`, `2g`). JMo refuses a bare number with a warning
and uses 512 MB.

### ZAP does not follow a site to another host or scheme

A ZAP scan is confined to the URL you give, its path included, with `127.0.0.1`
and `localhost` counted as one host. A site that redirects elsewhere, say from
`http://example.com` to `https://www.example.com`, is not attacked there: ZAP
follows the redirect out of its scope and has nothing to test. JMo asks the URL
once before the scan, following no redirect, and when the answer is a redirect
outside the scope, the ZAP row reads `partly audited` and names where the site
went, without the redirect's query. It asks whatever the site's certificate, as
ZAP is given no certificate setting either. JMo gets no answer when it cannot
reach the URL itself (behind a proxy only ZAP is told about), and does not ask
for an `--api-spec` scan, which crawls nothing.

**What to do:** scan the address the row names.

### jmo-native reads one application, at the repository root

jmo-native decides what it reads by path from the scanned root
([TOOLS.md](TOOLS.md#jmo-native)), and five things follow from that.

- **A nested application is not seen as one.** Client code is looked for only
  under the root's `app/`, `src/`, `components/`, `pages/` or `lib/`, and the
  migrations are the root's `supabase/migrations/`. In a monorepo, `apps/web/src/...`
  is not client code, so the `service_role` check never runs on it, and
  `packages/db/supabase/migrations/` is not read, so no table is checked. The
  other checks still read their files wherever they sit: JS/TS source and `.env`
  files for the public-env check, JS/TS source for the browser-LLM check, and
  `firestore.rules`, `storage.rules` and `database.rules.json` for the Firebase
  check. Reading each application from its own root is
  [#1381](https://github.com/jimmy058910/jmo-security-repo/issues/1381).
- **A backend is recognised by its framework.** The root's `src/` is read as
  server code only when the root `package.json` names a server framework
  (Express, Fastify, Hono, Koa, NestJS, hapi or restify) and no browser
  framework. A backend on any other framework keeps `src/` as client code, so a
  `service_role` reference there is reported though it never reaches a browser.
  The other side hides a finding: browser code that a repository read as a backend
  keeps in `src/` outside `src/client/` and `src/public/` (which stay client
  code), built by a bundler the list does not name, reads as server code and is
  not checked.
- **Only `public`-schema tables are checked.** A table in another schema
  (`private.notes`) is skipped, since Supabase's API serves `public` by default. A
  schema exposed to the API by configuration is not checked.
- **Row Level Security set outside the migrations is invisible.** RLS enabled, or a
  policy created, in the Supabase dashboard or by a script outside
  `supabase/migrations/` is not read, so that table still reads as
  `table-without-rls` or `rls-without-policy`.
- **The public-env check reads names, not values.** It reports a public-prefixed
  variable whose name looks like a server secret (`NEXT_PUBLIC_STRIPE_SECRET_KEY`).
  A secret under an innocuous name (`NEXT_PUBLIC_CONFIG`) is not reported, and a
  harmless value under a secret-looking name is. TruffleHog and Gitleaks read the
  values.

**What to do:** in a monorepo, scan each application as a target of its own
(`jmo scan --repo apps/web`), and the package holding the migrations as another. For
Row Level Security managed outside the migrations, check the table's policies in the
Supabase dashboard.

---

## Deduplication

### Cross-tool clustering only ever merges findings from *different* tools

Clustering runs in two phases. Phase 1 deduplicates by exact content
fingerprint. Phase 2 clusters findings that different tools reported for the
same underlying issue, and **a cluster holds at most one finding per tool** — so
if one tool reports several distinct rules against the same line, they stay
several findings. That is deliberate: within a single tool, "same location" is
the normal case rather than evidence, and Phase 1 has already made the exact
judgment about that tool's own output.

Composite similarity is weighted **toward location** — `0.50` location, `0.25`
message, `0.25` metadata — so two tools agreeing on a `path:line` are most of
the way to the `0.65` default threshold before their wording is considered.
Trivy's `DS-0001` (`':latest' tag used`) and Hadolint's `DL3006` on the same
Dockerfile line score `0.79` and do cluster, via the rule-equivalence table in
`scripts/core/rule_equivalence.py`. (Measured 2026-09-28: trivy 0.74.0 and
hadolint run on one `FROM alpine` line, each output through its adapter,
scored by `SimilarityCalculator.calculate_similarity`: 0.793 with hadolint
2.14.0 and again with 2.15.1, the version `versions.yaml` pins.)

No findings are lost — anything not clustered is reported separately.

**Dependency findings are matched on identity, not similarity** (#1346). A
trivy or osv-scanner vulnerability has no line, so location similarity
never let two of them cluster: on one real lockfile trivy and osv-scanner
reported the same 47 vulnerabilities and the report held 85. Each is now one
finding per lockfile, package, installed version and advisory, whichever of
those tools report it; two tools name one advisory when one's id is the
other's id or alias (a CVE and its GHSA), and every two reports folded into one
finding name a common id. `similarity_threshold` does not apply to them. The
same package in two lockfiles is two findings. osv-scanner files some
advisories other tools keep apart under one rule (NodeGoat's lodash
CVE-2021-23337 lists CVE-2026-4800, which trivy reports separately);
that rule joins the finding with its own id, and the other advisory stays a
finding of its own. A tool that names an advisory only by an id the other
tools' reports do not carry (a GHSA with no CVE beside one that has only the
CVE) stays a finding of its own.

**What to do:** set `deduplication.similarity_threshold` in `jmo.yml`, or the
environment variable `JMO_DEDUP_THRESHOLD`, which overrides it. Set it below the
default of `0.65`, toward `0.5`, if you would rather over-cluster than
under-cluster, or above it, toward `1.0`, for the opposite. A threshold set to
anything but a number from `0.5` to `1.0` is ignored with a warning and counts
as not set. How much clustering you see depends heavily on how much the tools
that ran overlap: a scan whose tools examine different things (SBOM, secrets,
SAST) will cluster very little, because there is nothing for them to agree on.

> This section previously said clustering was "conservative", that similarity
> was "weighted toward message text", and that the Trivy/Hadolint pair scored
> "about `0.39`". All three were measured false — the weights favour location,
> and that pair scores `0.79` (measured as above). The sentence "no findings
> are lost" was
> also untrue until the one-finding-per-tool rule landed: clustering was
> merging distinct findings from a single tool and dropping them from the
> report.

---

## Comparing scans

### A scanner that ran may not have read everything

`jmo diff` calls a finding resolved when every scanner that reported it checked its
target again, and the second scan's own record says whether it did
([Diff Guide](DIFF_GUIDE.md#resolved-and-not-checked)). A scanner counts as having checked
when its row says `ran`, or that it was skipped because the target holds none of the files
it reads. Two such skips do not count: checkov's `no IaC files` and opengrep's
`no files in a language the rule bundle reads`. In these cases a scanner that counts had not
read, or JMo did not report, everything:

- The scan could not read a folder of the target, for example because of its permissions.
  The files in it are not seen, neither when JMo decides whether to skip a scanner nor by
  a scanner that runs, and the scan does not record that. Their findings then read as
  resolved.
- opengrep with `--baseline-commit` in `per_tool.opengrep.flags` read only the files
  changed since that commit.
- hadolint, shellcheck, zizmor and osv-scanner are handed at most 300 files each. The
  scan logs a warning that names how many were left out.
- zizmor could not read one of the workflows it was handed, or zap read a target only in
  part.
- osv-scanner did not check a dependency installed from git
  ([above](#a-dependency-installed-from-git-is-not-checked-for-known-vulnerabilities)). A
  package that moved from the registry to git can lose its finding, which then reads as
  resolved.
- JMo could not read the tool's output, or not all of it, so some or all of the tool's
  findings are missing from the report. `meta.unread_outputs` in `findings.json` names the
  file, and `jmo diff` does not look there.
- The target's own configuration for the scanner (`.hadolint.yaml`, `.gitleaks.toml`,
  `osv-scanner.toml`) now hides the finding.
- The finding is now suppressed in `jmo.suppress.yml`. Suppressed findings are taken out
  before `findings.json` is written.
- `summaries/findings.json` is older than the scanners' rows beside it: the scan ended and
  was stopped before its report, the report failed, it was written elsewhere with `--out`,
  or `json` is not among its outputs.
- A results directory was used for more than one scan, and its `.scan_metadata.json` is
  gone. The folder of a target the last scan did not visit then still says `ran`. A copy
  made without the files whose names begin with a dot (`cp -r results/* elsewhere/`) is
  such a directory, and it has also lost the sign of a scan that did not finish. A killed
  scan can leave an old timing file beside output that it had already removed. The cost of
  such a directory can also be the opposite one: a single folder whose `scan-timings.json`
  is missing, cannot be read or is of JMo v1.x keeps every finding of its target type
  without a match not checked, except for repositories.

**What to do about it.** Read the second scan's warnings before you act on a finding
that disappeared without a change to its file. Compare scans made with the same
configuration, by a user who can read the whole target, each into a results directory of
its own.

### A target is known by the name the scan gave it

`jmo diff` compares each target of the first scan with the target of the same type and
label in the second. The label is a name, not proof that the two are the same thing:

- Two repositories whose folder and parent folder have the same names
  (`/srv/alice/src/app` and `/srv/bob/src/app`) are `src__app` and `src__app-2`, in the
  order they were given. In the other order, each stands for the other.
- Two IaC files of one type and one file name (`prod/main.tf` and `dev/main.tf`) share the
  label `terraform:main.tf`. In two results directories, every one with that label must
  have been checked; if only the other file was scanned the second time, it stands for
  both. The history database keeps one row for the two. Two rows of one scan for one label
  can differ only when someone changed the record; that scan is then stored without its
  record of the scanners, and a scan as JMo wrote it keeps its own.
- A `scan-timings.json` in the first directory that could not be rewritten names the
  target of an earlier scan.

The name decides whether a scanner checked a target. Whether two findings are the same one
depends on the target's results folder as well, because its name is part of a finding's
id. Two URLs on one host get the folders `example.org` and `example.org-2`, in the order
they were given. In another order, or without the first of them, a URL gets another folder,
and its findings are listed as resolved and as new, although nothing changed.

The comparison can also keep findings open that were fixed. A results directory that is
used again for other targets keeps the folders of the earlier scan. When one of them names
the same target with other scanners, a finding of a scanner that is not among them is
listed as not checked. And when the name of a Kubernetes context has a backslash in it (`corp\prod`),
every finding of that target without a match stays not checked between two results
directories, with the reason `the finding names no target`.

A report treats the folders of an earlier scan in one of two ways. The one that `jmo scan` or
`jmo ci` makes at its end leaves them out. It names each in a warning, in `SUMMARY.md` and in
`meta.left_out_folders` of `findings.json` and `findings.yaml`. `jmo report` by itself reads
every folder, and one warning names the first ten that the last scan did not write and counts
the rest. JMo knows them by the list `target_folders` in `.scan_metadata.json`. Without that
file it cannot tell the folders apart: it reads them all and says nothing. A copy can lack the
file, because its name begins with a dot. JMo v1.x wrote the file without the list, and so does
a scan in which an image that a GitLab project names failed before it had a folder. A scan
whose list cannot be used reports every folder, as before: one with a target whose folder name
is `.` or `..`, and on Windows one whose name holds a backslash.

**What to do about it.** Give the targets in the same order each time, or scan each into a
results directory of its own. Scan into an empty directory when you want to compare.

### Two files can get one path

`location.path` is relative to the finding's own target, also where another target lies
inside that one (`/srv/app` and `/srv/app/lib`). In the cases below JMo can report another
path, which can be that of another file. If the two findings then differ in nothing else, they
have one id, and the report keeps one of them.

- **JMo does not know the target's folder.** It reads the folder from the target's
  `scan-timings.json`. JMo v1.x did not write it there, and the file can be unreadable. With
  the two targets above, `lib/run.sh` of `/srv/app` is then reported as `run.sh`.
  **What to do:** scan the targets again.
- **A finding names a file outside its own target,** for example one that a flag of yours
  hands to the scanner. A file in another target can be named from that target's folder. With
  `/srv/shared` as a third target, `/srv/shared/lib/run.sh` reported for `/srv/app` becomes
  `lib/run.sh`, which is also the path of `/srv/app/lib/run.sh`. In the same way
  `/srv/app/run.sh` reported for `/srv/app/lib` becomes `run.sh`, the path of the inner
  target's own `run.sh`. A file in no target can lose the first slash of its path:
  `/opt/tools/run.sh` reported for `/work/image` becomes `opt/tools/run.sh`, which is also the
  path of `/work/image/opt/tools/run.sh`. JMo also looks for a target's folder without regard
  to case, and can find it at the start of a longer folder name. Reported for `/x/app`,
  `/x/App/lib/run.sh` becomes `lib/run.sh`, which is also the path of `/x/app/lib/run.sh`, and
  `/x/app copy/lib/run.sh` becomes `. copy/lib/run.sh`.
  **What to do:** if a flag of yours names the file, take it out of the flag and scan the
  target again. Then scan the file's folder by itself, into another results directory, if that
  scanner reads the file in a scan of the folder
  ([what each looks for](TOOLS.md#when-each-tool-runs)). If it does not, this remedy does not
  cover the file. When JMo collects files for ShellCheck, for example, it selects `*.sh`,
  `*.bash` and `*.ksh`, ignoring case on Windows. A script named `deploy` is left out of that
  collection. For a file that a scanner reaches in another way, no remedy was tried.
- **A path holds the whole folder of a target again**, after a character that is no letter,
  digit or underscore. With the target `/app`, the file `routes/(auth)/app/page.sh` is
  reported as `routes/(auth)page.sh`.
  **What to do:** scan the repository from a folder with a longer path, such as `/srv/app`,
  that does not come again in the paths of its files.
- **A path that Checkov wrote reads as a whole path.** Checkov puts a slash before a path
  inside the repository: `/lib/main.tf` for `lib/main.tf`. If what it writes begins with the
  folder of a target, JMo takes that folder off. In the repository `/app`, the file
  `app/lib/main.tf` is written `/app/lib/main.tf` and reported as `lib/main.tf`, which is also
  the path of the repository's own `lib/main.tf`. Syft writes its paths this way too. Two of
  its packages can then get one path, but both are reported.
  **What to do:** scan the repository from a folder whose path does not come again at the
  start of a path inside it, such as `/srv/app`. If the folder is that of another target, scan
  the two into results directories of their own.

### A scan that did not finish is known by a file it leaves

While `jmo scan` runs, its results directory holds `.scan_session.json`, and the file goes
when the scan ends. A comparison resolves nothing against a directory that holds it
([Diff Guide](DIFF_GUIDE.md#when-a-scan-did-not-finish)). In these cases the file does not
tell the truth:

- Someone removed it by hand. The stopped scan then reads as a finished one.
- Two scans ran into one results directory at the same time. JMo does not notice it. The
  first to finish can remove the file of the other, and the two can replace each other's
  output. The second can also replace the record of the first, `.scan_metadata.json`, before
  the first one's report reads it. That report then leaves out its own scan's folders.
- The scan finished and could not remove the file. It warns `Could not remove`, with the
  file and the reason, and then: `The scan did finish, but jmo diff and jmo report treat it
  as unfinished until that file is gone: remove it yourself.` The line is a warning, so
  `--log-level ERROR` hides it. Until the file is gone, every finding without a match reads
  as not checked against that directory. The history database has that scan without the
  record of which scanners ran, also after you removed the file. The report that `jmo scan`
  or `jmo ci` writes itself treats the scan as finished. A later `jmo report` on that
  directory treats it as unfinished, as below.

In a directory that holds results, `jmo report` treats the scan as unfinished when something
with the file's name is there, or when JMo could not find out whether it is, for example
because the system denied access. It still writes the report. It warns that the scan did not
finish, with the name of the directory, and `--log-level ERROR` does not hide this line. Of
the report files, `SUMMARY.md` says it under its title, and `findings.json` and
`findings.yaml` have `meta.scan_unfinished: true`; the value is `false` when the report
treats the scan as finished. The others, such as the dashboard, `simple-report.html`,
`findings.sarif`, `findings.csv` and the compliance files, do not say it. When the scan
counts as unfinished:

- The report does not take its list of scanners (`meta.tools`) from the record that a scan
  writes at its end, because that record can be an earlier scan's. It lists the scanners
  that have a finding in the report, and a merged finding counts for every scanner that
  reported it, while the dashboard's own list of scanners counts only the one that leads it.
  A scanner with no finding in the report is not listed, and `meta.own_config` is absent.
- In a directory that was used before, the earlier scan's results for targets that this scan
  had not started on are in the report too, and nothing marks them as older.
- A severity threshold (`--fail-on`, or `fail_on` in `jmo.yml`), or
  policies that are named and enforced, turn a report that would end with exit code 0 into
  one that ends with 1, because a gate cannot be said to hold for such a scan. Every other
  exit code is as for a finished scan.

A resumed scan does not scan a completed target again. What changed in that target since is
not seen, and a scanner that you name only when you resume has no row for it. A target that
happened to finish at the moment you stopped the scan does not count as completed, and is
scanned again.

**What to do about it.** Use one results directory for one scan at a time. `jmo scan
--resume` needs the targets that the stopped scan had, and refuses others. A scan that
`jmo ci` started can be finished with `jmo ci --resume`. A scan is resumed only under the
file-system encoding it was stopped under, because a name can mean another file under another
one. The locale and Python's UTF-8 mode (`PYTHONUTF8`, `-X utf8`) set that encoding. JMo asks
for both only when the stopped scan had the same configuration and had
completed a target. When it had not, or when the encoding is the same and the results of its
completed targets are gone, `--resume` skips nothing and starts fresh with the targets it is
given. If the stopped scan had completed a target, and the place of one of
its repositories or IaC files could not be determined when it started, it cannot be resumed;
`--no-resume` starts afresh. Use that to scan other targets as well.
Without either option JMo can ask, in a terminal, whether to resume, and takes Enter for yes.
When the scan could not remove `.scan_session.json`, remove it yourself.

A repository is known by the place its path leads to and by the results folder JMo gives it.
JMo makes that folder's name from the last name in the path, and adds the parent folder's
name, and a number if that is not enough, where two repositories would get one folder. An IaC
file is known by the place its path leads to, by its file name, and by the option it was given
with. A local `--api-spec` file is known by its path as given, made absolute: a link is not
followed, so one that leads elsewhere at the resume is not noticed, and another path to the
same file is another definition. The order of the targets matters only where it decides a
target's results folder, as it does for two URLs on one host. Under a file-system encoding in
which two different names on the disk read as one text (some multi-byte encodings, Big5 among
them, have such names), JMo cannot tell those two apart, as no path given as text can.

### Outputs of scanners that JMo no longer has are not reported, and no gate passes on them

A results directory of v1.x can hold the output of a scanner that v2.0.0 removed
([docs/TOOLS.md](TOOLS.md#removed-in-v200)), such as `semgrep.json`. JMo has no adapter for it,
so its findings are not in the report. `jmo report` says so in a warning that
`--log-level ERROR` does not hide, in `SUMMARY.md` under its title, and in
`meta.unread_outputs` of `findings.json` and `findings.yaml`. The other report files, such as
the dashboard, `simple-report.html`, `findings.sarif` and `findings.csv`, do not say what is
missing.

A severity threshold, or policies that are named and enforced, turn a report that would end
with exit code 0 into one that ends with 1. Whether an output counts does not depend on what it
holds, so the gate also fails when the old output held no findings. A file whose name begins
with a dot, such as the `._hadolint.json` that macOS can leave beside a copied file, is no tool
output: neither a warning nor a gate counts it.

The report that `jmo scan` or `jmo ci` makes leaves out the folders of an earlier scan, so it
meets such an output only in rare cases. One is an adapter that cannot be loaded, such as a
broken one of your own in `~/.jmo/adapters`. Another is a scan that could not record its
folders, in a directory that holds an old output. The gate does not pass there either.

**What to do about it.** Scan again into a new results directory, or delete the old output or
its folder. For `jmo report`, a scan into the same directory is not enough when the old output
lies in the folder of another target, such as `individual-repos/unknown`: that folder stays,
and `jmo report` reads it.

### No gate passes on a tool output that JMo could not read

A scanner can leave an output that JMo cannot load, for example because the disk was full, or
because one of its flags in `jmo.yml` made it write a table. Its row says `ran` all the same,
because the scan does not look at what the file holds. Some or all of the findings in it are
then missing from the report. These outputs count:

- A file that JMo could not open, or that was gone when the report came to it.
- A file that is not JSON, that is cut off, that is nested too deeply, or that holds only
  `null`, a text, a number, `true` or `false`.
- An empty file. TruffleHog and Nuclei are the exception: they write one line for each
  finding, so an empty file from them is a clean result.
- A file of TruffleHog or Nuclei in which a line could not be parsed, or holds such a bare
  value. The findings in its other lines are in the report.
- JSON of a form that JMo does not read, for example because another version of the scanner
  wrote it. JMo asks for the list that holds the scanner's results, and for Hadolint,
  ShellCheck, YARA-X, TruffleHog and Nuclei also for the name of the rule or the detector in
  each entry. The findings that it could still read are in the report.
- A file on which JMo's adapter for the tool failed.

The report says so in a warning that `--log-level ERROR` does not hide, in `SUMMARY.md` under
its title, and in `meta.unread_outputs` of `findings.json` and `findings.yaml`, where the reason
is `could not be read`. The dashboard, `simple-report.html`, `findings.sarif` and `findings.csv`
do not say that anything is missing. A severity threshold, or policies that are named and
enforced, turn an exit code of 0 into 1. That is so for `jmo report`, `jmo ci` and `jmo scan`.

**What JMo does not notice.** JMo looks at nothing else inside an entry. When a severity is
missing, for example, the finding gets a default one. Two reports without a list count as clean,
because JMo takes them for what the scanner writes when it finds nothing: one of Trivy with a
`SchemaVersion` or a `ClusterName` and neither `Results` nor `Resources`, and one of Checkov with
a `resource_count` and no `results`. So the gate passes when `trivy.json` holds
`{"SchemaVersion": 2, "Findings": [...]}`, or when Checkov's report has only its counts and a
`failed` above 0. An empty object, `{}`, from ShellCheck or YARA-X counts as clean too, because
JMo writes it itself for one that did not run. An adapter of your own in `~/.jmo/adapters` that
returns no findings and says nothing cannot be told from one whose scanner found nothing.

**What to do about it.** Find the line in the log that names the file, and scan again. If it
happens again, check that scanner's version, its `per_tool` flags in `jmo.yml` and the free disk
space.

### No gate passes on a target that counts as failed

`jmo scan` and `jmo ci` turn an exit code of 0 into 1 when one of their targets failed. The
report goes by the same rule, and asks it of the `scan-timings.json` in each target folder that
it reads. A target counts as failed when that file shows one of these cases:

- One or more tools failed on it, none ran, and no failed tool has a run that worked. Such a
  run is there when `kept_findings` in the tool's row is a number, 0 included.
- Each row is of a tool that does not read this kind of target, such as Nuclei on a repository.
- The list of rows is empty, or JMo can read none of them.

In the first two cases, JMo passes over a row that it cannot read.

A target does not count as failed when one tool ran on it and another failed. Nor does it when
the tools that read this kind of target were all skipped, for example because they were not
installed under `--allow-missing-tools`.

When a target counts as failed, a severity threshold, or policies that are named and enforced,
turn an exit code of 0 into 1, also when other targets have results. Without such a gate, the
exit code of `jmo report` stays as it is. The report names the target in a warning that
`--log-level ERROR` does not hide, in `SUMMARY.md` under its title, and in
`meta.failed_targets` of `findings.json` and `findings.yaml`. With more than ten such targets,
the warning names ten and counts the rest. The dashboard, `simple-report.html`,
`findings.sarif` and `findings.csv` do not say it.

**What JMo does not notice.** `jmo report` does not name a target that failed and has no
results folder, and its gate can pass. An image that a GitLab project names is such a target
when the name of its folder is too long for the file system. The gate can also pass when the
target's folder has no `scan-timings.json`, or has one that JMo cannot open, that is not JSON,
that has no list of rows, or that has rows and no `schema_version` of 3 or more.

**What to do about it.** Look in the target's `scan-timings.json`, where the row of a failed
tool has a `reason`, and scan the target again. `jmo report` by itself also reads the folders
that an earlier scan left in the results directory. A target that failed there counts too, so
delete its folder if you no longer need it.

### Two scans from the history database are compared less exactly

`jmo diff --scan A --scan B`, `jmo history diff` and `jmo trends compare` read the
history database, and so do `jmo trends analyze` and `jmo history trends`, which compare
the first scan of the window with the last. It stores neither a finding's target nor
every scanner that reported it, nor whether a secret scanner read git history. So:

- With several targets, a finding is resolved only when its scanner checked every target
  it had in the first scan. One target that failed keeps the scanner's findings on the
  others not checked too.
- A finding several scanners reported is resolved only when every scanner of the first
  scan checked again.
- When the scanner that leads such a finding stops reporting it and another still does,
  the comparison shows the old one as resolved or not checked and the other's as new. The
  two results directories show one finding, unchanged or modified.
- A finding that an earlier scan left in a reused results directory can be stored with the
  later scan, and is then judged by the later scan's targets. That is so for a scan that an
  earlier version stored, and for one stored with `jmo history store` after a `jmo report`
  that read every folder.
- A secret found only in git history reads as resolved when the second scan ran the
  scanner and did not read the history.
- A database written by a development build of v2.0.0 can hold a scan of which one damaged
  row on a scanner was left out, or stored under another name, and that scanner's findings
  can then read as resolved; such a scan is now stored without any scanner row, and no
  stored one is changed.

**What to do about it.** Compare the two results directories with `jmo diff` while you
have them. They name each finding's target and all its scanners. That does not help against
files that someone changed: see
[a changed record](#a-record-of-the-scanners-that-was-changed-is-believed-when-it-still-reads-as-one).

### A trend over several scans counts what each scan found

`jmo trends analyze` and `jmo history trends` compare the first scan of the window with
the last, and count a finding that the last did not check as still open
([Trends Guide](TRENDS_GUIDE.md#findings-that-were-not-checked)). Everything that follows
the counts from scan to scan does not know which scanners ran: the severity trends, the
security score, the regressions, the Mann-Kendall test, and `jmo trends show`, `score`
and `regressions`. A scan in which a scanner failed or was left out has fewer findings
there. The score can then rise and its trend read "IMPROVING", a severity can read
"Improving", and the next complete scan can read as a regression.

The comparison of the first scan with the last has a limit of its own. When the scanner
that leads a finding of several scanners failed in the last scan, and another one still
reports it, the finding counts once as not checked and once as new, because the database
does not store the other scanner's id for it. The net change is then one too high, and
three such HIGH findings read as "DEGRADED". The report names the scanner that failed.

Nor does it know what the first scan missed. When a scanner failed there and ran in the
last scan, the findings that the first scan missed appear as new: for a scanner that
returned nothing, three findings beside one that was there before read as three
introduced, +300%, "DEGRADED".

Two scans made with different similarity thresholds can store the same findings under
different ids. The threshold says how alike two findings of different tools must be to
match by similarity, and it is set by `deduplication.similarity_threshold` in `jmo.yml` or
by the environment variable `JMO_DEDUP_THRESHOLD`, which overrides the file. One merged
finding in one of the two scans can be two findings in the other. A comparison of the stored
scans can then show resolved or new findings, although every scanner ran both times.

An upgrade can do the same once. A `jmo.yml` written for an earlier version may hold a
threshold that did nothing then and takes effect now. With a threshold other than 0.65
there, the first report after the upgrade can merge other findings than the last one before:

- The id of a merged finding is `cluster-` and the id of the finding that leads it. When
  another finding joins and the lead stays, the id stays. A suppression by that id then
  covers the finding that joined too, and `--fail-on` can pass where it failed.
- When its lead is left alone, or another finding leads it, the id changes. A suppression
  by the old id can then stop matching, and `--fail-on` can fail where it passed.

Without the setting, or with 0.65, the threshold is what it was before the upgrade.

When the first and the last scan cannot be compared, there is no trend (`insufficient_data`)
and every change is 0. That is so when one of them has no record of which scanners ran, when
they cannot be read, and when the comparison could not account for each of their findings:
one whose id is only `cluster-`, or one that a scanner's own output names under
`context.duplicates`. It is also so when the database was changed and a finding of theirs
has a severity that JMo does not know. When they cannot be read, or a finding is not
accounted for, the resolved and the introduced findings are not counted either: the report
says "not counted", and in the JSON both are 0 and `counted` is `false`.

**What to do about it.** Look at "Not checked" under the improvement metrics of `jmo
trends analyze` before you trust a score or a severity trend that improved, or compare
the two scans with `jmo history diff`. Choose a window whose first scan is complete as well
as its last. Scan with the same tools and the same similarity threshold each time, in
`jmo.yml` and in `JMO_DEDUP_THRESHOLD`, and scan again when a scanner failed.

### A record of the scanners that was changed is believed when it still reads as one

`jmo scan` writes which scanners ran, and how each ended, to `.scan_metadata.json` in the
results directory, and the history database keeps those rows. JMo declines what it can see
to be damaged, there and in the findings.

A scan is stored without its record of the scanners, with a warning, when

- a value of that record cannot be read as what it is, a key is written twice in the file,
  or two different rows stand for one scanner and target (only the fields that JMo knows
  are compared: two rows that differ in another field alone are one row);
- `findings.json` holds no list of findings, or something else is among them (the list is
  `findings` in the object that JMo writes, and a file that is only the list is taken too);
- a finding could not be stored for its id: it has none, it is not text or only
  `cluster-`, or another finding of the scan has the same.

No comparison of stored scans then calls a finding resolved by that scan
([Trends Guide](TRENDS_GUIDE.md#findings-that-were-not-checked)). A finding that the first
scan left behind reads as new when the last one has it.

All of that is asked once `findings.json` has been read: a file that Python cannot read as
JSON, also because of a whole number longer than its digit limit (4,300 digits unless that
was changed), ends `jmo history store` with an error, and nothing is stored.

Two stored scans are not compared when the database holds, for one of them,

- a row on a finding or on a scanner whose scan id is stored as bytes and not as text;
- two rows for one scanner and target, a row that cannot be read, or one that breaks the
  table's own rules: a state that is none, or a reason that is missing or one too many;
- two findings with one id (`cluster-x` and `x` are one), or a finding whose own id is
  empty, not text or only `cluster-`, whatever its scanner's output names;
- a finding whose stored scanner output (`raw_finding`) is not text, or a table of findings
  without that column. An empty or an encrypted output is no such case;
- a finding whose stored scanner output is nested deeper than Python's JSON reader goes,
  whether or not the rest of it is JSON. Any other text that is not JSON counts as an empty
  output.

`jmo history diff`, `jmo trends compare` and `jmo diff --scan` then say so in one line and
exit with 1, and `jmo trends analyze` and `jmo history trends` have no trend. The same is so
for a row on a finding that SQLite cannot decode, but there the three commands print SQLite's
own message, which quotes the stored value and can have more than one line.

**Any other change that leaves the files or the database readable is believed**, also when
the record then says something else than the scan did. JMo does not ask whether the parts
of a row agree with each other or with the scanner. Two examples, each a change of one
reason:

- A scanner failed on a target in the first scan and had found something there. Its reason
  is changed to `not installed`. A scanner that was not installed found nothing, so the
  comparison no longer asks whether it checked that target again.
- hadolint was skipped in the second scan because it was not installed. Its reason is
  changed to `no shell scripts`, which only another scanner gives. The comparison takes it
  for a target that holds nothing to check.

Findings that nobody looked for again then read as resolved, and the trend as improving.
The same can happen with another scanner's name, or the same one in another case, with
another target or state, with another id of a finding, and with a row taken out or put in.
A row whose scan id was emptied or changed to one that no scan has is such a row taken out.
Nor does JMo check the table of the scans themselves, whose columns choose and order the
scans of a window: another time there can turn a rise into a fall.

All of this is about stored scans. `jmo diff` on two results directories reads the files
itself and is less strict. When it cannot read a scanner's row, that scanner's findings are
not checked there either. But of a key that is written twice in `.scan_metadata.json` it
takes the last value, and can then call a finding resolved that nobody looked for again.

**What to do about it.** Scan again instead of editing `.scan_metadata.json`,
`findings.json` or the database. Let only those write to them whom you trust with the
findings: someone who can change the record can change `findings.json` beside it.

### A repaired history database can lack the record of a scan's scanners

`jmo history repair` copies the scans, their findings, the schema versions, the record of
which scanners ran and the metadata of the scans into a new database. What it cannot copy of
that record and of the metadata is left out. A repair that succeeds reports those rows, and
the tables that it does not copy except SQLite's own, with the reason, under "Left out" or in
`left_out` with `--json`. The exit code does not change for it.

- **The record of a scan's scanners is carried over whole or not at all.** A scan has none
  after the repair when one of the checks that a comparison makes of a single scan declined
  it before (the entry above lists them), when its id was not stored as text, when its
  record cannot be carried over whole, or when the scan does not read back the same: the new
  database gives back its record or one of its findings in another form or not at all, or
  another of its findings now stands for an id that two of them claim. That counts also
  where it decides nothing. No comparison calls a finding resolved by such a scan. A part of
  the record is not kept, because a missing row can make a finding of its target read as
  resolved. When the table of the record cannot be read to its end, or cannot be copied, no
  scan has one.
- **Metadata is left out row by row**, or all of it when its table cannot be read to its end
  or cannot be copied. No comparison reads it.
- **Other tables are not carried over.** The report has their names where these can be read.
  Look for them in the backup that the repair names. `attestations` is such a table.

**Every repair makes a backup of its own and replaces none.** The first one is
`history.db.backup` beside `history.db`, the next `history.db.backup.2`, and so on. It is a
copy of the database's files as they were before the repair, so it can have a second file,
`history.db.backup-wal` or `history.db.backup-journal`, which belongs to it. Each backup is
as large as the database: delete it once you have checked the repaired history. A repair
that is killed while it copies can leave a cut backup file under a new name; the database is
untouched then.

To put a backup back, here `history.db.backup`:

1. Remove `history.db`, `history.db-wal`, `history.db-shm` and `history.db-journal`, each if
   it is there.
2. Copy `history.db.backup` to `history.db`.
3. Only when this backup has them, copy `history.db.backup-wal` to `history.db-wal` and
   `history.db.backup-journal` to `history.db-journal`.

A repair that fails after it deleted the old database prints these steps with the full
paths, and with `--json` only the paths of the backup's files, in `backup_files`. After
these steps, a new repair does not touch the backup, but it stops at the same error until
its cause is gone.

### A finding whose message text changes is reported as resolved plus new

`jmo diff` matches findings by their id, and that id is a hash of
`tool | ruleId | path | line | message`, with the message truncated at 120
characters, and of the target's type and the name of its results folder. Some tools
add a column, a commit or a package. So if a tool changes the wording of a finding —
commonly after upgrading the tool — the finding's identity changes with it, and the
diff reports one **resolved** and one **new** rather than one **modified**.

A repository's results folder is named after the repository's own folder. When
renaming that folder changes the name of the results folder, its findings get new
ids too, and the diff lists them as new when the first scan has no finding with
those ids. It lists the old ones as not checked when the second scan has no target
of the old name. Some renames change nothing here:
`.config` and `config` both give the results folder `config`.

The engine does track a `message` change type, but it can only fire when the
message is longer than 120 characters *and* the edit falls entirely beyond that
point, leaving the hashed prefix intact. Measured on two real corpora: 6 of 34
findings from a `bandit` scan and 106 of 263 from a mixed one have messages long
enough to qualify at all.

**What to do about it.** When a diff shows a suspiciously symmetric jump — N
resolved and about N new, with the same rules and files on both sides — check
whether a scanner was upgraded between the two scans before treating any of it
as real movement.

This is not fixed because `path` and `message` are inputs to the fingerprint by
design: changing what goes into it invalidates every baseline and every row
already in the history database. See [#861](https://github.com/jimmy058910/jmo-security-repo/issues/861),
which has to solve the same migration for path normalization.

### Clustering keeps a finding's diff identity, but only through its members

Cross-tool clustering rewrites a consensus finding's id to
`cluster-<fingerprint>`. `jmo diff` accounts for that: it matches on the
representative's fingerprint recovered from the prefix, and on every id listed
in `context.duplicates`. A finding that gains or loses a corroborating tool
between two scans is therefore reported as unchanged, not as fixed-and-reopened.

The limit is that this depends on the cluster recording its members. A finding
that both joins a cluster **and** changes its own fingerprint in the same
interval — a tool upgrade that reworded it, say — is still reported as resolved
plus new, for the reason in the section above.

---

## Scheduling

### Exported workflows carry the paths you created the schedule with

`jmo schedule export --backend github-actions` writes the schedule's stored
target paths into the workflow verbatim. A schedule created on Windows with
`--repos-dir C:\Projects` exports a workflow whose `--repos-dir 'C:\Projects'` means
nothing on a Linux runner.

**What to do:** edit the exported workflow's paths for the CI environment before
committing it, or create the schedule with the paths the runner will see.

### Survival across a reboot is not verified automatically

`jmo schedule install` writes a normal crontab entry — Linux and macOS only;
there is no Windows Scheduled Task backend, so on Windows use
`jmo schedule export` and run the schedule from CI instead. Install/uninstall is
tested under WSL, but no automated test reboots a machine, because that is too
disruptive to run on a dev box or a CI runner. Standard crontab entries do
persist across reboots, so the expected behaviour is that your schedule simply
resumes; it is unproven here rather than doubtful.

**What to do:** after your first install, confirm it by hand once —
`jmo schedule list` (or `crontab -l`) following a reboot. Worth re-checking on a
machine where something else manages cron, such as a container or a hardened
image that resets `/var/spool/cron`.

---

## Dashboard

### A large scan's dashboard must be served over HTTP, not opened from disk

Below 1,000 findings, `dashboard.html` embeds its data and opens fine by
double-clicking. Above that, JMo writes the findings to `dashboard-data.json`
beside it — otherwise the HTML would be tens of megabytes — and the page loads
them with `fetch()`.

**Browsers refuse `fetch()` against a `file://` URL.** Chromium reports
`Fetch API cannot load file:///.../dashboard-data.json. URL scheme "file" is
not supported.` So double-clicking the file shows *Loading Failed* and zero
rows, for exactly the large scans where the dashboard is most useful. This is
browser security policy, not a JMo setting: nothing the page can do from
`file://` will make that request succeed.

**What to do:** serve the directory over HTTP.

```bash
cd results/summaries
python3 -m http.server 8000
# then open http://localhost:8000/dashboard.html
```

The dashboard says this itself when it detects it was opened from disk. Until
v1.1.0 it printed *"Make sure dashboard-data.json is in the same directory as
this HTML file"* — advice that was both useless and false, since the file was
already there ([#1129](https://github.com/jimmy058910/jmo-security-repo/issues/1129)).

### `raw` in `findings.json` and `findings.yaml` can hold the scanning machine's paths

`raw` in `findings.json` and `findings.yaml` is each tool's verbatim output and
can hold the scanning machine's paths; the dashboard redacts them. osv-scanner,
for one, names the directory it scanned, which is under the home directory of
whoever ran the scan. JMo keeps `raw` as written in those two files, so the
tool's own words are still there to compare. The directory that was scanned is
removed from every other field of a finding, so `findings.sarif`, `findings.csv`
and the rest carry none, and from the whole of `dashboard.html` and
`dashboard-data.json`, `raw` too
([#1007](https://github.com/jimmy058910/jmo-security-repo/issues/1007)).

The HTML and JSON outputs of `jmo diff` embed whole findings, `raw` included
(read from `findings.json` or from the history database), so they can carry the
scanned directory too.

A scanner can report a file outside the scanned repository, for example through
flags of your own. The path and the message of such a finding can hold a folder
of the scanning machine, in the dashboard and the SARIF file too, and its id can
depend on that folder. JMo can also take a target's folder off the start of
another folder's name: reported for `/x/app`, `/x/app copy/lib/run.sh` becomes
`. copy/lib/run.sh` ([more on such paths](#two-files-can-get-one-path)).

**What to do:** read `findings.json`, `findings.yaml` and the output of
`jmo diff` as the scan's own output, and do not publish them from a personal
machine without looking at `raw`. The dashboard and the SARIF file are the ones
made for sharing.

---

## Defects shipping in v1.1.1

Everything above is behaviour we intend to keep documenting. **This section is
different.** These are open defects a user can hit in v1.1.1, listed because the
symptom is hard to interpret without knowing the cause. Each links to the issue
that will close it.

The v1.1.0 pre-release fix program
([the plan](superpowers/plans/2026-08-22-v1.1.0-pre-release-fix-program.md))
fixed every issue scheduled before the tag rather than shipping with
dispositions; the 42 issues this section listed at v1.0.8 are all closed. What
remains is scheduled in the v2.0.0 program, or after its tag. Regenerate it
rather than trust it:

```bash
gh issue list --repo jimmy058910/jmo-security-repo --state open --label user-reachable
```

---

## Defects shipping in v2.0.0

Like the section above, this one lists open defects that you can hit and that are hard
to make sense of without knowing the cause. Their fixes are planned for after v2.0.0, so
they will be in it unless one is fixed sooner. Each entry links to the issue that will
close it. Each was checked on 2026-12-01 on Linux, with the
code that v2.0.0 was being built from at the time.

One more defect of this kind is above: a folder under `vendor/`, `node_modules/`,
`venv/` or `.venv/` inside a git repository gives opengrep 0 files to read
([opengrep also skips tests, build output and vendored code](#opengrep-also-skips-tests-build-output-and-vendored-code)).
[#1729](https://github.com/jimmy058910/jmo-security-repo/issues/1729) tracks it.

### Trivy stops after five minutes, whatever JMo's timeout is

Trivy has a time limit of its own, 5 minutes by default, and JMo does not change it. The
`timeout` settings in `jmo.yml`, `per_tool.trivy.timeout` included, only set how long
JMo waits for Trivy. They do not give Trivy more time. So a Trivy run that needs more
than 5 minutes fails. Its row reads `failed:no output`, not `timed out`, and its
findings are missing from the scan.

With `per_tool.trivy.timeout: 900`, JMo's command for Trivy had no `--timeout` in it, so
Trivy's default applied. `trivy fs --help` gives that default as `5m0s` (Trivy 0.74.0). To
see the failure without a long scan, Trivy's limit was set to 1 ms through
`per_tool.trivy.flags`. The row then read `failed:no output`, and Trivy's error said
`context deadline exceeded`. The same scan without that flag ran. The issue measured the
5-minute limit itself, at 300.1 seconds.

**What to do:** give Trivy more time than JMo, so that JMo's limit comes first and the
row says `timed out`:

```yaml
per_tool:
  trivy:
    timeout: 900          # JMo's limit, in seconds
    flags:
      - --no-progress     # keep any flags you already have
      - --timeout
      - 16m               # Trivy's own limit, longer than JMo's
```

With these settings, Trivy got the new limit and JMo logged no warning about it. To
check which limit comes first without a long scan, JMo's was set to 1 and to 2 seconds,
with Trivy's at 16 minutes. The row read `failed:timed out` each time. Only repository
scans were checked. Tracked in
[#1727](https://github.com/jimmy058910/jmo-security-repo/issues/1727).

### In Docker mode, the wizard shows defaults that the scan does not use

`jmo wizard` shows the thread and timeout defaults from the `jmo.yml` in the folder where
you start it. In Docker mode, it does not pass that file to the container. If you keep the
defaults, it does not pass their values either. The container reads `jmo.yml` from
`/scan` instead:

- **A repository, or a folder of repositories:** the wizard mounts your folder at `/scan`.
  So the container reads the `jmo.yml` at the top of that folder. If there is none, JMo's
  built-in defaults apply, with no `per_tool` settings.
- **Any other target, a TSV file of repositories included:** the container reads the
  `jmo.yml` in the image.

So unless the file beside the wizard is also the one at `/scan`, the scan uses none of
its settings, `per_tool` included.

Beside a `jmo.yml` with `threads: 3` and `timeout: 123`, the code behind the wizard's
defaults gives 3 and 123. The Docker command it wrote for a repository had no
`--threads`, `--timeout` or `--config` in it. With 3 and 123 set in the wizard's
configuration, the command had `--threads 3 --timeout 123`. The code of the wizard's
prompts stores a number you type there, even when it is the default. No container was
run, and the prompts were not used in a terminal. What the container reads comes from
the command and the `Dockerfile`.

**What to do:** answer yes to "Customize advanced settings?" and type the thread and
timeout values. They are then added to the command. The wizard changes a thread count
above twice your number of CPU cores, or a timeout under 60 seconds, to that limit. For
any other setting, put a `jmo.yml` at the top of the repository, or the folder of
repositories, that you scan. Or run the wizard without Docker. Tracked in
[#1738](https://github.com/jimmy058910/jmo-security-repo/issues/1738).

### The wizard does not offer your own policies

The wizard's policy step lists only the five built-in policies. A policy of your own in
`~/.jmo/policies` is not in that list, although `jmo policy list` shows it. There is one
exception. If your policy has the same name as a built-in one and you choose that name,
the wizard uses yours.

With two policies in `~/.jmo/policies`, the wizard's list had neither of them, and `jmo
policy list` showed both. A `zero-secrets` policy there that always fails made the
wizard's `zero-secrets` fail. Without it, the built-in one passed.

**What to do:** after the scan, run your policy on its results:

```bash
jmo report results --policy my-policy
```

Tracked in [#1740](https://github.com/jimmy058910/jmo-security-repo/issues/1740).

### When OPA cannot evaluate a policy, JMo does not say why

If OPA cannot evaluate a policy, for example because the policy has a syntax error, JMo's
message stops at `Policy evaluation error:` and gives no reason.

This was measured with OPA 1.23.0 and a policy with a syntax error. When the policy was
enforced, `jmo report` exited 2, so it did not pass. `jmo policy test` gave the same
message and exited 1, which is also its exit code for a policy that failed.

It has been decided that `jmo policy test` will exit 2 in this case, because no verdict was
reached. That change is planned for after v2.0.0.

**What to do:** run `jmo policy validate NAME`. For the policy with the syntax error, it
showed OPA's own message, with the file and the line. Tracked in
[#1780](https://github.com/jimmy058910/jmo-security-repo/issues/1780).

### A PCI DSS requirement can be shown with another requirement's wording

JMo tags findings with framework references as a guide, and they are not a compliance
assessment. One of them is wrong. Every hard-coded secret finding (CWE-798) is tagged with
PCI DSS requirement 8.2.1, described as "User identity is verified before modifying
authentication credentials". According to the issue, those are the words of requirement
8.3.3 in PCI DSS 4.0, and 8.2.1 is about unique user IDs. The issue checked secondary
sources, not the standard itself. JMo also names the standard as PCI DSS 4.0. The PCI
Security Standards Council's current version is v4.0.1, from June 2024, and it retired v4.0
on 31 December 2024.

A Gitleaks finding for a GitHub token was tagged with 8.3.2 and 8.2.1, and 8.2.1 had the
description above, in `findings.json` and in `PCI_DSS_COMPLIANCE.md`. No one has checked the wording against the
PCI Security Standards Council's own document.

**What to do:** treat JMo's framework tags as a pointer. Before you rely on a requirement,
check its number and its words in the standard. Tracked in
[#1572](https://github.com/jimmy058910/jmo-security-repo/issues/1572).

### A scanner that is not installed is recorded as failed, even with nothing to read

When a scanner is not installed, a scan records it as `failed:not installed`, and says that its
findings are missing. It does that even if the target has nothing for that scanner to read.
[What a scan records](TOOLS.md#what-a-scan-records) says that such a tool is skipped. So a
scan of a project with no lockfile says that OSV-Scanner's findings are missing, though there
was nothing for it to find.

A default scan of a project with one JavaScript file and a `package.json` ran with no scanner
installed, as a scan under `--no-install` still does. Every missing scanner was
`failed:not installed`, including Hadolint, ShellCheck, zizmor and Checkov, which had nothing
to read there.

**What to do:** read `failed:not installed` as "not installed", and check whether the target
has anything that the scanner reads ([when each tool runs](TOOLS.md#when-each-tool-runs)). To
leave a scanner out, pass `--skip-tools NAME`, and it has no row at all.
`--allow-missing-tools` records every missing scanner as `skipped:not installed` instead.
Tracked in [#1809](https://github.com/jimmy058910/jmo-security-repo/issues/1809).

### Ctrl-C at the resume or email question does not stop a scan

`jmo scan` can ask two questions before it scans: whether to resume a scan that was stopped,
and, the first time it runs, for an email address. Ctrl-C at either question does not stop
the command, and the scan runs. At the resume question, the new scan also replaces the saved
one, so everything is scanned again. Once the scan has started, Ctrl-C works as expected: the scan
stops, exits 130 and keeps its checkpoint.

The issue measured this on a real terminal on 2026-11-28. Ctrl-C at either question gave
exit 0. On 2026-12-01, the code still handled Ctrl-C at both questions as it handles no
input. Whether `jmo ci` does the same was not checked.

**What to do:** to stop before the scan, answer the question, then press Ctrl-C once the scan
has started. To avoid the resume question, pass `--resume` to continue the saved scan, or
`--no-resume` to start again. Tracked in
[#1759](https://github.com/jimmy058910/jmo-security-repo/issues/1759).

---

## Reporting something not listed here

Open an issue with the `bug` label. If it is a limitation rather than a defect —
something that works as designed but surprised you — say so, and it may end up on
this page.
