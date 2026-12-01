# The acceptance gate

One command builds JMo's wheel from one commit, installs it the way
[README.md](../README.md) says to, runs user journeys against the installed
`jmo`, and writes a scorecard with one row per promise.

Nothing here imports the repository. The pytest shards never collect this
folder: `--ignore=acceptance` in `pyproject.toml` keeps it out of them.

## Run it

From an export, with no checkout around it:

```bash
git -C <clone> archive <journeys commit> acceptance | tar -x -C <run folder>/journeys
cd <run folder>/journeys/acceptance
./gate --repo <clone> --commit <candidate commit> --out <run folder>/out \
  [--rows J04,J07] [--runner linux]
```

From a checkout, as CI would: `acceptance/gate --repo . --commit HEAD --out <folder>`.

| Option | Meaning |
|---|---|
| `--repo`, `--commit` | The code to judge. `--repo` may be bare. The build gets the commit's own files, without its `acceptance/`. The working tree is never read. |
| `--out` | Receives `scorecard.json` and `evidence/`, with one folder per row. The gate owns these two names, and removes what an earlier run left there before it does anything else. |
| `--rows` | Run only these rows. The others are `not_run`. An unknown row, or a choice that leaves nothing to run, is exit 2. A dotted id is a row of its own, so `J12` does not run `J12.1772`. |
| `--runner` | Says what kind of runner this host is: `linux`, `docker` or `windows`, or several with commas. The gate then also runs the rows that need that kind (see below). An unknown kind is exit 2. |

| Exit code | Meaning |
|---|---|
| 0 | The gate ran, and every row that ran passed |
| 1 | The gate ran, and at least one row is `fail` or `blocked` |
| 2 | The gate could not run, and left no scorecard. Trust no scorecard after exit 2 |

Exit 0 and 1 are only given for a scorecard that the gate has read back and
checked. Every other ending is exit 2, including a Python crash, an error from
uv, a skipped journey, a missing part of this folder, and an answer-key file that
changes during the run.

### Rows that need a runner

Three rows need a host that most are not. `where` in [rows.toml](rows.toml) says
which. A host never counts as one unless `--runner` says so. Without it, these
rows are `not_run`, and `--rows J03` alone is exit 2, because nothing would run.

| Row | Kind | What it needs |
|---|---|---|
| J03 | `linux` | Linux. It installs every tool: about 1.5 GB and a minute |
| J13 | `docker` | A Docker that answers. It builds the image, which takes many minutes and several GB, and runs it |
| J14 | `windows` | Windows, with the `sh` of Git for Windows |

`--runner` adds rows and takes none away. To run only one of them, give both:
`--rows J03 --runner linux`. With the wrong kind of host, the row is `blocked`.

### How the commit is read

The gate does not use `git archive` to read the candidate. A replace ref, or a line
in `.git/info/attributes`, can change what it exports and leave the commit's id
alone. `acceptance/jmo_gate/repository.py` reads the tree with `ls-tree` and the
files with `cat-file --batch`, which apply no attributes and no filters. Those
calls also ignore replace refs, and the user's and the system's git settings. A
commit whose files cannot be written out safely, such as one with a link that
leads out of it, makes J01 `fail`. Git still reads the repository's own config
file and trusts its object store.

To read a scorecard as a Markdown table:

```bash
python3 render_scorecard.py <out>/scorecard.json > scorecard.md
```

## What the host needs

- **Linux x86_64**, where it was measured. It needs a POSIX `sh`. `/proc` is what
  lets a time limit stop everything a command started.
- **Windows is only for J14**, and only a GitHub runner can show that it works:
  no part of this was run on Windows when it was written. It uses the same `./gate`,
  started by the `sh` of Git for Windows. There, a time limit uses `taskkill`, and
  the `PATH` is Windows' own folders and git's.
- **A `--repo` that belongs to the user running the gate.** The gate ignores the
  user's git settings, including `safe.directory`, so git refuses any other.
- **`git`** and **`uv`** on `PATH`. The local rows gave the same results with uv
  0.13.1, which CI pins, and with 0.13.8. uv provides Python 3.12 and downloads it
  if there is none. The Markdown script needs any Python 3.
- **Network.** Every run that includes J02, J06, J09, J11 or a J12 row downloads
  the six tools from GitHub, because installing them is what J02 tests. Other
  downloads come from a cache when they are there: Python 3.12, the gate's
  packages, setuptools, JMo's dependencies, PyYAML 6.0.3 and 6.0.4, and the
  answer keys.
- **The scanners and the OPA that a host has do not matter.** `jmo` cannot see
  them. If it could, it would use a scanner it finds and install none of its own.
  Measured: with ShellCheck 0.9.0 on the `PATH`, `jmo tools install shellcheck`
  installs nothing. GitHub's Ubuntu image has that version in `/usr/bin`. On Linux,
  `jmo` gets a folder of links to everything in `/usr/bin` and `/bin`, except the
  tools it installs.
- **A user other than root**, for J12.1774. Root can read a file or a folder with
  mode 000, so the row is `blocked`, unless another of its cases has already
  failed.
- **About 1 GB of free disk** for the working folder. It is a temporary folder in
  `--out`, and is removed at the end. A run ended with SIGKILL leaves its
  `gate-work-*` folder behind. If `--out` is inside a checkout, the working folder
  goes in `$TMPDIR` (or the system's default), so the journeys still run outside
  every checkout. If that is in a checkout too, the gate stops with exit 2.

The gate writes to three places: `--out` (or `$TMPDIR`, as above), uv's own cache
and Python folders, and the answer keys' cache. That cache is
`$JMO_ANSWER_KEYS_DIR`, or `~/.cache/jmo-answer-keys`. It has the layout
`scripts/dev/fetch_answer_keys.py` uses, so one download serves both. `jmo` always
runs with a scratch home, so the real `~/.jmo` is never read or written.

A full run of the local rows took about 56 s on the host it was written on, with
warm caches.

## The scorecard

`scorecard.json` always lists all the rows of [rows.toml](rows.toml), in that
order. Where the contract leaves a value open:

- **`status`**: `fail` means JMo differs from what is expected. `blocked` means
  the row could not be tried: there is no wheel, the scanner or OPA is missing,
  the answer key is incomplete or is for another version of the scanner, J07 has
  no threshold above its findings, J10's finding schema is not the one the gate
  pins, the wheel does not install with one of J12.1799's PyYAML versions, Docker
  is missing or does not answer, or the host is not the kind that the row needs. A
  row that had already found a
  difference is `fail`. `not_run` means it was not executed, and `reason` says
  why. Only `pass` is green.
- **`command` and `exit_code`** are for the command the first problem is about. In
  a row that passed, they are for the last command it ran. If no command ran, they
  are `[]` and `null`. `jmo` runs by name in the row's folder, so this is the
  command a user would type. The evidence has every command.
- **`candidate.wheel_sha256`** is `""` when no wheel was built. The build uses the
  commit's time, so the same commit gives the same hash with the same build tools.
- **`signature`** is `<row>:<status>:<problem keys>:<hash>`, and is empty unless
  the row is red. The hash covers structured details, such as the expected and
  actual exit code or the missing findings. It never covers the text in `reason`.
  For a failed build that is the exit code and the one line that says what went
  wrong, and not the warnings around it. That line, and the exception of a crash,
  first lose their times, folders, line numbers, addresses and amounts. The
  evidence has the full output.
- **`journeys.commit`** comes from [journeys-commit.txt](journeys-commit.txt).
  [.gitattributes](.gitattributes) marks that file `export-subst`, so
  `git archive <commit>` writes the commit into it. In a checkout the gate asks
  git, and adds `-dirty` when this folder has changes that are not committed. If
  neither works, it stops with exit 2.
- **`issues`** is the row's fixed list from rows.toml. A row can be red for a
  reason that none of those issues describe. J12 has no issue: each open policy
  issue is a row of its own, such as J12.1772, so fixing one closes no other.

`evidence/<row>/problems.json` lists each problem's key, text and details. Each
command's arguments, output and exit code are beside it.

## Expected results

They come from JMo's documents or from upstream, and never from JMo's output.

- [answer_keys.json](answer_keys.json) pins Vibeproof's two projects and zizmor's
  snapshots, by commit and by each file's sha256. Each file is hashed as it is
  used, and journeys work on copies. The pins are the gate's own, so the code under
  test cannot choose its key. They repeat the pins in
  `scripts/dev/fetch_answer_keys.py`. When zizmor's pin in `versions.yaml` moves,
  update the key in both places, and the two counts in
  `journeys/test_j06_zizmor.py`. Until then J06 is `blocked`, and says so.
- [exceptions.toml](exceptions.toml) records where JMo is known to differ from a
  key, with the reason. J05 allows exactly those findings. J07's clean project
  leaves those files out.
- **Two rows read what they expect from the candidate commit.** J01 takes the
  version from its `pyproject.toml`, and J02 takes the pins from its
  `versions.yaml`. A commit that changes either also changes what its row expects,
  so review such a change by hand. Both are read before the build starts. Every
  other row's expected results are in this folder, or in files it pins.
- **J10's schema of a finding is pinned by its sha256.** The gate uses the
  candidate's `docs/schemas/common_finding.v1.json` only if it has the hash in
  `jmo_gate/inputs.py`. Otherwise J10 is `blocked` before anything else is
  judged. When the schema changes, review the change and then update the hash.
- [schemas/sarif-2.1.0.json](schemas/sarif-2.1.0.json) is the SARIF 2.1.0 schema
  as OASIS published it. The gate checks its sha256 before it uses it.
- **The J12 rows with a dotted id take what they expect from their issue.**
- **J12.1772, J12.1773 and J12.1803 depend on a decision that is not made yet.**
  Their issues leave open whether JMo exits 2 or only warns, and suggest 2. Each
  of these rows has one setting in `rows.toml`, `on_mistake`. Change it from
  `"refuse"` to `"warn"` if that is the decision. Nothing else needs to change.
  The setting chooses the exit code that the problems ending in `-exit` expect:
  2, or for `"warn"` the code the issue measured. The ones that end in `-unnamed`
  or `-silent` hold either way. No other row depends on the decision.
- **A mistake must be named in a warning or an error**, and in one that the row's
  control does not print too. The level alone is not enough. A policy that fails
  when enforced says `fail_on_violation=True` in an error, so a misplaced key that
  JMo silently obeys would look as if it had been named.
- **J12's verified secret is a record in TruffleHog's format.** The gate does not
  run TruffleHog, which verifies a secret by using it. The record holds none.

`rows.toml`, `exceptions.toml`, `answer_keys.json` and the SARIF schema are read
once, before anything of the candidate is built or run. `jmo_gate/inputs.py` says
why.

## Add a journey

1. Set the row's `where` in `rows.toml`: `"local"`, or the kind of runner it
   needs. Each row has exactly one journey, marked `@pytest.mark.row("J09")`. A
   row without one is exit 2, on every host. If the row needs a runner, add it to
   the jobs in `.github/workflows/acceptance.yml`. A self-test fails until you do.
   Call `run.need_platform` in its journey.
2. Report a difference with `row.problem(key, text, detail=...)` and carry on, or
   with `row.stop(...)` when nothing after it can be judged. Use `row.expect_exit`
   for exit codes: a traceback is a problem even when the code is the expected
   one. Use `row.reading` around any output JMo wrote. `detail` must be the same on
   every run, so keep times and folders out of it. One exit code can have several
   causes, so add a control that differs only in the cause, as J07 and J08 do.
   Give each control a key of its own. Calibration needs one for a row that is
   red because of an open issue.
3. Raise `Blocked` when something the row needs is missing. `run.need_tool` does
   that for a tool. Take the gate's own inputs from
   `run.inputs` and answer-key files from `Key.read`. Do not open either yourself:
   candidate code may have changed the file by then. Never write to
   `run.tools.home`, which all rows share: `run.home_with` makes a row its own.
4. Do not use `assert`, `pytest.skip` or `xfail`. They are faults in the gate, and
   give exit 2.
5. Add a broken version for the row in `calibration/`.

A command gets none of the variables that change what JMo does. Pass one that a
journey is about as the `jmo` fixture's `setting`, and the scorecard shows it.

`row.run` stops everything a command started when its time is up.
`row.run_script` uses pytest-console-scripts, which stops only the one process.
Use it only for commands that start no scanner.

## Calibration

```bash
./gate-calibrate --repo <clone> --commit <commit> --out <folder> [--runner linux]
```

`calibration/` holds 83 deliberately broken versions, with at least one for each
row. Each names the text to change in JMo's source, the row that must go
red, and the problem that row must report. The command commits each one to a
scratch repository and runs the real `./gate` on it. Some source files have CRLF
line endings, so in those use a text that fits on one line. Keep
`secret` out of a file's name: `.gitignore` drops such a file, and then the
exported gate does not have it.

It also judges the unbroken commit. A broken version is caught only when its row
is `fail` with the named problem, and the unbroken commit did not have that
problem. So a row that was already red, or is red for another reason, proves
nothing. A version with `status = "blocked"` takes away something its row needs,
and its row must be `blocked` instead.

**A row that is red because of an open issue is checked in two ways.**

- **Through its controls**, which are not red yet.
- **With a partial fix.** It fixes the cases a simpler fix would cover, and not
  the rest. Its `leaves` lists every problem the row must still have. The
  unbroken commit must have those problems and others. The version is caught only
  if the row is left with exactly those. So it also shows that the cases it fixes
  can pass. When the issue is fixed, remove the version, or calibration will say
  it was not caught.

Nothing here shows that the whole row can go green, so try a full fix.

**The versions for rows that need a runner are judged only with `--runner`**, as in
the gate: 5 for J03, 4 for J13 and 2 for J14. The others are listed as not judged,
and never as caught. Their changes are still checked against the source. J03's
were caught on Linux. No Docker host has judged J13's. No Windows host has judged
J14's, but they were caught when J14's steps ran on Linux, with its check for
Windows taken out.

It writes `calibration.json` and `calibration.md`, and keeps each gate run's
output. Exit 0: all were caught. 1: at least one was not. 2: it could not be
decided. A change whose text is not in the source exactly once is exit 2, so
update its file when the source moves. It takes about 10 s for each version.

## In CI

`.github/workflows/acceptance.yml` runs the gate on GitHub's runners, and
[ci_check.py](ci_check.py) decides whether a job fails. Its first lines have the
rules in full. There are two, and their checks have different names:

| | Checks | A job fails if |
|---|---|---|
| A pull request, unless it is into `main` | `acceptance-pr`, `-j03`, `-j13`, `-j14` | a row that passes where the branch left its base does not pass on its last commit |
| A push to `dev` or `main`, a pull request into `main`, or a manual run | `acceptance-release`, `-j03`, `-j13`, `-j14` | any row is `fail` or `blocked` |

Both also fail if the gate could not run. Both use the journeys of the commit they
judge. The checks without a suffix run every local row, because a regression must
be judged on all of them (see Limits). `acceptance-selftest` runs the tests below.

Each job puts its result in the job summary. It also uploads an artifact with
`summary.md`, and each commit's scorecard, Markdown, evidence and gate output. On
a pull request, a branch from before this folder existed cannot be judged, and its
jobs fail with exit 2. Merge its base branch into it.

The header of the workflow says why it must not skip a job, share a name between
the two rules, or be part of `ci.yml`. `selftest/test_workflow.py` checks the first
two.

To try a job's command, commit your change, and run this in a checkout. `<folder>`
must be new, and outside every checkout:

```bash
uv run --isolated --no-project --no-config --python 3.12 \
  python acceptance/ci_check.py pr --base origin/dev --out <folder>
```

## Test the gate itself

Run this from the repository root. `<folder>` must be outside every checkout, and
on a disk with room. pytest deletes and recreates it.

```bash
PYTHONDONTWRITEBYTECODE=1 uv run --isolated --no-project --no-config --python 3.12 \
  --with-requirements acceptance/requirements.txt \
  -- python -m pytest -c acceptance/pytest.ini --basetemp <folder> acceptance/selftest
```

## Limits

- **Judge a regression on a full run, never on a `--rows` subset.** J05 passes when
  nothing is found, so a scanner that reads no files passes it. So does the clean
  run in J07, but J07's vulnerable run then fails the row. J04 fails too. Both catch
  this only when they run.
- **JMo's dependencies are not locked.** They are the newest PyPI has that the
  wheel allows, as for a user. A new release can change a result for the same
  commit.
- **A network failure can look like JMo's.** During the build, the install or the
  scanner downloads it makes J01 or J02 `fail`. If it leaves no wheel, the other
  rows are `blocked`. The gate does not retry these steps. The evidence has the
  error.
- **`jmo` can see the programs in `/usr/bin` and `/bin`**, except the tools it
  installs, and nothing else on the caller's `PATH`. J02 and J03 read only what is
  in the scratch `~/.jmo`. A host program of another name can still change a result,
  such as the Java that ZAP needs.
- **J03 does not start ZAP**, because ZAP needs Java and `docs/TOOLS.md` says JMo
  does not install that. ZAP's version comes from the name of its jar. For YARA-X's
  rules, it only checks that some are there.
- **J13 and J14 scan one small project**, where 11 of the 14 scanners have
  something to read. ZAP and Nuclei only scan URLs. OSV-Scanner only reads
  lockfiles, and `docs/DOCKER_README.md` says the image has no databases for it.
  The findings are not judged.
- **J13 changes three things in README.md's command**: the image is the one just
  built, the container has a name, and anyone can write to the folder. The image's
  user is not the runner's. It removes the image and its containers, but leaves
  Docker's build cache.
- **J14 is not a new Windows account, and it has no console.** Its profile is a new
  folder, so a program that asks Windows for the profile, and not the environment,
  gets the runner's. Nobody can answer a prompt, so JMo does not offer to install
  the scanners, as it would in a terminal. What counts as a finished scan is this
  gate's reading: neither the spec nor README.md says. `scanners-missing` and
  `scan-exit` are separate, so either can be dropped.
- **J14's wheel is built on the Windows host**, and not the one that a release
  would build on Linux.
- **J04 grades what must be found, not what else is.** Other findings on the
  vulnerable project stay in the evidence. J05 is the row for false alarms.
- **The gate is not safe against hostile code.** The candidate's code runs as the
  caller, in its build and as `jmo`, and a scratch home is not a sandbox. It can
  write to anything the caller can. That includes this folder, `--out` and its
  scorecard, and the uv cache that holds the gate's own pytest. Reading the inputs
  early and hashing key files as they are used stops accidents and simple tampering,
  not an attack. Run only code you would run yourself.
- **J07 cannot see every error.** It finds one that comes with having findings, and
  any that prints a traceback. An error only when the gate would fail, which JMo
  catches and turns into exit 1, still passes.
- **J09 judges the exit code only where no tool could run.** Where JMo's built-in
  checks have something to read, the documents let a scan exit 0 with every other
  tool missing. There, J09 judges only that the missing tool is recorded and named.
- **J10 checks the dashboard only for being there and not empty.** It does not open
  it in a browser, or compare it with the findings. It compares the SARIF with
  `findings.json` by rule, file and line only.
- **J12.1774 tries `--config FILE` and `--config=FILE`.** It does not try a
  shortened option such as `--conf`, which JMo accepts today. The documents do not
  offer it.
- **J12.1773 does not judge `fail_on_violation: true` in jmo.yml with no policy to
  evaluate.** The issue leaves that open and suggests no answer.
- **J12.1778 looks for a word for the value's type** (such as `string` or `str`) on
  a line that also names the policy. A message that says it in other words fails.
- **J12.1779 tries two unrelated `OPA_*` variables on each command**, not all of
  them. On `policy test`, a failing policy and a failed evaluation both exit 1, so
  the second variable is tried there with a policy that passes.
- **J12.1779 does not judge `jmo policy show`.** No `OPA_*` variable that was tried
  changed what it prints. OPA needs the folders it is given as absolute paths, so
  this row's `command` and `reason` name folders that are gone after the run. The
  evidence has the files that were in them. The signature has no path in it.
- **J12.1799 runs with the PyYAML that was installed, and with 6.0.3 and 6.0.4**,
  where the issue was measured. The issue asks for every version JMo allows.
- **J11 does not check the words of the error.** `docs/POLICY_AS_CODE.md` says it
  is "OPA binary not found", and JMo says "OPA not installed". J11 checks only that
  a warning or an error names OPA.
- **J09 requires no log level.** The documents give none for a missing tool. They
  do say that a partial target's line names what failed, so there J09 wants the
  tool and the target in one line.
- **Every J12 row is `blocked` without OPA.** J12.1803 is too, though it does not
  use OPA.
- **Some checks have no broken version:** that J09's output names the missing tool
  when no tool ran, J12.1773's and J12.1803's `-exit`, `-unnamed` and `-silent`
  checks, and the same checks in the other issue rows where no partial fix leaves
  them. Those already fail because of an open issue. J12.1779's `report`, `ci` and
  `test` controls share one version.
