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

Six rows need a host that most are not. `where` in [rows.toml](rows.toml) says
which. A host never counts as one unless `--runner` says so. Without it, these
rows are `not_run`, and `--rows J03` alone is exit 2, because nothing would run.

| Row | Kind | What it needs |
|---|---|---|
| J03, J03.1696 | `linux` | Linux. They share one install of every tool: about 2 GB and a minute |
| J15.1697 | `linux` | Linux. The wizard must install every tool, in two more homes: about 2 GB and a minute or two |
| J13, J13.1341 | `docker` | A Docker that answers. Each builds the image, which takes many minutes and several GB, and runs it. The second build takes its layers from Docker's cache |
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
- **Network.** A run with a row that needs one of J02's six tools downloads all
  six from GitHub, because installing them is what J02 tests. J18 downloads
  Gitleaks and TruffleHog. J17 downloads Trivy, its database, the images in its
  cluster, and the node image if Docker does not have it. Other downloads come from a cache when they are there: Python
  3.12, the gate's packages, setuptools, JMo's dependencies, PyYAML 6.0.3 and
  6.0.4, `cryptography` 50.0.2, and the answer keys.
- **The scanners and the OPA that a host has do not matter.** `jmo` cannot see
  them. If it could, it would use a scanner it finds and install none of its own.
  Measured: with ShellCheck 0.9.0 on the `PATH`, `jmo tools install shellcheck`
  installs nothing. GitHub's Ubuntu image has that version in `/usr/bin`. On Linux,
  `jmo` gets a folder of links to everything in `/usr/bin` and `/bin`, except the
  tools it installs, `crontab` and `docker`. So no row can change the user's
  crontab, or start a container through `jmo`. J12.1776 gives it a stand-in for
  each.
- **Docker, `kind` and `kubectl`, on the `PATH`, for J17.** Without one of them,
  the row is `blocked`. J17 expects kind 0.33.0 and kubectl 1.37.2, which GitHub's
  Ubuntu 24.04 image has, so install those versions on any other host. `jmo_gate/cluster.py` pins the node image by
  its digest. It takes about two minutes. See "The cluster" below.
- **A user other than root**, for J12.1774. Root can read a file or a folder with
  mode 000, so the row is `blocked`, unless another of its cases has already
  failed.
- **About 3 GB of free disk** for the working folder, most of it for Trivy's
  database. Docker needs more for J17's node image. The working folder is in
  `--out`, and it is removed at the end. A run ended with SIGKILL leaves its
  `gate-work-*` folder behind. If `--out` is inside a checkout, the working folder
  goes in `$TMPDIR` (or the system's default), so the journeys still run outside
  every checkout. If that is in a checkout too, the gate stops with exit 2.

### The cluster

J17 makes one throwaway Kubernetes cluster, and always removes it. It has its own
name, its own Docker network and its own kubeconfig, in the row's home. So no other
cluster on the host is touched, nor `~/.kube`.

A `finally` is not enough for that. The containers are Docker's, and a caller that
stops a late gate kills the whole group. So before the cluster is made, the gate
starts `jmo_gate/janitor.py`, which leaves both the gate's process group and its
tree. It waits for the gate to close a pipe, which also happens when the gate is
killed. Then it removes the cluster's containers with their volumes, the network,
and the node image if this run downloaded it and no container uses it. So when two
runs overlap, the image can stay. It asks nothing but Docker, because the working
folder may be gone by then. If something is left, J17 is `blocked`, and
says what. This is the only clean-up, so each run tests it. It was also tested with
real clusters: SIGTERM and then SIGKILL to the group, while the cluster was made and
during a scan, and SIGKILL alone. Each time, everything was gone about four seconds
later. It cannot help if the janitor itself is killed, or Docker stops.

For that case, J17 first runs `janitor.py --sweep`. It removes every cluster of
the gate whose newest container or network is more than six hours old, found by
kind's label `io.x-k8s.kind.cluster` and by the network's name. The longest
acceptance job may take 180 minutes, so no running gate owns such a cluster.
`swept.json` in J17's evidence says what was found and removed.

The gate writes to four places: `--out` (or `$TMPDIR`, as above), uv's own cache
and Python folders, the answer keys' cache, and Docker, for J13, J13.1341 and J17.
The answer keys' cache is
`$JMO_ANSWER_KEYS_DIR`, or `~/.cache/jmo-answer-keys`. It has the layout
`scripts/dev/fetch_answer_keys.py` uses, so one download serves both. `jmo` always
runs with a scratch home, so the real `~/.jmo` is never read or written.

A full run of the local rows took about five minutes on the host it was written on,
with warm caches. J17 took about two of them. Two rows wait for JMo's own time
limits: J11.1792 for about 80 s, and J12.1791 for about 35 s.

## The scorecard

`scorecard.json` always lists all the rows of [rows.toml](rows.toml), in that
order. Where the contract leaves a value open:

- **`status`**: `fail` means JMo differs from what is expected. `blocked` means
  the row could not be tried: there is no wheel, the scanner or OPA is missing,
  the answer key is incomplete or is for another version of the scanner, J07 has
  no threshold above its findings, J10's finding schema is not the one the gate
  pins, the wheel does not install with one of J12.1799's PyYAML versions, or with
  `cryptography`, Docker, `kind` or `kubectl` is missing, Docker does not answer,
  J17's cluster cannot be made or removed, Trivy alone does not find what J17
  planted, Gitleaks or TruffleHog alone does not name J18's commit, the J16
  command rows cannot ask `jmo` without running it, or the host is not the kind
  that the row needs. A row that had already found a difference is `fail`. `not_run` means it was not executed, and `reason` says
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
  reason that none of those issues describe. An issue that is about one promise is
  a row of its own, such as J12.1772, so fixing one closes no other. The commands
  in the guides are judged once a run, and each of their issues has its row:
  J16.1050, J16.1638, J16.1790, J16.1795, J16.1920, J16.1921, J16.1922 and
  J16.1810. J03 and J03.1696 share #1696.
- **J18 has no issue**, because it passes. Do not change a row's id when an issue
  is filed: its signature starts with it.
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
- **Some rows read what they expect from the candidate commit**: its version in
  `pyproject.toml` (J01 and J01.1147), its pins in `versions.yaml` (J02, J03, J13,
  J16.b), the `policy.opa` settings in the jmo.yml it ships (J12.1772, J12.1791),
  and its documents (J15.1775 and the J16 rows). A commit that changes one of them
  also changes what its row expects, so review such a change by hand. Each is read
  from the commit, and never from the folder the build ran in. Every other row's
  expected results are in this folder, or in files it pins.
- **The J16 command rows take the guides' word for what `jmo` should accept.** A
  command is accepted when the installed `jmo` can parse its arguments. It is never run.
  `jmo_gate/parse_only.py` starts the real console script in the Python that JMo is
  installed in, and ends the process as soon as argparse returns. Each command has
  a process of its own, an empty folder, a scratch home and an empty `PATH`. Two
  harmless commands are asked first, and a third checks that `jmo scan` still
  refuses an option it does not have. If `jmo` gets past its arguments any other
  way, it stops there, and the row is `blocked`. `jmo_gate/guides.py` says which
  files are guides, and what counts as a command in them, and
  `jmo_gate/documented.py` which issue each command belongs to.
  Accepted is not enough, because an option added only so that a command parses is
  no fix. Each option of an accepted command must be in that command's `--help`, and
  in full: the commands are asked once more with argparse's shortening of options
  turned off (#1050). A `docker run` that mounts `/root/.jmo` is wrong wherever it
  is (#1638). Where the guide says what an option does and that is cheap to see, it
  is tried: `jmo report --fail-on-policy-violation` must exit 1 on a failing policy
  (#1790), `jmo history prune --keep-scans 1` must leave one of three scans, and
  `jmo history export FILE --include-findings` must write the findings (#1795).
  `jmo scan --attest` must write an attestation (#1050).
- **[guides.toml](guides.toml) keeps the guides in reach.** It pins, for each guide
  as dev had it at `68a839d0`, its commands, its syntax summaries, how many of its
  commands were wrong, and the issues that had commands in it. A row has a problem
  when one of its issue's guides leaves the set, loses more commands than were
  wrong in it, gains a syntax summary, or is not valid UTF-8. When dev's guides
  change, read the change, then copy the `guides-now.json` of a J16 row's evidence
  into this file.
- **J17 compares JMo with Trivy itself.** The Trivy that JMo installed is run on
  the same cluster with the flags JMo gives it, and its own output is read. Both
  runs use one database. The database changes every day, so the signature holds
  only which classes of finding are missing, and whether all of them or some.
- **J10's schema of a finding is pinned by its sha256.** The gate uses the
  candidate's `docs/schemas/common_finding.v1.json` only if it has the hash in
  `jmo_gate/inputs.py`. Otherwise J10 is `blocked` before anything else is
  judged. When the schema changes, review the change and then update the hash.
- [schemas/sarif-2.1.0.json](schemas/sarif-2.1.0.json) is the SARIF 2.1.0 schema
  as OASIS published it. The gate checks its sha256 before it uses it.
- **The rows with a dotted id take what they expect from their issue**, and from
  the documents it names.
- **J12.1772, J12.1773 and J12.1803 follow decisions of 2026-12-01**, which are on
  their issues. Each mistake exits 2 and is named. These are not decided, so they
  are not judged: other unknown keys under `opa:`, and other repeated keys.
  `fail_on_violation: true` in jmo.yml with no policy to evaluate only warns, and
  J12.1773 judges that too.
- **J16.d follows another decision of that day:** with no `JMO_ENCRYPTION_KEY`, or
  no `cryptography`, `jmo scan --encrypt-findings` and `jmo ci --encrypt-findings`
  exit 2 before they start. So the row also checks that nothing was written. A
  history database with no findings table holds no scan, so one that JMo makes
  before it refuses does not count.
- **J10.notice follows the decision of 2026-12-01 on #1814.** Each place that shows
  the tags says, in these words: "Framework tags are a reference to help you find
  related requirements. They are not an official compliance assessment or
  certification." The places are those the issue names: each section of README.md
  that names two of the frameworks, the Markdown reports, the dashboard without
  the findings it carries as data, `attack-navigator.json`'s `description`, a value
  in `meta` of `findings.json` and `findings.yaml`, a value beside `policies` in
  `policy_results.json`, and what `jmo policy list` and `jmo policy show` print. The
  reports come from `jmo report` with the three framework policies. Three passages
  read like an assessment and are problems while they stand: the dashboard's legend
  on regulatory alignment, the PCI report's advice to submit a scan report to a
  QSA, and the "Compliance Audit Checklist" in docs/RESULTS_GUIDE.md. The row holds
  the v2.0.0 tag.
- **J11.1792, J12.1776 and J13.1341 follow decisions of the same day.** With a hung
  OPA, `jmo policy test` exits 2 too, because there 1 says that the policy failed.
  A scheduled scan must start with cron's `PATH`. The Dockerfile takes the version
  as a build argument, and makes the version label from it. J13.1341 reads the
  argument's name from that label, and builds with it set to pyproject.toml's
  version: the label must be that version, and so must `jmo --version` inside. The
  argument must be shown as `--build-arg NAME=...` in docs/DOCKER_README.md. A
  second build without it must carry a label that says plainly that no version was
  given, with no version number in it. Docker's cache makes that build short when
  the `ARG` comes late in the Dockerfile. The row's one setting in rows.toml,
  `build_arg`, is `"from-dockerfile"`; `""` would be one plain build instead.
- **J18 compares JMo with Gitleaks and TruffleHog themselves.** Each is run on a
  repository whose second of four commits added a made-up token, and whose third
  removed it. Its own output must name the second, or the row is `blocked`. JMo
  must then give that commit's whole id. The commits have fixed dates and authors,
  so it is the same on every run. TruffleHog can verify a secret by using it. The
  gate tells it not to, and JMo does not unless it is asked. The token is made up,
  and is kept out of the evidence.
- **J12.1791 and J15.1775 accept either of two fixes**, because their issues do.
  J12.1791: each setting works, or is refused and no longer shipped. J15.1775:
  `--policy` works, or is refused and no longer taught. J16.c accepts commands that
  decrypt, or guides that take both claims out and say that the findings stay
  encrypted.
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
   red because of an open issue. Give each thing that a partial fix could leave a
   key of its own too. For a program that must not really run, such as `crontab`,
   use `policies.stand_in`, and give its folder to `jmo` as `bin_dir`.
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

`calibration/` holds 152 deliberately broken versions, with at least one for each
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
  can pass.

Nothing here shows that the whole row can go green, so try a full fix.

**When an issue is fixed, three kinds of version go stale.**

- **Its partial fix.** The unbroken commit no longer has its `leaves`, so
  calibration says it was not caught. Rewrite it as a wrong version of the real
  fix that fixes only the same cases, and take out `leaves`. Its row must then be
  `fail` with its problem. Remove it only if the real fix leaves no such version
  to write. J01.1147's, J03.1696's, J09.1730's, J10.notice's, J11.1792's,
  J12.1772's, J12.1773's, J12.1774's, J12.1776's, J12.1779's, J12.1791's,
  J13.1341's, J15.1697's, J15.1698's, J15.1760's, J15.1775's, J16.1050's, J16.c's,
  J16.d's and J17's are written this way.
- **A version whose text the fix changed.** Calibration stops with exit 2 and
  names it, as it does whenever the source moves (see below). Rewrite it against
  the new text, so that it breaks the same thing. This can be a version of
  another row, if it changes the same lines.
- **A version that the fix leaves with nothing to break, or with another
  problem.** Its text still applies, but the row no longer goes through the code
  it changes, or the fix now stops the row before it reaches its problem.
  Calibration says it was not caught. Rewrite it so that it breaks the same thing
  in the new code, or name the problem that its row has now. J02's
  `tool-pin-ignored`, J03's `full-install-wrong-version`, J09.1730's
  `results-folder-scanned`, J12.1791's `opa-settings-refused-but-shipped` and
  `opa-timeout-refused-but-shipped`, J16.1050's `scan-hides-attest`, J16.1795's
  `history-prune-takes-keep-scans`, and J16.d's `encrypting-stores-plain-text`
  are written this way.

A wrong fix that makes part of the real fix, as J10's SARIF versions did, is
still caught when the real fix lands. Take that part out of it, so that it changes
only what it breaks.

No row is red because of an open issue now, so no version has `leaves`. A row that
turns red because of one needs a partial fix again, and that goes stale when the
issue is fixed.

**The versions for rows that need a runner are judged only with `--runner`**, as in
the gate: 9 for `linux`, 6 for `docker` and 2 for `windows`. Without it they are
listed as not judged, and never as caught. Their changes are still checked against
the source. Those for `linux` were caught. No Docker host has judged those for
J13 and J13.1341. No Windows host has judged J14's, but they were caught when J14's
steps ran on Linux, with its check for Windows taken out.

Calibration needs what J17 needs: Docker, `kind` and `kubectl`. A row that is
`blocked` on the unbroken commit is exit 2, because nothing about it can be decided.

It writes `calibration.json` and `calibration.md`, and keeps each gate run's
output. Exit 0: all were caught. 1: at least one was not. 2: it could not be
decided. A change whose text is not in the source exactly once is exit 2, so
update its file when the source moves. It takes about 10 s for each version, about
a minute for one that has to wait for JMo's own limits, and two minutes for J17's.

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
be judged on all of them (see Limits). That includes J17, with the `kind` and
`kubectl` of GitHub's Ubuntu image. `-j03` runs the three rows that install every
tool, and `-j13` the two that build the image. `acceptance-selftest` runs the tests
below.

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
  gets the runner's. The profile is given a `Documents` folder, as a real account
  has, because hadolint asks Windows for it and fails without one. Nobody can
  answer a prompt, so JMo does not offer to install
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
- **J09.1730 cannot tell whether a fix escapes `!`.** JMo gives opengrep the
  results folder's path with a leading `/`, so a `!` in its name never starts the
  pattern, where it would mean "not". Measured on opengrep 2.1.0, called as JMo
  calls it: `--exclude=/!out1` and `--exclude=/\!out1` both leave out the folder
  `!out1` and nothing else, so `!out1` passes either way. A backslash is judged:
  left unescaped, `out\1` leaves out `out1`.
- **J10 checks the dashboard only for being there and not empty.** It does not open
  it in a browser, or compare it with the findings. It compares the SARIF with
  `findings.json` by rule, file and line only.
- **J12.1774 tries `--config FILE` and `--config=FILE`.** It does not try a
  shortened option such as `--conf`, which JMo accepts today. The documents do not
  offer it.
- **J10.notice looks for the decision's sentence**, with its words exactly, and
  finds the assessment-like passages by their words. The dashboard is one file, so
  the sentence in any of its views counts. SARIF carries only the scanners' own CWE
  ids, and the MCP server cannot run here, so neither is judged. It does not judge
  whether the tags are right.
- **The J16 command rows read only fenced code blocks in Markdown.** They do not
  read inline code, or the YAML files in `docs/examples/`. A command that is
  accepted can still fail when it runs, except for the options tried above.
- **The J16 command rows need `os.fork`**, so they are `blocked` on Windows. J09.1730, J11.1792,
  J12.1776 and J12.1791 need Linux, for their stand-ins or folder names.
- **J16.b finds removed routes by their words**, in every Markdown file but the
  changelog and the dated plans. One that is written in other words is missed. In
  `--print-script`, a command may be `jmo tools install`, or name one of JMo's tools
  and the version that versions.yaml pins.
- **J16.c finds a statement that the findings stay encrypted by its words**, such as
  "still encrypted" or "do not decrypt", in a sentence that names the history
  commands. One in other words is missed, and the row stays red. A guide that
  rewords a claim and also says, say, that findings are "not decrypted without the
  key" would pass. It does not judge what `jmo` says with a wrong key, only that it
  does not crash.
- **The J15 rows never use a terminal.** Nothing judges whether the wizard waits
  for an answer in one (#1697), uses `--policy` when it asks its questions
  (#1775), or counts old findings after Ctrl-C (#1760).
- **J15.1697 looks for the words of a question**, and then for the tools. It does
  not run a tool.
- **J12.1776 runs the cron line twice** from the home folder: with the `PATH` that a
  user has, for the policy's verdict, and as cron does, with `PATH=/usr/bin:/bin`,
  `SHELL=/bin/sh` and the variables the crontab sets, with `jmo` in
  `~/.local/bin` as README.md's install puts it. Those two folders are the gate's
  view of them, as everywhere, without JMo's tools, `crontab` and `docker`. The second run must exit as the
  first does. It does not run cron. The wizard's
  GitHub workflow has no `docker run`, so it is not judged.
- **J12.1791 wants only a warning for `version`.** The issue does not say that JMo
  must stop.
- **J11.1792 judges `jmo policy validate`, `jmo policy test` and `jmo ci`.**
- **J13.1341 builds with Docker alone.** A label that only the release workflow
  sets is not seen. It looks for the build argument only in the final stage's
  `LABEL`, and for its documentation only in docs/DOCKER_README.md. "No version
  number" means no two numbers joined by a dot, so `unknown` or `not-given` pass and
  `0.0.0` does not.
- **J18 has one secret of one kind**, in a full clone. It does not judge a shallow
  clone, a folder that is not the top of its repository, or a secret that is still
  in the files.
- **J17 checks ids, and not how often each is found.** In the planted namespace,
  each misconfiguration and secret must also name its resource. A vulnerability is
  matched by its id alone, so one in two images can be reported once.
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
- **Some checks are named by no broken version.** One is that J09's output names
  the missing tool when no tool ran. A row that is red because of an open issue
  has more of them, the checks that already fail and that no partial fix leaves.
  No row is now.

  The rows of #1050, #1147, #1341, #1632, #1638, #1696, #1697, #1698, #1705,
  #1712, #1730, #1743, #1760, #1772, #1773, #1774, #1775, #1776, #1778, #1779,
  #1790, #1791, #1792, #1795, #1799, #1800, #1803, #1804, #1810, #1811, #1813,
  #1814, #1920, #1921 and #1922 pass now. Their versions were written either
  while they were red, or after they went green, as wrong versions of the real
  fix. These are the only checks those versions name:
  - J01.1147: `attest-exit`, `history.db-version` and `jmo-diff-version`
  - J03: `install-exit`, `no-pin`, `not-installed`, `wrong-version` and
    `yara-engine`
  - J03.1696: `no-yara-rules`
  - J08: `bad-repo`, `bad-repo-control`, `bad-repo-wrote-results`, `bad-tool`,
    `bad-tool-unnamed`, `bad-tool-wrote-results` and `dry-run-unknown-tool-unnamed`
  - J09.1730: `backslash-lost`, `plain-control-read-results` and `star-lost`
  - J10: `dashboard-empty`, `dashboard-missing`, `json-empty`, `json-invalid`,
    `sarif-differs`, `sarif-empty` and `sarif-invalid`, and `schema-changed`,
    which makes it `blocked`
  - J10.notice: `PCI_DSS_COMPLIANCE.md-no-notice`, `dashboard-legend`,
    `dashboard.html-no-notice`, `no-tags` and `pci-report-qsa`
  - J11.1792: `hangs-ci-exit` and `hangs-validate-exit`
  - J12.1772: `documented-keys-control` and `wrong-place-unnamed`
  - J12.1773: `evaluated-control`, `unflagged-exit` and `unflagged-silent`
  - J12.1774: `absent-equals-exit`, `ci-control`, `default-control`,
    `empty-file-control`, `equals-control`, `given-control`,
    `no-config-control`, `scan-control` and `unreadable-exit`
  - J12.1776: `cron-exit`, `cron-not-started`, `docker-run-missing`,
    `docker-run-values`, `docker-script-missing` and `docker-script-none`
  - J12.1778: `true-control` and `false-control`
  - J12.1779: `report-other`, `test-control`, `test-passing-control` and
    `validate-control`
  - J12.1791: `binary-refused-but-shipped`, `timeout-long-exit` and
    `timeout-refused-but-shipped`
  - J12.1799: `strict-first-6.0.3`, and `strict-control`, `loose-control` and
    `own-key-control` for 6.0.4
  - J12.1803: `low-control` and `critical-control`
  - J12.1804: `boolean-report-exit` and `boolean-report-unnamed`
  - J13.1341: `plain-build-label` and `version-exit`
  - J14: `no-SUMMARY.md` and `scan-exit`
  - J15.1697: `repo-not-installed`, `url-asked` and `url-not-installed`
  - J15.1698: `repo-unpinned`
  - J15.1760: `first-uncounted` and `nothing-unsaid`
  - J15.1775: `refused-but-taught` and `unknown-unnamed`
  - J16.1050: `hidden-option` and `rejected`
  - J16.1638, J16.1920, J16.1921 and J16.1922: `summaries-added`
  - J16.1790: `fail-on-policy-violation-effect`
  - J16.1795: `keep-scans-effect`
  - J16.1810: `cannot-ask`, which makes it `blocked`
  - J16.b: `script-without`
  - J16.c: `export-wrong-key`, `not-encrypted`, `query-not-decrypted` and
    `show-not-decrypted`
  - J16.d: `both-control`, `both-control-plain`, `ci-no-key-exit`,
    `no-key-exit`, `no-key-started` and `no-key-unnamed`
  - J17: `all-exit`, `all-misconfigurations`, `all-secrets`,
    `one-misconfigurations` and `one-secrets`

  So each of these rows can still be turned red, though no Docker host has judged
  J13.1341's versions, and no Windows host J14's. Their other checks have no
  version yet. A wrong version of each fix could now name them.

  A version may also make its row report checks it does not name, and those are
  not counted. J12.1779's `report`, `ci` and `test` controls share one version.
