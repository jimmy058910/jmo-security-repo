# Release Guide

**Two Release Methods:**

1. **Automated Release** (Recommended) - GitHub Actions prepares the PR; you merge it and push the tag
2. **Manual Release** (Advanced) - Full control for experienced maintainers

This project publishes to PyPI via GitHub Actions on git tags of the form `v*` using Trusted Publishers (OIDC).

---

## ⭐ Release Playbook — read this first

**For a normal release, use Method 1 (Automated Release) below.** From GitHub Actions → **Release** → *Run workflow* on `dev`, with a bump type + changelog entry. It updates all tools, bumps the version in `pyproject.toml` only, adds your entry to the CHANGELOG without moving `[Unreleased]`, syncs the Dockerfile, and opens a `release: vX.Y.Z` PR into `main`. **You change that PR's base to `dev`, and then push the rest of the bump to it before you merge it:** step 2 below lists the files. **Merging that PR releases nothing: you push the tag yourself, and the tag starts the release** (step 4 below). Because its commit subject starts with `release: v`, it automatically sidesteps the badge-check trap (gotcha #1). Prefer this for ~95% of releases.

**Use Method 2 (Manual) for v2.0.0, and otherwise only when you're already mid-manual work** — e.g. a CVE-hotfix cycle where you've hand-merged fixes and the version is already bumped on `dev`. This is how **v1.0.6** shipped; it works but has sharp edges — follow the gotchas below. v2.0.0 needs it because its whole `[Unreleased]` section becomes the release's section, and Method 1 does not move that section.

### The release, end-to-end (both methods)

1. **Get `dev` green & current** — merge all intended PRs into `dev`; run `git fetch origin` and confirm that `git log origin/dev..origin/main` lists nothing (gotcha #4 says what to do when it does); tools reasonably current (Method 1 handles tools for you).
2. **Bump + CHANGELOG.** **Pick the level before you bump, from the CHANGELOG's section headings rather than the commit subjects** — a `### Removed`, or an entry marked "a behaviour change a script may notice", is a *minor* under semver even when every commit beneath it says `fix:`. See [release.rules.md → Choosing the bump level](../.claude/rules/release.rules.md#choosing-the-bump-level) for why v1.1.1 shipped a `### Removed` as a patch deliberately, and the condition that ends that exemption. Method 1 bumps `pyproject.toml` and writes the CHANGELOG entry; the rest of this step is yours in both methods. Manual: bump the version in **both** files — `pyproject.toml` and `scripts/core/jmo_version.py` (`__version__`) — and move CHANGELOG `[Unreleased]` → `[X.Y.Z] - YYYY-MM-DD`. `tests/unit/test_version_consistency.py` fails if the two drift apart, so a partial bump is caught in CI rather than shipped. The lines in the documents that state the current release must move too. The same test names each of those it checks that is still old, with its file and line. It does not check sample output or the prose under those lines, so read these yourself.
   **Then run `make deps-lock` and commit `uv.lock` in the same PR — always, not only when a dependency changed.** `uv.lock` pins the project's *own* version (`name = "jmo-security"` / `version = "X.Y.Z"`), so the bump alone makes the lock stale: verified on the 1.0.8 bump, where `uv lock --check` failed on nothing but the three version edits. CI runs that check as a hard gate on every event, so a missed relock fails the release PR with an error that looks unrelated to the bump. A local `uv sync` refreshes the lock silently, which is why the drift stays invisible until CI.
3. **Land the release PR on `dev`, then fast-forward `main` to `dev`.** Title the PR `release: vX.Y.Z` and squash-merge it as the last landing before the release. When the CI and Acceptance runs for that push to `dev` are green, run `git fetch origin`, check that `git log -1 origin/dev` shows the commit of those runs, and run `git push origin origin/dev:main`. For v2.0.0, [two checks](#v200-what-blocks-the-tag) come before that push. No workflow creates the tag, in either method.
4. **Tag & push:** `git fetch origin && git tag -a vX.Y.Z origin/main -m "vX.Y.Z" && git push origin vX.Y.Z`, once all four checks of the Acceptance run for the push to `main` have finished green (`acceptance-release` and its `-j03`, `-j13` and `-j14`); before that the release may stop and publish nothing. Do not move `dev` from that green run until everything is published (see "The publish." [below](#v200-what-blocks-the-tag)). The tag-push fires `release.yml`: **Pre-Release Validation → PyPI publish → Docker builds (one image × 2 arches) → multi-arch merge.** Four things follow the PyPI publish, and none of them waits for another: **the GitHub release** (only after the merge succeeded), **the copies to Docker Hub and ECR Public** (only after the merge and the image scan succeeded; the Docker Hub page is updated only after them), **[the smoke tests of the published package](#v200-release-day-steps)** and **the badge check**. If a build, the merge, the scan or a copy fails, see [below](#when-an-image-build-or-a-copy-fails). (Tagging `origin/main` directly works even if your local tree is dirty.)
5. **Post-release:** confirm PyPI shows the new version; if the `main` CI run is red on the badge check, rerun it now (gotcha #1). `dev` needs no resync, because `main` is a commit of `dev`.

> **One file, two triggers.** `release.yml` runs on **`workflow_dispatch`** (Method 1's `prepare-release`: bump + tools + PR) **and** on **tag push `v*`** (build + publish). **Never `workflow_dispatch` without `dry_run` after a manual bump** — `prepare-release` bumps again, double-incrementing the version. A dry run does not start `prepare-release`.

### Release gotchas (hard-won, v1.0.6 manual cycle)

1. **`verify_badges.sh` is chicken-and-egg on a version bump.** It compares `pyproject.toml` against **live PyPI**, so a bumped-but-unpublished version *fails* the `quick-checks` badge step by design (it prints "Action needed: Tag and release"). It auto-skips when: the PR title or the latest commit subject starts with `release: v`, HEAD is a `vX.Y.Z` tag, the branch is `dev`, or the branch prefix is allowlisted (`feature|refactor|hotfix|dependabot|chore|docs|release|release-prep` — `scripts/dev/verify_badges.sh`). So the check passes on the release PR, and on `main` while the release commit is its newest commit. **If `main` gets a newer commit before the publish,** its CI run is red on the badge check until PyPI has the version. That is expected and does not stop the release: once it is published, rerun that run (`gh run rerun <id>`).
2. **The tag-push gate is `jmo validate --tier quick` (`release.yml`), which exits non-zero → aborts the release.** Before it, its job requires the four acceptance checks, and any one of them can abort the release too (see "The publish." [below](#v200-what-blocks-the-tag)). Run it locally *before* tagging — but **`uv sync --group dev` first** (it needs the pinned `ruff` + `jsonschema`), or it false-fails the ruff checks and reports a bogus `NO-GO`. A clean pass reads `Verdict: GO`. (The "quick" tier is offline/structural; it does *not* hard-check tool currency, so a slightly-stale tool backlog won't block a tag.) **For v2.0.0**, its verdict is not a condition for the tag (see [below](#v200-what-blocks-the-tag)). But until `release.yml` is changed, a `NO-GO` still stops the publish after the tag is pushed, so run it first.
3. **`update_versions.py --update-all --level=minor` skips `0.x` tools.** It classifies any bump to a `0.y.z` tool (e.g. `ruff`, `trivy`) as "major" and skips it alongside the true majors. Always run **`--validate`** after `--sync` to confirm every bumped tool's download URL resolves *before* tagging — a bad URL passes PR CI but breaks the **Docker build on release** (images build only on the `v*` tag, not on PRs). Distinguish *new* failures from baseline noise: run `--validate` on `main` too, and treat only failures `main` does not have as yours.
4. **`main` only ever fast-forwards to `dev`, by a push and never by a PR.** A commit that is on `main` and not on `dev` makes that push fail. If `git log origin/dev..origin/main` lists one, merge `origin/main` into `dev` as a merge commit before the release PR lands. A squash merge would leave the commit outside `dev`, and the push would still fail. Never force-push `dev`.

### v2.0.0: what blocks the tag

**Only a failing scorecard row blocks the `v2.0.0` tag** (decided 2026-12-01). The scorecard
comes from the acceptance gate, which is in `acceptance/`. The gate builds the wheel from one
commit, installs it, and judges what the installed `jmo` does. Every row and sub-row of J01
to J18 must be `pass` **on the commit being tagged**. One that is `fail`, `blocked`,
`not_run` or not written yet counts as failing. The
[v2.0.0 plan](superpowers/plans/2026-09-12-v2.0.0-program.md#what-blocks-the-tag) lists the
rows and the issues under each one.

Before you tag, read these four checks for that commit. One run of the Acceptance workflow
makes all four, on GitHub's runners, and the release requires each of them:

| Check | Rows | Runner |
|---|---|---|
| `acceptance-release` | the local rows, J17 (Kubernetes) and J18 (a secret in a deleted commit) among them | Linux |
| `acceptance-release-j03` | J03, J03.1696 and J15.1697, which install every tool | Linux |
| `acceptance-release-j13` | J13 and J13.1341, the Docker image | Linux |
| `acceptance-release-j14` | J14 | Windows |

A check can be green while some rows in it are `not_run`, as J03 always is in the first one.
So read the scorecard in each check's artifact. Between them, every row must be `pass`.

**Required checks.** `acceptance-release` becomes a required check on `main` once every
local row passes on `dev` and the check has run on `main`. The J03, J13 and J14 checks
follow as each one turns green and stays green. Until a check is required, GitHub does not
enforce it.

**What does not block the v2.0.0 tag.** The [Pre-Release Checklist](#pre-release-checklist)
below is preparation, even where it says mandatory or critical. The same is
true of `jmo validate` and the WSL and macOS checks. Four things still apply, and only the
last reads a verdict on the product:

- **Issues that should close.** Before `main` is fast-forwarded to `dev`, run
  `python scripts/dev/phase_audit.py closers --check`. An issue without a closing keyword
  stays open, and the scorecard cannot see that. Do this before you read the scorecard: a
  commit that adds a missing keyword is a new commit, and needs a scorecard of its own.
- **Issues that the plan does not place.** At the same point, before `main` is
  fast-forwarded and before you read the scorecard, run
  `python scripts/dev/phase_audit.py verify` in a checkout of the commit that `main` will
  get. It needs a `gh` that is logged in.

  Exit 0 shows two things. Every open issue is in the plan, apart from the two kinds that
  the script reports as exempt: the version checker's own issues, and work packages, which
  are issues with sub-issues. And the `phase:N` labels agree with the plan, apart from those
  on a work package that is in no roster. A green `phase-audit` check is not enough, because
  on most pull requests it only warns.

  - On `unclaimed open issues`, give each one a line in the plan, in a phase's roster or
    under "After the tag", and correct the counts. That is a new commit, and needs a
    scorecard of its own.
  - On `phase-label drift`, the plan decides. Read what
    `python scripts/dev/phase_audit.py labels` would change: without `--apply` it writes
    nothing. Then run it with `--apply`, which changes labels on GitHub. It does not clear
    "is scheduled but does not exist": take that issue out of its roster and correct the
    counts. When the plan is what is wrong, correct the plan. Either change to the plan is a
    new commit, and needs a scorecard of its own.

  After any correction, run `verify` again until it exits 0. An issue that you just placed
  in a phase needs its label first.
- **The push to `main`.** GitHub applies `main`'s required checks to it.
- **The publish.** After the tag is pushed, `release.yml` stops if the tag does not match
  the version. Until it is changed, it also stops if `jmo validate --tier quick` is not
  `GO`.

  It also stops when the notes of the GitHub release cannot be made. The notes hold a
  summary of the version's section in `CHANGELOG.md`, a link to that section at the tag, the
  contributors and the install commands, and for a major or minor release the upgrade notes.
  The summary gives each heading with its number of entries, and the bold phrase that an
  entry starts with; a heading with no entry says "See the changelog." `pre-release-check`
  makes the notes before anything is published. It fails when `CHANGELOG.md` has no section
  for the version, when the section has fewer than 50 characters outside its code blocks,
  or when the notes are longer than a GitHub release may be.

  One case it cannot see. Its checkout holds one commit, so its notes name one contributor.
  Notes that are too long only through their list of contributors are refused in a dry run,
  but in a release only by `github-release`, after the publish. That takes more than 25,000
  characters of contributor lines; all the names in the history have about 200.

  **Before you tag,** run `python3 scripts/dev/generate_release_notes.py vX.Y.Z` in a
  checkout of the release commit, and read what it prints. If a release has stopped there,
  nothing was published, and a re-run builds the same text. Correct the changelog, or the
  part of the notes that is too long, in a new commit, and tag that commit once its four
  acceptance checks are green.

  It also stops unless all four checks in the table above are green on the tagged commit,
  and `pre-release-check` asks that first. Only a finished, green run passes, and the step
  does not wait for one still going. `acceptance-pr` and its `-j03`, `-j13` and `-j14`,
  which a pull request makes, never count.

  **Tag only after all four checks of the Acceptance run for the push to `main` have
  finished green.** The Docker check, `acceptance-release-j13`, usually takes about five
  minutes, and its job's limit is three hours.

  **Do not move `dev` from that green run until everything is published.** The pushes of
  one commit to `dev` and to `main` share a concurrency group in `acceptance.yml`, so the
  run for `main` starts after the one for `dev` has ended. A push of the same commit to
  `dev` after the run for `main` starts a newer run. For each check the newest check suite
  decides, and in it the newest run, so a release is then refused until all four checks of
  that newer run have finished green. `pre-release-check` reads the checks once, after the
  tag is pushed, and reads them again each time that job is re-run. So the tag alone does
  not end this rule.

  After a refusal, the step prints the reason for each check. Its last line is `Refused:`
  and the names of the checks that did not pass. The reasons are:

  - **Red:** fix the rows that check fails, and tag a commit whose four checks are green.
  - **Still going:** wait until all four have finished green, then re-run the failed jobs
    of the release run, `gh run rerun <run id> --failed`. Do not run the release workflow
    again: a manual run without `dry_run` starts `prepare-release`, which bumps the
    version.
  - **Cancelled, timed out or stale:** re-run that Acceptance run, the newest one, which
    the message names by URL. When all four checks are green, re-run the failed jobs of
    the release run. Re-running an older Acceptance run changes nothing: it stays in its
    older check suite.
  - **Any other outcome** (`skipped`, `neutral`, `action_required`, no conclusion, or one
    the check does not know): the same as for a cancelled run.
  - **No run:** the commit has no run of that check. The four come from a push to `dev` or
    `main`, a pull request into `main`, or a manual run of the Acceptance workflow. To keep
    the tag, once `acceptance.yml` is on `main`, start that run from it,
    `gh workflow run acceptance.yml --ref vX.Y.Z`. **Start it once, also when the step names
    more than one check:** one run makes all four, and checks out the commit it was started
    from. Only when all four are green, re-run the failed jobs of the release run,
    `gh run rerun <run id> --failed`. Or tag a commit whose four checks are already green.
    On 2026-12-21 this way had not yet been used on a real release.
  - **Cannot decide:** GitHub's answer caught a run while it was changing, or could not be
    read. Re-run the failed jobs of the release run. When nothing could be read, that
    message is the only line.

  GitHub re-runs a run only within 30 days of it. A release run older than that needs a
  new tag, and whether to make one is the maintainer's call. A tag can be pushed while a
  check is red, but nothing is published until all four are green on the tagged commit.
  That is intended.

  Start a dry run from a branch. A run started from a tag uses that tag's own copy of
  `release.yml`. If the copy has the fix for #1871, the run stops in the first step of
  `pypi-publish`, before anything is built or pushed, and its error says to start it from a
  branch. The copies in `v1.1.0` and `v1.1.1` do not have it: a dry run started from one of
  those tags also pushes image tags of the release, and its clean-up then deletes them.
  From a branch that has the fix, a dry run pushes one image tag, `dryrun-<run id>`, never a
  release's own, and at the end deletes the package version that holds it. If that version
  also holds another tag, it is left alone and a warning names it.

  Give that branch a name without a `/`, since an artifact is named after it. Dry run
  50569197660, from `ci/pin-actions`, failed with "The artifact name is not valid:
  dist-ci/pin-actions ... Forward slash /". The next one, from `dryrun-pin-actions`, passed.

  A dry run makes the notes of the next release: from `[Unreleased]` in `CHANGELOG.md` when
  that has entries, otherwise from the section of the version in `pyproject.toml`. It fails
  when they cannot be made.

  A dry run also smoke-tests what it built, in the job `released-package-smoke`. That shows
  that its wheel installs, says the right version and scans, that its amd64 image runs, and
  that the two guides can be read at its commit. It cannot show what only a publish makes:
  the install from PyPI, PyPI's page of the version, and the image's version tag. Those are
  tested for the first time on the real release. If one of the two builds failed, there is
  no merged image, and the three Docker tests fail because of that.

  The first dry run with this job will show two things that nobody has tried: that the amd64
  image can still be pulled by its digest, without a login, after the clean-up, and that the
  runner has room for it.

  When only this job failed, `gh run rerun <run id> --failed` runs it again within 30 days.
  GitHub re-runs a run for that long, and the image's digest is an artifact that is kept for
  that long (`digests-amd64`). After that a new dry run is needed.

  **One try before the first tag.** After a green dry run, run `released-package-smoke` alone
  again, with `gh run rerun --job <job id>`. It downloads the package files and the amd64
  image's digest that the first attempt uploaded, and it publishes nothing. So it shows
  whether a later attempt can read the files of an earlier one. GitHub's documentation does
  not say that, and [the repair of a failed build](#when-an-image-build-or-a-copy-fails)
  needs it. The id comes from
  `gh run view <run id> --json jobs --jq '.jobs[] | {name, databaseId}'`. The number in the
  browser's address is another one, and `gh` answers it with 404.

### When an image build or a copy fails

A release publishes to PyPI first. Then it builds the image for amd64 and for arm64, merges
the two on GHCR, scans the merged image, and copies it to Docker Hub and then to ECR Public.
When one of these fails after the package is on PyPI, run the failed jobs again:

```bash
gh run rerun <run id> --failed
```

That runs each failed job again, and then every job that waits for it. It works only once the
whole run has ended, and the smoke tests alone may take 120 minutes. It also works only within
30 days of the run. On 2026-12-23 no re-run of this workflow had been tried yet.

What is public until then depends on what failed:

- **A build.** PyPI has the package. No image tag has moved, on any registry. The GitHub
  release, the copies and the Docker Hub page wait. The build that succeeded is not repeated:
  the re-run has to read its digest, and the package files, from the earlier attempt.
- **The merge job, in its attestation check or its image test.** PyPI has the package, and the
  version tags and `:latest` on GHCR have already moved. No GitHub release, post, copy or
  update of the Docker Hub page follows. If the fault is in the commit, a new version is
  needed. It moves the tags that it shares with this one, such as `:latest`. The others, such
  as `:2.0.0`, keep the faulty image.
- **The image scan.** It fails when it cannot run or cannot upload its result, not because of
  what it finds. The GitHub release and its post in Discussions do not wait for it, so they
  are normally out. GHCR is complete. Docker Hub and ECR Public have not changed, and the
  Docker Hub page is not updated.
- **A copy.** GHCR is complete, and the GitHub release does not wait for the copies. Docker
  Hub comes first, and the first failure stops the job:
  - If a login or the download of crane failed, neither registry has changed.
  - If the copy to Docker Hub failed, Docker Hub has the new image under the tags copied
    before the failure, if any. The other tags are as they were: one that existed before, such
    as `:latest`, still names the old image, and one that is new with this version is missing.
    ECR Public has not changed.
  - If the copy to ECR Public failed, Docker Hub is complete, or unchanged when
    `DOCKERHUB_ENABLED` is not `true`. ECR Public is then in the mixed state that the case
    above describes for Docker Hub.

  The re-run copies every tag from GHCR again. That is safe: each tag gets the image that it
  names on GHCR at that time.

Three things to know before a re-run:

- **Do not use "Re-run all jobs".** It leaves the files on PyPI alone, but it builds the wheel
  and the sdist again. A GitHub release made then would carry those new files and their
  checksums, which need not be the ones on PyPI.
- **Do not re-run an old release after a newer version is out.** A merge in that re-run moves
  `:latest` on GHCR back to the old version, and also a short version tag, such as `:2`, that
  the newer version shares with it. The copies after the merge then carry that to the other
  registries.
- **A re-run builds the same commit.** If the commit itself is at fault, a new version is
  needed.

---

## Tool-Version Auto-Merge (between releases)

Security tools bump constantly and cutting a release for every bump would
be exhausting. Instead, the repo runs a three-layer tool-version automation
stack that keeps `versions.yaml` + Dockerfiles fresh with minimal maintainer
attention:

- **Layer 1 — exit 0 on outdated.** The weekly version check reports
  outdated tools but does not fail CI (outdated ≠ broken).
- **Layer 2 — tracking issue dashboard.** `update_versions.py --check-outdated
  --create-issues` opens/updates a single issue listing every outdated tool.
- **Layer 3 — auto-PR, merged by the weekly maintenance routine.** The
  `auto-update-tools` job opens a PR into `dev` with patch+minor bumps. No
  workflow merges it: the weekly maintenance routine runs CI against it and
  merges it once that run is green.

### What an auto-PR looks like

Every Sunday at 00:00 UTC the `auto-update-tools` job (in
`.github/workflows/maintenance.yml`) opens a PR like this:

- **Title**: `chore(deps): weekly auto-update 2026-04-19 (level=minor)`
- **Base**: `dev`
- **Labels**: `dependencies`, `automated`
- **Body**: Embeds the `update_versions.py --classify` JSON so you can see
  every bump and its semver classification (patch / minor / major / unknown)
  in one block.
- **`uv.lock`**: When `pre-commit autoupdate` moves the `ruff`, `mypy` or
  `bandit` hook rev, the PR relocks those three to the same versions (exact
  `uv lock --upgrade-package` pins, nothing else moves), so the pin-pair guard
  in `tests/unit/test_toolchain_version_agreement.py` stays green.
- **Older PRs**: Any open `auto-update-deps-*` PR is closed as superseded, and
  its branch deleted, when the new one is opened.
- **Merge policy**: Not set to `--auto`, and no workflow merges it.

Major and `unknown` bumps are left outdated — they appear as items in the
weekly tracking issue (Layer 2) so you can investigate when you have time.

### Who merges it

The weekly maintenance routine owns the merge, after real CI. A PR opened with
`GITHUB_TOKEN` gets no CI run of its own, and `dev` has no required checks, so
a timer that merged on age alone would merge an unverified bot PR blind. The
routine dispatches CI against the PR and merges it only when that run is green.

### Hold a tool-update PR

Close it. Nothing re-opens it; the next weekly run opens a new PR if updates are still available.

### Manual dispatch with a specific bump level

```bash
# Just patches (safest)
gh workflow run maintenance.yml --ref main -f task=tool-update -f bump_level=patch

# Patches + minors + majors (skips only 'unknown')
gh workflow run maintenance.yml --ref main -f task=tool-update -f bump_level=major

# Everything, including bumps the classifier marks 'unknown'
gh workflow run maintenance.yml --ref main -f task=tool-update -f bump_level=all
```

### One-time branch-protection setup (required)

> The tool-update PR now targets `dev`, which has no required checks, so
> this rule does not gate that PR; the routine's own read of the CI run does.
> `main`'s ruleset (9147592) does not require `tool-contract-tests` either
> (checked 2026-10-22), so the rule below is not in force today.

The contract-test gate only has teeth when `tool-contract-tests` is a
required status check:

1. GitHub UI → Settings → Branches → `main` branch protection rule
2. Under "Require status checks to pass before merging," search for and
   add: **`tool-contract-tests`** (exact string — pinned via both
   `jobs.tool-contract-tests:` key and `name: tool-contract-tests` in
   `ci.yml`).
3. Leave the other required checks (`quick-checks`, `test-sharded (*)`,
   `lint-quick`, `coverage-aggregate`) in place.
4. Save.

> If `tool-contract-tests` does not appear in the required-checks
> dropdown, open and close one PR that touches `versions.yaml` first.
> GitHub only surfaces status checks in the UI after they have run at
> least once.

### Known transient behavior

Weekly, a patch/minor bump opens **both** an auto-PR (Sun 00:00) and a
tracking issue (Sun 02:00). The version check reads `main`, so the overlap
lasts at least until the bump reaches `main` (the PR merges into `dev` first).
The `Update <tool>` issue then stays open until a newer release replaces it:
`update_versions.py` closes one only when it files a newer one. Not a bug — the
issue dashboard is a complete picture of outstanding work, and the overlap
window is the trade-off for not filtering `--create-issues` by bump level.

---

## Method 1: Automated Release (Recommended)

**Run `release.yml` by hand to prepare the release PR, with guaranteed tool updates.**

### Quick Start

1. Navigate to GitHub Actions → **Release** → **Run workflow**, and choose the branch `dev`
2. Fill in parameters:
   - **Version bump:** patch (0.7.1→0.7.2) / minor (0.7.1→0.8.0) / major (0.7.1→1.0.0)
   - **Changelog entry:** Brief summary (e.g., "Add AWS scanning support and fix CLI argument parsing")
3. Click **Run workflow**
4. Wait for PR creation (~3-5 minutes)
5. Change the PR's base from `main` to `dev`. Then, on its branch, make the rest of the bump (step 2 of [the playbook](#the-release-end-to-end-both-methods)), move the `[Unreleased]` entries under the new version's heading, and push both. Expect no CI run on the PR before that push, because the workflow opens it with its own token. On 2026-12-31 this way had not yet been used on a real release
6. Review the PR, and squash-merge it into `dev` when that CI run is green. Its description still names `main` as the target: follow this guide
7. Fast-forward `main` and push the tag (steps 3 and 4 of the playbook); the tag starts the publish

### What It Does Automatically

1. ✅ Updates ALL security tools to latest versions
2. ✅ Bumps version in pyproject.toml
3. ✅ Updates CHANGELOG.md with your entry
4. ✅ Syncs the Dockerfile with new tool versions
5. ✅ Creates release PR with detailed summary

It does not create the tag. Once you push `vX.Y.Z`, the same workflow publishes the release.

### Benefits

- **Few manual steps** - Give the bump type and changelog entry, merge the PR, push the tag
- **Guaranteed tool updates** - Cannot accidentally skip tool updates
- **Consistent structure** - Commit messages, PR format, CHANGELOG format all standardized
- **Audit trail** - PR shows exactly what changed before release
- **Fail-safe** - CI blocks if tool updates fail or tests break

### Example Workflow

```bash
# 1. Navigate to GitHub Actions
https://github.com/jimmy058910/jmo-security-repo/actions/workflows/release.yml

# 2. Click "Run workflow"
# 3. Select:
#    - Branch: dev
#    - Version bump: patch
#    - Changelog entry: "Fix badge verification and add weekly tool updates"

# 4. Wait for PR creation
# PR title: "release: v1.0.1"
# PR body includes:
#   - Summary of changes
#   - Tool version updates (e.g. semgrep version bump)
#   - Pre-release checklist

# 5. Change the PR's base to dev, push the rest of the bump, merge when CI passes
# 6. Fast-forward main to dev, then push the tag v1.0.1 yourself
# 7. Release workflow publishes to PyPI and Docker Hub
```

---

## Method 2: Manual Release (Advanced)

For experienced maintainers who want full control over the release process.

Remember to update CHANGELOG.md with user-facing changes.

## Prerequisites

- **No PyPI API token required!** This repo uses Trusted Publishers (OIDC) for tokenless publishing.
- Ensure the repository is configured as a Trusted Publisher in PyPI settings (one-time setup).
- Ensure tests are green locally. There is no local coverage gate to pass — `make test` prints a report and sets no threshold (#756); CI's only floor is 85%, in `coverage-aggregate`'s "Verify coverage threshold" step.
- Update `CHANGELOG.md` with all user-facing changes from the "Unreleased" section.

## Pre-Release Checklist

**For v2.0.0**, this checklist does not block the tag. Only a failing scorecard row does:
see [v2.0.0: what blocks the tag](#v200-what-blocks-the-tag).

> **📋 Comprehensive Testing:** For full manual verification across all platforms (Windows, WSL, Linux, macOS, Docker), see the [Manual Testing Checklist](internal/MANUAL_TESTING_CHECKLIST.md).

### Never inspect a wheel you built without cleaning first

`uv build` reuses two setuptools caches it never invalidates, and they drift in **opposite**
directions:

- **`build/lib/` is never pruned**, so the wheel ships modules that have been
  **deleted** from the tree. Measured: a file present only in `build/lib/`, and
  tracked nowhere, appeared in the wheel — **198 entries stale against 197
  clean**.
- **`*.egg-info/SOURCES.txt` is re-read** under `include-package-data`, so the
  wheel ships files whose `package-data` **declaration was deleted**. This half
  makes a packaging gate *vacuous*: a check for "does the wheel contain X" can
  pass against a `pyproject.toml` that no longer declares X.

Both directories are gitignored, so nothing surfaces the drift. **Releases are
safe** — CI builds on a fresh checkout. What is not safe is the *local*
verification this checklist asks you to do, and it fails in the reassuring
direction.

Use **`make dist`**, which depends on `dist-clean` for exactly this reason. By
hand:

```bash
rm -rf build dist ./*.egg-info && uv build
```

`tests/unit/test_dist_build_cleans_first.py` fails if a Makefile target ever
builds a distribution without cleaning first.

**🔴 CRITICAL FIRST STEP: Update ALL security tools to latest versions**

1. **Update ALL security tools (MANDATORY - CI does not check it):**

   ```bash
   # Check for available updates
   python3 scripts/dev/update_versions.py --check-latest

   # If updates found, update all tools
   python3 scripts/dev/update_versions.py --update-all  # Update versions.yaml
   python3 scripts/dev/update_versions.py --sync         # Sync the Dockerfile

   # Commit tool updates
   git add versions.yaml Dockerfile scripts/dev/image_downloads.sha256
   git commit -m "deps(tools): update all to latest before vX.Y.Z

   Updated all security tools before release vX.Y.Z:
   - semgrep, checkov, trivy, trufflehog, syft, etc.

   See: python3 scripts/dev/update_versions.py --report"

   # Verify all tools current
   python3 scripts/dev/update_versions.py --check-latest
   # Expected output: [ok] All tools are up to date
   ```

   **Why this matters:**

   - Outdated tools miss security vulnerabilities (semgrep 41 versions behind = 200+ missing rules)
   - Users expect latest security tools in fresh releases
   - Nothing else will stop you: `pre-release-check` does not compare the tools with their latest releases, so a tag with outdated tools is published. Method 1 updates them, and stops if it cannot look up a tool's latest version; here, the commands above are the only check. `--check-latest` exits 3 and names the tools when a lookup fails

2. **Run full test suite locally:**

   ```bash
   make test
   # or
   pytest -q --maxfail=1 --disable-warnings --cov=. --cov-report=term-missing
   ```

3. **Verify linting and formatting:**

   ```bash
   make lint
   make fmt
   make pre-commit-run
   ```

4. **Review documentation:**
   - CHANGELOG.md updated with "Unreleased" changes moved to new version section
   - README.md reflects latest features
   - QUICKSTART.md is up-to-date
   - docs/USER_GUIDE.md includes new features

5. **Validate README consistency (PyPI + Docker Hub sync check):**

   ```bash
   make validate-readme
   ```

   **Why:** PyPI and Docker Hub render READMEs from uploaded packages/API, not from GitHub. This check detects:

   - **PyPI:** Missing/outdated badges, Docker namespace mismatches, stale content
   - **Docker Hub:** Old namespace in DOCKER_HUB_README.md, outdated versions, sync configuration issues
   - **GHCR:** Auto-syncs from GitHub (no check needed)

   **Fix:** If inconsistencies found:

   - **PyPI issues:** Resolved automatically when you publish the new release (uses current README.md)
   - **Docker Hub issues:** Update DOCKER_HUB_README.md before release, ensure DOCKERHUB_ENABLED=true

6. **Run pre-release validation:**

   ```bash
   jmo validate                    # Quick tier (fixture-based, ~3 min)
   jmo validate --tier full -v     # Full tier with real tools (~10 min)
   ```

   This runs 207 checks across CLI completeness, scan correctness, cross-platform behavior, and release artifacts. Expect a GO verdict before proceeding. Use `--json` for machine-readable output.

7. **Verify CI is green:**
   - Check GitHub Actions: all tests passing on ubuntu-latest and macos-latest
   - Coverage uploaded to Codecov successfully

## WSL (Windows Subsystem for Linux) Validation

**Frequency:** Every minor release (vX.Y.0)

**Environment:** WSL2 with Ubuntu 22.04 or later

### WSL Prerequisites

1. **WSL2 Installation:**

   ```powershell
   # Windows PowerShell (Administrator)
   wsl --install Ubuntu-22.04
   wsl --set-default-version 2
   ```

2. **Docker Desktop Integration:**
   - Install Docker Desktop for Windows
   - Enable "Use WSL 2 based engine" in settings
   - Enable "Ubuntu-22.04" in Resources → WSL Integration

3. **Git Configuration:**

   ```bash
   # Inside WSL
   git config --global core.autocrlf input  # Prevent CRLF issues
   ```

### Test Cases

#### TC1: Installation

**Goal:** Verify JMo Security installs correctly in WSL

```bash
# Clone repo to WSL filesystem (NOT /mnt/c/)
cd ~
git clone https://github.com/jimmy058910/jmo-security-repo.git
cd jmo-security-repo

# Install dev dependencies
make dev-deps

# Install external tools
jmo tools install

# Verify tools installed
jmo tools check
```

**Success Criteria:**

- [ ] All dependencies install without errors
- [ ] `jmo tools check` shows all tools installed
- [ ] No path-related errors (e.g., "cannot find /mnt/c/...")

**Known Issues:**

- WSL1 not supported (must use WSL2)
- File permissions may require `chmod +x scripts/cli/*.py`
- Windows paths (`C:\...`) not supported; use WSL paths (`/home/...`)

#### TC2: Basic Scan

**Goal:** Verify native CLI scanning works

```bash
# Run a quick scan (scan + report)
jmo ci --repo . --tools trufflehog semgrep trivy

# Verify results generated
ls -lh results/summaries/
cat results/summaries/SUMMARY.md
```

**Success Criteria:**

- [ ] Scan completes without path errors
- [ ] Results written to `results/summaries/`
- [ ] `dashboard.html` opens in Windows browser

**Troubleshooting:**

```bash
# If path errors occur, check line endings
file scripts/cli/jmo.py  # Should show "ASCII text" (NOT "with CRLF")

# Fix line endings if needed
find . -name "*.py" -exec dos2unix {} \;
```

#### TC3: Docker Mode

**Goal:** Verify Docker integration works

```bash
# Test Docker connectivity
docker run --rm hello-world

# Run scan in Docker
docker run --rm -v $(pwd):/repo jmo-security:latest scan --repo /repo --tools trufflehog semgrep trivy
```

**Success Criteria:**

- [ ] Docker daemon accessible from WSL
- [ ] Volume mount works (`/repo` accessible inside container)
- [ ] Results written back to WSL filesystem

**Known Issues:**

- Docker Desktop must be running in Windows
- Volume mounts may be slow (WSL filesystem I/O)
- Use WSL paths, not Windows paths (`/home/...` not `/mnt/c/...`)

#### TC4: Line Endings

**Goal:** Verify CRLF handling doesn't break scripts

```bash
# Check Git config
git config --get core.autocrlf  # Should be "input" or "false" (NOT "true")

# Verify Python scripts have LF endings
file scripts/cli/jmo.py  # Should show "ASCII text"

# Verify shell scripts have LF endings
file scripts/dev/install_tools.sh  # Should show "Bourne-Again shell script"
```

**Success Criteria:**

- [ ] No CRLF line endings in Python or shell scripts
- [ ] Scripts execute without `^M` errors

**Fix If Needed:**

```bash
# Configure Git to not convert line endings
git config --global core.autocrlf input

# Re-checkout repository
git checkout --force

# Verify fixed
file scripts/cli/jmo.py
```

#### TC5: Results Accessibility

**Goal:** Verify results accessible from Windows

```bash
# Generate dashboard
jmo ci --repo . --tools trufflehog semgrep trivy

# Open dashboard in Windows browser
# Option 1: Use WSL path in Windows browser
explorer.exe results/summaries/dashboard.html

# Option 2: Copy to Windows filesystem
cp results/summaries/dashboard.html /mnt/c/Users/$(whoami)/Desktop/

# Open from Desktop in Windows browser
```

**Success Criteria:**

- [ ] Dashboard opens in Windows browser
- [ ] Interactive features work (filtering, sorting)
- [ ] No path-related errors in browser console

#### TC6: Symlinks

**Goal:** Verify symlink handling works

```bash
# Create symlink to config
ln -s jmo.yml jmo-link.yml

# Run scan using symlinked config
jmo scan --config jmo-link.yml --repo . --results-dir ./results-symlink-test

# Verify results generated
ls results-symlink-test/
```

**Success Criteria:**

- [ ] Symlinks resolve correctly
- [ ] No "cannot find file" errors
- [ ] Results written to expected directory

#### TC7: Performance Comparison

**Goal:** Verify WSL performance comparable to native Linux

```bash
# Time a quick scan
time jmo ci --repo . --tools trufflehog semgrep trivy

# Expected: Within 20% of native Linux performance
```

**Success Criteria:**

- [ ] Scan duration within 20% of native Linux
- [ ] No excessive disk I/O delays

**Known Issues:**

- WSL2 I/O may be slower for large repositories
- Recommend cloning to WSL filesystem (`/home/...`) not Windows (`/mnt/c/...`)

### WSL Validation Summary

**Checklist Completion:**

- [ ] TC1: Installation (✅ / ❌)
- [ ] TC2: Basic Scan (✅ / ❌)
- [ ] TC3: Docker Mode (✅ / ❌)
- [ ] TC4: Line Endings (✅ / ❌)
- [ ] TC5: Results Accessibility (✅ / ❌)
- [ ] TC6: Symlinks (✅ / ❌)
- [ ] TC7: Performance (✅ / ❌)

**Issues Found:**

- Issue 1: [Description]
- Issue 2: [Description]

**Resolution:**

- All issues resolved: ✅ / ❌
- Blocked issues documented in ROADMAP.md: ✅ / ❌

**Sign-Off:**

- Tester: [Name]
- Date: [YYYY-MM-DD]
- WSL Version: [Output of `wsl --version`]
- Ubuntu Version: [Output of `lsb_release -a`]
- Docker Desktop Version: [Output of `docker --version`]

### WSL Troubleshooting Guide

**Problem:** "cannot find /mnt/c/..." errors

**Solution:** Clone repo to WSL filesystem (`/home/...`), not Windows filesystem

**Problem:** "^M: bad interpreter" errors

**Solution:** Fix line endings:

```bash
git config --global core.autocrlf input
git checkout --force
dos2unix scripts/**/*.sh
```

**Problem:** Docker volume mounts not working

**Solution:** Verify Docker Desktop WSL integration enabled for Ubuntu distribution

**Problem:** Slow I/O performance

**Solution:** Use WSL filesystem (`/home/...`), not Windows filesystem (`/mnt/c/...`)

**Problem:** `explorer.exe` not opening files

**Solution:** Use full Windows path or copy to Windows filesystem first:

```bash
cp results/summaries/dashboard.html /mnt/c/Users/$(whoami)/Desktop/
```

## macOS Docker Validation

**Frequency:** Every minor release (vX.Y.0)

**Environment:** macOS 12+ with Docker Desktop

### macOS Prerequisites

1. **Docker Desktop Installation:**

   ```bash
   # Install via Homebrew
   brew install --cask docker

   # Or download from https://www.docker.com/products/docker-desktop
   ```

2. **Docker Daemon Running:**

   ```bash
   # Verify Docker is running
   docker info

   # Expected: Server version, OS/Arch: linux/arm64 or linux/amd64
   ```

### Test Cases (macOS Docker)

#### TC1: Docker Image Availability

**Goal:** Verify Docker images work on macOS

```bash
# Pull jmo-security image
docker pull jmogaming/jmo-security:latest

# Test basic help command
docker run --rm jmogaming/jmo-security:latest --help

# Expected: jmo CLI help output
```

**Success Criteria:**

- [ ] Image pulls successfully
- [ ] Help command works
- [ ] No platform warnings (should work on both Intel and Apple Silicon)

#### TC2: Volume Mount Handling

**Goal:** Verify macOS volume mounts work correctly

```bash
# Create test repository
mkdir -p ~/tmp/jmo-test
cd ~/tmp/jmo-test
echo "# Test" > README.md

# Run scan with volume mount
docker run --rm \
  -v $(pwd):/scan \
  jmogaming/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results --tools trufflehog opengrep trivy --allow-missing-tools

# Verify results created
ls results/
```

**Success Criteria:**

- [ ] Volume mount works (`/scan` accessible inside container)
- [ ] Results written back to macOS filesystem
- [ ] No permission errors

**Known Issues:**

- Docker Desktop on Apple Silicon may show platform warnings (safe to ignore)
- Volume mounts from `/Users/...` work, `/tmp` may have permission issues

#### TC3: Network Access

**Goal:** Verify container can access internet (for tool updates)

```bash
# Test network access
docker run --rm jimmy058910/jmo-security:latest bash -c "curl -I https://github.com"

# Expected: HTTP 200 response
```

**Success Criteria:**

- [ ] Container has internet access
- [ ] DNS resolution works
- [ ] No proxy configuration needed

#### TC4: Performance Comparison

**Goal:** Verify macOS Docker performance is acceptable

```bash
# Time a quick scan
time docker run --rm \
  -v $(pwd):/repo \
  jmogaming/jmo-security:latest \
  scan --repo /repo --tools trufflehog semgrep trivy --allow-missing-tools

# Expected: Within 30% of Linux Docker performance
```

**Success Criteria:**

- [ ] Scan duration within 30% of Linux baseline
- [ ] No excessive disk I/O delays

**Known Issues:**

- Apple Silicon (M1/M2/M3) may be faster than Intel for some operations
- Docker Desktop may be slower than native Linux (expected)

### macOS Validation Summary

**Checklist Completion:**

- [ ] TC1: Image Availability (✅ / ❌)
- [ ] TC2: Volume Mounts (✅ / ❌)
- [ ] TC3: Network Access (✅ / ❌)
- [ ] TC4: Performance (✅ / ❌)

**Issues Found:**

- Issue 1: [Description]
- Issue 2: [Description]

**Sign-Off:**

- Tester: [Name]
- Date: [YYYY-MM-DD]
- macOS Version: [Output of `sw_vers`]
- Docker Desktop Version: [Output of `docker --version`]
- Architecture: [Intel / Apple Silicon]

### macOS Troubleshooting

**Problem:** "no matching manifest for platform" error

**Solution:** Docker image may not support Apple Silicon, use Rosetta:

```bash
docker run --rm --platform linux/amd64 jmogaming/jmo-security:latest --help
```

**Problem:** Permission denied on volume mounts

**Solution:** Grant Docker Desktop access to `/Users` in macOS Privacy settings

**Problem:** Slow performance

**Solution:** Ensure "Use Virtualization Framework" enabled in Docker Desktop settings

## Step-by-Step Release Process

1. **Bump the version in `pyproject.toml` and in `scripts/core/jmo_version.py`** (for example, `0.4.0`):

   ```toml
   [project]
   name = "jmo-security"
   version = "0.4.0"  # Update this line
   ```

   ```python
   __version__ = "0.4.0"  # And this one, in scripts/core/jmo_version.py
   ```

   Then move the lines in the documents that state the current release, and run
   `make deps-lock`. [Step 2 of the playbook](#the-release-end-to-end-both-methods)
   says how to find those lines and why the lock changes.

2. **Update CHANGELOG.md:**
   - Rename the `## [Unreleased]` heading to the new version and its date, and leave the
     entries under it as they are:

     ```markdown
     ## [0.4.0] - 2025-10-15
     ```

   - Add a new, empty `## [Unreleased]` only after the release is published. The release
     notes leave out an entry that lands under it before the tag.

3. **Commit the version bump and changelog, and land them on `dev`:**

   ```bash
   git switch -c release-prep/vX.Y.Z  # from an up-to-date dev
   git add pyproject.toml scripts/core/jmo_version.py uv.lock
   git add -u -- '*.md'  # CHANGELOG.md and the documents that state the release
   git commit -m "release: vX.Y.Z"
   git push origin release-prep/vX.Y.Z
   ```

   Open a PR into `dev` with the title `release: vX.Y.Z`. Squash-merge it when its checks are
   green, as the last landing before the release.

4. **Fast-forward `main` to `dev`,** when the CI and Acceptance runs for that push to `dev`
   are green:

   ```bash
   git fetch origin
   git log --oneline origin/dev..origin/main  # must list nothing
   git log --oneline -1 origin/dev  # must be the commit whose runs are green
   git push origin origin/dev:main
   ```

   If the second command lists a commit, see gotcha 4 of
   [the playbook](#release-gotchas-hard-won-v106-manual-cycle). For v2.0.0,
   [two checks](#v200-what-blocks-the-tag) come before the push.

5. **Create and push the tag,** only when all four checks of the Acceptance run for the push
   to `main` have finished green: `acceptance-release` and its `-j03`, `-j13` and `-j14`.

   ```bash
   git fetch origin
   git tag -a vX.Y.Z origin/main -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```

   Do not move `dev` from that green run until everything is published.

6. **Monitor the Release workflow:**
   - Go to Actions tab in GitHub
   - The `Release` workflow will automatically:
     - Build the package
     - Publish to PyPI using Trusted Publishers (OIDC)
     - No token/secret required!

7. **Verify the release:**

   ```bash
   # Wait a few minutes for PyPI to update, then (substitute the version you just tagged):
   pip install --upgrade jmo-security==1.0.4
   jmo --version
   jmo --help
   ```

## Troubleshooting

**Problem:** Release workflow fails with "Trusted Publisher authentication failed"

- **Solution:** Verify the repository is configured as a Trusted Publisher in PyPI settings
- **Check:** <https://pypi.org/manage/account/publishing/> (must match org/repo/workflow)

**Problem:** Tests fail in CI but pass locally

- **Solution:** Check matrix differences (Ubuntu vs macOS, Python 3.12 vs 3.13 vs 3.14)
- **Check:** Run `make test` with different Python versions locally

**Problem:** Coverage below 85%

- **Solution:** Add tests for uncovered code paths
- **Check:** Run `pytest --cov=. --cov-report=term-missing` to see gaps

## Notes

- The package exposes the `jmo` console script.
- Coverage reports are uploaded to Codecov as part of the tests workflow (tokenless OIDC).
- License is defined via SPDX string in `pyproject.toml` and the `LICENSE` file is included in the distribution.
- CI enforces: tests passing, coverage ≥85% (`coverage-aggregate`'s "Verify coverage threshold" step — the only coverage gate that exists, see #756), pre-commit checks, reproducible dev deps.

## Post-Release

1. **Announce the release:**
   - Update project homepage (jmotools.com) if applicable
   - Post to relevant communities/channels
   - Tweet/share on social media

2. **Monitor for issues:**
   - Watch GitHub issues for bug reports
   - Check PyPI download stats
   - Monitor Codecov for coverage trends

### v2.0.0 release-day steps

These act on what the tag publishes or replaces, so they come after it, in this order. None
of them blocks the tag. The issues of steps 3 and 4 stay open until their step is done.

1. **Check what was published.** PyPI has 2.0.0. `:2.0.0`, `:2.0`, `:2` and `:latest` can each
   be pulled from GHCR, Docker Hub and ECR Public.

2. **Read the job `Smoke-test the released package` (#1731)** in the release's run. It
   installs 2.0.0 from PyPI, pulls `ghcr.io/jimmy058910/jmo-security:2.0.0`, reads the two
   guides at the tag, and runs the 11 tests of `tests/smoke` on them. Green means that all
   11 passed, since a skipped test fails the job. The other tags and registries are step 1,
   and nothing tests the arm64 image.

   When it is red, nothing is undone and no other job stops: the package is public. The
   job's last step says which of two cases it is:

   - **"The job failed before the smoke tests ran",** in the checkout, the setup or a
     download. That says nothing about the package. The failed step says why, and
     `gh run rerun <run id> --failed` runs the job again.
   - **"The smoke test step ran, and the run has no complete passing result".** If the test
     step failed, its log names a failed test, or an error of pytest itself, in collecting
     the tests or in writing its report. If the step after it failed, a test skipped, fewer
     tests passed than the 11 it must have, or the report is missing.

   In the second case:

   - **Only pytest itself failed.** With every test passed, or none started, that says
     nothing against the package. `gh run rerun <run id> --failed` runs the job again.
   - **PyPI was only slow.** The install or the metadata tests say "Seconds waited: ... of
     900", and the error under it says that 2.0.0 was not found. When PyPI shows it,
     `gh run rerun <run id> --failed` runs the job again.
   - **The image is missing.** The Docker tests say "Failed to pull". See the Docker jobs of
     the same run, and [what to do when one failed](#when-an-image-build-or-a-copy-fails).
   - **The package is broken.** The maintainer decides between yanking 2.0.0 on PyPI and a
     new version.

   To run them by hand, on a host with Docker, from a checkout of the tag with its `.venv`
   set up:

   ```bash
   export JMO_SMOKE_VERSION=2.0.0
   .venv/bin/python -m pytest tests/smoke -m smoke -v -rs --junitxml=smoke.xml
   python3 scripts/dev/require_passed.py smoke.xml --min 11 --max-skipped 0
   ```

3. **Delete the moving v1 image tags (#1295).** On all three registries these still serve
   v1.1.1: `balanced`, `deep`, `slim` and `fast`, and their `1-*` and `1.1-*` forms. The
   plan to delete them was decided on 2026-11-29, but **the maintainer approves each
   deletion when it is time**. Before asking:

   - Finish step 1.
   - List the tags on all three registries again. Also decide about the old doubled names
     that the issue lists, such as `deep-deep`.
   - Check how much each moving tag is used, where a registry shows it. Record its digest,
     so that it can be put back.

   Keep the tags for an exact version, such as `1.1.1-deep`. Check that `UPGRADE.md`, the
   CHANGELOG's breaking changes and the Docker docs say which tags are deleted, and which
   tag replaces each one.

4. **Update the public pages that still teach v1 (#1296).**

   - The text of the pinned Discussion #28 matches the v2 README's quickstart.
   - jmotools.com has no `--profile`.
   - The blog's `dedup-methodology` post gives the figure measured in #855 (about 1%), or no
     figure, in its title and its text. That claim is wrong for v1 too, so this part does
     not have to wait for the tag.

---

**Documentation Hub:** [docs/index.md](index.md) | **Project Home:** [README.md](../README.md)

**Last Updated:** February 2026
