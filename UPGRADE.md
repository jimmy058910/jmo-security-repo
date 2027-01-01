# Upgrade Guide

Migration guide for users upgrading JMo Security. [Upgrading to v2.0.0](#upgrading-to-v200) covers the move from v1.x; the rest of this guide covers upgrading to v1.0.x from earlier releases.

## Upgrading to v2.0.0

v2.0.0 removes scan profiles, 18 tools and all but one Docker image, replaces Semgrep with opengrep, and replaces yara with YARA-X. There are no aliases and no deprecation period: a removed flag or subcommand now fails with an argument error (exit code 2). This guide does not list every change: the [changelog](CHANGELOG.md) marks more of them with **Breaking** or **Behaviour change**.

### Scan profiles are removed

`jmo scan` and `jmo ci` consider one tool list, the 14 scanners in [docs/TOOLS.md](docs/TOOLS.md), and the target's content decides which of them run. To narrow the list:

- `--tools trivy opengrep` or `--skip-tools zap` on the command line
- a top-level `tools:` list in `jmo.yml`

Removed, with no replacement flag:

- `--profile-name` on `jmo scan` and `jmo ci`. `jmo scan --profile balanced` only ever worked as an abbreviation of `--profile-name`, so it fails too.
- The profile-named subcommands `fast`, `balanced` and `full`, which ran a scan with that profile
- `--profile` on `jmo tools check`, `jmo tools install`, `jmo tools list`, `jmo wizard`, `jmo schedule create`, `jmo schedule update`, `jmo history store` and `jmo history list`
- `jmo tools list --profiles`
- `jmo build --variant` and `jmo build --all` (`jmo build` builds the one image)

**Not removed:** `jmo report --profile` and `jmo ci --profile`, with no value, are the parse-timing flag that writes `timings.json`. They never selected a profile and still work.

```bash
# v1.x
jmo scan --repo . --profile-name balanced
jmo ci --repo . --profile-name fast --fail-on HIGH
jmo tools install --profile balanced

# v2.0.0
jmo scan --repo .
jmo ci --repo . --tools trufflehog opengrep trivy --fail-on HIGH
jmo tools install
```

`jmo tools install` installs the scanners plus OPA, the policy engine; jmo-native is part of JMo and needs no install. `jmo tools check` lists the scanners in its table and OPA on its own "Policy engine" line below it.

`jmo setup --force-reinstall` now needs `--auto-install` (or `--print-commands`) and exits 2 without it. v1.1.1 printed the table of tools then, and reinstalled nothing.

### Other options that were renamed or removed

- `--db` on `jmo wizard`, `jmo diff` and the subcommands of `jmo history` and `jmo trends` that open a history database is now `--history-db`, the name that `jmo scan` and `jmo ci` already used. A command that passes `--db` exits 2.
- `--gitlab-group` on `jmo scan` and `jmo ci` is gone. It did not list the projects of a group, so none of them was scanned. Scan each project by a command of its own, with `--gitlab-repo` ([Known limitations](docs/KNOWN_LIMITATIONS.md#a-gitlab-group-cannot-be-scanned-as-a-whole)).
- The extra `jmo-security[reporting]` is gone. The package that it added, `jsonschema`, is now installed with JMo, so take the extra out of your install command.

### `jmo.yml`: profile settings move to the top level

The `profiles:` and `default_profile:` keys are gone. A `jmo.yml` that still carries them loads, logs a warning that the key is unknown, and ignores it: none of the profile's settings apply. Move what you need to the top-level keys `tools`, `threads`, `timeout`, `retries`, `per_tool`, `policy` and `include`/`exclude`:

```yaml
# v1.x
default_profile: balanced
profiles:
  balanced:
    tools: [trufflehog, semgrep, trivy]
    threads: 4
    timeout: 600
    per_tool:
      trivy:
        flags: [--no-progress]

# v2.0.0
tools: [trufflehog, opengrep, trivy]
threads: 4
timeout: 600
per_tool:
  trivy:
    flags: [--no-progress]
```

### Semgrep is replaced by opengrep

opengrep, a fork of Semgrep's engine, is the code scanner. It is a single static binary, and it runs a rule bundle that ships with JMo (`scripts/jmo_rules/`, 1,456 security rules; [docs/RULE_BUNDLE.md](docs/RULE_BUNDLE.md)). A scan fetches no rule: it runs offline and gives the same rules on every machine, where `semgrep --config auto` asked semgrep.dev which rules applied.

- **The tool's name changed.** `--tools semgrep`, `--skip-tools semgrep` and a `semgrep` entry in `tools:` fail with exit code 2, saying semgrep was removed in v2.0.0 and that opengrep replaced it. Use `opengrep`. The raw output is `opengrep.json`, where it was `semgrep.json`. JMo has no adapter for an old `semgrep.json` and does not take it for opengrep's, so its findings are not reported ([Removed tools](#removed-tools)).
- **`per_tool.semgrep` becomes `per_tool.opengrep`.** A `jmo.yml` that still carries `per_tool.semgrep` loads, logs one warning that names each key the entry carries under `per_tool.opengrep` (`per_tool.opengrep.configs` for packs, `per_tool.opengrep.flags` for flags), and ignores the entry: your own packs and flags stop applying until you move them.

  ```yaml
  # v1.x
  per_tool:
    semgrep:
      configs: [p/python, ./rules/mine.yml]
      flags: [--exclude, generated]

  # v2.0.0
  per_tool:
    opengrep:
      configs: [./rules/mine.yml]
      flags: [--exclude, generated]
  ```

  `configs` replaces the bundle, as it replaced `auto`; it takes rule files and directories. A registry pack such as `p/python` still works through opengrep, but it fetches its rules over the network, which the bundle never does. A flag in `flags` that sets the output format, the number of jobs or rule-id rewriting is dropped with a warning, because JMo sets those itself ([docs/TOOLS.md](docs/TOOLS.md#opengrep)).
- **Every SAST finding id changes, once.** A finding's id hashes the tool's name, so each finding that semgrep reported has a new id under opengrep, even when it is the same flaw at the same line. A suppression in `jmo.suppress.yml` that names a finding by its id stops matching, and `jmo diff` against a scan stored before the upgrade reports the same flaws as new and the old findings as not checked, never as resolved. This change alters no other tool's ids; trivy's misconfiguration and secret ids change in this release for a different reason ([below](#findings-name-their-target-and-every-id-changes)). A suppression by rule or by path does not depend on the id. Check it against the first new report all the same: a rule of the bundle can have another `ruleId`, and [some paths change](#findings-name-their-target-and-every-id-changes).
- **The rules are the bundle's.** It holds security rules only, one file per language, and a scan loads the files of the languages the repository has. Do not expect the same findings as `--config auto`: read an empty result on JavaScript or TypeScript as the bundle's coverage, not as current coverage ([Known limitations](docs/KNOWN_LIMITATIONS.md#most-of-the-rule-bundle-is-a-frozen-snapshot-javascript-and-typescript-included)). A repository with no file in a language the bundle covers, and none that only `generic.yaml`'s rules read (an nginx config, Bicep, Handlebars), is `skipped:no files in a language the rule bundle reads`; one that has such a file runs with `generic.yaml`. If you scan incrementally with `--baseline-commit` in `per_tool.opengrep.flags`, a commit that changes no file opengrep reads (it only deletes files, or touches only `tests/` or `*.min.js`) is `skipped:no changed file opengrep reads since the baseline commit`, and the scan still exits 0 ([docs/SCAN_OPTIMIZATION.md](docs/SCAN_OPTIMIZATION.md)).
- **The results directory holds matched source text.** `opengrep.json` in `<results-dir>/individual-*/<target>/` can quote the lines that a rule matched. Treat the results directory like the code it scanned, for example before uploading it as a CI artifact ([docs/RESULTS_GUIDE.md](docs/RESULTS_GUIDE.md#the-results-directory-structure)).
- **Installing.** `jmo tools install opengrep` downloads the pinned release binary into `~/.jmo/bin/`. The semgrep virtual environment is not removed for you; `jmo tools clean --force` removes the isolated venvs, and checkov's is recreated by `jmo tools install checkov`.

### yara is replaced by yara-x

YARA-X is the malware-pattern scanner. Its engine is the `yara-x` Python package, the optional extra `jmo-security[yara]`, so install or upgrade with `pip install --upgrade "jmo-security[yara]"`; yara-python is no longer used. Its rules are signature-base's, pinned and fetched by `jmo tools install yara-x`, in place of ReversingLabs' bundle, which matched nothing on nine test targets ([docs/TOOLS.md](docs/TOOLS.md#yara-x)).

- **The tool's name changed.** `--tools yara`, `--skip-tools yara`, a `yara` entry in `tools:` and `jmo tools install yara` fail with exit code 2, saying yara was removed in v2.0.0 and naming yara-x. Use `yara-x`. The raw output is `yara-x.json`, where it was `yara.json`.
- **`per_tool.yara` becomes `per_tool.yara-x`.** A `jmo.yml` that still carries `per_tool.yara` loads, logs one warning saying to move it to `per_tool.yara-x`, and ignores the entry: your own `rules_path` stops applying until you move it.

  ```yaml
  # v1.x
  per_tool:
    yara:
      rules_path: ./rules/yara

  # v2.0.0
  per_tool:
    yara-x:
      rules_path: ./rules/yara
  ```

- **Every YARA finding id changes, once.** A finding's id hashes the tool's name, so the same match has a new id under yara-x. A suppression in `jmo.suppress.yml` that names a finding by its id stops matching, and `jmo diff` against a scan stored before the upgrade reports the same matches as new and the old findings as not checked, never as resolved. A suppression by rule or by path does not depend on the id, but the new rules can have other names, and [some paths change](#findings-name-their-target-and-every-id-changes).
- **Install the new rules.** The rules v1 put in `~/.jmo/yara-rules` are not the pinned bundle, so `jmo tools check` reports yara-x not ready until `jmo tools install yara-x` (or `jmo tools install` with no names, or a scan that installs what it is missing) replaces them. yara-python is not uninstalled for you, and nothing uses it.
- **Vendored trees are read.** YARA-X reads `node_modules`, `vendor`, `.venv` and `venv`, which v1's yara skipped, because a compromised npm package can be found nowhere else. Findings can now come from dependencies, and a large `node_modules` adds to a scan: 27 s for one of 24,942 files, measured on Linux.
- **Each finding names its rule's author**, and the rule's reference when it has one: the rules' Detection Rule License requires it of every match.
- **Docker.** The image now carries the rules, in `/opt/jmo/yara-rules`, so YARA-X runs in a container; v1's image carried none, so yara could match nothing there. A `~/.jmo` volume that holds rules of its own overrides the image's ([Known limitations](docs/KNOWN_LIMITATIONS.md#in-docker-a-jmo-volume-holding-older-yara-x-rules-overrides-the-images)).

### Removed tools

These 18 tools are no longer installed, run or parsed. Their `per_tool` blocks in `jmo.yml` have nothing left to configure: a `jmo.yml` that still carries one loads, logs one warning naming it, and ignores it.

The findings in their old outputs are not reported either, nor are those of semgrep and yara. When a v1.x results directory holds one, such as `bandit.json`, `jmo report` warns that its findings are missing. `SUMMARY.md` says so under its title, `meta.unread_outputs` in `findings.json` and `findings.yaml` lists the files, and a gate on that report does not pass ([below](#jmo-report---fail-on-exits-1-on-a-scan-that-did-not-finish-and-on-an-output-jmo-has-no-adapter-for)). The report also replaces the old `summaries/findings.json`, which holds those findings. If you want to keep that file, copy it before you run `jmo report` there.

| Tool | Why it was removed |
|------|--------------------|
| kubescape | Trivy's config scan covers the same ground, and kubescape fetched its rules at scan time |
| semgrep-secrets, bandit (as a scanner) | semgrep-secrets scanned 0 files and bandit's results were dominated by `.venv` noise; opengrep's rule bundle covers SAST |
| trivy-rbac | Its output was identical to Trivy's config scan |
| checkov-cicd | Folded into checkov, which never actually read `.github/workflows` under JMo (its `.git` exclusion also matched `.github`, #1313); checkov's repository run was then narrowed to Terraform and CloudFormation only, dropping its other CI/CD and secrets frameworks there. zizmor now audits workflows -- see [docs/TOOLS.md](docs/TOOLS.md#when-each-tool-runs) |
| grype | On two real applications every dependency finding it made was also reported by OSV-Scanner or Trivy, none by grype alone, and its database is 3.2 GB on disk. Known-vulnerable GitHub Actions are no longer reported offline ([docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md#a-known-vulnerable-github-action-is-not-reported-offline)). A dependency finding grype also reported changes its id once: see below |
| gosec | It examined 0 files on every run, because neither the image nor `jmo tools install` provides the Go toolchain it loads packages with. opengrep's Go rules cover Go |
| noseyparker, prowler, akto, scancode, cdxgen, dependency-check, horusec, falco (with falcoctl), afl++, mobsf, lynis | Never installable on Windows, not a repository scanner, a duplicate of a kept tool, or abandoned upstream |

**grype's departure changes some dependency finding ids, once.** A finding several tools report is one consensus finding whose id is its lead's (`cluster-<lead id>`), and the lead is the highest severity, then the tool name in alphabetical order, so at equal severity grype led every finding it was part of. Those findings are now led by OSV-Scanner or Trivy and take that tool's id. A suppression in `jmo.suppress.yml` that names one by id stops matching, and `jmo diff` against a scan stored before the upgrade reports it as new, and the old one as not checked. No other finding's id changes.

Bandit remains this repository's own pre-commit hook and lint step; only bandit as a JMo scanner is gone. Details: [docs/TOOLS.md](docs/TOOLS.md#removed-in-v200).

### Tool names are checked

`--tools`, `--skip-tools` and `jmo.yml`'s `tools:` split on commas as well as spaces. `--tools trivy,syft` now selects two tools. In v1.x it was one tool named `trivy,syft`, which ran nowhere.

A name that is not in the matrix is a usage error, exit code 2, naming it. That includes the 18 removed tools, semgrep and yara, whose error says so. v1.1.1 had no such check, and could scan without the tool that you meant.

### A scan that nobody can answer installs missing scanners

A scan that nobody can answer (CI, cron, a pipe) now downloads the scanners it is missing before it starts. v1.1.1 installed nothing then, and scanned with the tools it had. Pass `--no-install` to `jmo scan` or `jmo ci` to install nothing, as before. A scan in JMo's Docker image installs nothing.

### A scan that scans nothing exits 2

`jmo scan` and `jmo ci` exit 2, where v1.1.1 exited 1, in three cases where they stop before scanning anything:

- no usable target: none was given, or every one was rejected, such as a `--repo` that does not exist
- the install prompt was answered with `[3] Cancel scan`
- `--allow-missing-tools` was given, and none of the requested tools that read the targets is installed

Ctrl-C at the install prompt exits 130, where v1.1.1 exited 1. It is the code Ctrl-C gives during a scan.

A script that treats every non-zero code as a failure needs no change. One that tests for 1 to catch any of these must test for 2, or 130 for Ctrl-C. One that lets 1 through as "findings" now stops on them. A scan where no tool worked on a target exits 1, and so does one with nothing installed when it starts scanning and no `--allow-missing-tools`, or one that raised an error. See [Exit Codes](docs/CLI_REFERENCE.md#exit-codes).

### `jmo report --fail-on` exits 1 on a scan that did not finish, and on an output JMo has no adapter for

After a scan that was stopped, `jmo report --fail-on HIGH` (or another severity), run as a step of its own, exits 1 where v1.1.1 could exit 0 because no finding in the partial results reached the threshold. Policies enforced with `--fail-on-policy-violation`, which `jmo report` did not take in v1.1.1, work the same way: the report exits 1 even if they all pass. `jmo scan` now keeps `.scan_session.json` in the results directory until the scan ends, and `jmo report` counts the scan as unfinished when that file is there, or when it cannot find out whether it is ([Known limitations](docs/KNOWN_LIMITATIONS.md#a-scan-that-did-not-finish-is-known-by-a-file-it-leaves)). Finish the scan with `jmo scan --resume` and the same targets, or scan again; the report that `jmo scan` or `jmo ci` writes itself is not affected.

The same gates exit 1 when the results directory holds a tool output that JMo has no adapter for, such as the `semgrep.json` or `bandit.json` of a v1.x scan, which v1.1.1 read. Whether a file counts does not depend on what it holds, so the report exits 1 even if the file holds no findings. Scan again into a new results directory ([Known limitations](docs/KNOWN_LIMITATIONS.md#outputs-of-scanners-that-jmo-no-longer-has-are-not-reported-and-no-gate-passes-on-them)).

In a third case the same gates exit 1 for `jmo report` and also for `jmo ci`: when JMo has an adapter for a tool output and could not read the file, or not all of it, for example because it is empty, cut off, no JSON, or JSON of a form that JMo does not read. v1.1.1 could exit 0 here, because no finding that it read reached the threshold. The log names the file. Scan again; if it happens again, check that scanner's version, its `per_tool` flags in `jmo.yml` and the free disk space ([Known limitations](docs/KNOWN_LIMITATIONS.md#no-gate-passes-on-a-tool-output-that-jmo-could-not-read)).

In a fourth case the same gates turn an exit code of 0 into 1 for `jmo report`: when a target in the results directory counts as failed, for example because the scan ran Hadolint alone and it timed out. `SUMMARY.md` names the target ([Known limitations](docs/KNOWN_LIMITATIONS.md#no-gate-passes-on-a-target-that-counts-as-failed)).

### A threshold that is not a severity stops the run

A threshold that is not a severity now stops the run with exit code 2, before anything is scanned and before a report is written. With `jmo ci --fail-on HIHG`, or with `fail_on: HIHG` in `jmo.yml` and no `--fail-on`, v1.1.1 logged a warning and no finding could fail the run. A `fail_on` in `jmo.yml` that is not a severity is now refused even when `--fail-on` gives a severity; v1.1.1 went by `--fail-on` alone then. Write `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `INFO`, in upper or lower case; for no threshold, leave `--fail-on` and `fail_on` out or give an empty value, because `none` and `false` are refused.

A `jmo.yml` that writes `fail_on` more than once at its top level is refused in the same way, also when the values are equal and when `--fail-on` is given. v1.1.1 used one of them. Keep the one that you mean.

### A missing config file, or a policy gate without a policy, exits 2

- **`--config` with a file that does not exist** stops `jmo scan`, `jmo ci` and `jmo report` with exit code 2, before they scan or write a report. v1.1.1 used its defaults then. Without `--config`, a missing `jmo.yml` means the defaults.
- **`jmo ci --fail-on-policy-violation` with no policy to evaluate** exits 2, after the scan and its reports. In v1.1.1 the option did nothing then. Name a policy with `--policy`, or leave the option out.

Wherever this guide says that `jmo ci` exits 2 for a mistake in `jmo.yml` or in an option, it does so when it reaches that check. `jmo ci --strict-versions` can exit 1 first if a tool fails its version check.

### A suppression with a mistake in it suppresses nothing

An entry of `jmo.suppress.yml` with a key that JMo does not know, or a value that it cannot use, such as a `line` in quotes or an `expires` that is not a date, is now ignored whole, with a warning. v1.1.1 ignored the key, and in most cases the value, and applied the rest of the entry, which could then suppress more, or for longer, than was written. Findings that such an entry hid are reported again and can fail `--fail-on`: correct the entry that the warning names ([Handling False Positives](docs/USER_GUIDE.md#handling-false-positives)).

### `jmo policy test` and `list` do not ignore a policy they cannot read

A policy in `~/.jmo/policies` replaces the built-in policy of the same name. Two exit codes change when JMo cannot read yours:

- **`jmo policy test` exits 2**, the code for a policy with no verdict. v1.1.1 exited 1, the code of a policy that failed, if it found your policy file but could not read it. If it could not read the folder, it ran the built-in policy instead, so it exited 0 when that one passed. If `policies/` can be opened but not listed (mode `0100`), JMo now finds your policy by its name and uses it.
- **`jmo policy list` exits 1** when it cannot list `~/.jmo/policies`. v1.1.1 listed only the built-in policies and exited 0.

A missing `~/.jmo/policies` is still normal: the built-in policies are used. [Overriding a Built-in Policy](docs/POLICY_AS_CODE.md#overriding-a-built-in-policy) also covers `jmo report` and `jmo ci`.

### `jmo.yml`: `binary` and `version` under `policy.opa` are refused

The `jmo.yml` that v1.x shipped set three keys under `policy.opa`, and JMo used none of them. `binary` and `version` are now refused: `jmo scan`, `jmo ci` and `jmo report` exit 2 with an error that names the key and the file, also when policy evaluation is off. Delete both lines:

```yaml
policy:
  opa:
    binary: opa            # delete this line
    version: ">=0.70.0"    # delete this line
    timeout: 30
```

JMo runs the OPA in `~/.jmo/bin`, or else the one on `PATH`, and warns by itself when that OPA is older than 0.70.0. `timeout` now works: each policy evaluation in `jmo scan`, `jmo ci` and `jmo report` may take that many seconds, from 1 to 3600. Any other value is ignored, and 30 is used.

Two other mistakes under `policy:` stop the same three commands with exit code 2: a key directly under it that JMo does not read, such as `fail_on_violations`, and a key that is written twice. v1.1.1 ran on, and its policy gate could be off. The error names the key ([Accepted Values](docs/POLICY_AS_CODE.md#accepted-values)).

### `jmo.yml`: `deduplication.similarity_threshold` takes effect

v1.1.1 read this key and did not use it. `jmo scan`, `jmo ci` and `jmo report` now use it when they merge findings of different tools by how alike they are, unless the environment variable `JMO_DEDUP_THRESHOLD` sets another threshold. If your `jmo.yml` holds a number from 0.5 to 1.0 other than 0.65, the default, the number of findings, some ids and the result of a gate can change. Take the line out to use the default.

### JMo's own copy of a tool comes before the one on `PATH`

v1.x ran the copy of a tool that `PATH` found first, and the one `jmo tools install` had put in `~/.jmo/bin` only when `PATH` had none. v2.0.0 looks in `~/.jmo/bin` first, for the release binaries, ZAP and OPA. If you keep a newer copy of such a tool on `PATH` and want JMo to use it, remove JMo's own from `~/.jmo/bin`. See [Which copy JMo runs](docs/TOOLS.md#which-copy-jmo-runs).

### Every tool gets a row: `scan-timings.json` v6

Each target's `scan-timings.json` is at `schema_version` 6. It has one row for **every requested tool**, including the ones that did not run. Each row is `ran`, `skipped:<reason>` or `failed:<reason>`, so a tool that was not installed, had nothing to read, or read zero files says so. v2 listed only the tools that ran, and those tools' fields changed:

| v2 | v6 |
|----|----|
| `status`, `timed_out`, `error_message` | `state` (`ran` / `skipped` / `failed`), `reason` (for example `timed out`, `not installed`, `no Dockerfiles`), `detail` |
| `duration` | `seconds` |
| `returncode` (`-1` for any failure) | `exit_code` (a failed run's own code, or `null` when there was none) |
| `output_file` | removed: the output is `<tool>.json` beside the document |
| (none) | `kept_findings`: on a failed row, what its runs that worked still found, counted before de-duplication ([What a scan records](docs/TOOLS.md#what-a-scan-records)) |
| (none) | `own_config`: the target's own configuration files that the tool read, `null` when it read none |
| (none) | `left_out`: what the tool said it did not check in the files it read, each with its file and why, `null` when it said nothing of the kind |

`.scan_metadata.json` loses `stubbed_tools` and gains `tool_runs`, the same rows for every target, and `target_folders`, the results folders that the scan wrote.

Two outcomes changed with it. A repository with no files outside the excluded directories now fails every tool that reads it (`failed:no files to scan`), where v1.x graded the tools a success. So does a tool whose own output reports 0 files examined (`failed:examined 0 files`), except opengrep run with `--baseline-commit`, which has nothing to read when the commit changed no file it scans (`skipped:no changed file opengrep reads since the baseline commit`).

`jmo report` reads a tool's output only when the target's `scan-timings.json` has a row for that tool that ran or kept findings. A target folder without that file (v1.0.x wrote none) is read whole, as before, but the findings of [removed tools](#removed-tools) are not reported. So is one v1.1.x wrote, whose rows name no `state`, with a warning per target naming its version, unless it lists no tools at all: a scan that failed before its tools ran leaves nothing to read by, so that folder's outputs are withheld.

A results directory that is used again keeps the target folders of the earlier scan. The report of a scan, which `jmo scan` and `jmo ci` make at their end, now holds only that scan's targets and names each folder that it leaves out. `jmo report` by itself reads every folder, and warns about those that the last scan did not write. This matters in two cases:

- **After an upgrade.** `--repo .` was `unknown` in v1.1.1, and is now named after its directory. If you scanned that way, a results directory from before the upgrade holds an `unknown` folder that can be deleted. Delete it if you run `jmo report` as its own step: it still reads that folder, and its gate can fail on it. The gate also fails on an output there that JMo has no adapter for, such as `semgrep.json`, whatever the file holds.
- **When several scans share one results directory.** The report and the gate of the last `jmo scan` or `jmo ci` now cover only its own targets. End with `jmo report <dir> --fail-on <severity>` to gate on all of them.

### One Docker image

There is one image, built from `Dockerfile`: `ghcr.io/jimmy058910/jmo-security:latest` and version tags such as `:2.0.0` (Docker Hub: `jmogaming/jmo-security`). It carries the 14 scanners plus OPA.

The `:fast`, `:slim`, `:balanced`, `:deep` and `:full` tags, and the tags with a variant suffix, are no longer built. Existing tags are not deleted, but they will never receive another update. Switch to `:latest` or a version tag.

### TruffleHog no longer verifies secrets

TruffleHog used to send each candidate secret to the service that issued it, to ask whether it
was live, and graded a live one HIGH. It no longer does unless `jmo.yml` asks:

```yaml
per_tool:
  trufflehog:
    verify: true
```

Every secret TruffleHog or Gitleaks reports is graded HIGH either way, so `--fail-on HIGH` still
stops on a leaked secret, verified or not; the tags say which. The `zero-secrets` policy blocks
verified secrets only, so without `verify: true` it passes.

Both secret scanners also read the repository's git history now, when it has a `.git` of its own
and is not a shallow clone. In CI, fetch the full history (`actions/checkout` with
`fetch-depth: 0`) to have secrets in deleted commits reported.

### History database

Scans no longer record a profile, so the history database has no `profile` column. Run `jmo history migrate` to drop it from an existing `.jmo/history.db`. You can also skip that step: the next scan that stores history drops the column itself. Findings are kept either way.

**Copy the database before you first use v2.0.0, if you may go back to v1.1.1.** After either of the two steps, v1.1.1 no longer works fully with the database. Where the database holds a scan, v1.1.1's `jmo history stats` fails, the ordinary text output of its `jmo history list` and `jmo history show` ends in a traceback, and it cannot store another scan there. Make the copy while no `jmo` command runs. Copy the database and, if they are there, the two files whose names are the database's full file name followed by `-wal` and `-shm`: for `history.db` these are `history.db-wal` and `history.db-shm`, and for a database named `audit.db` they are `audit.db-wal` and `audit.db-shm`. To go back, move the new files away and put the copies in their place.

`findings.json` `meta`, attestations and diff output no longer carry a profile either.

The database also gains a `scan_tool_runs` table: one row per target and tool, with its state, reason and seconds. `jmo history show <scan-id>` prints it. It is created the first time a scan stores into the database. Scans stored before then have no rows.

`jmo history optimize` now exits 1 when `VACUUM` or `ANALYZE` failed, for example because another program was writing to the database; v1.1.1 said that it was complete and exited 0. The `Security Score` column of `jmo trends analyze --export-csv` now holds the score from 0 to 100 that `jmo trends score` shows, where v1.1.1 wrote one from 0 to 10: change a chart or a threshold made for the old scale.

### Findings name their target, and every id changes

Each finding now carries `target`, the kind of target it was scanned from and the name of its results folder, which for a repository is the checkout's directory name: `"target": {"type": "repo", "name": "app-one"}`. A finding's id is derived from that target, so the same finding in two targets of one scan is two findings. Before, the second was dropped as a duplicate of the first, and two repositories' root `package-lock.json` were one dependency cluster.

- **Every finding id changes, once.** A suppression in `jmo.suppress.yml` that names a finding by its id stops matching, and `jmo diff` against a scan made before the upgrade reports every one of them as new and every old finding as not checked: it names no target, or the old scan has no record of the targets it checked ([Diff Guide](docs/DIFF_GUIDE.md#resolved-and-not-checked)). `jmo history diff` and `jmo trends compare` say the same of two such scans. `jmo trends analyze` and `jmo history trends` give no trend (`insufficient_data`) for a window whose first or last scan was stored before the upgrade; `jmo trends analyze --last N` can begin the window after it. A suppression by rule or by path does not depend on the id, but the next points name rules and paths that change.
- **Trivy's `ruleId` changes for misconfigurations and secrets.** v1.1.1 put the title there, such as `Image user should not be 'root'`. It is now Trivy's own id, such as `DS-0002`, or `github-pat` for a secret. A suppression whose `ruleId` is the title does not match, and no warning says so: use the `ruleId` that a new report shows. The `ruleId` that JMo gives Trivy's vulnerabilities, such as a CVE, has not changed. But a vulnerability that OSV-Scanner reports too can have OSV-Scanner's `ruleId` in the report, which can be another name for it.
- **Some paths change.** v1.1.1 handed its scanners a relative path when `--repo` was one, and took only the repository's full path off the paths that they reported. With `--repo app`, a finding could then have the path `app/Dockerfile`. v2.0.0 gives the path below the repository, `Dockerfile`, with [exceptions](docs/KNOWN_LIMITATIONS.md#two-files-can-get-one-path). A suppression with `path: app/Dockerfile` does not match that finding, and no warning says so: write `path: Dockerfile`. A `path` matches at any depth, so this entry also covers a `Dockerfile` in a folder below. Add the `ruleId` to cover only that rule.
- **An old results directory that v2.0.0 has reported on again can compare differently.** When v2.0.0's `jmo report` rewrites `summaries/findings.json` in a v1.x results directory, the findings in that file have new ids and name their target. The first point above then does not hold for that directory: `jmo diff` can match them, and can list an old finding as resolved when only its path changed.
- **Ids now change when a checkout directory is renamed**, because the directory's name is part of the id. Keep a repository's directory name stable between scans you mean to compare. For an image the name is its reference with the tag (`nginx:1.27` is `nginx_1.27`), so two tags of one image are two targets and share no id when the two names differ. When the two tags give different results-folder names, `jmo diff` between them shows the second tag's findings as new and the first's as not checked, "target not in the second scan".
- The target is not added to `location.path`. The target is `properties.target` on a SARIF result, a `target` column in `findings.csv` (before `path`), and a column in the dashboard.
- **`--k8s-namespace default` scans the namespace `default` only.** v1.1.1 scanned every namespace for it. A script that the v1.1.1 wizard wrote can hold it, because `default` was the wizard's suggested answer, and so can a workflow or a schedule of your own: leave the option out to scan every namespace.

### Schedules

Stored schedules (`~/.jmo/schedules.json`) lose their `profile`. An existing schedule still loads, its `profile` is ignored, and the command it generates no longer passes `--profile-name`.

A copy generated before the upgrade still passes the old flag and will fail. Regenerate it: `jmo schedule export <name>` for a CI workflow file, or `jmo schedule install <name>` for a local cron entry.

A GitLab export made before the upgrade can hold the address of a Slack webhook in plain text. The new export reads it from the CI/CD variable `SLACK_WEBHOOK_URL` instead (`SLACK_WEBHOOK_URL_2` for the second channel that sends; the head of the file lists them): define it as a masked variable, replace the old export in `.gitlab-ci.yml` instead of adding the new one at the end, and renew in Slack an address that was committed.

### `jmo trends developers` is removed

`jmo trends developers` and the wizard's "Top remediators" are gone, and nothing replaces them. Their ranking blamed today's working tree at the line a finding had in an older scan, so it credited people with findings they had not resolved. A script that runs `jmo trends developers` now gets an argument error, exit code 2. The wizard's trend menu has seven entries, and Back is 7.

---

## Scope

This migration starts from **v0.8.0** (2025-10). If you're on an earlier version (v0.3.x through v0.7.x), upgrade to v0.8.0 first — see [its release notes](https://github.com/jimmy058910/jmo-security-repo/releases/tag/v0.8.0) — then follow this guide.

This guide is evidence-based: every migration step below is grounded in a diff between `v0.8.0` and the current `v1.0.x` tree. If you hit a behavior change that isn't covered here, please [open an issue](https://github.com/jimmy058910/jmo-security-repo/issues/new).

---

## Am I affected?

Answer these three questions:

- **How do you install?** If Docker, see [Docker users](#docker-users). If pip, see [pip users](#pip-users).
- **Do you have a `.jmo/history.db` from v0.8.0?** No — history storage is new in v1.0.0. See [New features worth adopting](#new-features-worth-adopting).
- **Do you have CI pipelines calling `jmo scan` or `jmo ci`?** Re-read [CLI flag changes](#cli-flag-profile-selection-on-scan-and-ci) before bumping your image or package version.

---

## Breaking changes

### CLI flag: profile selection on `scan` and `ci`

Affected subcommands: `jmo scan`, `jmo ci`.

**Before (v0.8.0):**

```bash
jmo scan --repo . --profile balanced
```

v1.0.x renamed this selector to `--profile-name`, to free `--profile` for the boolean flag that enables timing collection (commit `ce4403e`). v2.0.0 then removed scan profiles entirely, so `--profile-name` no longer exists either.

**After (v2.0.0):**

```bash
jmo scan --repo .
jmo ci --repo . --fail-on HIGH
```

**What to do:** search your CI configs, Makefiles, and scripts for `--profile <name>` and `--profile-name <name>` used with `jmo scan` or `jmo ci`, and delete them. To run fewer tools, use `--tools` or `--skip-tools`. See [Upgrading to v2.0.0](#upgrading-to-v200).

---

## CommonFinding schema changes

The schema is additive — existing fields kept, new fields added. No field renames, no removals. If you parse findings JSON downstream, existing code continues to work.

New helpers in `scripts/core/common_finding.py`:

- `Severity.from_string(value)` — normalize tool-specific severity labels (`"INFORMATIONAL"`, `"NOTE"`, `"STYLE"`, etc.) to the canonical `CRITICAL/HIGH/MEDIUM/LOW/INFO` set.
- `TOOL_SEVERITY_MAPPINGS` — module-level dict for per-tool severity translation used by adapters.

If you wrote a custom adapter, consider adopting `map_tool_severity()` from the common module instead of hand-rolling severity normalization.

---

## History DB migration

**Clean break, not a migration.** `scripts/core/history_db.py` did not exist in v0.8.0 — the SQLite history feature ships fresh in v1.0.0.

If you're upgrading in place:

- You won't have a `.jmo/history.db` file. That's expected. The first v1.0.x scan creates it automatically.
- If you want backfill, re-run historical scans (or just accept that history starts fresh from your v1.0.x adoption date).
- The DB lives at `.jmo/history.db` by default. Docker users should mount the `.jmo/` directory to persist across container runs (`:latest` is the newest release, not 1.0.1):

  ```bash
  # Make .jmo first, writable by the image's user (uid 1000): one that Docker creates is root's
  mkdir -p .jmo
  docker run --rm \
    -v "$(pwd)/.jmo:/scan/.jmo" \
    -v "$(pwd):/scan" \
    ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan
  ```

No manual schema migration is required — the DB is versioned and auto-initialized on first use.

---

## Docker users

### Image reference

v0.8.0 was published as `jmo-security:v0.8.0`. v1.0.x uses the same registry but new tag format: the v1.0.1 release workflow names its full image `1.0.1-full`. The tag `:latest` is the newest release:

```bash
# Before
docker pull ghcr.io/jimmy058910/jmo-security:v0.8.0

# After
docker pull ghcr.io/jimmy058910/jmo-security:latest
```

### Registries (new)

v1.0.x is published to three registries simultaneously. Use whichever fits your environment:

- **GHCR (primary):** `ghcr.io/jimmy058910/jmo-security`
- **Docker Hub:** `jmogaming/jmo-security`
- **ECR Public:** `public.ecr.aws/m2d8u2k1/jmo-security`

GHCR is authoritative; the other two are replicated from it on each release.

---

## pip users

### Package metadata unchanged

Install/upgrade command is the same:

```bash
pip install --upgrade jmo-security
jmo --version  # prints JMo Security v1.0.1 for that release
```

When you upgrade to v2.0.0, use `pip install --upgrade "jmo-security[yara]"` to include YARA-X. The v1.x packages do not have this extra.

### New optional extras

```bash
pip install "jmo-security[mcp]"           # AI remediation (MCP server)
pip install "jmo-security[attestation]"   # SLSA attestation signing
```

These are new in v1.0.0. Base install still works without them.

---

## New features worth adopting

None of these are required for upgrading, but they're the reason v1.0 exists. Pointers for each:

### SQLite historical storage

Tracks scan history, deltas, and trends. Opt in by running any scan — the DB initializes automatically. Query via:

```bash
jmo history list
jmo history show <scan-id>
```

See [docs/HISTORY_GUIDE.md](docs/HISTORY_GUIDE.md).

### Machine-readable diffs

Compare two scan result directories and detect regressions:

```bash
jmo diff results-baseline/ results-current/ --format md > diff.md
```

See [docs/DIFF_GUIDE.md](docs/DIFF_GUIDE.md).

### Trend analysis (Mann-Kendall)

Statistical trend detection over scan history:

```bash
jmo trends analyze --branch main --last 10
```

See [docs/TRENDS_GUIDE.md](docs/TRENDS_GUIDE.md).

### Policy-as-Code (OPA)

5 built-in policies (zero-secrets, owasp-top-10, pci-dss, production-hardening, hipaa-compliance) plus custom policy authoring:

```bash
jmo ci --repo . --policy zero-secrets --fail-on-policy-violation
```

See [docs/POLICY_AS_CODE.md](docs/POLICY_AS_CODE.md).

### Automated scheduling

Recurring scans via GitHub Actions, GitLab CI, or local cron:

```bash
jmo schedule create --name weekly --cron "0 2 * * 1" --repos-dir ~/repos --backend gitlab-ci
jmo schedule export weekly > .gitlab-ci.yml
```

Before you use this GitLab export, change three things in it by hand:

- `--repos-dir` holds the path of the machine that made the export. Give one that the runner has, or replace the option with `--repo .` to scan the project that the job checked out.
- The image's entry point is `jmo`, not a shell. Replace the `image:` line with `image: {name: "ghcr.io/jimmy058910/jmo-security:latest", entrypoint: [""]}`.
- Change `sast:` to `sarif:`. This needs GitLab 19.2 or newer on the Ultimate tier. On other tiers the file is kept as an ordinary artifact (`paths:`).

See [docs/SCHEDULE_GUIDE.md](docs/SCHEDULE_GUIDE.md).

### Interactive setup wizard

First-time users: run `jmo wizard` for a guided walk-through (target selection, tool installation, first scan). New in v1.0.x.

### MCP server for AI remediation

Expose security findings to Copilot/Claude via the Model Context Protocol:

```bash
pip install "jmo-security[mcp]"
jmo mcp-server
```

See [docs/MCP_SETUP.md](docs/MCP_SETUP.md).

### Additional CLI commands

All new in v1.0.x:

- `jmo tools` — install, check, clean security tools
- `jmo validate` — pre-release validation scorecard
- `jmo build` — build management (internal; usually invoked by release pipeline)

Run `jmo <command> --help` for each.

---

## Post-upgrade checklist

- [ ] `jmo --version` prints `JMo Security v1.0.1` (or current)
- [ ] CI/CD configs updated: no `--profile <name>` or `--profile-name` on `scan` and `ci` subcommands
- [ ] Docker volume mount for `.jmo/` directory if you want persistent history
- [ ] First scan completes — history DB auto-creates at `.jmo/history.db`
- [ ] Verify Docker pull: `docker pull ghcr.io/jimmy058910/jmo-security:latest`

---

## Troubleshooting

If a scan fails after upgrade, check [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) first. For issues not covered there, open a GitHub Issue with:

- Output of `jmo --version`
- Output of `jmo tools check`
- The command that failed and its full output

---

**Last Updated:** August 2026 | **JMo Security v1.1.1**
