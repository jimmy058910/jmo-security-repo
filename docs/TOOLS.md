# Tools

`jmo scan` and `jmo ci` work from one list of scanners, the tool matrix below. There are no scan profiles: every scan considers the whole matrix, and the target decides which tools actually run. A Dockerfile linter has nothing to do in a repository without Dockerfiles, and a DAST scanner has nothing to do without a running application, so neither runs there.

To narrow the list:

- `--tools trivy opengrep` (or `--tools trivy,opengrep`) replaces the list for one run
- `--skip-tools zap` drops names from it
- a top-level `tools:` list in `jmo.yml` replaces it for every run that reads that file

`--tools` wins over `jmo.yml`, and `jmo.yml` wins over the matrix. Names split on commas and spaces. A name that is not in the matrix stops the scan before it starts, exit code 2, naming it, and a [removed tool](#removed-in-v200) says it was removed.

## The tool matrix

| Tool | What it finds | Targets | Runs on a repository when | Install |
|------|---------------|---------|---------------------------|---------|
| TruffleHog | Secrets: API keys, tokens, credentials, in the working tree and git history | Repository, GitLab | Always | Release binary |
| Gitleaks | Secrets, by a second rule set, in the working tree and git history | Repository, GitLab | Always | Release binary |
| Opengrep | Code-level flaws (SAST), many languages, by a rule bundle that ships with JMo and needs no network ([details](#opengrep)) | Repository, GitLab | A file in a language the bundle covers, or one `generic.yaml`'s rules read, is present | Release binary |
| Syft | Software bill of materials (SBOM) | Repository, image, GitLab | Always | Pinned release binary |
| Trivy | Vulnerable dependencies (dev dependencies included, offline) and misconfigurations on a repository; adds secrets on a container image | Repository, image, IaC, Kubernetes, GitLab | Always | Pinned release binary |
| Checkov | IaC misconfigurations: Terraform, CloudFormation (Kubernetes too, on a `--k8s-manifest` target) | Repository, IaC, GitLab | IaC is present | Isolated Python venv |
| Hadolint | Dockerfile problems | Repository, GitLab | Dockerfiles are present | Release binary |
| ShellCheck | Shell script bugs (unquoted expansions, unguarded `cd`) | Repository, GitLab | Shell scripts are present | Release binary |
| zizmor | GitHub Actions flaws: template injection, unpinned actions, dangerous triggers, credential persistence; archived or typosquatted pre-commit hooks | Repository, GitLab | Workflows, composite actions, a Dependabot config or a pre-commit config are present | Release binary |
| jmo-native | Next.js, Supabase and Firebase mistakes: a server secret behind a public env prefix, the Supabase `service_role` key or an LLM key in browser code, tables without Row Level Security, open Firebase rules ([details](#jmo-native)) | Repository, GitLab | JS/TS source, `.env` files, Firebase rules or Supabase migrations are present | Nothing: it is part of JMo |
| YARA-X | Malware patterns: web shells, hack tools, cryptominers, compromised npm packages ([details](#yara-x)) | Repository, GitLab | Always | The extra `jmo-security[yara]`, plus a rule bundle |
| OSV-Scanner | Vulnerable dependencies, read from lockfiles against an offline OSV database | Repository, GitLab | A lockfile is present | Release binary |
| ZAP | Web application vulnerabilities (DAST) | URL | Never: URL targets only | Extracted application, needs Java 17+ |
| Nuclei | Template-based vulnerability probes (DAST) | URL | Never: URL targets only | Release binary |

Versions are pinned in [`versions.yaml`](../versions.yaml), except YARA-X's, which is pinned in `pyproject.toml`, and jmo-native's, which is JMo's own. OPA is installed alongside these tools but is not one of them: see [Policy engine (OPA)](#policy-engine-opa).

## When each tool runs

Being in the matrix makes a tool eligible. Two things then decide whether it runs on a given target: the target type (next section) and, for seven tools on a repository, the target's content.

| Tool | Content it needs | Files it looks for |
|------|------------------|--------------------|
| Opengrep | Source in a language the rule bundle reads | `*.py`, `*.js`, `*.jsx`, `*.mjs`, `*.ts`, `*.tsx`, `*.java`, `*.go`, `*.rb`, `*.php`, `*.cs`, `*.c`, `*.cpp`, `Dockerfile` and the other names that `LANGUAGE_PATTERNS` in `scripts/core/rule_bundle.py` lists, one set per language, and the files that `generic.yaml`'s rules name by pattern (`*.bicep`, `*.component`, `*.hbs`, `*.html`, `*.mustache`, `*.page`, `*.page-meta.xml`, `*build.gradle`, any file or directory with `conf`, `nginx` or `vhost` in its name, and anything under a `sites-available/` or `sites-enabled/`). A tree with none of them is `skipped:no files in a language the rule bundle reads` |
| Hadolint | Dockerfiles | `Dockerfile` or Podman's `Containerfile`, alone or with a variant joined by `.`, `-` or `_` (`Dockerfile.dev`, `Dockerfile-dev`, `Dockerfile_prod`, `api.Dockerfile`, `prod-Dockerfile`), spelled with that case, but not a name whose last suffix says it is no Dockerfile: a document about one (`.md`, `.txt`, `.rst`, `.adoc`, `.html`), Docker's own `Dockerfile.dockerignore`, a template that renders one (`.j2`, `.jinja`, `.jinja2`, `.tmpl`, `.tpl`, `.template`, `.in`) or code (`.py`, `.sh`, `.bash`, `.ps1`). A `-` or `_` variant has no suffix of its own: `Dockerfile_test.go` and `Dockerfile-lint.yml` are not Dockerfiles. GitLab targets find the images they name in the same files |
| ShellCheck | Shell scripts | `*.sh`, `*.bash`, `*.ksh` |
| zizmor | GitHub Actions | `.github/workflows/*.yml` and `*.yaml` (the repository's own, not a subdirectory's), `action.yml` or `action.yaml` anywhere, `.github/dependabot.yml` or `.yaml`, `.pre-commit-config.yaml` anywhere (not `.yml`) |
| OSV-Scanner | Lockfiles | anywhere: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `pdm.lock`, `uv.lock`, `pylock.toml`, `go.mod`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`, `gradle.lockfile`, `pom.xml`, `packages.lock.json`, `packages.config`, `*.deps.json`, `pubspec.lock`, `mix.lock`, `renv.lock` |
| jmo-native | Web application code and config | anywhere: `*.ts`, `*.tsx`, `*.js`, `*.jsx`, `*.mjs`, a `.env*`, `*.env` or `*.env.example` file, `firestore.rules`, `storage.rules`, `database.rules.json`; at the repository root only: `supabase/migrations/*.sql` |
| Checkov | Infrastructure as code | `*.tf`, `*.tf.json`, `*.hcl`, or a YAML, JSON or `.template` file that holds the text `AWSTemplateFormatVersion` or `AWS::` anywhere in it (CloudFormation) |

When the content is absent, the tool is skipped for that target and contributes no findings. It is not an error. An IaC file target (`--terraform-state`, `--cloudformation`, `--k8s-manifest`) is itself the content, so Checkov always reads it.

On a repository, Checkov runs only when JMo finds one of the names or one of the two texts above, and by default it reads only Terraform (`.tf`, `.tf.json`, `.hcl`) and CloudFormation (`--framework terraform terraform_json cloudformation`). A `--framework` of your own in `per_tool.checkov.flags` is added to these. Every other framework it ships stays off there, even alongside a Terraform file that does trigger it, among them: secrets (195.8 s alone on one measured repository), Kubernetes, Dockerfiles, Helm charts, GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Bitbucket Pipelines, ARM, Bicep, Ansible and serverless configs. Gitleaks and TruffleHog already cover secrets; Trivy covers Kubernetes, Helm charts and Dockerfiles (Hadolint covers Dockerfiles too); zizmor covers GitHub Actions. No other JMo tool is dedicated to GitLab CI, CircleCI, Azure Pipelines, Bitbucket Pipelines, ARM/Bicep or serverless configs.

Given an IaC file target directly (`--terraform-state`, `--cloudformation`, `--k8s-manifest`), Checkov keeps every framework, so it still evaluates Kubernetes there. Helm was dropped rather than narrowed to: no helm binary exists on the host or in the image, and Checkov disables the framework without a word, so a chart-only repository triggering it read `ran` and found nothing.

Checkov runs from the directory it scans (`-d .`), or from a single IaC file's directory, so a relative path in `per_tool.checkov.flags` (`--external-checks-dir policies`, say) resolves against that directory, a different one for each target, not the directory jmo runs from: give such a path absolute.

Vendored trees are never content: `.git`, `node_modules`, `vendor`, `.venv` and `venv` are excluded before anything is looked for, and so is the results directory when it sits inside the scanned tree.

zizmor reads only the files JMo hands it, since it has no way to exclude a directory itself, and it runs offline, so its audits that call GitHub do not run ([Known limitations](KNOWN_LIMITATIONS.md#zizmor-runs-offline-so-its-online-audits-never-run)). A file it cannot read is named in the log at WARNING and left out, and the row stays `ran`; when it reads none of them (an `action.yml` that belongs to another framework, say) the row is `skipped:no workflow zizmor could read`, not `failed`. It also obeys the scanned repository's own configuration (`zizmor.yml` or `.github/zizmor.yml`, `.yaml` too), which can switch audits off: a scan warns, at WARNING (the default level), naming the file it reads. osv-scanner and Checkov do the same: osv-scanner reads an `osv-scanner.toml` beside each lockfile it is handed (not a parent's or a child's, and it has no flag that stops it), and the scan names each one with how many vulnerabilities and packages it ignores (`[[IgnoredVulns]]`, and the `[[PackageOverrides]]` with `ignore = true` or `vulnerability.ignore = true`); Checkov, run from the scanned directory (or a single IaC file's directory), reads a `.checkov.yaml` or `.checkov.yml` there, which can skip checks. So do three more: ShellCheck reads a `.shellcheckrc` or `shellcheckrc` from each script's directory and its parents (the scan names those inside the repository; one above it, or your own `~/.shellcheckrc`, also applies), and Hadolint (`.hadolint.yaml` or `.hadolint.yml`) and Trivy (`trivy.yaml` and `.trivyignore`) run from the scanned repository's root and read those there; Trivy scanning an image, an IaC file or a cluster runs from JMo's output folder, so a file in the directory you launch `jmo` from never applies. A relative path in their `per_tool` flags (a Trivy `--ignorefile`, a Hadolint `--config`) is read from there too, the repository or JMo's output folder; give an absolute path to name a file elsewhere. None is overridden, and each is named in a WARNING line (zizmor's moved from INFO to WARNING, which a default scan hides), as is Gitleaks' `.gitleaks.toml` ([Known limitations](KNOWN_LIMITATIONS.md#gitleaks-extends-a-repositorys-own-gitleakstoml)). Each file read is also recorded with the results: on the tool's row as `own_config` (the file, relative to the target, and what it says), in `findings.json`'s `meta.own_config` per target and tool, and in history, where `jmo history show` prints it under the row. A report with fewer findings than expected then says the repository asked for it. The HTML dashboard does not show it yet.

OSV-Scanner reads only the lockfiles JMo hands it (given a directory on Windows it finds none), and its run never downloads: it matches them against the offline databases in `~/.jmo/osv-db`. Call analysis is off (`--no-call-analysis=all`), so every vulnerable version is reported whether or not the code calls it, on any machine. A lockfile whose ecosystem has no database there is left out, and the row reads `failed:offline database missing`, naming the ecosystem and the lockfile; the other lockfiles are still read. So is a lockfile it cannot parse: the row fails naming it, and the others' findings are kept. A dependency installed from git is not checked: the row stays `ran`, and the scan and the report name the dependency, or the lockfiles that may hold it when JMo cannot read its name ([Known limitations](KNOWN_LIMITATIONS.md#a-dependency-installed-from-git-is-not-checked-for-known-vulnerabilities)). It reads `pom.xml` and `requirements.txt` for their direct dependencies only ([Known limitations](KNOWN_LIMITATIONS.md#osv-scanner-reads-pomxml-and-requirementstxt-for-direct-dependencies-only)). `jmo tools update` (and installing osv-scanner) fills `~/.jmo/osv-db` from OSV's own hosted zips, one ecosystem at a time (~280 MB across all eleven); the image never carries it, so a Docker container needs `jmo tools update` run once against a persistent volume ([Docker: osv-scanner's Offline Databases](DOCKER_README.md#osv-scanners-offline-databases)). A finding whose advisory has an id that starts with `MAL-`, as its main id or as an alias, names a known malicious package, and JMo rates it CRITICAL whatever the scanner says; this holds for every scanner, not only for this one.

### What a scan records

Every requested tool leaves one row per target, in `scan-timings.json`, in `.scan_metadata.json` and, when history is on, in the `scan_tool_runs` table (`jmo history show <scan-id>`):

| Row | Meaning |
|-----|---------|
| `ran` | It ran, its exit code was accepted and its output is beside the row. This does not say that JMo could read the output. When it could not, the report says so in a warning, in `SUMMARY.md` and in `meta.unread_outputs` ([Known limitations](KNOWN_LIMITATIONS.md#no-gate-passes-on-a-tool-output-that-jmo-could-not-read)). |
| `skipped:<reason>` | It did not apply: `needs --url`, `not for this target type`, `no Dockerfiles`, `no shell scripts`, `no GitHub Actions workflows`, `no workflow zizmor could read`, `no files in a language the rule bundle reads`, `no changed file opengrep reads since the baseline commit`, `no lockfile`, `no IaC files`, `no JS/TS, .env, Firebase rules or Supabase migrations`, or `not installed` under `--allow-missing-tools`. |
| `failed:<reason>` | It applied and failed: `not installed`, `timed out`, `no files to scan`, `examined 0 files`, `offline database missing`, `unaccepted exit code`, `no output`, and a few rarer ones. |

`failed:no files to scan` means the repository had no file outside the excluded directories, so no tool ran against it. `failed:examined 0 files` means the tool's own output reports that it read nothing. Opengrep reports that count (`paths.scanned`), and it is how a run that scanned nothing stops passing for a clean one. The exception is a run limited by `--baseline-commit`, which has nothing to read when the commit changed no file opengrep scans: that is `skipped:no changed file opengrep reads since the baseline commit`.

A failed row can still have contributed findings: OSV-Scanner beside a lockfile it could not read, or whose ecosystem has no database, and TruffleHog or Gitleaks whose git-history run failed while the working tree's worked. The row's `kept_findings` counts what its runs that worked reported, and those findings are in the report; the count is taken before de-duplication, so the report can hold fewer. It is null when no run of the row worked, and 0 when one worked and found nothing. A run worked when it succeeded and did not report 0 files examined. The target is then partial, whatever that run found, like one where another tool ran: its line names what failed and what was kept, the scan is stored in history with the row failed, and the target alone does not make the scan exit 1. Only a target where no run of any tool worked does.

The report reads the files of a failed row of which a run worked. One of them that it could not read fails a gate, like the file of a row that says `ran`.

A row's `left_out`, in the two files and not in the history, lists what a tool said it did not check in the files it read, each with its file and why (OSV-Scanner's dependencies installed from git), and is null when the tool said nothing of the kind.

ZAP and Nuclei are DAST scanners: they find vulnerabilities by exercising a **running application** over HTTP, so they run only on `--url` and `--urls-file` targets and never on a repository, where their row reads `skipped:needs --url`. Point them at a deployed or local instance:

```bash
jmo scan --url https://staging.example.com
jmo scan --url http://127.0.0.1:8080 --api-spec openapi.json
```

ZAP runs one automation plan per target, which JMo writes beside its output
(`.zap-plan.yaml`): it spiders the URL, or, with `--api-spec`, imports the OpenAPI
definition and sends its operations to `--url`; then it waits for the passive scan, runs
the active scan and writes `zap.json`. `per_tool.zap.timeout` is the plan's whole budget,
so zap stops and reports before JMo's timeout. It runs with a ZAP home of JMo's own,
`~/.jmo/zap-home`, which starts each run without the settings the last one stored, so a
scan neither reads nor changes your `~/ZAP`. ZAP allows one process per home, so a scan
with several URLs runs zap on them one at a time. The scan stays inside the URL you give, its
path included; `127.0.0.1` and `localhost` are one host there. Before a run that spiders,
JMo asks the URL once, following no redirect: when it answers with a redirect outside that
scope, zap still runs, and its row reads `partly audited` and names where the site went,
which zap did not attack ([Known limitations](KNOWN_LIMITATIONS.md#zap-does-not-follow-a-site-to-another-host-or-scheme)).

The remaining repository tools (TruffleHog, Gitleaks, Syft, Trivy, YARA-X) run on every repository scan. When the repository has a `.git` of its own, TruffleHog and Gitleaks read its history too and name the commit that added each secret; see [Known limitations](KNOWN_LIMITATIONS.md#secret-scanning-skips-git-jmo-and-vendored-trees).

Trivy's repository scan reads vulnerabilities (dev dependencies included, and offline: it never calls out to a package registry) and misconfigurations; its secret pass runs only on an image scan. A repository's secrets come from TruffleHog and Gitleaks, not Trivy.

A scan with several targets runs Trivy on them one at a time, whatever `--threads` says; the other tools still run side by side. Every Trivy run uses one cache directory (`TRIVY_CACHE_DIR`, `~/.cache/trivy` by default), and two at once lost rows: an image scan holds a lock on that cache, and a run that waited on it for more than a few seconds exited with no output. One at a time, a scan of six images on a warm cache took 10 to 17 seconds instead of 7. Two `jmo` processes sharing that directory are not coordinated.

## jmo-native

jmo-native is JMo's own check pack for Next.js, Supabase and Firebase applications (`scripts/core/native_checks.py`). It is plain Python with no rule engine, so it needs nothing installed, runs offline, and its version is JMo's own. It writes SARIF, and each finding carries its rule's CWE, which is what the compliance mappings read.

| Rule | Severity | CWE | What it reports | Files it reads |
|------|----------|-----|-----------------|----------------|
| `jmo.nextjs.public-env-holds-server-secret` | HIGH | CWE-540 | A variable with a browser-public prefix (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`) whose name looks like a server secret (`SECRET`, `SERVICE_ROLE`, `PRIVATE`, `ACCESS_TOKEN`, `_SK_`, `OPENAI`, `ANTHROPIC`, `STRIPE_SECRET`, `DATABASE_URL`, `SMTP_PASS`). A public variable is inlined into the browser bundle. Matched as the frameworks match it: upper case, and never inside a longer name (`INVITE_SECRET` is not `VITE_SECRET`) | `.env*`, `*.env` and `*.env.example` files, and all JS/TS source |
| `jmo.supabase.service-role-key-in-client-code` | HIGH | CWE-284 | The Supabase `service_role` key, or `process.env.SUPABASE_SERVICE_ROLE_KEY`, referenced from client code. That key bypasses Row Level Security | JS/TS source in client code (below) |
| `jmo.ai.llm-api-key-in-browser-code` | HIGH | CWE-798 | An LLM client constructed with `dangerouslyAllowBrowser: true`, which ships its API key to every visitor | all JS/TS source |
| `jmo.supabase.table-without-rls` | HIGH | CWE-862 | A `public`-schema table that Row Level Security is never enabled on, so Supabase's API serves every row to anyone holding the anon key | `supabase/migrations/*.sql` |
| `jmo.supabase.rls-without-policy` | LOW | none | Row Level Security enabled with no policy, which locks the table to every caller, the application included: often a mistake, sometimes intended | `supabase/migrations/*.sql` |
| `jmo.firebase.rules-open` | HIGH | CWE-862 | A Firebase security rule that allows any access unconditionally: an `allow` statement, for any of `read`, `write`, `get`, `list`, `create`, `update`, `delete`, with no condition (`allow read;`) or whose whole condition is `if true`. A statement runs from `allow` to its `;`, the `}` closing its block, a new line that starts another `allow`, `match` or `function`, or the end of the file, across lines, so `if true` continued by `&& request.auth != null` is not open, while `allow read: if true` with no `;` followed by `allow write: if request.auth != null` on the next line is. In the Realtime Database's rules, a `.read` or `.write` key set to `true` or `"true"`, at any depth | `firestore.rules`, `storage.rules`, `database.rules.json` |

How it reads them:

- **Client or server, by path from the scanned root.** A JS/TS file is client code when its path relative to the root starts with `app/`, `src/`, `components/`, `pages/` or `lib/` and contains none of `.server.`, `/api/`, `/server/`, `/actions/` or `supabase/functions/`. So `app/api/admin/route.ts` is server code, where the `service_role` key belongs, and a monorepo's `apps/web/src/...` is neither. The exception is `src/`, which is server code only on positive evidence: the root `package.json` is an object whose `dependencies` or `devDependencies` (each an object) name a server framework (`express`, `fastify`, `hono`, `koa`, `@nestjs/core`, `@hapi/hapi` or `restify`) and no browser framework (`next`, `vite`, `react-scripts`, `expo`, `react`, `react-dom`, `vue`, `@vue/cli-service`, `nuxt`, `svelte`, `@sveltejs/kit`, `@angular/core`, `gatsby`, `astro`, `@remix-run/react`, `solid-js`, `preact`, `parcel`, `webpack`, `esbuild`, `rollup`, `browserify`, `@rspack/core`, `@rsbuild/core` or `lit`), and even then `src/client/` and `src/public/` stay client code (a backend's frontend and its static scripts). Only the root's `package.json` decides, and a missing or unparseable one, or one naming no listed server framework (a backend on another framework included), leaves `src/` client code ([Known limitations](KNOWN_LIMITATIONS.md#jmo-native-reads-one-application-at-the-repository-root)).
- **Modules Next.js keeps off the browser are server code wherever they sit.** Next.js enforces each of these, so none can hide a real client reference: an App Router route handler (`route.ts`, `.tsx`, `.js`, `.jsx` or `.mjs` under `app/` or `src/app/`, but not below a folder whose name starts with `_`, which Next.js never routes), `middleware.ts` or `middleware.js` at the root or in `src/`, and `proxy.ts` or `proxy.js` there (Next.js 16's name for middleware), a module with an `import "server-only"` statement that starts a line outside every string (the build fails if client code does; the same text inside a string, a line of a multi-line template literal included, is not an import), and a module whose first statement is a `"use server"` directive. Any other module under those directories is client code.
- **Comments are not code.** `//` and `/* */` comments in JS/TS and in Firebase rules (`database.rules.json` included), `--` and `/* */` comments in SQL, and `.env` lines starting with `#` report nothing, so a comment naming `service_role` is not a finding. A `//` inside a string, such as a URL, is not a comment. A `'...'` or `"..."` string ends at its line's end, as JavaScript requires, so a stray quote (`Don't` in JSX text) affects one line, not the rest of the file.
- **A table's final state.** The migrations are applied in order, files by filename and statements as they appear: `create table`, `alter table ... enable` or `disable row level security`, `drop table`, `create policy` and `drop policy`. What is left at the end decides. A table secured in a later migration reports nothing; one whose Row Level Security a later migration disables reports, and so does one whose last policy is dropped; a dropped table does not. A `drop table` inside a string literal or a dollar-quoted body is ignored. In a function body or a string it never runs, but an anonymous `DO $$ ... $$` block does run, so a table dropped only inside one still reads as present, and is reported if its Row Level Security is not on. A finding points at the `create table` line that made the table, the latest one after a drop. Only `public`-schema tables are checked: an unqualified name is `public`, `private.notes` or `auth.users` is skipped, and each table is its schema and name, so `private.orders` never stands in for `public.orders`.
- **What it skips.** The vendored trees every tool skips (`.git`, `node_modules`, `vendor`, `.venv`, `venv`), Next.js's build cache `.next`, and the results directory.
- **No secret reaches a finding.** The public-env rule reads only a `.env` line's name, left of its first `=` (or of its first `:`, in the `KEY: value` form), and reports that name, never any part of the value.

Each check is a pattern over source or config, not a proof, so its findings carry confidence MEDIUM.

## Opengrep

Opengrep is JMo's code scanner. It replaced Semgrep in v2.0.0 ([upgrading](../UPGRADE.md#semgrep-is-replaced-by-opengrep)). It reads the rule bundle in `scripts/jmo_rules/` and nothing else, so a scan makes no network call to fetch a rule and gives the same answer offline. What the bundle holds, where each rule came from and how to rebuild or replace it: [RULE_BUNDLE.md](RULE_BUNDLE.md).

- **Which rule files.** One per language the repository has, plus `generic.yaml`, which is always loaded. TypeScript selects the JavaScript rules as well, because opengrep runs them on `.ts`. A repository with no file in a language the bundle reads, and none that only `generic.yaml`'s rules read (an nginx config, Bicep, Handlebars, Visualforce), is `skipped:no files in a language the rule bundle reads`, not `ran` with 0 findings. `generic.yaml` also holds two catch-all rules (a shell reverse shell and a bidirectional control character) that apply to every file. They are not run on a tree that is skipped, since opengrep does not start on it: a repository of only a README, a Makefile or plain text gets no scan from them.
- **Your own rules.** `per_tool.opengrep.configs` in `jmo.yml` replaces the bundle: each entry is a rule file or a directory, and a relative path is read from where `jmo` runs. `per_tool.opengrep.flags` adds flags. A registry config (`auto`, or a `p/...` pack) is passed through and fetches its rules over the network, which the bundle never does (measured on opengrep 1.32.0 and 2.0.0: `--config p/python` loaded 151 rules online).
- **What it skips.** Opengrep has an ignore list of its own, and it applies on top of JMo's exclusions ([Known limitations](KNOWN_LIMITATIONS.md#opengrep-also-skips-tests-build-output-and-vendored-code)).
- **Finding ids.** The tool's name is part of every finding id, so every SAST finding id changed once, when opengrep took over.

## YARA-X

YARA-X matches files against YARA rules. It replaced yara (yara-python and ReversingLabs' rule bundle) in v2.0.0 ([upgrading](../UPGRADE.md#yara-is-replaced-by-yara-x)). Its engine is the `yara-x` Python package, which the extra `jmo-security[yara]` installs; `jmo tools install yara-x` fetches the rules.

- **The rules.** [signature-base](https://github.com/Neo23x0/signature-base), pinned by commit and checked by sha256 before anything is unpacked: web shells, hack tools, cryptominers and compromised npm packages among them. Only rules under its Detection Rule License 1.1 are installed. At the current pin that is 5,696 rules in 719 files; 209 rules are left out, and `manifest.json` beside the rules names each one and why ([Known limitations](KNOWN_LIMITATIONS.md#yara-x-runs-only-the-rules-jmo-may-redistribute)). The license file travels with them.
- **Each finding names its rule's author**, and the rule's reference when it has one, in the finding's context and its message. The license requires it of every match.
- **What it reads.** Every file in the tree, vendored trees included: `node_modules`, `vendor`, `.venv` and `venv`, which every other scanner but Syft skips, because a compromised dependency can be found nowhere else. It skips `.git` and the results directory when that sits inside the scanned tree. A symlinked file is counted, not followed, and a file over 50 MB is counted, not scanned; the run's summary says how many of each ([Known limitations](KNOWN_LIMITATIONS.md#yara-x-does-not-follow-symlinks)).
- **Your own rules.** `per_tool.yara-x.rules_path` in `jmo.yml` replaces the bundle: a rule file or a directory of them.
- **In the Docker image.** The image carries the rules in `/opt/jmo/yara-rules`, outside `~/.jmo`, so a volume on `~/.jmo` does not hide them. A `~/.jmo/yara-rules` that exists, from `jmo tools install yara-x` run in a container with that volume, is read instead ([Known limitations](KNOWN_LIMITATIONS.md#in-docker-a-jmo-volume-holding-older-yara-x-rules-overrides-the-images)).
- **Finding ids.** The tool's name is part of every finding id, so every YARA finding id changed once, when YARA-X took over.

## Target types

| Target | Flags | Tools that run |
|--------|-------|----------------|
| Repository | `--repo`, `--repos-dir`, `--targets`, `--tsv` | TruffleHog, Gitleaks, Syft, Trivy, YARA-X; Opengrep, Hadolint, ShellCheck, zizmor, OSV-Scanner, jmo-native and Checkov when their content is present |
| Container image | `--image`, `--images-file` | Trivy, Syft |
| IaC file | `--terraform-state`, `--cloudformation`, `--k8s-manifest` | Trivy (`trivy config`), Checkov |
| URL | `--url`, `--urls-file` | ZAP, Nuclei |
| Kubernetes cluster | `--k8s-context`, optionally with `--k8s-namespace` or `--k8s-all-namespaces` | Trivy (`trivy k8s`) |
| GitLab | `--gitlab-repo` (token from `--gitlab-token` or `GITLAB_TOKEN`) | The repository tools on the clone. When a requested tool reads an image (Trivy, Syft), each container image the clone names is then an image target of its own, pulled from its registry mid-scan and scanned as `--image` scans it, into `individual-images/<group>_<repo>__<image>/`; otherwise one INFO line says how many were found. The images are read from each Dockerfile's `FROM` instructions, the `image:` of each service that has no `build:` (compose builds that one) in a `docker-compose*` or `compose*` file, `.yml` or `.yaml`, and the `containers` and `initContainers` of each Kubernetes manifest: a YAML document with an `apiVersion` and a `kind`, whatever the file is called and whatever its kind is, read at its `spec` (a Pod), at `spec.template.spec` (a Deployment, StatefulSet, DaemonSet, Job, ReplicaSet or any other kind with a pod template) or at `spec.jobTemplate.spec.template.spec` (a CronJob). A compose file or manifest under `node_modules`, `vendor`, `.venv`, `venv` or `.git` is not read. A build argument (`FROM $BASE`), a build stage and `scratch` are skipped, a value that is not an image reference (`FROM {{ base }}`) is named, file and line, in a WARNING and skipped, and an image the scan already scans is scanned once. One no registry serves is a `failed` image row |

Targets combine in one run: `jmo scan --repo . --image myapp:latest` scans both, each with its own tools.

## Installation

The [Docker image](DOCKER_README.md) carries every tool in the matrix plus OPA, so it needs no installation. For a native install:

```bash
jmo tools install   # the matrix plus OPA, skipping what is already installed
jmo tools check     # what is installed, at which version, and what is missing
```

| Tool | How `jmo tools install` installs it | Where it goes |
|------|-------------------------------------|---------------|
| TruffleHog, Gitleaks, Opengrep, Syft, Trivy, Hadolint, ShellCheck, zizmor, OSV-Scanner, Nuclei | Pinned release binary from GitHub | `~/.jmo/bin/` |
| Checkov | Pinned PyPI package in a virtual environment of its own, so its dependencies cannot conflict with JMo's | `~/.jmo/tools/venvs/<tool>/` |
| YARA-X | A pinned rule bundle (signature-base, only its rules under the Detection Rule License 1.1; `manifest.json` beside them lists every rule left out and why). The engine, `yara-x`, does not come with this command: it is the extra `jmo-security[yara]`, pinned in `pyproject.toml` | rules in `~/.jmo/yara-rules/` (the Docker image carries its own, [below](#yara-x)) |
| ZAP | Pinned cross-platform release archive, extracted | `~/.jmo/bin/zap/` |
| jmo-native | Nothing to install: it is part of JMo and runs on JMo's own Python. `jmo tools check` lists it at JMo's version; `jmo tools install jmo-native` and `jmo tools update jmo-native` say it is built in | inside JMo |
| OPA | Pinned release binary | `~/.jmo/bin/` |

Platform differences:

- **Opengrep has no Windows arm64 build.** On Windows, `jmo tools install` fetches the x86_64 one whatever the architecture.
- **Opengrep on Windows is a zip**: `opengrep.exe` and the DLLs it loads. `jmo tools install` puts them side by side in `~/.jmo/bin`, since the exe does not start without them.
- **zizmor has no Windows arm64 build.** On Windows, `jmo tools install` fetches the x86_64 one whatever the architecture, as it does for Hadolint and ShellCheck.
- **ZAP needs Java 17 or newer** at runtime, which `jmo tools install` does not provide. Install it yourself (`winget install Microsoft.OpenJDK.17`, `sudo apt-get install default-jre-headless`, or `brew install openjdk@17`); `jmo wizard` offers to do it for you.
- **YARA-X without rules finds nothing.** If the rule bundle download fails, the install reports failure rather than leaving a scanner that silently matches nothing. To use your own rules, set `per_tool.yara-x.rules_path` in `jmo.yml`.

Every tool installs natively on Windows, Linux and macOS. For installing a tool by hand, see [MANUAL_INSTALLATION.md](MANUAL_INSTALLATION.md).

### Which copy JMo runs

A machine can hold more than one copy of a tool. Scans and `jmo tools` use the first of these:

1. the one in JMo's isolated virtual environment (Checkov)
2. JMo's own copy in `~/.jmo/bin/` (the release binaries, ZAP and OPA)
3. the first one on `PATH`

An entry of `PATH` that is empty, relative (`.`, `tools`) or under `/proc` is not searched, and `jmo` names it on standard error: put the absolute folder on `PATH` instead. On Windows an empty entry is left out without being named. A copy whose own path leads through `/proc`, itself or by a symbolic link, counts as not there, on `PATH` and in every other folder that this section names.

So a copy that `jmo tools install` made is used even when `PATH` holds another, older or newer. When JMo reads an older version than the pinned one from its copy, `jmo tools update` replaces it. `jmo tools check` shows such a scanner as outdated. For OPA it prints only the version in use: `jmo tools check opa` and `jmo tools check --json` say that it is outdated.

On Linux and macOS, a file in `~/.jmo/bin/` without permission to run is passed over when `PATH` holds the tool. When `PATH` holds none, that file is still found, and `jmo tools check` reports a release binary as not ready. ZAP can still read as ready, because its version is read from a file. ZAP is an exception in one case: when `~/.jmo/bin/zap/zap.sh` has no permission to run and `PATH` holds ZAP only as `zap`, and not as `zap.sh`, a scan and `jmo tools` still take that script. On Windows, JMo's own copy is used when the file is there ([Known limitations](KNOWN_LIMITATIONS.md#on-windows-jmo-uses-its-own-copy-of-a-tool-even-when-you-may-not-run-it)).

When none of the three has the tool, `jmo tools` also looks in `~/.local/bin/`, in `/usr/local/bin/` and, for ZAP, in `~/zap/`, `/opt/zaproxy/` and `/usr/share/zaproxy/`. A scan does not. So `jmo tools check` can show a tool as installed that a scan does not find: put its folder on `PATH`.

An install or update of a release binary that fails leaves the program in `~/.jmo/bin/` as it was. (Opengrep on Windows comes with DLLs, which are replaced before it and not put back, so it may then not start: [Known limitations](KNOWN_LIMITATIONS.md#on-windows-an-opengrep-install-that-does-not-finish-can-leave-a-mix-of-two-versions).) One that works puts a new file there. When the tool's name is a symbolic link, the link is replaced, and what it led to is not changed. A folder where the program has to go makes the install fail, and the message names it.

ZAP is a folder, `~/.jmo/bin/zap/`, and an install or update of it that fails leaves the ZAP that was there too, unless it cannot put the old one back. That one then lies whole in `.jmo_earlier_zap` beside the folder until the next install, or `jmo tools install zap --force`, puts it back; an install that is killed at the wrong moment leaves the same ([Known limitations](KNOWN_LIMITATIONS.md#a-zap-install-that-is-killed-can-leave-no-zap-until-the-next-one)). The new ZAP is unpacked beside the old one. JMo looks for the launcher and the version in the unpacked folder, and only then gives it the place of the old one. A link, a file or a folder with no ZAP in it at that name is refused before the download and stays as it is.

When JMo will run another copy than the one just installed, the install says which, and it says so when JMo could not tell.

To use another copy, put it on `PATH` and remove JMo's: `rm ~/.jmo/bin/trivy`, for example, or the folder `~/.jmo/bin/zap/` for ZAP. No setting chooses a tool's path. `jmo tools check --json` gives the path in use as `binary_path`.

## Policy engine (OPA)

[Open Policy Agent](https://www.openpolicyagent.org/) evaluates policy-as-code: the Rego policies in `policies/`, `jmo policy ...`, and `jmo report --policy`. It runs in the report phase against findings that the scanners have already produced. It scans nothing, so it is not in the matrix and `--tools` cannot select it.

It is still part of every installation, because policy evaluation is on by default (`policy.auto_evaluate: true` in `jmo.yml`):

- `jmo tools install` installs OPA with the scanners.
- `jmo tools check` lists the scanners in its table and OPA on its own "Policy engine" line below it.
- The Docker image includes it.

See [POLICY_AS_CODE.md](POLICY_AS_CODE.md) for writing and applying policies.

## Removed in v2.0.0

These tools are no longer installed, run or parsed. A `per_tool` block for one of them in `jmo.yml` has nothing left to configure, and loading the file logs one warning that names it. Naming one in `--tools`, `--skip-tools` or `tools:` is a usage error (exit code 2) that says it was removed. The findings of an output that one of them left in a v1.x results directory are not reported: `jmo report` says that they are missing, and a gate on that report does not pass ([Known limitations](KNOWN_LIMITATIONS.md#outputs-of-scanners-that-jmo-no-longer-has-are-not-reported-and-no-gate-passes-on-them)).

| Tool | What it did | Why it was removed |
|------|-------------|--------------------|
| kubescape | Kubernetes hardening checks | Trivy's config scan covers the same ground, and kubescape fetched its rules at scan time |
| semgrep | Code-level SAST, rules fetched from the Semgrep registry at scan time | Replaced by [Opengrep](#opengrep), which runs a rule bundle that ships with JMo instead of fetching rules at scan time. Its findings have new ids |
| yara | Malware patterns, through yara-python and ReversingLabs' rule bundle | Replaced by [YARA-X](#yara-x) and signature-base's rules. The bundle matched nothing on nine test targets and a 24,942-file `node_modules`, and the Docker image never carried rules, so yara could match nothing there. Its findings have new ids |
| semgrep-secrets | Semgrep with secret-detection rules | It scanned 0 files; TruffleHog and Gitleaks read secrets |
| bandit (as a scanner) | Python SAST | Its results were dominated by `.venv` noise; Opengrep's Python rules cover the ground |
| trivy-rbac | Kubernetes RBAC checks | Its output was identical to Trivy's config scan |
| gosec | Go SAST | It examined 0 files on every run: it loads packages through the `go` command, and neither the image nor `jmo tools install` provides Go. Providing it meant ~58-72 MB of Go in the image and module and toolchain downloads during a scan. Opengrep's Go rules cover Go |
| grype | Vulnerable dependencies, against Anchore's database | On two real applications every dependency finding it made was also reported by OSV-Scanner or Trivy, none by grype alone, and its database is 3.2 GB on disk. Known-vulnerable GitHub Actions, which only grype reported, are not reported offline now: see [Known limitations](KNOWN_LIMITATIONS.md#a-known-vulnerable-github-action-is-not-reported-offline) |
| checkov-cicd | Checkov on CI/CD pipelines | Folded into Checkov, which never actually read `.github/workflows` under JMo (its `.git` exclusion also matched `.github`, #1313); Checkov's repository run was then narrowed to Terraform and CloudFormation only ([above](#when-each-tool-runs)), dropping its other CI/CD and secrets frameworks there. zizmor now audits workflows |

Each tool below was never installable on Windows, not a repository scanner, a duplicate of a kept tool, or abandoned upstream:

| Tool | What it did |
|------|-------------|
| noseyparker | Secrets scanning |
| prowler | Cloud account auditing (AWS, Azure, GCP) |
| akto | API security testing |
| scancode | License and copyright detection |
| cdxgen | SBOM generation |
| dependency-check | Dependency vulnerability scanning (OWASP) |
| horusec | Multi-language SAST |
| falco (with falcoctl) | Runtime threat detection |
| afl++ | Coverage-guided fuzzing |
| mobsf | Mobile application security |
| lynis | Host hardening audit |

Bandit is still this repository's own pre-commit hook and lint step. Only bandit as a JMo scanner is gone.

The `jmo.yml` keys, CLI flags and Docker tags that went with scan profiles are listed in [UPGRADE.md](../UPGRADE.md#upgrading-to-v200).
