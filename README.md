# scanx

A static application security scanner you run from the command line or in CI.
It finds:

- **Vulnerabilities in your code (SAST)**: pattern and taint rules that follow
  user input to dangerous calls, across files, for JavaScript / TypeScript, Go,
  Java, PHP, C# (including Razor and Web Forms views), Kotlin, Python and Ruby.
- **Leaked secrets**: API keys, tokens, private keys and hardcoded credentials,
  in any text file.
- **Insecure configuration**: Dockerfiles, YAML, JSON, TOML, XML and
  `.properties` files.
- **Vulnerable dependencies (SCA)**: lockfiles matched offline against the OSV
  advisory database.

![scanx reporting a SQL injection, a command injection and a hard-coded secret in a small Express app](docs/assets/scan-demo.svg)

If scanx is useful to you, a star on GitHub helps other people find it.

scanx never executes the code it scans. A plain scan makes no network calls;
the network is used only by features you turn on: `scanx sca update`
(advisory download), `--ai` triage, `--email`, and scan history when its
PostgreSQL database is on another host.

## Quick start

Node `>=20` is required.

```sh
# scan the current project without installing anything
npx @scanx-sec/cli scan .

# or install the `scanx` command
npm install -g @scanx-sec/cli
scanx scan /path/to/your/project
```

To run from source instead (git is also needed):

```sh
git clone https://github.com/DevLink-Tech-Academy/scanx.git
cd scanx
npm install
npm run build

node packages/cli/dist/main.js scan /path/to/your/project
```

The scan prints each finding with its file, line, rule, and a suggested fix,
then exits `1` if anything is at or above the failure threshold (`high` by
default). Nothing else is needed: no database server, no account, no
network. Each scan is also recorded in a small built-in database under
`~/.scanx/history`, so `scanx history list` and `scanx history diff latest`
work straight away (see [Scan history](#scan-history)).

To type `scanx` instead of the long path, use `npx scanx` from inside the
clone, or add a shell alias for `node /path/to/scanx/packages/cli/dist/main.js`.

## Documentation

| | |
|---|---|
| [User guide](docs/user-guide.md) | Install, first scan, reading results, configuration, CI, history, triage, troubleshooting |
| [Rule authoring](docs/rule-authoring.md) | Writing your own rules and fixtures |
| [Coverage](docs/coverage.md) | Every vulnerability category, with rule ids per language |
| [Organisation scanning runbook](docs/operations/org-scanning-runbook.md) | Scan queue, worker service, webhooks, CI gates |
| [Server setup](docs/operations/SERVER-SETUP.txt) | Step-by-step scan server install |
| [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) | |

The rest of this README is the command and feature reference.

## Scanning

```sh
scanx scan [path]                       # defaults to "."
  --analyzers <list>                    # comma-separated: secrets,sast,sca
  --format <format>                     # console (default) | json | sarif | pdf
  --output <file>                       # write the json / sarif / pdf report to this file (required for pdf)
  --fail-on <severity>                  # critical | high | medium | low | info
  --fail-on-new                         # fail only on findings absent from the main branch's latest recorded scan
  --strict                              # treat scanner degradation as a failure (exit 2)
  --config <file>                       # central config instead of the repo's scanx.yaml
  --no-record                           # do not record this scan in scan history
  --require-history                     # exit 2 when the scan cannot be recorded (CI)
  --branch <name>                       # branch to record under (detached CI checkouts)
  --scan-id-file <file>                 # write the recorded scan's id to this file
  --email | --email-to <address>        # email the PDF report (--require-email: exit 2 if it cannot be sent)
  --ai                                  # enable AI-assisted triage for this run (needs scanx.yaml's ai: block)
```

### Dependency vulnerabilities

```sh
scanx sca update [path]                 # download the OSV advisory database (the only network access)
  --ecosystems <list>                   # subset of npm,PyPI,Go,Packagist,Maven,NuGet
```

With `sca.enabled: true` in `scanx.yaml` (or `--analyzers ...,sca`), a scan
matches every lockfile it finds — package-lock.json, pnpm-lock.yaml, yarn.lock,
requirements*.txt (exact pins), poetry.lock, go.mod / go.sum, composer.lock,
pom.xml, gradle.lockfile, packages.lock.json (else, for NuGet, the .csproj /
.fsproj / .vbproj PackageReference items, Directory.Packages.props and
packages.config) — against that database offline,
and reports `sca.<ecosystem>` findings at the dependency's line, naming the
advisory and the first fixed version. Severity comes from the advisory's CVSS
v3 score. `sca.dbPath` (default `~/.cache/scanx/osv`) and `sca.feedUrl` are
configurable; lockfiles under test directories are skipped.

Limits: only versions a file pins are checked — package-lock v2/v3 (v1 is
not supported), exact `==` requirements pins (`-r` / `-c` includes are
followed), versions declared in pom.xml (no parent / BOM / transitive
resolution), go.mod after its `replace` directives (not the Go standard
library). An advisory without a CVSS v3 score takes its database label, else
medium; malicious-package (`MAL-`) records are critical. Records that alias
each other (PYSEC / GHSA / GO ids for one CVE) are one finding. If the
database has no data for any ecosystem a scan needs, the sca analyzer is
reported degraded (and `--strict` fails) rather than passing silently.

Exit codes: `0` clean/passed, `1` findings at or above `--fail-on` (default:
`high`, see `scanx.yaml`), `2` a fatal/usage error, or a degraded scan when
run with `--strict`.

Output formats:

- **console** (default): human-readable, colored, includes the taint trace
  for interprocedural findings.
- **json**: the stable v1 contract (`{version, failed, exitCode, degraded,
  failOn, findings, stats, summary}`) — scripts and CI should parse this,
  not the console text.
- **sarif**: SARIF 2.1.0, for GitHub code-scanning upload (`github/codeql-action/upload-sarif`
  or equivalent) or any other SARIF consumer. One `reportingDescriptor` per
  fired rule, one `result` per finding, `partialFingerprints.scanxFingerprint`
  set to the same stable fingerprint the baseline system uses (so GitHub's
  dedup and scanx's own baseline agree on identity), and interprocedural
  findings carry their trace as `codeFlows[0].threadFlows[0].locations`.
- **pdf** (optional, needs `--output <file>`): a printable scan report laid out
  like a Checkmarx report — scan information and settings; results distribution
  by status (new / recurrent / fixed against the previous recorded scan, when
  scan history is on) and by analyzer, with a chart; a result summary per
  vulnerability type linking to its details; root-cause groups; the 10 most
  vulnerable files; then every finding with its categories (CWE / OWASP),
  recommendation, source and destination, and code snippet. The exit code is
  the same as for any other format.

Other commands:

```sh
scanx config init [path]      # writes a starter scanx.yaml
scanx baseline create [path]  # accepts all current findings into .scanx-baseline.json
scanx rules list [path]       # lists discovered rules (built-in pack + repo .scanx/rules/**)
scanx rules lint [path]       # validates rule packs, reports lint errors
scanx rules test [path]       # checks rule-fixture "expect-finding" annotations
```

### Secrets in test code and name-shaped values

The secrets analyzer scans test code too (a real credential committed in a test
is still leaked) but reports it at `secrets.testSeverity` (default `low`) with
`metadata.testCode: true`. Test code is a file under a `sast.testDirs` directory
(default `test`, `tests`, `__tests__`, `__mocks__`, `spec`, `testdata`) or a
`fixtures` directory, a `.test.` / `.spec.` file, or a file named by its
language's test convention (`FooTest.java`, `FooIT.java`, `a_test.go`). SAST's
scope is unchanged; only `java.hardcoded-credential` skips `fixtures/` (synthetic
test data the secrets analyzer already reports at the test severity).
Values assigned to credential-named identifiers that are names rather than
secrets — route paths, dotted identifiers, UPPER_SNAKE names, file paths — are
skipped by `secrets.valueAllowPatterns` (regular expressions; a list replaces the
default). Shell / template expansions (`${VAR}`, `$(cmd)`, `{{ var }}`,
`%(name)s`, `#{expr}`) are placeholders, and a private-key header counts only
with a literal key body.

```yaml
secrets:
  testSeverity: low
  valueAllowPatterns: ['^(/[\w.{}-]{1,24}){2,}/?$', '^[a-z0-9_]+(\.[a-z0-9_-]+)+$']
```

### Suppressing a finding inline

```
const key = "..."; // scanx-ignore: secrets-aws-access-key demo fixture only
```

A reason is required after the rule id (or `all`); a bare `scanx-ignore:
ruleId` with no reason is left un-suppressed and surfaces a warning instead
of silently disappearing.

### AI-assisted triage (optional)

Disabled by default. Enable in `scanx.yaml`:

```yaml
ai:
  enabled: true
  provider: claude          # claude | openai-compatible
  model: claude-opus-5      # optional
  baseUrl: https://...      # required for openai-compatible
  batchSize: 10
  timeoutMs: 60000
  demoteBelowConfidence: 0.3  # optional: demote low-confidence findings to info
```

`--ai` forces `ai.enabled = true` for a single run without editing the
config. The API key is read from the environment, never from config:
`ANTHROPIC_API_KEY` for `provider: claude`; `SCANX_AI_API_KEY` /
`OPENAI_API_KEY` / `DEEPSEEK_API_KEY` (first one set wins) for
`provider: openai-compatible`. A missing key degrades to a warning — triage
is skipped, the scan still runs.

## Scan history

Every `scanx scan` is recorded, fully normalised (scans, findings, trace
steps, metadata, root-cause groups and per-project issues), in scanx's own
schema `scanx`, which scanx creates and upgrades itself on first use.

Where it is recorded:

- **By default, a built-in database**: PostgreSQL running inside scanx
  ([PGlite](https://pglite.dev)), stored in `~/.scanx/history`. No server, no
  credentials, nothing to install. Move it with `history.path` in
  `scanx.yaml` or `SCANX_HISTORY_PATH`. The first scan takes a few seconds
  longer while the database is created.
- **A PostgreSQL server**, when you set `SCANX_DB_URL` (or `history.dbUrl`),
  e.g. `postgres://user:password@host:5432/db` — set it in the environment,
  not in the config file — or name the server with `history.host` /
  `history.port` / `history.database` in `scanx.yaml` (the unset ones come
  from `PGHOST` / `PGPORT` / `PGDATABASE`, else `localhost:5432`, database
  `postgres`; the user and password from `PGUSER` / `PGPASSWORD` or a pgpass
  file).

The built-in database serves one scanx process at a time: a second scan on
the same machine waits a few seconds for the first, and it cannot be shared
between machines. Use a PostgreSQL server for shared history (CI gates with
`--fail-on-new` across runners, team triage); the scan queue and `scanx
worker` require one. Both run exactly the same SQL.

Opt out with `history.enabled: false`, `SCANX_HISTORY=off`, or `--no-record`
for one scan. If the database cannot be reached the scan still runs and
reports as usual: a short note for the local default, a warning for an
explicit URL (passwords are always masked); `--require-history` makes that
exit code 2 instead.

Each scan stores the project (normalised git remote, else the folder name;
`history.project` overrides), the repository id (`history.repoId` /
`SCANX_REPO_ID` override) and root commit, the branch (`--branch` overrides a
detached CI checkout), commit, and the commit's committer and author names and
emails — personal data, kept only in your own database (with the built-in
database: a folder in your home directory, readable by your user account).

```bash
scanx history list [--branch b] [--committer ada]   # recent scans, new / fixed counts
scanx history show latest                            # one scan (id, latest, latest:<branch>)
scanx history diff latest                            # new / fixed vs the previous scan
scanx history trend --by rule --last 30              # findings over time
scanx history issues --state open                    # distinct issues, first / last seen
scanx history export 42 --format sarif               # the report exactly as the scan printed it
scanx history export latest --format pdf --output report.pdf   # a recorded scan as a PDF
scanx history migrate                                # create / upgrade the tables
```

CI gate: `scanx scan --fail-on-new` fails only on findings whose fingerprint
is not in the latest recorded scan of the project's main branch (`main`, else
`master`; `history.mainBranch` overrides), and lists them (`newSinceMain` in
JSON output). With no main-branch scan yet it passes with a warning.

```yaml
# GitHub Actions
- run: npx scanx scan --fail-on-new --require-history --branch "$GITHUB_HEAD_REF"
  env:
    SCANX_DB_URL: ${{ secrets.SCANX_DB_URL }}
```

## Emailing the report

`--email` sends the PDF report, with the scanx JSON report (`<name>.json`, the
`--format json` v1 contract) attached alongside, to the committer of the scanned commit, on
`scanx scan` and `scanx history export`; `--email-to <address>` sends it to
that address instead. The console / JSON / SARIF output and the exit code are
unchanged; a report that cannot be sent is one `scanx: report not emailed: ...`
line on stderr (`--require-email` makes that exit code 2, for CI).

```sh
scanx scan . --email                                  # to the committer
scanx scan . --format pdf --output report.pdf --email-to lead@example.com
scanx history export latest --email-to lead@example.com
```

SMTP settings come from the environment only, never from `scanx.yaml`:
`SCANX_SMTP_HOST`, `SCANX_SMTP_PORT` (default 587), `SCANX_SMTP_USER`,
`SCANX_SMTP_PASSWORD`, `SCANX_SMTP_FROM`. TLS is required (STARTTLS, or implicit
TLS on 465) before credentials are sent; `SCANX_SMTP_TLS=off` allows a
plain-text local relay. The password is masked in every message. If your
network blocks port 587, many providers also accept 2525 or 465.

No-reply committers are never mailed: `noreply@*`, `no-reply@*` and
`*@users.noreply.github.com`. Add patterns with `email.skipRecipients` in
`scanx.yaml`; `email.timeoutMs` (default 30000) bounds the SMTP connection.

**Only when something is new.** With `email.mode: new-only` (the default) a scan's
report is mailed only when it has a finding the previous recorded scan of the same
project and branch did not have (the first scan of a branch: every finding is new). The
subject is `scanx: N new findings in <project> (<branch> @ <sha8>)` and the body lists
the new findings first; otherwise one line says
`scanx: report not emailed: no new findings since scan #<id>` (not a `--require-email`
failure). Without scan history new-only cannot tell, so it mails the full report and says
so. `email.mode: always` mails every scan.

**Weekly digest.** `scanx digest [--since 7d] [--dry-run] [--to <address>]` sends each
person ONE email listing their open findings across projects (a finding belongs to the
committer of the scan in which it first appeared), grouped by project, most severe first,
with a `scanx-digest.json` attachment. It honours `email.skipRecipients`,
`queue.allowedEmailDomains` and triage. The scan worker sends it on its own schedule
(`email.digest: weekly | off`, `email.digestDay: mon`…`sun`, `email.digestHourUtc: 7`, `email.digestCatchUpHours: 24`),
once per week however many workers run.

## Triage

Mark a finding as a false positive or an accepted risk once; every later scan of the
project leaves it out of the findings, the fail-on gate, `--fail-on-new`, the email and
the digest, and reports the count (`stats.triaged` in JSON, `Triaged: N (false positive F,
accepted risk A)` in the console and the PDF).

```sh
scanx triage set <fingerprint> --state false-positive --reason "..." --by ada@example.com
scanx triage set <fingerprint> --state accepted-risk --expires 2026-12-31 --reason "..." --by ada@example.com
scanx triage approve <id> --by bob@example.com     # critical: a different person must approve
scanx triage revoke <id> --reason "..." --by bob@example.com
scanx triage list [--status active|pending_approval|revoked|expired]
```

A reason (10+ characters) is required; an accepted risk expires within
`triage.maxAcceptDays` (default 90); revoked decisions are kept for audit. Decisions live
in the scan-history database (schema v4) and can be shared with a dashboard of your own —
[docs/operations/triage-contract.md](docs/operations/triage-contract.md).

## Central config for CI

`scanx scan --config <file>` (and `scanx baseline create --config <file>`) uses a central
config file instead of the repository's `scanx.yaml`. The repository's own file may then
only add `exclude` entries; its other keys are ignored with one note, and the excludes it
added are listed in the report (`summary.repoExcludes`, the PDF's Scan Settings). The CI
templates take it as the `config` input / parameter.

## Organisation scanning

Scan every push in an organisation's GitHub and Azure DevOps repositories from one
internal server: a scan queue in the scan-history database, a `scanx worker` service
that clones, scans, records and emails, push webhooks that feed the queue, and CI
templates that gate merges with `--fail-on-new`.

```sh
scanx queue submit https://github.com/yourorg/app --ref develop   # allowlisted https repos only
scanx queue list | show <id> | cancel <id> | retry <id>
scanx worker --env-file /etc/scanx/worker.env [--listen 8080]      # or as a service:
scanx service install --platform windows|systemd|docker ...
```

Tunables live in the `queue:` block of the worker's `scanx.yaml` (`allowedRepos`,
`concurrency`, `jobTimeoutMs`, `graceMs`, ...); git tokens, webhook secrets, the
database URL and SMTP settings come from the environment or the worker's env file only.
CI templates: `ci/github/` (reusable workflow + org ruleset guide) and `ci/azure/`
(pipeline template + branch-policy script). Setup, service install on Windows Server /
systemd / Docker, webhooks and troubleshooting:
[docs/operations/org-scanning-runbook.md](docs/operations/org-scanning-runbook.md).

## Supported languages

Every language below gets secrets detection (language-agnostic, line-based).
The SAST columns are about the pattern/taint **engine's** capability per
language, not the size of the shipped rule pack:

| Language | Pattern rules | Intraprocedural taint | Cross-file taint | Built-in rule pack | Notes |
|---|---|---|---|---|---|
| JavaScript / TypeScript / TSX | yes | yes | yes | yes (`js.*`) | Live-validated cross-file (NodeGoat's `$where` flow). |
| Go | yes | yes | yes | yes (`go.*`) | Live-validated cross-file (govwa's SQLi flow). |
| Java | yes | yes | yes (engine-level) | yes (`java.*`) | Cross-FILE linking not yet observed on a live target; WebGoat exercises the linker on 9 intra-file interprocedural flows (one two-hop chain). |
| PHP | yes | yes | yes (engine-level) | yes (`php.*`) | `$UPPERCASE` in pattern text is always a metavariable — see [rule authoring](docs/rule-authoring.md); a literal PHP variable of that shape cannot be pattern-matched. |
| C# | yes | yes | yes (engine-level) | yes (`cs.*`) | Live-validated cross-file (WebGoat.NET: capped tier-2 dispatch fan-out — `sast.linkFanoutMax`, default 3 — resolves the `IDbProvider` interface-dispatch ambiguity across its Sqlite/MySql/Dummy implementations, incl. the flagship `SQLInjection.aspx.cs` lesson). With every provider's sink shape declared (`MySqlDataAdapter`, `SQLiteCommand`, …) WebGoat.NET yields 17 adjudicated `.cs` findings. |
| Kotlin | yes | yes | yes (engine-level) | yes (`kt.*`) | `tree-sitter-kotlin` defines no field names at all, so `callSpecs`/`paramsField` are expressed with `SelectorPath` (a selector, or a stepwise array of them) instead of `childForFieldName`; not yet observed on a live target (InsecureShop's four live TPs are all intra-method, with no caller/callee split for the linker to bridge). Shares PHP's `$UPPERCASE`-is-a-metavariable hazard (string-template interpolation, `"...$ID"`). |
| Python | yes | yes | yes (engine-level) | yes (`py.*`) | Live-validated (PyGoat: 11 adjudicated findings across SQLi, command, code and deserialization injection, SSRF, path traversal and weak hashing; OWASP Benchmark for Python scorecard). One PyGoat flow crosses a function boundary (`command_out`); none cross files yet. |
| ASP.NET views: Razor (`.cshtml`, Blazor `.razor`), Web Forms (`.aspx`, `.ascx`, `.master`) | yes (C# rules) + `view:` rules | yes (C#) | no (a view exports nothing) | yes (`cs.view-*`, `cs.aspx-*`) | No Razor grammar exists for the pinned tree-sitter, so the `razor` / `aspx` executors pre-process a view into C# with the same line layout (markup blanked, `@x` → `__out(x);`, `@Html.Raw(x)` kept as a call, `<%= x %>` → `Response.Write(x);`) and every C# rule not marked `views: false` runs on it; findings point at the view line. The view's view data (`ViewBag`, `ViewData`, `TempData`) are taint sources there; its model (`Model`) is linked to the controllers that render it (`View(...)` / `PartialView(...)` by MVC view location, including areas and `Views/Shared`, and Razor Pages `X.cshtml.cs` models): a source when some render passes request data, not one when every render's model is clean, and a source in an unlinked view unless `sast.views.modelSourceWhenUnlinked: false`. JavaScript inside `<script>` blocks runs through the JavaScript rules (a line-identical virtual file, view outputs replaced by a placeholder identifier). Raw output also covers `HtmlString` / `MvcHtmlString` / `MarkupString`, `(IHtmlContent)` casts and ternaries with a raw branch. `view:` rules check the output spans: unencoded output, output in a script / event-handler / `javascript:` context, a URL attribute, POST forms without an antiforgery token, and Web Forms page directives that switch protections off. A view whose code cannot be balanced gets a warning and only its `view:` rules. A view is taken as ASP.NET Core (forms get their token from the form tag helper / `Html.BeginForm`) when it is a Razor Page, uses `@inject`, `@addTagHelper` or an `asp-*` attribute, or sits under a `_ViewImports.cshtml` that adds tag helpers (a `<form>` with a plain `action="..."` and no `asp-*` routing gets no automatic token, as in the FormTagHelper, unless `asp-antiforgery="true"`). A form's token may also come from a partial rendered inside it or from the view's layout chain (`Layout = …`, `_ViewStart.cshtml`, Web Forms master pages). Not covered: `on*` attribute JavaScript (left to `cs.view-script-context`), partials rendered only from other views (their model stays a source). |
| YAML / JSON / TOML / Dockerfile / XML / .properties | keypath rules | n/a | n/a | yes (`iac.*`) | Config files, scanned as documents (see [keypath rules](docs/rule-authoring.md#keypath-rules-config-files)). A Dockerfile is its final build stage; XML (`.xml`, `.config`: web.config, web.xml, AndroidManifest.xml) is read by a small built-in reader (attributes as `@name`, text as `#text`); a `.properties` file is one flat map whose dotted keys match the YAML paths. SAST skips `package-lock.json` and `*.min.json` (the secrets analyzer still reads them). |
| Ruby | yes | yes | yes | yes (`rb.*`) | The Ruby executor (calls, params, assignments, heredoc SQL, block parameters, Rails sources) and the `rb.*` pack. Live-validated cross-file (RailsGoat: 30 adjudicated `.rb` findings, including a 2-hop controller → model command injection inside a block). Not yet: the Rails route model and route rules, ERB views, Gemfile.lock SCA. A bare helper call without parentheses (`user_params`) currently reads as a variable. |

"Cross-file taint (engine-level)" means the generic linker (`packages/rules-engine/src/linker.ts`)
has what it needs from that language's executor (`callSpecs`, an import or
name-resolution strategy) to splice a taint trace across files in
principle; it is not a claim that every possible cross-file shape in that
language has been ground-truthed against a real codebase the way JS and Go
have (see `scripts/validate-live.mjs`'s per-target ground-truthing notes).

## Coverage by category

The shipped packs cover the injection, file, data-exposure, resource-exhaustion,
cryptography, transport, configuration-in-code, credential, access-control and
route-level (authz, CSRF, rate limiting, session, IDOR, enumeration) families of the
OWASP/CWE list across all seven languages, plus container, cloud-storage, debug, TLS,
CORS, secret, cookie and Android settings in config files (490 rules), plus dependency advisories
(`sca.*`). The full coverage document — every one of the 75 requested items with
its disposition, rule ids and languages, live evidence and stated limit, then the
per-language family matrix and the Checkmarx category parity table — is in
[docs/coverage.md](docs/coverage.md).

## Rule authoring

Rules are YAML. scanx loads its built-in packs and any pack under
`<scanned repo>/.scanx/rules/**`, so you can add your own rules without
changing scanx. The full format (pattern, taint, route, view and keypath
rules, sources, sanitizers and fixtures) is in
[docs/rule-authoring.md](docs/rule-authoring.md).

```sh
scanx rules list [path]       # every rule scanx would run
scanx rules lint [path]       # validate rule packs
scanx rules test [path]       # check fixtures' expect-finding annotations
```

## Live validation harness

`scripts/validate-live.mjs` clones real-world vulnerable-by-design
applications — NodeGoat (JS), Express (JS), WebGoat (Java), govwa (Go),
DVWA (PHP), WebGoat.NET (C#), InsecureShop (Kotlin), PyGoat (Python),
Juice Shop (TS), DVNA (JS), RailsGoat (Ruby) — at pinned commits and asserts scanx's findings
against a hand-ground-truthed expected set (exact set-equality for a whole
small repo, or a scoped subset for a larger one). The OWASP Benchmark for
Java and for Python are graded differently: each ships an answer key, so the
harness scores a per-category true-positive / false-positive rate and holds
it to a pinned floor / ceiling. It needs network + git and is not wired into
`vitest`/CI:

```sh
npm run validate:live -- --target=nodegoat   # or --target=all (default), or a comma list
npm run validate:nodegoat                    # thin alias for nodegoat + express
```

It prefers the built `dist/main.js` CLI and falls back to `tsx` over the
TypeScript source only if the dist invocation crashes; its results table
reports which path (`dist` or `tsx`) actually ran each target.

## Packages

npm workspaces under `packages/`: `core` (types, config, pipeline), `parser`
(tree-sitter wrapper), `rules-engine` (pattern/taint matching + per-language
executors), `rules` (the built-in YAML rule pack), `sast` / `secrets`
(analyzers), `sca` (dependency advisories), `reporters` (console / json / sarif / pdf output), `ai` (optional triage
providers), `history` (scan history in PostgreSQL), `cli` (the `scanx`
command, published as package name `@scanx-sec/cli`).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities in scanx itself
privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
