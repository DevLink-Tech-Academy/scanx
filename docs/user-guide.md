# scanx user guide

This guide takes you from a fresh clone to scanning your own project, reading
the results, and running scanx in CI. The [README](../README.md) is the full
command reference; this guide is the walkthrough.

Contents:

1. [Install](#1-install)
2. [Run your first scan](#2-run-your-first-scan)
3. [Read the results](#3-read-the-results)
4. [Exit codes](#4-exit-codes)
5. [Configure scanx](#5-configure-scanx)
6. [Deal with existing findings](#6-deal-with-existing-findings)
7. [Check dependencies (SCA)](#7-check-dependencies-sca)
8. [Report formats](#8-report-formats)
9. [Run in CI](#9-run-in-ci)
10. [Scan history](#10-scan-history)
11. [Triage decisions](#11-triage-decisions)
12. [Email reports](#12-email-reports)
13. [AI-assisted triage](#13-ai-assisted-triage)
14. [Add your own rules](#14-add-your-own-rules)
15. [Scan a whole organisation](#15-scan-a-whole-organisation)
16. [Troubleshooting](#16-troubleshooting)

## 1. Install

You need Node.js 20 or later and git. scanx is not on the npm registry yet, so
install it from source. Clone the repository and build it:

```sh
git clone https://github.com/DevLink-Tech-Academy/scanx.git
cd scanx
npm install
npm run build
```

The CLI is then at `packages/cli/dist/main.js`. The rest of this guide writes
`scanx` for short. Get that with one of:

```sh
# any platform: link the command onto your PATH (run once; may need sudo on Linux / macOS)
cd packages/cli && npm link

# Linux / macOS: an alias in your shell profile
alias scanx='node /path/to/scanx/packages/cli/dist/main.js'

# Windows PowerShell: a function in your $PROFILE
function scanx { node C:\path\to\scanx\packages\cli\dist\main.js @args }
```

Check it works:

```sh
scanx --version
scanx --help
```

## 2. Run your first scan

Scan a project:

```sh
scanx scan /path/to/your/project
```

With no path, scanx scans the current directory. By default it runs the
`secrets` and `sast` analyzers and skips `node_modules`, build output and
similar directories.

## 3. Read the results

A scan of a small Express app with two problems prints:

```text
CRITICAL src/app.js:5  js.cmd-injection
         User-controlled data reaches child-process execution (CWE-78)
         fix: Use execFile with an argument array instead of exec with a string.
           src/app.js:5  req.query.host  · source
           src/app.js:5  exec("ping -c 1 " + req.query.host, (e, out) => res.send(out))  · sink

CRITICAL src/app.js:7  secrets-aws-access-key
         AWS access key ID detected in source (CWE-798)
         fix: Remove the secret from source, rotate it, and load it from environment/secret manager.

scanned 2 files in 346ms (skipped: 0, errored: 0, deduped: 0, baselined: 0, suppressed: 0, disabled: 0)
scanx: FAILED — 2 finding(s), threshold high
```

Each finding shows:

- **Severity**: `critical`, `high`, `medium`, `low` or `info`.
- **Location**: file and line.
- **Rule id**: `js.cmd-injection`. The prefix is the language pack (`js`,
  `go`, `java`, `php`, `cs`, `kt`, `py`, `rb`, `iac` for config files, `sca`
  for dependencies); secrets rules start with `secrets-`.
- **Message and CWE**: what is wrong.
- **fix**: what to do about it.
- **Trace** (taint findings only): the path from the `source`, where
  untrusted data enters, to the `sink`, where it is used dangerously. A trace
  can cross functions and files.

The summary line counts what was left out: `baselined` (accepted in a
baseline), `suppressed` (inline `scanx-ignore`), `disabled` (rules turned off
in config), `skipped` and `errored` (files scanx could not read or parse).

## 4. Exit codes

| Code | Meaning |
|---|---|
| `0` | Passed: no finding at or above the threshold |
| `1` | Failed: at least one finding at or above the threshold |
| `2` | Usage or fatal error, or a degraded scan when `--strict` is set |

The threshold is `high` by default. Change it for one run with
`--fail-on medium`, or permanently with `failOn` in `scanx.yaml`.

A scan is *degraded* when part of it could not run, for example a file that
failed to parse or a missing advisory database. Without `--strict` that is a
warning; with it, the scan exits `2`. Use `--strict` in CI so a broken scan
cannot pass silently.

## 5. Configure scanx

Create a starter config in your project root:

```sh
scanx config init
```

That writes `scanx.yaml` with every setting, most commented out. The ones you
are most likely to change:

```yaml
failOn: high                       # critical | high | medium | low
analyzers: [secrets, sast]         # add sca for dependency advisories
exclude:                           # extra globs to skip
  - "legacy/**"
  - "**/*.generated.cs"
rules:                             # per-rule overrides
  js.weak-hash-md5: { enabled: false }
  go.sql-injection: { severity: medium }
sast:
  skipTests: true                  # sast ignores test code; secrets still scans it
```

Commit `scanx.yaml` with your project so everyone scans the same way.

Never put credentials in `scanx.yaml`. Database, SMTP, git and AI credentials
are read from environment variables only.

## 6. Deal with existing findings

The first scan of an established project usually finds a lot. There are three
tools for that, from narrowest to broadest.

### Suppress one line

Add a comment on the line, with the rule id and a reason:

```js
const key = "AKIA..."; // scanx-ignore: secrets-aws-access-key demo fixture only
```

The reason is required. A `scanx-ignore` without one is not applied and
produces a warning. Use `all` in place of the rule id to suppress every rule
on that line.

### Accept everything that exists today (baseline)

```sh
scanx baseline create
```

This writes `.scanx-baseline.json` with the fingerprint of every current
finding. Later scans leave those out and report only what is new. Commit the
file. Findings are matched by a stable fingerprint, not by line number, so a baselined
finding is not meant to come back just because code around it moved.

A baseline is a starting point, not a fix: the baselined findings are still
in your code.

### Turn a rule off or lower its severity

Use the `rules:` block in `scanx.yaml` (section 5) when a rule does not fit
your project at all.

For decisions that need a reason, an owner and an expiry date, use triage
(section 11) instead of a baseline.

## 7. Check dependencies (SCA)

The dependency analyzer matches your lockfiles against the OSV advisory
database. It works offline, so download the database first:

```sh
scanx sca update                       # all ecosystems
scanx sca update --ecosystems npm,PyPI # or only the ones you use
```

This is the only scanx command that downloads anything. Re-run it regularly
(weekly is reasonable) to pick up new advisories.

Then include the analyzer:

```sh
scanx scan --analyzers secrets,sast,sca
```

or enable it for good in `scanx.yaml`:

```yaml
analyzers: [secrets, sast, sca]
```

Supported files: `package-lock.json` (v2 / v3), `pnpm-lock.yaml`, `yarn.lock`,
`requirements*.txt` (exact `==` pins), `poetry.lock`, `go.mod` / `go.sum`,
`composer.lock`, `pom.xml`, `gradle.lockfile`, `packages.lock.json` and NuGet
project files. Findings are reported at the dependency's line and name the
advisory and the first fixed version.

Only pinned versions are checked. If the database is missing for an ecosystem
your project uses, the scan is reported as degraded rather than passing.

## 8. Report formats

```sh
scanx scan                                          # console (default)
scanx scan --format json  --output report.json      # stable, for scripts
scanx scan --format sarif --output report.sarif     # for code-scanning tools
scanx scan --format pdf   --output report.pdf       # printable report
```

- **console**: for people. Do not parse it.
- **json**: the stable contract for scripts and CI. Top-level keys are
  `version`, `failed`, `exitCode`, `degraded`, `failOn`, `findings`, `stats`
  and `summary`. Each finding has `ruleId`, `analyzer`, `severity`, `cwe`,
  `owasp`, `message`, `file`, `startLine`, `endLine`, `fix`, `fingerprint`,
  and a `trace` when there is one.
- **sarif**: SARIF 2.1.0, accepted by GitHub code scanning and most security
  dashboards.
- **pdf**: scan details, results by status and analyzer with a chart, the most vulnerable
  files, then every finding with its recommendation and code. Needs
  `--output`.

Without `--output`, JSON and SARIF are printed to standard output (warnings
go to standard error, so piping the report is safe); PDF always needs
`--output`. The exit code is the same whichever format you choose.

## 9. Run in CI

The simplest gate builds scanx from source, outside the workspace, and runs
it on the checked-out code. For GitHub Actions:

```yaml
name: scanx
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 20
      - name: Build scanx
        run: |
          git clone --depth 1 --branch v0.1.0 https://github.com/DevLink-Tech-Academy/scanx.git "$RUNNER_TEMP/scanx"
          cd "$RUNNER_TEMP/scanx"
          npm ci
          npm run build
      - name: Scan
        env:
          SCANX_HISTORY: "off"   # a CI runner is thrown away: nothing to keep history in
        run: node "$RUNNER_TEMP/scanx/packages/cli/dist/main.js" scan . --strict --format sarif --output scanx.sarif
      - name: Keep the report
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: scanx-report
          path: scanx.sarif
```

The job fails when the scan exits non-zero. The clone is pinned to a
release tag so a new release cannot change your results unannounced; raise it
when you choose to.

Tips:

- Start with a baseline (section 6) so the gate fails only on new findings.
- Use `--strict` so a scan that could not run properly fails the job.
- To fail only on findings that are new compared with your main branch,
  without a baseline file, use `--fail-on-new`. That needs scan history
  (section 10).
- To enforce one config across many repositories, pass `--config <file>`.
  Each repository's own `scanx.yaml` may then only add `exclude` entries, and
  the report lists them.

Ready-made templates for a shared scan server are in `ci/github/` (a reusable
workflow) and `ci/azure/` (a pipeline template and a branch-policy script).

## 10. Scan history

scanx records every scan, so it can tell you what is new, what was fixed and
how the numbers move over time. This works out of the box: scans go into a
built-in database in `~/.scanx/history`, created on your first scan (which
takes a few seconds longer for that reason). There is nothing to install.

```sh
scanx history list                       # recent scans, with new / fixed counts
scanx history show latest                # one scan
scanx history diff latest                # new and fixed since the previous scan
scanx history trend --by rule --last 30  # findings over time
scanx history issues --state open        # distinct issues, first and last seen
scanx history export latest --format pdf --output report.pdf
```

### Sharing history: use a PostgreSQL server

The built-in database belongs to one machine and serves one scanx process at
a time. For history shared by a team or by CI runners, point scanx at a
PostgreSQL server instead:

```sh
export SCANX_DB_URL='postgres://user:password@host:5432/dbname'
scanx history migrate        # creates scanx's tables in its own "scanx" schema
```

Everything else in this guide works the same way on either. The scan queue
and worker (section 15) require a server.

### Switches

- `history.path` in `scanx.yaml`, or `SCANX_HISTORY_PATH`: where the built-in
  database lives.
- `history.enabled: false` in `scanx.yaml`, or `SCANX_HISTORY=off`: record
  nothing.

Per-scan switches:

- `--no-record`: do not record this scan.
- `--require-history`: exit `2` if the scan cannot be recorded (for CI).
- `--branch <name>`: the branch to record under, for detached CI checkouts.
- `--fail-on-new`: fail only on findings that the latest scan of the main
  branch does not have. With no main-branch scan yet, it passes with a warning.
  In CI this needs a PostgreSQL server, since each runner would otherwise
  have its own empty built-in database.

Each recorded scan stores the commit's committer and author names and emails.
That is personal data; it stays in your own database (by default, a folder in
your home directory).

## 11. Triage decisions

Triage records a decision about one finding, with a reason and a name, in the
scan-history database. Triaged findings are left out of later scans, gates
and emails, and the report shows how many were left out.

Take the fingerprint from the JSON report or `scanx history show`:

```sh
scanx triage set <fingerprint> --state false-positive \
  --reason "Value is a public test key from the vendor docs" --by ada@example.com

scanx triage set <fingerprint> --state accepted-risk --expires 2027-03-01 \
  --reason "Internal-only endpoint, fix scheduled for Q1" --by ada@example.com

scanx triage list
scanx triage revoke <id> --reason "Endpoint is now public" --by bob@example.com
```

Rules that keep triage honest:

- A reason of at least 10 characters is required.
- An accepted risk must expire, within `triage.maxAcceptDays` (default 90).
- A decision on a **critical** finding waits until a different person runs
  `scanx triage approve <id> --by <them>`.
- Revoked decisions are kept for audit.

## 12. Email reports

scanx can mail the PDF report to the person who committed the scanned code.

Set the SMTP details in the environment:

```sh
export SCANX_SMTP_HOST=smtp.example.com
export SCANX_SMTP_PORT=587
export SCANX_SMTP_USER=...
export SCANX_SMTP_PASSWORD=...
export SCANX_SMTP_FROM=scanx@example.com
```

```sh
scanx scan --email                          # to the committer
scanx scan --email-to lead@example.com      # to a specific address
```

- By default (`email.mode: new-only`) a report is mailed only when the scan
  has findings the previous scan of the same branch did not. Set
  `email.mode: always` to mail every scan.
- No-reply addresses are never mailed.
- A report that cannot be sent is one warning line; add `--require-email` to
  make that exit `2`.
- `scanx digest` sends each person one summary of their open findings across
  projects. Try it safely with `scanx digest --dry-run`.

## 13. AI-assisted triage

Optionally, scanx can ask a language model to review findings and flag likely
false positives. It is off by default, and it is the one feature that sends
code snippets from your findings to an outside service, so check your
organisation's policy first.

```yaml
# scanx.yaml
ai:
  enabled: true
  provider: claude            # or openai-compatible, with baseUrl
```

The API key comes from the environment, never from the config:
`ANTHROPIC_API_KEY` for `claude`; `SCANX_AI_API_KEY`, `OPENAI_API_KEY` or
`DEEPSEEK_API_KEY` for `openai-compatible`.

Use `--ai` to turn it on for a single run. If the key is missing, the scan
still runs and prints a warning.

## 14. Add your own rules

Put YAML rule packs under `.scanx/rules/` in your project. scanx loads them
alongside the built-in rules.

```sh
scanx rules list     # every rule scanx would run on this project
scanx rules lint     # validate your packs
scanx rules test     # check fixtures against their expect-finding annotations
```

The rule format is described in [rule-authoring.md](rule-authoring.md), and
[coverage.md](coverage.md) lists what the built-in rules already cover.

## 15. Scan a whole organisation

For many repositories, run scanx as a service instead of in each pipeline: a
scan queue, a worker that clones, scans, records and emails, and webhooks
that queue a scan on every push.

```sh
sudo scanx setup            # guided setup of a scan server
scanx queue submit https://github.com/yourorg/app --ref main
scanx queue list
```

Only repositories matching `queue.allowedRepos` are ever cloned. The full
procedure is in
[operations/org-scanning-runbook.md](operations/org-scanning-runbook.md) and
[operations/SERVER-SETUP.txt](operations/SERVER-SETUP.txt).

## 16. Troubleshooting

**`scan history: not recorded to ...`**
The history database could not be used. The scan itself still ran. With a
PostgreSQL server, check `SCANX_DB_URL` (section 10).

**`scan history: not recorded: another scanx process ... is using the built-in scan history database`**
Two scans ran at once on this machine and the second waited 15 seconds
without getting its turn. Its results were still printed. For frequent
parallel scans, use a PostgreSQL server (section 10).

**`the scan queue needs a PostgreSQL server`**
The queue and worker are several processes by design, which the built-in
database cannot serve. Set `SCANX_DB_URL`.

**I do not want anything recorded.**
Set `SCANX_HISTORY=off`, or `history.enabled: false` in `scanx.yaml`. To
erase what was recorded, delete the `~/.scanx/history` folder.

**The scan passes but I expected findings.**
Check that the analyzer is on (`sca` is off by default), that the file is not
under an excluded or test directory (`sast.skipTests` is `true` by default),
and that the language is supported. `scanx rules list` shows the rules in
play.

**`sca` reports the scan as degraded.**
The advisory database is missing or lacks an ecosystem. Run `scanx sca update`.

**A finding is wrong.**
Suppress the line with a reason (section 6) or record a false-positive
decision (section 11), then please report it so the rule can be fixed. See
[CONTRIBUTING.md](../CONTRIBUTING.md).

**A file was skipped or errored.**
The summary line counts these: files scanx could not read or parse. Run
with `--strict` to make a parse failure fail the scan.

**The scan is slow on a large repository.**
Exclude generated and vendored code with `exclude:` in `scanx.yaml`. If Node
runs out of memory, raise the heap: `NODE_OPTIONS=--max-old-space-size=6144`.

**PDF output fails.**
`--format pdf` needs `--output <file>`.
