# Organisation scanning runbook

Every push in the organisation's GitHub and Azure DevOps repositories is scanned,
recorded in scan history, gated with `--fail-on-new` where a pipeline can block a merge,
and the PDF + JSON report is emailed to the committer. People can also queue a scan of
any allowlisted repository / branch with `scanx queue submit`.

One internal VM runs:

- PostgreSQL (schema `scanx`: scan history and the scan queue);
- the `scanx worker` service (queue consumer, optionally the webhook listener);
- the GitHub self-hosted runner (label `scanx`) and the Azure DevOps self-hosted agent
  (pool `scanx`) used by the CI templates in `ci/`.

Secrets are service secrets in the environment (an env file only the service account can
read), never in `scanx.yaml`, the repository, the database or logs. Every example below
uses placeholders (`change-me`).

## 0. Isolation: CI runners run other people's code

A self-hosted runner / agent executes whatever the workflow of the repository it serves
says, and any repository in the organisation can target `runs-on: [self-hosted, scanx]`.
Treat the runner as untrusted relative to the worker:

- **Best:** put the runner / agent on a separate VM (or use ephemeral, just-in-time
  runners that are destroyed after each job). The worker VM then only needs PostgreSQL
  and the worker service.
- **If they share the VM:** run the runner and the agent under their **own OS account**,
  never the worker's service account and never an administrator / root. The worker's
  directory, env file and `queue.workDir` are readable by the service account only:
  - Linux: the systemd unit sets `UMask=0077` and the worker creates `workDir`, `mirrors`
    and `jobs` with mode 0700; keep `/etc/scanx/worker.env` `root:root 0600`.
  - Windows: remove inherited permissions and grant only the service account and
    Administrators:
    `icacls D:\scanx-worker /inheritance:r /grant:r "CORP\svc-scanx:(OI)(CI)M" "Administrators:(OI)(CI)F" /T`
- **GitHub:** restrict the runner group (organisation *Settings > Actions > Runner
  groups > scanx*) to **Selected workflows** = only the central workflow ref
  (`yourorg/scanx-ci/.github/workflows/scanx.yml@refs/heads/main`), so no other
  workflow can land on it. Never run workflows from **fork pull requests** on
  self-hosted runners (organisation *Settings > Actions > Fork pull request workflows*:
  do not run workflows from fork pull requests; the scanx workflow also skips fork PRs).
- **Azure DevOps:** grant the `scanx` pool only to the pipelines that extend the scanx
  template (pool *Security > Pipeline permissions*), not "all pipelines".
- **Database:** the runner / agent account reaches PostgreSQL only with its own
  restricted role (section 2); the worker's role and password are never on the runner.

## 1. VM prerequisites

- Node.js LTS (20 or newer) and git on `PATH` for the service account.
- A checkout of scanx, built: `npm ci && npx tsc -b`; the CLI is
  `node <scanx>/packages/cli/dist/main.js` (or `npm link` it as `scanx` for the runners).
- PostgreSQL 14 or newer (local or reachable from the VM).
- Outbound firewall: HTTPS (443) to GitHub / Azure DevOps, SMTP to the relay on **2525**
  (587 is blocked on this network).
- Inbound (only with webhooks): the `--listen` port from the GitHub / Azure DevOps
  webhook sources, on the internal network only (see section 6).
- GitHub runner: organisation *Settings > Actions > Runners > New self-hosted runner*,
  install it as a service, add the label `scanx`, put it in a runner group available to
  all repositories.
- Azure DevOps agent: *Organization settings > Agent pools > Add pool* named `scanx`
  (self-hosted), install the agent on the VM as a service into that pool, and grant the
  pool to the projects' pipelines.

## 2. Database roles

A privileged owner creates / upgrades the schema; everything else uses one of three
least-privilege roles (scanx never runs DDL when the schema is current). A CI secret is
readable by every workflow that runs in the organisation, so the CI role must not be able
to change the queue or rewrite history.

Create or upgrade the schema (v3 adds the `scan_requests` queue table; v4 adds `triage`,
`digest_runs` and the scans' triage counts) as the owner:

```sh
SCANX_DB_URL=postgres://owner:change-me@db-host:5432/scanx scanx history migrate
```

Then, as the owner, create the roles (set their passwords with `\password <role>` in
psql, never in a file) and apply `docs/operations/scanx-roles.sql`:

| role | used by | may |
|---|---|---|
| `scanx_ci` | GitHub / Azure DevOps runners (`SCANX_DB_URL` org secret / variable group) | read history; INSERT scans and their rows; INSERT/UPDATE `projects` and `issues` only (recording upserts them); SELECT `triage`; no DELETE; no `scan_requests` |
| `scanx_worker` | the worker service (its env file) | everything `scanx_ci` may, plus SELECT/INSERT/UPDATE on `scan_requests` (claim, heartbeat, complete; also `queue cancel` / `retry` for operators) and `digest_runs` (the weekly digest) |
| `scanx_submit` | people running `scanx queue submit / list / show` | SELECT/INSERT on `scan_requests` only |
| `scanx_triage` | a dashboard, and reviewers running `scanx triage` | SELECT on history; SELECT/INSERT/UPDATE on `triage` (no DELETE: a revoked decision stays for audit); no scans, no queue |

A test (`packages/cli/test/db-roles.test.ts`) runs a recorded `--fail-on-new` scan, triage
decisions, a queue submit, a digest claim and a worker claim under exactly these grants.
A dashboard that writes `triage` rows directly must keep `docs/operations/triage-contract.md`. Re-run
`scanx history migrate` and the grants after every scanx upgrade.

## 3. Secrets (environment variable names only)

| variable | used by | notes |
|---|---|---|
| `SCANX_DB_URL` | worker (`scanx_worker`), runners (`scanx_ci`), submitters (`scanx_submit`) | `postgres://<role>:<password>@host:5432/db`, a different role per client |
| `SCANX_GITHUB_TOKEN` | worker | fine-grained token, read-only **Contents** on the org's repositories |
| `SCANX_GITHUB_TOKEN_<OWNER>` | worker | optional, one per further GitHub organisation / user (a fine-grained token covers one resource owner); used for `https://github.com/<owner>/…`, else `SCANX_GITHUB_TOKEN` |
| `SCANX_AZDO_TOKEN` | worker | PAT with **Code (Read)** |
| `SCANX_AZDO_TOKEN_<ORG>` | worker | optional, one per further Azure DevOps organisation; else `SCANX_AZDO_TOKEN` |
| `SCANX_SMTP_HOST`, `SCANX_SMTP_PORT`, `SCANX_SMTP_USER`, `SCANX_SMTP_PASSWORD`, `SCANX_SMTP_FROM` | worker, runners | port 2525 |
| `SCANX_GITHUB_WEBHOOK_SECRET` | worker `--listen` | the org webhook's secret |
| `SCANX_AZDO_HOOK_USER`, `SCANX_AZDO_HOOK_PASSWORD` | worker `--listen` | basic-auth credentials of the service hook |
| `AZDO_PAT` | `ci/azure/apply-branch-policies.ps1` (run by an admin) | Code (Read), Build (Read), Policy (Read & write) |

`<OWNER>` / `<ORG>` is the name upper-cased with every character other than `A-Z` and `0-9`
replaced by `_` (`Acme-Platform-Products` -> `SCANX_GITHUB_TOKEN_ACME_PLATFORM_PRODUCTS`).
Add them to the env file by hand (`scanx setup` keeps them when it rewrites the file), restart
the worker, and check each organisation with `scanx setup --check --repo <url>`; they are never
handed to a scan process and are masked like the shared tokens.

The git tokens reach git only as an `http.extraHeader` in `GIT_CONFIG_*` environment
variables of the git process: never in a URL, the command line, a file, the database or a
log line. Error text stored in the queue and every worker log line are masked (git tokens,
webhook credentials, the SMTP password and the database password).

Report email from queued scans: `queue.allowedEmailDomains` (for example `[yourorg.com]`).
With it set, `--email-to` overrides must be in one of those domains (checked at submit and
again when the worker claims the request) and a committer outside them is not mailed
(the committer address comes from the repository's commits, so anyone can write it). With
the list empty, committers are mailed as for `scanx scan --email` and `--email-to`
overrides are refused.

## 4. Worker configuration

The worker's directory (for example `/srv/scanx` or `D:\scanx-worker`) holds its
`scanx.yaml` (tunables only):

```yaml
history:
  schema: scanx
queue:
  allowedRepos:
    - https://github.com/yourorg/*            # * = one path segment
    - https://dev.azure.com/yourorg/**        # ** = one or more segments (project/_git/repo)
  deniedRepos:                                # never scanned, even when allowedRepos matches
    - https://github.com/yourorg/scanx
  workDir: .scanx-work     # mirrors and per-job checkouts
  concurrency: 2
  jobTimeoutMs: 3600000
  graceMs: 300000          # on stop, running jobs finish for up to this long, then are requeued
  listenHost: 10.0.0.5     # webhook listener: an internal address, never 0.0.0.0 on a public NIC
email:
  mode: new-only           # queued scans mail only when a finding is new since the branch's previous scan
  digest: weekly           # each committer gets ONE weekly mail of their open findings (off: never)
  digestDay: mon           # UTC
  digestHourUtc: 7
```

The worker's `email.mode` applies to every queued scan (a scanned repository's own
`scanx.yaml` cannot change it).

Analyzers: a request that names none runs the worker's analyzer list when the worker's
`scanx.yaml` names `analyzers` or sets `sca: { enabled: true }` (dependency scanning for
every webhook scan); otherwise the scanned repository's own `scanx.yaml` decides, as before.
Queued scans always read the OSV advisory database at the worker's `sca.dbPath` (`~` = the
worker account's home), never a path from the scanned repository: run `scanx sca update`
as the worker's account before enabling it, and restart the worker after changing the file.
Upgrade note: a `scanx.yaml` written by `scanx init` names `analyzers: [secrets, sast]`, which
now applies to every queued scan; remove that line to let each repository decide. At start the
worker logs which applies (`queued scans run the worker's analyzers: …` or `queued scans use
each repository's own analyzers …`). The weekly digest is sent by whichever worker claims the
week's slot first (a `digest_runs` row per period, so several workers send it once); a
worker that starts after an unsent slot sends it then if the slot is at most
`email.digestCatchUpHours` (default 24) ago, and otherwise skips that week. Each finding belongs to the
committer of the scan in which it first appeared; no-reply addresses (`email.skipRecipients`)
and, when set, addresses outside `queue.allowedEmailDomains` are skipped; triaged findings
are left out. For cron instead of the worker, set `digest: off` on the workers and run
`scanx digest --path /srv/scanx` weekly (`--dry-run` prints the mails, `--to <address>`
sends one person's digest) — not both, or people get two digests.

Only `https://` URLs matching `allowedRepos` and not `deniedRepos` are accepted (at submit, at webhook intake
and again when a worker claims the request); `file:`, `ssh:`, `git@…`, local paths and
URLs with credentials are refused.

The env file (`KEY=VALUE` lines, `#` comments, no `$VAR` expansion; variables already in
the environment win) holds the secrets from section 3:

- Linux: `/etc/scanx/worker.env`, `chown root:root`, `chmod 600` (systemd reads it as root).
- Windows: `D:\scanx-worker\worker.env`, ACL: only the service account and Administrators:
  `icacls D:\scanx-worker\worker.env /inheritance:r /grant:r "<service account>:R" "Administrators:F"`.

Try it in the foreground first:

```sh
scanx worker --path /srv/scanx --env-file /etc/scanx/worker.env --once
```

## 5. Install the worker service

`scanx service install` writes the service files (no secrets in them) and registers the
service. Add `--dry-run --out <dir>` to only write the files for review.

**Windows Server (WinSW).** Download the WinSW executable (x64) from the WinSW GitHub
releases onto the VM, then in an elevated shell:

```powershell
scanx service install --platform windows --name scanx-worker --workdir D:\scanx-worker `
  --env-file D:\scanx-worker\worker.env --winsw C:\tools\WinSW-x64.exe --user "CORP\svc-scanx"
scanx service start --platform windows --name scanx-worker --workdir D:\scanx-worker
scanx service status --platform windows --name scanx-worker --workdir D:\scanx-worker
```

This writes `D:\scanx-worker\service\scanx-worker.xml` beside a copy of WinSW
(`scanx-worker.exe`): automatic start (delayed), restart on failure (10 s, 3 times, reset
after 1 hour), rolling logs in `D:\scanx-worker\logs`, and a stop timeout of
`graceMs` + 30 s. The XML never contains a password: use a group-managed service account
or a virtual account, or set the account's password in *services.msc* after install.
`uninstall` / `stop` work the same way.

**Linux (systemd).** As root:

```sh
useradd --system --home /srv/scanx scanx && chown -R scanx /srv/scanx
scanx service install --platform systemd --name scanx-worker --workdir /srv/scanx \
  --env-file /etc/scanx/worker.env --user scanx
systemctl status scanx-worker
journalctl -u scanx-worker -f
```

The unit (`/etc/systemd/system/scanx-worker.service`) has `Restart=always`,
`EnvironmentFile=`, `UMask=0077`, `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome=read-only`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables`,
`ProtectKernelModules`, `ProtectControlGroups`, `RestrictSUIDSGID`, `LockPersonality`, an
empty `CapabilityBoundingSet=` and `ReadWritePaths=` for the worker directory (and
`queue.workDir` when it lives elsewhere).

**Docker.**

```sh
scanx service install --platform docker --out /srv/scanx-docker --concurrency 2 --listen 8080
cd /srv/scanx-docker && cp .env.example .env && chmod 600 .env   # then fill in .env
cp /srv/scanx/scanx.yaml .   # set queue.listenHost: 0.0.0.0 inside the container
docker compose up -d --build
```

`ci/docker/` holds the same files for building from the repository root. Delete the
`postgres` service from the compose file to use an existing database.

## 6. Webhooks (push intake)

Start the worker with `--listen <port>` (`scanx service install … --listen 8080`).
Endpoints: `POST /hooks/github`, `POST /hooks/azdo`, `GET /healthz`. The listener binds to
`queue.listenHost` and speaks plain HTTP: **put a TLS reverse proxy in front of it**
(nginx, IIS ARR, Caddy) and forward only `/hooks/*` (and `/healthz` from monitoring).
GitHub.com's webhook deliveries come from the internet (the IP ranges under `hooks` in
`https://api.github.com/meta`), so the proxy must be reachable from them — restrict it to
those ranges; Azure DevOps Services service hooks likewise come from Microsoft's ranges.
Bodies over `queue.maxBodyBytes` and connections beyond `queue.maxConnections` are
refused. A signed GitHub delivery could be replayed by whoever captured it; the replay only
queues a scan that dedupe already holds or that was scanned before, and TLS keeps it from
being captured in the first place.

- **GitHub:** organisation *Settings > Webhooks > Add webhook*: payload URL
  `https://<vm>/hooks/github`, content type `application/json`, secret = the value of
  `SCANX_GITHUB_WEBHOOK_SECRET`, events: *Just the push event*. The ping must return 200.
  Each push queues its head commit (branch deletions, tags and non-allowlisted
  repositories are ignored; the same commit pushed twice queues once).
- **Azure DevOps:** *Project settings > Service hooks > Create subscription > Web Hooks*,
  event *Code pushed*, URL `https://<vm>/hooks/azdo`, basic authentication with
  `SCANX_AZDO_HOOK_USER` / `SCANX_AZDO_HOOK_PASSWORD`. One subscription per project
  (scriptable through the service hooks REST API). Every updated branch's new commit is
  queued.

## 7. CI gating

**GitHub:** follow `ci/github/setup-ruleset.md` (central `scanx.yml`, organisation
secrets, runner group, "Require workflows to pass" ruleset) and read its "What the gate
relies on": ruleset-required workflows do not run on push, so the default-branch baseline
comes from the push webhook (section 6) or `caller.yml`; fork pull requests are skipped;
the PR's own `scanx.yaml` / `.scanx-baseline.json` / `.scanx/` decide its gate, so put
them under `CODEOWNERS`.

**Azure DevOps:**

1. Put `ci/azure/scanx-template.yml` in a central repository (for example `scanx-ci`).
2. Library > Variable groups: create `scanx` with `SCANX_DB_URL`, `SCANX_SMTP_HOST`,
   `SCANX_SMTP_PORT`, `SCANX_SMTP_USER`, `SCANX_SMTP_PASSWORD` (secret), `SCANX_SMTP_FROM`;
   allow the pipelines to use it.
3. In each repository add `azure-pipelines.scanx.yml` from
   `ci/azure/azure-pipelines.example.yml` and create a pipeline from it named
   `<repo>-scanx`.
4. As a project administrator:

   ```powershell
   $env:AZDO_PAT = '<paste the PAT>'   # this session only; never save it in a file or script
   ./ci/azure/apply-branch-policies.ps1 -Organization yourorg -Project YourProject -WhatIf
   ./ci/azure/apply-branch-policies.ps1 -Organization yourorg -Project YourProject
   ```

   Each repository's default branch gets a blocking build-validation policy for its
   `<repo>-scanx` pipeline (or pass `-PipelineId` to use one pipeline).

**Central config (both):** keep the organisation's `scanx.yaml` (fail threshold, rules,
analyzers, email mode) in the central CI repository and let the templates pass it with
`scanx scan --config`. A repository's own `scanx.yaml` may then only add `exclude`
entries; every other key in it is ignored with a note, and the excludes it added are
listed in the JSON report (`summary.repoExcludes`) and the PDF's Scan Settings, so a
reviewer sees what the repository opted out of. Do not set `history.project` in the
central file (every repository would record into one project).

- GitHub: pass `with: { config: scanx/scanx-ci.yaml, config-repository: yourorg/scanx-ci }`
  from `caller.yml`, or — for ruleset-required runs, which get no inputs — set the
  organisation variables `SCANX_CONFIG` and `SCANX_CONFIG_REPOSITORY` (and optionally
  `SCANX_CONFIG_REF`). A private central repository needs the organisation secret
  `SCANX_CONFIG_READ` (a read-only token for it). The central checkout is moved out of the
  workspace before the scan, so it is never scanned.
- Azure DevOps: `extends: { template: ci/azure/scanx-template.yml@scanx, parameters: { config: scanx/scanx-ci.yaml } }`;
  the template checks the `scanx` repository resource out next to the code.

## 7a. Triage

A finding that is a false positive, or an accepted risk, is recorded once per project and
then left out of every later scan's findings, gate, `--fail-on-new`, email and digest
(counted as "Triaged" in the reports):

```sh
scanx triage set <fingerprint> --state false-positive --reason "sanitised by the template layer" --by ada@yourorg.com --path <repo checkout>
scanx triage set <fingerprint> --state accepted-risk --expires 2026-12-31 --reason "WAF rule until the fix ships" --by ada@yourorg.com
scanx triage approve <id> --by bob@yourorg.com       # critical findings: a different person approves
scanx triage revoke <id> --reason "the sanitiser was removed" --by bob@yourorg.com
scanx triage list [--status active|pending_approval|revoked|expired] [--format json]
```

Fingerprints come from the JSON report or `scanx history show`. Accepted risks expire (at
most `triage.maxAcceptDays`, default 90, ahead; the date is exclusive: the decision stops
applying at 00:00 UTC that day); critical decisions do nothing until approved. Run these
with the `scanx_triage` role; a dashboard may write the same table (see
`triage-contract.md`).

## 8. Verify

```sh
scanx queue submit https://github.com/yourorg/some-repo --ref main --path /srv/scanx
scanx queue list --path /srv/scanx            # queued -> running -> done
scanx queue show <id> --path /srv/scanx       # scan id, exit code, masked error if failed
scanx history list --project github.com/yourorg/some-repo
curl http://127.0.0.1:<port>/healthz          # on the VM: {"ok":true,"db":true,"running":0,"queued":0}; remote callers get only {"ok":true}
```

A scan with findings (exit 1) is `done`; `failed` means the clone or the scan itself
failed (see `scanx queue show`); `scanx queue retry <id>` queues it again,
`scanx queue cancel <id>` drops a queued one.

## 9. Troubleshooting

- **Email not sent, connection timeout:** port 587 is blocked; set `SCANX_SMTP_PORT=2525`.
- **Clone fails with 401 / 403:** GitHub: the fine-grained token needs read-only
  *Contents* on the repository (and the organisation must allow fine-grained tokens);
  Azure DevOps: the PAT needs *Code (Read)* and must not be expired.
- **`not in queue.allowedRepos`:** add a pattern; Azure repositories need
  `https://dev.azure.com/<org>/**` or `https://dev.azure.com/<org>/*/_git/*`.
- **Requests stuck `running`:** a worker died; after `queue.staleAfterMs` any worker's
  sweeper requeues them (or fails them once `maxAttempts` is used up).
- **Webhook 401:** the GitHub secret / Azure DevOps credentials differ from the env file;
  **503:** the corresponding variables are not set in the worker's environment.
- **History not recorded:** the worker records with `--require-history`, so the request
  fails with the database error; check `SCANX_DB_URL` and that `scanx history migrate`
  ran after the last upgrade.
