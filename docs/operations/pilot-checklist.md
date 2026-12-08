# Pilot checklist — org scanning on two repos

Goal: run the full org-scanning path end to end on **one GitHub repo and one
Azure DevOps repo** before turning on org-wide rulesets / branch policies.
Each step says what to do, how to check it, and where the details are in
[`org-scanning-runbook.md`](org-scanning-runbook.md). Tick every box.

Pick two low-risk, actively developed repos (a few commits a week), with an
owner who agrees to receive the emails and give feedback.

## Day 0 — VM and database

- [ ] VM built per runbook §1 (Node LTS, git, PostgreSQL ≥ 14, outbound TCP
      to the SMTP relay, on **587** or, where that is blocked, 2525).
      Check: `node -v`, `git --version`, `psql --version`;
      `Test-NetConnection <smtp-host> -Port <port>` (Windows) /
      `nc -vz <smtp-host> <port>` (Linux) → open.
- [ ] Runner / agent account is **separate** from the worker account (§0).
- [ ] Schema created by the owner role: `scanx history migrate` → `schema at v4`.
- [ ] Roles applied: `psql -f docs/operations/scanx-roles.sql`, passwords set
      with `\password scanx_ci`, `scanx_worker`, `scanx_submit`, `scanx_triage`.
      Check: `\du scanx_*` lists four roles.
- [ ] Store the SMTP password only in the worker env file / CI secrets (rotate
      it first if it was ever shared anywhere else).

## Day 1 — worker service

- [ ] Worker `scanx.yaml` (§4): `queue.allowedRepos` contains exactly the two
      pilot repos (not the whole org yet); `queue.allowedEmailDomains:
      [example.com]`; `email.mode: new-only`; `email.digest: weekly`.
- [ ] Env file with `SCANX_DB_URL` (scanx_worker), `SCANX_SMTP_*`
      (port 2525), `SCANX_GITHUB_TOKEN` (fine-grained, read-only Contents on the
      pilot repo), `SCANX_AZDO_TOKEN` (PAT, Code: Read), webhook secrets.
      Permissions: `chmod 600` / `icacls` service account only (§4).
- [ ] Dry run first: `scanx service install --platform <windows|systemd|docker> --dry-run --out ./svc`;
      read the generated files; then install for real (§5).
      Check: `scanx service status` → running; restarts after
      `scanx service stop` + start; survives a VM reboot.
- [ ] Manual queue test:
      ```
      scanx queue submit https://github.com/acme/<pilot-repo> --ref main --email-to <you>@example.com
      scanx queue list
      scanx queue show <id>
      ```
      Check: status `done`, a `scan_id`, exit code 0/1; you receive the email
      with PDF + JSON (first scan of a branch counts every finding as new).
- [ ] Same for the Azure DevOps pilot repo
      (`https://dev.azure.com/<org>/<project>/_git/<repo>`).
- [ ] History: `scanx history list --project github.com/acme/<pilot-repo>` shows the scan.

## Day 2 — webhooks (every push scanned)

- [ ] TLS reverse proxy in front of `scanx worker --listen <port>`
      forwarding only `/hooks/*` (§6).
- [ ] GitHub: webhook on the pilot repo first (not the org yet), content
      type JSON, secret = `SCANX_GITHUB_WEBHOOK_SECRET`, events: push.
      Check: GitHub "Recent deliveries" → 202; `scanx queue list` shows a
      `github-webhook` request; it completes.
- [ ] Azure DevOps: service hook "Code pushed" on the pilot repo with basic
      auth (`SCANX_AZDO_HOOK_USER` / `SCANX_AZDO_HOOK_PASSWORD`).
      Check: hook history 202; request completes.
- [ ] New-only email: push a commit that adds nothing new → no email (stderr
      of the job shows "no new findings"); push a commit that adds a finding
      (e.g. a test string `const k = "AKIAQWERTYUIOPASDFGH";` in a throwaway
      branch) → the committer gets one email listing the new finding.
      Delete the throwaway branch afterwards.

## Day 3 — CI gate on the pilot repos

- [ ] Central config repo with `scanx.yaml` (the org gate settings) and the
      reusable workflow / template (§7). Org variables `SCANX_CONFIG`,
      `SCANX_CONFIG_REPOSITORY`, `SCANX_CONFIG_REF` (+ `SCANX_CONFIG_READ`
      secret if private).
- [ ] GitHub pilot repo: add `ci/github/caller.yml` (fill `YOUR-ORG` /
      `YOUR-CI-REPO`); runner group restricted to the central workflow (§0).
      Check: a PR run passes on a clean change; a PR that adds the test
      secret fails with `new since main` and the PDF/JSON artifacts are
      attached; the default-branch push run records the baseline.
- [ ] Azure pilot repo: pipeline extending `ci/azure/scanx-template.yml`,
      variable group `scanx`, then
      `ci/azure/apply-branch-policies.ps1 -Project <p> -PipelineNamePattern '{repo}-scanx' -WhatIf`
      → review → run without `-WhatIf` for the pilot repo only.
      Check: PR blocked by a new finding, passes when removed.
- [ ] Fork PR (GitHub): open one from a fork → notice job, scan skipped
      (expected; forks need manual review).

## Day 4 — triage and digest

- [ ] Triage a finding as false positive:
      `scanx triage set <fingerprint> --state false-positive --reason "…" --by <you> --project <key>`.
      Check: next scan shows `Triaged: 1`, the finding is gone from the
      report / gate / email.
- [ ] Critical triage needs a second person: set as one person →
      `pending_approval`; approve as another → `active`; approving as the same
      person is refused.
- [ ] Accepted risk with `--expires` in a few days; confirm it comes back
      after expiry.
- [ ] Digest: `scanx digest --dry-run` lists who would get what; run once for
      yourself with `--to <you>@example.com`.

## Day 5+ — observe for one to two weeks, then decide

Track: emails per developer per day, false-positive reports from the pilot
owners, scan duration (queue `started_at`→`finished_at`), failed requests
(`scanx queue list --status failed`), disk use of `workDir`.

Go / no-go for org-wide rollout:
- [ ] No failed requests you cannot explain.
- [ ] Pilot owners find the emails useful (not noisy).
- [ ] Gate blocked only on genuinely new findings.
- [ ] Then: widen `queue.allowedRepos` to the org patterns, add the org
      webhook, the GitHub ruleset (all repos) and the Azure policy script for
      every project (§6–§7).
