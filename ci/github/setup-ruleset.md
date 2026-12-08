# Require the scanx workflow in every GitHub repository

1. Create a central repository in the organisation (for example `scanx-ci`) and copy
   `ci/github/scanx.yml` to `.github/workflows/scanx.yml` in it. Under the repository's
   *Settings > Actions > General > Access*, allow access from repositories in the
   organisation.
2. Organisation *Settings > Secrets and variables > Actions*: add the organisation secrets
   `SCANX_DB_URL`, `SCANX_SMTP_HOST`, `SCANX_SMTP_PORT` (2525 where 587 is blocked),
   `SCANX_SMTP_USER`, `SCANX_SMTP_PASSWORD`, `SCANX_SMTP_FROM`, available to all
   repositories (or the selected ones).
3. Organisation *Settings > Actions > Runner groups*: create a group for the scanx
   self-hosted runner, available to all repositories but restricted to **Selected
   workflows** = `scanx-ci/.github/workflows/scanx.yml@refs/heads/main` only, and give
   the runner the label `scanx`. Run the runner under its own OS account (ideally on its
   own or an ephemeral host), never the worker's service account — see section 0 of
   `docs/operations/org-scanning-runbook.md`. Under *Settings > Actions > Fork pull
   request workflows*, do not run workflows from fork pull requests on self-hosted
   runners.
4. Organisation *Settings > Repository > Rulesets > New branch ruleset*:
   - Enforcement status: Active; target repositories: All repositories;
   - target branches: the default branch (add more patterns if wanted);
   - rule "Require workflows to pass before merging": add workflow
     `scanx-ci/.github/workflows/scanx.yml` from its default branch.
   A pull request can then merge only when the scan passes; `--fail-on-new` fails only
   on findings absent from the latest recorded default-branch scan.
5. Plans without organisation rulesets: put `ci/github/caller.yml` in each repository as
   `.github/workflows/scanx.yml` (replace `YOUR-ORG/YOUR-CI-REPO`) and make the `scanx`
   check required in each repository's branch protection.

The first scan of a repository's default branch records the baseline; until then
`--fail-on-new` treats every finding as known.

## What the gate relies on

- **Baseline from pushes.** A ruleset-required workflow runs for pull requests, not for
  pushes, so it never records the default branch. The baseline that `--fail-on-new`
  compares against must come from the worker's organisation push webhook (every push is
  queued and recorded, see the runbook) or from `caller.yml`, which also runs on `push`.
  Without either, every PR is compared against nothing and passes.
- **Fork pull requests** get no secrets, and the self-hosted runner must never run fork
  code, so the workflow skips the scan for them (a notice on a GitHub-hosted runner; the
  skipped job counts as passed). Review fork PRs by hand, or push the branch into the
  repository to have it scanned before merging.
- **The PR controls its own gate.** The scan reads the PR's `scanx.yaml`
  (`failOn`, `rules`, `exclude`), `.scanx-baseline.json` and `.scanx/rules/`. Add them to
  `CODEOWNERS` with the security team as owners and require code-owner review in the
  ruleset, so a PR cannot weaken the gate that judges it.
- The JSON artifact is the recorded scan exported by id (`--scan-id-file`), never
  "the latest scan of the branch", so two runs cannot swap reports.
