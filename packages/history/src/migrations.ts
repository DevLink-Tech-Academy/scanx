/**
 * Versioned schema migrations. Each builds its DDL for a quoted schema name
 * (`"scanx"`). Never edit a released migration — add the next version.
 */
export interface Migration {
  version: number;
  sql: (S: string) => string;
}

export const MIGRATIONS: readonly Migration[] = [
  {
    version: 1,
    sql: (S) => `
CREATE TABLE ${S}.projects (
  id bigserial PRIMARY KEY,
  key text NOT NULL UNIQUE,
  name text NOT NULL,
  repo_id text,
  root_commit text,
  main_branch text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE ${S}.scans (
  id bigserial PRIMARY KEY,
  project_id bigint NOT NULL REFERENCES ${S}.projects(id),
  repo_id text,
  remote_url text,
  branch text,
  commit_sha text,
  commit_time timestamptz,
  committer_name text,
  committer_email text,
  author_name text,
  author_email text,
  dirty boolean,
  started_at timestamptz NOT NULL,
  finished_at timestamptz NOT NULL,
  duration_ms integer NOT NULL,
  scanx_version text NOT NULL,
  rules_hash text,
  analyzers text[] NOT NULL,
  fail_on text NOT NULL,
  failed boolean NOT NULL,
  exit_code smallint NOT NULL,
  degraded boolean NOT NULL,
  files_scanned integer NOT NULL,
  files_skipped integer NOT NULL,
  files_errored integer NOT NULL,
  stat_suppressed integer NOT NULL,
  stat_baselined integer NOT NULL,
  stat_deduped integer NOT NULL,
  stat_disabled_by_config integer NOT NULL,
  has_metrics boolean NOT NULL
);
CREATE INDEX scans_project_branch_started ON ${S}.scans (project_id, branch, started_at);
CREATE TABLE ${S}.scan_analyzers (
  scan_id bigint NOT NULL REFERENCES ${S}.scans(id) ON DELETE CASCADE,
  position integer NOT NULL,
  analyzer text NOT NULL,
  status text NOT NULL,
  PRIMARY KEY (scan_id, position)
);
CREATE TABLE ${S}.scan_warnings (
  scan_id bigint NOT NULL REFERENCES ${S}.scans(id) ON DELETE CASCADE,
  position integer NOT NULL,
  text text NOT NULL,
  PRIMARY KEY (scan_id, position)
);
CREATE TABLE ${S}.scan_metrics (
  scan_id bigint NOT NULL REFERENCES ${S}.scans(id) ON DELETE CASCADE,
  position integer NOT NULL,
  name text NOT NULL,
  value double precision NOT NULL,
  PRIMARY KEY (scan_id, position)
);
CREATE TABLE ${S}.issues (
  id bigserial PRIMARY KEY,
  project_id bigint NOT NULL REFERENCES ${S}.projects(id),
  fingerprint text NOT NULL,
  rule_id text NOT NULL,
  analyzer text NOT NULL,
  first_seen_scan_id bigint NOT NULL,
  last_seen_scan_id bigint NOT NULL,
  UNIQUE (project_id, fingerprint)
);
CREATE TABLE ${S}.groups (
  id bigserial PRIMARY KEY,
  scan_id bigint NOT NULL REFERENCES ${S}.scans(id) ON DELETE CASCADE,
  key text NOT NULL,
  rule_id text NOT NULL,
  title text NOT NULL,
  by text NOT NULL,
  severity text NOT NULL,
  file text,
  UNIQUE (scan_id, key)
);
CREATE TABLE ${S}.findings (
  id bigserial PRIMARY KEY,
  scan_id bigint NOT NULL REFERENCES ${S}.scans(id) ON DELETE CASCADE,
  issue_id bigint NOT NULL REFERENCES ${S}.issues(id),
  position integer NOT NULL,
  rule_id text NOT NULL,
  analyzer text NOT NULL,
  severity text NOT NULL,
  cwe text,
  owasp text,
  message text NOT NULL,
  fix text,
  file text NOT NULL,
  start_line integer NOT NULL,
  end_line integer NOT NULL,
  fingerprint text NOT NULL,
  has_trace boolean NOT NULL,
  has_metadata boolean NOT NULL,
  group_id bigint REFERENCES ${S}.groups(id),
  group_key text,
  group_title text,
  group_by text,
  UNIQUE (scan_id, position)
);
CREATE INDEX findings_scan ON ${S}.findings (scan_id);
CREATE INDEX findings_fingerprint ON ${S}.findings (fingerprint);
CREATE TABLE ${S}.finding_trace (
  finding_id bigint NOT NULL REFERENCES ${S}.findings(id) ON DELETE CASCADE,
  step integer NOT NULL,
  file text NOT NULL,
  line integer NOT NULL,
  snippet text NOT NULL,
  note text,
  PRIMARY KEY (finding_id, step)
);
CREATE TABLE ${S}.finding_metadata (
  finding_id bigint NOT NULL REFERENCES ${S}.findings(id) ON DELETE CASCADE,
  position integer NOT NULL,
  key text NOT NULL,
  value jsonb NOT NULL,
  PRIMARY KEY (finding_id, position)
);`,
  },
  {
    // jsonb re-sorts object keys, so a nested metadata value (e.g. AI triage's
    // { verdict, confidence, ... }) would not export byte-for-byte. json keeps
    // the recorded text verbatim.
    version: 2,
    sql: (S) => `ALTER TABLE ${S}.finding_metadata ALTER COLUMN value TYPE json USING value::json;`,
  },
  {
    // The scan queue (`scanx queue` / `scanx worker`). A dedupe key (repo +
    // commit) is unique only among live (queued / running) requests, so a burst
    // of identical pushes queues once and the commit can be queued again later.
    version: 3,
    sql: (S) => `
CREATE TABLE ${S}.scan_requests (
  id bigserial PRIMARY KEY,
  repo_url text NOT NULL,
  ref text,
  branch text,
  requested_by text NOT NULL,
  email_to text,
  options json NOT NULL DEFAULT '{}',
  source text NOT NULL CHECK (source IN ('cli', 'github-webhook', 'azdo-webhook')),
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
  priority integer NOT NULL DEFAULT 0,
  attempts integer NOT NULL DEFAULT 0,
  max_attempts integer NOT NULL DEFAULT 3,
  submitted_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  finished_at timestamptz,
  heartbeat_at timestamptz,
  worker_id text,
  claim_token text,
  scan_id bigint REFERENCES ${S}.scans(id),
  exit_code integer,
  error text,
  dedupe_key text
);
CREATE UNIQUE INDEX scan_requests_live_dedupe ON ${S}.scan_requests (dedupe_key)
  WHERE status IN ('queued', 'running') AND dedupe_key IS NOT NULL;
CREATE INDEX scan_requests_claim ON ${S}.scan_requests (status, priority DESC, id);`,
  },
  {
    // Triage decisions (scanx triage and any connected dashboard write them; see
    // docs/operations/triage-contract.md), the weekly digest's once-per-period
    // record, and what a scan recorded about triage and repo excludes. The
    // CHECKs hold the invariants every writer must keep, so a direct SQL
    // writer cannot break them; the expiry cap depends on configuration and is
    // enforced by the writers (triage.ts).
    version: 4,
    sql: (S) => `
ALTER TABLE ${S}.scans
  ADD COLUMN stat_triaged integer NOT NULL DEFAULT 0,
  ADD COLUMN stat_triaged_fp integer NOT NULL DEFAULT 0,
  ADD COLUMN stat_triaged_ar integer NOT NULL DEFAULT 0,
  ADD COLUMN repo_excludes text[];
CREATE TABLE ${S}.triage (
  id bigserial PRIMARY KEY,
  project_key text NOT NULL,
  fingerprint text NOT NULL,
  rule_id text NOT NULL,
  state text NOT NULL CHECK (state IN ('false_positive', 'accepted_risk')),
  status text NOT NULL CHECK (status IN ('active', 'pending_approval', 'revoked', 'expired')),
  reason text NOT NULL CHECK (length(btrim(reason)) >= 10),
  severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
  decided_by text NOT NULL CHECK (btrim(decided_by) <> ''),
  decided_at timestamptz NOT NULL DEFAULT now(),
  approved_by text,
  approved_at timestamptz,
  expires_at timestamptz,
  revoked_by text,
  revoked_at timestamptz,
  revoke_reason text,
  source text NOT NULL CHECK (source IN ('cli', 'sentinel')),
  CONSTRAINT triage_expiry_by_state CHECK ((state = 'accepted_risk') = (expires_at IS NOT NULL)),
  CONSTRAINT triage_expiry_after_decision CHECK (expires_at IS NULL OR expires_at > decided_at),
  -- Person ids are stored trimmed (any whitespace), so the case-insensitive comparison below cannot be padded around.
  CONSTRAINT triage_person_ids_trimmed CHECK (decided_by !~ '^[[:space:]]|[[:space:]]$'
    AND (approved_by IS NULL OR approved_by !~ '^[[:space:]]|[[:space:]]$')
    AND (revoked_by IS NULL OR revoked_by !~ '^[[:space:]]|[[:space:]]$')),
  CONSTRAINT triage_second_approver CHECK (approved_by IS NULL OR lower(btrim(approved_by)) <> lower(btrim(decided_by))),
  CONSTRAINT triage_approval_pair CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
  CONSTRAINT triage_critical_approved CHECK (severity <> 'critical' OR status <> 'active' OR approved_by IS NOT NULL),
  CONSTRAINT triage_pending_is_critical CHECK (status <> 'pending_approval' OR severity = 'critical'),
  CONSTRAINT triage_revocation CHECK (status <> 'revoked'
    OR (revoked_by IS NOT NULL AND btrim(revoked_by) <> '' AND revoked_at IS NOT NULL AND length(btrim(coalesce(revoke_reason, ''))) >= 10))
);
CREATE UNIQUE INDEX triage_live ON ${S}.triage (project_key, fingerprint) WHERE status IN ('active', 'pending_approval');
CREATE INDEX triage_project_status ON ${S}.triage (project_key, status);
CREATE TABLE ${S}.digest_runs (
  period text PRIMARY KEY,
  worker_id text NOT NULL,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  sent integer
);`,
  },
];
