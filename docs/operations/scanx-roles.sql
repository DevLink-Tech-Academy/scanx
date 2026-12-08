-- scanx database roles: least privilege per client. Run as the schema owner AFTER
-- `scanx history migrate` (and again after an upgrade adds tables).
-- Create the login roles first (passwords typed at the prompt, never saved in a file):
--   CREATE ROLE scanx_ci LOGIN;      \password scanx_ci
--   CREATE ROLE scanx_worker LOGIN;  \password scanx_worker
--   CREATE ROLE scanx_submit LOGIN;  \password scanx_submit
--   CREATE ROLE scanx_triage LOGIN;  \password scanx_triage
-- If your schema or role names differ, replace them below.

GRANT USAGE ON SCHEMA scanx TO scanx_ci, scanx_worker, scanx_submit, scanx_triage;
GRANT SELECT ON scanx.schema_migrations TO scanx_ci, scanx_worker, scanx_submit, scanx_triage;

-- CI runners (`scanx scan --record --fail-on-new`, `scanx history export`): read and append
-- scan history. UPDATE only where recording upserts: projects (root commit / main branch)
-- and issues (last-seen scan). No DELETE anywhere, no access to the scan queue.
GRANT SELECT, INSERT ON scanx.scans, scanx.scan_analyzers, scanx.scan_warnings, scanx.scan_metrics,
  scanx.groups, scanx.findings, scanx.finding_trace, scanx.finding_metadata TO scanx_ci;
GRANT SELECT, INSERT, UPDATE ON scanx.projects, scanx.issues TO scanx_ci;
GRANT USAGE ON SEQUENCE scanx.projects_id_seq, scanx.scans_id_seq, scanx.issues_id_seq, scanx.groups_id_seq,
  scanx.findings_id_seq TO scanx_ci;
-- Scans honour triage decisions: read-only.
GRANT SELECT ON scanx.triage TO scanx_ci;

-- The worker (queue consumer, webhook intake, recording): the CI grants plus the queue.
GRANT SELECT, INSERT ON scanx.scans, scanx.scan_analyzers, scanx.scan_warnings, scanx.scan_metrics,
  scanx.groups, scanx.findings, scanx.finding_trace, scanx.finding_metadata TO scanx_worker;
GRANT SELECT, INSERT, UPDATE ON scanx.projects, scanx.issues, scanx.scan_requests TO scanx_worker;
GRANT USAGE ON SEQUENCE scanx.projects_id_seq, scanx.scans_id_seq, scanx.issues_id_seq, scanx.groups_id_seq,
  scanx.findings_id_seq, scanx.scan_requests_id_seq TO scanx_worker;
-- Queued scans honour triage (read-only); the weekly digest claims its period once across workers.
GRANT SELECT ON scanx.triage TO scanx_worker;
GRANT SELECT, INSERT, UPDATE ON scanx.digest_runs TO scanx_worker;

-- Triage decisions (a dashboard, or `scanx triage` run by a reviewer): read the
-- scan history, record / approve / revoke decisions. No DELETE (a revoked decision stays for
-- audit), no scan recording, no access to the scan queue. See triage-contract.md.
GRANT SELECT ON scanx.projects, scanx.scans, scanx.scan_analyzers, scanx.scan_warnings, scanx.scan_metrics,
  scanx.groups, scanx.findings, scanx.finding_trace, scanx.finding_metadata, scanx.issues TO scanx_triage;
GRANT SELECT, INSERT, UPDATE ON scanx.triage TO scanx_triage;
GRANT USAGE ON SEQUENCE scanx.triage_id_seq TO scanx_triage;

-- People who queue scans (`scanx queue submit | list | show`): the queue table only.
-- cancel / retry change a request's state: run them with the worker role (operators).
GRANT SELECT, INSERT ON scanx.scan_requests TO scanx_submit;
GRANT USAGE ON SEQUENCE scanx.scan_requests_id_seq TO scanx_submit;
