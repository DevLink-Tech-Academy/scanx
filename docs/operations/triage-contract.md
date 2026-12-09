# Triage contract (for every writer of `scanx.triage`)

scanx (`scanx triage`, `@scanx-sec/history` `triage.ts`) and any dashboard you connect both write
triage decisions into the scan-history database. A dashboard writes with its own SQL, so this
page is the contract both sides keep. The table's CHECK constraints enforce every rule
marked **(DB)**; the rules marked **(writer)** depend on configuration and must be
enforced by the writer.

Schema: history schema v4 (`scanx history migrate`). Role: `scanx_triage`
(`docs/operations/scanx-roles.sql`): SELECT on history, SELECT/INSERT/UPDATE on `triage`,
no DELETE.

## Table `scanx.triage`

| column | type | meaning |
|---|---|---|
| `id` | bigserial | |
| `project_key` | text | the project (`scanx.projects.key`) the decision applies to |
| `fingerprint` | text | the finding fingerprint (`scanx.findings.fingerprint`) |
| `rule_id` | text | the finding's rule, for display |
| `state` | text | `false_positive` or `accepted_risk` |
| `status` | text | `active`, `pending_approval`, `revoked` or `expired` |
| `reason` | text | why; at least 10 characters after trimming **(DB)** |
| `severity` | text | the finding's severity when decided (`critical` … `info`) **(DB)** |
| `decided_by` | text | who decided (email or user id), not blank, stored trimmed — no leading / trailing whitespace of any kind, also for `approved_by` and `revoked_by` **(DB)** |
| `decided_at` | timestamptz | default `now()` |
| `approved_by`, `approved_at` | text, timestamptz | the second person (critical only); both set or both null **(DB)** |
| `expires_at` | timestamptz | accepted_risk: required; false_positive: null **(DB)**; after `decided_at` **(DB)** |
| `revoked_by`, `revoked_at`, `revoke_reason` | | set when revoked **(DB)** |
| `source` | text | `cli` or `sentinel` **(DB)** — a dashboard writes `sentinel` (the value's name is historical) |

Unique: at most one row per (`project_key`, `fingerprint`) with status `active` or
`pending_approval` (partial unique index `triage_live`) **(DB)**.

## Rules

1. **Reason** — trimmed length ≥ 10 **(DB)**.
2. **Expiry** — `accepted_risk` needs `expires_at`; `false_positive` must not have one **(DB)**.
   `expires_at ≤ now() + triage.maxAcceptDays days` (scanx.yaml, default 90) and in the
   future **(writer)**.
3. **Approval** — a `critical` decision is inserted as `pending_approval`; any other as
   `active` **(DB: `pending_approval` only for critical; a critical row can be `active`
   only with `approved_by` set)**. Approval sets `status = 'active'`, `approved_by`,
   `approved_at`; the approver must be a different person:
   `lower(btrim(approved_by)) <> lower(btrim(decided_by))` **(DB)**.
4. **Revoke** — never DELETE. Set `status = 'revoked'`, `revoked_by`, `revoked_at`,
   `revoke_reason` (≥ 10 characters) **(DB)**. The row stays for audit.
5. **Expiry at read time** — a row is in force only when
   `status = 'active' AND (expires_at IS NULL OR expires_at > now())`. A stored `active` or
   `pending_approval` row whose `expires_at` has passed reads as `expired`; readers must use
   the predicate above, not `status` alone.
6. **Pending does not suppress** — only rows in force (rule 5) remove findings.

## Transitions

- (new) → `active` (non-critical) or `pending_approval` (critical)
- `pending_approval` → `active` (approve by a different person, before expiry)
- `active` / `pending_approval` → `revoked` (before expiry)
- `active` / `pending_approval` → `expired` (time passes; stored lazily, see below)
- `revoked` and `expired` are final. A new decision is a new row.

## Reference SQL (what scanx runs; `$n` are parameters)

Insert — first release the slot of an expired live row, then insert, in one transaction:

```sql
BEGIN;
UPDATE scanx.triage SET status = 'expired'
 WHERE project_key = $1 AND fingerprint = $2 AND status IN ('active', 'pending_approval')
   AND expires_at IS NOT NULL AND expires_at <= now();
INSERT INTO scanx.triage (project_key, fingerprint, rule_id, state, status, reason, severity, decided_by, expires_at, source)
VALUES ($1, $2, $3, $4, CASE WHEN $7 = 'critical' THEN 'pending_approval' ELSE 'active' END, $5, $7, $6, $8, 'sentinel');
COMMIT;
```

A unique violation (`23505`) means the pair already has a live decision: revoke it first.

Approve:

```sql
UPDATE scanx.triage SET status = 'active', approved_by = $2, approved_at = now()
 WHERE id = $1 AND status = 'pending_approval' AND (expires_at IS NULL OR expires_at > now())
   AND lower(btrim(decided_by)) <> lower(btrim($2));
```

Revoke:

```sql
UPDATE scanx.triage SET status = 'revoked', revoked_by = $2, revoked_at = now(), revoke_reason = $3
 WHERE id = $1 AND status IN ('active', 'pending_approval') AND (expires_at IS NULL OR expires_at > now());
```

Effective status for display:

```sql
SELECT *, CASE WHEN status IN ('active', 'pending_approval') AND expires_at IS NOT NULL AND expires_at <= now()
               THEN 'expired' ELSE status END AS effective_status
  FROM scanx.triage;
```

An update that matches no row did not happen: re-read the row to tell the user why (not
found, already revoked, expired, not pending, same person).

## What scans do with it

`scanx scan` (history reachable) removes the findings of the scanned project whose
fingerprint has a decision in force, before the fail-on gate, `--fail-on-new`, recording,
the reports and the email. They are counted in the JSON report's `stats.triaged` and
`summary.triage` (`falsePositive`, `acceptedRisk`), the console line
`Triaged: N (false positive F, accepted risk A)` and the PDF's Scan Settings. Recorded
scans keep only the non-triaged findings plus those counts. The weekly digest leaves
triaged findings out too.
