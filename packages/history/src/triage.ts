import type { Severity } from "@scanx-sec/core";
import { withTransaction, type Db } from "./db.js";

/**
 * Triage decisions (schema v4 `triage`). Every rule lives here so the CLI and
 * the scan agree; the table's CHECK constraints repeat the ones that do not
 * depend on configuration, so a direct SQL writer (a dashboard)
 * cannot break them. The contract such a writer mirrors is
 * docs/operations/triage-contract.md.
 *
 * Expiry is evaluated when a decision is READ: a stored `active` (or
 * `pending_approval`) row whose `expires_at` has passed reads as `expired` and
 * never suppresses. `setTriage` stores that `expired` status for the pair
 * before inserting, so an expired row never holds the one-live-decision slot.
 */

export type TriageState = "false_positive" | "accepted_risk";
export type TriageStatus = "active" | "pending_approval" | "revoked" | "expired";
export type TriageSource = "cli" | "sentinel";
export const TRIAGE_STATES: readonly TriageState[] = Object.freeze(["false_positive", "accepted_risk"] as TriageState[]);
export const TRIAGE_STATUSES: readonly TriageStatus[] = Object.freeze(["active", "pending_approval", "revoked", "expired"] as TriageStatus[]);
/** A reason (decision or revocation) is at least this many characters once trimmed. */
export const MIN_TRIAGE_REASON = 10;

/** A decision that breaks a triage rule (a usage error, not a database fault). */
export class TriageRuleError extends Error {}

export interface TriageRow {
  id: number;
  projectKey: string;
  fingerprint: string;
  ruleId: string;
  state: TriageState;
  /** Effective status: a live row past its expiry reads as `expired`. */
  status: TriageStatus;
  reason: string;
  severity: Severity;
  decidedBy: string;
  decidedAt: string;
  approvedBy: string | null;
  approvedAt: string | null;
  expiresAt: string | null;
  revokedBy: string | null;
  revokedAt: string | null;
  revokeReason: string | null;
  source: TriageSource;
}

export interface NewTriage {
  projectKey: string;
  fingerprint: string;
  ruleId: string;
  state: TriageState;
  reason: string;
  /** The finding's severity when decided; `critical` needs a second person's approval. */
  severity: Severity;
  decidedBy: string;
  /** Required for accepted_risk (at most maxAcceptDays ahead); absent for false_positive. */
  expiresAt?: Date | null;
  source: TriageSource;
}

const DAY_MS = 86_400_000;

/** The same person, ignoring case and surrounding space (`Ada@X.test ` = `ada@x.test`). */
export const samePerson = (a: string, b: string): boolean => a.trim().toLowerCase() === b.trim().toLowerCase();

/** The first rule a new decision breaks, or null. */
export function validateTriage(t: NewTriage, now: Date, maxAcceptDays: number): string | null {
  if (!(TRIAGE_STATES as string[]).includes(t.state)) return `unknown triage state '${t.state}'`;
  if (t.reason.trim().length < MIN_TRIAGE_REASON) return `a reason of at least ${MIN_TRIAGE_REASON} characters is required`;
  if (t.decidedBy.trim() === "") return "who decided is required";
  if (t.state === "false_positive") {
    return t.expiresAt ? "a false positive does not expire (an expiry is for accepted risks)" : null;
  }
  if (!t.expiresAt) return `an accepted risk needs an expiry date (at most ${maxAcceptDays} days ahead)`;
  if (Number.isNaN(t.expiresAt.getTime())) return "the expiry is not a valid date";
  if (t.expiresAt.getTime() <= now.getTime()) return "the expiry must be in the future";
  if (t.expiresAt.getTime() > now.getTime() + maxAcceptDays * DAY_MS) {
    return `an accepted risk may be accepted for at most ${maxAcceptDays} days (triage.maxAcceptDays)`;
  }
  return null;
}

/** SQL: a row that suppresses findings right now. */
export const TRIAGE_ACTIVE_SQL = "status = 'active' AND (expires_at IS NULL OR expires_at > now())";
/** SQL: the effective status (expiry applied at read time). */
const EFFECTIVE_STATUS = `CASE WHEN status IN ('active', 'pending_approval') AND expires_at IS NOT NULL AND expires_at <= now()
  THEN 'expired' ELSE status END`;
const COLUMNS = `id, project_key, fingerprint, rule_id, state, ${EFFECTIVE_STATUS} AS status, reason, severity, decided_by, decided_at,
  approved_by, approved_at, expires_at, revoked_by, revoked_at, revoke_reason, source`;

const iso = (v: unknown) => (v == null ? null : new Date(v as string | Date).toISOString());
const str = (v: unknown) => (v == null ? null : String(v));

function toRow(r: Record<string, unknown>): TriageRow {
  return {
    id: Number(r.id),
    projectKey: String(r.project_key),
    fingerprint: String(r.fingerprint),
    ruleId: String(r.rule_id),
    state: r.state as TriageState,
    status: r.status as TriageStatus,
    reason: String(r.reason),
    severity: r.severity as Severity,
    decidedBy: String(r.decided_by),
    decidedAt: iso(r.decided_at)!,
    approvedBy: str(r.approved_by),
    approvedAt: iso(r.approved_at),
    expiresAt: iso(r.expires_at),
    revokedBy: str(r.revoked_by),
    revokedAt: iso(r.revoked_at),
    revokeReason: str(r.revoke_reason),
    source: r.source as TriageSource,
  };
}

async function getTriage(db: Db, id: number): Promise<TriageRow | null> {
  const r = await db.pool.query(`SELECT ${COLUMNS} FROM ${db.schema}.triage WHERE id = $1`, [id]);
  return r.rowCount === 1 ? toRow(r.rows[0]) : null;
}

async function liveDecision(db: Db, projectKey: string, fingerprint: string): Promise<TriageRow | null> {
  const r = await db.pool.query(
    `SELECT ${COLUMNS} FROM ${db.schema}.triage WHERE project_key = $1 AND fingerprint = $2 AND status IN ('active', 'pending_approval')`,
    [projectKey, fingerprint],
  );
  return r.rowCount === 1 ? toRow(r.rows[0]) : null;
}

const duplicate = (row: TriageRow) =>
  new TriageRuleError(`${row.fingerprint} already has decision #${row.id} (${row.status}); revoke it first`);

/**
 * Records a decision: `pending_approval` for a critical finding (until a
 * different person approves), otherwise `active` at once. One live
 * (active / pending) decision per project and fingerprint.
 */
export async function setTriage(db: Db, t: NewTriage, o: { maxAcceptDays: number; now?: Date }): Promise<TriageRow> {
  const invalid = validateTriage(t, o.now ?? new Date(), o.maxAcceptDays);
  if (invalid) throw new TriageRuleError(invalid);
  const S = db.schema;
  try {
    const id = await withTransaction(db, async (c) => {
      // An expired live row gives up its slot (stored, so every reader agrees).
      await c.query(
        `UPDATE ${S}.triage SET status = 'expired' WHERE project_key = $1 AND fingerprint = $2
            AND status IN ('active', 'pending_approval') AND expires_at IS NOT NULL AND expires_at <= now()`,
        [t.projectKey, t.fingerprint],
      );
      const ins = await c.query(
        `INSERT INTO ${S}.triage (project_key, fingerprint, rule_id, state, status, reason, severity, decided_by, expires_at, source)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
        [t.projectKey, t.fingerprint, t.ruleId, t.state, t.severity === "critical" ? "pending_approval" : "active",
          t.reason.trim(), t.severity, t.decidedBy.trim(), t.expiresAt ?? null, t.source],
      );
      return Number(ins.rows[0].id);
    });
    return (await getTriage(db, id))!;
  } catch (err) {
    if ((err as { code?: string }).code === "23505") {
      const live = await liveDecision(db, t.projectKey, t.fingerprint);
      if (live) throw duplicate(live);
    }
    throw err;
  }
}

/** Why a live-row update matched nothing. */
async function explain(db: Db, id: number, action: string): Promise<never> {
  const row = await getTriage(db, id);
  if (!row) throw new TriageRuleError(`no triage decision #${id}`);
  throw new TriageRuleError(`decision #${id} is ${row.status}; it cannot be ${action}`);
}

/** A second person approves a pending (critical) decision; it becomes active. */
export async function approveTriage(db: Db, id: number, approvedBy: string): Promise<TriageRow> {
  if (approvedBy.trim() === "") throw new TriageRuleError("who approves is required");
  const row = await getTriage(db, id);
  if (!row) throw new TriageRuleError(`no triage decision #${id}`);
  if (row.status !== "pending_approval") throw new TriageRuleError(`decision #${id} is ${row.status}, not pending approval`);
  if (samePerson(row.decidedBy, approvedBy)) {
    throw new TriageRuleError(`decision #${id} was made by ${row.decidedBy}; a different person must approve it`);
  }
  const u = await db.pool.query(
    `UPDATE ${db.schema}.triage SET status = 'active', approved_by = $2, approved_at = now()
      WHERE id = $1 AND status = 'pending_approval' AND (expires_at IS NULL OR expires_at > now())
        AND lower(btrim(decided_by)) <> lower(btrim($2))`,
    [id, approvedBy.trim()],
  );
  if (u.rowCount !== 1) await explain(db, id, "approved");
  return (await getTriage(db, id))!;
}

/** Ends a live decision; the row stays (status `revoked`) for audit. */
export async function revokeTriage(db: Db, id: number, o: { reason: string; revokedBy: string }): Promise<TriageRow> {
  if (o.reason.trim().length < MIN_TRIAGE_REASON) {
    throw new TriageRuleError(`a revocation reason of at least ${MIN_TRIAGE_REASON} characters is required`);
  }
  if (o.revokedBy.trim() === "") throw new TriageRuleError("who revokes is required");
  const u = await db.pool.query(
    `UPDATE ${db.schema}.triage SET status = 'revoked', revoked_by = $2, revoked_at = now(), revoke_reason = $3
      WHERE id = $1 AND status IN ('active', 'pending_approval') AND (expires_at IS NULL OR expires_at > now())`,
    [id, o.revokedBy.trim(), o.reason.trim()],
  );
  if (u.rowCount !== 1) {
    const row = await getTriage(db, id);
    if (row?.status === "revoked") throw new TriageRuleError(`decision #${id} is already revoked`);
    await explain(db, id, "revoked");
  }
  return (await getTriage(db, id))!;
}

/** Decisions, newest first, filtered by project and / or effective status. */
export async function listTriage(db: Db, f: { projectKey?: string; status?: TriageStatus; limit?: number }): Promise<TriageRow[]> {
  const params: unknown[] = [];
  const conds: string[] = [];
  if (f.projectKey !== undefined) { params.push(f.projectKey); conds.push(`project_key = $${params.length}`); }
  if (f.status !== undefined) { params.push(f.status); conds.push(`status = $${params.length}`); }
  params.push(f.limit ?? 1000);
  const r = await db.pool.query(
    `SELECT * FROM (SELECT ${COLUMNS} FROM ${db.schema}.triage) t ${conds.length ? `WHERE ${conds.join(" AND ")}` : ""}
      ORDER BY id DESC LIMIT $${params.length}`,
    params,
  );
  return r.rows.map(toRow);
}

/** fingerprint → state of every decision that suppresses findings of the project right now. */
export async function activeTriage(db: Db, projectKey: string): Promise<Map<string, TriageState>> {
  const r = await db.pool.query(
    `SELECT fingerprint, state FROM ${db.schema}.triage WHERE project_key = $1 AND ${TRIAGE_ACTIVE_SQL}`, [projectKey],
  );
  return new Map(r.rows.map((x) => [String(x.fingerprint), x.state as TriageState]));
}

/** The rule and severity of the latest recorded finding with this fingerprint in the project, or null. */
export async function findingForTriage(
  db: Db, projectKey: string, fingerprint: string,
): Promise<{ ruleId: string; severity: Severity } | null> {
  const S = db.schema;
  const r = await db.pool.query(
    `SELECT f.rule_id, f.severity FROM ${S}.findings f JOIN ${S}.scans s ON s.id = f.scan_id JOIN ${S}.projects p ON p.id = s.project_id
      WHERE p.key = $1 AND f.fingerprint = $2 ORDER BY s.started_at DESC, s.id DESC, f.position LIMIT 1`,
    [projectKey, fingerprint],
  );
  return r.rowCount === 1 ? { ruleId: String(r.rows[0].rule_id), severity: r.rows[0].severity as Severity } : null;
}
