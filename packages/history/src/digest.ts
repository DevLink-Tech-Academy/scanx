import type { Severity } from "@scanx-sec/core";
import { withTransaction, type Db } from "./db.js";

/** One open finding for the weekly digest, with the person it belongs to. */
export interface OpenFinding {
  projectKey: string;
  /** The branch whose latest scan has it (the most recently scanned one, when several do). */
  branch: string | null;
  fingerprint: string;
  ruleId: string;
  severity: Severity;
  message: string;
  file: string;
  startLine: number;
  firstSeenScanId: number;
  /** The committer of the scan in which the finding first appeared (null: unknown). */
  ownerEmail: string | null;
  ownerName: string | null;
  /** That scan commit's author: the owner when the committer is a no-reply address. */
  authorEmail?: string | null;
}

/**
 * Findings still open: present in the LATEST scan of some branch whose scan
 * started at or after `since` (a branch not scanned since then is stale and
 * left out), minus actively triaged ones — one row per project and
 * fingerprint. A finding belongs to the committer of the scan in which it
 * first appeared (`issues.first_seen_scan_id`) — or to that commit's author
 * when the committer is a no-reply address (the digest decides; both are returned).
 */
export async function openFindings(db: Db, o: { since: Date }): Promise<OpenFinding[]> {
  const S = db.schema;
  const rows = (await db.pool.query(
    `WITH latest AS (
       SELECT DISTINCT ON (project_id, branch) id, project_id, branch, started_at
         FROM ${S}.scans ORDER BY project_id, branch, started_at DESC, id DESC),
     cur AS (
       SELECT DISTINCT ON (l.project_id, f.fingerprint) l.project_id, l.branch, f.fingerprint, f.rule_id, f.severity, f.message,
              f.file, f.start_line
         FROM latest l JOIN ${S}.findings f ON f.scan_id = l.id
        WHERE l.started_at >= $1
        ORDER BY l.project_id, f.fingerprint, l.started_at DESC, l.id DESC, f.position)
     SELECT p.key AS project_key, cur.branch, cur.fingerprint, cur.rule_id, cur.severity, cur.message, cur.file, cur.start_line,
            i.first_seen_scan_id, fs.committer_email, fs.committer_name, fs.author_email
       FROM cur JOIN ${S}.projects p ON p.id = cur.project_id
       JOIN ${S}.issues i ON i.project_id = cur.project_id AND i.fingerprint = cur.fingerprint
       JOIN ${S}.scans fs ON fs.id = i.first_seen_scan_id
      WHERE NOT EXISTS (
        SELECT 1 FROM ${S}.triage t WHERE t.project_key = p.key AND t.fingerprint = cur.fingerprint
           AND t.status = 'active' AND (t.expires_at IS NULL OR t.expires_at > now()))
      ORDER BY p.key, cur.fingerprint`,
    [o.since],
  )).rows as Record<string, unknown>[];
  return rows.map((r) => ({
    projectKey: String(r.project_key),
    branch: (r.branch as string | null) ?? null,
    fingerprint: String(r.fingerprint),
    ruleId: String(r.rule_id),
    severity: r.severity as Severity,
    message: String(r.message),
    file: String(r.file),
    startLine: Number(r.start_line),
    firstSeenScanId: Number(r.first_seen_scan_id),
    ownerEmail: (r.committer_email as string | null) ?? null,
    ownerName: (r.committer_name as string | null) ?? null,
    authorEmail: (r.author_email as string | null) ?? null,
  }));
}

/** The latest digest slot (weekday `dayIndex`, 0 = Sunday, at `hourUtc`:00 UTC) at or before `now`. */
export function digestSlot(now: Date, dayIndex: number, hourUtc: number): Date {
  const slot = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), hourUtc));
  slot.setUTCDate(slot.getUTCDate() - ((now.getUTCDay() - dayIndex + 7) % 7));
  if (slot.getTime() > now.getTime()) slot.setUTCDate(slot.getUTCDate() - 7);
  return slot;
}

/**
 * Claims a digest period for this worker: true for exactly one caller however
 * many workers try (a transaction-scoped advisory lock serialises them, and
 * the `digest_runs` row makes the claim permanent). At most once per period:
 * a worker that dies mid-send does not send again.
 */
export async function claimDigestPeriod(db: Db, period: string, workerId: string): Promise<boolean> {
  return withTransaction(db, async (c) => {
    const lock = await c.query("SELECT pg_try_advisory_xact_lock(hashtext('scanx-digest'), hashtext($1)) AS ok", [period]);
    if (!lock.rows[0].ok) return false;
    const ins = await c.query(
      `INSERT INTO ${db.schema}.digest_runs (period, worker_id) VALUES ($1, $2) ON CONFLICT (period) DO NOTHING`, [period, workerId],
    );
    return ins.rowCount === 1;
  });
}

/** Records how many digests a claimed period sent. */
export async function finishDigestPeriod(db: Db, period: string, sent: number): Promise<void> {
  await db.pool.query(`UPDATE ${db.schema}.digest_runs SET finished_at = now(), sent = $2 WHERE period = $1`, [period, sent]);
}
