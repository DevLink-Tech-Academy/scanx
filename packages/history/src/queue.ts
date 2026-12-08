import { randomUUID } from "node:crypto";
import type { Db } from "./db.js";

/**
 * The scan queue (`scan_requests`, schema v3). Every state change is one
 * statement guarded by the row's current status (and, for a running row, the
 * claim token handed out when it was claimed), so two workers can never both
 * run a request and a claim that was lost (stale requeue) can never overwrite
 * the outcome of a later claim — even one by the same worker process.
 */

export type RequestStatus = "queued" | "running" | "done" | "failed" | "cancelled";
export type RequestSource = "cli" | "github-webhook" | "azdo-webhook";
export const REQUEST_STATUSES: readonly RequestStatus[] = Object.freeze(["queued", "running", "done", "failed", "cancelled"]);

export interface RequestOptions { analyzers?: string[]; failOn?: string }

export interface ScanRequest {
  id: number;
  repoUrl: string;
  ref: string | null;
  /** The branch the ref was pushed to (webhooks), recorded as the scan's branch. */
  branch: string | null;
  requestedBy: string;
  emailTo: string | null;
  options: RequestOptions;
  source: RequestSource;
  status: RequestStatus;
  priority: number;
  attempts: number;
  maxAttempts: number;
  submittedAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  heartbeatAt: string | null;
  workerId: string | null;
  /** Identifies one claim of the request; heartbeat / complete / release need it. */
  claimToken: string | null;
  scanId: number | null;
  exitCode: number | null;
  error: string | null;
  dedupeKey: string | null;
}

export interface NewRequest {
  repoUrl: string;
  ref?: string | null;
  branch?: string | null;
  requestedBy: string;
  emailTo?: string | null;
  options?: RequestOptions;
  source: RequestSource;
  priority?: number;
  maxAttempts: number;
  dedupeKey?: string | null;
}

/** The NOTIFY channel a submit wakes workers on; the payload is the schema name. */
export const QUEUE_CHANNEL = "scanx_queue";

const iso = (v: unknown) => (v == null ? null : new Date(v as string | Date).toISOString());
const num = (v: unknown) => (v == null ? null : Number(v));

function toRequest(r: Record<string, unknown>): ScanRequest {
  return {
    id: Number(r.id),
    repoUrl: r.repo_url as string,
    ref: (r.ref as string | null) ?? null,
    branch: (r.branch as string | null) ?? null,
    requestedBy: r.requested_by as string,
    emailTo: (r.email_to as string | null) ?? null,
    options: (r.options as RequestOptions | null) ?? {},
    source: r.source as RequestSource,
    status: r.status as RequestStatus,
    priority: Number(r.priority),
    attempts: Number(r.attempts),
    maxAttempts: Number(r.max_attempts),
    submittedAt: iso(r.submitted_at)!,
    startedAt: iso(r.started_at),
    finishedAt: iso(r.finished_at),
    heartbeatAt: iso(r.heartbeat_at),
    workerId: (r.worker_id as string | null) ?? null,
    claimToken: (r.claim_token as string | null) ?? null,
    scanId: num(r.scan_id),
    exitCode: num(r.exit_code),
    error: (r.error as string | null) ?? null,
    dedupeKey: (r.dedupe_key as string | null) ?? null,
  };
}

async function notify(db: Db): Promise<void> {
  // The schema name (unquoted) lets a worker ignore another schema's queue.
  await db.pool.query("SELECT pg_notify($1, $2)", [QUEUE_CHANNEL, db.schema.replace(/"/g, "")]);
}

/**
 * Queues a request. With a dedupe key that already has a live (queued or
 * running) request, nothing is inserted and that request's id is returned
 * with `duplicate: true`. Wakes listening workers.
 */
export async function submitRequest(db: Db, r: NewRequest): Promise<{ id: number; duplicate: boolean }> {
  const S = db.schema;
  for (let tries = 0; tries < 5; tries++) {
    const ins = await db.pool.query(
      `INSERT INTO ${S}.scan_requests (repo_url, ref, requested_by, email_to, options, source, priority, max_attempts, dedupe_key, branch)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       ON CONFLICT (dedupe_key) WHERE status IN ('queued', 'running') AND dedupe_key IS NOT NULL DO NOTHING
       RETURNING id`,
      [r.repoUrl, r.ref ?? null, r.requestedBy, r.emailTo ?? null, JSON.stringify(r.options ?? {}), r.source,
        r.priority ?? 0, r.maxAttempts, r.dedupeKey ?? null, r.branch ?? null],
    );
    if (ins.rowCount === 1) {
      await notify(db);
      return { id: Number(ins.rows[0].id), duplicate: false };
    }
    const live = await db.pool.query(
      `SELECT id FROM ${S}.scan_requests WHERE dedupe_key = $1 AND status IN ('queued', 'running')`, [r.dedupeKey],
    );
    if (live.rowCount === 1) return { id: Number(live.rows[0].id), duplicate: true };
    // The live duplicate finished between the two statements: insert again.
  }
  throw new Error(`could not queue ${r.repoUrl}: the dedupe key keeps changing state`);
}

/**
 * Takes the highest-priority, oldest queued request for `workerId` and marks
 * it running (counting the attempt). `FOR UPDATE SKIP LOCKED` makes
 * concurrent claimers take different rows instead of blocking or colliding.
 */
export async function claimNext(db: Db, workerId: string): Promise<ScanRequest | null> {
  const S = db.schema;
  const r = await db.pool.query(
    `UPDATE ${S}.scan_requests
        SET status = 'running', worker_id = $1, claim_token = $2, started_at = now(), heartbeat_at = now(),
            attempts = attempts + 1, finished_at = NULL, error = NULL
      WHERE id = (SELECT id FROM ${S}.scan_requests WHERE status = 'queued'
                   ORDER BY priority DESC, id FOR UPDATE SKIP LOCKED LIMIT 1)
      RETURNING *`,
    [workerId, randomUUID()],
  );
  return r.rowCount === 1 ? toRequest(r.rows[0]) : null;
}

/** Refreshes a running request's heartbeat; false when this claim no longer holds it. */
export async function heartbeat(db: Db, id: number, claimToken: string): Promise<boolean> {
  const r = await db.pool.query(
    `UPDATE ${db.schema}.scan_requests SET heartbeat_at = now() WHERE id = $1 AND claim_token = $2 AND status = 'running'`,
    [id, claimToken],
  );
  return r.rowCount === 1;
}

/** Records a running request's outcome; a no-op (false) when this claim no longer holds it. */
export async function completeRequest(
  db: Db, id: number, claimToken: string,
  r: { status: "done" | "failed"; scanId?: number | null; exitCode?: number | null; error?: string | null },
): Promise<boolean> {
  const u = await db.pool.query(
    `UPDATE ${db.schema}.scan_requests
        SET status = $3, scan_id = $4, exit_code = $5, error = $6, finished_at = now()
      WHERE id = $1 AND claim_token = $2 AND status = 'running'`,
    [id, claimToken, r.status, r.scanId ?? null, r.exitCode ?? null, r.error ?? null],
  );
  return u.rowCount === 1;
}

/**
 * Running requests whose heartbeat is older than `staleAfterMs` (their worker
 * died): back to the queue, or failed once they used every attempt. A row
 * leaves `running` in the same statement, so it is requeued once per stale
 * period however many sweepers run. `keep` lists the claim tokens the calling
 * worker still holds: a worker never sweeps its own live jobs.
 */
export async function requeueStale(
  db: Db, staleAfterMs: number, keep: readonly string[] = [],
): Promise<{ requeued: number[]; failed: number[] }> {
  const r = await db.pool.query(
    `UPDATE ${db.schema}.scan_requests
        SET status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'queued' END,
            finished_at = CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END,
            error = CASE WHEN attempts >= max_attempts
                         THEN 'worker ' || coalesce(worker_id, '?') || ' stopped responding (attempt ' || attempts || ' of ' || max_attempts || ')'
                         ELSE NULL END,
            worker_id = CASE WHEN attempts >= max_attempts THEN worker_id ELSE NULL END,
            claim_token = NULL,
            started_at = CASE WHEN attempts >= max_attempts THEN started_at ELSE NULL END,
            heartbeat_at = CASE WHEN attempts >= max_attempts THEN heartbeat_at ELSE NULL END
      WHERE status = 'running' AND heartbeat_at < now() - make_interval(secs => $1::double precision / 1000)
        AND NOT (coalesce(claim_token, '') = ANY($2::text[]))
      RETURNING id, status`,
    [staleAfterMs, [...keep]],
  );
  const ids = (s: string) => r.rows.filter((x) => x.status === s).map((x) => Number(x.id)).sort((a, b) => a - b);
  const requeued = ids("queued");
  if (requeued.length > 0) await notify(db);
  return { requeued, failed: ids("failed") };
}

/** Graceful stop: a running request goes back to the queue; the interrupted attempt is not counted. */
export async function releaseRequest(db: Db, id: number, claimToken: string): Promise<boolean> {
  const r = await db.pool.query(
    `UPDATE ${db.schema}.scan_requests
        SET status = 'queued', worker_id = NULL, claim_token = NULL, started_at = NULL, heartbeat_at = NULL,
            attempts = greatest(attempts - 1, 0)
      WHERE id = $1 AND claim_token = $2 AND status = 'running'`,
    [id, claimToken],
  );
  if (r.rowCount === 1) await notify(db);
  return r.rowCount === 1;
}

/** Newest first. */
export async function listRequests(db: Db, f: { status?: RequestStatus; limit: number }): Promise<ScanRequest[]> {
  const r = f.status
    ? await db.pool.query(`SELECT * FROM ${db.schema}.scan_requests WHERE status = $1 ORDER BY id DESC LIMIT $2`, [f.status, f.limit])
    : await db.pool.query(`SELECT * FROM ${db.schema}.scan_requests ORDER BY id DESC LIMIT $1`, [f.limit]);
  return r.rows.map(toRequest);
}

export async function getRequest(db: Db, id: number): Promise<ScanRequest | null> {
  const r = await db.pool.query(`SELECT * FROM ${db.schema}.scan_requests WHERE id = $1`, [id]);
  return r.rowCount === 1 ? toRequest(r.rows[0]) : null;
}

/** Queued requests only (a running one finishes). */
export async function cancelRequest(db: Db, id: number): Promise<boolean> {
  const r = await db.pool.query(
    `UPDATE ${db.schema}.scan_requests SET status = 'cancelled', finished_at = now() WHERE id = $1 AND status = 'queued'`, [id],
  );
  return r.rowCount === 1;
}

export class DuplicateLiveRequestError extends Error {}

/**
 * A failed request back to the queue with its attempts reset. Refused (thrown)
 * when another live request already holds its dedupe key.
 */
export async function retryRequest(db: Db, id: number): Promise<boolean> {
  try {
    const r = await db.pool.query(
      `UPDATE ${db.schema}.scan_requests
          SET status = 'queued', attempts = 0, error = NULL, finished_at = NULL, started_at = NULL, heartbeat_at = NULL,
              worker_id = NULL, claim_token = NULL, scan_id = NULL, exit_code = NULL
        WHERE id = $1 AND status = 'failed'`,
      [id],
    );
    if (r.rowCount === 1) await notify(db);
    return r.rowCount === 1;
  } catch (err) {
    if ((err as { code?: string }).code === "23505") {
      throw new DuplicateLiveRequestError(`request #${id}'s commit is already queued or running`);
    }
    throw err;
  }
}

/** Counts per status (for the worker's health endpoint). */
export async function queueCounts(db: Db): Promise<Record<RequestStatus, number>> {
  const r = await db.pool.query(`SELECT status, count(*)::int AS n FROM ${db.schema}.scan_requests GROUP BY status`);
  const out = { queued: 0, running: 0, done: 0, failed: 0, cancelled: 0 } as Record<RequestStatus, number>;
  for (const row of r.rows) out[row.status as RequestStatus] = row.n;
  return out;
}
