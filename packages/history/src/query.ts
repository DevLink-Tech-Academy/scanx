import { SEVERITY_ORDER, type AnalyzerName, type Finding, type Severity, type TraceStep } from "@scanx-sec/core";
import type { ScanReport } from "@scanx-sec/reporters";
import { newAndFixed } from "./compare.js";
import type { Db } from "./db.js";

export class ScanNotFoundError extends Error {}

type Row = Record<string, unknown>;

/**
 * Findings of the given scans rebuilt from rows, in report order. Optional
 * fields come back only when they were present (nullable columns, has_* flags),
 * so a rebuilt finding is field-for-field the one that was recorded.
 */
export async function loadFindings(db: Db, where: string, params: unknown[]): Promise<(Finding & { scanId: number })[]> {
  const S = db.schema;
  const rows = (await db.pool.query(
    `SELECT id, scan_id, rule_id, analyzer, severity, cwe, owasp, message, fix, file, start_line, end_line,
            fingerprint, has_trace, has_metadata, group_key, group_title, group_by
       FROM ${S}.findings WHERE ${where} ORDER BY scan_id, position`, params,
  )).rows as Row[];
  if (rows.length === 0) return [];
  const ids = rows.map((r) => Number(r.id));
  const trace = new Map<number, TraceStep[]>();
  for (const t of (await db.pool.query(
    `SELECT finding_id, file, line, snippet, note FROM ${S}.finding_trace WHERE finding_id = ANY($1::bigint[]) ORDER BY finding_id, step`, [ids],
  )).rows as Row[]) {
    const list = trace.get(Number(t.finding_id)) ?? [];
    list.push({ file: String(t.file), line: Number(t.line), snippet: String(t.snippet), ...(t.note !== null ? { note: String(t.note) } : {}) });
    trace.set(Number(t.finding_id), list);
  }
  const metadata = new Map<number, Record<string, unknown>>();
  for (const m of (await db.pool.query(
    `SELECT finding_id, key, value FROM ${S}.finding_metadata WHERE finding_id = ANY($1::bigint[]) ORDER BY finding_id, position`, [ids],
  )).rows as Row[]) {
    const obj = metadata.get(Number(m.finding_id)) ?? {};
    obj[String(m.key)] = m.value;
    metadata.set(Number(m.finding_id), obj);
  }
  return rows.map((r) => {
    const id = Number(r.id);
    const f: Finding & { scanId: number } = {
      ruleId: String(r.rule_id),
      analyzer: String(r.analyzer) as AnalyzerName,
      severity: String(r.severity) as Severity,
      ...(r.cwe !== null ? { cwe: String(r.cwe) } : {}),
      ...(r.owasp !== null ? { owasp: String(r.owasp) } : {}),
      message: String(r.message),
      file: String(r.file),
      startLine: Number(r.start_line),
      endLine: Number(r.end_line),
      ...(r.has_trace ? { trace: trace.get(id) ?? [] } : {}),
      ...(r.fix !== null ? { fix: String(r.fix) } : {}),
      fingerprint: String(r.fingerprint),
      ...(r.has_metadata ? { metadata: metadata.get(id) ?? {} } : {}),
      ...(r.group_key !== null
        ? { group: { key: String(r.group_key), title: String(r.group_title), by: String(r.group_by) as "project" | "file" } }
        : {}),
      scanId: Number(r.scan_id),
    };
    return f;
  });
}

/** Rebuilds the exact ScanReport a recorded scan produced. */
export async function loadReport(db: Db, scanId: number): Promise<ScanReport> {
  const S = db.schema;
  const scan = (await db.pool.query(`SELECT * FROM ${S}.scans WHERE id = $1`, [scanId])).rows[0] as Row | undefined;
  if (!scan) throw new ScanNotFoundError(`no scan #${scanId}`);
  const analyzers = (await db.pool.query(`SELECT analyzer, status FROM ${S}.scan_analyzers WHERE scan_id = $1 ORDER BY position`, [scanId])).rows as Row[];
  const warnings = (await db.pool.query(`SELECT text FROM ${S}.scan_warnings WHERE scan_id = $1 ORDER BY position`, [scanId])).rows as Row[];
  const metrics = (await db.pool.query(`SELECT name, value FROM ${S}.scan_metrics WHERE scan_id = $1 ORDER BY position`, [scanId])).rows as Row[];
  const findings = (await loadFindings(db, "scan_id = $1", [scanId])).map(({ scanId: _s, ...f }) => f as Finding);
  return {
    findings,
    summary: {
      filesScanned: Number(scan.files_scanned),
      filesSkipped: Number(scan.files_skipped),
      filesErrored: Number(scan.files_errored),
      durationMs: Number(scan.duration_ms),
      warnings: warnings.map((w) => String(w.text)),
      analyzerStatus: Object.fromEntries(analyzers.map((a) => [String(a.analyzer), String(a.status) as "ok" | "degraded"])),
      ...(scan.has_metrics ? { metrics: Object.fromEntries(metrics.map((m) => [String(m.name), Number(m.value)])) } : {}),
      // The scan's own key order: repoExcludes (central config only), then triage (only when any).
      ...(scan.repo_excludes != null ? { repoExcludes: (scan.repo_excludes as unknown[]).map(String) } : {}),
      ...(Number(scan.stat_triaged) > 0
        ? { triage: { falsePositive: Number(scan.stat_triaged_fp), acceptedRisk: Number(scan.stat_triaged_ar) } }
        : {}),
    },
    stats: {
      suppressed: Number(scan.stat_suppressed),
      baselined: Number(scan.stat_baselined),
      deduped: Number(scan.stat_deduped),
      disabledByConfig: Number(scan.stat_disabled_by_config),
      triaged: Number(scan.stat_triaged),
    },
    failed: Boolean(scan.failed),
    failOn: String(scan.fail_on) as Severity,
    degraded: Boolean(scan.degraded),
    exitCode: Number(scan.exit_code) as 0 | 1 | 2,
  };
}

/** `<id>` (of this project), `latest`, or `latest:<branch>` → a scan id. */
export async function resolveScanRef(db: Db, projectKey: string, ref: string): Promise<number> {
  const S = db.schema;
  const base = `FROM ${S}.scans s JOIN ${S}.projects p ON p.id = s.project_id WHERE p.key = $1`;
  let rows: Row[];
  if (/^\d+$/.test(ref)) {
    rows = (await db.pool.query(`SELECT s.id ${base} AND s.id = $2`, [projectKey, Number(ref)])).rows;
  } else if (ref === "latest") {
    rows = (await db.pool.query(`SELECT s.id ${base} ORDER BY s.started_at DESC, s.id DESC LIMIT 1`, [projectKey])).rows;
  } else if (ref.startsWith("latest:") && ref.length > "latest:".length) {
    rows = (await db.pool.query(`SELECT s.id ${base} AND s.branch = $2 ORDER BY s.started_at DESC, s.id DESC LIMIT 1`,
      [projectKey, ref.slice("latest:".length)])).rows;
  } else {
    throw new ScanNotFoundError(`'${ref}' is not a scan reference (use an id, latest or latest:<branch>)`);
  }
  if (rows.length === 0) throw new ScanNotFoundError(`no scan '${ref}' for project ${projectKey}`);
  return Number(rows[0]!.id);
}

export interface ScanRow {
  id: number;
  startedAt: string;
  branch: string | null;
  commitSha: string | null;
  committerName: string | null;
  committerEmail: string | null;
  authorEmail: string | null;
  failed: boolean;
  scanxVersion: string;
  counts: Record<Severity, number>;
}

const emptyCounts = (): Record<Severity, number> =>
  Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0])) as Record<Severity, number>;

async function severityCounts(db: Db, scanIds: number[]): Promise<Map<number, Record<Severity, number>>> {
  const out = new Map<number, Record<Severity, number>>(scanIds.map((id) => [id, emptyCounts()]));
  if (scanIds.length === 0) return out;
  const rows = (await db.pool.query(
    `SELECT scan_id, severity, count(*)::int AS n FROM ${db.schema}.findings WHERE scan_id = ANY($1::bigint[]) GROUP BY 1, 2`,
    [scanIds],
  )).rows as Row[];
  for (const r of rows) out.get(Number(r.scan_id))![String(r.severity) as Severity] = Number(r.n);
  return out;
}

export async function scanFingerprints(db: Db, scanId: number): Promise<Set<string>> {
  const rows = (await db.pool.query(
    `SELECT DISTINCT fingerprint FROM ${db.schema}.findings WHERE scan_id = $1`, [scanId],
  )).rows as Row[];
  return new Set(rows.map((r) => String(r.fingerprint)));
}

/** The scan before this one on the same project and branch, or null for the first. */
export async function previousScanId(db: Db, scanId: number): Promise<number | null> {
  const S = db.schema;
  const rows = (await db.pool.query(
    `SELECT p.id FROM ${S}.scans c JOIN ${S}.scans p
        ON p.project_id = c.project_id AND p.branch IS NOT DISTINCT FROM c.branch
       AND (p.started_at, p.id) < (c.started_at, c.id)
      WHERE c.id = $1 ORDER BY p.started_at DESC, p.id DESC LIMIT 1`, [scanId],
  )).rows as Row[];
  return rows.length ? Number(rows[0]!.id) : null;
}

export type ScanListRow = ScanRow & { newCount: number | null; fixedCount: number | null };

/**
 * Scans of a project with their new / fixed counts against the previous scan
 * of the same branch — in ONE query (window function for the predecessor, set
 * differences counted in SQL) plus one for severity counts, however many rows.
 * `where` / `params` filter the scans (`o.` columns); the predecessor is found
 * among ALL the project's scans, before filtering.
 */
async function selectScans(db: Db, projectKey: string, where: string, params: unknown[], limit: number): Promise<ScanListRow[]> {
  const S = db.schema;
  const all = [projectKey, ...params, limit];
  const rows = (await db.pool.query(
    `WITH o AS (
       SELECT s.*, LAG(s.id) OVER (PARTITION BY s.project_id, s.branch ORDER BY s.started_at, s.id) AS prev_id
         FROM ${S}.scans s JOIN ${S}.projects p ON p.id = s.project_id WHERE p.key = $1)
     SELECT o.id, o.started_at, o.branch, o.commit_sha, o.committer_name, o.committer_email, o.author_email, o.failed, o.scanx_version,
            CASE WHEN o.prev_id IS NULL THEN NULL ELSE (
              SELECT count(DISTINCT f.fingerprint)::int FROM ${S}.findings f WHERE f.scan_id = o.id
                AND NOT EXISTS (SELECT 1 FROM ${S}.findings g WHERE g.scan_id = o.prev_id AND g.fingerprint = f.fingerprint)) END AS new_count,
            CASE WHEN o.prev_id IS NULL THEN NULL ELSE (
              SELECT count(DISTINCT g.fingerprint)::int FROM ${S}.findings g WHERE g.scan_id = o.prev_id
                AND NOT EXISTS (SELECT 1 FROM ${S}.findings f WHERE f.scan_id = o.id AND f.fingerprint = g.fingerprint)) END AS fixed_count
       FROM o WHERE ${where || "TRUE"}
      ORDER BY o.started_at DESC, o.id DESC LIMIT $${all.length}`, all,
  )).rows as Row[];
  const counts = await severityCounts(db, rows.map((r) => Number(r.id)));
  return rows.map((r) => ({
    id: Number(r.id),
    startedAt: new Date(r.started_at as string).toISOString(),
    branch: (r.branch as string | null) ?? null,
    commitSha: (r.commit_sha as string | null) ?? null,
    committerName: (r.committer_name as string | null) ?? null,
    committerEmail: (r.committer_email as string | null) ?? null,
    authorEmail: (r.author_email as string | null) ?? null,
    failed: Boolean(r.failed),
    scanxVersion: String(r.scanx_version),
    counts: counts.get(Number(r.id))!,
    newCount: r.new_count === null ? null : Number(r.new_count),
    fixedCount: r.fixed_count === null ? null : Number(r.fixed_count),
  }));
}

/** Recent scans, newest first, with new / fixed counts against the previous scan of the same branch. */
export async function listScans(
  db: Db, projectKey: string, opts: { branch?: string; limit?: number; committer?: string } = {},
): Promise<ScanListRow[]> {
  const params: unknown[] = [];
  const conds: string[] = [];
  if (opts.branch !== undefined) {
    params.push(opts.branch);
    conds.push(`o.branch = $${params.length + 1}`);
  }
  if (opts.committer !== undefined) {
    // The user's text is matched literally: its LIKE wildcards and the escape character are escaped.
    params.push(`%${opts.committer.replace(/[\\%_]/g, "\\$&")}%`);
    const p = `$${params.length + 1}`;
    conds.push(`(o.committer_name ILIKE ${p} ESCAPE '\\' OR o.committer_email ILIKE ${p} ESCAPE '\\')`);
  }
  return selectScans(db, projectKey, conds.join(" AND "), params, opts.limit ?? 20);
}

/** One scan's list row (header for `history show`), without loading the rest of the history. */
export async function scanRow(db: Db, projectKey: string, scanId: number): Promise<ScanListRow> {
  const rows = await selectScans(db, projectKey, "o.id = $2", [scanId], 1);
  if (rows.length === 0) throw new ScanNotFoundError(`no scan #${scanId} for project ${projectKey}`);
  return rows[0]!;
}

/**
 * Findings new in `a` / fixed since `b`, the number unchanged, and `reopened`:
 * the new fingerprints already seen in a scan of the project older than `b`
 * (an issue that came back).
 */
export async function diffScans(db: Db, a: number, b: number): Promise<{
  newFindings: Finding[]; fixedFindings: Finding[]; stillCount: number; reopened: string[];
}> {
  const S = db.schema;
  const { newFps, fixedFps, stillFps } = newAndFixed(await scanFingerprints(db, a), await scanFingerprints(db, b));
  const pick = async (scanId: number, fps: string[]): Promise<Finding[]> => fps.length === 0 ? [] :
    (await loadFindings(db, "scan_id = $1 AND fingerprint = ANY($2::text[])", [scanId, fps]))
      .map(({ scanId: _s, ...f }) => f as Finding);
  const reopened = newFps.length === 0 ? [] : ((await db.pool.query(
    `SELECT DISTINCT f.fingerprint FROM ${S}.findings f JOIN ${S}.scans o ON o.id = f.scan_id
       JOIN ${S}.scans base ON base.id = $1 AND base.project_id = o.project_id
      WHERE f.fingerprint = ANY($2::text[]) AND (o.started_at, o.id) < (base.started_at, base.id)
      ORDER BY 1`, [b, newFps],
  )).rows as Row[]).map((r) => String(r.fingerprint));
  return { newFindings: await pick(a, newFps), fixedFindings: await pick(b, fixedFps), stillCount: stillFps.length, reopened };
}

/** Finding counts per scan (oldest first) of a branch's last `last` scans, by severity, rule or analyzer. */
export async function trend(
  db: Db, projectKey: string, opts: { branch: string; last: number; by: "severity" | "rule" | "analyzer" },
): Promise<{ scanId: number; startedAt: string; buckets: Record<string, number> }[]> {
  const S = db.schema;
  const col = opts.by === "rule" ? "rule_id" : opts.by === "analyzer" ? "analyzer" : "severity";
  const scans = ((await db.pool.query(
    `SELECT s.id, s.started_at FROM ${S}.scans s JOIN ${S}.projects p ON p.id = s.project_id
      WHERE p.key = $1 AND s.branch = $2 ORDER BY s.started_at DESC, s.id DESC LIMIT $3`,
    [projectKey, opts.branch, opts.last],
  )).rows as Row[]).reverse();
  const ids = scans.map((s) => Number(s.id));
  const buckets = new Map<number, Record<string, number>>(ids.map((id) => [id, {}]));
  if (ids.length > 0) {
    const rows = (await db.pool.query(
      `SELECT scan_id, ${col} AS k, count(*)::int AS n FROM ${S}.findings
        WHERE scan_id = ANY($1::bigint[]) GROUP BY 1, 2 ORDER BY 2`, [ids],
    )).rows as Row[];
    for (const r of rows) buckets.get(Number(r.scan_id))![String(r.k)] = Number(r.n);
  }
  return scans.map((s) => ({
    scanId: Number(s.id), startedAt: new Date(s.started_at as string).toISOString(), buckets: buckets.get(Number(s.id))!,
  }));
}

/**
 * Distinct issues of a project. An issue is `open` when it was in the latest
 * scan of the branch whose scan last saw it; otherwise `fixed`.
 */
export async function listIssues(db: Db, projectKey: string, state: "open" | "fixed" | "all"): Promise<{
  fingerprint: string; ruleId: string; analyzer: string; firstSeenScanId: number; lastSeenScanId: number; state: "open" | "fixed";
}[]> {
  const S = db.schema;
  const rows = (await db.pool.query(
    `SELECT i.fingerprint, i.rule_id, i.analyzer, i.first_seen_scan_id, i.last_seen_scan_id,
            CASE WHEN i.last_seen_scan_id = (
              SELECT s2.id FROM ${S}.scans s2
               WHERE s2.project_id = i.project_id AND s2.branch IS NOT DISTINCT FROM ls.branch
               ORDER BY s2.started_at DESC, s2.id DESC LIMIT 1) THEN 'open' ELSE 'fixed' END AS state
       FROM ${S}.issues i JOIN ${S}.projects p ON p.id = i.project_id
       JOIN ${S}.scans ls ON ls.id = i.last_seen_scan_id
      WHERE p.key = $1 ORDER BY i.fingerprint`, [projectKey],
  )).rows as Row[];
  return rows
    .map((r) => ({
      fingerprint: String(r.fingerprint), ruleId: String(r.rule_id), analyzer: String(r.analyzer),
      firstSeenScanId: Number(r.first_seen_scan_id), lastSeenScanId: Number(r.last_seen_scan_id),
      state: String(r.state) as "open" | "fixed",
    }))
    .filter((i) => state === "all" || i.state === state);
}

/** The main branch stored for a project, or null for an unknown project. */
export async function projectMainBranch(db: Db, projectKey: string): Promise<string | null> {
  const rows = (await db.pool.query(`SELECT main_branch FROM ${db.schema}.projects WHERE key = $1`, [projectKey])).rows as Row[];
  return rows.length ? String(rows[0]!.main_branch) : null;
}

/**
 * The latest recorded NON-degraded scan of the project's main branch (a scan
 * where an analyzer crashed is never the baseline), its fingerprints and
 * the analyzers it ran (the gate only compares findings of analyzers both scans
 * ran), or null when there is none.
 */
export async function latestMainFingerprints(
  db: Db, projectKey: string, mainBranch: string,
): Promise<{ scanId: number; fingerprints: Set<string>; analyzers: string[] } | null> {
  const rows = (await db.pool.query(
    `SELECT s.id, s.analyzers FROM ${db.schema}.scans s JOIN ${db.schema}.projects p ON p.id = s.project_id
      WHERE p.key = $1 AND s.branch = $2 AND NOT s.degraded
      ORDER BY s.started_at DESC, s.id DESC LIMIT 1`, [projectKey, mainBranch],
  )).rows as Row[];
  if (rows.length === 0) return null;
  const scanId = Number(rows[0]!.id);
  return { scanId, fingerprints: await scanFingerprints(db, scanId), analyzers: (rows[0]!.analyzers as string[]) ?? [] };
}
