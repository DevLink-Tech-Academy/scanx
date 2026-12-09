import type pg from "pg";
import { groupFindings, type Finding } from "@scanx-sec/core";
import type { ScanReport } from "@scanx-sec/reporters";
import { withTransaction, type Db } from "./db.js";
import type { ScanIdentity } from "./identity.js";

/** What the recorder needs to know about the run itself (not in the report). */
export interface RecordMeta {
  startedAt: Date;
  finishedAt: Date;
  scanxVersion: string;
  rulesHash: string | null;
  analyzers: string[];
}

/** Rows per multi-row INSERT: far below PostgreSQL's 65535 bind-parameter limit for every table here. */
const CHUNK = 1000;

/**
 * PostgreSQL rejects NUL (U+0000) in text and json, so one NUL in a finding
 * (a binary file's snippet) would fail the whole recording. Every stored
 * string — deep inside arrays and plain objects, keys included — gets U+FFFD
 * instead. Fingerprints are stored as computed (they are hex, never NUL).
 */
function noNul<T>(v: T): T {
  if (typeof v === "string") return (v.includes("\u0000") ? v.replace(/\u0000/g, "�") : v) as T;
  if (Array.isArray(v)) return v.map(noNul) as T;
  if (v !== null && typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [noNul(k), noNul(x)])) as T;
  }
  return v;
}

/**
 * Multi-row INSERT in chunks. A column written `name::type` is inserted into
 * `name` with its value cast (`$n::type`). Returns every RETURNING row, in order.
 */
async function insertRows(
  c: pg.PoolClient, table: string, cols: string[], rows: unknown[][], returning = "",
): Promise<Record<string, unknown>[]> {
  const names = cols.map((col) => col.split("::")[0]);
  const casts = cols.map((col) => (col.includes("::") ? `::${col.split("::")[1]}` : ""));
  const out: Record<string, unknown>[] = [];
  for (let i = 0; i < rows.length; i += CHUNK) {
    const chunk = rows.slice(i, i + CHUNK);
    const params: unknown[] = [];
    const values = chunk
      .map((r) => `(${r.map((v, j) => { params.push(noNul(v)); return `$${params.length}${casts[j]}`; }).join(", ")})`)
      .join(", ");
    const res = await c.query(`INSERT INTO ${table} (${names.join(", ")}) VALUES ${values} ${returning}`, params);
    out.push(...res.rows);
  }
  return out;
}

/**
 * Records one scan in one transaction: the project (upserted by key), the scan
 * and its analyzers / warnings / metrics, its root-cause groups, the project's
 * issues (one per distinct fingerprint, upserted), and every finding with its
 * trace steps and metadata entries, in report order. All or nothing.
 */
export async function recordScan(
  db: Db, report: ScanReport, id: ScanIdentity, meta: RecordMeta,
): Promise<{ scanId: number; projectId: number }> {
  const S = db.schema;
  return withTransaction(db, async (c) => {
    const project = await c.query(
      // An undetected main branch ($6 null) never overwrites the stored one; a new project defaults to main.
      `INSERT INTO ${S}.projects (key, name, repo_id, root_commit, main_branch) VALUES ($1, $2, $3, $4, COALESCE($5, 'main'))
       ON CONFLICT (key) DO UPDATE SET
         repo_id = COALESCE(EXCLUDED.repo_id, ${S}.projects.repo_id),
         root_commit = COALESCE(EXCLUDED.root_commit, ${S}.projects.root_commit),
         main_branch = COALESCE($6, ${S}.projects.main_branch)
       RETURNING id`,
      noNul([id.projectKey, id.projectName, id.repoId, id.rootCommit, id.mainBranch, id.mainBranch]),
    );
    const projectId = Number(project.rows[0].id);

    const s = report.summary;
    const scan = await c.query(
      `INSERT INTO ${S}.scans (project_id, repo_id, remote_url, branch, commit_sha, commit_time,
         committer_name, committer_email, author_name, author_email, dirty,
         started_at, finished_at, duration_ms, scanx_version, rules_hash, analyzers,
         fail_on, failed, exit_code, degraded, files_scanned, files_skipped, files_errored,
         stat_suppressed, stat_baselined, stat_deduped, stat_disabled_by_config, has_metrics,
         stat_triaged, stat_triaged_fp, stat_triaged_ar, repo_excludes)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,
         $30,$31,$32,$33)
       RETURNING id`,
      noNul([projectId, id.repoId, id.remoteUrl, id.branch, id.commitSha, id.commitTime,
        id.committerName, id.committerEmail, id.authorName, id.authorEmail, id.dirty,
        meta.startedAt, meta.finishedAt, s.durationMs, meta.scanxVersion, meta.rulesHash, meta.analyzers,
        report.failOn, report.failed, report.exitCode, report.degraded, s.filesScanned, s.filesSkipped, s.filesErrored,
        report.stats.suppressed, report.stats.baselined, report.stats.deduped, report.stats.disabledByConfig,
        s.metrics !== undefined,
        report.stats.triaged ?? 0, s.triage?.falsePositive ?? 0, s.triage?.acceptedRisk ?? 0, s.repoExcludes ?? null]),
    );
    const scanId = Number(scan.rows[0].id);

    await insertRows(c, `${S}.scan_analyzers`, ["scan_id", "position", "analyzer", "status"],
      Object.entries(s.analyzerStatus).map(([name, status], i) => [scanId, i, name, status]));
    await insertRows(c, `${S}.scan_warnings`, ["scan_id", "position", "text"],
      s.warnings.map((w, i) => [scanId, i, w]));
    await insertRows(c, `${S}.scan_metrics`, ["scan_id", "position", "name", "value"],
      Object.entries(s.metrics ?? {}).map(([name, value], i) => [scanId, i, name, value]));

    const groupRows = await insertRows(c, `${S}.groups`, ["scan_id", "key", "rule_id", "title", "by", "severity", "file"],
      groupFindings(report.findings).groups.map((g) => [scanId, g.key, g.ruleId, g.title, g.by, g.severity, g.file ?? null]),
      "RETURNING id, key");
    const groupId = new Map(groupRows.map((r) => [String(r.key), Number(r.id)]));

    // One row per distinct fingerprint, in sorted order: concurrent recorders
    // then lock issue rows in the same order and cannot deadlock.
    const firstByFp = new Map<string, Finding>();
    for (const f of report.findings) if (!firstByFp.has(f.fingerprint)) firstByFp.set(f.fingerprint, f);
    const issueRows = await insertRows(c, `${S}.issues`,
      ["project_id", "fingerprint", "rule_id", "analyzer", "first_seen_scan_id", "last_seen_scan_id"],
      [...firstByFp.keys()].sort().map((fp) => {
        const f = firstByFp.get(fp)!;
        return [projectId, fp, f.ruleId, f.analyzer, scanId, scanId];
      }),
      `ON CONFLICT (project_id, fingerprint) DO UPDATE SET
         last_seen_scan_id = GREATEST(${S}.issues.last_seen_scan_id, EXCLUDED.last_seen_scan_id)
       RETURNING id, fingerprint`);
    const issueId = new Map(issueRows.map((r) => [String(r.fingerprint), Number(r.id)]));

    const findingRows = await insertRows(c, `${S}.findings`,
      ["scan_id", "issue_id", "position", "rule_id", "analyzer", "severity", "cwe", "owasp", "message", "fix",
        "file", "start_line", "end_line", "fingerprint", "has_trace", "has_metadata",
        "group_id", "group_key", "group_title", "group_by"],
      report.findings.map((f, i) => [scanId, issueId.get(f.fingerprint), i, f.ruleId, f.analyzer, f.severity,
        f.cwe ?? null, f.owasp ?? null, f.message, f.fix ?? null, f.file, f.startLine, f.endLine, f.fingerprint,
        f.trace !== undefined, f.metadata !== undefined,
        f.group ? groupId.get(f.group.key) ?? null : null,
        f.group?.key ?? null, f.group?.title ?? null, f.group?.by ?? null]),
      "RETURNING id, position");
    const findingId = new Map(findingRows.map((r) => [Number(r.position), Number(r.id)]));

    const trace: unknown[][] = [];
    const metadata: unknown[][] = [];
    report.findings.forEach((f, i) => {
      const fid = findingId.get(i);
      f.trace?.forEach((t, step) => trace.push([fid, step, t.file, t.line, t.snippet, t.note ?? null]));
      Object.entries(f.metadata ?? {}).forEach(([key, value], pos) => metadata.push([fid, pos, key, JSON.stringify(noNul(value))]));
    });
    await insertRows(c, `${S}.finding_trace`, ["finding_id", "step", "file", "line", "snippet", "note"], trace);
    await insertRows(c, `${S}.finding_metadata`, ["finding_id", "position", "key", "value::json"], metadata);

    return { scanId, projectId };
  });
}
