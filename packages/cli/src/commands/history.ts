import { errorMessage, loadConfig, type Finding, type ScanxConfig } from "@scanx-sec/core";
import { ConsoleReporter, JsonReporter, renderPdf, SarifReporter } from "@scanx-sec/reporters";
import {
  closeDb, diffScans, HistorySchemaTooNewError, listIssues, listScans, loadReport, maskUrl, migrate, openDb, previousScanId,
  projectMainBranch, resolveHistorySettings, scanRow, schemaVersion,
  resolveIdentity, resolveScanRef, ScanNotFoundError, SCHEMA_VERSION, trend, type Db,
} from "@scanx-sec/history";
import { PDF_NEEDS_OUTPUT, scanStatus, sourceLineReader, writePdfFile } from "../pdf-output.js";
import { emailReport, reportFilename } from "../email.js";
import { basename } from "node:path";

export type HistoryCommand = "list" | "show" | "diff" | "trend" | "issues" | "export" | "migrate";

export interface HistoryArgs {
  rootDir: string;
  format: "console" | "json" | "sarif" | "pdf";
  /** `--output`: where `export --format pdf` writes the report (required for pdf). */
  output?: string;
  ref?: string;
  ref2?: string;
  project?: string;
  branch?: string;
  limit?: number;
  last?: number;
  by?: string;
  state?: string;
  committer?: string;
  /** `export --email`: email the PDF report to the scan's committer. */
  email?: boolean;
  emailTo?: string;
  requireEmail?: boolean;
}

/** What `export --email` adds to a command's result. */
interface RunContext { config: ScanxConfig; env: Record<string, string | undefined>; stderr: string[]; exitCode: 0 | 2 }

class UsageError extends Error {}

/** A fixed-width column that always leaves a separating space (long values are cut with "…"). */
const pad = (s: string, n: number) => (s.length >= n ? `${s.slice(0, n - 2)}… ` : s + " ".repeat(n - s.length));
const short = (sha: string | null) => (sha ? sha.slice(0, 8) : "-");
const loc = (f: Finding) => `${f.severity} ${f.ruleId} ${f.file}:${f.startLine}`;

/** `scanx history <cmd>`: reads the scan-history database with the same connection rules as `scan`. */
export async function runHistory(
  cmd: HistoryCommand, args: HistoryArgs, env: Record<string, string | undefined>,
): Promise<{ exitCode: 0 | 1 | 2; output: string; stderr?: string[] }> {
  if (args.format === "pdf" && !args.output) return { exitCode: 1, output: `scanx history: ${PDF_NEEDS_OUTPUT}` };
  // Counts are validated before connecting: a NaN or fractional count never reaches SQL.
  for (const [flag, v] of [["--limit", args.limit], ["--last", args.last]] as const) {
    if (v !== undefined && !(Number.isSafeInteger(v) && v > 0)) {
      return { exitCode: 1, output: `scanx history: ${flag} must be a positive integer` };
    }
  }
  let config;
  try {
    config = loadConfig(args.rootDir);
  } catch (err) {
    return { exitCode: 2, output: `scanx history: ${(err as Error).message}` };
  }
  const settings = resolveHistorySettings(config.history, env);
  if (!settings) return { exitCode: 1, output: "scanx history: scan history is off (history.enabled: false in scanx.yaml, or SCANX_HISTORY=off)" };
  const db = openDb(settings);
  try {
    const identity = await resolveIdentity(args.rootDir, { ...settings, ...(args.project ? { project: args.project } : {}) });
    const project = identity.projectKey;
    // Only `migrate` changes the schema; read commands never create it as a side effect.
    let version: number;
    try {
      version = cmd === "migrate" ? (await migrate(db)).to : await schemaVersion(db);
    } catch (err) {
      if (err instanceof HistorySchemaTooNewError) return { exitCode: 1, output: `scanx history: ${err.message}` };
      return {
        exitCode: 1,
        output: `scanx history: cannot reach ${settings.describe} (${maskUrl(errorMessage(err))}) — `
          + "set SCANX_DB_URL, or PGUSER / PGPASSWORD for the local default",
      };
    }
    if (version === 0) {
      return { exitCode: 1, output: `scanx history: no scan history in ${settings.describe} yet (run a scan, or scanx history migrate)` };
    }
    if (version > SCHEMA_VERSION) {
      return { exitCode: 1, output: `scanx history: history database schema v${version} is newer than this scanx (v${SCHEMA_VERSION}); upgrade scanx` };
    }
    const mainBranch = identity.mainBranch ?? (await projectMainBranch(db, project)) ?? "main";
    const ctx: RunContext = { config, env, stderr: [], exitCode: 0 };
    const output = await dispatch(cmd, args, db, project, mainBranch, identity.commitSha, ctx);
    return { exitCode: ctx.exitCode, output, ...(ctx.stderr.length > 0 ? { stderr: ctx.stderr } : {}) };
  } catch (err) {
    if (err instanceof ScanNotFoundError || err instanceof UsageError) return { exitCode: 1, output: `scanx history: ${err.message}` };
    return { exitCode: 1, output: `scanx history: ${maskUrl((err as Error)?.message ?? String(err))}` };
  } finally {
    await closeDb(db).catch(() => {});
  }
}

async function dispatch(
  cmd: HistoryCommand, args: HistoryArgs, db: Db, project: string, mainBranch: string, headCommit: string | null, ctx: RunContext,
): Promise<string> {
  const json = args.format === "json";
  switch (cmd) {
    case "migrate":
      return json ? JSON.stringify({ schemaVersion: SCHEMA_VERSION }, null, 2) : `scanx history: schema at v${SCHEMA_VERSION}`;

    case "list": {
      const rows = await listScans(db, project, {
        ...(args.branch ? { branch: args.branch } : {}),
        ...(args.limit ? { limit: args.limit } : {}),
        ...(args.committer ? { committer: args.committer } : {}),
      });
      if (json) return JSON.stringify(rows, null, 2);
      const head = `${pad("#ID", 7)}${pad("STARTED", 21)}${pad("BRANCH", 16)}${pad("COMMIT", 9)}${pad("COMMITTER", 26)}   C   H   M   L   I   NEW FIXED`;
      const n = (v: number) => String(v).padStart(4);
      return [head, ...rows.map((r) => `${pad(`#${r.id}`, 7)}${pad(r.startedAt.slice(0, 19).replace("T", " "), 21)}${pad(r.branch ?? "-", 16)}`
        + `${pad(short(r.commitSha), 9)}${pad(r.committerEmail ?? r.committerName ?? "-", 26)}`
        + `${n(r.counts.critical)}${n(r.counts.high)}${n(r.counts.medium)}${n(r.counts.low)}${n(r.counts.info)}`
        + `${String(r.newCount ?? "-").padStart(6)}${String(r.fixedCount ?? "-").padStart(6)}`)].join("\n");
    }

    case "show": {
      const id = await resolveScanRef(db, project, requireRef(args));
      const report = await loadReport(db, id);
      if (json) return new JsonReporter().format(report);
      const row = await scanRow(db, project, id);
      const header = `scan #${id} ${row.startedAt} ${row.branch ?? "-"} ${short(row.commitSha)} ${row.committerEmail ?? ""}`.trim();
      return `${header}\n${new ConsoleReporter().format(report)}`;
    }

    case "export": {
      const id = await resolveScanRef(db, project, requireRef(args));
      const report = await loadReport(db, id);
      const row = await scanRow(db, project, id);
      // The version the scan ran with, so an export after an upgrade matches what the scan printed.
      const text = () => (args.format === "sarif"
        ? new SarifReporter({ toolVersion: row.scanxVersion }).format(report) : new JsonReporter().format(report));
      if (args.format === "pdf" || args.email) {
        const committer = row.committerEmail ?? row.committerName;
        const meta = {
          project,
          ...(row.branch ? { branch: row.branch } : {}),
          ...(row.commitSha ? { commit: row.commitSha } : {}),
          ...(committer ? { committer } : {}),
          scannedAt: new Date(row.startedAt),
          scanxVersion: row.scanxVersion,
          scanId: id,
          status: await scanStatus(db, id),
          // Source lines only when the working tree is at the scanned commit.
          ...(row.commitSha && row.commitSha === headCommit ? { readLine: sourceLineReader(args.rootDir) } : {}),
        };
        const pdf = await renderPdf(report, meta);
        const out = args.format === "pdf" ? writePdfFile(pdf, args.output!) : text();
        if (args.email) {
          const sent = await emailReport({
            report, meta, committerEmail: row.committerEmail, authorEmail: row.authorEmail, ...(args.emailTo ? { explicitTo: args.emailTo } : {}),
            skipRecipients: ctx.config.email.skipRecipients, timeoutMs: ctx.config.email.timeoutMs, env: ctx.env,
            pdf, filename: args.output ? basename(args.output) : reportFilename(project), json: new JsonReporter().format(report),
          });
          ctx.stderr.push(...sent.stderr);
          if (sent.failed && args.requireEmail) ctx.exitCode = 2;
        }
        return out;
      }
      return text();
    }

    case "diff": {
      const a = await resolveScanRef(db, project, requireRef(args));
      const b = args.ref2 !== undefined ? await resolveScanRef(db, project, args.ref2) : await previousScanId(db, a);
      if (b === null) throw new UsageError(`scan #${a} has no earlier scan on its branch to compare against`);
      const d = await diffScans(db, a, b);
      if (json) return JSON.stringify({ scan: a, against: b, ...d }, null, 2);
      return [
        `scan #${a} against #${b}`,
        `new (${d.newFindings.length})`, ...d.newFindings.map((f) => `  ${loc(f)}${d.reopened.includes(f.fingerprint) ? "  (came back)" : ""}`),
        `fixed (${d.fixedFindings.length})`, ...d.fixedFindings.map((f) => `  ${loc(f)}`),
        `unchanged: ${d.stillCount}`,
      ].join("\n");
    }

    case "trend": {
      const by = (args.by ?? "severity") as "severity" | "rule" | "analyzer";
      if (!["severity", "rule", "analyzer"].includes(by)) throw new UsageError(`--by must be severity, rule or analyzer (got '${by}')`);
      const rows = await trend(db, project, { branch: args.branch ?? mainBranch, last: args.last ?? 20, by });
      if (json) return JSON.stringify(rows, null, 2);
      const keys = [...new Set(rows.flatMap((r) => Object.keys(r.buckets)))].sort();
      const total = (r: (typeof rows)[number]) => Object.values(r.buckets).reduce((s, v) => s + v, 0);
      const lines = [`${pad("#ID", 7)}${pad("DATE", 12)}${keys.map((k) => pad(k, Math.max(8, k.length + 2))).join("")}TOTAL`,
        ...rows.map((r) => `${pad(`#${r.scanId}`, 7)}${pad(r.startedAt.slice(0, 10), 12)}`
          + `${keys.map((k) => pad(String(r.buckets[k] ?? 0), Math.max(8, k.length + 2))).join("")}${total(r)}`)];
      if (rows.length >= 2) {
        const delta = total(rows[rows.length - 1]!) - total(rows[0]!);
        lines.push(`net change: ${delta >= 0 ? "+" : ""}${delta}`);
      }
      return lines.join("\n");
    }

    case "issues": {
      const state = (args.state ?? "open") as "open" | "fixed" | "all";
      if (!["open", "fixed", "all"].includes(state)) throw new UsageError(`--state must be open, fixed or all (got '${state}')`);
      const rows = await listIssues(db, project, state);
      if (json) return JSON.stringify(rows, null, 2);
      return [`${pad("STATE", 7)}${pad("FIRST", 8)}${pad("LAST", 8)}${pad("RULE", 40)}FINGERPRINT`,
        ...rows.map((i) => `${pad(i.state, 7)}${pad(`#${i.firstSeenScanId}`, 8)}${pad(`#${i.lastSeenScanId}`, 8)}${pad(i.ruleId, 40)}${i.fingerprint.slice(0, 12)}`)].join("\n");
    }
  }
}

function requireRef(args: HistoryArgs): string {
  if (!args.ref) throw new UsageError("a scan reference is required (an id, latest or latest:<branch>)");
  return args.ref;
}
