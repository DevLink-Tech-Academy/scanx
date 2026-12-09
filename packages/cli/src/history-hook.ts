import { errorMessage, type Finding, type ScanxConfig } from "@scanx-sec/core";
import type { PdfStatus, ScanReport } from "@scanx-sec/reporters";
import { scanStatus } from "./pdf-output.js";
import {
  activeTriage, closeDb, EMBEDDED_BUSY, latestMainFingerprints, maskUrl, migrate, newAndFixed, openDb, projectMainBranch, recordScan, resolveHistorySettings,
  resolveIdentity, type RecordMeta,
} from "@scanx-sec/history";

export interface HistoryScanOptions {
  record: boolean;
  requireHistory: boolean;
  failOnNew: boolean;
  branch?: string;
  /** Compare the recorded scan with the previous one (for the PDF report's status section). */
  status?: boolean;
}

/** What the hook changes about a finished scan: its exit code (null = unchanged), the gate's list, and stderr lines. */
export interface HistoryOutcome {
  exitCode: 0 | 1 | 2 | null;
  newSinceMain: { mainBranch: string; scanId: number; findings: Finding[] } | null;
  stderr: string[];
  /** Set when `status` was asked for and the scan was recorded. */
  status?: PdfStatus;
  /** The recorded scan's id (set when the scan was recorded). */
  scanId?: number;
}

const message = (err: unknown) => maskUrl(errorMessage(err));

/** Socket-level errors that mean "no database there" (not a database that refused us). */
const UNREACHABLE_CODES = new Set(["ECONNREFUSED", "ENOTFOUND", "ETIMEDOUT", "EHOSTUNREACH"]);

function isUnreachable(err: unknown): boolean {
  const e = err as { code?: unknown; message?: unknown; errors?: unknown } | null;
  if (!e) return false;
  if (typeof e.code === "string" && (UNREACHABLE_CODES.has(e.code) || e.code === EMBEDDED_BUSY)) return true;
  if (typeof e.message === "string" && /connection timeout|timeout expired/i.test(e.message)) return true;
  // A dual-stack connect (localhost → ::1 and 127.0.0.1) fails with an AggregateError.
  return Array.isArray(e.errors) && e.errors.length > 0 && e.errors.every(isUnreachable);
}

/**
 * The stderr line for a history failure: a short note when the DEFAULT
 * connection finds no database at all, otherwise the (masked) reason — an
 * auth failure or a too-new schema on the default database is worth reading.
 */
export function historyFailureNote(settings: { explicit: boolean; describe: string }, err: unknown): string {
  // The built-in database is held by another scanx process: the reason says so on its own.
  if ((err as { code?: unknown } | null)?.code === EMBEDDED_BUSY) return `scan history: not recorded: ${message(err)}`;
  return !settings.explicit && isUnreachable(err)
    ? `scan history: not recorded (no database at ${settings.describe})`
    : `scan history: not recorded to ${settings.describe}: ${message(err)}`;
}

/** What active triage decisions did to a scan's findings. */
export interface TriageOutcome {
  findings: Finding[];
  falsePositive: number;
  acceptedRisk: number;
  stderr: string[];
  /** The connection failure when the database could not be reached (the history hook then does not try again). */
  unreachable?: unknown;
  /** The scan's project / branch / commit, when this step worked it out: recording reuses it (it costs several git calls). */
  identity?: ScanIdentity;
}

/** What resolveIdentity returns. */
export type ScanIdentity = Awaited<ReturnType<typeof resolveIdentity>>;

/** PostgreSQL "no such schema / table": a database without triage decisions yet (first scan, or schema < v4). */
const NO_TRIAGE_TABLE = new Set(["3F000", "42P01"]);

/**
 * Removes the findings the project's ACTIVE triage decisions cover (false
 * positives and unexpired accepted risks; pending approvals do not count),
 * before the fail-on gate. Never fails the scan: history disabled, a database
 * without the triage table, or an unreachable database (the history hook
 * reports that one) leave the findings unchanged silently; any other failure
 * (e.g. no SELECT grant) is one stderr line.
 */
export async function applyTriage(input: {
  findings: Finding[];
  rootDir: string;
  config: ScanxConfig;
  env: Record<string, string | undefined>;
  branch?: string;
}): Promise<TriageOutcome> {
  const unchanged: TriageOutcome = { findings: input.findings, falsePositive: 0, acceptedRisk: 0, stderr: [] };
  const settings = resolveHistorySettings(input.config.history, input.env);
  if (!settings || input.findings.length === 0) return unchanged;
  const db = openDb(settings);
  try {
    const identity = await resolveIdentity(input.rootDir, settings, input.branch);
    unchanged.identity = identity;
    const decisions = await activeTriage(db, identity.projectKey);
    if (decisions.size === 0) return unchanged;
    const out: TriageOutcome = { findings: [], falsePositive: 0, acceptedRisk: 0, stderr: [], identity };
    for (const f of input.findings) {
      const state = decisions.get(f.fingerprint);
      if (state === "false_positive") out.falsePositive++;
      else if (state === "accepted_risk") out.acceptedRisk++;
      else out.findings.push(f);
    }
    return out;
  } catch (err) {
    if (isUnreachable(err)) return { ...unchanged, unreachable: err };
    if (NO_TRIAGE_TABLE.has((err as { code?: string }).code ?? "")) return unchanged;
    return { ...unchanged, stderr: [`scan history: triage not applied: ${message(err)}`] };
  } finally {
    await closeDb(db).catch(() => {});
  }
}

/**
 * After a scan's report is built (before it is printed): the --fail-on-new gate
 * against the latest recorded main-branch scan, then recording the scan. A
 * history failure never changes the report; it is a stderr line (a short note
 * for the default connection, a warning for an explicit one) and, with
 * --require-history, exit code 2.
 */
export async function afterScan(input: {
  report: ScanReport;
  rootDir: string;
  config: ScanxConfig;
  env: Record<string, string | undefined>;
  opts: HistoryScanOptions;
  meta: RecordMeta;
  /** The database was already found unreachable in this scan (triage): report that, do not wait on it again. */
  unreachable?: unknown;
  /** The identity the triage step already resolved for this scan. */
  identity?: ScanIdentity;
}): Promise<HistoryOutcome> {
  const { report, rootDir, config, env, opts, meta } = input;
  const out: HistoryOutcome = { exitCode: null, newSinceMain: null, stderr: [] };
  const settings = resolveHistorySettings(config.history, env);
  if (!settings) {
    if (opts.failOnNew || opts.requireHistory) out.stderr.push("scan history is off (history.enabled: false in scanx.yaml, or SCANX_HISTORY=off)");
    if (opts.requireHistory) out.exitCode = 2;
    return out;
  }
  if (!opts.record && !opts.failOnNew) return out;
  if (input.unreachable !== undefined) {
    out.stderr.push(historyFailureNote(settings, input.unreachable));
    if (opts.requireHistory) out.exitCode = 2;
    return out;
  }

  const db = openDb(settings);
  try {
    const identity = input.identity ?? await resolveIdentity(rootDir, settings, opts.branch);
    await migrate(db);
    let exitCode = report.exitCode;
    if (opts.failOnNew) {
      // Undetected trunk (detached CI checkout) → the project's stored main branch.
      const mainBranch = identity.mainBranch ?? (await projectMainBranch(db, identity.projectKey)) ?? "main";
      const main = await latestMainFingerprints(db, identity.projectKey, mainBranch);
      if (!main) {
        out.stderr.push(`scan history: no recorded ${mainBranch} scan to compare against — every finding is treated as known`);
      } else {
        // Only analyzers both scans ran are comparable: a finding of an analyzer the
        // main scan did not run is not "new".
        const comparable = report.findings.filter((f) => main.analyzers.includes(f.analyzer));
        const { newFps } = newAndFixed(comparable.map((f) => f.fingerprint), main.fingerprints);
        const fresh = new Set(newFps);
        out.newSinceMain = { mainBranch, scanId: main.scanId, findings: comparable.filter((f) => fresh.has(f.fingerprint)) };
        if (newFps.length > 0 && exitCode === 0) exitCode = 1;
      }
    }
    if (opts.record) {
      const { scanId } = await recordScan(db, { ...report, exitCode }, identity, meta);
      out.scanId = scanId;
      if (opts.status) out.status = await scanStatus(db, scanId);
    }
    if (exitCode !== report.exitCode) out.exitCode = exitCode;
  } catch (err) {
    out.stderr.push(historyFailureNote(settings, err));
    if (opts.requireHistory) out.exitCode = 2;
  } finally {
    await closeDb(db).catch(() => {});
  }
  return out;
}
