import { errorMessage, loadConfig } from "@scanx-sec/core";
import {
  approveTriage, closeDb, findingForTriage, HistorySchemaTooNewError, listTriage, maskUrl, migrate, openDb, resolveHistorySettings,
  resolveIdentity, revokeTriage, schemaVersion, setTriage, TRIAGE_STATUSES, TriageRuleError,
  type Db, type TriageRow, type TriageState, type TriageStatus,
} from "@scanx-sec/history";

export type TriageCommand = "list" | "set" | "approve" | "revoke";

export interface TriageArgs {
  /** `--path`: the directory whose scanx.yaml (history and triage blocks) and project to use. */
  rootDir: string;
  format: "console" | "json";
  project?: string;
  status?: string;
  fingerprint?: string;
  id?: number;
  state?: "false-positive" | "accepted-risk";
  reason?: string;
  /** `YYYY-MM-DD` (that day, 00:00 UTC) or a full ISO timestamp. */
  expires?: string;
  by?: string;
}

export interface TriageResult { exitCode: 0 | 1 | 2; output: string }

/** The schema version that introduced the triage table. */
const TRIAGE_SCHEMA = 4;
const STATES: Record<string, TriageState> = { "false-positive": "false_positive", "accepted-risk": "accepted_risk" };

class UsageError extends Error {}
const usage = (m: string): TriageResult => ({ exitCode: 1, output: `scanx triage: ${m}` });

/** `--expires`: a date is that day at 00:00 UTC (the decision no longer applies on that day). */
export function parseExpiry(text: string): Date | null {
  const t = text.trim();
  const d = /^\d{4}-\d{2}-\d{2}$/.test(t) ? new Date(`${t}T00:00:00Z`) : /^\d{4}-\d{2}-\d{2}T/.test(t) ? new Date(t) : null;
  return d && !Number.isNaN(d.getTime()) ? d : null;
}

/** `pending-approval` or `pending_approval`. */
const statusArg = (s: string) => s.trim().replace(/-/g, "_");

function validate(cmd: TriageCommand, a: TriageArgs): string | null {
  const needBy = () => (a.by?.trim() ? null : "--by <name> is required (who decides)");
  if (cmd === "list") {
    if (a.status !== undefined && !(TRIAGE_STATUSES as string[]).includes(statusArg(a.status))) {
      return `--status must be one of ${TRIAGE_STATUSES.join(", ")} (got '${a.status}')`;
    }
    return null;
  }
  if (cmd === "set") {
    if (!a.fingerprint?.trim()) return "a finding fingerprint is required";
    if (!a.state || !STATES[a.state]) return "--state must be false-positive or accepted-risk";
    if (!a.reason?.trim()) return "--reason \"...\" is required";
    if (a.expires !== undefined && !parseExpiry(a.expires)) return `--expires must be a date (YYYY-MM-DD), got '${a.expires}'`;
    return needBy();
  }
  if (!(a.id !== undefined && Number.isSafeInteger(a.id) && a.id > 0)) return "a decision id (a positive integer) is required";
  if (cmd === "revoke" && !a.reason?.trim()) return "--reason \"...\" is required";
  return needBy();
}

const pad = (s: string, n: number) => (s.length >= n ? `${s.slice(0, n - 2)}… ` : s + " ".repeat(n - s.length));
const day = (s: string | null) => (s ? s.slice(0, 10) : "-");

function table(rows: TriageRow[]): string {
  const head = `${pad("#ID", 8)}${pad("STATUS", 18)}${pad("STATE", 16)}${pad("SEVERITY", 10)}${pad("RULE", 32)}${pad("FINGERPRINT", 14)}`
    + `${pad("DECIDED BY", 22)}${pad("APPROVED BY", 22)}EXPIRES`;
  return [head, ...rows.map((r) => `${pad(`#${r.id}`, 8)}${pad(r.status, 18)}${pad(r.state, 16)}${pad(r.severity, 10)}`
    + `${pad(r.ruleId, 32)}${pad(r.fingerprint.slice(0, 12), 14)}${pad(r.decidedBy, 22)}${pad(r.approvedBy ?? "-", 22)}${day(r.expiresAt)}`)].join("\n");
}

const describeRow = (r: TriageRow) => `decision #${r.id} ${r.state} ${r.fingerprint} (${r.ruleId}, ${r.severity}): ${r.status}`;

/**
 * `scanx triage <cmd>`: triage decisions in the scan-history database (same
 * connection rules as `scanx history`). Write commands bring the schema up to
 * date (a no-op when it is); `list` never changes it.
 */
export async function runTriage(cmd: TriageCommand, args: TriageArgs, env: Record<string, string | undefined>): Promise<TriageResult> {
  const invalid = validate(cmd, args);
  if (invalid) return usage(invalid);
  let config;
  try {
    config = loadConfig(args.rootDir);
  } catch (err) {
    return usage((err as Error).message);
  }
  const settings = resolveHistorySettings(config.history, env);
  if (!settings) return usage("scan history is off (history.enabled: false in scanx.yaml, or SCANX_HISTORY=off); triage lives in its database");
  const db = openDb(settings);
  try {
    let version: number;
    try {
      version = cmd === "list" ? await schemaVersion(db) : (await migrate(db)).to;
    } catch (err) {
      if (err instanceof HistorySchemaTooNewError) return usage(err.message);
      return { exitCode: 2, output: `scanx triage: cannot use ${settings.describe}: ${maskUrl(errorMessage(err))}` };
    }
    if (version < TRIAGE_SCHEMA) return usage(`no triage decisions in ${settings.describe} yet (run scanx history migrate)`);
    const identity = await resolveIdentity(args.rootDir, { ...settings, ...(args.project ? { project: args.project } : {}) });
    const output = await dispatch(cmd, args, db, identity.projectKey, config.triage.maxAcceptDays);
    return { exitCode: 0, output };
  } catch (err) {
    if (err instanceof UsageError || err instanceof TriageRuleError) return usage(err.message);
    return { exitCode: 2, output: `scanx triage: ${maskUrl((err as Error)?.message ?? String(err))}` };
  } finally {
    await closeDb(db).catch(() => {});
  }
}

async function dispatch(cmd: TriageCommand, a: TriageArgs, db: Db, projectKey: string, maxAcceptDays: number): Promise<string> {
  const json = a.format === "json";
  switch (cmd) {
    case "list": {
      const rows = await listTriage(db, { projectKey, ...(a.status ? { status: statusArg(a.status) as TriageStatus } : {}) });
      return json ? JSON.stringify(rows, null, 2) : table(rows);
    }
    case "set": {
      const fingerprint = a.fingerprint!.trim();
      const finding = await findingForTriage(db, projectKey, fingerprint);
      if (!finding) throw new UsageError(`fingerprint ${fingerprint} not found in the recorded scans of ${projectKey}`);
      const row = await setTriage(db, {
        projectKey, fingerprint, ruleId: finding.ruleId, severity: finding.severity, state: STATES[a.state!]!,
        reason: a.reason!, decidedBy: a.by!, source: "cli", ...(a.expires ? { expiresAt: parseExpiry(a.expires) } : {}),
      }, { maxAcceptDays });
      if (json) return JSON.stringify(row, null, 2);
      return `scanx triage: ${describeRow(row)}`
        + (row.status === "pending_approval" ? `\nscanx triage: a critical finding needs a second person: scanx triage approve ${row.id} --by <name>` : "");
    }
    case "approve": {
      const row = await approveTriage(db, a.id!, a.by!);
      return json ? JSON.stringify(row, null, 2) : `scanx triage: decision #${row.id} approved by ${row.approvedBy} (${row.status})`;
    }
    case "revoke": {
      const row = await revokeTriage(db, a.id!, { reason: a.reason!, revokedBy: a.by! });
      return json ? JSON.stringify(row, null, 2) : `scanx triage: decision #${row.id} revoked by ${row.revokedBy}`;
    }
  }
}
