import { userInfo } from "node:os";
import { errorMessage, isSeverity, loadConfig, SEVERITY_ORDER } from "@scanx-sec/core";
import {
  cancelRequest, closeDb, DuplicateLiveRequestError, getRequest, HistorySchemaTooNewError, listRequests, maskUrl, migrate, openDb,
  isEmbedded, REQUEST_STATUSES, resolveHistorySettings, retryRequest, SCHEMA_VERSION, schemaVersion, submitRequest,
  type Db, type RequestStatus, type ScanRequest,
} from "@scanx-sec/history";
import { AVAILABLE_ANALYZERS } from "../scan.js";
import { normalizeRepoUrl, repoRefusal } from "../queue/repo-url.js";
import { emailDomainAllowed } from "../email.js";

export type QueueCommand = "submit" | "list" | "show" | "cancel" | "retry";

/** The schema version that introduced the queue table. */
const QUEUE_SCHEMA = 3;

export interface QueueArgs {
  /** `--path`: the directory whose scanx.yaml (history + queue blocks) to use. */
  rootDir: string;
  format: "console" | "json";
  repoUrl?: string;
  ref?: string;
  emailTo?: string;
  analyzers?: string[];
  failOn?: string;
  priority?: number;
  requestedBy?: string;
  status?: string;
  limit?: number;
  id?: number;
}

export interface QueueResult { exitCode: 0 | 1 | 2; output: string }

class UsageError extends Error {}

const usage = (m: string): QueueResult => ({ exitCode: 1, output: `scanx queue: ${m}` });

/** The OS user submitting (for `requested_by`), when `--requested-by` is not given. */
function osUser(env: Record<string, string | undefined>): string {
  try {
    return userInfo().username || env.USERNAME || env.USER || "unknown";
  } catch {
    return env.USERNAME || env.USER || "unknown";
  }
}

/** Everything that can be checked without a database. */
function validate(cmd: QueueCommand, a: QueueArgs): string | null {
  if (cmd === "submit") {
    if (a.analyzers) {
      const bad = a.analyzers.find((n) => !(AVAILABLE_ANALYZERS as string[]).includes(n));
      if (bad !== undefined) return `analyzer '${bad}' is not available (expected: ${AVAILABLE_ANALYZERS.join(", ")})`;
      if (a.analyzers.length === 0) return "--analyzers must name at least one analyzer";
    }
    if (a.failOn !== undefined && !isSeverity(a.failOn)) return `--fail-on must be one of ${SEVERITY_ORDER.join(", ")} (got '${a.failOn}')`;
    if (a.priority !== undefined && !Number.isSafeInteger(a.priority)) return "--priority must be an integer";
    if (a.emailTo !== undefined && !/^[^\s@]+@[^\s@]+$/.test(a.emailTo)) return `--email-to must be an email address (got '${a.emailTo}')`;
    if (a.ref !== undefined && (a.ref.trim() === "" || /\s/.test(a.ref) || a.ref.startsWith("-"))) return `invalid --ref '${a.ref}'`;
  }
  if (cmd === "list") {
    if (a.limit !== undefined && !(Number.isSafeInteger(a.limit) && a.limit > 0)) return "--limit must be a positive integer";
    if (a.status !== undefined && !(REQUEST_STATUSES as string[]).includes(a.status)) {
      return `--status must be one of ${REQUEST_STATUSES.join(", ")} (got '${a.status}')`;
    }
  }
  if ((cmd === "show" || cmd === "cancel" || cmd === "retry") && !(a.id !== undefined && Number.isSafeInteger(a.id) && a.id > 0)) {
    return "a request id (a positive integer) is required";
  }
  return null;
}

/**
 * `scanx queue <cmd>`: the scan queue in the scan-history database (same
 * connection rules as `scanx history`). Only `submit` creates / upgrades the
 * schema; read commands never do.
 */
export async function runQueue(cmd: QueueCommand, args: QueueArgs, env: Record<string, string | undefined>): Promise<QueueResult> {
  const invalid = validate(cmd, args);
  if (invalid) return usage(invalid);
  let config;
  try {
    config = loadConfig(args.rootDir);
  } catch (err) {
    return usage((err as Error).message);
  }
  let repoUrl: string | undefined;
  if (cmd === "submit") {
    const n = normalizeRepoUrl(args.repoUrl ?? "");
    if ("error" in n) return usage(`${args.repoUrl ?? "(no repository)"}: ${n.error}`);
    const refused = repoRefusal(n.url, config.queue);
    if (refused) return usage(`${refused} (scanx.yaml in ${args.rootDir})`);
    repoUrl = n.url;
    if (args.emailTo !== undefined && !emailDomainAllowed(args.emailTo, config.queue.allowedEmailDomains)) {
      return usage(`--email-to ${args.emailTo}: only addresses in queue.allowedEmailDomains may be given`
        + (config.queue.allowedEmailDomains.length === 0 ? " (the list is empty, so overrides are refused)" : ""));
    }
  }
  const settings = resolveHistorySettings(config.history, env);
  if (!settings) return usage("scan history is off (history.enabled: false in scanx.yaml, or SCANX_HISTORY=off); the queue lives in its database");
  if (isEmbedded(settings)) return usage("the scan queue needs a PostgreSQL server (set SCANX_DB_URL): the built-in scan history database serves one process at a time");
  const db = openDb(settings);
  try {
    let version: number;
    try {
      version = cmd === "submit" ? (await migrate(db)).to : await schemaVersion(db);
    } catch (err) {
      if (err instanceof HistorySchemaTooNewError) return usage(err.message);
      return { exitCode: 2, output: `scanx queue: cannot use ${settings.describe}: ${maskUrl(errorMessage(err))}` };
    }
    if (version > SCHEMA_VERSION) {
      return usage(`history database schema v${version} is newer than this scanx (v${SCHEMA_VERSION}); upgrade scanx`);
    }
    if (version < QUEUE_SCHEMA) {
      return usage(`no scan queue in ${settings.describe} yet (submit a request, or run scanx history migrate)`);
    }
    const output = await dispatch(cmd, args, db, repoUrl, config.queue.maxAttempts, env);
    return { exitCode: 0, output };
  } catch (err) {
    if (err instanceof UsageError || err instanceof DuplicateLiveRequestError) return usage(err.message);
    return { exitCode: 2, output: `scanx queue: ${maskUrl((err as Error)?.message ?? String(err))}` };
  } finally {
    await closeDb(db).catch(() => {});
  }
}

const target = (r: Pick<ScanRequest, "repoUrl" | "ref">) => `${r.repoUrl}${r.ref ? `@${r.ref}` : ""}`;
const pad = (s: string, n: number) => (s.length >= n ? `${s.slice(0, n - 2)}… ` : s + " ".repeat(n - s.length));
const when = (s: string | null) => (s ? s.slice(0, 19).replace("T", " ") : "-");

async function mustGet(db: Db, id: number): Promise<ScanRequest> {
  const r = await getRequest(db, id);
  if (!r) throw new UsageError(`request #${id} not found`);
  return r;
}

async function dispatch(
  cmd: QueueCommand, a: QueueArgs, db: Db, repoUrl: string | undefined, maxAttempts: number, env: Record<string, string | undefined>,
): Promise<string> {
  const json = a.format === "json";
  switch (cmd) {
    case "submit": {
      const options = { ...(a.analyzers ? { analyzers: a.analyzers } : {}), ...(a.failOn ? { failOn: a.failOn } : {}) };
      const r = await submitRequest(db, {
        repoUrl: repoUrl!, ref: a.ref ?? null, requestedBy: a.requestedBy?.trim() || osUser(env), emailTo: a.emailTo ?? null,
        options, source: "cli", priority: a.priority ?? 0, maxAttempts,
      });
      if (json) return JSON.stringify(r, null, 2);
      return `scanx queue: queued request #${r.id} ${target({ repoUrl: repoUrl!, ref: a.ref ?? null })}`;
    }
    case "list": {
      const rows = await listRequests(db, { ...(a.status ? { status: a.status as RequestStatus } : {}), limit: a.limit ?? 20 });
      if (json) return JSON.stringify(rows, null, 2);
      const head = `${pad("#ID", 8)}${pad("STATUS", 11)}${pad("SUBMITTED", 21)}${pad("REPOSITORY", 52)}${pad("BY", 18)}${pad("SCAN", 8)}EXIT`;
      return [head, ...rows.map((r) => `${pad(`#${r.id}`, 8)}${pad(r.status, 11)}${pad(when(r.submittedAt), 21)}`
        + `${pad(target(r).replace(/^https:\/\//, ""), 52)}${pad(r.requestedBy, 18)}${pad(r.scanId ? `#${r.scanId}` : "-", 8)}`
        + `${r.exitCode ?? "-"}`)].join("\n");
    }
    case "show": {
      const r = await mustGet(db, a.id!);
      if (json) return JSON.stringify(r, null, 2);
      const line = (k: string, v: string | number | null) => `${pad(`${k}:`, 15)}${v ?? "-"}`;
      return [
        `request #${r.id}`,
        line("repository", r.repoUrl), line("ref", r.ref ?? "(default branch)"), line("status", r.status),
        line("requested by", r.requestedBy), line("source", r.source), line("email to", r.emailTo ?? "(committer)"),
        line("options", JSON.stringify(r.options)), line("priority", r.priority), line("attempts", `${r.attempts} of ${r.maxAttempts}`),
        line("submitted", when(r.submittedAt)), line("started", when(r.startedAt)), line("finished", when(r.finishedAt)),
        line("worker", r.workerId), line("scan", r.scanId ? `#${r.scanId}` : null), line("exit code", r.exitCode),
        line("error", r.error),
      ].join("\n");
    }
    case "cancel": {
      if (await cancelRequest(db, a.id!)) return json ? JSON.stringify({ id: a.id, status: "cancelled" }, null, 2) : `scanx queue: cancelled request #${a.id}`;
      const r = await mustGet(db, a.id!);
      throw new UsageError(`request #${r.id} is ${r.status}; only a queued request can be cancelled`
        + (r.status === "running" ? " (a running request finishes)" : ""));
    }
    case "retry": {
      if (await retryRequest(db, a.id!)) return json ? JSON.stringify({ id: a.id, status: "queued" }, null, 2) : `scanx queue: request #${a.id} queued again`;
      const r = await mustGet(db, a.id!);
      throw new UsageError(`request #${r.id} is ${r.status}; only a failed request can be retried`);
    }
  }
}
