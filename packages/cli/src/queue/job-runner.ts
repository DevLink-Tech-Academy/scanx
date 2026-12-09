import { fork } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { skipNoticeReason, type ScanxConfig, type SkipReason } from "@scanx-sec/core";
import type { ScanOptions } from "../scan.js";

/** A queued job's scan options: everything but the environment and the abort signal (a child process gets those itself). */
export type ScanJobOptions = Omit<ScanOptions, "env" | "signal">;

export interface ScanJob {
  options: ScanJobOptions;
  /** The child's whole environment (see `childEnv`). */
  env: Record<string, string | undefined>;
  /** Aborting kills the scan (timeout, stop, lost claim). */
  signal: AbortSignal;
}

export interface JobResult {
  exitCode: 0 | 1 | 2;
  scanId?: number;
  stderr: string[];
  /** The scan's fatal message when it exited 2. */
  error?: string;
  /** What became of the report mail (ScanResult.email's outcome). */
  email?: string;
  /** The scan's warnings and its stderr lines other than the email ones, for the worker log. */
  notes?: string[];
}

export type JobRunner = (job: ScanJob) => Promise<JobResult>;

/** What the child sends back over IPC. */
export interface ChildMessage { exitCode: 0 | 1 | 2; scanId?: number; stderr: string[]; error?: string; email?: string; notes?: string[] }

/** The warnings of a scan's JSON report (none when the output is not one). */
function reportWarnings(output: string): string[] {
  try {
    const w = (JSON.parse(output) as { summary?: { warnings?: unknown } }).summary?.warnings;
    return Array.isArray(w) ? w.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

/**
 * A finished scan's notes for the worker log: per-file skip notices (binary,
 * too large, unreadable) as ONE count line first, then the report's other
 * warnings, then its stderr lines other than the email ones (`emailStderr`).
 */
export function jobNotes(output: string, stderr: readonly string[], emailStderr: readonly string[]): string[] {
  const skips = new Map<SkipReason, number>();
  const rest: string[] = [];
  for (const w of reportWarnings(output)) {
    const reason = skipNoticeReason(w);
    if (reason) skips.set(reason, (skips.get(reason) ?? 0) + 1);
    else rest.push(w);
  }
  const email = new Set(emailStderr);
  const total = [...skips.values()].reduce((a, b) => a + b, 0);
  const counts = [...skips].sort(([a], [b]) => a.localeCompare(b)).map(([r, n]) => `${r} ${n}`).join(", ");
  return [
    ...(total > 0 ? [`notes: ${total} file(s) skipped (${counts})`] : []),
    ...rest,
    ...stderr.filter((l) => !email.has(l)),
  ];
}

/**
 * The compiled child entry. Under the test runner this module is loaded from
 * `src/`, but the child must be plain JavaScript, so it is always the `dist/`
 * build (vitest's global setup builds it first).
 */
export function defaultChildModule(): string {
  const here = fileURLToPath(import.meta.url);
  return here.endsWith(".ts") ? join(dirname(here), "..", "..", "dist", "queue", "job-child.js") : join(dirname(here), "job-child.js");
}

/** Operating-system basics a Node process and git need. */
const BASE_ENV = [
  "PATH", "Path", "PATHEXT", "SystemRoot", "SYSTEMROOT", "windir", "WINDIR", "ComSpec", "COMSPEC", "HOME", "USERPROFILE",
  "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "TZ", "USER", "USERNAME",
  "LOGNAME", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR",
];
/** The history database connection (scanx's own and libpq's). */
const HISTORY_ENV = [
  "SCANX_DB_URL", "PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGPASSFILE", "PGSSLMODE", "PGSSLROOTCERT",
  "PGSSLCERT", "PGSSLKEY", "PGCONNECT_TIMEOUT", "PGAPPNAME",
];
/** AI triage keys: only when the WORKER's own config enables AI. */
export const AI_ENV = ["ANTHROPIC_API_KEY", "SCANX_AI_API_KEY", "OPENAI_API_KEY", "DEEPSEEK_API_KEY"];

/**
 * The scan child's environment: an allowlist, never the worker's whole
 * environment — no git tokens, no webhook secrets, AI keys only when the
 * worker enables AI, plus `queue.passEnv` names the operator adds.
 */
export function childEnv(env: Record<string, string | undefined>, config: ScanxConfig): Record<string, string> {
  const out: Record<string, string> = {};
  const take = (k: string) => { const v = env[k]; if (v !== undefined) out[k] = v; };
  for (const k of [...BASE_ENV, ...HISTORY_ENV, ...config.queue.passEnv]) take(k);
  for (const k of Object.keys(env)) if (k.startsWith("SCANX_SMTP_")) take(k);
  if (config.ai.enabled) for (const k of AI_ENV) take(k);
  out.GIT_TERMINAL_PROMPT = "0";
  return out;
}

/**
 * Runs each scan in a child Node process, so a long synchronous analysis pass
 * cannot starve the worker's heartbeat and a timed-out or stopped job can be
 * killed (SIGTERM, then SIGKILL after `killGraceMs`). Only the parent touches
 * the queue; the child scans, records and emails, then reports
 * `{ exitCode, scanId }` over IPC.
 */
export function forkJobRunner(o: { killGraceMs: number; childModule?: string }): JobRunner {
  const module = o.childModule ?? defaultChildModule();
  return (job) => new Promise<JobResult>((resolve, reject) => {
    if (job.signal.aborted) {
      reject(job.signal.reason);
      return;
    }
    const child = fork(module, [], {
      env: job.env, stdio: ["ignore", "pipe", "pipe", "ipc"], serialization: "json", windowsHide: true,
    });
    let result: ChildMessage | null = null;
    let settled = false;
    let stderrTail = "";
    let killTimer: NodeJS.Timeout | undefined;
    child.stdout?.resume();
    child.stderr?.on("data", (c: Buffer) => { stderrTail = (stderrTail + c.toString("utf8")).slice(-2000); });
    const onAbort = () => {
      if (settled) return;
      settled = true;
      child.kill("SIGTERM");
      killTimer = setTimeout(() => { if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL"); }, o.killGraceMs);
      killTimer.unref?.();
      reject(job.signal.reason);
    };
    job.signal.addEventListener("abort", onAbort, { once: true });
    child.on("message", (m) => { result = m as ChildMessage; });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      job.signal.removeEventListener("abort", onAbort);
      reject(new Error(`cannot start the scan process: ${err.message}`));
    });
    child.on("exit", (code, sig) => {
      if (killTimer) clearTimeout(killTimer);
      job.signal.removeEventListener("abort", onAbort);
      if (settled) return;
      settled = true;
      if (result) {
        resolve({ exitCode: result.exitCode, stderr: result.stderr ?? [], ...(result.scanId !== undefined ? { scanId: result.scanId } : {}),
          ...(result.error ? { error: result.error } : {}), ...(result.email ? { email: result.email } : {}),
          ...(result.notes ? { notes: result.notes } : {}) });
        return;
      }
      const tail = stderrTail.trim().split(/\r?\n/).slice(-5).join(" | ");
      reject(new Error(`the scan process ended without a result (${sig ? `signal ${sig}` : `exit code ${code}`})${tail ? `: ${tail}` : ""}`));
    });
    child.send({ options: job.options });
  });
}
