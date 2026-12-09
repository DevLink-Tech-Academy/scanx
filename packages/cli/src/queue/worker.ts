import type pg from "pg";
import { defaultAnalyzers, type AnalyzerName, type ScanxConfig, type Severity } from "@scanx-sec/core";
import {
  claimNext, completeRequest, heartbeat, maskUrl, normalizeRemote, QUEUE_CHANNEL, releaseRequest, requeueStale, type Db, type ScanRequest,
} from "@scanx-sec/history";
import type { Checkout } from "./git-workspace.js";
import { AI_ENV, childEnv, forkJobRunner, type JobResult, type JobRunner, type ScanJobOptions } from "./job-runner.js";
import { gitTokenValues, maskSecrets, repoRefusal } from "./repo-url.js";
import { emailDomainAllowed } from "../email.js";

/** Environment variables that are secrets of the worker itself (never handed to a scan, always masked). */
export const WORKER_SECRETS = [
  "SCANX_GITHUB_TOKEN", "SCANX_AZDO_TOKEN", "SCANX_GITHUB_WEBHOOK_SECRET", "SCANX_AZDO_HOOK_USER", "SCANX_AZDO_HOOK_PASSWORD",
] as const;

export interface WorkerOptions {
  db: Db;
  /** The worker's own config (its `queue:` and `history:` blocks). */
  config: ScanxConfig;
  env: Record<string, string | undefined>;
  /** `hostname:pid`. */
  workerId: string;
  workspace: { checkout(repoUrl: string, ref: string | null): Promise<Checkout> };
  /** Runs one scan; default: a child process per job (`forkJobRunner`). */
  runJob?: JobRunner;
  /** What a request naming no analyzers runs (see queueAnalyzers); unset: the queued repo's own config decides. */
  analyzers?: AnalyzerName[];
  log: (line: string) => void;
}

/**
 * Every secret value the worker knows: its own tokens (per-owner ones too) and
 * webhook credentials, the AI API keys, the SMTP password and the database
 * password (from SCANX_DB_URL or PGPASSWORD). Masked in every log line and stored error.
 */
export function workerSecrets(env: Record<string, string | undefined>): string[] {
  const out: (string | undefined)[] = [
    ...WORKER_SECRETS.map((k) => env[k]), ...gitTokenValues(env), ...AI_ENV.map((k) => env[k]), env.SCANX_SMTP_PASSWORD, env.PGPASSWORD,
  ];
  if (env.SCANX_DB_URL) {
    try {
      const pw = new URL(env.SCANX_DB_URL).password;
      if (pw) out.push(pw, decodeURIComponent(pw));
    } catch { /* not a URL: nothing to add */ }
  }
  return out.filter((s): s is string => !!s);
}

/**
 * The analyzers of a queued request that names none: the worker's resolved
 * list when its own scanx.yaml names `analyzers` or enables sca (so the
 * operator can turn dependency scanning on for every webhook scan); otherwise
 * undefined, and the queued repo's own config decides as before.
 */
export function queueAnalyzers(config: ScanxConfig, configNamesAnalyzers: boolean): AnalyzerName[] | undefined {
  return configNamesAnalyzers || config.sca.enabled ? [...defaultAnalyzers(config)] : undefined;
}

/** The worker's start-up line saying which config decides queued scans' analyzers (see queueAnalyzers). */
export function queueAnalyzersNote(config: ScanxConfig, configNamesAnalyzers: boolean): string {
  const list = queueAnalyzers(config, configNamesAnalyzers);
  if (!list) return "queued scans use each repository's own analyzers (the worker's scanx.yaml names none)";
  return `queued scans run the worker's analyzers: ${list.join(", ")} (its scanx.yaml ${configNamesAnalyzers ? "names them" : "enables sca"})`;
}

/**
 * What a finished job adds to the worker log (each line then prefixed with
 * `#<id>` and masked): the email outcome, then the scan's notes (jobNotes:
 * per-file skips already counted in one line) — at most `max` of them, then a
 * count of the rest.
 */
export function jobLogLines(result: JobResult, max: number): string[] {
  const notes = (result.notes ?? []).map((l) => l.trim()).filter(Boolean);
  const rest = notes.length - max;
  return [
    ...(result.email ? [`email: ${result.email}`] : []),
    ...notes.slice(0, max),
    ...(rest > 0 ? [`${rest} more warning${rest === 1 ? "" : "s"} in the scan's report`] : []),
  ];
}

/**
 * One physical log line, whatever it quotes: control characters (a tracked
 * file name may hold a newline or carriage return) are escaped — `\n`, `\r`,
 * `\t`, else `\xNN` — so a scanned repository cannot forge worker log lines.
 */
export function logSafe(line: string): string {
  return line.replace(/[\x00-\x1f\x7f]/g, (c) =>
    c === "\n" ? "\\n" : c === "\r" ? "\\r" : c === "\t" ? "\\t" : `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`);
}

interface Job { request: ScanRequest; abort: AbortController; done: Promise<void>; stopping: boolean }

class JobTimeout extends Error {}

/** `github.com/org/app@develop` for log lines. */
const display = (r: ScanRequest) => `${r.repoUrl.replace(/^https:\/\//, "")}${r.ref ? `@${r.ref}` : ""}`;

/**
 * The queue consumer: claims requests (`FOR UPDATE SKIP LOCKED`, so any
 * number of workers can share a queue), runs up to `queue.concurrency` jobs,
 * heartbeats them, and sweeps requests whose worker died back into the queue.
 * Wakes on `NOTIFY scanx_queue`, with `queue.pollMs` polling as the fallback.
 */
export class Worker {
  /** Keyed by claim token: a request this worker claims again after losing it is a separate job. */
  private readonly jobs = new Map<string, Job>();
  private stopping = false;
  private loopDone: Promise<void> | null = null;
  private wakeUp: (() => void) | null = null;
  private sweeper: NodeJS.Timeout | null = null;
  private listener: pg.PoolClient | null = null;
  private readonly secrets: string[];
  private readonly schemaName: string;
  private readonly runJob: JobRunner;

  constructor(private readonly o: WorkerOptions) {
    this.runJob = o.runJob ?? forkJobRunner({ killGraceMs: o.config.queue.killGraceMs });
    this.secrets = workerSecrets(o.env);
    this.schemaName = o.db.schema.replace(/"/g, "");
  }

  private mask(text: string): string {
    return maskUrl(maskSecrets(text, this.secrets));
  }

  private log(line: string): void {
    this.o.log(logSafe(this.mask(`scanx worker: ${line}`)));
  }

  /** Claims and runs at most one request to completion (`scanx worker --once`). */
  async runOnce(): Promise<boolean> {
    const r = await claimNext(this.o.db, this.o.workerId);
    if (!r) return false;
    await this.launch(r).done;
    return true;
  }

  /** Starts listening, sweeping and claiming; resolves once running (the loop continues until `stop()`). */
  async start(): Promise<void> {
    this.stopping = false;
    try {
      this.listener = await this.o.db.pool.connect();
      this.listener.on("notification", (n) => { if (n.channel === QUEUE_CHANNEL && n.payload === this.schemaName) this.wake(); });
      this.listener.on("error", (err) => {
        this.log(`queue notifications lost (${err.message}); polling every ${this.o.config.queue.pollMs} ms`);
        this.dropListener(err);
      });
      await this.listener.query(`LISTEN ${QUEUE_CHANNEL}`);
    } catch (err) {
      this.log(`cannot listen for queue notifications (${(err as Error).message}); polling every ${this.o.config.queue.pollMs} ms`);
      this.dropListener(err as Error);
    }
    this.sweeper = setInterval(() => void this.sweep(), this.o.config.queue.heartbeatMs);
    this.log(`started (${this.o.workerId}, concurrency ${this.o.config.queue.concurrency})`);
    this.loopDone = this.loop();
  }

  private dropListener(err?: Error): void {
    const l = this.listener;
    this.listener = null;
    if (l) {
      try { l.release(err ?? true); } catch { /* already released */ }
    }
  }

  private wake(): void {
    const w = this.wakeUp;
    this.wakeUp = null;
    w?.();
  }

  private waitForWake(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const t = setTimeout(() => { this.wakeUp = null; resolve(); }, ms);
      this.wakeUp = () => { clearTimeout(t); resolve(); };
    });
  }

  private async loop(): Promise<void> {
    const { concurrency, pollMs } = this.o.config.queue;
    while (!this.stopping) {
      while (!this.stopping && this.jobs.size < concurrency) {
        let r: ScanRequest | null;
        try {
          r = await claimNext(this.o.db, this.o.workerId);
        } catch (err) {
          this.log(`cannot claim: ${(err as Error).message}`);
          break;
        }
        if (!r) break;
        if (this.stopping) {
          await releaseRequest(this.o.db, r.id, r.claimToken!).catch(() => {});
          break;
        }
        this.launch(r);
      }
      if (this.stopping) break;
      await this.waitForWake(pollMs);
    }
  }

  private async sweep(): Promise<void> {
    try {
      const { requeued, failed } = await requeueStale(this.o.db, this.o.config.queue.staleAfterMs, [...this.jobs.keys()]);
      for (const id of requeued) this.log(`#${id} requeued (its worker stopped responding)`);
      for (const id of failed) this.log(`#${id} failed (its worker stopped responding, no attempts left)`);
    } catch (err) {
      this.log(`stale sweep failed: ${(err as Error).message}`);
    }
  }

  private launch(request: ScanRequest): Job {
    const abort = new AbortController();
    const job: Job = { request, abort, stopping: false, done: Promise.resolve() };
    job.done = this.run(job).finally(() => {
      this.jobs.delete(request.claimToken!);
      this.wake();
    });
    this.jobs.set(request.claimToken!, job);
    return job;
  }

  private async run(job: Job): Promise<void> {
    const { db, config } = this.o;
    const r = job.request;
    this.log(`#${r.id} running ${display(r)}`);
    const beat = setInterval(() => {
      heartbeat(db, r.id, r.claimToken!).then((owned) => {
        if (!owned && !job.stopping && !job.abort.signal.aborted) {
          this.log(`#${r.id} is no longer this worker's (requeued after a missed heartbeat); abandoning it`);
          job.stopping = true;
          job.abort.abort(new Error("request lost"));
        }
      }, () => {});
    }, config.queue.heartbeatMs);
    const timer = setTimeout(() => job.abort.abort(new JobTimeout(`timed out after ${config.queue.jobTimeoutMs} ms`)),
      config.queue.jobTimeoutMs);
    // Rejects when the job is aborted (timeout, stop, lost claim); the job runner kills the scan process.
    const aborted = new Promise<never>((_, reject) => {
      job.abort.signal.addEventListener("abort", () => reject(job.abort.signal.reason), { once: true });
    });
    aborted.catch(() => {});
    let checkout: Checkout | null = null;
    try {
      const refused = repoRefusal(r.repoUrl, config.queue);
      if (refused) throw new Error(refused);
      if (r.emailTo && !emailDomainAllowed(r.emailTo, config.queue.allowedEmailDomains)) {
        throw new Error(`email_to ${r.emailTo} is not in queue.allowedEmailDomains`);
      }
      const co = this.o.workspace.checkout(r.repoUrl, r.ref);
      // A checkout that finishes after the job was aborted is still cleaned up.
      co.then((c) => { if (job.abort.signal.aborted) void c.cleanup().catch(() => {}); }, () => {});
      checkout = await Promise.race([co, aborted]);
      const result = await Promise.race([
        this.runJob({ options: this.scanOptions(r, checkout), env: childEnv(this.o.env, config), signal: job.abort.signal }), aborted,
      ]);
      if (job.stopping) return;
      if (result.exitCode === 2) {
        const why = [...result.stderr, result.error ?? ""].filter(Boolean).join("; ");
        throw new Error(`scan failed (exit 2)${why ? `: ${why}` : ""}`);
      }
      await completeRequest(db, r.id, r.claimToken!, { status: "done", scanId: result.scanId ?? null, exitCode: result.exitCode });
      this.log(`#${r.id} done ${result.scanId !== undefined ? `scan #${result.scanId} ` : ""}exit ${result.exitCode}`);
      for (const line of jobLogLines(result, config.queue.logWarningsMax)) this.log(`#${r.id} ${line}`);
    } catch (err) {
      if (job.stopping) return;
      const message = this.mask((err as Error)?.message ?? String(err));
      await completeRequest(db, r.id, r.claimToken!, { status: "failed", error: message }).catch((e: Error) => {
        this.log(`#${r.id} could not be marked failed: ${e.message}`);
      });
      this.log(`#${r.id} failed: ${message}`);
    } finally {
      clearInterval(beat);
      clearTimeout(timer);
      if (checkout) await checkout.cleanup().catch((e: Error) => this.log(`#${r.id} checkout cleanup failed: ${e.message}`));
    }
  }

  /** What a queued request's scan runs with. */
  private scanOptions(r: ScanRequest, co: Checkout): ScanJobOptions {
    const h = this.o.config.history;
    // The request's list, else the worker's (queueAnalyzers), else the queued repo's own config.
    const analyzers = (r.options.analyzers as AnalyzerName[] | undefined) ?? this.o.analyzers;
    return {
      rootDir: co.dir,
      format: "json",
      record: true,
      requireHistory: true,
      email: true,
      // The worker's email.mode, never the queued repo's own.
      emailMode: this.o.config.email.mode,
      ...(r.emailTo ? { emailTo: r.emailTo } : {}),
      // A webhook request names the pushed branch; otherwise the branch the checkout resolved.
      ...((r.branch ?? co.branch) ? { branch: (r.branch ?? co.branch)! } : {}),
      ...(analyzers ? { analyzers: [...analyzers] } : {}),
      ...(r.options.failOn ? { failOn: r.options.failOn as Severity } : {}),
      // Identity from the request, never the repo's own scanx.yaml: a queued repo cannot record into another project.
      historyOverride: {
        enabled: h.enabled, schema: h.schema, connectTimeoutMs: h.connectTimeoutMs,
        project: normalizeRemote(r.repoUrl), repoId: normalizeRemote(r.repoUrl),
        ...(co.defaultBranch ? { mainBranch: co.defaultBranch } : {}),
        ...(h.dbUrl !== undefined ? { dbUrl: h.dbUrl } : {}),
        ...(h.host !== undefined ? { host: h.host } : {}),
        ...(h.port !== undefined ? { port: h.port } : {}),
        ...(h.database !== undefined ? { database: h.database } : {}),
      },
      // AI only as the WORKER's config says (disabled by default), never the queued repo's endpoint.
      aiOverride: { ...this.o.config.ai },
      // The advisory database the worker's `scanx sca update` fills, never the queued repo's own path.
      scaOverride: { dbPath: this.o.config.sca.dbPath },
      ...(this.o.config.queue.allowedEmailDomains.length > 0 ? { emailDomains: [...this.o.config.queue.allowedEmailDomains] } : {}),
    };
  }

  /**
   * Stops claiming, lets running jobs finish for up to `queue.graceMs`, then
   * puts the unfinished ones back in the queue (no request is left `running`).
   */
  async stop(): Promise<void> {
    this.stopping = true;
    if (this.sweeper) clearInterval(this.sweeper);
    this.sweeper = null;
    this.wake();
    await this.loopDone;
    const pending = [...this.jobs.values()];
    if (pending.length > 0) {
      let graceTimer: NodeJS.Timeout | undefined;
      await Promise.race([
        Promise.allSettled(pending.map((j) => j.done)),
        new Promise<void>((resolve) => { graceTimer = setTimeout(resolve, this.o.config.queue.graceMs); }),
      ]);
      clearTimeout(graceTimer);
    }
    for (const job of [...this.jobs.values()]) {
      job.stopping = true;
      job.abort.abort(new Error("worker stopping"));
      if (await releaseRequest(this.o.db, job.request.id, job.request.claimToken!).catch(() => false)) {
        this.log(`#${job.request.id} requeued (worker stopping)`);
      }
    }
    await Promise.allSettled([...this.jobs.values()].map((j) => j.done));
    if (this.listener) {
      await this.listener.query(`UNLISTEN ${QUEUE_CHANNEL}`).catch(() => {});
      this.dropListener();
    }
    this.log("stopped");
  }

  /** Requests currently running in this worker. */
  get running(): number {
    return this.jobs.size;
  }
}
