import { hostname } from "node:os";
import { resolve } from "node:path";
import { configNamesAnalyzers, errorMessage, loadConfig } from "@scanx-sec/core";
import { closeDb, isEmbedded, maskUrl, migrate, openDb, resolveHistorySettings } from "@scanx-sec/history";
import { startWebhookServer } from "../queue/webhooks.js";
import { GitWorkspace } from "../queue/git-workspace.js";
import { loadEnvFile, mergeEnv } from "../queue/env-file.js";
import { maskSecrets } from "../queue/repo-url.js";
import { logSafe, queueAnalyzers, queueAnalyzersNote, Worker, workerSecrets, type WorkerOptions } from "../queue/worker.js";
import { DigestScheduler } from "../queue/digest-scheduler.js";
import { SCANX_VERSION } from "../version.js";

export interface WorkerCliArgs {
  /** `--path`: the directory whose scanx.yaml (queue and history blocks) the worker uses. */
  rootDir: string;
  once: boolean;
  concurrency?: number;
  envFile?: string;
  listen?: number;
}

export interface WorkerCliIo {
  log: (line: string) => void;
  /** Registers the shutdown trigger (SIGINT / SIGTERM in the CLI). */
  onStop: (stop: () => void) => void;
  /** Tests only: a workspace / job runner instead of the real checkout and scan process. */
  overrides?: Partial<Pick<WorkerOptions, "workspace" | "runJob">>;
}

/** `scanx worker`: 0 after a clean stop (or `--once`), 2 when it cannot start. */
export async function runWorkerCli(args: WorkerCliArgs, baseEnv: Record<string, string | undefined>, ioIn: WorkerCliIo): Promise<0 | 2> {
  // Every line this process logs is one physical line (see logSafe).
  const io: WorkerCliIo = { ...ioIn, log: (line) => ioIn.log(logSafe(line)) };
  let env = baseEnv;
  const fail = (m: string): 2 => {
    io.log(`scanx worker: ${maskUrl(maskSecrets(m, workerSecrets(env)))}`);
    return 2;
  };
  if (args.envFile) {
    try {
      env = mergeEnv(baseEnv, loadEnvFile(resolve(args.envFile)));
    } catch (err) {
      return fail((err as Error).message);
    }
  }
  let config;
  try {
    config = loadConfig(args.rootDir);
  } catch (err) {
    return fail((err as Error).message);
  }
  if (args.concurrency !== undefined) {
    if (!(Number.isSafeInteger(args.concurrency) && args.concurrency > 0)) return fail("--concurrency must be a positive integer");
    config.queue.concurrency = args.concurrency;
  }
  if (args.listen !== undefined && !(Number.isSafeInteger(args.listen) && args.listen > 0 && args.listen <= 65535)) {
    return fail("--listen must be a port number (1-65535)");
  }
  if (config.queue.allowedRepos.length === 0) {
    io.log("scanx worker: warning: queue.allowedRepos is empty, so every request will be refused");
  }
  const settings = resolveHistorySettings(config.history, env);
  if (!settings) return fail("scan history is off (history.enabled: false in scanx.yaml, or SCANX_HISTORY=off); the queue lives in its database");
  if (isEmbedded(settings)) return fail("the scan worker needs a PostgreSQL server (set SCANX_DB_URL): the built-in scan history database serves one process at a time");
  const db = openDb(settings);
  try {
    await migrate(db);
  } catch (err) {
    await closeDb(db).catch(() => {});
    return fail(`cannot use ${settings.describe}: ${maskUrl(errorMessage(err))}`);
  }
  const workspace = new GitWorkspace({ workDir: resolve(args.rootDir, config.queue.workDir), env, timeoutMs: config.queue.jobTimeoutMs });
  // Checkouts a crashed run of this worker left behind.
  await workspace.cleanupStale().catch((err: Error) => io.log(`scanx worker: cleaning stale checkouts failed: ${err.message}`));
  // Analyzers for requests that name none: the worker's, when its scanx.yaml names them or enables sca.
  const namesAnalyzers = configNamesAnalyzers(args.rootDir);
  const analyzers = queueAnalyzers(config, namesAnalyzers);
  io.log(`scanx worker: ${queueAnalyzersNote(config, namesAnalyzers)}`);
  const worker = new Worker({
    db, config, env, workerId: `${hostname()}:${process.pid}`, workspace, log: io.log,
    ...(analyzers ? { analyzers } : {}),
    ...(io.overrides?.workspace ? { workspace: io.overrides.workspace } : {}),
    ...(io.overrides?.runJob ? { runJob: io.overrides.runJob } : {}),
  });
  if (args.once) {
    // A stop signal during --once is handled like the service: grace, then kill and release.
    let stopping: Promise<void> | null = null;
    io.onStop(() => {
      if (stopping) return;
      io.log("scanx worker: stopping (the running job gets queue.graceMs to finish)");
      stopping = worker.stop();
    });
    try {
      if (!(await worker.runOnce())) io.log("scanx worker: no queued request");
    } finally {
      if (stopping) await stopping;
      await closeDb(db).catch(() => {});
    }
    return 0;
  }
  let server: { close(): Promise<void> } | null = null;
  // The weekly digest (email.digest), sent by whichever worker claims the period first.
  const digest = new DigestScheduler({ db, config, env, workerId: `${hostname()}:${process.pid}`, log: io.log, scanxVersion: SCANX_VERSION });
  try {
    await worker.start();
    digest.start(config.queue.pollMs);
    const listen = args.listen ?? config.queue.listenPort;
    if (listen !== undefined) {
      server = await startWebhookServer({ db, config, env, port: listen, log: io.log, running: () => worker.running });
    }
  } catch (err) {
    await digest.stop();
    await worker.stop().catch(() => {});
    await closeDb(db).catch(() => {});
    return fail((err as Error).message);
  }
  await new Promise<void>((done) => io.onStop(done));
  io.log("scanx worker: stopping (running jobs get queue.graceMs to finish)");
  await server?.close().catch(() => {});
  await digest.stop();
  await worker.stop();
  await closeDb(db).catch(() => {});
  return 0;
}
