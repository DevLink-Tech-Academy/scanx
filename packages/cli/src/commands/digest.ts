import { errorMessage, loadConfig } from "@scanx-sec/core";
import { closeDb, HistorySchemaTooNewError, maskUrl, openDb, resolveHistorySettings, schemaVersion } from "@scanx-sec/history";
import { parseSince, runDigest } from "../digest.js";
import { SCANX_VERSION } from "../version.js";

export interface DigestArgs {
  /** `--path`: the directory whose scanx.yaml (history, email, queue.allowedEmailDomains) to use. */
  rootDir: string;
  /** `--since`: default 7d. */
  since?: string;
  dryRun: boolean;
  /** `--to`: only this person's digest. */
  to?: string;
}

/** The schema version whose tables the digest reads (triage). */
const DIGEST_SCHEMA = 4;
const DEFAULT_SINCE = "7d";

/**
 * `scanx digest`: every person's open findings, one email each (for cron; the
 * worker sends it on the email.digest schedule). 0 when everything was sent
 * (or `--dry-run`), 1 for usage problems, 2 when the database or a mail failed.
 */
export async function runDigestCli(args: DigestArgs, env: Record<string, string | undefined>): Promise<{ exitCode: 0 | 1 | 2; output: string }> {
  const sinceText = args.since ?? DEFAULT_SINCE;
  const sinceMs = parseSince(sinceText);
  if (sinceMs === null) return { exitCode: 1, output: `scanx digest: --since must look like 7d, 36h or 90m (got '${sinceText}')` };
  if (args.to !== undefined && !/^[^\s@]+@[^\s@]+$/.test(args.to.trim())) {
    return { exitCode: 1, output: `scanx digest: --to must be an email address (got '${args.to}')` };
  }
  let config;
  try {
    config = loadConfig(args.rootDir);
  } catch (err) {
    return { exitCode: 1, output: `scanx digest: ${(err as Error).message}` };
  }
  const settings = resolveHistorySettings(config.history, env);
  if (!settings) return { exitCode: 1, output: "scanx digest: scan history is off (history.enabled: false in scanx.yaml, or SCANX_HISTORY=off)" };
  const db = openDb(settings);
  try {
    const version = await schemaVersion(db);
    if (version < DIGEST_SCHEMA) return { exitCode: 1, output: `scanx digest: no scan history in ${settings.describe} at v${DIGEST_SCHEMA} yet (run scanx history migrate)` };
    const r = await runDigest({
      db, config, env, sinceMs, dryRun: args.dryRun, scanxVersion: SCANX_VERSION, ...(args.to !== undefined ? { to: args.to.trim() } : {}),
    });
    return { exitCode: r.failed > 0 ? 2 : 0, output: r.lines.map((l) => `scanx digest: ${l}`).join("\n") };
  } catch (err) {
    if (err instanceof HistorySchemaTooNewError) return { exitCode: 1, output: `scanx digest: ${err.message}` };
    return { exitCode: 2, output: `scanx digest: cannot use ${settings.describe}: ${maskUrl(errorMessage(err))}` };
  } finally {
    await closeDb(db).catch(() => {});
  }
}
