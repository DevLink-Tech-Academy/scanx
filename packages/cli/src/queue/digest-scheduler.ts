import { DIGEST_DAYS, type ScanxConfig } from "@scanx-sec/core";
import { claimDigestPeriod, digestSlot, finishDigestPeriod, maskUrl, type Db } from "@scanx-sec/history";
import { runDigest } from "../digest.js";

/** A weekly digest covers the week since the previous one. */
const WEEK_MS = 7 * 86_400_000;

export type DigestTick = "off" | "done" | "missed" | "claimed-elsewhere" | "sent" | "failed";

export interface DigestSchedulerOptions {
  db: Db;
  /** The worker's own config (its email block). */
  config: ScanxConfig;
  env: Record<string, string | undefined>;
  workerId: string;
  log: (line: string) => void;
  scanxVersion: string;
  /** Tests only. */
  send?: typeof runDigest;
  now?: () => Date;
}

/**
 * Sends the weekly digest from the worker on `email.digestDay` at
 * `email.digestHourUtc` (UTC). However many workers run, each period is sent
 * once: the first to claim it (`claimDigestPeriod`: advisory lock + a
 * `digest_runs` row) sends; the rest see it claimed. At most once — a send
 * that fails is logged, not retried in that period. A worker that starts after
 * the slot of an unsent period sends it then, within email.digestCatchUpHours.
 */
export class DigestScheduler {
  /** The period this scheduler has handled (sent, or found claimed); no database query until the slot moves on. */
  private handled: string | null = null;
  private timer: NodeJS.Timeout | null = null;
  private inFlight: Promise<DigestTick> | null = null;

  constructor(private readonly o: DigestSchedulerOptions) {}

  private log(line: string): void {
    this.o.log(`scanx worker: ${maskUrl(line)}`);
  }

  async tick(): Promise<DigestTick> {
    const e = this.o.config.email;
    if (e.digest === "off") return "off";
    const now = this.o.now?.() ?? new Date();
    const slot = digestSlot(now, DIGEST_DAYS.indexOf(e.digestDay), e.digestHourUtc);
    const period = slot.toISOString();
    if (period === this.handled) return "done";
    // Too late for this period (e.g. first start after an upgrade mid-week): skip it, unclaimed.
    if (now.getTime() - slot.getTime() > e.digestCatchUpHours * 3_600_000) {
      this.handled = period;
      this.log(`digest: the ${period} digest was missed (more than email.digestCatchUpHours = ${e.digestCatchUpHours} h ago); the next one is in a week`);
      return "missed";
    }
    let claimed: boolean;
    try {
      claimed = await claimDigestPeriod(this.o.db, period, this.o.workerId);
    } catch (err) {
      this.log(`digest: cannot claim the ${period} digest: ${(err as Error)?.message ?? String(err)}`);
      return "failed";
    }
    this.handled = period;
    if (!claimed) return "claimed-elsewhere";
    try {
      const r = await (this.o.send ?? runDigest)({
        db: this.o.db, config: this.o.config, env: this.o.env, sinceMs: WEEK_MS, dryRun: false, now, scanxVersion: this.o.scanxVersion,
      });
      for (const l of r.lines) this.log(`digest: ${l}`);
      await finishDigestPeriod(this.o.db, period, r.sent);
      return r.failed > 0 ? "failed" : "sent";
    } catch (err) {
      this.log(`digest failed: ${(err as Error)?.message ?? String(err)}`);
      return "failed";
    }
  }

  /** Checks now and every `intervalMs`; a check never overlaps the previous one. */
  start(intervalMs: number): void {
    if (this.o.config.email.digest === "off") return;
    const run = () => {
      if (this.inFlight) return;
      this.inFlight = this.tick().finally(() => { this.inFlight = null; });
    };
    run();
    this.timer = setInterval(run, intervalMs);
  }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await this.inFlight?.catch(() => {});
  }
}
