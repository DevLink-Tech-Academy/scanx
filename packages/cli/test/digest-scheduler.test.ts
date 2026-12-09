import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadConfig } from "@scanx-sec/core";
import { closeDb, migrate, openDb, type Db } from "@scanx-sec/history";
import { DigestScheduler } from "../src/queue/digest-scheduler.js";
import type { runDigest } from "../src/digest.js";

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

function config(schema: string, email = "") {
  const dir = mkdtempSync(join(tmpdir(), "scanx-sched-"));
  writeFileSync(join(dir, "scanx.yaml"), `history:\n  schema: ${schema}\nemail:\n  digestDay: mon\n  digestHourUtc: 7\n${email}`);
  return loadConfig(dir);
}
const open = (schema: string): Db => openDb({ connection: { connectionString: TEST_DB_URL! }, schema, connectTimeoutMs: 5000 });

describeDb("worker digest scheduler (PostgreSQL)", { timeout: 60000 }, () => {
  it("off never sends; a period is sent once; a new period sends again; two schedulers on one database send once", async () => {
    const schema = `scanx_sched_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const a = open(schema);
    const b = open(schema);
    try {
      await migrate(a);
      let now = new Date("2026-09-28T07:30:00Z"); // a Monday, after the 07:00 slot
      const sends: { worker: string; sinceMs: number }[] = [];
      const fake = (worker: string): typeof runDigest => async (o) => {
        sends.push({ worker, sinceMs: o.sinceMs });
        return { lines: [`digest emailed to x@example.test (1 finding)`], sent: 1, failed: 0 };
      };
      const logs: string[] = [];
      const make = (db: Db, worker: string, email = "") => new DigestScheduler({
        db, config: config(schema, email), env: {}, workerId: worker, log: (l) => logs.push(l), scanxVersion: "0.1.0",
        send: fake(worker), now: () => now,
      });

      expect(await make(a, "off", "  digest: off\n").tick()).toBe("off");
      expect(sends).toEqual([]);

      const s1 = make(a, "w1");
      const s2 = make(b, "w2");
      const both = await Promise.all([s1.tick(), s2.tick()]);
      expect(both.sort()).toEqual(["claimed-elsewhere", "sent"]);
      expect(sends).toHaveLength(1);
      expect(sends[0]!.sinceMs).toBe(7 * 86_400_000);
      expect(logs.some((l) => l.includes("digest emailed to x@example.test"))).toBe(true);
      const run = (await a.pool.query(`SELECT period, sent, finished_at FROM "${schema}".digest_runs`)).rows;
      expect(run).toHaveLength(1);
      expect(run[0].period).toBe("2026-09-28T07:00:00.000Z");
      expect(run[0].sent).toBe(1);

      // Same period later that week: nothing to do (no second claim, no send).
      now = new Date("2026-10-01T12:00:00Z");
      expect(await s1.tick()).toBe("done");
      expect(await s2.tick()).toBe("done");
      // Before this week's slot on the next Monday it is still last week's period.
      now = new Date("2026-10-05T06:59:00Z");
      expect(await s1.tick()).toBe("done");
      now = new Date("2026-10-05T07:00:00Z");
      expect(await s2.tick()).toBe("sent");
      expect(sends.map((s) => s.worker)).toEqual([expect.any(String), "w2"]);

      // A fresh worker (restart) in an already-sent period does not send again.
      expect(await make(a, "w3").tick()).toBe("claimed-elsewhere");
      expect(sends).toHaveLength(2);
    } finally {
      await a.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
      await closeDb(a);
      await closeDb(b);
    }
  });

  it("a worker first started long after the slot (upgrade mid-week) does not send that week's digest", async () => {
    const schema = `scanx_sched_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const db = open(schema);
    try {
      await migrate(db);
      const logs: string[] = [];
      let calls = 0;
      let now = new Date("2026-10-01T12:00:00Z"); // Thursday: the Monday 07:00 slot is 77 h ago, past the default 24 h window
      const s = new DigestScheduler({
        db, config: config(schema), env: {}, workerId: "w", log: (l) => logs.push(l), scanxVersion: "0.1.0",
        send: async () => { calls++; return { lines: [], sent: 0, failed: 0 }; }, now: () => now,
      });
      expect(await s.tick()).toBe("missed");
      expect(calls).toBe(0);
      expect((await db.pool.query(`SELECT count(*)::int AS n FROM "${schema}".digest_runs`)).rows[0].n).toBe(0);
      expect(logs.filter((l) => /digest: the 2026-09-28T07:00:00.000Z digest was missed/.test(l))).toHaveLength(1);
      expect(await s.tick()).toBe("done");
      expect(logs.filter((l) => /was missed/.test(l))).toHaveLength(1);
      // Within the window after the next slot it sends.
      now = new Date("2026-10-05T20:00:00Z");
      expect((await s.tick())).toBe("sent");
      expect(calls).toBe(1);
      // A wider window catches up.
      const wide = new DigestScheduler({
        db, config: config(schema, "  digestCatchUpHours: 168\n"), env: {}, workerId: "w2", log: () => {}, scanxVersion: "0.1.0",
        send: async () => { calls++; return { lines: [], sent: 0, failed: 0 }; }, now: () => new Date("2026-10-11T12:00:00Z"),
      });
      expect(await wide.tick()).toBe("claimed-elsewhere");
    } finally {
      await db.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
      await closeDb(db);
    }
  });

  it("a failing send is logged and the period is not retried (at most once)", async () => {
    const schema = `scanx_sched_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const db = open(schema);
    try {
      await migrate(db);
      const logs: string[] = [];
      let calls = 0;
      const s = new DigestScheduler({
        db, config: config(schema), env: {}, workerId: "w", log: (l) => logs.push(l), scanxVersion: "0.1.0",
        send: async () => { calls++; throw new Error("smtp down"); }, now: () => new Date("2026-09-28T08:00:00Z"),
      });
      expect(await s.tick()).toBe("failed");
      expect(logs.some((l) => /digest failed: smtp down/.test(l))).toBe(true);
      expect(await s.tick()).toBe("done");
      expect(calls).toBe(1);
    } finally {
      await db.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
      await closeDb(db);
    }
  });
});
