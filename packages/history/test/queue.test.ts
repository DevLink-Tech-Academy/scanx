import { expect, it } from "vitest";
import pg from "pg";
import {
  cancelRequest, claimNext, closeDb, completeRequest, getRequest, heartbeat, listRequests, migrate, MIGRATIONS, openDb,
  QUEUE_CHANNEL, releaseRequest, requeueStale, retryRequest, SCHEMA_VERSION, schemaVersion, submitRequest,
} from "@scanx-sec/history";
import { describeDb, freshDb, testSettings, TEST_DB_URL } from "./pg-harness.js";

const base = { repoUrl: "https://github.com/acme/app", requestedBy: "alice", source: "cli" as const, maxAttempts: 3 };

describeDb("scan request queue (PostgreSQL)", () => {
  it("schema is at least v3 after migrate, with the scan_requests table", async () => {
    const { db, schemaName, drop } = await freshDb();
    try {
      await migrate(db);
      expect(SCHEMA_VERSION).toBeGreaterThanOrEqual(3);
      expect(await schemaVersion(db)).toBe(SCHEMA_VERSION);
      const t = await db.pool.query(
        "SELECT 1 FROM information_schema.tables WHERE table_schema = $1 AND table_name = 'scan_requests'", [schemaName],
      );
      expect(t.rowCount).toBe(1);
    } finally {
      await drop();
    }
  });

  it("a v2 database upgrades to the current schema and keeps its data", async () => {
    const { db, drop } = await freshDb();
    try {
      await db.pool.query(`CREATE SCHEMA ${db.schema}`);
      await db.pool.query(`CREATE TABLE ${db.schema}.schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
      for (const m of MIGRATIONS.filter((x) => x.version <= 2)) {
        await db.pool.query(m.sql(db.schema));
        await db.pool.query(`INSERT INTO ${db.schema}.schema_migrations (version) VALUES ($1)`, [m.version]);
      }
      await db.pool.query(`INSERT INTO ${db.schema}.projects (key, name, main_branch) VALUES ('p', 'p', 'main')`);
      expect(await migrate(db)).toEqual({ from: 2, to: SCHEMA_VERSION });
      expect((await db.pool.query(`SELECT count(*)::int AS n FROM ${db.schema}.projects`)).rows[0].n).toBe(1);
      const { id } = await submitRequest(db, base);
      expect(id).toBeGreaterThan(0);
    } finally {
      await drop();
    }
  });

  // Listens on a second connection: a PostgreSQL server only (the built-in database has no queue workers).
  it.skipIf(!TEST_DB_URL)("submit then get returns the stored request, and submit notifies the queue channel", async () => {
    const { db, schemaName, drop } = await freshDb();
    const listener = new pg.Client({ connectionString: TEST_DB_URL! });
    try {
      await migrate(db);
      await listener.connect();
      const got: string[] = [];
      listener.on("notification", (n) => { if (n.channel === QUEUE_CHANNEL) got.push(n.payload ?? ""); });
      await listener.query(`LISTEN ${QUEUE_CHANNEL}`);
      const { id, duplicate } = await submitRequest(db, {
        ...base, ref: "develop", emailTo: "a@x.test", options: { analyzers: ["secrets"], failOn: "high" }, priority: 5,
      });
      expect(duplicate).toBe(false);
      const r = await getRequest(db, id);
      expect(r).toMatchObject({
        id, repoUrl: "https://github.com/acme/app", ref: "develop", requestedBy: "alice", emailTo: "a@x.test",
        options: { analyzers: ["secrets"], failOn: "high" }, source: "cli", status: "queued", priority: 5,
        attempts: 0, maxAttempts: 3, startedAt: null, finishedAt: null, heartbeatAt: null, workerId: null,
        scanId: null, exitCode: null, error: null, dedupeKey: null,
      });
      expect(typeof r!.submittedAt).toBe("string");
      expect(await getRequest(db, id + 1000)).toBeNull();
      for (let i = 0; i < 50 && got.length === 0; i++) await new Promise((res) => setTimeout(res, 20));
      expect(got).toContain(schemaName);
    } finally {
      await listener.end().catch(() => {});
      await drop();
    }
  });

  it("dedupe: a live duplicate returns the existing id; after it is done the key can queue again", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const a = await submitRequest(db, { ...base, dedupeKey: "acme/app@abc" });
      const b = await submitRequest(db, { ...base, dedupeKey: "acme/app@abc" });
      expect(b).toEqual({ id: a.id, duplicate: true });
      const claimed = await claimNext(db, "w1");
      expect(claimed!.id).toBe(a.id);
      expect((await submitRequest(db, { ...base, dedupeKey: "acme/app@abc" }))).toEqual({ id: a.id, duplicate: true });
      await completeRequest(db, a.id, claimed!.claimToken!, { status: "done", exitCode: 0 });
      const c = await submitRequest(db, { ...base, dedupeKey: "acme/app@abc" });
      expect(c.duplicate).toBe(false);
      expect(c.id).not.toBe(a.id);
    } finally {
      await drop();
    }
  });

  it("claims by priority (highest first), then oldest first, and counts the attempt", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const low = await submitRequest(db, base);
      const high = await submitRequest(db, { ...base, priority: 10 });
      const low2 = await submitRequest(db, base);
      const order: number[] = [];
      for (;;) {
        const r = await claimNext(db, "w1");
        if (!r) break;
        expect(r.status).toBe("running");
        expect(r.attempts).toBe(1);
        expect(r.workerId).toBe("w1");
        expect(r.startedAt).not.toBeNull();
        expect(r.heartbeatAt).not.toBeNull();
        order.push(r.id);
      }
      expect(order).toEqual([high.id, low.id, low2.id]);
    } finally {
      await drop();
    }
  });

  it("two workers never claim the same request (20 requests x 4 concurrent claimers)", async () => {
    const { db, schemaName, drop } = await freshDb();
    const others = [1, 2, 3].map(() => openDb(testSettings(schemaName)));
    try {
      await migrate(db);
      for (let i = 0; i < 20; i++) await submitRequest(db, base);
      const claimer = async (d: typeof db, w: string) => {
        const ids: number[] = [];
        for (;;) {
          const r = await claimNext(d, w);
          if (!r) return ids;
          ids.push(r.id);
        }
      };
      const all = (await Promise.all([db, ...others].map((d, i) => claimer(d, `w${i}`)))).flat();
      expect(all).toHaveLength(20);
      expect(new Set(all).size).toBe(20);
    } finally {
      for (const o of others) await closeDb(o).catch(() => {});
      await drop();
    }
  });

  it("heartbeat and complete only apply to the claiming worker's running request", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const { id } = await submitRequest(db, base);
      const c = await claimNext(db, "w1");
      expect(c!.claimToken).toMatch(/^[0-9a-f-]{36}$/);
      await db.pool.query(`UPDATE ${db.schema}.scan_requests SET heartbeat_at = now() - interval '1 hour' WHERE id = $1`, [id]);
      expect(await heartbeat(db, id, "another-claim")).toBe(false);
      expect(await heartbeat(db, id, c!.claimToken!)).toBe(true);
      const hb = await getRequest(db, id);
      expect(Date.now() - Date.parse(hb!.heartbeatAt!)).toBeLessThan(60_000);
      expect(await completeRequest(db, id, "another-claim", { status: "failed", error: "nope" })).toBe(false);
      expect((await getRequest(db, id))!.status).toBe("running");
      expect(await completeRequest(db, id, c!.claimToken!, { status: "failed", exitCode: 2, error: "boom" })).toBe(true);
      expect(await getRequest(db, id)).toMatchObject({ status: "failed", exitCode: 2, error: "boom" });
      expect((await getRequest(db, id))!.finishedAt).not.toBeNull();
    } finally {
      await drop();
    }
  });

  it("stale running requests are requeued once, and failed once attempts reach max", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const a = await submitRequest(db, { ...base, maxAttempts: 2 });
      const stale = async () => db.pool.query(`UPDATE ${db.schema}.scan_requests SET heartbeat_at = now() - interval '1 hour' WHERE status = 'running'`);
      await claimNext(db, "dead");
      expect(await requeueStale(db, 60_000)).toEqual({ requeued: [], failed: [] }); // fresh heartbeat
      await stale();
      expect(await requeueStale(db, 60_000)).toEqual({ requeued: [a.id], failed: [] });
      expect(await requeueStale(db, 60_000)).toEqual({ requeued: [], failed: [] });
      expect(await getRequest(db, a.id)).toMatchObject({ status: "queued", workerId: null, attempts: 1 });
      const second = await claimNext(db, "dead2");
      await stale();
      expect(await requeueStale(db, 60_000)).toEqual({ requeued: [], failed: [a.id] });
      const r = await getRequest(db, a.id);
      expect(r).toMatchObject({ status: "failed", attempts: 2 });
      expect(r!.error).toMatch(/stopped responding/);
      // The dead worker coming back cannot overwrite the outcome.
      await completeRequest(db, a.id, second!.claimToken!, { status: "done", exitCode: 0 });
      expect((await getRequest(db, a.id))!.status).toBe("failed");
    } finally {
      await drop();
    }
  });

  it("release puts a running request back in the queue without counting the attempt", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const { id } = await submitRequest(db, base);
      const c = await claimNext(db, "w1");
      expect(await releaseRequest(db, id, "another-claim")).toBe(false);
      expect(await releaseRequest(db, id, c!.claimToken!)).toBe(true);
      expect(await getRequest(db, id)).toMatchObject({
        status: "queued", attempts: 0, workerId: null, startedAt: null, heartbeatAt: null, claimToken: null,
      });
    } finally {
      await drop();
    }
  });

  it("a worker that reclaims its own stale-requeued request holds only the new claim; its live claims are never swept", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const { id } = await submitRequest(db, base);
      const first = await claimNext(db, "host:1");
      await db.pool.query(`UPDATE ${db.schema}.scan_requests SET heartbeat_at = now() - interval '1 hour' WHERE id = $1`, [id]);
      // The worker's own sweeper passes the claims it still holds: nothing to requeue.
      expect(await requeueStale(db, 60_000, [first!.claimToken!])).toEqual({ requeued: [], failed: [] });
      // Another worker's sweeper requeues it; the same worker (same host:pid) claims it again.
      expect(await requeueStale(db, 60_000, [])).toEqual({ requeued: [id], failed: [] });
      const second = await claimNext(db, "host:1");
      expect(second!.id).toBe(id);
      expect(second!.claimToken).not.toBe(first!.claimToken);
      expect(await heartbeat(db, id, first!.claimToken!)).toBe(false);
      expect(await completeRequest(db, id, first!.claimToken!, { status: "done", exitCode: 0 })).toBe(false);
      expect(await releaseRequest(db, id, first!.claimToken!)).toBe(false);
      expect(await heartbeat(db, id, second!.claimToken!)).toBe(true);
      expect((await getRequest(db, id))!.status).toBe("running");
    } finally {
      await drop();
    }
  });

  it("stores the pushed branch of a request", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const { id } = await submitRequest(db, { ...base, ref: "a".repeat(40), branch: "develop" });
      expect(await getRequest(db, id)).toMatchObject({ ref: "a".repeat(40), branch: "develop" });
      const plain = await submitRequest(db, base);
      expect((await getRequest(db, plain.id))!.branch).toBeNull();
    } finally {
      await drop();
    }
  });

  it("cancel applies to queued requests only; retry to failed requests only", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const q = await submitRequest(db, base);
      const r = await submitRequest(db, base);
      expect(await cancelRequest(db, q.id)).toBe(true);
      expect(await cancelRequest(db, q.id)).toBe(false);
      expect((await getRequest(db, q.id))!.status).toBe("cancelled");
      expect(await retryRequest(db, q.id)).toBe(false); // cancelled, not failed
      const c = await claimNext(db, "w1");
      expect(await cancelRequest(db, r.id)).toBe(false); // running
      expect(await retryRequest(db, r.id)).toBe(false); // running
      await completeRequest(db, r.id, c!.claimToken!, { status: "failed", error: "clone failed" });
      expect(await retryRequest(db, r.id)).toBe(true);
      expect(await getRequest(db, r.id)).toMatchObject({ status: "queued", attempts: 0, error: null, finishedAt: null, workerId: null });
      expect(await retryRequest(db, 99999)).toBe(false);
    } finally {
      await drop();
    }
  });

  it("list filters by status, newest first, with a limit", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const ids: number[] = [];
      for (let i = 0; i < 4; i++) ids.push((await submitRequest(db, base)).id);
      await cancelRequest(db, ids[1]!);
      expect((await listRequests(db, { limit: 10 })).map((r) => r.id)).toEqual([...ids].reverse());
      expect((await listRequests(db, { limit: 2 })).map((r) => r.id)).toEqual([ids[3], ids[2]]);
      expect((await listRequests(db, { status: "cancelled", limit: 10 })).map((r) => r.id)).toEqual([ids[1]]);
    } finally {
      await drop();
    }
  });
});
