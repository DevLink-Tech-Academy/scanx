import { expect, it, vi } from "vitest";
import type { Finding, Severity } from "@scanx-sec/core";
import {
  diffScans, latestMainFingerprints, listIssues, listScans, migrate, previousScanId, recordScan, scanFingerprints, scanRow, trend,
  type Db,
} from "@scanx-sec/history";
import { describeDb, freshDb } from "./pg-harness.js";
import { sampleIdentity, sampleMeta, sampleReport } from "./fixtures.js";

const SEV: Record<string, Severity> = { a: "critical", b: "high", c: "medium", d: "low" };

async function scan(db: Db, fps: string[], branch: string, day: number, committer = "ada@example.test"): Promise<number> {
  const r = sampleReport();
  r.findings = fps.map((fp) => ({
    ruleId: `rule.${fp}`, analyzer: "sast", severity: SEV[fp]!, message: `m ${fp}`, file: `${fp}.js`,
    startLine: 1, endLine: 1, fingerprint: fp,
  }) as Finding);
  const t = new Date(Date.UTC(2026, 0, day));
  const { scanId } = await recordScan(db, r, { ...sampleIdentity(), branch, committerEmail: committer },
    { ...sampleMeta(), startedAt: t, finishedAt: new Date(t.getTime() + 1000) });
  return scanId;
}

describeDb("history queries (PostgreSQL)", () => {
  it("lists, diffs, trends and issue states across a scan sequence", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const key = sampleIdentity().projectKey;
      const d = await scan(db, ["a", "b", "c", "d"], "feat", 1, "zed@example.test");
      const s1 = await scan(db, ["a", "b"], "main", 2);
      const s2 = await scan(db, ["b", "c"], "main", 3);
      const s3 = await scan(db, ["a", "c"], "main", 4);

      const list = await listScans(db, key, { branch: "main" });
      expect(list.map((r) => [r.id, r.newCount, r.fixedCount])).toEqual([[s3, 1, 1], [s2, 1, 1], [s1, null, null]]);
      expect(list[0]!.committerEmail).toBe("ada@example.test");
      expect(list[0]!.counts).toMatchObject({ critical: 1, medium: 1, high: 0 });
      expect((await listScans(db, key, { committer: "zed@" })).map((r) => r.id)).toEqual([d]);
      expect((await listScans(db, key, { limit: 2 })).map((r) => r.id)).toEqual([s3, s2]);

      expect(await previousScanId(db, s3)).toBe(s2);
      expect(await previousScanId(db, s1)).toBeNull();
      expect([...(await scanFingerprints(db, s2))].sort()).toEqual(["b", "c"]);

      const diff = await diffScans(db, s3, s2);
      expect(diff.newFindings.map((f) => f.fingerprint)).toEqual(["a"]);
      expect(diff.fixedFindings.map((f) => f.fingerprint)).toEqual(["b"]);
      expect(diff.stillCount).toBe(1);
      expect(diff.reopened).toEqual(["a"]);

      const t = await trend(db, key, { branch: "main", last: 3, by: "severity" });
      expect(t.map((r) => r.scanId)).toEqual([s1, s2, s3]);
      expect(t[2]!.buckets).toEqual({ critical: 1, medium: 1 });
      expect((await trend(db, key, { branch: "main", last: 2, by: "rule" }))[1]!.buckets).toEqual({ "rule.a": 1, "rule.c": 1 });

      expect((await listIssues(db, key, "open")).map((i) => i.fingerprint).sort()).toEqual(["a", "c", "d"]);
      expect((await listIssues(db, key, "fixed")).map((i) => i.fingerprint)).toEqual(["b"]);
      expect(await listIssues(db, key, "all")).toHaveLength(4);

      // A bounded number of round trips, however many scans there are (no N+1).
      const spy = vi.spyOn(db.pool, "query");
      await listScans(db, key, { limit: 20 });
      expect(spy.mock.calls.length).toBeLessThanOrEqual(2);
      spy.mockClear();
      const row = await scanRow(db, key, s2);
      expect(spy.mock.calls.length).toBeLessThanOrEqual(2);
      spy.mockRestore();
      expect(row).toMatchObject({ id: s2, branch: "main", newCount: 1, fixedCount: 1, committerEmail: "ada@example.test" });
      await expect(scanRow(db, key, 999999)).rejects.toThrow(/no scan/);

      const main = await latestMainFingerprints(db, key, "main");
      expect(main?.scanId).toBe(s3);
      expect([...main!.fingerprints].sort()).toEqual(["a", "c"]);
      expect(await latestMainFingerprints(db, key, "trunk")).toBeNull();
      expect(await latestMainFingerprints(db, "other/project", "main")).toBeNull();
    } finally {
      await drop();
    }
  });

  it("--committer matches %, _ and \\ literally", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const key = sampleIdentity().projectKey;
      const under = await scan(db, ["a"], "main", 1, "a_b@example.test");
      await scan(db, ["a"], "main", 2, "axb@example.test");
      const pct = await scan(db, ["a"], "main", 3, "50%off@example.test");
      const slash = await scan(db, ["a"], "main", 4, "back\\slash@example.test");
      const ids = async (committer: string) => (await listScans(db, key, { committer })).map((r) => r.id);
      expect(await ids("a_b")).toEqual([under]);
      expect(await ids("%")).toEqual([pct]);
      expect(await ids("0%o")).toEqual([pct]);
      expect(await ids("k\\s")).toEqual([slash]);
    } finally {
      await drop();
    }
  });

  it("the --fail-on-new baseline skips degraded main scans", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const key = sampleIdentity().projectKey;
      const good = await scan(db, ["a", "b"], "main", 1);
      const r = sampleReport();
      r.degraded = true;
      r.findings = [];
      await recordScan(db, r, sampleIdentity(), { ...sampleMeta(), startedAt: new Date(Date.UTC(2026, 0, 2)) });
      const main = await latestMainFingerprints(db, key, "main");
      expect(main?.scanId).toBe(good);
      expect([...main!.fingerprints].sort()).toEqual(["a", "b"]);
    } finally {
      await drop();
    }
  });
});
