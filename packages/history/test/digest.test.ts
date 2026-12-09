import { describe, expect, it } from "vitest";
import type { Finding } from "@scanx-sec/core";
import {
  claimDigestPeriod, closeDb, digestSlot, finishDigestPeriod, migrate, openDb, openFindings, recordScan, setTriage, type Db,
} from "@scanx-sec/history";
import { describeDb, freshDb, testSettings } from "./pg-harness.js";
import { sampleIdentity, sampleMeta, sampleReport } from "./fixtures.js";

const DAY = 86_400_000;

describe("digestSlot", () => {
  // 2026-09-28 is a Monday.
  it("the latest slot at or before now", () => {
    expect(digestSlot(new Date("2026-09-30T12:00:00Z"), 1, 7).toISOString()).toBe("2026-09-28T07:00:00.000Z");
    expect(digestSlot(new Date("2026-09-28T07:00:00Z"), 1, 7).toISOString()).toBe("2026-09-28T07:00:00.000Z");
    expect(digestSlot(new Date("2026-09-28T06:59:59Z"), 1, 7).toISOString()).toBe("2026-09-21T07:00:00.000Z");
    expect(digestSlot(new Date("2026-09-27T23:00:00Z"), 0, 23).toISOString()).toBe("2026-09-27T23:00:00.000Z");
    expect(digestSlot(new Date("2026-10-03T00:30:00Z"), 5, 0).toISOString()).toBe("2026-10-02T00:00:00.000Z");
  });
});

const finding = (n: number, severity: Finding["severity"] = "high"): Finding => ({
  ruleId: `r${n}`, analyzer: "secrets", severity, message: `m${n}`, file: `f${n}.ts`, startLine: n, endLine: n, fingerprint: `fp${n}`,
});
async function record(db: Db, o: { findings: Finding[]; who: string | null; branch?: string; project?: string; at: Date }): Promise<number> {
  const report = { ...sampleReport(), findings: o.findings };
  const id = {
    ...sampleIdentity(), branch: o.branch ?? "main", committerEmail: o.who, committerName: o.who ? o.who.split("@")[0]! : null,
    ...(o.project ? { projectKey: o.project, projectName: o.project } : {}),
  };
  return (await recordScan(db, report, id, { ...sampleMeta(), startedAt: o.at, finishedAt: new Date(o.at.getTime() + 1000) })).scanId;
}
const ago = (days: number) => new Date(Date.now() - days * DAY);

describeDb("digest queries (PostgreSQL)", () => {
  it("open findings belong to the committer of the scan that first saw them; fixed, stale and triaged ones are left out", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const key = sampleIdentity().projectKey;
      await record(db, { findings: [finding(1), finding(2)], who: "ada@example.test", at: ago(3) });
      await record(db, { findings: [finding(1), finding(3, "critical"), finding(4)], who: "bob@example.test", at: ago(2) });
      // A branch last scanned long ago is stale.
      await record(db, { findings: [finding(9)], who: "cy@example.test", branch: "old", at: ago(30) });
      // Another project.
      await record(db, { findings: [finding(5)], who: "ada@example.test", project: "github.com/org/other", at: ago(1) });
      await setTriage(db, { projectKey: key, fingerprint: "fp4", ruleId: "r4", state: "false_positive", reason: "fixture value only",
        severity: "high", decidedBy: "bob", source: "cli" }, { maxAcceptDays: 90 });

      const open = await openFindings(db, { since: ago(7) });
      const view = open.map((f) => [f.projectKey, f.fingerprint, f.ownerEmail, f.branch]).sort();
      expect(view).toEqual([
        ["github.com/org/app", "fp1", "ada@example.test", "main"],
        ["github.com/org/app", "fp3", "bob@example.test", "main"],
        ["github.com/org/other", "fp5", "ada@example.test", "main"],
      ]);
      const fp3 = open.find((f) => f.fingerprint === "fp3")!;
      expect(fp3).toMatchObject({ ruleId: "r3", severity: "critical", message: "m3", file: "f3.ts", startLine: 3, ownerName: "bob" });
      expect((await openFindings(db, { since: ago(60) })).map((f) => f.fingerprint).sort()).toEqual(["fp1", "fp3", "fp5", "fp9"]);
    } finally {
      await drop();
    }
  });

  it("a digest period is claimed once, even by concurrent workers", async () => {
    const { db, schemaName, drop } = await freshDb();
    const other = openDb(testSettings(schemaName));
    try {
      await migrate(db);
      const results = await Promise.all([claimDigestPeriod(db, "2026-09-28T07:00:00.000Z", "w1"), claimDigestPeriod(other, "2026-09-28T07:00:00.000Z", "w2")]);
      expect(results.filter(Boolean)).toHaveLength(1);
      expect(await claimDigestPeriod(db, "2026-09-28T07:00:00.000Z", "w3")).toBe(false);
      expect(await claimDigestPeriod(db, "2026-10-05T07:00:00.000Z", "w3")).toBe(true);
      await finishDigestPeriod(db, "2026-10-05T07:00:00.000Z", 4);
      const row = (await db.pool.query(`SELECT worker_id, sent, finished_at FROM ${db.schema}.digest_runs WHERE period = '2026-10-05T07:00:00.000Z'`)).rows[0];
      expect(row.worker_id).toBe("w3");
      expect(row.sent).toBe(4);
      expect(row.finished_at).not.toBeNull();
    } finally {
      await closeDb(other);
      await drop();
    }
  });
});
