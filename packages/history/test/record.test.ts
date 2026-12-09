import { expect, it } from "vitest";
import { loadReport, migrate, projectMainBranch, recordScan } from "@scanx-sec/history";
import { describeDb, freshDb } from "./pg-harness.js";
import { bigReport, sampleIdentity, sampleMeta, sampleReport } from "./fixtures.js";

describeDb("recordScan (PostgreSQL)", () => {
  it("writes project, scan, analyzers, warnings, metrics, groups, issues, findings, trace and metadata", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const { scanId } = await recordScan(db, sampleReport(), sampleIdentity(), sampleMeta());
      const q = async (sql: string) => (await db.pool.query(sql.replaceAll("S.", `${db.schema}.`))).rows;
      expect((await q(`SELECT count(*)::int AS n FROM S.findings WHERE scan_id = ${scanId}`))[0].n).toBe(3);
      expect(await q(`SELECT committer_email, author_email, repo_id, branch, exit_code FROM S.scans WHERE id = ${scanId}`))
        .toEqual([{ committer_email: "ada@example.test", author_email: "bob@example.test", repo_id: "github.com/org/app", branch: "main", exit_code: 1 }]);
      expect(await q("SELECT key, repo_id, root_commit, main_branch FROM S.projects"))
        .toEqual([{ key: "github.com/org/app", repo_id: "github.com/org/app", root_commit: "a".repeat(40), main_branch: "main" }]);
      expect((await q("SELECT count(*)::int AS n FROM S.finding_trace"))[0].n).toBe(2);
      expect(await q("SELECT key, value FROM S.finding_metadata ORDER BY position")).toEqual([{ key: "ai", value: { confidence: 0.4 } }]);
      expect(await q("SELECT key, title, by FROM S.groups")).toEqual([{ key: "g1", title: "No authorization on routes", by: "project" }]);
      expect(await q("SELECT analyzer, status FROM S.scan_analyzers ORDER BY position"))
        .toEqual([{ analyzer: "secrets", status: "ok" }, { analyzer: "sast", status: "ok" }]);
      expect((await q("SELECT count(*)::int AS n FROM S.issues"))[0].n).toBe(3);
    } finally {
      await drop();
    }
  });

  it("records a finding with NUL bytes (PostgreSQL rejects \\u0000): NUL becomes U+FFFD, fingerprint unchanged", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const r = sampleReport();
      const f = r.findings[0]!;
      f.message = "bad\u0000message";
      f.file = "src/n\u0000l.js";
      f.trace = [{ file: "src/a\u0000.js", line: 1, snippet: "x = '\u0000'", note: "n\u0000" }];
      f.metadata = { "k\u0000": { v: "val\u0000ue", list: ["\u0000"] } };
      r.summary.warnings = ["warn\u0000ing"];
      const { scanId } = await recordScan(db, r, { ...sampleIdentity(), committerName: "Ada\u0000" }, sampleMeta());
      const back = await loadReport(db, scanId);
      const g = back.findings[0]!;
      expect(g.message).toBe("bad�message");
      expect(g.file).toBe("src/n�l.js");
      expect(g.trace).toEqual([{ file: "src/a�.js", line: 1, snippet: "x = '�'", note: "n�" }]);
      expect(g.metadata).toEqual({ "k�": { v: "val�ue", list: ["�"] } });
      expect(g.fingerprint).toBe(f.fingerprint);
      expect(back.summary.warnings).toEqual(["warn�ing"]);
    } finally {
      await drop();
    }
  });

  it("keeps the stored main branch when a run cannot detect one", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      await recordScan(db, sampleReport(), { ...sampleIdentity(), mainBranch: "trunk" }, sampleMeta());
      await recordScan(db, sampleReport(), { ...sampleIdentity(), mainBranch: null }, sampleMeta());
      expect(await projectMainBranch(db, sampleIdentity().projectKey)).toBe("trunk");
      await recordScan(db, sampleReport(), { ...sampleIdentity(), projectKey: "fresh/one", mainBranch: null }, sampleMeta());
      expect(await projectMainBranch(db, "fresh/one")).toBe("main");
      expect(await projectMainBranch(db, "never/recorded")).toBeNull();
    } finally {
      await drop();
    }
  });

  it("records a scan whose findings repeat a fingerprint (one issue, two findings)", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const r = sampleReport();
      r.findings.push({ ...r.findings[0]!, startLine: 99, endLine: 99 });
      await recordScan(db, r, sampleIdentity(), sampleMeta());
      expect((await db.pool.query(`SELECT count(*)::int AS n FROM ${db.schema}.issues`)).rows[0].n).toBe(3);
      expect((await db.pool.query(`SELECT count(*)::int AS n FROM ${db.schema}.findings`)).rows[0].n).toBe(4);
    } finally {
      await drop();
    }
  });

  it("records 12000 findings in chunks", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      await recordScan(db, bigReport(12000), sampleIdentity(), sampleMeta());
      expect((await db.pool.query(`SELECT count(*)::int AS n FROM ${db.schema}.findings`)).rows[0].n).toBe(12000);
    } finally {
      await drop();
    }
  }, 120000);

  it("a failure part-way leaves no rows (single transaction)", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const bad = sampleReport();
      (bad.findings[2] as { startLine: unknown }).startLine = "not-a-number";
      await expect(recordScan(db, bad, sampleIdentity(), sampleMeta())).rejects.toThrow();
      const n = await db.pool.query(
        `SELECT (SELECT count(*) FROM ${db.schema}.scans) + (SELECT count(*) FROM ${db.schema}.findings) + (SELECT count(*) FROM ${db.schema}.projects) AS n`,
      );
      expect(Number(n.rows[0].n)).toBe(0);
    } finally {
      await drop();
    }
  });

  it("concurrent recorders for the same project both succeed and share issues", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      await Promise.all([
        recordScan(db, sampleReport(), sampleIdentity(), sampleMeta()),
        recordScan(db, sampleReport(), sampleIdentity(), sampleMeta()),
      ]);
      expect((await db.pool.query(`SELECT count(*)::int AS n FROM ${db.schema}.issues`)).rows[0].n).toBe(3);
      expect((await db.pool.query(`SELECT count(*)::int AS n FROM ${db.schema}.scans`)).rows[0].n).toBe(2);
    } finally {
      await drop();
    }
  });
});
