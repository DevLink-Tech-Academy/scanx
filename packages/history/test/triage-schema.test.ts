import { expect, it } from "vitest";
import { JsonReporter, SarifReporter } from "@scanx-sec/reporters";
import { loadReport, migrate, MIGRATIONS, recordScan, SCHEMA_VERSION, schemaVersion } from "@scanx-sec/history";
import { describeDb, freshDb } from "./pg-harness.js";
import { sampleIdentity, sampleMeta, sampleReport } from "./fixtures.js";

describeDb("schema v4: triage, digest runs, recorded triage counts (PostgreSQL)", () => {
  it("migrates to v4 with the triage and digest_runs tables", async () => {
    const { db, schemaName, drop } = await freshDb();
    try {
      await migrate(db);
      expect(SCHEMA_VERSION).toBe(4);
      expect(await schemaVersion(db)).toBe(4);
      const t = await db.pool.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_name IN ('triage', 'digest_runs') ORDER BY 1",
        [schemaName],
      );
      expect(t.rows.map((r) => r.table_name)).toEqual(["digest_runs", "triage"]);
    } finally {
      await drop();
    }
  });

  it("a v3 database upgrades to v4 and its recorded scans export with triaged 0", async () => {
    const { db, drop } = await freshDb();
    try {
      await db.pool.query(`CREATE SCHEMA ${db.schema}`);
      await db.pool.query(`CREATE TABLE ${db.schema}.schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
      for (const m of MIGRATIONS.filter((x) => x.version <= 3)) {
        await db.pool.query(m.sql(db.schema));
        await db.pool.query(`INSERT INTO ${db.schema}.schema_migrations (version) VALUES ($1)`, [m.version]);
      }
      // A scan recorded by a v3 scanx (no triage columns).
      const p = await db.pool.query(`INSERT INTO ${db.schema}.projects (key, name, main_branch) VALUES ('p', 'p', 'main') RETURNING id`);
      await db.pool.query(`INSERT INTO ${db.schema}.scans (project_id, started_at, finished_at, duration_ms, scanx_version, analyzers, fail_on,
        failed, exit_code, degraded, files_scanned, files_skipped, files_errored, stat_suppressed, stat_baselined, stat_deduped,
        stat_disabled_by_config, has_metrics) VALUES ($1, now(), now(), 1, '0.1.0', '{secrets}', 'high', false, 0, false, 1, 0, 0, 0, 0, 0, 0, false)`,
      [p.rows[0].id]);
      expect(await migrate(db)).toEqual({ from: 3, to: 4 });
      const id = Number((await db.pool.query(`SELECT id FROM ${db.schema}.scans`)).rows[0].id);
      const back = await loadReport(db, id);
      expect(back.stats.triaged).toBe(0);
      expect("triage" in back.summary).toBe(false);
      expect("repoExcludes" in back.summary).toBe(false);
    } finally {
      await drop();
    }
  });

  it("the triaged count, its breakdown and the repo excludes round-trip byte-identically", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const report = sampleReport();
      report.stats.triaged = 3;
      report.summary.repoExcludes = ["legacy/**"];
      report.summary.triage = { falsePositive: 2, acceptedRisk: 1 };
      const { scanId } = await recordScan(db, report, sampleIdentity(), sampleMeta());
      const back = await loadReport(db, scanId);
      expect(new JsonReporter().format(back)).toBe(new JsonReporter().format(report));
      const sarif = new SarifReporter({ toolVersion: "0.1.0" });
      expect(sarif.format(back)).toBe(sarif.format(report));
      expect(back.summary.triage).toEqual({ falsePositive: 2, acceptedRisk: 1 });
      expect(back.summary.repoExcludes).toEqual(["legacy/**"]);
    } finally {
      await drop();
    }
  });

  it("an empty repo exclude list (central config, repo added nothing) round-trips as an empty list", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const report = sampleReport();
      report.summary.repoExcludes = [];
      const { scanId } = await recordScan(db, report, sampleIdentity(), sampleMeta());
      const back = await loadReport(db, scanId);
      expect(back.summary.repoExcludes).toEqual([]);
      expect(new JsonReporter().format(back)).toBe(new JsonReporter().format(report));
    } finally {
      await drop();
    }
  });

  it("a report without triage exports with triaged 0 and no summary keys", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const report = sampleReport();
      const { scanId } = await recordScan(db, report, sampleIdentity(), sampleMeta());
      const back = await loadReport(db, scanId);
      expect(back.stats.triaged).toBe(0);
      expect(Object.keys(back.summary)).not.toContain("triage");
      expect(new JsonReporter().format(back)).toBe(new JsonReporter().format(report));
    } finally {
      await drop();
    }
  });
});
