import { expect, it } from "vitest";
import { JsonReporter, SarifReporter } from "@scanx-sec/reporters";
import { loadReport, migrate, recordScan, resolveScanRef, ScanNotFoundError } from "@scanx-sec/history";
import { describeDb, freshDb } from "./pg-harness.js";
import { sampleIdentity, sampleMeta, sampleReport } from "./fixtures.js";

describeDb("export (PostgreSQL)", () => {
  it("JSON and SARIF of a recorded scan are byte-identical to the scan's own output", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const report = sampleReport();
      const { scanId } = await recordScan(db, report, sampleIdentity(), sampleMeta());
      const back = await loadReport(db, scanId);
      expect(new JsonReporter().format(back)).toBe(new JsonReporter().format(report));
      const sarif = new SarifReporter({ toolVersion: "0.1.0" });
      expect(sarif.format(back)).toBe(sarif.format(report));
    } finally {
      await drop();
    }
  });

  it("keeps nested metadata key order (AI triage) and every JSON value type exactly", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const report = sampleReport();
      report.findings[1]!.metadata = {
        ai: { verdict: "true_positive", confidence: 0.9, rationale: "user input reaches eval", demoted: false, originalSeverity: "high" },
        arr: [1, { zz: 1, a: 2 }, "s", null, true],
        nothing: null,
        text: "line\nbreak \"quoted\"",
      };
      const { scanId } = await recordScan(db, report, sampleIdentity(), sampleMeta());
      expect(new JsonReporter().format(await loadReport(db, scanId))).toBe(new JsonReporter().format(report));
    } finally {
      await drop();
    }
  });

  it("an absent optional field stays absent and an empty one stays empty", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const report = sampleReport();
      report.findings[0]!.trace = [];
      report.findings[1]!.metadata = {};
      delete report.summary.metrics;
      const { scanId } = await recordScan(db, report, sampleIdentity(), sampleMeta());
      const back = await loadReport(db, scanId);
      expect(back.findings[0]!.trace).toEqual([]);
      expect(back.findings[1]!.metadata).toEqual({});
      expect("metrics" in back.summary).toBe(false);
      expect("cwe" in back.findings[1]!).toBe(false);
      expect(new JsonReporter().format(back)).toBe(new JsonReporter().format(report));
    } finally {
      await drop();
    }
  });

  it("resolves numeric ids, latest and latest:<branch>, and rejects unknown refs", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      const main1 = await recordScan(db, sampleReport(), sampleIdentity(), sampleMeta());
      const feat = await recordScan(db, sampleReport(), { ...sampleIdentity(), branch: "feat" },
        { ...sampleMeta(), startedAt: new Date("2026-01-03T00:00:00Z"), finishedAt: new Date("2026-01-03T00:00:01Z") });
      const key = sampleIdentity().projectKey;
      expect(await resolveScanRef(db, key, String(main1.scanId))).toBe(main1.scanId);
      expect(await resolveScanRef(db, key, "latest")).toBe(feat.scanId);
      expect(await resolveScanRef(db, key, "latest:main")).toBe(main1.scanId);
      await expect(resolveScanRef(db, key, "999999")).rejects.toBeInstanceOf(ScanNotFoundError);
      await expect(resolveScanRef(db, "other/project", "latest")).rejects.toBeInstanceOf(ScanNotFoundError);
      await expect(resolveScanRef(db, key, "nonsense")).rejects.toBeInstanceOf(ScanNotFoundError);
    } finally {
      await drop();
    }
  });
});
