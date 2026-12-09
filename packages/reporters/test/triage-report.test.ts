import { describe, expect, it } from "vitest";
import type { Finding } from "@scanx-sec/core";
import { ConsoleReporter, JsonReporter, pdfDocumentModel, type ScanReport } from "@scanx-sec/reporters";

const finding: Finding = {
  ruleId: "secrets-aws-access-key", analyzer: "secrets", severity: "high", message: "AWS key",
  file: "a.ts", startLine: 1, endLine: 1, fingerprint: "a".repeat(64),
};

function report(extra: { triaged?: number; triage?: { falsePositive: number; acceptedRisk: number }; repoExcludes?: string[] } = {}): ScanReport {
  return {
    findings: [finding],
    summary: {
      filesScanned: 1, filesSkipped: 0, filesErrored: 0, durationMs: 5, warnings: [], analyzerStatus: { secrets: "ok" },
      ...(extra.repoExcludes ? { repoExcludes: extra.repoExcludes } : {}),
      ...(extra.triage ? { triage: extra.triage } : {}),
    },
    stats: { suppressed: 0, baselined: 0, deduped: 0, disabledByConfig: 0, ...(extra.triaged !== undefined ? { triaged: extra.triaged } : {}) },
    failed: true, failOn: "high", degraded: false, exitCode: 1,
  };
}
const meta = { scannedAt: new Date("2026-09-30T00:00:00Z"), scanxVersion: "0.1.0" };

describe("JSON stats.triaged (v1, additive)", () => {
  it("stats has exactly the v1 keys plus triaged, 0 when the report has none", () => {
    const stats = JSON.parse(new JsonReporter().format(report())).stats;
    expect(Object.keys(stats)).toEqual(["suppressed", "baselined", "deduped", "disabledByConfig", "triaged"]);
    expect(stats.triaged).toBe(0);
  });

  it("carries the triaged count and the summary breakdown / repo excludes", () => {
    const j = JSON.parse(new JsonReporter().format(report({ triaged: 3, triage: { falsePositive: 2, acceptedRisk: 1 }, repoExcludes: ["legacy/**"] })));
    expect(j.stats.triaged).toBe(3);
    expect(j.summary.triage).toEqual({ falsePositive: 2, acceptedRisk: 1 });
    expect(j.summary.repoExcludes).toEqual(["legacy/**"]);
  });
});

describe("console triage line", () => {
  it("shows Triaged: N (false positive F, accepted risk A) when something was triaged", () => {
    const out = new ConsoleReporter().format(report({ triaged: 3, triage: { falsePositive: 2, acceptedRisk: 1 } }));
    expect(out).toContain("Triaged: 3 (false positive 2, accepted risk 1)");
  });

  it("prints no triage line when nothing was triaged", () => {
    expect(new ConsoleReporter().format(report())).not.toContain("Triaged");
    expect(new ConsoleReporter().format(report({ triaged: 0 }))).not.toContain("Triaged");
  });
});

describe("PDF Scan Settings", () => {
  const section = (m: ReturnType<typeof pdfDocumentModel>, h: string) => m.settings.find((s) => s.heading === h);

  it("Result State lists the triaged count with its breakdown", () => {
    const m = pdfDocumentModel(report({ triaged: 3, triage: { falsePositive: 2, acceptedRisk: 1 } }), meta);
    expect(section(m, "Result State")!.rows).toContainEqual(["Triaged", "3 (false positive 2, accepted risk 1)"]);
  });

  it("Result State shows Triaged 0 when nothing was triaged", () => {
    expect(section(pdfDocumentModel(report(), meta), "Result State")!.rows).toContainEqual(["Triaged", "0"]);
  });

  it("lists the excludes the repository added under a central config", () => {
    const m = pdfDocumentModel(report({ repoExcludes: ["legacy/**", "gen/**"] }), meta);
    expect(section(m, "Repository Excludes")!.rows).toEqual([["Added by repo", "legacy/**, gen/**"]]);
    expect(section(pdfDocumentModel(report({ repoExcludes: [] }), meta), "Repository Excludes")!.rows).toEqual([["Added by repo", "None"]]);
  });

  it("has no Repository Excludes section without a central config", () => {
    expect(section(pdfDocumentModel(report(), meta), "Repository Excludes")).toBeUndefined();
  });
});
