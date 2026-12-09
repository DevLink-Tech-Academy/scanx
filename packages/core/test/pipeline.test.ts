import { describe, it, expect } from "vitest";
import { processFindings, shouldFail, loadConfig, type Finding } from "@scanx-sec/core";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function finding(over: Partial<Finding>): Finding {
  return {
    ruleId: "r1", analyzer: "secrets", severity: "high", message: "m",
    file: "a.ts", startLine: 1, endLine: 1, fingerprint: "fp1", ...over,
  };
}
const cfg = () => loadConfig(mkdtempSync(join(tmpdir(), "scanx-")));

describe("processFindings", () => {
  it("dedupes identical fingerprint+line", () => {
    const r = processFindings([finding({}), finding({})], { config: cfg(), baseline: new Set() });
    expect(r.findings).toHaveLength(1);
    expect(r.deduped).toBe(1);
  });
  it("filters baselined fingerprints", () => {
    const r = processFindings([finding({})], { config: cfg(), baseline: new Set(["fp1"]) });
    expect(r.findings).toHaveLength(0);
    expect(r.baselined).toBe(1);
  });
  it("applies rule overrides: disable and severity change", () => {
    const c = cfg();
    c.rules = { r1: { enabled: false }, r2: { severity: "low" } };
    const r = processFindings(
      [finding({}), finding({ ruleId: "r2", fingerprint: "fp2" })],
      { config: c, baseline: new Set() },
    );
    expect(r.findings).toHaveLength(1);
    expect(r.disabledByConfig).toBe(1);
    expect(r.findings[0].severity).toBe("low");
  });
  it("sorts by severity, then file, then line", () => {
    const r = processFindings(
      [
        finding({ severity: "low", fingerprint: "a", startLine: 9 }),
        finding({ severity: "critical", fingerprint: "b", file: "b.ts" }),
        finding({ severity: "critical", fingerprint: "c", file: "a.ts", startLine: 5 }),
      ],
      { config: cfg(), baseline: new Set() },
    );
    expect(r.findings.map((f) => f.fingerprint)).toEqual(["c", "b", "a"]);
  });
});

describe("shouldFail", () => {
  it("fails only when a finding meets the threshold", () => {
    expect(shouldFail([finding({ severity: "medium" })], "high")).toBe(false);
    expect(shouldFail([finding({ severity: "high" })], "high")).toBe(true);
    expect(shouldFail([], "low")).toBe(false);
  });
});
