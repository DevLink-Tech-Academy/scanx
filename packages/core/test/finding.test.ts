import { describe, it, expect } from "vitest";
import { severityAtLeast, isSeverity, SEVERITY_ORDER, type Finding } from "@scanx-sec/core";

describe("severity", () => {
  it("orders severities from critical to info", () => {
    expect(SEVERITY_ORDER).toEqual(["critical", "high", "medium", "low", "info"]);
  });
  it("severityAtLeast compares against a threshold", () => {
    expect(severityAtLeast("critical", "high")).toBe(true);
    expect(severityAtLeast("high", "high")).toBe(true);
    expect(severityAtLeast("medium", "high")).toBe(false);
    expect(severityAtLeast("info", "low")).toBe(false);
  });
  it("severityAtLeast fails closed on an unknown threshold", () => {
    expect(() => severityAtLeast("critical", "hgih" as never)).toThrow(TypeError);
    expect(() => severityAtLeast("critical", "HIGH" as never)).toThrow(/severity/i);
  });
  it("isSeverity accepts only the five lowercase severities", () => {
    expect(isSeverity("critical")).toBe(true);
    expect(isSeverity("info")).toBe(true);
    expect(isSeverity("HIGH")).toBe(false);
    expect(isSeverity("hgih")).toBe(false);
    expect(isSeverity(undefined)).toBe(false);
    expect(isSeverity(3)).toBe(false);
  });
  it("Finding type accepts a complete finding", () => {
    const f: Finding = {
      ruleId: "secrets-aws-access-key", analyzer: "secrets", severity: "critical",
      cwe: "CWE-798", message: "AWS access key detected",
      file: "src/config.ts", startLine: 3, endLine: 3,
      fingerprint: "abc123", metadata: {},
    };
    expect(f.ruleId).toBe("secrets-aws-access-key");
  });
});
