import { describe, it, expect } from "vitest";
import { applySuppressions, type Finding } from "@scanx-sec/core";

function finding(over: Partial<Finding>): Finding {
  return {
    ruleId: "secrets-jwt", analyzer: "secrets", severity: "high", message: "m",
    file: "a.ts", startLine: 2, endLine: 2, fingerprint: "fp", ...over,
  };
}

describe("applySuppressions", () => {
  it("suppresses on same-line marker with reason", () => {
    const src = 'const x = 1;\nconst t = "eyJ..."; // scanx-ignore: secrets-jwt test fixture value\n';
    const r = applySuppressions([finding({})], () => src);
    expect(r.findings).toHaveLength(0);
    expect(r.suppressed).toBe(1);
  });
  it("suppresses on line-above marker and supports 'all'", () => {
    const src = "# scanx-ignore: all known sample\napi_key = 'AKIA...'\n";
    const r = applySuppressions([finding({ file: "b.py", startLine: 2 })], () => src);
    expect(r.suppressed).toBe(1);
  });
  it("does NOT suppress without a reason, and reports it", () => {
    const src = 'const t = "eyJ..."; // scanx-ignore: secrets-jwt\n';
    const r = applySuppressions([finding({ startLine: 1 })], () => src);
    expect(r.findings).toHaveLength(1);
    expect(r.ignoredWithoutReason).toEqual(["a.ts:1"]);
  });
  it("reports marker line for line-above no-reason marker", () => {
    const src = "# scanx-ignore: secrets-jwt\nconst t = 1;\n";
    const r = applySuppressions([finding({ startLine: 2 })], () => src);
    expect(r.findings).toHaveLength(1);
    expect(r.ignoredWithoutReason).toEqual(["a.ts:1"]);
  });
  it("does not suppress a different rule id", () => {
    const src = 'x; // scanx-ignore: other-rule because reasons\n';
    const r = applySuppressions([finding({ startLine: 1 })], () => src);
    expect(r.findings).toHaveLength(1);
  });
  it("suppresses namespaced rule ids", () => {
    const src = "render(userInput); // scanx-ignore: js.express.xss reviewed\n";
    const r = applySuppressions(
      [finding({ ruleId: "js.express.xss", startLine: 1 })],
      () => src,
    );
    expect(r.findings).toHaveLength(0);
    expect(r.suppressed).toBe(1);
  });
  it("suppresses rule ids containing slashes and colons", () => {
    const src = "x; // scanx-ignore: sca/npm:CVE-2024-1234 accepted risk\n";
    const r = applySuppressions(
      [finding({ ruleId: "sca/npm:CVE-2024-1234", startLine: 1 })],
      () => src,
    );
    expect(r.suppressed).toBe(1);
  });
  it("still refuses to suppress a different namespaced rule", () => {
    const src = "x; // scanx-ignore: js.express.csrf reviewed\n";
    const r = applySuppressions([finding({ ruleId: "js.express.xss", startLine: 1 })], () => src);
    expect(r.findings).toHaveLength(1);
  });
  it("leaves findings intact when source unavailable", () => {
    const r = applySuppressions([finding({})], () => null);
    expect(r.findings).toHaveLength(1);
  });
});
