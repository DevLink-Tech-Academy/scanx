import { describe, it, expect } from "vitest";
import { computeFingerprint, normalizeContext } from "@scanx-sec/core";

describe("fingerprint", () => {
  it("normalizes whitespace so formatting changes do not alter identity", () => {
    expect(normalizeContext("const  x =\n  exec( cmd )")).toBe("constx=exec(cmd)");
  });
  it("is stable for identical input", () => {
    const a = computeFingerprint({ ruleId: "r1", file: "src/a.ts", context: "exec(cmd)" });
    const b = computeFingerprint({ ruleId: "r1", file: "src/a.ts", context: "exec( cmd )" });
    expect(a).toBe(b);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
  });
  it("differs when rule, file, or context differ", () => {
    const base = computeFingerprint({ ruleId: "r1", file: "src/a.ts", context: "exec(cmd)" });
    expect(computeFingerprint({ ruleId: "r2", file: "src/a.ts", context: "exec(cmd)" })).not.toBe(base);
    expect(computeFingerprint({ ruleId: "r1", file: "src/b.ts", context: "exec(cmd)" })).not.toBe(base);
    expect(computeFingerprint({ ruleId: "r1", file: "src/a.ts", context: "eval(cmd)" })).not.toBe(base);
  });
  it("normalizes backslash paths so Windows and CI agree", () => {
    const win = computeFingerprint({ ruleId: "r1", file: "src\\a.ts", context: "x" });
    const posix = computeFingerprint({ ruleId: "r1", file: "src/a.ts", context: "x" });
    expect(win).toBe(posix);
  });
});
