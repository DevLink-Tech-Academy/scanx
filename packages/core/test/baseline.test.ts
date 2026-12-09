import { describe, it, expect } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadBaseline, writeBaseline, type Finding } from "@scanx-sec/core";

describe("baseline", () => {
  it("round-trips fingerprints and returns empty set when absent", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    const path = join(dir, ".scanx-baseline.json");
    expect(loadBaseline(path).size).toBe(0);
    const f: Finding = {
      ruleId: "r", analyzer: "secrets", severity: "high", message: "m",
      file: "a.ts", startLine: 1, endLine: 1, fingerprint: "fpX",
    };
    writeBaseline(path, [f, f]);
    const set = loadBaseline(path);
    expect(set.has("fpX")).toBe(true);
    expect(set.size).toBe(1);
  });
});
