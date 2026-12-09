import { describe, it, expect } from "vitest";
import { isIgnorablePath, isPlaceholderValue } from "@scanx-sec/secrets";

describe("isIgnorablePath", () => {
  it("ignores docs, examples, lockfiles (test code is scanned at secrets.testSeverity — FP tuning S4)", () => {
    for (const p of [".env.example", "config.sample.yaml", "package-lock.json", "docs/setup.md"])
      expect(isIgnorablePath(p), p).toBe(true);
  });
  it("keeps production source paths", () => {
    for (const p of ["src/config.ts", ".env", "deploy/prod.yaml", "testimonials.ts"])
      expect(isIgnorablePath(p), p).toBe(false);
  });
});

describe("isPlaceholderValue", () => {
  it("recognizes placeholders", () => {
    for (const v of ["your-api-key-here", "CHANGEME_CHANGEME_1234", "xxxxxxxxxxxxxxxxxxxx", "example-token-value-123"])
      expect(isPlaceholderValue(v), v).toBe(true);
  });
  it("keeps realistic secrets", () => {
    expect(isPlaceholderValue("f9Xk2LqP8vRn4TzW7mBc0dYh")).toBe(false);
  });
});
