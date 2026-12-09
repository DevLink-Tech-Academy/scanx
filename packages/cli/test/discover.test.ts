import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { discoverFiles } from "@scanx-sec/cli";
import { DEFAULT_EXCLUDES } from "@scanx-sec/core";

describe("discoverFiles", () => {
  it("finds files recursively, excludes defaults, forward-slashes paths", async () => {
    const root = mkdtempSync(join(tmpdir(), "scanx-"));
    mkdirSync(join(root, "src"), { recursive: true });
    mkdirSync(join(root, "node_modules/x"), { recursive: true });
    writeFileSync(join(root, "src", "a.ts"), "x");
    writeFileSync(join(root, "node_modules/x/b.ts"), "x");
    writeFileSync(join(root, ".env"), "x");
    const files = await discoverFiles(root, DEFAULT_EXCLUDES);
    expect(files).toContain("src/a.ts");
    expect(files).toContain(".env");
    expect(files.some((f) => f.includes("node_modules"))).toBe(false);
    expect(files.every((f) => !f.includes("\\"))).toBe(true);
  });
  it("default excludes keep lockfiles for secrets and dependency scanning (Plan 10 final review I5)", async () => {
    const root = mkdtempSync(join(tmpdir(), "scanx-"));
    for (const f of ["package-lock.json", "web/package-lock.json", "data.min.json", "appsettings.json", "k8s/pod.yaml"]) {
      mkdirSync(join(root, f, ".."), { recursive: true });
      writeFileSync(join(root, f), "{}");
    }
    const files = await discoverFiles(root, DEFAULT_EXCLUDES);
    expect(files.sort()).toEqual(["appsettings.json", "data.min.json", "k8s/pod.yaml", "package-lock.json", "web/package-lock.json"]);
  });
});
