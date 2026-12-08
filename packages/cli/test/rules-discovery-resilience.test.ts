import { describe, it, expect, vi } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Isolated in its own file: vi.mock("fast-glob") is scoped to this test file's
// module registry and must not leak into rules.test.ts / e2e.test.ts, which
// need the real fast-glob for their own (happy-path) discovery assertions.
vi.mock("fast-glob", async (importOriginal) => {
  const actual = await importOriginal<typeof import("fast-glob")>();
  return { ...actual, default: vi.fn(actual.default) };
});

import fg from "fast-glob";
import { discoverRuleFiles } from "../src/rules-discovery.js";
import { runScan, createBaseline } from "../src/scan.js";

const mockedFg = fg as unknown as ReturnType<typeof vi.fn>;

function repo(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), "scanx-discovery-resilience-"));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), content, "utf8");
  }
  return root;
}

describe("I3: rule discovery never escalates to a fatal scan error", () => {
  it("discoverRuleFiles degrades to a warning instead of throwing when the built-in glob fails", async () => {
    mockedFg.mockImplementationOnce(() => { throw new Error("EMFILE: too many open files"); });
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const warnings: string[] = [];
    const files = await discoverRuleFiles(root, (m) => warnings.push(m));
    expect(files).toEqual([]);
    expect(warnings.some((w) => w.includes("built-in rule pack unavailable"))).toBe(true);
  });

  it("runScan exits 0 with a warning, not 2, when rule discovery fails (sast requested)", async () => {
    mockedFg.mockImplementationOnce(() => { throw new Error("EMFILE: too many open files"); });
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const r = await runScan({ rootDir: root, analyzers: ["secrets", "sast"], format: "json" });
    expect(r.exitCode).toBe(0);
    const parsed = JSON.parse(r.output);
    expect(
      (parsed.summary.warnings as string[]).some((w) => w.includes("built-in rule pack unavailable")),
    ).toBe(true);
  });

  it("createBaseline surfaces a discovery failure as a warning instead of throwing (sast requested)", async () => {
    mockedFg.mockImplementationOnce(() => { throw new Error("EMFILE: too many open files"); });
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const r = await createBaseline(root);
    expect(r.warnings.some((w) => w.includes("built-in rule pack unavailable"))).toBe(true);
  });

  // discoverFiles (cli/src/discover.ts) also calls fast-glob, with the target-file
  // pattern "**/*" — that one always runs, secrets-only or not. Rule discovery is
  // distinguished by its own "**/*.{yaml,yml}" pattern (rules-discovery.ts's
  // YAML_GLOB), so the assertion below filters on that rather than call count.
  const ruleGlobCalls = () => mockedFg.mock.calls.filter(([pattern]) => String(pattern).includes("yaml"));

  it("a secrets-only scan performs no rule discovery at all — the yaml glob is never invoked", async () => {
    mockedFg.mockClear();
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const r = await runScan({ rootDir: root, analyzers: ["secrets"] });
    expect(r.exitCode).toBe(0);
    expect(ruleGlobCalls()).toEqual([]);
  });

  it("a secrets-only createBaseline performs no rule discovery at all — the yaml glob is never invoked", async () => {
    mockedFg.mockClear();
    const root = repo({
      "scanx.yaml": "analyzers: [secrets]\n",
      "src/ok.ts": "export const x = 1;\n",
    });
    const r = await createBaseline(root);
    expect(ruleGlobCalls()).toEqual([]);
    expect(r.warnings).toEqual([]);
  });
});
