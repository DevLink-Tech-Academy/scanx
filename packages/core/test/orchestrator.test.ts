import { describe, it, expect } from "vitest";
import { runAnalyzers, loadConfig, skipNoticeReason, type Analyzer, type Finding } from "@scanx-sec/core";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const f: Finding = {
  ruleId: "r", analyzer: "secrets", severity: "high", message: "m",
  file: "a.ts", startLine: 1, endLine: 1, fingerprint: "fp",
};
const ok: Analyzer = { name: "secrets", run: async () => [f] };
const boom: Analyzer = { name: "iac", run: async () => { throw new Error("kaput"); } };
const warns: Analyzer = {
  name: "sca",
  run: async (_t, ctx) => { ctx.warn("skipped x"); return []; },
};
const skipper: Analyzer = {
  name: "sast",
  run: async (_t, ctx) => {
    ctx.reportSkip("big.js", "too-large");
    ctx.reportSkip("big.js", "too-large"); // duplicate: must not double count
    ctx.reportSkip("blob.dat", "binary");
    ctx.reportSkip("docs/x.md", "ignored-path");
    ctx.reportSkip("gone.ts", "unreadable");
    return [];
  },
};

describe("runAnalyzers", () => {
  it("collects findings, isolates crashes, gathers warnings", async () => {
    const cfg = loadConfig(mkdtempSync(join(tmpdir(), "scanx-")));
    const target = { rootDir: ".", files: ["a.ts"] };
    const r = await runAnalyzers([ok, boom, warns], target, cfg);
    expect(r.findings).toEqual([f]);
    expect(r.summary.analyzerStatus).toEqual({ secrets: "ok", iac: "degraded", sca: "ok" });
    expect(r.summary.warnings.some((w) => w.includes("kaput"))).toBe(true);
    expect(r.summary.warnings).toContain("[sca] skipped x");
    expect(r.summary.filesScanned).toBe(1);
    expect(r.summary.filesSkipped).toBe(0);
    expect(r.summary.filesErrored).toBe(0);
    expect(r.summary.durationMs).toBeGreaterThanOrEqual(0);
  });
  it("an analyzer that reports itself degraded keeps its findings and is marked degraded", async () => {
    const cfg = loadConfig(mkdtempSync(join(tmpdir(), "scanx-")));
    const partial: Analyzer = { name: "sast", run: async (_t, ctx) => { ctx.degrade?.("java grammar failed to load"); return [f]; } };
    const r = await runAnalyzers([partial, ok], { rootDir: ".", files: ["a.ts"] }, cfg);
    expect(r.findings).toEqual([f, f]);
    expect(r.summary.analyzerStatus).toEqual({ sast: "degraded", secrets: "ok" });
    expect(r.summary.warnings).toContain("[sast] java grammar failed to load");
  });
  it("skipNoticeReason recognises its own per-file skip warnings, and nothing else", async () => {
    const cfg = loadConfig(mkdtempSync(join(tmpdir(), "scanx-")));
    const r = await runAnalyzers([skipper], { rootDir: ".", files: ["a.ts"] }, cfg);
    expect(r.summary.warnings.map(skipNoticeReason).sort()).toEqual(["binary", "too-large", "unreadable"]);
    expect(skipNoticeReason("[sast] java grammar failed to load (x) — 1 file(s) not analyzed")).toBeNull();
    expect(skipNoticeReason("skipped binary file x")).toBeNull(); // not an analyzer's
  });
  it("counts a binary skip of a well-known binary type without warning about it", async () => {
    const cfg = loadConfig(mkdtempSync(join(tmpdir(), "scanx-")));
    const bin: Analyzer = { name: "secrets", run: async (_t, ctx) => {
      for (const file of ["logo.PNG", "target/App.class", "lib/x.jar", "odd.dat"]) ctx.reportSkip(file, "binary");
      return [];
    } };
    const r = await runAnalyzers([bin], { rootDir: ".", files: [] }, cfg);
    expect(r.summary.filesSkipped).toBe(4);
    expect(r.summary.warnings).toEqual(["[secrets] skipped binary file odd.dat"]);
  });
  it("aggregates skip reports into skipped/errored counters, deduped per file", async () => {
    const cfg = loadConfig(mkdtempSync(join(tmpdir(), "scanx-")));
    const r = await runAnalyzers([skipper], { rootDir: ".", files: ["a.ts"] }, cfg);
    expect(r.summary.filesSkipped).toBe(3); // big.js, blob.dat, docs/x.md
    expect(r.summary.filesErrored).toBe(1); // gone.ts
    expect(r.summary.warnings).toContain("[sast] skipped large file big.js");
    expect(r.summary.warnings).toContain("[sast] could not read gone.ts");
    expect(r.summary.warnings).toContain("[sast] skipped binary file blob.dat");
    expect(r.summary.warnings.some((w) => w.includes("docs/x.md"))).toBe(false);
  });
});
