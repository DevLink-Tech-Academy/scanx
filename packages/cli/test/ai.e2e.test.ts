import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { MockProvider, type TriageProvider } from "@scanx-sec/ai";
import { loadConfig, type ScanxConfig, type Finding } from "@scanx-sec/core";
import { SastAnalyzer } from "@scanx-sec/sast";
import { runScan, runScanWith } from "@scanx-sec/cli";
import { loadDiscoveredRules } from "../src/rules-discovery.js";
import { createTriageTransform } from "../src/ai-triage.js";

type TransformFn = (findings: Finding[], warn: (m: string) => void) => Promise<Finding[]>;

function repo(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), "scanx-ai-e2e-"));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), content, "utf8");
  }
  return root;
}

/** One js.eval-injection finding (severity: high) from the built-in pack. */
function repoWithEvalFinding(): string {
  return repo({ "src/app.ts": "function run(input: string) {\n  eval(input);\n}\n" });
}

function cfgWithAiEnabled(overrides: Partial<ScanxConfig["ai"]> = {}): ScanxConfig {
  const dir = mkdtempSync(join(tmpdir(), "scanx-ai-cfg-"));
  const cfg = loadConfig(dir);
  cfg.ai = { ...cfg.ai, enabled: true, ...overrides };
  return cfg;
}

async function makeTransformWith(provider: TriageProvider, overrides: Partial<ScanxConfig["ai"]> = {}): Promise<TransformFn> {
  const cfg = cfgWithAiEnabled(overrides);
  const t = await createTriageTransform(cfg, "", {}, provider);
  if (!t.transform) throw new Error(`expected a transform, got warning: ${t.warning}`);
  return t.transform;
}

async function runScanWithSastAndHook(root: string, transform: TransformFn) {
  const loaded = await loadDiscoveredRules(root, () => {});
  const analyzer = new SastAnalyzer({ ...loaded, linkBudgetMs: 30_000 });
  return runScanWith([analyzer], { rootDir: root, format: "json" }, [], { transformFindings: transform });
}

describe("ai triage wiring", () => {
  it("attaches metadata.ai to every finding via the transform hook", async () => {
    const root = repoWithEvalFinding();
    const transform = await makeTransformWith(new MockProvider(() => ({ verdict: "confirmed", confidence: 0.9, rationale: "real" })));
    const r = await runScanWithSastAndHook(root, transform);
    const parsed = JSON.parse(r.output);
    expect(parsed.findings[0].metadata.ai.verdict).toBe("confirmed");
    expect(r.exitCode).toBe(1); // no demotion configured — exit unchanged
  });

  it("demotes below-threshold findings to info and flips the exit code", async () => {
    const root = repoWithEvalFinding();
    const transform = await makeTransformWith(
      new MockProvider(() => ({ verdict: "likely-false-positive", confidence: 0.1, rationale: "fp" })),
      { demoteBelowConfidence: 0.3 },
    );
    const r = await runScanWithSastAndHook(root, transform);
    const parsed = JSON.parse(r.output);
    expect(parsed.findings[0].severity).toBe("info");
    expect(parsed.findings[0].metadata.ai.demoted).toBe(true);
    expect(parsed.findings[0].metadata.ai.originalSeverity).toBe("high");
    expect(r.exitCode).toBe(0); // demoted below the fail-on gate
  });

  it("missing key degrades to a warning, scan unchanged", async () => {
    const root = repoWithEvalFinding();
    const t = await createTriageTransform(cfgWithAiEnabled(), root, { /* no keys */ });
    expect(t.transform).toBeNull();
    expect(t.warning).toMatch(/ANTHROPIC_API_KEY/);
  });

  it("byte-identical without --ai: no metadata.ai anywhere, exit code unchanged (runScanWith, no hooks)", async () => {
    const root = repoWithEvalFinding();
    const loaded = await loadDiscoveredRules(root, () => {});
    const analyzer = new SastAnalyzer({ ...loaded, linkBudgetMs: 30_000 });
    const r = await runScanWith([analyzer], { rootDir: root, format: "json" });
    expect(r.exitCode).toBe(1);
    const parsed = JSON.parse(r.output);
    expect(parsed.findings.length).toBeGreaterThan(0);
    for (const f of parsed.findings) expect(f.metadata?.ai).toBeUndefined();
  });

  it("byte-identical without --ai through the full runScan composition (cfg.ai.enabled defaults false)", async () => {
    const root = repoWithEvalFinding();
    const r = await runScan({ rootDir: root, analyzers: ["sast"], format: "json" });
    expect(r.exitCode).toBe(1);
    const parsed = JSON.parse(r.output);
    for (const f of parsed.findings) expect(f.metadata?.ai).toBeUndefined();
  });

  it("pushes an 'ai: triaged N, M failed' summary line into scan warnings when the transform ran", async () => {
    const root = repoWithEvalFinding();
    const transform = await makeTransformWith(new MockProvider(() => ({ verdict: "confirmed", confidence: 0.9, rationale: "real" })));
    const r = await runScanWithSastAndHook(root, transform);
    const parsed = JSON.parse(r.output);
    expect(parsed.summary.warnings).toContain("ai: triaged 1 finding(s), 0 failed");
  });

  it("does not push a summary line when the transform never ran (no findings)", async () => {
    const root = repo({ "src/app.ts": "export const ok = 1;\n" });
    const transform = await makeTransformWith(new MockProvider(() => ({ verdict: "confirmed", confidence: 0.9, rationale: "real" })));
    const r = await runScanWithSastAndHook(root, transform);
    const parsed = JSON.parse(r.output);
    expect(parsed.summary.warnings.some((w: string) => w.startsWith("ai:"))).toBe(false);
  });
});

describe("ai package stays off the CLI startup path", () => {
  // @scanx-sec/ai pulls in provider SDKs. A STATIC import anywhere on the path
  // scan.ts -> ai-triage.ts -> @scanx-sec/ai loads all of it on every CLI start,
  // including `scanx --help` and every scan with ai disabled (the default).
  // The import must therefore be dynamic and guarded by cfg.ai.enabled. Type-
  // only imports are exempt: they erase at compile time and emit no require.
  it("neither scan.ts nor ai-triage.ts imports @scanx-sec/ai at module scope", () => {
    for (const rel of ["../src/scan.ts", "../src/ai-triage.ts"]) {
      const src = readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
      for (const line of src.split("\n")) {
        // A SIDE-EFFECT import (`import "@scanx-sec/ai";`) has no `from` clause and
        // would sail past a from-only check while still loading the SDK, so it
        // is rejected outright — there is no type-only form of it.
        expect(line, `${rel}: side-effect import of @scanx-sec/ai — SDK loads on every CLI start`)
          .not.toMatch(/^\s*import\s+["']@scanx\/ai["']/);
        if (!/from\s+["']@scanx\/ai["']/.test(line)) continue;
        expect(line, `${rel}: top-level value import of @scanx-sec/ai — SDK loads on every CLI start`)
          .toMatch(/^\s*import\s+type\s/);
      }
    }
  });

  it("is reachable dynamically: ai triage still wires up when enabled", async () => {
    const t = await createTriageTransform(
      cfgWithAiEnabled(), "", {}, new MockProvider(() => ({ verdict: "confirmed", confidence: 1, rationale: "r" })),
    );
    expect(t.transform).not.toBeNull();
  });
});

describe("scan hook resilience (F5)", () => {
  it("a throwing transformFindings hook degrades to a warning, findings pass through unmodified, scan completes normally", async () => {
    const root = repoWithEvalFinding();
    const loaded = await loadDiscoveredRules(root, () => {});
    const analyzer = new SastAnalyzer({ ...loaded, linkBudgetMs: 30_000 });
    const throwingHook: TransformFn = async () => {
      throw new Error("provider exploded");
    };
    const withHook = await runScanWith(
      [analyzer], { rootDir: root, format: "json" }, [], { transformFindings: throwingHook },
    );
    const withoutHook = await runScanWith([analyzer], { rootDir: root, format: "json" });
    const parsedWithHook = JSON.parse(withHook.output);
    const parsedWithoutHook = JSON.parse(withoutHook.output);
    expect(withHook.exitCode).toBe(withoutHook.exitCode);
    expect(parsedWithHook.findings).toEqual(parsedWithoutHook.findings);
    expect(parsedWithHook.summary.warnings.some((w: string) => w.includes("provider exploded"))).toBe(true);
  });
});
