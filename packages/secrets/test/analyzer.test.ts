import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { SecretsAnalyzer } from "@scanx-sec/secrets";
import { loadConfig } from "@scanx-sec/core";

/** Synthetic, non-placeholder AWS key id: AKIA + 16 chars from [0-9A-Z]. */
const FAKE_AWS_KEY = "AKIAQWERTYUIOPASDFGH";

function setup(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), "scanx-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(join(abs, ".."), { recursive: true });
    writeFileSync(abs, content, "utf8");
  }
  return root;
}
const run = async (root: string, files: string[]) => {
  const warnings: string[] = [];
  const skips: { file: string; reason: string }[] = [];
  const findings = await new SecretsAnalyzer().run(
    { rootDir: root, files },
    {
      config: loadConfig(root),
      warn: (m) => warnings.push(m),
      reportSkip: (file, reason) => skips.push({ file, reason }),
    },
  );
  return { findings, warnings, skips };
};

describe("SecretsAnalyzer", () => {
  it("finds an AWS key with correct location and fingerprint", async () => {
    const root = setup({ "src/config.ts": `const k = "${FAKE_AWS_KEY}";\n` });
    const { findings } = await run(root, ["src/config.ts"]);
    expect(findings).toHaveLength(1);
    expect(findings[0].ruleId).toBe("secrets-aws-access-key");
    expect(findings[0].severity).toBe("critical");
    expect(findings[0].file).toBe("src/config.ts");
    expect(findings[0].startLine).toBe(1);
    expect(findings[0].fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(findings[0].cwe).toBe("CWE-798");
  });
  it("skips unreadable files with a warning, not a crash", async () => {
    const root = setup({});
    const { findings, skips } = await run(root, ["missing.ts"]);
    expect(findings).toHaveLength(0);
    expect(skips).toEqual([{ file: "missing.ts", reason: "unreadable" }]);
  });
  it("reports one finding per matching line occurrence", async () => {
    const root = setup({ "a.env": `A=${FAKE_AWS_KEY}\nB=AKIAQWERTYUIOPASDFG2\n` });
    const { findings } = await run(root, ["a.env"]);
    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.startLine)).toEqual([1, 2]);
  });
  it("downgrades placeholder pattern matches to info instead of dropping them", async () => {
    const root = setup({ "src/doc.ts": 'const k = "AKIAIOSFODNN7EXAMPLE";\n' });
    const { findings } = await run(root, ["src/doc.ts"]);
    expect(findings).toHaveLength(1);
    expect(findings[0].ruleId).toBe("secrets-aws-access-key");
    expect(findings[0].severity).toBe("info");
    expect(findings[0].metadata?.placeholder).toBe(true);
  });
  it("completes quickly on a 256KB single-line file (ReDoS regression)", async () => {
    const root = setup({ "big.txt": "a".repeat(0) + "0123456789abcdef".repeat(16 * 1024) });
    const started = Date.now();
    const { findings, warnings } = await run(root, ["big.txt"]);
    const durationMs = Date.now() - started;
    expect(durationMs).toBeLessThan(2000);
    expect(findings).toHaveLength(0);
    expect(warnings.some((w) => /skipped 1 overlong lines in big\.txt/.test(w))).toBe(true);
  });
  it("emits a single overlong-line warning per file, not per line", async () => {
    const long = "x1y2z3".repeat(1000); // > 4096 chars
    const root = setup({ "many.txt": `${long}\n${long}\n${long}\n` });
    const { warnings } = await run(root, ["many.txt"]);
    const overlong = warnings.filter((w) => w.includes("overlong lines"));
    expect(overlong).toHaveLength(1);
    expect(overlong[0]).toContain("skipped 3 overlong lines in many.txt");
  });
  it("reports binary files as skipped", async () => {
    const root = setup({ "bin.dat": "abc\u0000def" });
    const { findings, skips } = await run(root, ["bin.dat"]);
    expect(findings).toHaveLength(0);
    expect(skips).toEqual([{ file: "bin.dat", reason: "binary" }]);
  });
  it("preserves per-file order under bounded concurrency", async () => {
    // mapBounded returns results in INPUT order; if it ever regressed to completion
    // order, findings from a fast small file would jump ahead of a slow large one.
    const files: Record<string, string> = {};
    for (let i = 0; i < 10; i++) {
      files[`f${i}.ts`] = i % 2 === 0
        ? `const k = "${FAKE_AWS_KEY}";\n`
        : `${"// filler\n".repeat(2000)}const k = "${FAKE_AWS_KEY}";\n`;
    }
    const root = setup(files);
    const rel = Object.keys(files);
    const { findings } = await run(root, rel);
    expect(findings.map((f) => f.file)).toEqual(rel);
  });
  it("uses async fs, not the blocking sync calls (event-loop invariant)", () => {
    // The analyzer runs inside an async orchestrator alongside other analyzers;
    // readFileSync/statSync would stall every one of them on each file.
    const src = readFileSync(fileURLToPath(new URL("../src/analyzer.ts", import.meta.url)), "utf8");
    expect(src).not.toMatch(/\breadFileSync\b/);
    expect(src).not.toMatch(/\bstatSync\b/);
  });
});
