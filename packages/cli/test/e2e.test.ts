import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import type { Analyzer } from "@scanx-sec/core";
import { SecretsAnalyzer } from "@scanx-sec/secrets";
import { runScan, runScanWith, createBaseline, AVAILABLE_ANALYZERS } from "@scanx-sec/cli";

const require = createRequire(import.meta.url);
// packages/cli/test/e2e.test.ts -> repo root is three levels up.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

function repo(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), "scanx-e2e-"));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), content, "utf8");
  }
  return root;
}

describe("scan target validation (Plan 13)", () => {
  it("a path that does not exist is a scanner error (exit 2), not a clean scan of zero files", async () => {
    const missing = join(tmpdir(), "scanx-no-such-dir-" + Date.now());
    const r = await runScan({ rootDir: missing, analyzers: ["secrets"], format: "json" });
    expect(r.exitCode).toBe(2);
    expect(r.output).toMatch(/does not exist/);
  });
  it("baseline create on a missing path is the same usage error, not a raw ENOENT (Plan 13 minor)", async () => {
    const missing = join(tmpdir(), "scanx-no-such-dir-" + Date.now());
    await expect(createBaseline(missing)).rejects.toThrow(/scan path .* does not exist/);
  });
  it("a file (not a directory) is a scanner error", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-file-target-"));
    const file = join(dir, "a.ts");
    writeFileSync(file, "x");
    const r = await runScan({ rootDir: file, analyzers: ["secrets"] });
    expect(r.exitCode).toBe(2);
    expect(r.output).toMatch(/not a directory/);
    // A usage error, not a crash: no stack trace in console output.
    expect(r.output).not.toMatch(/\n\s+at /);
  });
});

describe("runScan e2e", () => {
  it("exit 1 when a critical secret meets the default high threshold", async () => {
    const root = repo({ "src/config.ts": 'const k = "AKIAQWERTYUIOPASDFGH";\n' });
    const r = await runScan({ rootDir: root, analyzers: ["secrets"] });
    expect(r.exitCode).toBe(1);
    expect(r.output).toContain("secrets-aws-access-key");
  });
  it("exit 0 on a clean repo", async () => {
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const r = await runScan({ rootDir: root, analyzers: ["secrets"] });
    expect(r.exitCode).toBe(0);
  });
  it("baseline create then scan passes on brownfield repo", async () => {
    const root = repo({ "src/config.ts": 'const k = "AKIAQWERTYUIOPASDFGH";\n' });
    const b = await createBaseline(root);
    expect(b.count).toBe(1);
    expect(existsSync(b.path)).toBe(true);
    const r = await runScan({ rootDir: root, analyzers: ["secrets"] });
    expect(r.exitCode).toBe(0);
  });
  it("inline suppression with reason passes; json format parses", async () => {
    const root = repo({
      "src/a.ts": 'const k = "AKIAQWERTYUIOPASDFGH"; // scanx-ignore: secrets-aws-access-key demo fixture\n',
    });
    const r = await runScan({ rootDir: root, analyzers: ["secrets"], format: "json" });
    expect(r.exitCode).toBe(0);
    const parsed = JSON.parse(r.output);
    expect(parsed.stats.suppressed).toBe(1);
  });
  it("exit 2 on an invalid --fail-on severity instead of silently passing", async () => {
    const root = repo({ "src/config.ts": 'const k = "AKIAQWERTYUIOPASDFGH";\n' });
    const r = await runScan({ rootDir: root, analyzers: ["secrets"], failOn: "hgih" as never });
    expect(r.exitCode).toBe(2);
    expect(r.output).toContain("hgih");
    expect(r.output).toMatch(/fail-on|failOn/);
  });
  it("exit 2 on a fatal scanner error (malformed scanx.yaml)", async () => {
    const root = repo({
      "scanx.yaml": "failOn: [unclosed\n",
      "src/ok.ts": "export const x = 1;\n",
    });
    const r = await runScan({ rootDir: root, analyzers: ["secrets"] });
    expect(r.exitCode).toBe(2);
    expect(r.output).toContain("scanner error");
  });
  it("emits JSON, not prose, when a fatal error hits --format json", async () => {
    const root = repo({
      "scanx.yaml": "failOn: [unclosed\n",
      "src/ok.ts": "export const x = 1;\n",
    });
    const r = await runScan({ rootDir: root, analyzers: ["secrets"], format: "json" });
    expect(r.exitCode).toBe(2);
    const parsed = JSON.parse(r.output);
    expect(parsed.version).toBe("1");
    expect(parsed.error.message).toContain("scanner error");
  });
  it("exit 2 when no requested analyzer exists in this build", async () => {
    const root = repo({ "src/config.ts": 'const k = "AKIAQWERTYUIOPASDFGH";\n' });
    const r = await runScan({ rootDir: root, analyzers: ["secrts" as never] });
    expect(r.exitCode).toBe(2);
    expect(r.output).toContain("scanner error: no available analyzers among: secrts");
  });
  it("warns but still scans when only some requested analyzers exist", async () => {
    // `iac` is a valid analyzer name with no analyzer of its own (config rules run inside sast).
    const root = repo({ "src/config.ts": 'const k = "AKIAQWERTYUIOPASDFGH";\n' });
    const r = await runScan({ rootDir: root, analyzers: ["secrets", "iac"], format: "json" });
    expect(r.exitCode).toBe(1);
    const parsed = JSON.parse(r.output);
    expect(parsed.summary.warnings).toContain("analyzer 'iac' is not available in this build");
    expect(parsed.findings).toHaveLength(1);
  });
  it("no longer calls sast unavailable — the config default is now honest", async () => {
    const root = repo({ "src/config.ts": 'const k = "AKIAQWERTYUIOPASDFGH";\n' });
    const r = await runScan({ rootDir: root, analyzers: ["secrets", "sast"], format: "json" });
    const parsed = JSON.parse(r.output);
    expect(parsed.summary.warnings.join("\n")).not.toMatch(/sast.*not available/);
    expect(parsed.summary.analyzerStatus.sast).toBe("ok");
    expect(AVAILABLE_ANALYZERS).toEqual(["secrets", "sast", "sca"]);
  });
  it("summary.metrics carries sastLinkMs when sast ran with rules", async () => {
    // Source is `ctx.input.$X`, not `req.query.$X`: pack v2's built-in
    // js.nosql-where-injection shares this exact `({ $where: $DATA })` sink
    // shape (it exists precisely to exercise Task 1's parenthesized-object
    // sink unwrap, same as this fixture), so a query/body/params source would
    // make both rules fire on the same node and break the `custom.where`-only
    // assertion below. `ctx.input.$X` keeps this repo rule disjoint from
    // every built-in source while still testing the same engine mechanism.
    const root = repo({
      ".scanx/rules/w.yaml": ["id: custom.where", "severity: critical", "languages: [javascript]",
        "message: m", "taint:", "  sources: [{ pattern: ctx.input.$X }]", '  sinks: [{ pattern: "({ $where: $DATA })" }]'].join("\n"),
      "a.js": "function h(req){ const q = { $where: `x ${ctx.input.id}` }; find(q); }",
    });
    const r = await runScan({ rootDir: root, analyzers: ["sast"], format: "json" });
    const parsed = JSON.parse(r.output);
    expect(parsed.summary.metrics.sastLinkMs).toBeGreaterThanOrEqual(0);
    expect(parsed.findings[0].ruleId).toBe("custom.where");
  });
  it("collapses an intra finding and a linked finding at the identical sink into one, through the real pipeline", async () => {
    // `doQuery`'s local `w` is reassigned twice on ONE source line: first from a
    // literal `ctx.input.direct` (an intraprocedural finding at q1 — the "source
    // wins" rule means this exact node is NEVER also summarized as a to-sink
    // flow), then from its own `userId` parameter (a to-sink flow for parameter
    // 0, at q2). q1 and q2 are textually byte-identical and share an enclosing
    // function name and source line, so they fingerprint and dedupe-key
    // identically — a route file's cross-file call supplies the tainted
    // argument that makes the linker report q2 as well. `runScan`'s pipeline
    // dedupe (`${fingerprint}:${startLine}`) must collapse the two into one.
    // Source is `ctx.input.$X`, not `req.query.$X`: see the sibling test
    // above — pack v2's js.nosql-where-injection shares this exact sink shape,
    // so a query/body/params source would double-fire and break the
    // single-finding assertion below.
    const root = repo({
      ".scanx/rules/w.yaml": ["id: custom.where", "severity: critical", "languages: [javascript]",
        "message: m", "taint:", "  sources: [{ pattern: ctx.input.$X }]", '  sinks: [{ pattern: "({ $where: $DATA })" }]'].join("\n"),
      "data/dao.js": [
        'function doQuery(userId) { let w = ctx.input.direct; const q1 = { $where: `x == ${w}` }; db.find(q1); w = userId; const q2 = { $where: `x == ${w}` }; db.find(q2); }',
        "module.exports = { doQuery };",
      ].join("\n"),
      "routes/allocations.js": [
        'const { doQuery } = require("../data/dao");',
        "function handler(ctx) {",
        "  doQuery(ctx.input.userId);",
        "}",
      ].join("\n"),
    });
    const r = await runScan({ rootDir: root, analyzers: ["sast"], format: "json" });
    const parsed = JSON.parse(r.output);
    const atSink = parsed.findings.filter((f: { file: string }) => f.file === "data/dao.js");
    expect(atSink).toHaveLength(1);
    expect(parsed.stats.deduped).toBe(1);
  });
  it("carries degraded and exitCode through the JSON contract", async () => {
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const r = await runScan({ rootDir: root, analyzers: ["secrets"], format: "json" });
    const parsed = JSON.parse(r.output);
    expect(parsed.degraded).toBe(false);
    expect(parsed.exitCode).toBe(0);
  });
  it("emits JSON error object for invalid --fail-on when format is json", async () => {
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const r = await runScan({ rootDir: root, analyzers: ["secrets"], failOn: "hgih" as never, format: "json" });
    expect(r.exitCode).toBe(2);
    const parsed = JSON.parse(r.output);
    expect(parsed.version).toBe("1");
    expect(parsed.error.message).toMatch(/invalid.*fail-?on/i);
  });
  it("real CLI emits JSON error for invalid --fail-on with --format json", () => {
    // Exercises the actual main.ts pre-runScan --fail-on validation branch, not just
    // runScan() directly: spawns the real CLI entry point as a child process.
    const r = spawnSync(process.execPath, [
      require.resolve("tsx/cli"),
      "packages/cli/src/main.ts", "scan", ".", "--analyzers", "secrets",
      "--fail-on", "hgih", "--format", "json",
    ], { cwd: REPO_ROOT, encoding: "utf8", timeout: 60000 });
    expect(r.status).toBe(2);
    const parsed = JSON.parse((r.stderr || r.stdout).trim());
    expect(parsed.version).toBe("1");
    expect(parsed.error.message).toMatch(/fail-?on/i);
  }, 60000);

  it("degraded analyzer + --strict exits 2; without strict passes with message", async () => {
    const boom: Analyzer = { name: "sast", run: async () => { throw new Error("engine down"); } };
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const strict = await runScanWith([boom], { rootDir: root, strict: true });
    expect(strict.exitCode).toBe(2);
    const lax = await runScanWith([boom], { rootDir: root });
    expect(lax.exitCode).toBe(0);
    expect(lax.output).toMatch(/degraded/i);
  });

  it("surfaces the degraded analyzer's failure reason in JSON, not just the flag", async () => {
    const boom: Analyzer = { name: "sast", run: async () => { throw new Error("engine down"); } };
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const r = await runScanWith([boom], { rootDir: root, format: "json" });
    const parsed = JSON.parse(r.output);
    expect(parsed.degraded).toBe(true);
    expect(parsed.summary.analyzerStatus.sast).toBe("degraded");
    expect(parsed.summary.warnings.join("\n")).toContain("engine down");
  });

  it("runScanWith still honours findings over degradation: exit 1 beats exit 2", async () => {
    // A real finding is a harder fact than an incomplete scan, so failOn wins.
    const boom: Analyzer = { name: "sast", run: async () => { throw new Error("engine down"); } };
    const root = repo({ "src/config.ts": 'const k = "AKIAQWERTYUIOPASDFGH";\n' });
    const r = await runScanWith([boom, new SecretsAnalyzer()], { rootDir: root, strict: true });
    expect(r.exitCode).toBe(1);
  });

  // Task 9 wires `.scanx/rules/**/*.yaml` discovery into the sast analyzer, so a
  // repo-local taint rule is now actually loaded and evaluated. Both the id AND
  // the source/sink patterns are deliberately disjoint from every built-in-pack
  // rule (unlike `req.query.$X` -> `exec($DATA)`, which the built-in
  // `js.cmd-injection` also matches on its own): this fixture can only produce
  // a finding at all if the repo rule itself was discovered and evaluated.
  it("createBaseline surfaces rule-discovery/lint warnings via its warnings field (I5)", async () => {
    const root = repo({
      ".scanx/rules/bad.yaml": "id: BAD ID\nseverity: nope\nlanguages: [klingon]\npattern: x\n",
      "src/ok.ts": "export const x = 1;\n",
    });
    const r = await createBaseline(root);
    expect(r.warnings.some((w) => w.includes("bad.yaml"))).toBe(true);
  });

  it("real CLI prints baseline warnings before the count line, not silently (I5)", () => {
    const root = repo({
      ".scanx/rules/bad.yaml": "id: BAD ID\nseverity: nope\nlanguages: [klingon]\npattern: x\n",
      "src/ok.ts": "export const x = 1;\n",
    });
    const r = spawnSync(process.execPath, [
      require.resolve("tsx/cli"),
      "packages/cli/src/main.ts", "baseline", "create", root,
    ], { cwd: REPO_ROOT, encoding: "utf8", timeout: 60000 });
    expect(r.status).toBe(0);
    const out = r.stdout;
    const warnIdx = out.indexOf("warning:");
    const countIdx = out.indexOf("baseline written to");
    expect(warnIdx).toBeGreaterThanOrEqual(0);
    expect(out).toContain("bad.yaml");
    expect(warnIdx).toBeLessThan(countIdx);
  }, 60000);

  it("sast analyzer end-to-end: taint finding fails the build with a trace", async () => {
    const root = repo({
      ".scanx/rules/cmd.yaml": [
        "id: custom.cmd-exec", "severity: critical", "languages: [typescript, javascript]",
        "message: user input reaches a shell run",
        "taint:", "  sources: [{ pattern: getUserInput() }]", "  sinks: [{ pattern: 'runShell($DATA)' }]",
      ].join("\n"),
      "src/app.ts": "function h(){ const c = getUserInput(); runShell(c); }\n",
    });
    const r = await runScan({ rootDir: root, analyzers: ["sast"], format: "json" });
    expect(r.exitCode).toBe(1);
    const parsed = JSON.parse(r.output);
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0].ruleId).toBe("custom.cmd-exec");
    expect(parsed.findings[0].trace.length).toBeGreaterThanOrEqual(3);
    // Pins the "lint errors surface as scan warnings" path: a clean repo rule
    // (distinct id, valid shape) must not itself generate any warning. The
    // built-in php pack's own metavar-collision lint notes (spec §5) are
    // origin-suppressed at loadDiscoveredRules (Task 7 fix round) precisely
    // so this stays a strict empty-list assertion.
    expect(parsed.summary.warnings).toEqual([]);
  });
});
