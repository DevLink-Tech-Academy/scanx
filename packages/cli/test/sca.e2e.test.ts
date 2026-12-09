import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "@scanx-sec/cli";
import { runScaUpdate } from "../src/commands/sca-update.js";

const OSV = fileURLToPath(new URL("../../sca/test/fixtures/osv", import.meta.url)).replace(/\\/g, "/");
const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { lodash: "^4" } }, "node_modules/lodash": { version: "4.17.20" } } }, null, 2);

function repo(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), "scanx-sca-e2e-"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}
const parse = (out: string) => JSON.parse(out) as { findings: { ruleId: string; file: string; startLine: number }[]; summary: { warnings: string[] } };

describe("sca in the scan pipeline (Plan 11 Task 2)", () => {
  it("sca.enabled adds the analyzer to the default list and reports the vulnerable dependency", async () => {
    const root = repo({ "package-lock.json": LOCK, "scanx.yaml": `sca:\n  enabled: true\n  dbPath: ${OSV}\n` });
    const r = await runScan({ rootDir: root, format: "json" });
    const sca = parse(r.output).findings.filter((f) => f.ruleId.startsWith("sca."));
    expect(sca.map((f) => [f.ruleId, f.file, f.startLine])).toEqual([["sca.npm", "package-lock.json", 9]]);
    expect(r.exitCode).toBe(1);
  }, 60000);
  it("off by default: no sca findings and no sca warning", async () => {
    const root = repo({ "package-lock.json": LOCK });
    const out = parse((await runScan({ rootDir: root, format: "json" })).output);
    expect(out.findings.filter((f) => f.ruleId.startsWith("sca."))).toEqual([]);
    expect(out.summary.warnings.some((w) => /sca update/.test(w))).toBe(false);
  }, 60000);
  it("sca enabled without a database: degraded, exit 0 by default, exit 2 with --strict", async () => {
    const root = repo({ "package-lock.json": LOCK, "scanx.yaml": "sca:\n  enabled: true\n  dbPath: ./no-db\n" });
    const plain = await runScan({ rootDir: root, format: "json" });
    expect(JSON.parse(plain.output).summary.analyzerStatus.sca).toBe("degraded");
    expect(plain.exitCode).toBe(0);
    expect((await runScan({ rootDir: root, format: "json", strict: true })).exitCode).toBe(2);
  }, 60000);
  it("--analyzers sca runs it explicitly", async () => {
    const root = repo({ "package-lock.json": LOCK, "scanx.yaml": `sca:\n  dbPath: ${OSV}\n` });
    const out = parse((await runScan({ rootDir: root, format: "json", analyzers: ["sca"] })).output);
    expect(out.findings.map((f) => f.ruleId)).toEqual(["sca.npm"]);
  }, 60000);
});

describe("scanx sca update (Plan 11 Task 2)", () => {
  it("writes the index under the configured dbPath through the injected fetch", async () => {
    const db = mkdtempSync(join(tmpdir(), "scanx-osv-db-")).replace(/\\/g, "/");
    const root = repo({ "scanx.yaml": `sca:\n  dbPath: ${db}\n  feedUrl: https://feed.example/osv\n` });
    const empty = Buffer.from("504b0506" + "00".repeat(18), "hex"); // an empty zip (EOCD only)
    const urls: string[] = [];
    const r = await runScaUpdate(root, {
      ecosystems: "npm",
      fetchImpl: async (u) => { urls.push(u); return { ok: true, status: 200, arrayBuffer: async () => empty.buffer.slice(empty.byteOffset, empty.byteOffset + empty.byteLength) }; },
    });
    expect(r.exitCode).toBe(0);
    expect(urls).toEqual(["https://feed.example/osv/npm/all.zip"]);
    expect(existsSync(join(db, "npm", "index.json"))).toBe(true);
    expect(r.output).toMatch(/npm: 0 advisories/);
  });
  it("an unknown ecosystem is a usage error (exit 2), not a download", async () => {
    const root = repo({});
    const r = await runScaUpdate(root, { ecosystems: "npm,crates", fetchImpl: async () => { throw new Error("no network in tests"); } });
    expect(r.exitCode).toBe(2);
    expect(r.output).toMatch(/crates/);
  });
});
