import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import { runScan } from "@scanx-sec/cli";

const require = createRequire(import.meta.url);
// packages/cli/test/sarif.e2e.test.ts -> repo root is three levels up.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
// Same vendored fixture ITEM A's dist-smoke test and vuln-nodegoat.e2e.test.ts
// use — a committed-on-disk repo with known seeded flows, including the one
// cross-file (interprocedural) finding this test needs to exercise codeFlows
// encoding end to end. There is no "vuln-app" fixture in this repo (see
// packages/cli/test/fixtures/ — the fixtures are per-language: vuln-csharp,
// vuln-express, vuln-go, vuln-java, vuln-kotlin, vuln-nodegoat, vuln-php);
// vuln-nodegoat is the closest match and is already the fixture ITEM A's own
// acceptance test spawns the built CLI against.
const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "vuln-nodegoat");

function spawnCli(args: string[]) {
  return spawnSync(process.execPath, [
    require.resolve("tsx/cli"), "packages/cli/src/main.ts", ...args,
  ], { cwd: REPO_ROOT, encoding: "utf8", timeout: 60000 });
}

describe("scanx scan --format sarif (Item B)", () => {
  // EXPLICIT TIMEOUTS on both tests, and they are not padding. Each one does
  // TWO full scans of the vuln-nodegoat fixture — the in-process test via two
  // `runScan` passes (grammar load + parse of the whole fixture, twice), the
  // subprocess test by spawning the real CLI through tsx twice. Vitest's
  // DEFAULT per-test timeout is 5000ms, which both brush and which the
  // subprocess one exceeds outright whenever the full suite is running in
  // parallel around it (reproduced three times out of three on a loaded
  // Windows box, at BASE, before any Plan 5 change existed). The `spawnSync`
  // calls below already allow 60s each, so the vitest ceiling was the binding
  // constraint and the failure mode was a pure false red. Nothing about what
  // these tests ASSERT is affected.
  it("in-process: produces a valid SARIF 2.1.0 document whose result count matches --format json's finding count", async () => {
    const sarifRun = await runScan({ rootDir: FIXTURE_ROOT, analyzers: ["sast"], format: "sarif" });
    const jsonRun = await runScan({ rootDir: FIXTURE_ROOT, analyzers: ["sast"], format: "json" });
    expect(sarifRun.exitCode).toBe(jsonRun.exitCode);

    const sarif = JSON.parse(sarifRun.output);
    const json = JSON.parse(jsonRun.output);

    expect(sarif.$schema).toBe("https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("scanx");
    expect(typeof sarif.runs[0].tool.driver.version).toBe("string");
    expect(sarif.runs[0].results).toHaveLength(json.findings.length);

    // The seeded cross-file $where finding: interprocedural in the json
    // output, so its SARIF result must carry a multi-location codeFlow.
    const nosql = sarif.runs[0].results.find((r: { ruleId: string }) => r.ruleId === "js.nosql-where-injection");
    expect(nosql).toBeDefined();
    expect(nosql.codeFlows[0].threadFlows[0].locations.length).toBeGreaterThan(1);
    expect(nosql.partialFingerprints.scanxFingerprint).toMatch(/^[0-9a-f]{64}$/);

    // A pattern-rule finding (no taint trace) carries no codeFlows at all.
    const evalFinding = sarif.runs[0].results.find((r: { ruleId: string }) => r.ruleId === "js.eval-injection");
    expect(evalFinding).toBeDefined();
    expect(evalFinding.codeFlows).toBeUndefined();
  }, 60000);

  it("real CLI: spawns `scanx scan --format sarif` as a subprocess and asserts the same envelope + result count as --format json", () => {
    const sarifProc = spawnCli(["scan", FIXTURE_ROOT, "--analyzers", "sast", "--format", "sarif"]);
    const jsonProc = spawnCli(["scan", FIXTURE_ROOT, "--analyzers", "sast", "--format", "json"]);
    expect(sarifProc.status).toBe(1); // findings present, both processes agree
    expect(sarifProc.status).toBe(jsonProc.status);

    const sarif = JSON.parse(sarifProc.stdout);
    const json = JSON.parse(jsonProc.stdout);
    expect(sarif.$schema).toContain("sarif-schema-2.1.0.json");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("scanx");
    expect(sarif.runs[0].results).toHaveLength(json.findings.length);
  }, 60000);
});
