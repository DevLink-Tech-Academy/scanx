import { describe, it, expect, beforeAll } from "vitest";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// packages/cli/test/dist-smoke.test.ts -> repo root is three levels up.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const DIST_MAIN = join(REPO_ROOT, "packages", "cli", "dist", "main.js");
const FIXTURE = join(REPO_ROOT, "packages", "cli", "test", "fixtures", "vuln-nodegoat");

interface JsonFinding { ruleId: string; file: string }

/**
 * Item A (dist packaging fix) acceptance test: the PUBLISHED shape of the CLI
 * — `node packages/cli/dist/main.js ...`, exactly how an npm-installed
 * consumer (or the `scanx` bin) would invoke it — must resolve its own
 * `@scanx-sec/*` workspace dependencies and produce the real scan output. This
 * is deliberately NOT skip-if-no-dist: vitest's `globalSetup`
 * (vitest.global-setup.ts) builds `dist/` ONCE, before any worker (and so
 * before this or any other test file) even starts, so a build failure fails
 * the whole run loudly rather than this one test silently skipping the only
 * thing that actually exercises the packaged artifact. This file no longer
 * builds in its own `beforeAll` — it used to, but that ran once PER WORKER
 * and raced the other subprocess-spawning tests' own builds/spawns on a
 * fresh clone (see vitest.global-setup.ts's doc comment for the full
 * failure mode). The `beforeAll` below only asserts the build that already
 * ran actually produced the file — cheap, and catches a misconfigured or
 * skipped globalSetup loudly instead of the tests below failing with a
 * confusing ENOENT.
 *
 * Expected findings mirror vuln-nodegoat.e2e.test.ts's in-process assertion
 * (same vendored fixture, same seeded flows) — this test's job is only to
 * prove the SAME result comes out of the built, plain-`node`-spawned CLI,
 * not to re-derive the fixture's ground truth.
 */
describe("dist packaging smoke test (Item A)", () => {
  beforeAll(() => {
    if (!existsSync(DIST_MAIN)) {
      throw new Error(
        `${DIST_MAIN} does not exist — vitest's globalSetup (vitest.global-setup.ts) should have built it before any test ran`,
      );
    }
  });

  it("node packages/cli/dist/main.js scans the vendored fixture and resolves @scanx-sec/* deps", () => {
    const r = spawnSync(process.execPath, [
      DIST_MAIN, "scan", FIXTURE, "--analyzers", "sast", "--format", "json",
    ], { cwd: REPO_ROOT, encoding: "utf8", timeout: 60000 });

    // A workspace-resolution failure (the packaging defect this item fixes)
    // crashes with a non-JSON stack trace on stderr, not a clean exit 1.
    expect(r.status, `dist CLI crashed — stdout: ${r.stdout}\nstderr: ${r.stderr}`).toBe(1);

    const parsed = JSON.parse(r.stdout) as { findings: JsonFinding[]; summary: { warnings: string[] } };
    const pairs = parsed.findings.map((f) => `${f.ruleId}@${f.file}`).sort();
    expect(pairs).toEqual(
      [
        "js.eval-injection@routes/contributions.js",
        "js.eval-injection@routes/contributions.js",
        "js.eval-injection@routes/contributions.js",
        "js.ssrf@routes/research.js",
        "js.open-redirect@routes/index.js",
        // Plan 7 Task 6: js.nosql-injection also fires at the db.scores.find(searchCriteria)

        // that consumes the tainted $where object — the same real flow, reported at its query call.

        "js.nosql-injection@data/allocations-dao.js",

        "js.nosql-where-injection@data/allocations-dao.js",
      ].sort(),
    );
    expect(parsed.summary.warnings).toEqual([]);
  }, 60000);

  it("baseline create on a missing path exits 2 with a one-line usage error, no stack (Plan 13 minor)", () => {
    const missing = join(REPO_ROOT, "no-such-dir-" + Date.now());
    const r = spawnSync(process.execPath, [DIST_MAIN, "baseline", "create", missing], { cwd: REPO_ROOT, encoding: "utf8", timeout: 60000 });
    expect(r.status).toBe(2);
    expect(r.stderr + r.stdout).toMatch(/does not exist/);
    expect(r.stderr + r.stdout).not.toMatch(/\n\s+at /);
    expect(existsSync(missing)).toBe(false);
  }, 60000);

  it("--output writes a json / sarif report to the file and prints where; the exit code is the gate's", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-out-"));
    const scan = (...args: string[]) => spawnSync(process.execPath, [DIST_MAIN, "scan", FIXTURE, "--analyzers", "sast", ...args],
      { cwd: REPO_ROOT, encoding: "utf8", timeout: 60000 });

    const json = join(dir, "report.json");
    const j = scan("--format", "json", "--output", json);
    expect(j.status, j.stderr).toBe(1);
    expect(j.stdout.trim()).toBe(`scanx: json report written to ${json}`);
    // The file is the report stdout carries without --output (timings aside).
    const findings = (text: string) => (JSON.parse(text) as { findings: unknown[] }).findings;
    expect(findings(readFileSync(json, "utf8"))).toEqual(findings(scan("--format", "json").stdout));
    expect(findings(readFileSync(json, "utf8")).length).toBeGreaterThan(0);

    const sarif = join(dir, "report.sarif");
    const s = scan("--format", "sarif", "--output", sarif);
    expect(s.status, s.stderr).toBe(1);
    expect(s.stdout.trim()).toBe(`scanx: sarif report written to ${sarif}`);
    expect((JSON.parse(readFileSync(sarif, "utf8")) as { version: string }).version).toBe("2.1.0");

    // A file that cannot be written is an error (exit 2), never a report silently lost.
    const bad = scan("--format", "json", "--output", join(dir, "no-such-dir", "report.json"));
    expect(bad.status).toBe(2);
    expect(bad.stderr).toMatch(/cannot write json report to .*: ENOENT/);
  }, 240000);
});
