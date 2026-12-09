import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "@scanx-sec/cli";

// Scanned directly by path, same convention as vuln-go.e2e.test.ts and
// vuln-java.e2e.test.ts — the fixture is committed on disk so seeded flows
// and their line numbers are stable and reviewable, and this proves the PHP
// executor's cross-file taint linking end to end (Plan 4, Task 8, mirroring
// Task 4/6's cross-file flow via the unique-name index since php's
// resolveImport never fires for a plain function call — there is no
// require/include statement in this fixture, only a call).
const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "vuln-php");

interface JsonFinding {
  ruleId: string;
  file: string;
  startLine: number;
  metadata?: Record<string, unknown>;
  trace?: { file: string; note?: string }[];
}

describe("vuln-php e2e fixture (Plan 4, Task 8)", () => {
  it("fires the exact seeded (ruleId, file) set, splices the cross-file findById trace, safe/safe.php is clean, scan is fast, exit 1", async () => {
    const r = await runScan({ rootDir: FIXTURE_ROOT, analyzers: ["sast"], format: "json" });
    expect(r.exitCode).toBe(1);

    const parsed = JSON.parse(r.output) as {
      findings: JsonFinding[];
      summary: { durationMs: number; warnings: string[] };
    };
    const findings = parsed.findings;

    // Exactly the seeded (ruleId, file) pairs fire: no extras, no misses.
    const pairs = findings.map((f) => `${f.ruleId}@${f.file}`).sort();
    expect(pairs).toEqual(
      ["php.cmd-injection@pages/run.php", "php.sql-injection@lib/db.php"].sort(),
    );

    // safe/safe.php contributes zero findings (sanitizer + prepared statement).
    expect(findings.some((f) => f.file === "safe/safe.php")).toBe(false);

    // The cross-file SQL finding: sink file is lib/db.php, trace spans both
    // files with a "call findById" step, first note "source", last note
    // "sink", metadata flags it interprocedural.
    const sql = findings.find((f) => f.ruleId === "php.sql-injection")!;
    expect(sql.file).toBe("lib/db.php");
    expect(sql.metadata?.interprocedural).toBe(true);
    expect(sql.trace).toBeDefined();
    const trace = sql.trace!;
    expect(trace[0]?.note).toBe("source");
    expect(trace.at(-1)?.note).toBe("sink");
    const traceFiles = new Set(trace.map((t) => t.file));
    expect(traceFiles).toEqual(new Set(["pages/lookup.php", "lib/db.php"]));
    expect(trace.some((t) => (t.note ?? "").startsWith("call findById"))).toBe(true);

    // php.cmd-injection is the intra-file flow: $_GET['c'] -> system($c)
    // within pages/run.php, so it is NOT interprocedural.
    const cmd = findings.find((f) => f.ruleId === "php.cmd-injection")!;
    expect(cmd.file).toBe("pages/run.php");
    expect(cmd.metadata?.interprocedural).toBeUndefined();

    // Perf guard and full-pack cleanliness (origin-based built-in-pack lint
    // suppression landed in Task 7's fix round — see that commit — so this
    // stays a strict empty-list assertion, matching every other language's
    // e2e).
    expect(parsed.summary.durationMs).toBeLessThan(5000);
    expect(parsed.summary.warnings).toEqual([]);
  });
});
