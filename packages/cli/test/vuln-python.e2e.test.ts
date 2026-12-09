import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "@scanx-sec/cli";

// Scanned directly by path, same convention as vuln-go.e2e.test.ts and
// vuln-kotlin.e2e.test.ts — the fixture is committed on disk so seeded flows
// and their line numbers are stable and reviewable, and this proves the
// python executor's cross-file taint linking end to end (Plan 5, Task 8).
// Python's resolveImport always returns null (opaque imports, see
// packages/rules-engine/src/languages/python.ts), so — exactly like go's
// Task 6 fixture and unlike typescript/java's import-resolved cross-file
// links — this cross-file link rides the taint linker's unique-name index
// (packages/rules-engine/src/linker.ts) rather than any import resolution:
// `find` is a globally unique function name across this fixture's python
// files, so app.py's `find(q)` call resolves unambiguously to db.py's
// `find`.
const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "vuln-python");

interface JsonFinding {
  ruleId: string;
  file: string;
  startLine: number;
  metadata?: Record<string, unknown>;
  trace?: { file: string; note?: string }[];
}

describe("vuln-python e2e fixture (Plan 5, Task 8)", () => {
  it("fires the exact seeded (ruleId, file) set, splices the cross-file find trace, safe.py is clean, scan is fast, exit 1", async () => {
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
      ["py.cmd-injection@run.py", "py.sql-injection@db.py"].sort(),
    );

    // safe.py contributes zero findings (parameterized query + literal command).
    expect(findings.some((f) => f.file === "safe.py")).toBe(false);

    // The cross-file SQL finding: sink file is db.py, trace spans both
    // files with a "call find" step, first note "source", last note "sink",
    // metadata flags it interprocedural.
    const sql = findings.find((f) => f.ruleId === "py.sql-injection")!;
    expect(sql.file).toBe("db.py");
    expect(sql.metadata?.interprocedural).toBe(true);
    expect(sql.trace).toBeDefined();
    const trace = sql.trace!;
    expect(trace[0]?.note).toBe("source");
    expect(trace.at(-1)?.note).toBe("sink");
    const traceFiles = new Set(trace.map((t) => t.file));
    expect(traceFiles).toEqual(new Set(["app.py", "db.py"]));
    expect(trace.some((t) => (t.note ?? "").startsWith("call find"))).toBe(true);

    // py.cmd-injection is the intra-file flow: request.form["line"] ->
    // os.system(line) within run.py, so it is NOT interprocedural.
    const cmd = findings.find((f) => f.ruleId === "py.cmd-injection")!;
    expect(cmd.file).toBe("run.py");
    expect(cmd.metadata?.interprocedural).toBeUndefined();

    // Perf guard and full-pack cleanliness (origin-based built-in-pack lint
    // suppression from Task 7 keeps this a strict empty-list assertion).
    expect(parsed.summary.durationMs).toBeLessThan(5000);
    expect(parsed.summary.warnings).toEqual([]);
  });
});
