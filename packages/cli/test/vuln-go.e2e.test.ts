import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "@scanx-sec/cli";

// Scanned directly by path, same convention as vuln-java.e2e.test.ts and
// vuln-nodegoat.e2e.test.ts — the fixture is committed on disk so seeded
// flows and their line numbers are stable and reviewable, and this proves
// the Go executor's cross-file taint linking end to end (Plan 4, Task 6,
// mirroring Task 4's Java cross-file flow via the unique-name index since
// go's resolveImport returns null).
const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "vuln-go");

interface JsonFinding {
  ruleId: string;
  file: string;
  startLine: number;
  metadata?: Record<string, unknown>;
  trace?: { file: string; note?: string }[];
}

describe("vuln-go e2e fixture (Plan 4, Task 6)", () => {
  it("fires the exact seeded (ruleId, file) set, splices the cross-file FindById trace, safe/safe.go is clean, scan is fast, exit 1", async () => {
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
      ["go.shell-injection@web/run.go", "go.sql-injection@store/store.go"].sort(),
    );

    // safe/safe.go contributes zero findings (parameterized query + inert exec).
    expect(findings.some((f) => f.file === "safe/safe.go")).toBe(false);

    // The cross-file SQL finding: sink file is store/store.go, trace spans
    // both files with a "call FindById" step, first note "source", last
    // note "sink", metadata flags it interprocedural.
    const sql = findings.find((f) => f.ruleId === "go.sql-injection")!;
    expect(sql.file).toBe("store/store.go");
    expect(sql.metadata?.interprocedural).toBe(true);
    expect(sql.trace).toBeDefined();
    const trace = sql.trace!;
    expect(trace[0]?.note).toBe("source");
    expect(trace.at(-1)?.note).toBe("sink");
    const traceFiles = new Set(trace.map((t) => t.file));
    expect(traceFiles).toEqual(new Set(["web/handler.go", "store/store.go"]));
    expect(trace.some((t) => (t.note ?? "").startsWith("call FindById"))).toBe(true);

    // go.shell-injection is the intra-file flow: r.FormValue("line") ->
    // exec.Command("sh", "-c", line) within web/run.go, so it is NOT
    // interprocedural.
    const shell = findings.find((f) => f.ruleId === "go.shell-injection")!;
    expect(shell.file).toBe("web/run.go");
    expect(shell.metadata?.interprocedural).toBeUndefined();

    // Perf guard and full-pack cleanliness. (Task 7: the built-in php pack's
    // metavar-collision lint notes are origin-suppressed at
    // loadDiscoveredRules, so this stays a strict empty-list assertion.)
    expect(parsed.summary.durationMs).toBeLessThan(5000);
    expect(parsed.summary.warnings).toEqual([]);
  });
});
