import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "@scanx-sec/cli";

// Scanned directly by path, same convention as vuln-app.e2e.test.ts — the
// fixture is committed on disk so seeded flows and their line numbers are
// stable and reviewable, and this proves the cross-file $where flow end to
// end (Task 10, the plan's acceptance task).
const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "vuln-nodegoat");

interface JsonFinding {
  ruleId: string;
  file: string;
  startLine: number;
  metadata?: Record<string, unknown>;
  trace?: { file: string; note?: string }[];
}

describe("vuln-nodegoat e2e fixture (Task 10)", () => {
  it("fires the exact seeded (ruleId, file) set, splices the cross-file $where trace, safe.js is clean, scan is fast, exit 1", async () => {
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

    // safe/safe.js contributes zero findings.
    expect(findings.some((f) => f.file === "safe/safe.js")).toBe(false);

    // The cross-file $where finding: sink file/line is the DAO, trace spans
    // both files with a "call getByUserIdAndThreshold" step, first note
    // "source", last note "sink", metadata flags it interprocedural.
    const nosql = findings.find((f) => f.ruleId === "js.nosql-where-injection")!;
    expect(nosql.file).toBe("data/allocations-dao.js");
    expect(nosql.metadata?.interprocedural).toBe(true);
    expect(nosql.trace).toBeDefined();
    const trace = nosql.trace!;
    expect(trace[0]?.note).toBe("source");
    expect(trace.at(-1)?.note).toBe("sink");
    const traceFiles = new Set(trace.map((t) => t.file));
    expect(traceFiles).toEqual(new Set(["routes/allocations.js", "data/allocations-dao.js"]));
    expect(trace.some((t) => (t.note ?? "").startsWith("call getByUserIdAndThreshold"))).toBe(true);

    // js.eval-injection is a PATTERN rule: no taint trace.
    for (const ev of findings.filter((f) => f.ruleId === "js.eval-injection")) {
      expect(ev.trace).toBeUndefined();
    }

    // Perf guard and full-pack cleanliness (all built-ins compile clean).
    // (Task 7: the built-in php pack's metavar-collision lint notes are
    // origin-suppressed at loadDiscoveredRules, so this stays a strict
    // empty-list assertion.)
    expect(parsed.summary.durationMs).toBeLessThan(5000);
    expect(parsed.summary.warnings).toEqual([]);
  });
});
