import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "@scanx-sec/cli";

// Scanned directly by path, same convention as vuln-nodegoat.e2e.test.ts and
// vuln-app.e2e.test.ts — the fixture is committed on disk so seeded flows and
// their line numbers are stable and reviewable, and this proves the Java
// executor's cross-file taint linking end to end (Task 4, Plan 4's breadth
// acceptance task for java).
const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "vuln-java");

interface JsonFinding {
  ruleId: string;
  file: string;
  startLine: number;
  metadata?: Record<string, unknown>;
  trace?: { file: string; note?: string }[];
}

describe("vuln-java e2e fixture (Plan 4, Task 4)", () => {
  it("fires the exact seeded (ruleId, file) set, splices the cross-file findById trace, Safe.java is clean, scan is fast, exit 1", async () => {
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
      ["java.cmd-injection@web/Exec.java", "java.sql-injection@dao/UserDao.java"].sort(),
    );

    // safe/Safe.java contributes zero findings.
    expect(findings.some((f) => f.file === "safe/Safe.java")).toBe(false);

    // The cross-file SQL finding: sink file is the DAO, trace spans both
    // files with a "call findById" step, first note "source", last note
    // "sink", metadata flags it interprocedural.
    const sql = findings.find((f) => f.ruleId === "java.sql-injection")!;
    expect(sql.file).toBe("dao/UserDao.java");
    expect(sql.metadata?.interprocedural).toBe(true);
    expect(sql.trace).toBeDefined();
    const trace = sql.trace!;
    expect(trace[0]?.note).toBe("source");
    expect(trace.at(-1)?.note).toBe("sink");
    const traceFiles = new Set(trace.map((t) => t.file));
    expect(traceFiles).toEqual(new Set(["web/UserController.java", "dao/UserDao.java"]));
    expect(trace.some((t) => (t.note ?? "").startsWith("call findById"))).toBe(true);

    // java.cmd-injection is the intra-file flow: request.getParameter("c")
    // -> Runtime.getRuntime().exec(c) within web/Exec.java, so it is NOT
    // interprocedural.
    const cmd = findings.find((f) => f.ruleId === "java.cmd-injection")!;
    expect(cmd.file).toBe("web/Exec.java");
    expect(cmd.metadata?.interprocedural).toBeUndefined();

    // Perf guard and full-pack cleanliness. (Task 7: the built-in php pack's
    // metavar-collision lint notes are origin-suppressed at
    // loadDiscoveredRules, so this stays a strict empty-list assertion.)
    expect(parsed.summary.durationMs).toBeLessThan(5000);
    expect(parsed.summary.warnings).toEqual([]);
  });
});
