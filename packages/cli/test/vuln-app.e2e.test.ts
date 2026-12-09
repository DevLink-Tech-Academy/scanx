import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "@scanx-sec/cli";

// Scanned directly by path (not via the tmp-dir `repo(...)` helper other e2e
// tests use) — this fixture is committed on disk under test/fixtures so the
// seeded flows and their line numbers are stable and reviewable.
const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "vuln-express");

interface JsonFinding {
  ruleId: string;
  file: string;
  startLine: number;
  trace?: { note: string }[];
}

describe("vulnerable-app e2e fixture (Task 10)", () => {
  it("fires exactly the 3 seeded rules on their seeded lines, taint findings carry a source->sink trace, safe.ts is clean, scan is fast, exit 1", async () => {
    const r = await runScan({ rootDir: FIXTURE_ROOT, analyzers: ["sast"], format: "json" });
    expect(r.exitCode).toBe(1);

    const parsed = JSON.parse(r.output) as { findings: JsonFinding[]; summary: { durationMs: number } };
    const findings = parsed.findings;

    // Exactly the 3 seeded rule-ids fire — no fourth finding, no duplicates.
    expect(findings.map((f) => f.ruleId).sort()).toEqual(
      ["js.cmd-injection", "js.eval-injection", "js.sql-injection"],
    );

    // safe.ts (parameterized query + shellEscape + literals) contributes zero findings.
    expect(findings.some((f) => f.file === "safe.ts")).toBe(false);
    expect(findings.every((f) => f.file === "routes.ts")).toBe(true);

    const byRule = new Map(findings.map((f) => [f.ruleId, f]));

    // exec-via-template: req.query.cmd -> template literal -> exec(full), line 25.
    const cmd = byRule.get("js.cmd-injection")!;
    expect(cmd.startLine).toBe(25);
    expect(cmd.trace?.[0]?.note).toBe("source");
    expect(cmd.trace?.at(-1)?.note).toBe("sink");

    // db.query-concat: req.params.id -> string concat -> db.query(sql), line 32.
    const sql = byRule.get("js.sql-injection")!;
    expect(sql.startLine).toBe(32);
    expect(sql.trace?.[0]?.note).toBe("source");
    expect(sql.trace?.at(-1)?.note).toBe("sink");

    // eval-of-body-field: js.eval-injection is a PATTERN rule (no taint involved),
    // so it fires on the eval() call itself and carries no trace.
    const ev = byRule.get("js.eval-injection")!;
    expect(ev.startLine).toBe(37);
    expect(ev.trace).toBeUndefined();

    // Perf guard: scanning this tiny fixture must be well under the 5s budget.
    expect(parsed.summary.durationMs).toBeLessThan(5000);
  });
});
