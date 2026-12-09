import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "@scanx-sec/cli";

// Scanned directly by path, same convention as vuln-php/vuln-kotlin's e2e
// tests: the fixture is committed on disk so seeded flows and their line
// numbers are stable and reviewable. It is a small Rails app written for scanx
// (see its README): every seeded flow sits next to a safe twin in the same
// file, and one flow is cross-file (FilesController#create -> Upload.store ->
// system), proving the ruby executor's interprocedural linking end to end.
const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "vuln-ruby");

interface JsonFinding {
  ruleId: string;
  file: string;
  startLine: number;
  metadata?: Record<string, unknown>;
  trace?: { file: string; note?: string }[];
}

// The exact (ruleId, file, line) set: no extras, no misses. Every line carries
// a `# seeded: <rule-id>` comment in the fixture.
const EXPECTED = [
  // String-form where.
  "rb.sql-injection@app/controllers/users_controller.rb:4",
  // Heredoc SQL passed to find_by_sql (E1: detached heredoc body).
  "rb.sql-injection@app/controllers/users_controller.rb:14",
  // params[:ids].each { |id| ... } (E2: the block parameter takes the taint).
  "rb.sql-injection@app/controllers/users_controller.rb:28",
  // permit!.
  "rb.mass-assignment@app/controllers/users_controller.rb:38",
  // Marshal.load of a plain cookie.
  "rb.deserialization@app/controllers/application_controller.rb:8",
  // redirect_to params[:next].
  "rb.open-redirect@app/controllers/admin_controller.rb:4",
  // send_file params[:path].
  "rb.path-traversal@app/controllers/files_controller.rb:17",
  // Cross-file: the client file name picks the written path...
  "rb.file-upload-path@app/models/upload.rb:10",
  // ...and reaches a shell command line, tainted from FilesController#create.
  "rb.cmd-injection@app/models/upload.rb:11",
  // httponly: false on the session store.
  "rb.insecure-cookie@config/initializers/session_store.rb:2",
  // A literal production secret_key_base.
  "iac.rails-secret@config/secrets.yml:10",
];

describe("vuln-ruby e2e fixture (Ruby phase 0-1, Task 12)", () => {
  it("fires the exact seeded (ruleId, file, line) set, links Upload.store across files, safe twins are clean, scan is fast, exit 1", async () => {
    const r = await runScan({ rootDir: FIXTURE_ROOT, analyzers: ["sast"], format: "json" });
    expect(r.exitCode).toBe(1);

    const parsed = JSON.parse(r.output) as {
      findings: JsonFinding[];
      summary: { durationMs: number; warnings: string[] };
    };
    const findings = parsed.findings;

    const triples = findings.map((f) => `${f.ruleId}@${f.file}:${f.startLine}`).sort();
    expect(triples).toEqual([...EXPECTED].sort());

    // The cross-file flow: FilesController#create passes params[:file] to
    // Upload.store, whose `system("convert #{path}")` sinks it in
    // app/models/upload.rb. The trace spans both files with a "call store"
    // step, first note "source", last note "sink", flagged interprocedural.
    const cmd = findings.find((f) => f.ruleId === "rb.cmd-injection")!;
    expect(cmd.file).toBe("app/models/upload.rb");
    expect(cmd.metadata?.interprocedural).toBe(true);
    const trace = cmd.trace!;
    expect(trace).toBeDefined();
    expect(trace[0]?.note).toBe("source");
    expect(trace.at(-1)?.note).toBe("sink");
    expect(new Set(trace.map((t) => t.file))).toEqual(
      new Set(["app/controllers/files_controller.rb", "app/models/upload.rb"]),
    );
    expect(trace.some((t) => (t.note ?? "").startsWith("call store"))).toBe(true);

    // The other seeded flows are intra-file.
    for (const f of findings.filter((x) => x !== cmd)) {
      expect(f.metadata?.interprocedural).toBeUndefined();
    }

    // config/routes.rb carries no seeded flow.
    expect(findings.some((f) => f.file === "config/routes.rb")).toBe(false);

    // Perf guard and full-pack cleanliness, matching every other language's e2e.
    expect(parsed.summary.durationMs).toBeLessThan(5000);
    expect(parsed.summary.warnings).toEqual([]);
  });
});
