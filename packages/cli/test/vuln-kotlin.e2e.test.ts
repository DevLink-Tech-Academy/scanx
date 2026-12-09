import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "@scanx-sec/cli";

// Scanned directly by path, same convention as vuln-go/vuln-java/vuln-php's
// e2e tests — the fixture is committed on disk so seeded flows and their
// line numbers are stable and reviewable. THIS IS NOW a cross-file
// interprocedural proof, like those siblings: Plan 4, Task 12 (and Task 11's
// grammar investigation) had ruled kotlin intraprocedural-only, because
// tree-sitter-kotlin's call-argument list sits two levels below
// `call_expression` (`call_expression[callee, call_suffix[value_arguments[...]]]`)
// and no single `ChildSelector` could reach it. Plan 5, Task 2 landed
// SelectorPath (a selector, or an array of selectors applied stepwise),
// which does reach it, so `callSpecs`/`paramsField`/`unitNameSelector` are
// all live for kotlin now (packages/rules-engine/src/languages/kotlin.ts) and
// LoginActivity.onCreate's helper.findUser(user) call links into
// app/QueryHelper.kt's rawQuery sink — see app/LoginActivity.kt's and
// app/QueryHelper.kt's header comments for the reworked, interprocedural
// shape this e2e now proves (Plan 5, Task 3).
const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "vuln-kotlin");

interface JsonFinding {
  ruleId: string;
  file: string;
  startLine: number;
  metadata?: Record<string, unknown>;
  trace?: { file: string; note?: string }[];
}

describe("vuln-kotlin e2e fixture (Plan 5, Task 3)", () => {
  it("fires the exact seeded (ruleId, file) set including the cross-file QueryHelper link, splices the LoginActivity -> QueryHelper trace, SafeActivity.kt is clean, scan is fast, exit 1", async () => {
    const r = await runScan({ rootDir: FIXTURE_ROOT, analyzers: ["sast"], format: "json" });
    expect(r.exitCode).toBe(1);

    const parsed = JSON.parse(r.output) as {
      findings: JsonFinding[];
      summary: { durationMs: number; warnings: string[] };
    };
    const findings = parsed.findings;

    // Exactly the seeded (ruleId, file) pairs fire: no extras, no misses.
    // Three findings now: LoginActivity's own intraprocedural sql-injection
    // flow, WebViewActivity's intraprocedural webview flow, and the NEW
    // cross-file link into QueryHelper.kt (LoginActivity.onCreate calls
    // helper.findUser(user), seeding findUser's `name` parameter, which
    // reaches QueryHelper's own rawQuery sink). Both LoginActivity's and
    // QueryHelper's sql-injection findings trace back to the SAME source
    // (intent.getStringExtra("user")) but have DISTINCT sink files, so they
    // are not a double-count — each is its own finding with its own sink.
    const pairs = findings.map((f) => `${f.ruleId}@${f.file}`).sort();
    expect(pairs).toEqual(
      [
        "kt.sql-injection@app/LoginActivity.kt",
        "kt.sql-injection@app/QueryHelper.kt",
        "kt.webview-code-loading@app/WebViewActivity.kt",
      ].sort(),
    );

    // app/SafeActivity.kt contributes zero findings (parameterized rawQuery +
    // literal loadUrl).
    expect(findings.some((f) => f.file === "app/SafeActivity.kt")).toBe(false);

    // Exactly one kt.sql-injection finding sinks in each of LoginActivity.kt
    // (intraprocedural) and QueryHelper.kt (interprocedural) — never both in
    // the same file, which would signal a double-count off the shared
    // source.
    const sqlFindings = findings.filter((f) => f.ruleId === "kt.sql-injection");
    expect(sqlFindings.map((f) => f.file).sort()).toEqual(
      ["app/LoginActivity.kt", "app/QueryHelper.kt"].sort(),
    );

    // The intraprocedural LoginActivity flow: intent.getStringExtra("user")
    // concatenated straight into db.rawQuery(...) within the same method —
    // NOT interprocedural.
    const intraSql = sqlFindings.find((f) => f.file === "app/LoginActivity.kt")!;
    expect(intraSql.metadata?.interprocedural).toBeUndefined();

    // The cross-file QueryHelper finding: sink file is app/QueryHelper.kt,
    // trace spans both LoginActivity.kt and QueryHelper.kt with a
    // "call findUser" step, first note "source", last note "sink", metadata
    // flags it interprocedural — mirroring vuln-go/java/php's cross-file e2e
    // rigor.
    const linkedSql = sqlFindings.find((f) => f.file === "app/QueryHelper.kt")!;
    expect(linkedSql.metadata?.interprocedural).toBe(true);
    expect(linkedSql.trace).toBeDefined();
    const trace = linkedSql.trace!;
    expect(trace[0]?.note).toBe("source");
    expect(trace.at(-1)?.note).toBe("sink");
    const traceFiles = new Set(trace.map((t) => t.file));
    expect(traceFiles).toEqual(new Set(["app/LoginActivity.kt", "app/QueryHelper.kt"]));
    expect(trace.some((t) => (t.note ?? "").startsWith("call findUser"))).toBe(true);

    // The webview finding is intra-file/intra-function: WebViewActivity's
    // onCreate reads intent.getStringExtra("url") straight into loadUrl in
    // the same method — NOT interprocedural.
    const webview = findings.find((f) => f.ruleId === "kt.webview-code-loading")!;
    expect(webview.file).toBe("app/WebViewActivity.kt");
    expect(webview.metadata?.interprocedural).toBeUndefined();

    // Perf guard and full-pack cleanliness, matching every other language's
    // e2e (origin-based built-in-pack lint suppression from Task 7).
    expect(parsed.summary.durationMs).toBeLessThan(5000);
    expect(parsed.summary.warnings).toEqual([]);
  });
});
