import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { runScan } from "@scanx-sec/cli";

// Scanned directly by path, same convention as vuln-go.e2e.test.ts and
// vuln-php.e2e.test.ts — the fixture is committed on disk so seeded flows
// and their line numbers are stable and reviewable, and this proves the C#
// executor's cross-file taint linking end to end (Plan 4, Task 10). C# has
// NO resolveImport (csharp.ts's resolveImport always returns null — same
// namespace/project files need no import statement at all), so this e2e is
// the proof that the unique-name linker index ALONE carries a java-style
// cross-file flow, with no resolver in play whatsoever (php/go at least have
// import statements the resolver could theoretically use even though it
// doesn't fire on this shape; here there is nothing to resolve, period).
//
// NOTE (Task 9 carryover, binding on this fixture): `var x = f();`
// declaration-with-initializer does NOT hop taint under the pinned C#
// grammar (variable_declarator is fieldless — see csharp.ts's assignmentSpecs
// comment). Every fixture variable that must carry taint across a hop is
// declared and assigned separately (`string q; q = "..." + id;`), the same
// declare-then-assign idiom packages/rules/csharp/fixtures/*.cs uses.
//
// PLAN 6, TASK 3: `Data/IUserDao.cs` (a bodyless interface declaration of
// FindById) and `Data/UserDaoAlt.cs` (a second, identically-vulnerable
// implementation) turn the single tier-1 cross-file link this fixture used
// to prove into a tier-2 CAPPED DISPATCH FAN-OUT (Plan 6 Task 2): C# has no
// import statements to narrow with (resolveImport always returns null), so
// FindById's 3-member candidate set (1 flow-less declaration + 2 flow-bearing
// implementations) is linked in full once narrowing gives up, both
// implementations each producing a `cs.sql-injection` finding tagged
// `metadata.dispatch = { candidates: 3 }` (the full candidate-set width, not
// the flow-bearing count the cap itself is measured against — see
// linker.ts's `resolve`). This is a SANCTIONED contract change to the Plan
// 4/5-era exact-multiset assertion below: it now pins 3 findings, not 2.
const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "vuln-csharp");

const require = createRequire(import.meta.url);
// packages/cli/test/vuln-csharp.e2e.test.ts -> repo root is three levels up.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

function spawnCli(rootDir: string, extraArgs: string[] = []) {
  return spawnSync(process.execPath, [
    require.resolve("tsx/cli"), "packages/cli/src/main.ts", "scan", rootDir,
    "--analyzers", "sast", "--format", "json", ...extraArgs,
  ], { cwd: REPO_ROOT, encoding: "utf8", timeout: 60000 });
}

interface JsonFinding {
  ruleId: string;
  file: string;
  startLine: number;
  metadata?: Record<string, unknown>;
  trace?: { file: string; note?: string }[];
}

describe("vuln-csharp e2e fixture (Plan 4, Task 10; Plan 6, Task 3)", () => {
  it("fires the exact seeded (ruleId, file) set INCLUDING the capped dispatch fan-out, splices the cross-file FindById trace, Safe/SafeQueries.cs is clean, scan is fast, exit 1", async () => {
    const r = await runScan({ rootDir: FIXTURE_ROOT, analyzers: ["sast"], format: "json" });
    expect(r.exitCode).toBe(1);

    const parsed = JSON.parse(r.output) as {
      findings: JsonFinding[];
      summary: { durationMs: number; warnings: string[] };
    };
    const findings = parsed.findings;

    // Exactly the seeded (ruleId, file) triple fires: the intra cmd-injection
    // plus BOTH fan-out sql-injection candidates (UserDao.cs and its sibling
    // implementation UserDaoAlt.cs) — no extras, no misses. IUserDao.cs itself
    // contributes nothing: an interface declaration has no body, so it can
    // never produce a finding, only widen the candidate set (see the
    // `dispatch.candidates` assertions below).
    const pairs = findings.map((f) => `${f.ruleId}@${f.file}`).sort();
    expect(pairs).toEqual(
      [
        "cs.cmd-injection@Controllers/RunController.cs",
        "cs.sql-injection@Data/UserDao.cs",
        "cs.sql-injection@Data/UserDaoAlt.cs",
      ].sort(),
    );

    // Safe/SafeQueries.cs contributes zero findings (parameterized SqlCommand
    // + literal Process.Start argument).
    expect(findings.some((f) => f.file === "Safe/SafeQueries.cs")).toBe(false);

    // Both fan-out sql findings carry the SAME dispatch width: 3, the full
    // candidate-set size (IUserDao.cs's declaration + both implementations),
    // never the 2 flow-bearing implementations the cap itself is measured
    // against (linker.ts's `flowBearing`) — a consumer reads the honest
    // ambiguity width, not the narrower cap-eligible count.
    const sqlFindings = findings.filter((f) => f.ruleId === "cs.sql-injection");
    expect(sqlFindings.map((f) => f.file).sort()).toEqual(["Data/UserDao.cs", "Data/UserDaoAlt.cs"]);
    for (const f of sqlFindings) {
      expect(f.metadata?.interprocedural).toBe(true);
      expect(f.metadata?.dispatch).toEqual({ candidates: 3 });
    }

    // Trace rigor on one fan-out candidate (Data/UserDao.cs, the fixture's
    // original tier-1 link): trace spans both files with a "call FindById"
    // step, first note "source", last note "sink". NO resolveImport fires
    // for C# (csharp.ts returns null unconditionally) — this link rides the
    // taint linker's unique-name index alone.
    const sql = sqlFindings.find((f) => f.file === "Data/UserDao.cs")!;
    expect(sql.trace).toBeDefined();
    const trace = sql.trace!;
    expect(trace[0]?.note).toBe("source");
    expect(trace.at(-1)?.note).toBe("sink");
    const traceFiles = new Set(trace.map((t) => t.file));
    expect(traceFiles).toEqual(new Set(["Controllers/UserController.cs", "Data/UserDao.cs"]));
    expect(trace.some((t) => (t.note ?? "").startsWith("call FindById"))).toBe(true);

    // The sibling fan-out candidate (Data/UserDaoAlt.cs) carries the same
    // two-file trace shape, sink file included, so the fan-out truly linked
    // BOTH implementations rather than one masquerading as the other.
    const sqlAlt = sqlFindings.find((f) => f.file === "Data/UserDaoAlt.cs")!;
    expect(sqlAlt.trace).toBeDefined();
    const traceAlt = sqlAlt.trace!;
    expect(traceAlt[0]?.note).toBe("source");
    expect(traceAlt.at(-1)?.note).toBe("sink");
    expect(new Set(traceAlt.map((t) => t.file))).toEqual(
      new Set(["Controllers/UserController.cs", "Data/UserDaoAlt.cs"]),
    );

    // cs.cmd-injection is the intra-file flow: Request.Form["exe"] ->
    // Process.Start(exe) within Controllers/RunController.cs, so it is NOT
    // interprocedural and carries no dispatch tag.
    const cmd = findings.find((f) => f.ruleId === "cs.cmd-injection")!;
    expect(cmd.file).toBe("Controllers/RunController.cs");
    expect(cmd.metadata?.interprocedural).toBeUndefined();
    expect(cmd.metadata?.dispatch).toBeUndefined();

    // Perf guard and full-pack cleanliness, matching every other language's
    // e2e (origin-based built-in-pack lint suppression from Task 7).
    expect(parsed.summary.durationMs).toBeLessThan(5000);
    expect(parsed.summary.warnings).toEqual([]);
  }, 60000);

  // Plan 6 Task 2 owed this: scanx.yaml's `sast.linkFanoutMax` is threaded
  // all the way from config discovery (packages/core/src/config.ts's
  // `loadConfig`, keyed on `<rootDir>/scanx.yaml` — there is no `--config`
  // flag) through the CLI into the linker. Proven with the REAL CLI, spawned
  // as a subprocess exactly as sarif.e2e.test.ts does (its own 60000ms
  // pattern, reused verbatim here: TWO full scans of this fixture, so the
  // same generous timeout applies). `scanx.yaml` cannot be committed
  // alongside the fixture itself — `loadConfig` would then apply it to
  // EVERY scan of this fixture, including the default-fan-out leg above —
  // so this leg copies the fixture into a fresh temp directory per config
  // and writes `scanx.yaml` only into the later copies. Every temp copy is
  // removed in `finally`, pass or fail.
  it(
    "real CLI: scanx.yaml's sast.linkFanoutMax reaches the linker — 0 and an over-cap 1 both vanish the fan-out findings, the intra cmd finding is untouched",
    () => {
      const tempDirs: string[] = [];
      const fixtureCopy = (prefix: string, yaml?: string): string => {
        const dir = mkdtempSync(join(tmpdir(), prefix));
        tempDirs.push(dir);
        cpSync(FIXTURE_ROOT, dir, { recursive: true });
        if (yaml !== undefined) writeFileSync(join(dir, "scanx.yaml"), yaml, "utf8");
        return dir;
      };
      try {
        const defaultDir = fixtureCopy("scanx-csharp-default-");
        const defaultProc = spawnCli(defaultDir);
        expect(defaultProc.status).toBe(1);
        const defaultFindings = (JSON.parse(defaultProc.stdout) as { findings: JsonFinding[] }).findings;
        const defaultPairs = defaultFindings.map((f) => `${f.ruleId}@${f.file}`).sort();
        expect(defaultPairs).toEqual(
          [
            "cs.cmd-injection@Controllers/RunController.cs",
            "cs.sql-injection@Data/UserDao.cs",
            "cs.sql-injection@Data/UserDaoAlt.cs",
          ].sort(),
        );

        const disabledDir = fixtureCopy("scanx-csharp-fanout0-", "sast:\n  linkFanoutMax: 0\n");
        const disabledProc = spawnCli(disabledDir);
        expect(disabledProc.status).toBe(1); // the intra cmd finding alone still fails the scan
        const disabledFindings = (JSON.parse(disabledProc.stdout) as { findings: JsonFinding[] }).findings;

        // The two fan-out sql findings VANISH (narrowing never resolves to a
        // single candidate for this fixture — C# has no imports — so with
        // fan-out off, tier 2 is switched off entirely and the ambiguous
        // FindById call links to nothing). Only the intra cmd finding survives,
        // and it is byte-for-byte the SAME finding the default leg produced
        // (fan-out has no effect on an intraprocedural flow).
        const disabledPairs = disabledFindings.map((f) => `${f.ruleId}@${f.file}`).sort();
        expect(disabledPairs).toEqual(["cs.cmd-injection@Controllers/RunController.cs"]);
        const defaultCmd = defaultFindings.find((f) => f.ruleId === "cs.cmd-injection")!;
        const disabledCmd = disabledFindings.find((f) => f.ruleId === "cs.cmd-injection")!;
        expect(disabledCmd.startLine).toBe(defaultCmd.startLine);
        expect(disabledCmd.metadata).toEqual(defaultCmd.metadata);

        // Over the cap: FindById has 2 FLOW-BEARING candidates (UserDao,
        // UserDaoAlt; the bodyless IUserDao declaration does not count), so a
        // cap of 1 declines the fan-out exactly as 0 does — tier 2 is on, the
        // set is simply too wide. The intra cmd finding is again unchanged.
        const overCapDir = fixtureCopy("scanx-csharp-fanout1-", "sast:\n  linkFanoutMax: 1\n");
        const overCapProc = spawnCli(overCapDir);
        expect(overCapProc.status).toBe(1);
        const overCapFindings = (JSON.parse(overCapProc.stdout) as { findings: JsonFinding[] }).findings;
        expect(overCapFindings.map((f) => `${f.ruleId}@${f.file}`).sort())
          .toEqual(["cs.cmd-injection@Controllers/RunController.cs"]);
        const overCapCmd = overCapFindings.find((f) => f.ruleId === "cs.cmd-injection")!;
        expect(overCapCmd.startLine).toBe(defaultCmd.startLine);
        expect(overCapCmd.metadata).toEqual(defaultCmd.metadata);

        // Over the RAW width bound: the FindById set is 3 wide (declaration
        // included), so linkRawWidthMax: 2 declines the fan-out although its
        // flow-bearing count (2) is within the default cap — proves the second
        // tunable is threaded from scanx.yaml to the linker too.
        const rawDir = fixtureCopy("scanx-csharp-raw2-", "sast:\n  linkRawWidthMax: 2\n");
        const rawProc = spawnCli(rawDir);
        expect(rawProc.status).toBe(1);
        const rawFindings = (JSON.parse(rawProc.stdout) as { findings: JsonFinding[] }).findings;
        expect(rawFindings.map((f) => `${f.ruleId}@${f.file}`).sort())
          .toEqual(["cs.cmd-injection@Controllers/RunController.cs"]);
      } finally {
        for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
      }
    },
    90000,
  );
});
