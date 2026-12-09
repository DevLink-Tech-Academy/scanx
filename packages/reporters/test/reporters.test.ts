import { describe, it, expect } from "vitest";
import { ConsoleReporter, JsonReporter, type ScanReport } from "@scanx-sec/reporters";
import type { Finding } from "@scanx-sec/core";

const finding: Finding = {
  ruleId: "secrets-aws-access-key", analyzer: "secrets", severity: "critical",
  cwe: "CWE-798", message: "AWS access key ID detected in source",
  file: "src/config.ts", startLine: 3, endLine: 3, fingerprint: "f".repeat(64),
  fix: "Rotate the key.",
};
const report: ScanReport = {
  findings: [finding],
  summary: {
    filesScanned: 10, filesSkipped: 2, filesErrored: 1, durationMs: 42,
    warnings: ["[sca] skipped"], analyzerStatus: { secrets: "ok" },
  },
  stats: { suppressed: 1, baselined: 2, deduped: 0, disabledByConfig: 0 },
  failed: true,
  failOn: "high",
  degraded: false,
  exitCode: 1,
};

describe("ConsoleReporter", () => {
  it("shows location, rule, severity, fix, summary and gate result", () => {
    const text = new ConsoleReporter().format(report);
    expect(text).toContain("src/config.ts:3");
    expect(text).toContain("secrets-aws-access-key");
    expect(text).toMatch(/CRITICAL/i);
    expect(text).toContain("Rotate the key.");
    expect(text).toContain("10 files");
    expect(text).toMatch(/FAILED|1 finding/i);
    expect(text).toContain("baselined: 2");
    expect(text).toContain("skipped: 2, errored: 1");
  });
  // A trace step's `note` is the only thing that says WHY a line is in the
  // trace ("source", "assignment to cmd", "call getById", "sink"); without it
  // an interprocedural trace reads as an unexplained list of locations.
  const traced: Finding = {
    ...finding,
    ruleId: "js.nosql-where-injection", file: "data/dao.js", startLine: 9,
    trace: [
      { file: "routes/app.js", line: 4, snippet: "req.query.id", note: "source" },
      { file: "routes/app.js", line: 4, snippet: "getById(req.query.id)", note: "argument 0 of getById" },
      // the cross-file hop: the linker emits the callee's entry step twice,
      // once as "call getById" and once as the callee's own "param id"
      { file: "data/dao.js", line: 7, snippet: "id", note: "call getById" },
      { file: "data/dao.js", line: 7, snippet: "id", note: "param id" },
      { file: "data/dao.js", line: 9, snippet: "{ $where: q }", note: "sink" },
    ],
  };
  it("labels each trace step with its note and collapses the duplicated cross-file hop", () => {
    const text = new ConsoleReporter().format({ ...report, findings: [traced] });
    const lines = text.split("\n").filter((l) => /^ {11}\S/.test(l)); // trace steps only, not the header
    expect(lines).toHaveLength(4); // 5 steps, one duplicated pair collapsed
    expect(lines[0]).toContain("req.query.id");
    expect(lines[0]).toContain("source");
    expect(lines[1]).toContain("argument 0 of getById");
    // the collapsed pair keeps the MORE SPECIFIC note (the callee's own), not
    // the caller-side "call ..." label it is redundant with
    expect(lines[2]).toContain("param id");
    expect(lines[2]).not.toContain("call getById");
    expect(lines[3]).toContain("sink");
  });
  it("marks a dispatch fan-out finding's header line with its candidate width, and only that finding", () => {
    const fanned: Finding = { ...traced, metadata: { interprocedural: true, dispatch: { candidates: 3 } } };
    const text = new ConsoleReporter().format({ ...report, findings: [fanned, traced] });
    const headers = text.split("\n").filter((l) => l.includes("data/dao.js:9") && l.includes("js.nosql-where-injection"));
    expect(headers).toHaveLength(2);
    expect(headers[0]).toContain("[dispatch: 3 candidates]");
    expect(headers[1]).not.toContain("dispatch");
  });
  it("still renders a trace step that carries no note", () => {
    const noNote: Finding = { ...finding, trace: [{ file: "a.js", line: 1, snippet: "x" }] };
    const text = new ConsoleReporter().format({ ...report, findings: [noNote] });
    expect(text).toContain("a.js:1");
    expect(text).toContain("x");
  });
  it("reports a clean pass distinctly", () => {
    const text = new ConsoleReporter().format({ ...report, findings: [], failed: false, exitCode: 0 });
    expect(text).toMatch(/no findings|passed/i);
  });
  it("says so when the scan was degraded but still passed", () => {
    const text = new ConsoleReporter().format({
      ...report, findings: [], failed: false, degraded: true, exitCode: 0,
    });
    expect(text).toContain("scanner degraded, passing");
    expect(text).not.toContain("no findings");
  });
  it("says so when --strict turned degradation into a failure", () => {
    const text = new ConsoleReporter().format({
      ...report, findings: [], failed: false, degraded: true, exitCode: 2,
    });
    expect(text).toContain("scanner degraded — failing due to --strict");
  });
});

describe("JsonReporter", () => {
  it("emits versioned, parseable JSON with all findings", () => {
    const parsed = JSON.parse(new JsonReporter().format(report));
    expect(parsed.version).toBe("1");
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0].fingerprint).toBe("f".repeat(64));
    expect(parsed.failed).toBe(true);
    expect(parsed.summary.filesScanned).toBe(10);
    expect(parsed.exitCode).toBe(1);
    expect(parsed.degraded).toBe(false);
  });
  it("projects an exact, stable key set (no accidental leakage)", () => {
    const parsed = JSON.parse(new JsonReporter().format(report));
    expect(Object.keys(parsed)).toEqual([
      "version", "failed", "exitCode", "degraded", "failOn", "findings", "stats", "summary", "groups",
    ]);
  });
  it("ignores fields added to ScanReport that are not part of the contract", () => {
    const parsed = JSON.parse(
      new JsonReporter().format({ ...report, secretInternal: "leak" } as ScanReport),
    );
    expect(parsed.secretInternal).toBeUndefined();
  });
});

import { computeGroupKey } from "@scanx-sec/core";

describe("root-cause groups in reports", () => {
  const g = { key: computeGroupKey("cs.route-missing-authz", ""), title: "No global authorization guard", by: "project" as const };
  const member = (file: string, line: number, sev: Finding["severity"] = "medium"): Finding => ({
    ruleId: "cs.route-missing-authz", analyzer: "sast", severity: sev, message: "route has no guard",
    fix: "Install [Authorize] globally.", file, startLine: line, endLine: line, fingerprint: `${file}:${line}`, group: g,
  });
  const other: Finding = { ...finding, severity: "high", ruleId: "cs.xss", file: "X.cs", startLine: 2, fingerprint: "xss" };
  const grouped: ScanReport = { ...report, findings: [member("B.cs", 9, "high"), other, member("A.cs", 5), member("C.cs", 1)] };

  it("console: one group heading, every member listed exactly once, ungrouped findings unchanged", () => {
    const text = new ConsoleReporter().format(grouped);
    expect(text.match(/No global authorization guard/g)).toHaveLength(1);
    expect(text).toContain("cs.route-missing-authz, 3 findings");
    for (const loc of ["A.cs:5", "B.cs:9", "C.cs:1"]) expect(text.split(loc).length - 1).toBe(1);
    expect(text).toContain("X.cs:2");
    expect(text.match(/Install \[Authorize\] globally\./g)).toHaveLength(1);
    expect(text).toContain("3 in 1 root-cause group");
  });
  it("console: a by-file group heading names its file (depth phase 0 minor)", () => {
    const fg = { key: computeGroupKey("cs.idor-candidate", "Controllers/UsersController.cs"), title: "IDOR", by: "file" as const };
    const text = new ConsoleReporter().format({ ...report, findings: [{ ...member("Controllers/UsersController.cs", 7), ruleId: "cs.idor-candidate", group: fg }] });
    expect(text).toContain("IDOR — Controllers/UsersController.cs");
  });
  it("console: the group prints at its first member's position", () => {
    const text = new ConsoleReporter().format(grouped);
    expect(text.indexOf("No global authorization guard")).toBeLessThan(text.indexOf("X.cs:2"));
  });
  it("json: findings keep group; groups[] lists every member fingerprint", () => {
    const parsed = JSON.parse(new JsonReporter().format(grouped));
    expect(parsed.findings).toHaveLength(4);
    expect(parsed.findings[0].group.key).toBe(g.key);
    expect(parsed.groups).toEqual([{
      key: g.key, ruleId: "cs.route-missing-authz", title: g.title, by: "project", severity: "high",
      count: 3, fingerprints: ["A.cs:5", "B.cs:9", "C.cs:1"],
      members: [
        { fingerprint: "A.cs:5", file: "A.cs", startLine: 5 },
        { fingerprint: "B.cs:9", file: "B.cs", startLine: 9 },
        { fingerprint: "C.cs:1", file: "C.cs", startLine: 1 },
      ],
    }]);
    const fps = new Set(parsed.findings.map((f: Finding) => f.fingerprint));
    for (const fp of parsed.groups[0].fingerprints) expect(fps.has(fp)).toBe(true);
  });
  it("console: a member keeps its own severity, AI verdict, dispatch width and trace (final review I1)", () => {
    const demoted: Finding = {
      ...member("B.cs", 9, "info"),
      metadata: { ai: { verdict: "false_positive", confidence: 0.2, rationale: "guarded by a base filter" }, dispatch: { candidates: 4 } },
    };
    const traced: Finding = {
      ...member("A.cs", 5),
      trace: [{ file: "A.cs", line: 3, snippet: "var id = Request[\"id\"]", note: "source" }, { file: "A.cs", line: 5, snippet: "Find(id)", note: "sink" }],
    };
    const text = new ConsoleReporter().format({ ...report, findings: [traced, demoted] });
    const bLine = text.split("\n").find((l) => l.includes("B.cs:9"))!;
    expect(bLine).toMatch(/INFO/);
    expect(bLine).toContain("[dispatch: 4 candidates]");
    expect(text).toContain("ai: false_positive (0.20) — guarded by a base filter");
    expect(text).toContain("A.cs:3  var id = Request[\"id\"]");
    expect(text.split("B.cs:9").length - 1).toBe(1);
  });
});

describe("JsonReporter key order (scan history export)", () => {
  it("emits findings in a fixed key order whatever order the analyzer built them in", () => {
    const f = {
      fingerprint: "fp1", group: { by: "file", title: "T", key: "k" }, file: "a.js", ruleId: "r",
      message: "m", severity: "high", analyzer: "sast", endLine: 2, startLine: 1,
      trace: [{ snippet: "s", line: 1, file: "a.js" }], metadata: { z: 1, a: 2 },
    } as unknown as Finding;
    const out = JSON.parse(new JsonReporter().format({ ...report, findings: [f] }));
    expect(Object.keys(out.findings[0])).toEqual(
      ["ruleId", "analyzer", "severity", "message", "file", "startLine", "endLine", "trace", "fingerprint", "metadata", "group"],
    );
    expect(Object.keys(out.findings[0].trace[0])).toEqual(["file", "line", "snippet"]);
    expect(Object.keys(out.findings[0].group)).toEqual(["key", "title", "by"]);
    expect(Object.keys(out.findings[0].metadata)).toEqual(["z", "a"]);
  });
});
