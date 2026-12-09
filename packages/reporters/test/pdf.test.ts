import { inflateSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import type { Finding } from "@scanx-sec/core";
import { needsNewPage, pdfDocumentModel, renderPdf, type PdfReportMeta, type ScanReport } from "@scanx-sec/reporters";

const fp = (n: number) => n.toString(16).padStart(64, "0");

function report(findings: Finding[]): ScanReport {
  return {
    findings,
    summary: {
      filesScanned: 120, filesSkipped: 3, filesErrored: 0, durationMs: 4200,
      warnings: ["skipped binary file a.png", "skipped large file big.js"],
      analyzerStatus: { secrets: "ok", sast: "ok", sca: "ok" },
    },
    stats: { suppressed: 1, baselined: 0, deduped: 2, disabledByConfig: 0 },
    failed: true, failOn: "high", degraded: false, exitCode: 1,
  };
}

const findings: Finding[] = [
  { ruleId: "js.route-missing-authz", analyzer: "sast", severity: "medium", message: "Route has no authorization guard",
    file: "src/routes.js", startLine: 5, endLine: 5, fingerprint: fp(1), group: { key: "g1", title: "No global authorization guard", by: "project" } },
  { ruleId: "js.route-missing-authz", analyzer: "sast", severity: "medium", message: "Route has no authorization guard",
    file: "src/routes.js", startLine: 9, endLine: 9, fingerprint: fp(2), group: { key: "g1", title: "No global authorization guard", by: "project" } },
  { ruleId: "sca.nuget", analyzer: "sca", severity: "critical", message: "RazorEngine 3.10.0 is affected by GHSA-ph3v-2hq5-5qfq",
    file: "Web/packages.config", startLine: 10, endLine: 10, fingerprint: fp(3), fix: "Replace the dependency.",
    metadata: { advisory: "GHSA-ph3v-2hq5-5qfq", aliases: ["CVE-2021-46703"], package: "RazorEngine", version: "3.10.0", direct: true, fixedIn: null } },
  { ruleId: "cs.file-write", analyzer: "sast", severity: "high", cwe: "CWE-22", owasp: "A01:2021",
    message: "User-controlled data selects the path of a file write",
    file: "Controllers/PostOverController.cs", startLine: 310, endLine: 310, fingerprint: fp(4), fix: "Build the path server-side.",
    trace: [
      { file: "Controllers/PostOverController.cs", line: 300, snippet: "Request.Form[\"name\"]", note: "source" },
      { file: "Controllers/PostOverController.cs", line: 305, snippet: "var path = dir + name", note: "assignment to path" },
      { file: "Controllers/PostOverController.cs", line: 310, snippet: "File.WriteAllText(path, body)", note: "sink" },
    ] },
];

const meta: PdfReportMeta = {
  project: "github.com/org/app", branch: "main", commit: "da7bc0b9f00d", committer: "ada@example.test",
  scannedAt: new Date("2026-09-29T11:23:05Z"), reportCreatedAt: new Date("2026-09-29T12:00:00Z"),
  scanxVersion: "0.1.0", scanId: 4,
};

describe("pdfDocumentModel: scan information", () => {
  it("titles the report after the project and lists the scan information", () => {
    const m = pdfDocumentModel(report(findings), meta);
    expect(m.title).toBe("github.com/org/app Scan Report");
    expect(m.info).toEqual(expect.arrayContaining([
      ["Project Name", "github.com/org/app"], ["Scan Start", "Tuesday, September 29, 2026 11:23:05 AM UTC"],
      ["Scan Time", "00h:00m:04s"], ["Files Scanned", "120"], ["Files Skipped", "3"],
      ["Report Creation Time", "Tuesday, September 29, 2026 12:00:00 PM UTC"], ["scanx Version", "0.1.0"],
      ["Scan Type", "Full"], ["Branch", "main"], ["Commit", "da7bc0b9f00d"], ["Committer", "ada@example.test"],
      ["Scan ID", "#4"], ["Result", "Failed (findings at or above High)"],
    ]));
  });

  it("omits unknown identity fields and reports a pass", () => {
    const r = report([]);
    r.failed = false;
    r.exitCode = 0;
    const m = pdfDocumentModel(r, { scannedAt: new Date("2026-01-01T00:00:00Z"), scanxVersion: "0.1.0" });
    expect(m.title).toBe("Scan Report");
    expect(m.info.map(([k]) => k)).not.toContain("Commit");
    expect(m.info).toEqual(expect.arrayContaining([["Result", "Passed (no findings at or above High)"]]));
  });

  it("lists the settings the scan ran with", () => {
    const m = pdfDocumentModel(report(findings), meta);
    expect(m.settings).toEqual(expect.arrayContaining([
      { heading: "Severity", rows: [["Included", "Critical, High, Medium, Low, Information"], ["Excluded", "None"]] },
      { heading: "Fail Threshold", rows: [["Fail on", "High and above"]] },
      { heading: "Analyzers", rows: [["Included", "secrets, sast, sca"], ["Degraded", "None"]] },
      { heading: "Result State", rows: [["Suppressed inline", "1"], ["Baselined", "0"], ["Disabled by config", "0"], ["Triaged", "0"]] },
    ]));
  });
});

describe("pdfDocumentModel: result summary", () => {
  it("distributes findings by analyzer and severity, with totals", () => {
    const m = pdfDocumentModel(report(findings), meta);
    expect(m.distribution).toEqual([
      { label: "SAST", counts: [0, 1, 2, 0, 0], total: 3 },
      { label: "SCA", counts: [1, 0, 0, 0, 0], total: 1 },
      { label: "Total", counts: [1, 1, 2, 0, 0], total: 4 },
    ]);
    expect(m.bySeverity).toEqual([["critical", 1], ["high", 1], ["medium", 2], ["low", 0], ["info", 0]]);
  });

  it("has no status distribution without scan history", () => {
    expect(pdfDocumentModel(report(findings), meta).status).toBeNull();
  });

  it("splits findings into new and recurrent against the previous scan, and counts the fixed ones", () => {
    const fixed: Finding = { ...findings[0]!, fingerprint: fp(9), startLine: 40 };
    const m = pdfDocumentModel(report(findings), { ...meta, status: { previousScanId: 3, newFingerprints: [fp(3)], fixed: [fixed] } });
    expect(m.status).toEqual({
      firstScan: false,
      rows: [
        { label: "New Issues", counts: [1, 0, 0, 0, 0], total: 1 },
        { label: "Recurrent Issues", counts: [0, 1, 2, 0, 0], total: 3 },
        { label: "Total", counts: [1, 1, 2, 0, 0], total: 4 },
      ],
      fixed: { label: "Fixed Issues", counts: [0, 0, 1, 0, 0], total: 1 },
      previous: [0, 1, 3, 0, 0],
    });
    const statuses = m.types.flatMap((t) => t.paths.map((p) => [t.ruleId, p.status]));
    expect(statuses).toContainEqual(["sca.nuget", "New"]);
    expect(statuses).toContainEqual(["cs.file-write", "Recurrent"]);
  });

  it("marks everything new on the first scan of a project", () => {
    const m = pdfDocumentModel(report(findings), { ...meta, status: { previousScanId: null, newFingerprints: [], fixed: [] } });
    expect(m.status?.firstScan).toBe(true);
    expect(m.status?.rows[0]).toEqual({ label: "New Issues", counts: [1, 1, 2, 0, 0], total: 4 });
  });

  it("summarises one row per vulnerability type, most severe first, with readable names", () => {
    const secret: Finding = { ruleId: "secrets-aws-access-key", analyzer: "secrets", severity: "critical", message: "AWS key",
      file: "a.ts", startLine: 1, endLine: 1, fingerprint: fp(20) };
    const m = pdfDocumentModel(report([...findings, secret]), meta);
    expect(m.summary.map((s) => [s.name, s.count, s.severity])).toEqual([
      ["Vulnerable NuGet Dependency", 1, "critical"],
      ["Hardcoded AWS Access Key", 1, "critical"],
      ["File Write", 1, "high"],
      ["Route Missing Authz", 2, "medium"],
    ]);
    // every summary row links to its detail section
    expect(m.summary.map((s) => s.anchor)).toEqual(m.types.map((t) => t.anchor));
  });

  it("lists root-cause groups and the most vulnerable files (critical to medium)", () => {
    const { group: _g, ...ungrouped } = findings[0]!;
    const low: Finding = { ...ungrouped, severity: "low", file: "src/other.js", fingerprint: fp(30) };
    const m = pdfDocumentModel(report([...findings, low]), meta);
    expect(m.groups).toEqual([{ title: "No global authorization guard", ruleId: "js.route-missing-authz", severity: "medium", count: 2 }]);
    expect(m.topFiles).toEqual([
      { file: "src/routes.js", count: 2 },
      { file: "Controllers/PostOverController.cs", count: 1 },
      { file: "Web/packages.config", count: 1 },
    ]);
  });
});

describe("pdfDocumentModel: scan results details", () => {
  it("gives each type its categories and recommendation, and each finding a numbered path", () => {
    const m = pdfDocumentModel(report(findings), meta);
    const fw = m.types.find((t) => t.ruleId === "cs.file-write")!;
    expect(fw.categories).toEqual(["CWE: CWE-22", "OWASP Top 10 2021: A01 Broken Access Control"]);
    expect(fw.recommendation).toBe("Build the path server-side.");
    expect(fw.paths[0]).toMatchObject({
      title: "File Write\\Path 1:", severity: "High", location: "Controllers/PostOverController.cs:310",
      detectionDate: "2026-09-29 11:23:05 UTC",
      source: { file: "Controllers/PostOverController.cs", line: 300, object: "Request.Form[\"name\"]" },
      destination: { file: "Controllers/PostOverController.cs", line: 310, object: "File.WriteAllText(path, body)" },
    });
    expect(fw.paths[0]!.description).toBe(
      "User-controlled data selects the path of a file write. Untrusted data enters at Controllers/PostOverController.cs line 300 "
      + "(Request.Form[\"name\"]) and reaches Controllers/PostOverController.cs line 310 (File.WriteAllText(path, body)) "
      + "through 1 intermediate step.",
    );
    expect(fw.paths[0]!.snippets.map((s) => [s.line, s.code, s.note])).toEqual([
      [300, "Request.Form[\"name\"]", "source"], [305, "var path = dir + name", "assignment to path"], [310, "File.WriteAllText(path, body)", "sink"],
    ]);
    const authz = m.types.find((t) => t.ruleId === "js.route-missing-authz")!;
    expect(authz.paths.map((p) => p.title)).toEqual(["Route Missing Authz\\Path 1:", "Route Missing Authz\\Path 2:"]);
  });

  it("lists all CWEs of a type on one line", () => {
    const a: Finding = { ...findings[2]!, cwe: "CWE-79", fingerprint: fp(40) };
    const b: Finding = { ...findings[2]!, cwe: "CWE-185", fingerprint: fp(41) };
    const m = pdfDocumentModel(report([a, b]), meta);
    expect(m.types[0]!.categories).toEqual(["CWE: CWE-79, CWE-185"]);
  });

  it("puts a multi-line trace snippet on one line (no stray CR / LF glyphs)", () => {
    const f: Finding = { ...findings[3]!, trace: [
      { file: "a.cs", line: 1, snippet: "x", note: "source" },
      { file: "a.cs", line: 2, snippet: "doc = new Doc()\r\n  {\r\n    Name = x\r\n  }", note: "sink" },
    ] };
    const p = pdfDocumentModel(report([f]), meta).types[0]!.paths[0]!;
    expect(p.snippets[1]!.code).toBe("doc = new Doc() { Name = x }");
    expect(p.destination!.object).toBe("doc = new Doc() { Name = x }");
    expect(p.description).toContain("(doc = new Doc() { Name = x })");
  });

  it("cuts a very long source line (minified code)", () => {
    const m = pdfDocumentModel(report([findings[0]!]), { ...meta, readLine: () => "x".repeat(1000) });
    const code = m.types[0]!.paths[0]!.snippets[0]!.code;
    expect(code).toHaveLength(301);
    expect(code.endsWith("…")).toBe(true);
  });

  it("shows the package and advisory of a dependency finding", () => {
    const m = pdfDocumentModel(report(findings), meta);
    const sca = m.types.find((t) => t.ruleId === "sca.nuget")!;
    expect(sca.paths[0]).toMatchObject({ package: "RazorEngine 3.10.0 - GHSA-ph3v-2hq5-5qfq (CVE-2021-46703)" });
  });

  it("reads the flagged source line when no trace carries it", () => {
    const m = pdfDocumentModel(report(findings), {
      ...meta, readLine: (file, line) => (file === "src/routes.js" && line === 5 ? "  app.post('/admin', handler);" : null),
    });
    const authz = m.types.find((t) => t.ruleId === "js.route-missing-authz")!;
    expect(authz.paths[0]!.snippets).toEqual([{ file: "src/routes.js", line: 5, code: "app.post('/admin', handler);" }]);
    expect(authz.paths[0]!.description).toBe("Route has no authorization guard. Found at line 5 of src/routes.js.");
    expect(authz.paths[1]!.snippets).toEqual([]);
  });

  it("lists every analyzer with its status and finding count", () => {
    const m = pdfDocumentModel(report(findings), meta);
    expect(m.analyzers).toEqual([
      { name: "secrets", status: "ok", findings: 0 }, { name: "sast", status: "ok", findings: 3 }, { name: "sca", status: "ok", findings: 1 },
    ]);
    expect(m.details).toEqual(expect.arrayContaining([["Files Scanned", "120"], ["Warnings", "2"]]));
  });
});

describe("renderPdf", () => {
  it("produces a PDF titled after the project, with links from the summary to the details", async () => {
    const pdf = await renderPdf(report(findings), meta);
    const text = pdf.toString("latin1");
    expect(text.startsWith("%PDF-")).toBe(true);
    expect(text.trimEnd().endsWith("%%EOF")).toBe(true);
    expect(text).toContain("github.com/org/app Scan Report");
    expect(text).toMatch(/\/S \/GoTo/);
  });

  it("spans several pages for a large report and survives non-Latin text", async () => {
    const many = Array.from({ length: 400 }, (_, i) => ({
      ...findings[3]!, fingerprint: fp(100 + i), startLine: i + 1, message: `Finding ${i} — “quoted” ✓ 漢字`,
    }));
    const pdf = await renderPdf(report(many), { ...meta, status: { previousScanId: 3, newFingerprints: [fp(100)], fixed: [] } });
    const pages = pdf.toString("latin1").match(/\/Type \/Page\b/g) ?? [];
    expect(pages.length).toBeGreaterThan(20);
  });
});

describe("needsNewPage (keeping a section's heading and rows together)", () => {
  const rows = (n: number, h = 20) => Array.from({ length: n }, () => h);
  it("stays on the page when the whole section fits", () => {
    expect(needsNewPage(300, 700, 60, rows(10), 3)).toBe(false);
  });
  it("moves a small section (it fits on one page) whole rather than splitting a tail off", () => {
    expect(needsNewPage(250, 700, 60, rows(10), 3)).toBe(true);
    expect(needsNewPage(59, 700, 60, [], 3)).toBe(true);
  });
  it("lets a large section start when its heading, header and the first rows fit", () => {
    expect(needsNewPage(130, 700, 60, rows(100), 3)).toBe(false);
    expect(needsNewPage(110, 700, 60, rows(100), 3)).toBe(true);
  });
});

/** Each page's drawn text, decoded from pdfkit's (deflated) content streams, in page order. */
function pageTexts(pdf: Buffer): string[] {
  const out: string[] = [];
  const raw = pdf.toString("latin1");
  const re = /stream\r?\n/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    const start = m.index + m[0].length;
    const end = raw.indexOf("endstream", start);
    let content: string;
    try { content = inflateSync(pdf.subarray(start, end)).toString("latin1"); } catch { continue; }
    if (!/\bBT\b/.test(content)) continue;
    const text = [...content.matchAll(/<([0-9a-fA-F]*)>|\((?:[^()\\]|\\.)*\)/g)]
      .map((t) => (t[1] !== undefined ? Buffer.from(t[1], "hex").toString("latin1") : t[0].slice(1, -1))).join("");
    out.push(text);
    re.lastIndex = end;
  }
  return out;
}

describe("renderPdf page breaks", () => {
  it("never splits the small 'Most Vulnerable Files' table across pages", async () => {
    const files = Array.from({ length: 10 }, (_, i) => `src/topfile-${String.fromCharCode(97 + i)}.js`);
    let splitBefore = 0;
    // Slide the table down page 2 / 3 by adding summary rows, one type at a time.
    for (let types = 1; types <= 40; types++) {
      const fs: Finding[] = Array.from({ length: types }, (_, t) => ({
        ruleId: `js.rule-${t}`, analyzer: "sast", severity: "medium", message: "m",
        file: files[t % files.length]!, startLine: 1, endLine: 1, fingerprint: fp(1000 + t),
      }) as Finding);
      for (let i = types; i < 10; i++) fs.push({ ...fs[0]!, file: files[i]!, fingerprint: fp(5000 + i) });
      const pages = pageTexts(await renderPdf(report(fs), meta));
      const at = pages.findIndex((p) => p.includes("Most Vulnerable Files"));
      expect(at).toBeGreaterThan(0);
      // A file's first page from the table heading on is its table row (the details come later).
      const rowPages = files.map((f) => pages.findIndex((p, i) => i >= at && p.includes(f)));
      if (rowPages.some((p) => p !== at)) splitBefore++;
      // No section heading is left alone at a page end: its table header is on the same page.
      for (const [head, col] of [["Result Summary", "Vulnerability Type"], ["Results Distribution By Analyzer", "Total"]]) {
        expect(pages.find((p) => p.includes(head))).toContain(col);
      }
    }
    expect(splitBefore).toBe(0);
  }, 120000);
});
