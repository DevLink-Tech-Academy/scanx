import { groupFindings, SEVERITY_ORDER, type Finding, type Severity } from "@scanx-sec/core";
import type { ScanReport } from "./types.js";
import { triagedText } from "./console.js";

/** How this scan compares with the previous recorded scan of the same branch (scan history). */
export interface PdfStatus {
  /** null: the first recorded scan — every finding is new. */
  previousScanId: number | null;
  /** Fingerprints not present in the previous scan. */
  newFingerprints: string[];
  /** Findings of the previous scan that are gone from this one. */
  fixed: Finding[];
}

/** Who/what/when the report is about — none of this lives in ScanReport itself. */
export interface PdfReportMeta {
  project?: string;
  branch?: string;
  commit?: string;
  committer?: string;
  scannedAt: Date;
  /** Defaults to now. */
  reportCreatedAt?: Date;
  scanxVersion: string;
  /** History scan id, when the report was exported from scan history. */
  scanId?: number;
  status?: PdfStatus;
  /** The source line at `file:line` (relative to the scan root), for findings without a trace. */
  readLine?: (file: string, line: number) => string | null;
}

export interface PdfEndpoint { file: string; line: number; object: string }
export interface PdfSnippet { file: string; line: number; code: string; note?: string }

export interface PdfPath {
  title: string;
  severity: string;
  status?: "New" | "Recurrent";
  location: string;
  detectionDate: string;
  description: string;
  /** Package, version and advisory for a dependency finding. */
  package?: string;
  /** Only when it differs from the type's recommendation. */
  fix?: string;
  source?: PdfEndpoint;
  destination?: PdfEndpoint;
  snippets: PdfSnippet[];
}

export interface PdfTypeSection {
  anchor: string;
  name: string;
  ruleId: string;
  severity: Severity;
  categories: string[];
  recommendation?: string;
  paths: PdfPath[];
}

export interface PdfCountsRow { label: string; counts: number[]; total: number }

/** Everything the PDF prints, as plain data — the renderer only lays it out. */
export interface PdfDocumentModel {
  title: string;
  info: [string, string][];
  settings: { heading: string; rows: [string, string][] }[];
  bySeverity: [Severity, number][];
  distribution: PdfCountsRow[];
  status: null | { firstScan: boolean; rows: PdfCountsRow[]; fixed: PdfCountsRow; previous: number[] };
  summary: { anchor: string; name: string; ruleId: string; severity: Severity; count: number }[];
  groups: { title: string; ruleId: string; severity: Severity; count: number }[];
  topFiles: { file: string; count: number }[];
  types: PdfTypeSection[];
  analyzers: { name: string; status: string; findings: number }[];
  details: [string, string][];
}

const SEVERITY_LABEL: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Information" };
const WEEKDAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const two = (n: number) => String(n).padStart(2, "0");

/** "Tuesday, September 29, 2026 11:23:05 AM UTC". */
export function formatLongDate(d: Date): string {
  const h = d.getUTCHours();
  return `${WEEKDAYS[d.getUTCDay()]}, ${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}, ${d.getUTCFullYear()} `
    + `${h % 12 || 12}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())} ${h < 12 ? "AM" : "PM"} UTC`;
}
const shortDate = (d: Date) => `${d.toISOString().slice(0, 19).replace("T", " ")} UTC`;
function duration(ms: number): string {
  const s = Math.floor(ms / 1000);
  return `${two(Math.floor(s / 3600))}h:${two(Math.floor(s / 60) % 60)}m:${two(s % 60)}s`;
}

/** Words shown in capitals when a rule id is turned into a vulnerability type name. */
const ACRONYMS = new Set([
  "aes", "api", "aws", "cbc", "cors", "csp", "csrf", "cwe", "db", "des", "dns", "dos", "ecb", "el", "ftp", "gcp", "hsts", "html",
  "http", "https", "iac", "id", "idor", "io", "ip", "iv", "jndi", "json", "jwt", "ldap", "md5", "nosql", "ognl", "os", "pem", "pii",
  "redos", "rsa", "saml", "sha1", "smtp", "sql", "ssh", "ssl", "sso", "ssrf", "tls", "uri", "url", "xml", "xpath", "xss", "xxe",
]);
const ECOSYSTEMS: Record<string, string> = {
  nuget: "NuGet", npm: "npm", pypi: "PyPI", maven: "Maven", go: "Go", cargo: "Cargo", gem: "RubyGems", rubygems: "RubyGems",
  composer: "Packagist", packagist: "Packagist",
};
const OWASP_2021: Record<string, string> = {
  A01: "Broken Access Control", A02: "Cryptographic Failures", A03: "Injection", A04: "Insecure Design",
  A05: "Security Misconfiguration", A06: "Vulnerable and Outdated Components", A07: "Identification and Authentication Failures",
  A08: "Software and Data Integrity Failures", A09: "Security Logging and Monitoring Failures", A10: "Server-Side Request Forgery",
};

function typeName(f: Finding): string {
  if (f.analyzer === "sca") {
    const eco = f.ruleId.split(".")[1] ?? "";
    return `Vulnerable ${ECOSYSTEMS[eco] ?? eco} Dependency`.replace(/\s+/g, " ");
  }
  const slug = f.ruleId.replace(/^secrets-/, "").replace(/^[a-z0-9]+\./, "");
  const name = slug.split(/[-_.]/).filter(Boolean)
    .map((w) => (ACRONYMS.has(w) ? w.toUpperCase() : w[0]!.toUpperCase() + w.slice(1))).join(" ");
  return f.analyzer === "secrets" ? `Hardcoded ${name}` : name;
}

/** A type's CWEs on one line, then one line per OWASP category. */
function categories(fs: readonly Finding[]): string[] {
  const cwes = [...new Set(fs.map((f) => f.cwe).filter((c): c is string => !!c))];
  const owasp = [...new Set(fs.map((f) => f.owasp).filter((o): o is string => !!o))].map((o) => {
    const m = /^(A\d\d):(\d{4})$/.exec(o);
    return m ? `OWASP Top 10 ${m[2]}: ${m[1]}${m[2] === "2021" && OWASP_2021[m[1]!] ? ` ${OWASP_2021[m[1]!]}` : ""}` : `OWASP: ${o}`;
  });
  return [...(cwes.length > 0 ? [`CWE: ${cwes.join(", ")}`] : []), ...owasp];
}

/** Minified code can put a whole file on one line. */
const MAX_CODE = 300;
const cap = (s: string) => (s.length > MAX_CODE ? `${s.slice(0, MAX_CODE)}…` : s);

function packageDetail(f: Finding): string | undefined {
  const m = f.metadata;
  if (!m || typeof m.package !== "string") return undefined;
  let s = typeof m.version === "string" ? `${m.package} ${m.version}` : m.package;
  if (typeof m.advisory === "string") s += ` - ${m.advisory}`;
  const aliases = Array.isArray(m.aliases) ? m.aliases.filter((a): a is string => typeof a === "string") : [];
  if (aliases.length > 0) s += ` (${aliases.join(", ")})`;
  return s;
}

const countBySeverity = (fs: readonly Finding[]) => SEVERITY_ORDER.map((s) => fs.filter((f) => f.severity === s).length);
const row = (label: string, fs: readonly Finding[]): PdfCountsRow => ({ label, counts: countBySeverity(fs), total: fs.length });
const endsWithStop = (s: string) => /[.!?]$/.test(s.trim());
/** A trace snippet can span several source lines; the report shows it as one. */
const oneLine = (s: string) => s.replace(/\s+/g, " ").trim();

function describe(f: Finding): string {
  const msg = f.message.trim();
  const t = f.trace ?? [];
  if (t.length >= 2) {
    const src = t[0]!;
    const dst = t[t.length - 1]!;
    const mid = t.length - 2;
    return `${msg}${endsWithStop(msg) ? "" : "."} Untrusted data enters at ${src.file} line ${src.line} (${oneLine(src.snippet)}) `
      + `and reaches ${dst.file} line ${dst.line} (${oneLine(dst.snippet)})`
      + (mid > 0 ? ` through ${mid} intermediate step${mid === 1 ? "" : "s"}.` : ".");
  }
  return `${msg}${endsWithStop(msg) ? "" : "."} Found at line ${f.startLine} of ${f.file}.`;
}

function snippets(f: Finding, readLine: PdfReportMeta["readLine"]): PdfSnippet[] {
  if (f.trace && f.trace.length > 0) {
    const out: PdfSnippet[] = [];
    for (const s of f.trace) {
      const prev = out[out.length - 1];
      // the linker repeats a cross-file hop as "call x" then "param y": keep the callee's own note
      const code = cap(oneLine(s.snippet));
      if (prev && prev.file === s.file && prev.line === s.line && prev.code === code) {
        if (s.note !== undefined) prev.note = s.note;
        continue;
      }
      out.push({ file: s.file, line: s.line, code, ...(s.note !== undefined ? { note: s.note } : {}) });
    }
    return out;
  }
  const code = readLine?.(f.file, f.startLine);
  return code != null && code.trim() !== "" ? [{ file: f.file, line: f.startLine, code: cap(code.trim()) }] : [];
}

export function pdfDocumentModel(report: ScanReport, meta: PdfReportMeta): PdfDocumentModel {
  const { findings, summary, stats } = report;
  const failOn = SEVERITY_LABEL[report.failOn];
  const info: [string, string][] = [];
  const add = (k: string, v: string | undefined) => { if (v !== undefined && v !== "") info.push([k, v]); };
  add("Project Name", meta.project);
  add("Scan Start", formatLongDate(meta.scannedAt));
  add("Scan Time", duration(summary.durationMs));
  add("Files Scanned", String(summary.filesScanned));
  add("Files Skipped", String(summary.filesSkipped));
  add("Report Creation Time", formatLongDate(meta.reportCreatedAt ?? new Date()));
  add("scanx Version", meta.scanxVersion);
  add("Scan Type", "Full");
  add("Branch", meta.branch);
  add("Commit", meta.commit);
  add("Committer", meta.committer);
  if (meta.scanId !== undefined) add("Scan ID", `#${meta.scanId}`);
  add("Result", report.failed
    ? `Failed (findings at or above ${failOn})`
    : report.exitCode === 2 ? "Failed (scanner degraded, --strict)" : `Passed (no findings at or above ${failOn})`);

  const analyzerNames = Object.keys(summary.analyzerStatus);
  const degraded = analyzerNames.filter((a) => summary.analyzerStatus[a] === "degraded");
  const settings = [
    { heading: "Severity", rows: [["Included", SEVERITY_ORDER.map((s) => SEVERITY_LABEL[s]).join(", ")], ["Excluded", "None"]] as [string, string][] },
    { heading: "Fail Threshold", rows: [["Fail on", `${failOn} and above`]] as [string, string][] },
    { heading: "Analyzers", rows: [["Included", analyzerNames.join(", ") || "None"], ["Degraded", degraded.join(", ") || "None"]] as [string, string][] },
    { heading: "Result State", rows: [
      ["Suppressed inline", String(stats.suppressed)], ["Baselined", String(stats.baselined)], ["Disabled by config", String(stats.disabledByConfig)],
      ["Triaged", triagedText(report)],
    ] as [string, string][] },
    // Only under `--config`: what the scanned repository opted out of on its own.
    ...(summary.repoExcludes !== undefined
      ? [{ heading: "Repository Excludes", rows: [["Added by repo", summary.repoExcludes.join(", ") || "None"]] as [string, string][] }]
      : []),
  ];

  const byAnalyzer = new Map<string, Finding[]>();
  for (const f of findings) byAnalyzer.set(f.analyzer, [...(byAnalyzer.get(f.analyzer) ?? []), f]);
  const distribution = [...byAnalyzer.keys()].sort().map((a) => row(a.toUpperCase(), byAnalyzer.get(a)!));
  distribution.push(row("Total", findings));

  let status: PdfDocumentModel["status"] = null;
  let isNew: ((f: Finding) => boolean) | null = null;
  if (meta.status) {
    const fresh = new Set(meta.status.newFingerprints);
    const first = meta.status.previousScanId === null;
    isNew = (f) => first || fresh.has(f.fingerprint);
    const recurrent = findings.filter((f) => !isNew!(f));
    const fixed = row("Fixed Issues", meta.status.fixed);
    status = {
      firstScan: first,
      rows: [row("New Issues", findings.filter(isNew)), row("Recurrent Issues", recurrent), row("Total", findings)],
      fixed,
      previous: countBySeverity(recurrent).map((n, i) => n + fixed.counts[i]!),
    };
  }

  // Vulnerability types: most severe first, then most frequent, then first seen.
  const rank = (s: Severity) => SEVERITY_ORDER.indexOf(s);
  const byRule = new Map<string, Finding[]>();
  for (const f of findings) byRule.set(f.ruleId, [...(byRule.get(f.ruleId) ?? []), f]);
  const ruleOrder = [...byRule.entries()]
    .map(([ruleId, fs], i) => ({ ruleId, fs, i, sev: fs.reduce((b, f) => (rank(f.severity) < rank(b) ? f.severity : b), fs[0]!.severity) }))
    .sort((a, b) => rank(a.sev) - rank(b.sev) || b.fs.length - a.fs.length || a.i - b.i);

  const scanned = shortDate(meta.scannedAt);
  const types: PdfTypeSection[] = ruleOrder.map(({ ruleId, fs, sev }, n) => {
    const name = typeName(fs[0]!);
    const recommendation = fs.find((f) => f.fix !== undefined)?.fix;
    const sorted = fs.map((f, i) => ({ f, i })).sort((a, b) => rank(a.f.severity) - rank(b.f.severity) || a.i - b.i).map(({ f }) => f);
    const paths = sorted.map((f, i): PdfPath => {
      const p: PdfPath = {
        title: `${name}\\Path ${i + 1}:`, severity: SEVERITY_LABEL[f.severity], location: `${f.file}:${f.startLine}`,
        detectionDate: scanned, description: describe(f), snippets: snippets(f, meta.readLine),
      };
      if (isNew) p.status = isNew(f) ? "New" : "Recurrent";
      const pkg = packageDetail(f);
      if (pkg !== undefined) p.package = pkg;
      if (f.fix !== undefined && f.fix !== recommendation) p.fix = f.fix;
      const t = f.trace ?? [];
      if (t.length >= 2) {
        const [src, dst] = [t[0]!, t[t.length - 1]!];
        p.source = { file: src.file, line: src.line, object: oneLine(src.snippet) };
        p.destination = { file: dst.file, line: dst.line, object: oneLine(dst.snippet) };
      }
      return p;
    });
    return {
      anchor: `type-${n + 1}`, name, ruleId, severity: sev, categories: categories(fs),
      ...(recommendation !== undefined ? { recommendation } : {}), paths,
    };
  });

  const fileCounts = new Map<string, number>();
  for (const f of findings) if (rank(f.severity) <= rank("medium")) fileCounts.set(f.file, (fileCounts.get(f.file) ?? 0) + 1);
  const topFiles = [...fileCounts.entries()].map(([file, count]) => ({ file, count }))
    .sort((a, b) => b.count - a.count || a.file.localeCompare(b.file)).slice(0, 10);

  const groups = groupFindings(findings).groups.map((g) => ({
    title: g.file !== undefined ? `${g.title} - ${g.file}` : g.title, ruleId: g.ruleId, severity: g.severity, count: g.findings.length,
  }));

  return {
    title: meta.project ? `${meta.project} Scan Report` : "Scan Report",
    info,
    settings,
    bySeverity: SEVERITY_ORDER.map((s, i): [Severity, number] => [s, countBySeverity(findings)[i]!]),
    distribution,
    status,
    summary: types.map((t) => ({ anchor: t.anchor, name: t.name, ruleId: t.ruleId, severity: t.severity, count: t.paths.length })),
    groups,
    topFiles,
    types,
    analyzers: analyzerNames.map((a) => ({ name: a, status: summary.analyzerStatus[a]!, findings: byAnalyzer.get(a)?.length ?? 0 })),
    details: [
      ["Files Scanned", String(summary.filesScanned)],
      ["Files Skipped", String(summary.filesSkipped)],
      ["Files Errored", String(summary.filesErrored)],
      ["Scan Time", duration(summary.durationMs)],
      ["Warnings", String(summary.warnings.length)],
      ["Duplicates Merged", String(stats.deduped)],
    ],
  };
}

// ---------------------------------------------------------------- rendering

const COLOR = {
  heading: "#2E86C1", wordmark: "#1F3864", accent: "#E4566B", text: "#000000", muted: "#7F7F7F", link: "#0563C1",
  headFill: "#BDD7EE", rowFill: "#DDEBF7", boxFill: "#EAF2FA", codeFill: "#FFFFFF", rule: "#D9D9D9", tableLine: "#D0D0D0",
  barNew: "#7FD3FF", barPrevious: "#F2F27A",
};
const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#A50021", high: "#E3564A", medium: "#F0A020", low: "#B8A000", info: "#7F7F7F",
};

const REPLACEMENTS: Record<string, string> = {
  "‘": "'", "’": "'", "“": '"', "”": '"', "–": "-", "—": "-", "…": "...", " ": " ",
  "→": "->",
};

/** The built-in fonts only cover Latin-1: map common punctuation, replace the rest with "?". */
function safe(s: string): string {
  return s.replace(/[^\x09\x0A\x0D\x20-\x7E\xA1-\xFF]/g, (c) => REPLACEMENTS[c] ?? "?");
}

type Doc = PDFKit.PDFDocument;
interface Cell { text: string; color?: string; bold?: boolean; goTo?: string; underline?: boolean; align?: "left" | "center" | "right"; fill?: string }
type CellIn = string | Cell;
interface TableRow { cells: CellIn[]; fill?: string; bold?: boolean; fontSize?: number }

const LEFT = 50;
const PAD = 4;

function bottom(doc: Doc): number {
  return doc.page.height - doc.page.margins.bottom;
}
function ensure(doc: Doc, h: number): void {
  if (doc.y + h > bottom(doc)) doc.addPage();
}
function contentWidth(doc: Doc): number {
  return doc.page.width - doc.page.margins.left - doc.page.margins.right;
}

/** Rows of a table kept with its heading: a section never starts with fewer on its first page. */
const MIN_ROWS_TOGETHER = 3;
/** Content kept below any heading, so no page ends with a heading alone (about three body lines). */
const HEADING_FOLLOW = 36;
/** Helvetica's line height with gap per point of font size (1.156), rounded up. */
const LINE = 1.2;

/**
 * Whether a section — `lead` (its heading, subtitle and table header) then
 * rows of `rowHeights` — must start on a new page, given `remaining` space on
 * this one and `pageHeight` on an empty one. A section that fits on one page
 * is never split (no stray one- or two-row tail on the next page); a longer one
 * starts here only when its lead and first `minRows` rows fit.
 */
export function needsNewPage(remaining: number, pageHeight: number, lead: number, rowHeights: number[], minRows: number): boolean {
  const sum = (hs: number[]) => hs.reduce((s, h) => s + h, 0);
  const total = lead + sum(rowHeights);
  if (total <= remaining) return false;
  if (total <= pageHeight) return true;
  return lead + sum(rowHeights.slice(0, minRows)) > remaining;
}

/** The height `heading()` takes (the space above it, its line, the space below), estimated from the current font. */
function headingLead(doc: Doc, size: number, space = 0.8): number {
  return doc.currentLineHeight(true) * space + size * LINE * 1.3;
}

/** Starts a new page when a section of `lead` plus this table would split badly (see needsNewPage). */
function keepTogether(doc: Doc, lead: number, widths: number[], rows: TableRow[], header?: TableRow): void {
  const head = header ? measureRow(doc, widths, header) : 0;
  const heights = rows.map((r) => measureRow(doc, widths, r));
  const top = doc.page.margins.top;
  if (needsNewPage(bottom(doc) - doc.y, bottom(doc) - top, lead + head, heights, MIN_ROWS_TOGETHER)) doc.addPage();
}

function heading(doc: Doc, text: string, size: number, opts: { center?: boolean; space?: number; destination?: string } = {}): void {
  ensure(doc, Math.max(size * 3, headingLead(doc, size, opts.space) + HEADING_FOLLOW));
  doc.moveDown(opts.space ?? 0.8);
  doc.font("Helvetica").fontSize(size).fillColor(COLOR.heading)
    .text(safe(text), LEFT, doc.y, { width: contentWidth(doc), align: opts.center ? "center" : "left", ...(opts.destination ? { destination: opts.destination } : {}) });
  doc.fillColor(COLOR.text).moveDown(0.3);
}

function hr(doc: Doc): void {
  doc.moveTo(LEFT, doc.y).lineTo(LEFT + contentWidth(doc), doc.y).lineWidth(0.8).strokeColor(COLOR.rule).stroke();
  doc.moveDown(0.5);
}

/** Two-column label / value list without fills (the report's cover). */
function keyValues(doc: Doc, rows: [string, string][], labelWidth = 140, size = 10): void {
  const w = contentWidth(doc) - labelWidth;
  for (const [k, v] of rows) {
    doc.font("Helvetica").fontSize(size);
    const h = Math.max(doc.heightOfString(safe(v), { width: w }), doc.heightOfString(safe(k), { width: labelWidth - 6 }));
    ensure(doc, h);
    const y = doc.y;
    doc.fillColor(COLOR.text).text(safe(k), LEFT, y, { width: labelWidth - 6 });
    doc.text(safe(v), LEFT + labelWidth, y, { width: w });
    doc.y = y + h + 1;
  }
}

const cell = (c: CellIn): Cell => (typeof c === "string" ? { text: c } : c);

/** A table row's drawn height (its tallest cell plus padding). */
function measureRow(doc: Doc, widths: number[], r: TableRow): number {
  let h = 0;
  r.cells.forEach((c0, i) => {
    const c = cell(c0);
    doc.font(c.bold || r.bold ? "Helvetica-Bold" : "Helvetica").fontSize(r.fontSize ?? 9.5);
    h = Math.max(h, doc.heightOfString(safe(c.text) || " ", { width: widths[i]! - 2 * PAD }));
  });
  return h + 2 * PAD;
}

/**
 * A table of filled cells separated by white gaps; rows split across pages
 * never — a row that does not fit starts a new page, where `header` repeats.
 */
function table(doc: Doc, widths: number[], rows: TableRow[], header?: TableRow, opts: { grid?: boolean } = {}): void {
  const draw = (r: TableRow) => {
    const h = measureRow(doc, widths, r);
    if (doc.y + h > bottom(doc)) {
      doc.addPage();
      if (header && r !== header) draw(header);
    }
    const y = doc.y;
    let x = LEFT;
    r.cells.forEach((c0, i) => {
      const c = cell(c0);
      const w = widths[i]!;
      const fill = c.fill ?? r.fill;
      if (opts.grid) {
        // ruled cells (summary tables), no white gaps
        if (fill) doc.rect(x, y, w, h).fill(fill);
        doc.rect(x, y, w, h).lineWidth(0.5).strokeColor(COLOR.tableLine).stroke();
      } else if (fill) doc.rect(x, y, w - 1.5, h - 1.5).fill(fill);
      doc.font(c.bold || r.bold ? "Helvetica-Bold" : "Helvetica").fontSize(r.fontSize ?? 9.5).fillColor(c.color ?? COLOR.text)
        .text(safe(c.text), x + PAD, y + PAD, {
          width: w - 2 * PAD, align: c.align ?? "left",
          ...(c.goTo ? { goTo: c.goTo, underline: true } : c.underline ? { underline: true } : {}),
        });
      x += w;
    });
    doc.fillColor(COLOR.text);
    doc.x = LEFT;
    doc.y = y + h;
  };
  if (header) draw(header);
  for (const r of rows) draw(r);
}

/** A severity-counts table's widths, rows and header. */
function countsLayout(doc: Doc, rows: PdfCountsRow[], labelHeader = ""): { widths: number[]; rows: TableRow[]; header: TableRow } {
  const w = contentWidth(doc);
  const label = w * 0.25;
  const col = (w - label) / 6;
  const header: TableRow = {
    cells: [labelHeader, ...SEVERITY_ORDER.map((s) => ({ text: SEVERITY_LABEL[s], align: "center" as const })), { text: "Total", align: "center" }],
    fill: COLOR.headFill, fontSize: 10.5,
  };
  return {
    widths: [label, col, col, col, col, col, col],
    rows: rows.map((r) => ({
      cells: [
        { text: r.label, fill: COLOR.headFill },
        ...r.counts.map((n) => ({ text: String(n), align: "center" as const })),
        { text: String(r.total), align: "center" },
      ],
      fill: COLOR.rowFill, fontSize: 10.5,
    })),
    header,
  };
}

function countsTable(doc: Doc, rows: PdfCountsRow[], labelHeader = ""): void {
  const t = countsLayout(doc, rows, labelHeader);
  table(doc, t.widths, t.rows, t.header);
}

/** Bars per severity: this scan, and the previous scan when history knows it. */
function barChart(doc: Doc, current: number[], previous: number[] | null): void {
  const w = contentWidth(doc);
  const h = 150;
  ensure(doc, h + 70);
  doc.moveDown(1);
  const top = doc.y + 20;
  const plotLeft = LEFT + 30;
  const plotWidth = w - 150;
  const max = Math.max(1, ...current, ...(previous ?? []));
  // a round axis step (1, 2 or 5 times a power of ten) giving at most six gridlines
  const mag = 10 ** Math.floor(Math.log10(max));
  const step = [1, 2, 5, 10].map((k) => k * mag).find((s) => max / s <= 6) ?? 10 * mag;
  const ceil = Math.ceil(max / step) * step;
  const y = (v: number) => top + h - (v / ceil) * h;
  doc.rect(LEFT, top - 16, w, h + 42).lineWidth(0.6).strokeColor(COLOR.tableLine).stroke();
  doc.font("Helvetica").fontSize(7).fillColor(COLOR.text);
  for (let v = 0; v <= ceil; v += step) {
    doc.moveTo(plotLeft, y(v)).lineTo(plotLeft + plotWidth, y(v)).lineWidth(0.4).strokeColor("#EEEEEE").stroke();
    doc.text(String(v), LEFT + 2, y(v) - 3, { width: 24, align: "right" });
  }
  doc.moveTo(plotLeft, top + h).lineTo(plotLeft + plotWidth, top + h).lineWidth(0.6).strokeColor(COLOR.muted).stroke();
  const slot = plotWidth / SEVERITY_ORDER.length;
  const bar = slot * (previous ? 0.3 : 0.45);
  SEVERITY_ORDER.forEach((s, i) => {
    const x0 = plotLeft + i * slot + slot * 0.15;
    const cur = current[i]!;
    if (cur > 0) doc.rect(x0, y(cur), bar, top + h - y(cur)).fillAndStroke(COLOR.barNew, "#4AA8D8");
    doc.fillColor(COLOR.text).text(String(cur), x0, y(cur) - 9, { width: bar, align: "center" });
    if (previous) {
      const p = previous[i]!;
      if (p > 0) doc.rect(x0 + bar, y(p), bar, top + h - y(p)).fillAndStroke(COLOR.barPrevious, "#C8C850");
      doc.fillColor(COLOR.text).text(String(p), x0 + bar, y(p) - 9, { width: bar, align: "center" });
    }
    doc.fillColor(COLOR.text).text(SEVERITY_LABEL[s], plotLeft + i * slot, top + h + 5, { width: slot, align: "center" });
  });
  const lx = plotLeft + plotWidth + 20;
  doc.rect(lx, top + 30, 8, 8).fill(COLOR.barNew);
  doc.fillColor(COLOR.heading).text("This Scan", lx + 12, top + 30);
  if (previous) {
    doc.rect(lx, top + 44, 8, 8).fill(COLOR.barPrevious);
    doc.fillColor(COLOR.heading).text("Previous Scan", lx + 12, top + 44);
  }
  doc.fillColor(COLOR.text);
  doc.x = LEFT;
  doc.y = top + h + 34;
}

function renderPath(doc: Doc, p: PdfPath): void {
  const w = contentWidth(doc);
  ensure(doc, 90);
  doc.moveDown(0.6);
  doc.font("Helvetica-Bold").fontSize(10).fillColor(COLOR.text).text(safe(p.title), LEFT, doc.y, { width: w });
  const kv: [string, string][] = [["Severity", p.severity]];
  if (p.status) kv.push(["Status", p.status]);
  kv.push(["Location", p.location], ["Detection Date", p.detectionDate]);
  if (p.package) kv.push(["Package", p.package]);
  table(doc, [w * 0.18, w * 0.82], kv.map(([k, v]) => ({ cells: [k, k === "Severity" ? { text: v, color: severityColor(v) } : v], fill: COLOR.headFill })));
  doc.moveDown(0.4);
  doc.font("Helvetica").fontSize(9.5).fillColor(COLOR.text).text(safe(p.description), LEFT, doc.y, { width: w });
  if (p.fix) doc.moveDown(0.2).font("Helvetica-Bold").text("Fix: ", { continued: true }).font("Helvetica").text(safe(p.fix));
  if (p.source && p.destination) {
    doc.moveDown(0.4);
    const cw = [w * 0.16, w * 0.42, w * 0.42];
    table(doc, cw, [
      { cells: [{ text: "File", fill: COLOR.headFill }, p.source.file, p.destination.file], fill: COLOR.rowFill },
      { cells: [{ text: "Line", fill: COLOR.headFill }, String(p.source.line), String(p.destination.line)], fill: COLOR.rowFill },
      { cells: [{ text: "Object", fill: COLOR.headFill }, p.source.object, p.destination.object], fill: COLOR.rowFill },
    ], { cells: ["", "Source", "Destination"], fill: COLOR.headFill });
  }
  if (p.snippets.length > 0) renderSnippets(doc, p.snippets);
}

/** "Code Snippet" box: each step's file, then its line in a code panel. */
function renderSnippets(doc: Doc, steps: PdfSnippet[]): void {
  const w = contentWidth(doc);
  doc.moveDown(0.5);
  ensure(doc, 60);
  const box = (y0: number, y1: number) => doc.rect(LEFT, y0, w, y1 - y0).fill(COLOR.boxFill);
  let y = doc.y;
  box(y, y + 18);
  doc.font("Helvetica").fontSize(9.5).fillColor(COLOR.text).text("Code Snippet", LEFT + PAD, y + 4);
  y += 18;
  steps.forEach((s, i) => {
    doc.font("Helvetica").fontSize(9);
    const fileH = doc.heightOfString(safe(s.file), { width: w - 110 });
    doc.font("Courier").fontSize(8.5);
    const code = `....\n${s.line}.  ${s.code}`;
    const codeH = doc.heightOfString(safe(code), { width: w - 40 });
    const need = fileH + codeH + 26 + (s.note ? 12 : 0) + (i < steps.length - 1 ? 12 : 0);
    if (y + need > bottom(doc)) { doc.addPage(); y = doc.y; }
    box(y, y + need);
    doc.font("Helvetica").fontSize(9).fillColor(COLOR.text).text("File Name", LEFT + PAD, y + 4, { width: 100 });
    doc.text(safe(s.file), LEFT + 106, y + 4, { width: w - 110 });
    let cy = y + 4 + fileH + 2;
    if (s.note) {
      doc.fillColor(COLOR.muted).text(safe(s.note), LEFT + 106, cy, { width: w - 110 });
      cy += 12;
    }
    doc.rect(LEFT + 16, cy + 2, w - 32, codeH + 10).fill(COLOR.codeFill);
    doc.font("Courier").fontSize(8.5).fillColor(COLOR.text).text(safe(code), LEFT + 22, cy + 7, { width: w - 40 });
    y = cy + codeH + 16;
    if (i < steps.length - 1) {
      doc.font("Helvetica").fontSize(8).fillColor(COLOR.muted).text("v", LEFT, y - 2, { width: w, align: "center" });
      y += 12;
    }
  });
  doc.fillColor(COLOR.text);
  doc.x = LEFT;
  doc.y = y + 4;
}

function severityColor(label: string): string {
  const s = (Object.keys(SEVERITY_LABEL) as Severity[]).find((k) => SEVERITY_LABEL[k] === label);
  return s ? SEVERITY_COLOR[s] : COLOR.text;
}

/** Renders the report as a PDF. pdfkit is imported lazily so scans that never ask for one never load it. */
export async function renderPdf(report: ScanReport, meta: PdfReportMeta): Promise<Buffer> {
  const { default: PDFDocument } = await import("pdfkit");
  const m = pdfDocumentModel(report, meta);
  const doc = new PDFDocument({
    size: "A4", margins: { top: 60, bottom: 55, left: LEFT, right: LEFT }, bufferPages: true,
    info: { Title: m.title, Creator: `scanx ${meta.scanxVersion}` },
  });
  const chunks: Buffer[] = [];
  doc.on("data", (c: Buffer) => chunks.push(c));
  const done = new Promise<Buffer>((resolve, reject) => {
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
  });
  const w = contentWidth(doc);

  // Scan information and settings
  doc.font("Helvetica").fontSize(22).fillColor(COLOR.heading).text(safe(m.title), LEFT, doc.y, { width: w, align: "center" });
  doc.moveDown(0.3);
  hr(doc);
  keyValues(doc, m.info);
  doc.moveDown(0.5);
  hr(doc);
  heading(doc, "Scan Settings", 18, { center: true, space: 0.3 });
  for (const s of m.settings) {
    ensure(doc, 40);
    doc.font("Helvetica-Bold").fontSize(10).fillColor(COLOR.text).text(safe(s.heading), LEFT, doc.y, { underline: true });
    for (const [k, v] of s.rows) {
      const y = doc.y;
      doc.font("Helvetica").fontSize(10).text(`${safe(k)}:`, LEFT + 16, y, { width: 104 });
      const h = doc.heightOfString(safe(v), { width: w - 130 });
      doc.text(safe(v), LEFT + 130, y, { width: w - 130 });
      doc.y = y + h;
    }
  }

  // Result summary
  doc.addPage();
  if (m.status) {
    heading(doc, "Results Distribution By Status", 18, { space: 0 });
    if (m.status.firstScan) doc.font("Helvetica").fontSize(8).text("First recorded scan of the project");
    doc.moveDown(0.3);
    countsTable(doc, m.status.rows);
    doc.moveDown(0.8);
    countsTable(doc, [m.status.fixed]);
    barChart(doc, m.bySeverity.map(([, n]) => n), m.status.previous);
  } else {
    heading(doc, "Results Distribution By Severity", 18, { space: 0 });
    barChart(doc, m.bySeverity.map(([, n]) => n), null);
  }
  // Each section below keeps its heading with its table (keepTogether): a small
  // table moves whole to the next page instead of leaving a one- or two-row tail there.
  const byAnalyzer = countsLayout(doc, m.distribution);
  keepTogether(doc, headingLead(doc, 18), byAnalyzer.widths, byAnalyzer.rows, byAnalyzer.header);
  heading(doc, "Results Distribution By Analyzer", 18);
  table(doc, byAnalyzer.widths, byAnalyzer.rows, byAnalyzer.header);

  const three = [w * 0.6, w * 0.2, w * 0.2];
  if (m.summary.length === 0) {
    heading(doc, "Result Summary", 18);
    doc.font("Helvetica").fontSize(10).text("No findings.");
  } else {
    const rows: TableRow[] = m.summary.map((s) => ({
      cells: [
        { text: s.name, goTo: s.anchor, color: COLOR.link },
        { text: String(s.count), align: "center" },
        { text: SEVERITY_LABEL[s.severity], align: "center", color: SEVERITY_COLOR[s.severity] },
      ],
    }));
    const header: TableRow = { cells: [{ text: "Vulnerability Type", align: "center" }, { text: "Occurrences", align: "center" }, { text: "Severity", align: "center" }], fontSize: 10.5 };
    keepTogether(doc, headingLead(doc, 18), three, rows, header);
    heading(doc, "Result Summary", 18);
    table(doc, three, rows, header, { grid: true });
  }

  if (m.groups.length > 0) {
    const note = "Findings that share one fix, for example a missing global guard.";
    const rows: TableRow[] = m.groups.map((g) => ({
      cells: [
        `${g.title}\n${g.ruleId}`,
        { text: String(g.count), align: "center" },
        { text: SEVERITY_LABEL[g.severity], align: "center", color: SEVERITY_COLOR[g.severity] },
      ],
    }));
    const header: TableRow = { cells: [{ text: "Group", align: "center" }, { text: "Occurrences", align: "center" }, { text: "Severity", align: "center" }], fill: "#F2F2F2", fontSize: 10.5 };
    keepTogether(doc, headingLead(doc, 18) + 9 * LINE * 1.3, three, rows, header);
    heading(doc, "Root-Cause Groups", 18);
    doc.font("Helvetica").fontSize(9).fillColor(COLOR.text).text(note, LEFT, doc.y, { width: w });
    doc.moveDown(0.3);
    table(doc, three, rows, header, { grid: true });
  }

  if (m.topFiles.length > 0) {
    const widths = [w * 0.8, w * 0.2];
    const rows: TableRow[] = m.topFiles.map((f) => ({ cells: [f.file, { text: String(f.count), align: "center" }] }));
    const header: TableRow = { cells: [{ text: "File Name", align: "center" }, { text: "Issues Found", align: "center" }], fill: "#F2F2F2", fontSize: 10.5 };
    keepTogether(doc, headingLead(doc, 18) + 12 * LINE * 1.3, widths, rows, header);
    heading(doc, `${m.topFiles.length} Most Vulnerable Files`, 18);
    doc.font("Helvetica").fontSize(12).fillColor(COLOR.text).text("Critical, High and Medium Vulnerabilities");
    doc.moveDown(0.3);
    table(doc, widths, rows, header, { grid: true });
  }

  // Scan results details
  if (m.types.length > 0) {
    doc.addPage();
    heading(doc, "Scan Results Details", 20, { space: 0 });
    for (const t of m.types) {
      heading(doc, t.name, 15, { destination: t.anchor, space: 1 });
      doc.font("Helvetica").fontSize(8.5).fillColor(COLOR.muted).text(`Rule: ${safe(t.ruleId)}`, LEFT, doc.y);
      if (t.categories.length > 0) {
        doc.moveDown(0.4).font("Helvetica").fontSize(10).fillColor(COLOR.heading).text("Categories");
        doc.fillColor(COLOR.text).fontSize(9.5);
        for (const c of t.categories) doc.text(safe(c));
      }
      if (t.recommendation) {
        doc.moveDown(0.4).font("Helvetica").fontSize(10).fillColor(COLOR.heading).text("General Recommendations");
        doc.fillColor(COLOR.text).fontSize(9.5).text(safe(t.recommendation), LEFT, doc.y, { width: w });
      }
      for (const p of t.paths) renderPath(doc, p);
      doc.moveDown(0.6);
      hr(doc);
    }
  }

  // Analyzers and scan details
  doc.addPage();
  heading(doc, "Analyzers", 18, { space: 0 });
  table(doc, [w / 3, w / 3, w / 3], m.analyzers.map((a) => ({
    cells: [a.name, { text: a.status, align: "center" }, { text: String(a.findings), align: "center" }], fill: "#F7F7F7",
  })), { cells: [{ text: "Analyzer", align: "center", bold: true }, { text: "Status", align: "center", bold: true }, { text: "Findings", align: "center", bold: true }], fill: "#F7F7F7", fontSize: 11 });
  heading(doc, "Scan Details", 18);
  keyValues(doc, m.details);

  // Header and footer on every page
  const range = doc.bufferedPageRange();
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    const saved = doc.page.margins.bottom;
    doc.page.margins.bottom = 0;
    const markW = 70;
    const mx = doc.page.width - LEFT - markW;
    doc.font("Helvetica-Bold").fontSize(17).fillColor(COLOR.wordmark).text("scan", mx, 22, { continued: true, lineBreak: false })
      .fillColor(COLOR.accent).text("x", { lineBreak: false });
    doc.font("Times-Roman").fontSize(8).fillColor(COLOR.text)
      .text(`PAGE ${i + 1} OF ${range.count}`, LEFT, doc.page.height - 35, { width: w, align: "center", lineBreak: false });
    doc.page.margins.bottom = saved;
  }
  doc.end();
  return done;
}
