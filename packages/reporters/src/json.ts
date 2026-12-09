import { groupFindings, type Finding } from "@scanx-sec/core";
import type { Reporter, ScanReport } from "./types.js";

/**
 * A finding in the v1 JSON key order, independent of the order its analyzer
 * built the object in — so a report rebuilt from stored rows (scan history
 * export) prints byte-identically. Optional keys are omitted when undefined,
 * exactly as JSON.stringify would; metadata keeps its own key order.
 */
export function projectFinding(f: Finding): Record<string, unknown> {
  const o: Record<string, unknown> = { ruleId: f.ruleId, analyzer: f.analyzer, severity: f.severity };
  if (f.cwe !== undefined) o.cwe = f.cwe;
  if (f.owasp !== undefined) o.owasp = f.owasp;
  o.message = f.message;
  o.file = f.file;
  o.startLine = f.startLine;
  o.endLine = f.endLine;
  if (f.trace !== undefined) {
    o.trace = f.trace.map((t) => ({ file: t.file, line: t.line, snippet: t.snippet, ...(t.note !== undefined ? { note: t.note } : {}) }));
  }
  if (f.fix !== undefined) o.fix = f.fix;
  o.fingerprint = f.fingerprint;
  if (f.metadata !== undefined) o.metadata = f.metadata;
  if (f.group !== undefined) o.group = { key: f.group.key, title: f.group.title, by: f.group.by };
  return o;
}

export class JsonReporter implements Reporter {
  /**
   * Explicit projection, never a spread: the v1 JSON contract is exactly these
   * keys in this order, so new ScanReport fields cannot leak into consumers.
   */
  format(report: ScanReport): string {
    return JSON.stringify(
      {
        version: "1",
        failed: report.failed,
        exitCode: report.exitCode,
        degraded: report.degraded,
        failOn: report.failOn,
        findings: report.findings.map(projectFinding),
        // `triaged` is the one key v1 gained (additive): always present, 0 when nothing was triaged.
        stats: {
          suppressed: report.stats.suppressed, baselined: report.stats.baselined, deduped: report.stats.deduped,
          disabledByConfig: report.stats.disabledByConfig, triaged: report.stats.triaged ?? 0,
        },
        summary: report.summary,
        groups: groupFindings(report.findings).groups.map((g) => ({
          key: g.key, ruleId: g.ruleId, title: g.title, by: g.by, severity: g.severity,
          ...(g.file !== undefined ? { file: g.file } : {}),
          count: g.findings.length, fingerprints: g.findings.map((f) => f.fingerprint),
          // Locations too: two members can share a fingerprint on different lines.
          members: g.findings.map((f) => ({ fingerprint: f.fingerprint, file: f.file, startLine: f.startLine })),
        })),
      },
      null,
      2,
    );
  }
}
