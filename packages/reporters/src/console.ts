import pc from "picocolors";
import type { Reporter, ScanReport } from "./types.js";
import { groupFindings, type Finding, type FindingGroup, type Severity, type TraceStep } from "@scanx-sec/core";
import { dispatchCandidates } from "./dispatch.js";

const SEV_COLOR: Record<Severity, (s: string) => string> = {
  critical: pc.red, high: pc.red, medium: pc.yellow, low: pc.blue, info: pc.dim,
};

interface AiMetadata { verdict: string; confidence: number; rationale: string }

/** `finding.metadata.ai` is untyped `unknown` at this layer (reporters does not
 * depend on @scanx-sec/ai) — a minimal runtime shape check, not a full parse. */
function asAiMetadata(v: unknown): AiMetadata | undefined {
  if (!v || typeof v !== "object") return undefined;
  const o = v as Record<string, unknown>;
  if (typeof o.verdict === "string" && typeof o.confidence === "number" && typeof o.rationale === "string") {
    return { verdict: o.verdict, confidence: o.confidence, rationale: o.rationale };
  }
  return undefined;
}

/**
 * Collapses a trace step that repeats the previous step's LOCATION AND TEXT
 * into one line, keeping the later (callee-side) note.
 *
 * The interprocedural linker splices two steps at each cross-file hop: the
 * caller-side `call <name>` label and the callee's own `param <name>` entry
 * step, both built from the same callee node — same file, same line, same
 * snippet. Printed as written they read as the reader having lost their place.
 * Only an exact file+line+snippet repeat collapses, so two genuinely distinct
 * hops that merely share a line are both kept.
 *
 * WHICH NOTE SURVIVES: the later one. At the hop above that is `param id`,
 * which says what the value BECOMES inside the callee; `call getById` only
 * restates the previous line's `argument 0 of getById`.
 */
function collapseTrace(trace: TraceStep[]): TraceStep[] {
  const out: TraceStep[] = [];
  for (const step of trace) {
    const prev = out[out.length - 1];
    if (prev && prev.file === step.file && prev.line === step.line && prev.snippet === step.snippet) {
      out[out.length - 1] = step.note ? step : prev;
      continue;
    }
    out.push(step);
  }
  return out;
}

/** `3 (false positive 2, accepted risk 1)`, or `0` when nothing was triaged. */
export function triagedText(report: ScanReport): string {
  const n = report.stats.triaged ?? 0;
  if (n === 0) return "0";
  const t = report.summary.triage ?? { falsePositive: 0, acceptedRisk: 0 };
  return `${n} (false positive ${t.falsePositive}, accepted risk ${t.acceptedRisk})`;
}

export class ConsoleReporter implements Reporter {
  format(report: ScanReport): string {
    const lines: string[] = [];
    // Findings of a root-cause group print together, once, at the first member's
    // position; every member is still listed.
    const { groups } = groupFindings(report.findings);
    const byKey = new Map(groups.map((g) => [g.key, g]));
    const printed = new Set<string>();
    for (const f of report.findings) {
      const g = f.group ? byKey.get(f.group.key) : undefined;
      if (!g) { lines.push(...this.findingLines(f)); continue; }
      if (printed.has(g.key)) continue;
      printed.add(g.key);
      lines.push(...this.groupLines(g));
    }
    const s = report.summary;
    lines.push(pc.dim(`scanned ${s.filesScanned} files in ${s.durationMs}ms ` +
      `(skipped: ${s.filesSkipped}, errored: ${s.filesErrored}, ` +
      `deduped: ${report.stats.deduped}, baselined: ${report.stats.baselined}, ` +
      `suppressed: ${report.stats.suppressed}, disabled: ${report.stats.disabledByConfig})`));
    const triaged = triagedText(report);
    if (triaged !== "0") lines.push(pc.dim(`Triaged: ${triaged}`));
    for (const w of s.warnings) lines.push(pc.yellow(`warning: ${w}`));
    if (groups.length > 0) {
      const members = groups.reduce((n, g) => n + g.findings.length, 0);
      lines.push(pc.dim(`${members} in ${groups.length} root-cause group${groups.length === 1 ? "" : "s"}`));
    }
    lines.push(this.verdict(report));
    return lines.join("\n");
  }

  private findingLines(f: Finding): string[] {
    const lines: string[] = [];
    // A fan-out finding was linked by name across N same-name callees, not
    // resolved exactly: say so where the reader decides how much to trust it.
    const dispatch = dispatchCandidates(f.metadata);
    lines.push(
      `${SEV_COLOR[f.severity](f.severity.toUpperCase().padEnd(8))} ${f.file}:${f.startLine}  ${pc.bold(f.ruleId)}` +
      (dispatch !== undefined ? pc.dim(` [dispatch: ${dispatch} candidates]`) : ""),
    );
    lines.push(`         ${f.message}${f.cwe ? ` (${f.cwe})` : ""}`);
    if (f.fix) lines.push(`         fix: ${f.fix}`);
    lines.push(...this.detailLines(f));
    lines.push("");
    return lines;
  }

  /** A finding's own trace and AI verdict — shown for ungrouped findings and for every group member. */
  private detailLines(f: Finding): string[] {
    const lines: string[] = [];
    if (f.trace?.length)
      for (const step of collapseTrace(f.trace))
        lines.push(
          `           ${step.file}:${step.line}  ${step.snippet}` +
          (step.note ? pc.dim(`  · ${step.note}`) : ""),
        );
    const ai = asAiMetadata(f.metadata?.ai);
    if (ai) lines.push(`     ai: ${ai.verdict} (${ai.confidence.toFixed(2)}) — ${ai.rationale.slice(0, 120)}`);
    return lines;
  }

  /** One heading per root cause, then every member's location (and its message when it differs). */
  private groupLines(g: FindingGroup): string[] {
    const n = g.findings.length;
    const lines = [
      `${SEV_COLOR[g.severity](g.severity.toUpperCase().padEnd(8))} ${pc.bold(g.title + (g.file !== undefined ? ` — ${g.file}` : ""))}  ` +
      pc.dim(`(${g.ruleId}, ${n} finding${n === 1 ? "" : "s"})`),
    ];
    const first = g.findings[0]!;
    for (const m of g.findings) {
      // A member keeps what distinguishes it: its own severity (e.g. AI-demoted),
      // message, dispatch width, trace and AI verdict.
      const dispatch = dispatchCandidates(m.metadata);
      lines.push(
        `         ${m.file}:${m.startLine}` +
        (m.severity !== g.severity ? `  ${SEV_COLOR[m.severity](m.severity.toUpperCase())}` : "") +
        (m.message !== first.message ? `  ${m.message}` : "") +
        (dispatch !== undefined ? pc.dim(` [dispatch: ${dispatch} candidates]`) : ""),
      );
      lines.push(...this.detailLines(m));
    }
    lines.push(`         ${first.message}${first.cwe ? ` (${first.cwe})` : ""}`);
    if (first.fix) lines.push(`         fix: ${first.fix}`);
    lines.push("");
    return lines;
  }

  /** A degraded scan never reports a clean bill of health as if it were complete. */
  private verdict(report: ScanReport): string {
    if (report.failed) {
      return pc.red(`scanx: FAILED — ${report.findings.length} finding(s), threshold ${report.failOn}`);
    }
    if (report.degraded) {
      const suffix = report.findings.length === 0
        ? ""
        : ` with ${report.findings.length} finding(s) below ${report.failOn}`;
      return report.exitCode === 2
        ? pc.red(`scanx: scanner degraded — failing due to --strict${suffix}`)
        : pc.yellow(`scanx: scanner degraded, passing${suffix} — results are incomplete`);
    }
    return report.findings.length === 0
      ? pc.green("scanx: no findings — passed")
      : pc.yellow(`scanx: passed with ${report.findings.length} finding(s) below ${report.failOn}`);
  }
}
