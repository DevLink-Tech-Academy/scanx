import { SEVERITY_ORDER, severityAtLeast, type Finding, type Severity } from "./finding.js";
import type { ScanxConfig } from "./config.js";

export interface PipelineResult {
  findings: Finding[];
  deduped: number;
  baselined: number;
  disabledByConfig: number;
}

export function processFindings(
  findings: Finding[],
  opts: { config: ScanxConfig; baseline: Set<string> },
): PipelineResult {
  const seen = new Set<string>();
  let deduped = 0, baselined = 0, disabledByConfig = 0;
  const out: Finding[] = [];

  for (const f of findings) {
    const key = `${f.fingerprint}:${f.startLine}`;
    if (seen.has(key)) { deduped++; continue; }
    seen.add(key);

    const override = opts.config.rules[f.ruleId];
    if (override?.enabled === false) { disabledByConfig++; continue; }
    const effective = override?.severity ? { ...f, severity: override.severity } : f;

    if (opts.baseline.has(f.fingerprint)) { baselined++; continue; }
    out.push(effective);
  }

  out.sort((a, b) =>
    SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
    a.file.localeCompare(b.file) ||
    a.startLine - b.startLine,
  );
  return { findings: out, deduped, baselined, disabledByConfig };
}

export function shouldFail(findings: Finding[], failOn: Severity): boolean {
  return findings.some((f) => severityAtLeast(f.severity, failOn));
}
