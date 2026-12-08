import { SEVERITY_ORDER, type Finding, type Severity } from "./finding.js";

/** Findings that share a root cause, for presentation. Every member is still a finding of its own. */
export interface FindingGroup {
  key: string;
  ruleId: string;
  title: string;
  by: "project" | "file";
  /** The highest member severity. */
  severity: Severity;
  /** The scope file, for `by: file` groups. */
  file?: string;
  /** Every member, in file then line order. */
  findings: Finding[];
}

const rank = (s: Severity) => SEVERITY_ORDER.indexOf(s);
/** Code-point order: the same on every host, unlike localeCompare. */
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function groupFindings(findings: readonly Finding[]): { groups: FindingGroup[]; ungrouped: Finding[] } {
  const byKey = new Map<string, FindingGroup>();
  const ungrouped: Finding[] = [];
  for (const f of findings) {
    if (!f.group) { ungrouped.push(f); continue; }
    let g = byKey.get(f.group.key);
    if (!g) {
      g = {
        key: f.group.key, ruleId: f.ruleId, title: f.group.title, by: f.group.by, severity: f.severity,
        ...(f.group.by === "file" ? { file: f.file } : {}), findings: [],
      };
      byKey.set(g.key, g);
    }
    g.findings.push(f);
    if (rank(f.severity) < rank(g.severity)) g.severity = f.severity;
  }
  for (const g of byKey.values()) g.findings.sort((a, b) => cmp(a.file, b.file) || a.startLine - b.startLine);
  const groups = [...byKey.values()].sort((a, b) =>
    rank(a.severity) - rank(b.severity) || cmp(a.ruleId, b.ruleId) || cmp(a.file ?? "", b.file ?? ""));
  return { groups, ungrouped };
}
