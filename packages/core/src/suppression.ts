import type { Finding } from "./finding.js";

export interface SuppressionResult {
  findings: Finding[];
  suppressed: number;
  ignoredWithoutReason: string[];
}

// The id group accepts namespaced rule ids (js.express.xss, sca/npm:CVE-…) as
// well as the bare `all` wildcard; a narrower class silently ignored the marker.
const MARKER = /scanx-ignore:\s*([\w.\-/:]+|all)(?:[ \t]+(\S.*))?/;

export function applySuppressions(
  findings: Finding[],
  readSource: (file: string) => string | null,
): SuppressionResult {
  const cache = new Map<string, string[] | null>();
  const lines = (file: string): string[] | null => {
    if (!cache.has(file)) {
      const src = readSource(file);
      cache.set(file, src === null ? null : src.split(/\r?\n/));
    }
    return cache.get(file)!;
  };

  const out: Finding[] = [];
  let suppressed = 0;
  const ignoredWithoutReason: string[] = [];

  for (const f of findings) {
    const ls = lines(f.file);
    if (!ls) { out.push(f); continue; }
    const candidates: Array<{ line: string | undefined; lineNo: number }> = [
      { line: ls[f.startLine - 1], lineNo: f.startLine },
      { line: f.startLine >= 2 ? ls[f.startLine - 2] : undefined, lineNo: f.startLine - 1 },
    ];
    let isSuppressed = false;
    for (const c of candidates) {
      if (!c.line) continue;
      const m = MARKER.exec(c.line);
      if (!m) continue;
      if (m[1] !== "all" && m[1] !== f.ruleId) continue;
      if (!m[2]) { ignoredWithoutReason.push(`${f.file}:${c.lineNo}`); continue; }
      isSuppressed = true;
      break;
    }
    if (isSuppressed) suppressed++;
    else out.push(f);
  }
  return { findings: out, suppressed, ignoredWithoutReason };
}
