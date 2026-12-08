import type { Dependency, ParseOptions } from "./common.js";

interface Replace { from: string; fromVersion: string | null; to: string; toVersion: string | null }

/**
 * go.mod `require` lines and blocks; `// indirect` marks a transitive
 * requirement. `replace` directives decide what is built: a same-module
 * replacement pins its version, a fork is checked as the fork, and a local
 * path replacement is not checked (with a warning).
 */
export function parseGoMod(path: string, text: string, opts: ParseOptions): Dependency[] {
  const reqs: Dependency[] = [];
  const replaces: Replace[] = [];
  let block: "require" | "replace" | null = null;
  text.split(/\r?\n/).forEach((line, i) => {
    const t = line.replace(/\/\/(?!\s*indirect).*$/, "").trim();
    const open = /^(require|replace)\s*\($/.exec(t);
    if (open) { block = open[1] as "require" | "replace"; return; }
    if (block && t === ")") { block = null; return; }
    const kind = block ?? (/^(require|replace)\s/.exec(t)?.[1] as "require" | "replace" | undefined);
    const body = block ? t : t.replace(/^(require|replace)\s+/, "");
    if (kind === "require") {
      const m = /^(\S+)\s+v(\S+)(.*)$/.exec(body);
      if (m) reqs.push({ ecosystem: "Go", name: m[1]!, version: m[2]!, direct: !/\/\/\s*indirect/.test(m[3]!), line: i + 1 });
    } else if (kind === "replace") {
      const m = /^(\S+)(?:\s+v(\S+))?\s*=>\s*(\S+)(?:\s+v(\S+))?/.exec(body);
      if (m) replaces.push({ from: m[1]!, fromVersion: m[2] ?? null, to: m[3]!, toVersion: m[4] ?? null });
    }
  });
  const out: Dependency[] = [];
  for (const d of reqs) {
    const r = replaces.find((x) => x.from === d.name && (x.fromVersion === null || x.fromVersion === d.version));
    if (!r) { out.push(d); continue; }
    if (r.toVersion === null) {
      opts.warn?.(`${path}: ${d.name} is replaced by ${r.to} (a local path) — not checked for advisories`);
      continue;
    }
    out.push({ ...d, name: r.to, version: r.toVersion });
  }
  return out;
}

/** go.sum: one entry per module version (the `/go.mod` hash lines only pin the module graph). */
export function parseGoSum(_path: string, text: string, _opts: ParseOptions): Dependency[] {
  const out: Dependency[] = [];
  const seen = new Set<string>();
  text.split(/\r?\n/).forEach((line, i) => {
    const m = /^(\S+)\s+v(\S+)\s+\S+/.exec(line.trim());
    if (!m || m[2]!.endsWith("/go.mod")) return;
    const key = `${m[1]}@${m[2]}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ ecosystem: "Go", name: m[1]!, version: m[2]!, direct: false, line: i + 1 });
  });
  return out;
}
