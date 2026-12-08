import { pypiName, type Dependency, type ParseOptions } from "./common.js";

const PINNED = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*===?\s*([^\s;#\\,]+)/;
const NAMED = /^([A-Za-z0-9][A-Za-z0-9._-]*)/;

/** requirements*.txt: exact pins only (`==` / `===`); anything else is skipped with a warning. */
export function parseRequirements(path: string, text: string, opts: ParseOptions): Dependency[] {
  const warn = opts.warn ?? (() => {});
  const lines = text.split(/\r?\n/);
  const out: Dependency[] = [];
  for (let i = 0; i < lines.length; i++) {
    const start = i;
    let logical = lines[i]!;
    while (/\\\s*$/.test(logical) && i + 1 < lines.length) logical = logical.replace(/\\\s*$/, " ") + lines[++i]!;
    const req = logical.replace(/(^|\s)#.*$/, "").trim();
    if (req === "") continue;
    const inc = /^(?:-r|--requirement|-c|--constraint)[\s=]+(\S+)/.exec(req);
    if (inc) {
      if (opts.include) opts.include(inc[1]!);
      else warn(`${path}:${start + 1}: include '${inc[1]}' is not followed — its pins are not checked`);
      continue;
    }
    if (req.startsWith("-")) continue;
    const m = PINNED.exec(req);
    if (m) { out.push({ ecosystem: "PyPI", name: pypiName(m[1]!), version: m[3]!, direct: true, line: start + 1 }); continue; }
    const n = NAMED.exec(req);
    if (n && !/^(https?|git\+)/.test(req)) warn(`${path}:${start + 1}: requirement '${n[1]}' is not pinned with == — not checked for advisories`);
  }
  return out;
}

/** poetry.lock ([[package]] name / version), read line by line. */
export function parsePoetryLock(_path: string, text: string, opts: ParseOptions): Dependency[] {
  const direct = new Set<string>();
  if (opts.manifest) {
    let inDeps = false;
    for (const line of opts.manifest.split(/\r?\n/)) {
      const h = /^\s*\[([^\]]+)\]\s*$/.exec(line);
      if (h) { inDeps = /^tool\.poetry\.(dev-)?dependencies$|^tool\.poetry\.group\.[^.]+\.dependencies$/.test(h[1]!); continue; }
      const k = inDeps ? /^\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=/.exec(line) : null;
      if (k && k[1] !== "python") direct.add(pypiName(k[1]!));
    }
  }
  const out: Dependency[] = [];
  let pkg: { name?: string; line?: number } | null = null;
  const flush = () => { pkg = null; };
  text.split(/\r?\n/).forEach((line, i) => {
    if (/^\s*\[\[package\]\]\s*$/.test(line)) { flush(); pkg = {}; return; }
    if (/^\s*\[/.test(line)) { flush(); return; }
    if (!pkg) return;
    const kv = /^\s*(name|version)\s*=\s*"([^"]*)"/.exec(line);
    if (!kv) return;
    if (kv[1] === "name") { pkg.name = pypiName(kv[2]!); pkg.line = i + 1; }
    else if (pkg.name) {
      out.push({ ecosystem: "PyPI", name: pkg.name, version: kv[2]!, direct: direct.has(pkg.name), line: pkg.line! });
      flush();
    }
  });
  return out;
}
