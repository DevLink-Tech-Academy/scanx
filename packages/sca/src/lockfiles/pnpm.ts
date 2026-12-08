import type { Dependency, ParseOptions } from "./common.js";

const DEP_SECTIONS = /^(\s*)(dependencies|devDependencies|optionalDependencies):\s*$/;

/** `/express@4.18.2`, `'@types/node@20.1.0'`, `/lodash/4.17.21` (v5), with peer suffixes. */
function packageKey(raw: string): { name: string; version: string } | null {
  let k = raw.trim().replace(/:$/, "").replace(/^['"]|['"]$/g, "").replace(/^\//, "");
  k = k.replace(/\(.*$/, "");
  // v5 path form: /name/version[_peers] (peers may contain '@': react-dom/18.2.0_react@18.2.0).
  const path = /^((?:@[^/]+\/)?[^/@]+)\/(\d[^/]*)$/.exec(k);
  if (path) return { name: path[1]!, version: path[2]!.replace(/_.*$/, "") };
  const at = k.lastIndexOf("@");
  let name: string, version: string;
  if (at > 0) { name = k.slice(0, at); version = k.slice(at + 1); }
  else {
    const slash = k.lastIndexOf("/");
    if (slash <= 0) return null;
    name = k.slice(0, slash); version = k.slice(slash + 1);
  }
  version = version.replace(/_.*$/, "");
  return name && /^\d/.test(version) ? { name, version } : null;
}

/** pnpm-lock.yaml (lockfile v5 / v6 / v9), read line by line. */
export function parsePnpmLock(_path: string, text: string, _opts: ParseOptions): Dependency[] {
  const lines = text.split(/\r?\n/);
  const direct = new Set<string>();
  let inPackages = false;
  let depIndent = -1;
  const out: Dependency[] = [];
  lines.forEach((line, i) => {
    if (/^\S/.test(line)) { inPackages = /^packages:\s*$/.test(line); depIndent = -1; }
    if (inPackages) {
      const m = /^ {2}(\S.*):\s*$/.exec(line);
      if (m) {
        const p = packageKey(m[1]!);
        if (p) out.push({ ecosystem: "npm", name: p.name, version: p.version, direct: false, line: i + 1 });
      }
      return;
    }
    const sec = DEP_SECTIONS.exec(line);
    if (sec) { depIndent = sec[1]!.length + 2; return; }
    if (depIndent >= 0) {
      const indent = /^ */.exec(line)![0].length;
      if (line.trim() === "") return;
      if (indent < depIndent) { depIndent = -1; return; }
      if (indent === depIndent) {
        const name = /^\s*(['"]?)([^'":]+)\1:/.exec(line)?.[2];
        if (name) direct.add(name.trim());
      }
    }
  });
  return out.map((d) => ({ ...d, direct: direct.has(d.name) }));
}
