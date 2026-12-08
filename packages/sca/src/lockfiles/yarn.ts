import { manifestKeys, type Dependency, type ParseOptions } from "./common.js";

/** The package name of a yarn spec: `"@babel/core@^7.0.0"`, `lodash@npm:^4.17.21`. */
function specName(spec: string): string | null {
  const s = spec.trim().replace(/^['"]|['"]$/g, "");
  const at = s.indexOf("@", 1);
  return at > 0 ? s.slice(0, at) : null;
}

/** yarn.lock, classic (v1) and berry (v2+) formats. */
export function parseYarnLock(_path: string, text: string, opts: ParseOptions): Dependency[] {
  const direct = manifestKeys(opts.manifest, ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]);
  const lines = text.split(/\r?\n/);
  const out: Dependency[] = [];
  let current: { name: string; line: number } | null = null;
  lines.forEach((line, i) => {
    if (/^\S.*:\s*$/.test(line) && !line.startsWith("#")) {
      const first = line.replace(/:\s*$/, "").split(/,\s*/)[0]!;
      const name = specName(first);
      current = name && !/@(workspace|link|file|portal):/.test(first) ? { name, line: i + 1 } : null;
      return;
    }
    const v = /^\s+version:?\s+"?([^"\s]+)"?\s*$/.exec(line);
    if (v && current) {
      out.push({ ecosystem: "npm", name: current.name, version: v[1]!, direct: direct.has(current.name), line: current.line });
      current = null;
    }
  });
  return out;
}
