import { firstOffsets, lineAt, manifestKeys, parseJson, type Dependency, type ParseOptions } from "./common.js";

const ROOT_DEP_FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

/** package-lock.json / npm-shrinkwrap.json, lockfileVersion 2 and 3 (`packages`). */
export function parseNpmLock(path: string, text: string, opts: ParseOptions): Dependency[] {
  const warn = opts.warn ?? (() => {});
  const lock = parseJson(path, text, warn) as { packages?: Record<string, { name?: string; version?: string; link?: boolean }> } | undefined;
  if (!lock) return [];
  if (!lock.packages) {
    warn(`${path}: lockfileVersion 1 (no "packages") is not supported — regenerate it with npm 7+`);
    return [];
  }
  const root = lock.packages[""] ?? {};
  const directNames = manifestKeys(JSON.stringify(root), ROOT_DEP_FIELDS);
  const keyAt = firstOffsets(text, /"([^"\n]*node_modules\/[^"\n]*)"\s*:/g);
  const out: Dependency[] = [];
  for (const [key, entry] of Object.entries(lock.packages)) {
    if (key === "" || entry.link || typeof entry.version !== "string") continue;
    const at = key.lastIndexOf("node_modules/");
    if (at < 0) continue; // a workspace package's own entry
    const name = entry.name ?? key.slice(at + "node_modules/".length);
    out.push({
      ecosystem: "npm", name, version: entry.version,
      direct: key === `node_modules/${name}` && directNames.has(name),
      line: keyAt.has(key) ? lineAt(text, keyAt.get(key)!) : 1,
    });
  }
  return out;
}
