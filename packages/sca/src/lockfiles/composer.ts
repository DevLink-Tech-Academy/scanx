import { firstOffsets, lineAt, manifestKeys, parseJson, type Dependency, type ParseOptions } from "./common.js";

/** composer.lock `packages` + `packages-dev`. */
export function parseComposerLock(path: string, text: string, opts: ParseOptions): Dependency[] {
  const lock = parseJson(path, text, opts.warn ?? (() => {})) as Record<string, { name?: string; version?: string }[]> | undefined;
  if (!lock) return [];
  const direct = manifestKeys(opts.manifest, ["require", "require-dev"]);
  const nameAt = firstOffsets(text, /"name"\s*:\s*"([^"]+)"/g);
  const out: Dependency[] = [];
  for (const section of ["packages", "packages-dev"]) {
    for (const p of lock[section] ?? []) {
      if (typeof p.name !== "string" || typeof p.version !== "string") continue;
      out.push({
        ecosystem: "Packagist", name: p.name, version: p.version.replace(/^v(?=\d)/, ""),
        direct: direct.has(p.name), line: nameAt.has(p.name) ? lineAt(text, nameAt.get(p.name)!) : 1,
      });
    }
  }
  return out;
}
