import { firstOffsets, lineAt, parseJson, type Dependency, type ParseOptions } from "./common.js";

/** NuGet packages.lock.json, de-duplicated across target frameworks. */
export function parseNugetLock(path: string, text: string, opts: ParseOptions): Dependency[] {
  const lock = parseJson(path, text, opts.warn ?? (() => {})) as
    { dependencies?: Record<string, Record<string, { type?: string; resolved?: string }>> } | undefined;
  if (!lock?.dependencies) return [];
  const keyAt = firstOffsets(text, /"([^"\n]+)"\s*:\s*\{/g);
  const byKey = new Map<string, Dependency>();
  for (const framework of Object.values(lock.dependencies)) {
    for (const [name, p] of Object.entries(framework)) {
      if (typeof p.resolved !== "string" || p.type === "Project") continue;
      const key = `${name}@${p.resolved}`;
      const prev = byKey.get(key);
      if (prev) { prev.direct ||= p.type === "Direct"; continue; }
      byKey.set(key, { ecosystem: "NuGet", name, version: p.resolved, direct: p.type === "Direct", line: keyAt.has(name) ? lineAt(text, keyAt.get(name)!) : 1 });
    }
  }
  return [...byKey.values()];
}
