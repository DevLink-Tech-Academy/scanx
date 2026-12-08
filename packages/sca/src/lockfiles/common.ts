export type Ecosystem = "npm" | "PyPI" | "Go" | "Packagist" | "Maven" | "NuGet";

/** One resolved dependency in a lockfile / manifest. `line` is 1-based. */
export interface Dependency {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** Declared by the project itself (not only pulled in transitively). */
  direct: boolean;
  line: number;
}

export interface ParseOptions {
  /** Unparseable or skipped entries (unpinned requirements, unresolved properties). */
  warn?: (message: string) => void;
  /** The sibling manifest's text (package.json, pyproject.toml, composer.json) — tells direct from transitive. */
  manifest?: string;
  /** requirements files: called with each `-r` / `-c` include path (relative to the including file) to follow it. */
  include?: (relPath: string) => void;
}

let lastText = "", lastTable: number[] = [];

/** Offsets of every newline in `text`, built once per text (lockfiles can hold tens of thousands of entries). */
function newlines(text: string): number[] {
  if (text === lastText) return lastTable;
  const table: number[] = [];
  for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) table.push(i);
  lastText = text; lastTable = table;
  return table;
}

/** 1-based line of a character offset (binary search over the newline table). */
export function lineAt(text: string, index: number): number {
  const t = newlines(text);
  let lo = 0, hi = t.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (t[mid]! < index) lo = mid + 1; else hi = mid; }
  return lo + 1;
}

/** 1-based line of the first occurrence of `needle` at or after `from`, or 1. */
export function lineOf(text: string, needle: string, from = 0): number {
  const i = text.indexOf(needle, from);
  return i < 0 ? 1 : lineAt(text, i);
}

/** First offset of each capture of `re` (a global regex whose group 1 is the key), in one pass. */
export function firstOffsets(text: string, re: RegExp): Map<string, number> {
  const out = new Map<string, number>();
  for (const m of text.matchAll(re)) if (!out.has(m[1]!)) out.set(m[1]!, m.index!);
  return out;
}

/** PEP 503 name normalisation. */
export const pypiName = (n: string): string => n.toLowerCase().replace(/[-_.]+/g, "-");

/** The keys of the given top-level objects of a JSON manifest (empty on any parse failure). */
export function manifestKeys(manifest: string | undefined, fields: readonly string[]): Set<string> {
  const out = new Set<string>();
  if (!manifest) return out;
  try {
    const m = JSON.parse(manifest) as Record<string, unknown>;
    for (const f of fields) {
      const v = m[f];
      if (v && typeof v === "object") for (const k of Object.keys(v)) out.add(k);
    }
  } catch { /* no manifest facts */ }
  return out;
}

export function parseJson(path: string, text: string, warn: (m: string) => void): unknown {
  try {
    return JSON.parse(text);
  } catch (e) {
    warn(`could not parse ${path}: ${(e as Error).message}`);
    return undefined;
  }
}
