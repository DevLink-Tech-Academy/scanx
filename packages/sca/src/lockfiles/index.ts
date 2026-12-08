import type { Dependency, ParseOptions } from "./common.js";
import { parseNpmLock } from "./npm.js";
import { parsePnpmLock } from "./pnpm.js";
import { parseYarnLock } from "./yarn.js";
import { parsePoetryLock, parseRequirements } from "./pip.js";
import { parseGoMod, parseGoSum } from "./gomod.js";
import { parseComposerLock } from "./composer.js";
import { parseGradleLock, parsePom } from "./maven.js";
import { parseNugetLock } from "./nuget.js";
import { parseCentralPackages, parseCsproj, parsePackagesConfig } from "./csproj.js";

export type { Dependency, Ecosystem, ParseOptions } from "./common.js";
export { parseRequirements } from "./pip.js";

type Parser = (path: string, text: string, opts: ParseOptions) => Dependency[];

/** Lockfile basename -> parser, plus the sibling manifest that tells direct dependencies. */
const PARSERS: { name: RegExp; parse: Parser; manifest?: string }[] = [
  { name: /^(package-lock|npm-shrinkwrap)\.json$/, parse: parseNpmLock },
  { name: /^pnpm-lock\.yaml$/, parse: parsePnpmLock },
  { name: /^yarn\.lock$/, parse: parseYarnLock, manifest: "package.json" },
  { name: /^requirements[\w.-]*\.txt$/, parse: parseRequirements },
  { name: /^poetry\.lock$/, parse: parsePoetryLock, manifest: "pyproject.toml" },
  { name: /^go\.mod$/, parse: parseGoMod },
  { name: /^go\.sum$/, parse: parseGoSum },
  { name: /^composer\.lock$/, parse: parseComposerLock, manifest: "composer.json" },
  { name: /^pom\.xml$/, parse: parsePom },
  { name: /^gradle\.lockfile$/, parse: parseGradleLock },
  { name: /^packages\.lock\.json$/, parse: parseNugetLock },
  // NuGet project files (Plan 12): read only where no packages.lock.json resolves the versions (analyzer.ts).
  { name: /\.(cs|fs|vb)proj$/, parse: parseCsproj },
  { name: /^Directory\.Packages\.props$/, parse: parseCentralPackages },
  { name: /^packages\.config$/, parse: parsePackagesConfig },
];

const basename = (p: string): string => p.split(/[\\/]/).pop() ?? p;

export function isLockfile(path: string): boolean {
  const b = basename(path);
  return PARSERS.some((p) => p.name.test(b));
}

/** The sibling manifest a lockfile's direct/transitive split reads, if any (`package.json` for yarn.lock). */
export function manifestFor(path: string): string | null {
  const b = basename(path);
  return PARSERS.find((p) => p.name.test(b))?.manifest ?? null;
}

/** The dependencies a lockfile pins. Never throws: a malformed file warns and yields []. */
export function parseLockfile(path: string, text: string, opts: ParseOptions = {}): Dependency[] {
  const b = basename(path);
  const p = PARSERS.find((x) => x.name.test(b));
  if (!p) return [];
  try {
    return p.parse(path, text, opts);
  } catch (e) {
    opts.warn?.(`could not parse ${path}: ${(e as Error).message}`);
    return [];
  }
}
