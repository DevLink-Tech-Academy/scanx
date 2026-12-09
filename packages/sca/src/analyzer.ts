import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join, posix } from "node:path";
import type { Analyzer, AnalyzerContext, Finding, ScanTarget } from "@scanx-sec/core";
import { isLockfile, manifestFor, parseLockfile, parseRequirements, type Dependency, type Ecosystem } from "./lockfiles/index.js";
import { loadAdvisoryDb, matchAdvisories } from "./advisories.js";

/** `~` / `~/x` -> the home directory. */
export function expandHome(p: string): string {
  return p === "~" ? homedir() : p.startsWith("~/") || p.startsWith("~\\") ? join(homedir(), p.slice(2)) : p;
}

/**
 * Dependency vulnerabilities (Plan 11): parses every lockfile in the scan,
 * matches the pinned versions against the offline OSV database at
 * `sca.dbPath` (filled by `scanx sca update`), and reports one finding per
 * affected (dependency, advisory) at the dependency's lockfile line.
 *
 * Lockfiles under a test directory (`sast.testDirs`) are fixtures, not the
 * project's dependencies. A go.sum is read only where no go.mod sits beside it
 * (go.sum also lists versions the build does not select). requirements `-r` /
 * `-c` includes are followed (once each). Never makes a network request. When
 * the database holds no data for ANY ecosystem the lockfiles need, the run
 * fails, so the orchestrator reports the analyzer degraded (and `--strict`
 * exits 2) instead of a green scan that checked nothing.
 */
export class ScaAnalyzer implements Analyzer {
  readonly name = "sca" as const;

  async run(target: ScanTarget, ctx: AnalyzerContext): Promise<Finding[]> {
    const testDirs = new Set(ctx.config.sast.testDirs);
    const files = target.files.filter((f) => isLockfile(f) && !f.split("/").slice(0, -1).some((seg) => testDirs.has(seg)));
    if (files.length === 0) return [];
    const goModDirs = new Set(files.filter((f) => posix.basename(f) === "go.mod").map((f) => posix.dirname(f)));
    // NuGet: a packages.lock.json holds the RESOLVED versions, so the project files beside (or, for
    // Directory.Packages.props, under) it are not read — the go.sum rule applied to NuGet (Plan 12).
    const nugetLockDirs = files.filter((f) => posix.basename(f) === "packages.lock.json").map((f) => posix.dirname(f));
    const lockedByNuget = (file: string): boolean => {
      const b = posix.basename(file), dir = posix.dirname(file);
      if (/\.(cs|fs|vb)proj$/.test(b) || b === "packages.config") return nugetLockDirs.includes(dir);
      if (b === "Directory.Packages.props") return nugetLockDirs.some((d) => dir === "." || d === dir || d.startsWith(`${dir}/`));
      return false;
    };
    const parsed: { file: string; deps: Dependency[] }[] = [];
    const requirementsSeen = new Set<string>();
    const followInclude = async (from: string, rel: string): Promise<void> => {
      const file = posix.normalize(posix.join(posix.dirname(from), rel));
      if (requirementsSeen.has(file) || file.startsWith("..")) return;
      requirementsSeen.add(file);
      let text: string;
      try { text = await readFile(join(target.rootDir, file), "utf8"); }
      catch { ctx.warn(`${from}: included requirements file ${file} could not be read`); return; }
      const nested: string[] = [];
      const deps = parseRequirements(file, text, { warn: (m) => ctx.warn(m), include: (r) => nested.push(r) });
      if (deps.length > 0) parsed.push({ file, deps });
      for (const r of nested) await followInclude(file, r);
    };
    for (const file of files) {
      if (posix.basename(file) === "go.sum" && goModDirs.has(posix.dirname(file))) continue;
      if (lockedByNuget(file)) continue;
      let text: string;
      try { text = await readFile(join(target.rootDir, file), "utf8"); }
      catch (e) { ctx.reportSkip(file, "unreadable"); ctx.warn(`could not read ${file}: ${(e as Error).message}`); continue; }
      const sibling = manifestFor(file);
      let manifest: string | undefined;
      if (sibling) {
        try { manifest = await readFile(join(target.rootDir, posix.dirname(file), sibling), "utf8"); } catch { /* no manifest */ }
      }
      if (/^requirements[\w.-]*\.txt$/.test(posix.basename(file))) {
        if (requirementsSeen.has(file)) continue;
        requirementsSeen.add(file);
        const includes: string[] = [];
        const deps = parseRequirements(file, text, { warn: (m) => ctx.warn(m), include: (r) => includes.push(r) });
        if (deps.length > 0) parsed.push({ file, deps });
        for (const r of includes) await followInclude(file, r);
        continue;
      }
      const deps = parseLockfile(file, text, { warn: (m) => ctx.warn(m), ...(manifest !== undefined ? { manifest } : {}) });
      if (deps.length > 0) parsed.push({ file, deps });
    }
    const ecosystems = [...new Set(parsed.flatMap((p) => p.deps.map((d) => d.ecosystem)))] as Ecosystem[];
    if (ecosystems.length === 0) return [];
    const dbPath = expandHome(ctx.config.sca.dbPath);
    const db = await loadAdvisoryDb(dbPath, ecosystems, (m) => ctx.warn(m));
    if (ecosystems.every((e) => !db.has(e))) {
      throw new Error(`no advisory database for ${ecosystems.join(", ")} at ${dbPath} — run \`scanx sca update\`; no dependency was checked`);
    }
    return parsed.flatMap((p) => matchAdvisories(p.file, p.deps, db));
  }
}
