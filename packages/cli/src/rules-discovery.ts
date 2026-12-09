import { createRequire } from "node:module";
import { dirname } from "node:path";
import { readFile } from "node:fs/promises";
import fg from "fast-glob";
import { loadRuleFiles, type Rule, type RuleLintError, type PatternClause } from "@scanx-sec/rules-engine";
import type { LanguageId } from "@scanx-sec/parser";

/**
 * Rule-pack yaml files are discovered from two roots: the built-in `@scanx-sec/rules`
 * package (shipped alongside the CLI) and `<rootDir>/.scanx/rules/**` (repo-authored
 * packs). Both are globbed the same way, so a repo's custom rules and the starter
 * pack are indistinguishable to the loader — only `rules list`'s "origin" column
 * (by path prefix against {@link builtinRulesDir}) tells them apart.
 */
const YAML_GLOB = "**/*.{yaml,yml}";

/** fast-glob needs forward slashes on Windows; keeps discovered file identifiers
 * platform-independent too. */
const fwd = (p: string): string => p.replace(/\\/g, "/");

/** The family registry's file name in the built-in `@scanx-sec/rules` package (see coverage.ts). */
export const FAMILY_REGISTRY_FILE = "families.yaml";

/** Absolute, forward-slash path to the installed `@scanx-sec/rules` package directory. */
export function builtinRulesDir(): string {
  const require = createRequire(import.meta.url);
  return fwd(dirname(require.resolve("@scanx-sec/rules/package.json")));
}

async function globYaml(dir: string, ignore: string[] = []): Promise<string[]> {
  const cwd = fwd(dir);
  // A pack's fixtures/ holds test inputs, and config-scanning fixtures are YAML too.
  const matches = await fg(YAML_GLOB, { cwd, onlyFiles: true, followSymbolicLinks: false, ignore: ["**/fixtures/**", ...ignore] });
  return matches.map((m) => `${cwd}/${m}`);
}

/**
 * Discovers rule-pack yaml files. Never throws: the scanner never fails a
 * build on its own defects (a broken install layout, an unreadable rule file,
 * a glob failure) — any such failure is reported to `warn` instead and the
 * affected source simply contributes no files, so the caller degrades to a
 * partial (or empty) rule set rather than a fatal error.
 */
export async function discoverRuleFiles(
  rootDir: string, warn: (m: string) => void = () => {},
): Promise<{ file: string; text: string }[]> {
  let builtin: string[] = [];
  try {
    // The built-in package also holds the family registry (Plan 14), which is not a rule pack.
    builtin = await globYaml(builtinRulesDir(), [FAMILY_REGISTRY_FILE]);
  } catch (err) {
    warn(`built-in rule pack unavailable: ${(err as Error)?.message ?? String(err)}`);
  }
  let repo: string[] = [];
  try {
    repo = await globYaml(`${fwd(rootDir)}/.scanx/rules`);
  } catch (err) {
    warn(`repo rule pack (.scanx/rules) unavailable: ${(err as Error)?.message ?? String(err)}`);
  }
  const paths = [...builtin, ...repo];
  const results = await Promise.all(paths.map(async (file) => {
    try {
      return { file, text: await readFile(file, "utf8") };
    } catch (err) {
      warn(`could not read rule file ${file}: ${(err as Error)?.message ?? String(err)}`);
      return null;
    }
  }));
  return results.filter((r): r is { file: string; text: string } => r !== null);
}

/** `file: [ruleId] message` — shared by the scan-warning path below and `rules lint`. */
export function formatLintError(e: RuleLintError): string {
  return `${e.file}: [${e.ruleId ?? ""}] ${e.message}`;
}

/**
 * Discovers + loads every rule file once. Lint errors (malformed yaml, invalid
 * rule shape, uncompilable-at-load-time issues) are handed to `warn` as plain
 * strings and never thrown — a bad rule pack degrades the rule set, it does not
 * fail the scan.
 *
 * ORIGIN-BASED WARNING SUPPRESSION (Task 7 fix round, controller ruling
 * pulled forward from Task 8): a WARNING-level lint note (e.g. the php
 * metavar-collision note, spec §5) on a rule from the BUILT-IN pack
 * (shipped under `@scanx-sec/rules`, resolved the same way `runRulesList`
 * already distinguishes origin — by path prefix against
 * {@link builtinRulesDir}) is not actionable for the person running a scan:
 * the built-in pack is shipped, reviewed content, not something a scan
 * should nag about every run. A rule discovered from the SCANNED REPO
 * (`.scanx/rules/**`) still warns — that content genuinely is the repo
 * author's own, unreviewed by us. A HARD error (no `level`, i.e. an invalid
 * rule) is NEVER suppressed regardless of origin: a broken built-in pack
 * would be our own bug, not something to hide by provenance.
 *
 * This is a general, lint-type-agnostic mechanism (not a check for "is this
 * the metavar-collision message" — that would just be the same hardcoded
 * text-matching this replaces, one layer up); it suppresses by ORIGIN, so it
 * applies uniformly to any future warning-level lint a built-in pack might
 * trigger.
 */
export async function loadDiscoveredRules(
  rootDir: string,
  warn: (m: string) => void,
): Promise<{ rules: Rule[]; extraSources: Map<LanguageId, PatternClause[]> }> {
  const files = await discoverRuleFiles(rootDir, warn);
  const { rules, errors, extraSources } = loadRuleFiles(files);
  const builtinPrefix = `${builtinRulesDir()}/`;
  for (const e of errors) {
    if (e.level === "warning" && e.file.startsWith(builtinPrefix)) continue;
    warn(formatLintError(e));
  }
  return { rules, extraSources };
}
