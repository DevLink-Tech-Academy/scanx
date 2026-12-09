import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import fg from "fast-glob";
import { DEFAULT_EXCLUDES } from "@scanx-sec/core";
import { ParserPool, detectLanguage, type LanguageId } from "@scanx-sec/parser";
import { RuleEngine, parseRuleFile, loadRuleFiles, applyCallConditions, applyProjectConditions } from "@scanx-sec/rules-engine";
import { discoverRuleFiles, loadDiscoveredRules, builtinRulesDir, formatLintError } from "./rules-discovery.js";

export interface CmdResult { exitCode: 0 | 1; output: string }

// ---------------------------------------------------------------------------
// rules list
// ---------------------------------------------------------------------------

interface RuleRow {
  id: string;
  severity: string;
  languages: string;
  kind: "pattern" | "taint";
  origin: "built-in" | "repo";
}

/** One padded, columnar table row per line; header first. */
function renderTable(header: string[], rows: string[][]): string {
  const table = [header, ...rows];
  const widths = header.map((_, col) => Math.max(...table.map((r) => r[col].length)));
  return table.map((r) => r.map((cell, col) => cell.padEnd(widths[col])).join("  ").trimEnd()).join("\n");
}

/**
 * Lists every discovered rule (built-in pack + repo `.scanx/rules/**`), tagging
 * each with its origin by comparing the source file's path against
 * {@link builtinRulesDir}. Re-parses files individually (rather than reusing
 * `loadDiscoveredRules`' aggregate `Rule[]`) purely to recover that per-file
 * origin — `Rule` itself carries no file provenance.
 */
export async function runRulesList(rootDir: string): Promise<CmdResult> {
  const builtinDir = builtinRulesDir();
  const files = await discoverRuleFiles(rootDir);
  const rows = new Map<string, RuleRow>();
  for (const f of files) {
    const { pack } = parseRuleFile(f.text, f.file);
    if (!pack) continue;
    const origin: RuleRow["origin"] = f.file.startsWith(`${builtinDir}/`) ? "built-in" : "repo";
    for (const r of pack.rules) {
      rows.set(r.id, {
        id: r.id,
        severity: r.severity,
        languages: r.languages.join(","),
        kind: r.taint ? "taint" : "pattern",
        origin,
      });
    }
  }
  const sorted = [...rows.values()].sort((a, b) => a.id.localeCompare(b.id));
  const output = sorted.length === 0
    ? "scanx: no rules discovered"
    : renderTable(
        ["ID", "SEVERITY", "LANGUAGES", "KIND", "ORIGIN"],
        sorted.map((r) => [r.id, r.severity, r.languages, r.kind, r.origin]),
      );
  return { exitCode: 0, output };
}

// ---------------------------------------------------------------------------
// rules lint
// ---------------------------------------------------------------------------

/**
 * Prints every lint finding as `file: [ruleId] message`. A "warning"-level
 * finding (currently: a bare-metavariable pattern that matches every node,
 * see loader.ts) is printed with a `warning: ` prefix and does NOT count
 * towards the exit code — the rule it belongs to still loaded successfully,
 * unlike a hard error, so it should not fail CI on its own.
 */
export async function runRulesLint(rootDir: string): Promise<CmdResult> {
  const files = await discoverRuleFiles(rootDir);
  const { errors } = loadRuleFiles(files);
  const lines = errors.map((e) => (e.level === "warning" ? `warning: ${formatLintError(e)}` : formatLintError(e)));
  const hardErrors = errors.filter((e) => e.level !== "warning");
  const output = lines.length === 0 ? "scanx: no rule lint errors" : lines.join("\n");
  return { exitCode: hardErrors.length > 0 ? 1 : 0, output };
}

// ---------------------------------------------------------------------------
// rules test
// ---------------------------------------------------------------------------

/** Anywhere in the line, `//` or `#` or otherwise — mirrors suppression.ts's
 * language-agnostic substring approach rather than per-language comment syntax. */
/** Global: a line may carry several markers when more than one rule legitimately
 * fires on the same sink (e.g. php file_get_contents is both an ssrf and a
 * path-traversal sink). */
export const EXPECT_MARKER = /expect-finding:\s*([\w.\-]*\w)/g;

/**
 * `scanx-fixture-ignore: <glob>[, <glob>...]` anywhere in a fixture: findings of
 * matching rule ids (`*` wildcard) are not reported as UNEXPECTED in that file —
 * the fixture declares it does not adjudicate them (e.g. an injection fixture
 * whose Spring controller the route rules also see). An `expect-finding` for
 * such a rule is still checked.
 */
const IGNORE_MARKER = /scanx-fixture-ignore:\s*([\w.*\-]+(?:\s*,\s*[\w.*\-]+)*)/g;
function extractIgnores(source: string): RegExp[] {
  const out: RegExp[] = [];
  for (const m of source.matchAll(IGNORE_MARKER))
    for (const g of m[1]!.split(",")) {
      const glob = g.trim();
      if (!glob) continue;
      const escaped = glob.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*");
      out.push(new RegExp(`^${escaped}$`));
    }
  return out;
}

/** 1-based line number -> the set of rule ids that line's annotation(s) expect. */
function extractExpectations(source: string): Map<number, Set<string>> {
  const expected = new Map<number, Set<string>>();
  source.split(/\r?\n/).forEach((text, i) => {
    const lineNo = i + 1;
    for (const m of text.matchAll(EXPECT_MARKER)) {
      if (!expected.has(lineNo)) expected.set(lineNo, new Set());
      expected.get(lineNo)!.add(m[1]!);
    }
  });
  return expected;
}

// Deliberately scoped, not a blanket "**/fixtures/*.*": a repo commonly has
// unrelated fixtures/ directories (test/fixtures, src/__tests__/fixtures, ...)
// that are not scanx rule fixtures, and treating their contents as fixtures
// would report every unannotated match in them as a false "unexpected
// finding". Two patterns cover both real use sites of this glob:
//   - ".scanx/rules/**/fixtures/*.*" — a repo's own rule-pack fixtures.
//   - "fixtures/*.*"                 — rootDir pointed directly at a pack
//     directory (e.g. the built-in pack's packages/rules/typescript, whose
//     fixtures live at its own top-level fixtures/, not nested further).
const FIXTURE_GLOBS = [".scanx/rules/**/fixtures/*.*", "fixtures/*.*"];

async function discoverFixtures(rootDir: string): Promise<string[]> {
  const cwd = rootDir.replace(/\\/g, "/");
  const matches = await fg(FIXTURE_GLOBS, {
    cwd, onlyFiles: true, ignore: [...DEFAULT_EXCLUDES], followSymbolicLinks: false,
    // .scanx/rules is a dot-directory; fast-glob otherwise skips it by default.
    dot: true,
  });
  return matches.map((m) => `${cwd}/${m}`);
}

/**
 * For every discovered fixture file, scans it with ONLY the discovered rules
 * (no secrets/other analyzers) and checks that `expect-finding: <rule-id>`
 * annotations line up exactly with what the rule engine reports on that line —
 * a missed expectation and an unexpected finding are both failures.
 */
export async function runRulesTest(rootDir: string): Promise<CmdResult> {
  const warnings: string[] = [];
  const { rules, extraSources } = await loadDiscoveredRules(rootDir, (m) => warnings.push(m));
  const fixtures = await discoverFixtures(rootDir);

  const pool = new ParserPool();
  const engine = new RuleEngine(pool);
  const failures: string[] = [];
  let checked = 0;
  try {
    for (const file of fixtures) {
      const lang: LanguageId | null = detectLanguage(file);
      if (!lang) continue; // unsupported extension in a fixtures/ dir: not ours to check
      checked++;
      const source = await readFile(file, "utf8");
      // Each fixture file is its own project: if-/unless-project-contains judge it alone.
      const { findings: raw, facts } = await engine.analyzeFile(rules, extraSources, basename(file), lang, source, (m) => warnings.push(m));
      // The fixture is its own project: conditions on other files (call summaries) are decided over it alone.
      const findings = applyProjectConditions(applyCallConditions(raw, [facts]), [facts], rules);

      const expected = extractExpectations(source);
      const ignores = extractIgnores(source);
      const actual = new Map<number, Set<string>>();
      for (const f of findings) {
        if (!actual.has(f.startLine)) actual.set(f.startLine, new Set());
        actual.get(f.startLine)!.add(f.ruleId);
      }

      for (const [lineNo, ids] of expected)
        for (const id of ids)
          if (!actual.get(lineNo)?.has(id))
            failures.push(`${file}:${lineNo}: expected finding '${id}' was not produced`);
      for (const [lineNo, ids] of actual)
        for (const id of ids)
          if (!expected.get(lineNo)?.has(id))
            if (!ignores.some((re) => re.test(id))) failures.push(`${file}:${lineNo}: unexpected finding '${id}'`);
    }
  } finally {
    // Must run before pool.dispose(): the pool's dispose contract requires
    // every Tree it returned (including cached CompiledPattern trees) to
    // already be deleted.
    engine.dispose();
    pool.dispose();
  }

  const lines = [
    ...warnings.map((w) => `warning: ${w}`),
    ...failures,
    failures.length === 0
      ? `scanx: ${checked} fixture(s) passed`
      : `scanx: ${failures.length} failure(s) across ${checked} fixture(s)`,
  ];
  return { exitCode: failures.length === 0 ? 0 : 1, output: lines.join("\n") };
}
