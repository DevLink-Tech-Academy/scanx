import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import {
  DEFAULT_LINK_BUDGET_MS, DEFAULT_LINK_FANOUT_MAX, DEFAULT_LINK_RAW_WIDTH_MAX, DEFAULT_SAST_TEST_DIRS, mapBounded,
  type Analyzer, type AnalyzerContext, type Finding, type ScanTarget,
} from "@scanx-sec/core";
import { ParserPool, detectLanguage, type LanguageId } from "@scanx-sec/parser";
import {
  RuleEngine, emptyFacts, getLanguageSupport, ruleMayApply, linkAcrossFiles, applyProjectConditions, applyCallConditions, linkViewSpans, resolveViewModels,
  type AnalyzeOptions, type FileFacts, type PatternClause, type PreparedView, type Rule,
} from "@scanx-sec/rules-engine";

/**
 * Files above this are not parsed. Tree-sitter builds an in-memory CST several
 * times the size of the source, so a multi-megabyte generated bundle costs far
 * more memory and time than the findings it could plausibly hold are worth.
 */
export const MAX_FILE_BYTES = 2 * 1024 * 1024;

/**
 * Files parsed at once. The parse itself is synchronous inside the WASM runtime,
 * so this bounds the I/O (stat + read) that feeds it rather than the CPU work —
 * enough in flight to keep the parser busy, not enough to hold dozens of file
 * buffers in memory at once.
 */
export const CONCURRENCY = 8;

/**
 * Defaults for the cross-file linking pass: the budget (ms) before `run` warns
 * about it, and the linker's dispatch fan-out cap. Overridable per scan via
 * `SastAnalyzerOptions`, which the CLI feeds from `ScanxConfig.sast`. Both are
 * defined once in `@scanx-sec/core` (a real dependency of this package — see
 * package.json) and re-exported here so `@scanx-sec/sast` consumers keep the same
 * import surface.
 */
export { DEFAULT_LINK_BUDGET_MS, DEFAULT_LINK_FANOUT_MAX, DEFAULT_LINK_RAW_WIDTH_MAX };

export interface SastAnalyzerOptions {
  rules: Rule[];
  /** `extendsSources` merged per language by the rule loader; see RuleEngine.runRules. */
  extraSources: Map<LanguageId, PatternClause[]>;
  /** See {@link DEFAULT_LINK_BUDGET_MS}. */
  linkBudgetMs?: number;
  /**
   * Cap on the linker's tier-2 dispatch fan-out (0 disables it), fed by the CLI
   * from `ScanxConfig.sast.linkFanoutMax`. Same plumbing as `linkBudgetMs`: the
   * default lives once, in `@scanx-sec/core`.
   */
  linkFanoutMax?: number;
  /** Total-width bound on that fan-out (0 = none), from
   * `ScanxConfig.sast.linkRawWidthMax`; same plumbing as the two above. */
  linkRawWidthMax?: number;
  /** Skip test code (see `ScanxConfig.sast.skipTests`); defaults to true. */
  skipTests?: boolean;
  /** Test directory names (see `ScanxConfig.sast.testDirs`); defaults to
   * `DEFAULT_SAST_TEST_DIRS`. */
  testDirs?: readonly string[];
  /** Views (see `ScanxConfig.sast.views`); `modelSourceWhenUnlinked` defaults to true. */
  views?: { modelSourceWhenUnlinked: boolean };
  /** Stored-data lookup call names, a regular expression or one per language (see `ScanxConfig.sast.lookupCalls`). */
  lookupCalls?: string | Readonly<Record<string, string>>;
  /** Guard method names per rule category (see `ScanxConfig.sast.taintGuards`). */
  taintGuards?: Readonly<Record<string, readonly string[]>>;
  /** Call-summary fixed-point rounds (see `ScanxConfig.sast.summaryRounds`). */
  summaryRounds?: number;
}

/** `sast.lookupCalls` as anchored regular expressions (the whole call name must match). */
function anchoredLookups(v: string | Readonly<Record<string, string>>): RegExp | Record<string, RegExp> {
  const re = (s: string) => new RegExp(`^(?:${s})$`);
  if (typeof v === "string") return re(v);
  const out: Record<string, RegExp> = {};
  for (const [lang, s] of Object.entries(v)) out[lang] = re(s);
  return out;
}

/**
 * Whether `rel` is test code: a directory segment named in
 * `DEFAULT_SAST_TEST_DIRS`, or a basename matching its language executor's
 * `testFilePattern`. Both facts come from their owners (config, executor).
 */
function isTestFile(rel: string, lang: LanguageId | null, testDirs: readonly string[]): boolean {
  const parts = rel.split("/");
  const base = parts.pop() ?? "";
  if (parts.some((seg) => testDirs.includes(seg))) return true;
  const pattern = lang !== null ? getLanguageSupport(lang)?.testFilePattern : undefined;
  return pattern !== undefined && pattern.test(base);
}

/**
 * Whether `rel`'s file NAME follows its language's test-file convention (the
 * executor's `testFilePattern`: `FooTest.java`, `FooIT.java`, `a_test.go`). The
 * secrets analyzer takes this as its injected test-file matcher (FP tuning S4).
 */
export function isTestFileName(rel: string): boolean {
  return isTestFile(rel, detectLanguage(rel), []);
}

export class SastAnalyzer implements Analyzer {
  readonly name = "sast" as const;

  constructor(private readonly opts: SastAnalyzerOptions) {}

  async run(target: ScanTarget, ctx: AnalyzerContext): Promise<Finding[]> {
    // No rules means nothing any parse could possibly match, so do not pay for
    // the grammar load and a full-repo parse — and do not report I/O problems on
    // files that were never going to be analyzed.
    if (this.opts.rules.length === 0) return [];
    // A configured guard category no loaded rule has is a typo: it would silently guard nothing.
    const categories = new Set(this.opts.rules.map((r) => r.id.slice(r.id.indexOf(".") + 1)));
    for (const k of Object.keys(this.opts.taintGuards ?? {}))
      if (!categories.has(k)) ctx.warn(`sast.taintGuards.${k}: no loaded rule has the category '${k}' (a rule id after its language, e.g. 'ssrf')`);
    // One pool and one engine for the whole run: grammars load once and the
    // compiled-pattern cache is shared across every file.
    const pool = new ParserPool();
    const engine = new RuleEngine(pool, {
      ...(this.opts.lookupCalls ? { lookupCalls: anchoredLookups(this.opts.lookupCalls) } : {}),
      ...(this.opts.taintGuards ? { taintGuards: this.opts.taintGuards } : {}),
      ...(this.opts.summaryRounds !== undefined ? { summaryRounds: this.opts.summaryRounds } : {}),
    });
    try {
      // Probe each distinct language present in the batch once (not once per
      // file) and exclude files whose grammar is unavailable in this build
      // from the scan, so they neither get parsed nor silently vanish —
      // they're counted and warned about, once per language, below.
      const langs = new Set<LanguageId>();
      for (const rel of target.files) {
        const lang = detectLanguage(rel);
        if (lang !== null) langs.add(lang);
      }
      const availability = new Map(
        await Promise.all([...langs].map(async (lang) => [lang, await pool.grammarStatus(lang)] as const)),
      );

      const toScan: string[] = [];
      const unavailableCounts = new Map<LanguageId, number>();
      const skipTests = this.opts.skipTests ?? true;
      for (const rel of target.files) {
        const lang = detectLanguage(rel);
        if (skipTests && isTestFile(rel, lang, this.opts.testDirs ?? DEFAULT_SAST_TEST_DIRS)) continue; // test code: not shipped, not analyzed
        if (lang !== null && availability.get(lang)?.status !== "ok") {
          unavailableCounts.set(lang, (unavailableCounts.get(lang) ?? 0) + 1);
        } else {
          toScan.push(rel);
        }
      }

      // Pass 1: per-file intraprocedural findings plus the plain-data facts
      // that pass 2 joins across files. Facts come only from files actually
      // scanned — a file excluded above for an unavailable grammar (or one
      // with no detected language at all) contributes none.
      // Views (languages whose executor declares `view`) are analysed after every
      // other file, once the whole project's views are known and linked
      // (layouts, partials, folder-wide imports).
      const isView = (rel: string): boolean => {
        const lang = detectLanguage(rel);
        return lang !== null && getLanguageSupport(lang)?.view !== undefined;
      };
      const perFile: ({ findings: Finding[]; facts: FileFacts | null } | null)[] = await mapBounded(toScan, CONCURRENCY, (rel) =>
        isView(rel) ? Promise.resolve(null) : this.scanFile(target.rootDir, rel, engine, ctx));
      const viewAt = toScan.flatMap((rel, i) => (isView(rel) ? [i] : []));
      const read = await mapBounded(viewAt, CONCURRENCY, (i) => this.readSource(target.rootDir, toScan[i]!, ctx));
      const prepared: (PreparedView & { source: string })[] = [];
      read.forEach((r, k) => {
        const i = viewAt[k]!;
        if ("result" in r) { perFile[i] = r.result; return; }
        // Never throws (see scanFile): a view the pre-processor fails on contributes nothing.
        try {
          const vv = engine.prepareView(r.lang, r.source);
          if (vv) prepared.push({ file: toScan[i]!, lang: r.lang, vv, source: r.source });
          else perFile[i] = { findings: [], facts: emptyFacts(toScan[i]!, r.lang) };
        } catch (err) {
          ctx.warn(`rule evaluation failed on ${toScan[i]!}: ${(err as Error)?.message ?? String(err)}`);
          perFile[i] = { findings: [], facts: emptyFacts(toScan[i]!, r.lang) };
        }
      });
      // Project-level view linking degrades to unlinked views, never to a failed analyzer.
      let models = new Map<string, boolean>();
      try {
        linkViewSpans(prepared);
        // Controller -> view linking: the other files' render facts decide each view's model source.
        models = resolveViewModels(perFile.flatMap((r) => (r?.facts ? [r.facts] : [])), prepared);
      } catch (err) {
        ctx.warn(`view linking failed: ${(err as Error)?.message ?? String(err)}`);
      }
      const unlinked = this.opts.views?.modelSourceWhenUnlinked ?? true;
      const viewIndex = new Map(viewAt.map((i) => [toScan[i]!, i]));
      const analysed = await mapBounded(prepared, CONCURRENCY, (p) =>
        this.analyze(p.file, p.lang, p.source, engine, ctx, { view: p.vv, modelSources: models.get(p.file) ?? unlinked }));
      prepared.forEach((p, k) => { perFile[viewIndex.get(p.file)!] = analysed[k]!; });
      // No grammar by design is a known gap: a warning. A mapped grammar
      // that failed to load is not: the scan is incomplete, so it is degraded.
      for (const [lang, n] of unavailableCounts) {
        const s = availability.get(lang);
        if (s?.status === "failed") {
          const msg = `${lang} grammar failed to load (${s.error}) — ${n} file(s) not analyzed`;
          if (ctx.degrade) ctx.degrade(msg);
          else ctx.warn(msg);
        } else {
          ctx.warn(`${lang} grammar unavailable in this build — ${n} file(s) not analyzed`);
        }
      }
      const findings: Finding[] = [];
      const allFacts: FileFacts[] = [];
      for (const r of perFile) {
        if (!r) continue;
        findings.push(...r.findings);
        if (r.facts) allFacts.push(r.facts);
      }

      // Pass 2: join those facts into cross-file findings. Never throws — a
      // linker fault degrades to intraprocedural-only results, not a failed
      // analyzer — and its cost is always reported, even on that path.
      const start = Date.now();
      let linked: Finding[] = [];
      try {
        linked = linkAcrossFiles(this.opts.rules, allFacts, (m) => ctx.warn(m), {
          fanoutMax: this.opts.linkFanoutMax ?? DEFAULT_LINK_FANOUT_MAX,
          rawWidthMax: this.opts.linkRawWidthMax ?? DEFAULT_LINK_RAW_WIDTH_MAX,
        });
      } catch (err) {
        ctx.warn(`cross-file linking failed: ${(err as Error)?.message ?? String(err)}`);
      }
      const linkMs = Date.now() - start;
      ctx.reportMetric?.("sastLinkMs", linkMs);
      const budget = this.opts.linkBudgetMs ?? DEFAULT_LINK_BUDGET_MS;
      if (linkMs >= budget) {
        ctx.warn(`cross-file linking took ${linkMs}ms (budget ${budget}ms) — consider excluding generated code`);
      }

      // FP tuning R4a / R5: per-file findings conditional on another file's calls / guards.
      let kept = findings;
      try {
        kept = applyCallConditions(findings, allFacts);
      } catch (err) {
        ctx.warn(`call-summary conditions failed: ${(err as Error)?.message ?? String(err)}`);
      }
      return applyProjectConditions([...kept, ...linked], allFacts, this.opts.rules);
    } finally {
      // Must run before pool.dispose(): the pool's dispose contract requires
      // every Tree it returned (including cached CompiledPattern trees) to
      // already be deleted.
      engine.dispose();
      pool.dispose();
    }
  }

  /**
   * Never throws: a single bad file degrades to zero findings, not a failed
   * analyzer. `facts` is `null` only when the file contributes none at all
   * (no detected language, in which case there is no `LanguageId` to hand
   * `emptyFacts`); every other path — including an I/O or engine failure on a
   * file whose language IS known — reports `emptyFacts(rel, lang)` so pass 2
   * always receives a well-formed (if empty) fact record for it.
   */
  private async scanFile(
    rootDir: string, rel: string, engine: RuleEngine, ctx: AnalyzerContext,
  ): Promise<{ findings: Finding[]; facts: FileFacts | null }> {
    const r = await this.readSource(rootDir, rel, ctx);
    return "result" in r ? r.result : this.analyze(rel, r.lang, r.source, engine, ctx);
  }

  /**
   * Reads a file for analysis, or says why it contributes nothing (`result`).
   * Never throws.
   */
  private async readSource(
    rootDir: string, rel: string, ctx: AnalyzerContext,
  ): Promise<{ result: { findings: Finding[]; facts: FileFacts | null } } | { lang: LanguageId; source: string }> {
    const skip = (facts: FileFacts | null) => ({ result: { findings: [] as Finding[], facts } });
    // No language means no grammar: README, JSON, images and lockfiles are
    // normal contents of a repo, not skips worth counting or warning about.
    const lang = detectLanguage(rel);
    if (lang === null) return skip(null);
    // Generated config (package-lock.json, *.min.json): not read, not size-warned.
    if (getLanguageSupport(lang)?.generatedFiles?.test(rel)) return skip(emptyFacts(rel, lang));
    // No rule speaks this language (e.g. an .xml data file when no XML rule is loaded): nothing
    // to analyze, so it is neither read nor size-warned (Plan 13).
    if (!this.opts.rules.some((r) => ruleMayApply(r, rel, lang))) return skip(emptyFacts(rel, lang));

    const abs = join(rootDir, rel);
    let source: string;
    try {
      if ((await stat(abs)).size > MAX_FILE_BYTES) {
        ctx.reportSkip(rel, "too-large");
        ctx.warn(`${rel} exceeds the ${MAX_FILE_BYTES} byte parse limit — not analyzed`);
        return skip(emptyFacts(rel, lang));
      }
      source = await readFile(abs, "utf8");
    } catch (err) {
      ctx.reportSkip(rel, "unreadable");
      ctx.warn(`could not read ${rel}: ${(err as Error)?.message ?? String(err)}`);
      return skip(emptyFacts(rel, lang));
    }
    return { lang, source };
  }

  /** Runs the engine on one read file. Never throws. */
  private async analyze(
    rel: string, lang: LanguageId, source: string, engine: RuleEngine, ctx: AnalyzerContext, opts: AnalyzeOptions = {},
  ): Promise<{ findings: Finding[]; facts: FileFacts | null }> {

    try {
      return await engine.analyzeFile(
        this.opts.rules, this.opts.extraSources, rel, lang, source, (m) => ctx.warn(m), opts);
    } catch (err) {
      // A grammar or engine fault on one file must not fail the whole analyzer.
      ctx.warn(`rule evaluation failed on ${rel}: ${(err as Error)?.message ?? String(err)}`);
      return { findings: [], facts: emptyFacts(rel, lang) };
    }
  }
}
