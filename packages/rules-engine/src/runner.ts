import { computeFingerprint, type Finding } from "@scanx-sec/core";
import { ParserPool, type LanguageId } from "@scanx-sec/parser";
import type { Rule, PatternClause } from "./schema.js";
import { compilePattern, type CompiledPattern } from "./pattern.js";
import { matchesAt, norm } from "./matcher.js";
import { buildNodeIndex, enclosingFunctionName, line, type NodeIndex, type TsNode } from "./ast.js";
import { patternCandidates } from "./taint.js";
import { routeFacts, type RouteFact } from "./routes.js";
import { clauseHits } from "./keypath.js";
import { getLanguageSupport } from "./languages/index.js";
import type { ClassFact, DocNode, LanguageSupport } from "./languages/types.js";
import { walk } from "./ast.js";
import { matchesWith } from "./matcher.js";
import { constraintsHold, contextHolds, passesRuleFilters } from "./filters.js";
import { groupRef } from "./group.js";
import { viewFindings } from "./view-rules.js";
import type { VirtualView } from "./languages/view-types.js";
import {
  collectRuleFacts, collectViewRenders, emptyFacts, fileCallables, prepareFileScan, wantsViewModels, type FileFacts, type FileScanContext,
} from "./summary.js";

/** Engine-wide tunables (from `ScanxConfig.sast`); every field is optional, defaults live in the executors. */
export interface EngineOptions {
  /**
   * FP tuning R4: stored-data lookup call names (`sast.lookupCalls`), replacing the
   * executors' `lookupCalls` — for every language, or per language id.
   */
  lookupCalls?: RegExp | Readonly<Record<string, RegExp>>;
  /** FP tuning R5 / G1: guard method names per rule category (`sast.taintGuards`, `ssrf: [requireSafeTarget]`). */
  taintGuards?: Readonly<Record<string, readonly string[]>>;
  /** FP tuning R4a: fixed-point rounds of the per-file call summaries (`sast.summaryRounds`). */
  summaryRounds?: number;
}

/** Options of {@link RuleEngine.analyzeFile}. */
export interface AnalyzeOptions {
  /** false: findings only — no cross-file facts, and a taint rule with no sink in the file is skipped. */
  facts?: boolean;
  /** A view file's pre-processed (and project-linked) form; see {@link RuleEngine.prepareView}. */
  view?: VirtualView;
  /** A view file: false drops its model sources (`view-model: true` extends-sources), see view-links.ts. */
  modelSources?: boolean;
}

/** One file's scan result: its own findings, plus the plain-data facts the
 * interprocedural pass (Plan 3 Tasks 7-8) joins across files. */
export interface FileAnalysis {
  findings: Finding[];
  facts: FileFacts;
}

/** One per scan; owns the ParserPool and the compiled-pattern cache. */
export class RuleEngine {
  private cache = new Map<string, CompiledPattern | null>();
  /** In-flight compiles, keyed like `cache`, so concurrent callers for the same
   * (lang, pattern) share one compile instead of racing the parser twice. */
  private inflight = new Map<string, Promise<CompiledPattern | null>>();
  private disposed = false;
  /** Warning keys (`${rule.id}\u0000${pattern}`) already warned about this engine's lifetime. */
  private warnedKeys = new Set<string>();
  constructor(private pool: ParserPool, readonly options: EngineOptions = {}) {}

  /**
   * Warns via `warn` at most once per `key` for this engine's lifetime. Shared
   * by the pattern-clause path (below) and the taint-clause path (taint.ts's
   * `compileAll`), so a rule with an uncompilable pattern warns once total,
   * not once per file scanned.
   */
  warnOnce(key: string, msg: string, warn: (msg: string) => void): void {
    if (this.warnedKeys.has(key)) return;
    this.warnedKeys.add(key);
    warn(msg);
  }

  /**
   * Deletes every cached compiled-pattern tree (mind: cache values can be
   * null for a pattern that failed to compile) and clears the cache. Must be
   * called, exactly once, before the owning ParserPool is disposed — the
   * pool's `dispose()` contract requires every Tree it returned to have
   * already been deleted by its owner (see parse.ts).
   */
  dispose(): void {
    this.disposed = true;
    for (const cp of this.cache.values()) cp?.holdTree.delete();
    this.cache.clear();
  }

  /**
   * @internal Compiles (and caches, per lang+pattern) a rule pattern. Exposed
   * so Task 7's taint runner can compile source/sink/sanitizer clauses
   * through the same cache; not part of the public RuleEngine API.
   *
   * Promise-dedups: concurrent callers for the same (lang, pattern) share one
   * in-flight `compilePattern` call rather than each parsing it themselves —
   * without this, N concurrent files with the same rule pattern would compile
   * it N times before any of them observed the cache.
   */
  async compiled(lang: LanguageId, pattern: string): Promise<CompiledPattern | null> {
    const key = `${lang}\u0000${pattern}`;
    if (this.cache.has(key)) return this.cache.get(key)!;
    let p = this.inflight.get(key);
    if (!p) {
      p = compilePattern(this.pool, lang, pattern).then((cp) => {
        this.inflight.delete(key);
        if (this.disposed) { cp?.holdTree.delete(); return null; } // engine gone: free, report nothing
        this.cache.set(key, cp);
        return cp;
      });
      this.inflight.set(key, p);
    }
    return p;
  }

  /** Whether one route satisfies every key of the rule's `route:` clause (schema.ts RouteClause). */
  private async routeMatches(rule: Rule, r: RouteFact, lang: LanguageId, warn: (msg: string) => void): Promise<boolean> {
    const c = rule.route!;
    const re = (s: string) => new RegExp(s, "i");
    if (c.frameworks && !c.frameworks.includes(r.framework)) return false;
    // A route accepting every method (net/http HandleFunc, a method-less
    // @RequestMapping) decides the method inside the handler; for a methods
    // filter it counts as a read, so state-changing rules do not flag every page.
    const methods = r.methods.includes("ANY") ? ["GET"] : r.methods;
    if (c.methods && !methods.some((m) => c.methods!.includes(m))) return false;
    if (c["path-matches"] !== undefined && (r.path === null || !re(c["path-matches"]).test(r.path))) return false;
    if (c["path-not-matches"] !== undefined && r.path !== null && re(c["path-not-matches"]).test(r.path)) return false;
    if (c["requires-guard"] !== undefined && r.guards.some((g) => re(c["requires-guard"]!).test(g))) return false;
    if (c["forbids-guard"] !== undefined && !r.guards.some((g) => re(c["forbids-guard"]!).test(g))) return false;
    const wants = c["handler-contains"], rejects = c["handler-not-contains"];
    if (wants || rejects) {
      if (!r.handler) return false;
      const accept = (cap: Map<string, TsNode>) => constraintsHold(this, rule, lang, cap, warn);
      const contains = async (texts: string[]): Promise<boolean> => {
        const cps: CompiledPattern[] = [];
        for (const t of texts) {
          const cp = await this.compiled(lang, t);
          if (cp) cps.push(cp);
          else this.warnOnce(`${rule.id}\u0000route\u0000${t}`, `rule ${rule.id}: route handler pattern does not parse as ${lang} — ignored`, warn);
        }
        let found = false;
        walk(r.handler!, (n) => {
          if (found) return;
          for (const cp of cps) {
            const caps = matchesWith(cp, n, { accept });
            if (caps && accept(caps)) { found = true; return; }
          }
        });
        return found;
      };
      if (wants && !(await contains(wants))) return false;
      if (rejects && (await contains(rejects))) return false;
    }
    return true;
  }

  /**
   * A route finding is reported on the registration's first line and
   * fingerprinted by the route's identity (framework, methods, path, handler
   * name), not by the handler's text: editing a handler body must not
   * resurrect a baselined route finding.
   */
  private routeFinding(rule: Rule, file: string, lang: LanguageId, r: RouteFact): Finding {
    const handlerName = r.handler?.childForFieldName("name")?.text ?? "";
    const context = [r.framework, r.methods.join(","), r.path ?? "", handlerName].join("\u0000");
    return this.makeFinding(rule, file, lang, r.node, {
      endLine: line(r.node),
      fingerprint: computeFingerprint({ ruleId: rule.id, file, context }),
    });
  }

  /**
   * Keypath findings of one rule over a file's documents: one per satisfying
   * hit (or one per document with none, for `absent`), provided every `also`
   * clause holds in that document. Fingerprinted by the concrete key trail and
   * value, so reformatting the file does not change it.
   */
  private keypathFindings(rule: Rule, file: string, lang: LanguageId, docs: DocNode[]): Finding[] {
    const clauses = (rule.keypath ? [rule.keypath] : rule["keypath-either"] ?? []).filter((c) =>
      (c.languages === undefined || c.languages.includes(lang)) &&
      (c["file-matches"] === undefined || new RegExp(c["file-matches"], "i").test(file.replace(/\\/g, "/"))));
    const out: Finding[] = [];
    const lines = new Set<number>();
    const at = (lineNo: number, context: string): Finding => ({
      ruleId: rule.id, analyzer: "sast", severity: rule.severity,
      cwe: rule.cwe, owasp: rule.owasp, message: rule.message, fix: rule.fix,
      file, startLine: lineNo, endLine: lineNo,
      fingerprint: computeFingerprint({ ruleId: rule.id, file, context }),
      metadata: {}, ...groupRef(rule, file),
    });
    const push = (f: Finding) => { if (!lines.has(f.startLine)) { lines.add(f.startLine); out.push(f); } };
    for (const c of clauses) docs.forEach((doc, d) => {
      const alsoHolds = (c.also ?? []).every((a) => (clauseHits(doc, a).length > 0) !== (a.absent === true));
      if (!alsoHolds) return;
      const hits = clauseHits(doc, c);
      if (c.absent) {
        if (hits.length === 0) push(at(doc.line, `absent\u0000${c.path}\u0000${d}`));
        return;
      }
      for (const h of hits) push(at(h.line, `${d}\u0000${h.trail.join("\u0001")}\u0000${h.node.kind === "scalar" ? h.node.value : h.node.kind}`));
    });
    return out;
  }

  makeFinding(rule: Rule, file: string, lang: LanguageId, node: TsNode, extra?: Partial<Finding>): Finding {
    // Spec §5.1: fingerprint context is the whitespace-stripped source of the
    // matched node, so reformatting (prettier reflow, added spaces) does not
    // change the fingerprint and resurrect a baselined finding.
    const context = `${norm(node.text)}\u0000${enclosingFunctionName(node, lang)}`;
    return {
      ruleId: rule.id, analyzer: "sast", severity: rule.severity,
      cwe: rule.cwe, owasp: rule.owasp, message: rule.message, fix: rule.fix,
      file, startLine: line(node), endLine: node.endPosition.row + 1,
      fingerprint: computeFingerprint({ ruleId: rule.id, file, context }),
      metadata: {}, ...groupRef(rule, file), ...extra,
    };
  }

  /**
   * Intraprocedural findings for one file (spec §5) PLUS the plain-data
   * interprocedural facts that file contributes (spec §6.3). One parse serves
   * both; the CST is freed here, so nothing in the result references it.
   */
  async analyzeFile(rules: Rule[], extraSources: Map<LanguageId, PatternClause[]>,
                    file: string, lang: LanguageId, source: string,
                    warn: (msg: string) => void, opts: AnalyzeOptions = {}): Promise<FileAnalysis> {
    // `facts: false`: the caller keeps only the findings (a view's virtual code), so
    // no interprocedural facts are collected and a taint rule with no sink in the file is skipped.
    const wantFacts = opts.facts !== false;
    const support = getLanguageSupport(lang);
    if (support?.view) return this.analyzeView(rules, extraSources, file, lang, support.view, source, warn, opts);
    // No rule speaks this language (config files in a code-only rule set): nothing to parse for.
    if (!rules.some((r) => r.languages.includes(lang))) return { findings: [], facts: emptyFacts(file, lang) };
    const fileOk = (rule: Rule) => rule["file-matches"] === undefined || new RegExp(rule["file-matches"], "i").test(file.replace(/\\/g, "/"));
    if (support?.generatedFiles?.test(file)) return { findings: [], facts: emptyFacts(file, lang) };
    if (support?.textDocuments) {
      // A grammarless config language (Dockerfile): keypath rules only.
      const keyRules = rules.filter((r) => (r.keypath || r["keypath-either"]) && r.languages.includes(lang) && fileOk(r));
      if (keyRules.length === 0) return { findings: [], facts: emptyFacts(file, lang) };
      const docs = support.textDocuments(source, (m) => warn(`${file}: ${m}`));
      return { findings: keyRules.flatMap((r) => this.keypathFindings(r, file, lang, docs)), facts: emptyFacts(file, lang) };
    }
    const tree = await this.pool.parse(lang, source);
    if (!tree) return { findings: [], facts: emptyFacts(file, lang) };
    try {
      const findings: Finding[] = [];
      const facts = emptyFacts(file, lang);
      // The per-file CST descent every taint rule shares, built on first need:
      // a pattern-only scan must stay off the fact path entirely.
      let ctx: FileScanContext | null = null;
      // The flattened tree pattern rules match over (candidate positions via
      // an exact prefilter, instead of one full CST walk per pattern); shared
      // with the taint path's context when both are needed.
      let ix: NodeIndex | null = null;
      const nodeIndex = (): NodeIndex => (ix ??= ctx?.index ?? buildNodeIndex(tree.rootNode));
      const matches = (cp: CompiledPattern, rule: Rule) => {
        const index = nodeIndex();
        const accept = rule.constraints?.length
          ? (c: Map<string, TsNode>) => constraintsHold(this, rule, lang, c, warn)
          : undefined;
        const out: { node: TsNode; captures: Map<string, TsNode> }[] = [];
        for (const i of patternCandidates(index, cp)) {
          const node = index.nodes[i]!;
          const captures = matchesAt(cp.root, node, cp.argWrapperTypes, cp.commentTypes, accept, cp.typeAliases, cp.operatorTypes, cp.omittableChildren);
          if (captures) out.push({ node, captures });
        }
        return out;
      };
      let routes: RouteFact[] | null = null;
      let docs: DocNode[] | null = null;
      for (const rule of rules) {
        if (!rule.languages.includes(lang) || !fileOk(rule)) continue;
        if (rule.keypath || rule["keypath-either"]) {
          docs ??= support?.documents?.(tree.rootNode) ?? [];
          findings.push(...this.keypathFindings(rule, file, lang, docs));
          continue;
        }
        const requires = rule["if-project-contains"];
        if (requires) {
          for (const text of requires) {
            const cp = await this.compiled(lang, text);
            if (cp && matches(cp, rule).some((m) => constraintsHold(this, rule, lang, m.captures, warn))) {
              (facts.projectRequires ??= []).push(rule.id);
              break;
            }
          }
        }
        const unless = rule["unless-project-contains"];
        if (unless) {
          for (const text of unless) {
            const cp = await this.compiled(lang, text);
            // The rule's constraints restrict the veto's captures too (`$APP.use($G)`
            // with an auth-named G), exactly as they restrict a pattern match.
            if (cp && matches(cp, rule).some((m) => constraintsHold(this, rule, lang, m.captures, warn))) {
              (facts.projectMarks ??= []).push(rule.id);
              break;
            }
          }
        }
        if (rule.route) {
          routes ??= routeFacts(tree.rootNode, lang);
          for (const r of routes) {
            if (!(await this.routeMatches(rule, r, lang, warn))) continue;
            const f = this.routeFinding(rule, file, lang, r);
            findings.push(f);
            // A guard the handler's class inherits from another file is only known after
            // every file has reported (applyProjectConditions).
            if (r.externalBase !== undefined && rule.route["requires-guard"] !== undefined) {
              (facts.inheritedGuards ??= []).push({ ruleId: rule.id, fingerprint: f.fingerprint, base: r.externalBase });
            }
          }
          // Every file's classes are needed to resolve some other file's external base.
          facts.classes ??= support?.classTable?.(tree.rootNode);
          continue;
        }
        if (rule.pattern) {
          const cp = await this.compiled(lang, rule.pattern);
          if (cp) {
            for (const m of matches(cp, rule))
              if (await passesRuleFilters(this, rule, lang, m.node, m.captures, warn))
                findings.push(this.makeFinding(rule, file, lang, m.node));
          } else {
            // Reported once per (rule, pattern); the rule's TAINT block, if it
            // has one, is unaffected and still contributes facts below.
            this.warnOnce(
              `${rule.id}\u0000${rule.pattern}`,
              `rule ${rule.id}: pattern does not parse as ${lang} — skipped`,
              warn,
            );
          }
        }
        const either = rule["pattern-either"];
        if (either) {
          // Every entry, each gated by its OWN pattern-not on the same node, then
          // the rule-level filters; a node several entries match reports once.
          const seen = new Set<string>();
          // Entries sharing a precondition list share its key and its (once per file) evaluation.
          const checked = new Set<string>();
          for (const entry of either) {
            // FP tuning C1: an entry's own project precondition, recorded like the rule-level one
            // under a key naming its pattern list; its findings are kept only when some file
            // satisfies it.
            const requires = entry["if-project-contains"];
            const entryKey = requires ? `${rule.id}\u0000entry\u0000${requires.join("\u0001")}` : null;
            if (requires && entryKey && !checked.has(entryKey)) {
              checked.add(entryKey);
              for (const text of requires) {
                const pcp = await this.compiled(lang, text);
                if (pcp && matches(pcp, rule).some((m) => constraintsHold(this, rule, lang, m.captures, warn))) {
                  (facts.projectRequires ??= []).push(entryKey);
                  break;
                }
              }
            }
            const cp = await this.compiled(lang, entry.pattern);
            if (!cp) {
              // An entry written for ANOTHER of the rule's languages (a
              // TypeScript type annotation in a rule that also covers
              // javascript) is language-specific, not broken: skip it quietly.
              // Only an entry no rule language can parse is worth a warning.
              let elsewhere = false;
              for (const other of rule.languages) {
                if (other !== lang && (await this.compiled(other, entry.pattern))) { elsewhere = true; break; }
              }
              if (!elsewhere) {
                this.warnOnce(`${rule.id}\u0000${entry.pattern}`, `rule ${rule.id}: pattern-either entry does not parse as ${lang} — skipped`, warn);
              }
              continue;
            }
            const not = entry["pattern-not"] ? await this.compiled(lang, entry["pattern-not"]) : null;
            for (const m of matches(cp, rule)) {
              const key = `${m.node.startIndex}:${m.node.endIndex}`;
              if (seen.has(key)) continue;
              if (not && matchesAt(not.root, m.node, not.argWrapperTypes, not.commentTypes, undefined, not.typeAliases, not.operatorTypes, not.omittableChildren)) continue;
              if (!(await passesRuleFilters(this, rule, lang, m.node, m.captures, warn))) continue;
              if (!(await contextHolds(this, entry, rule, lang, m.node, m.captures, warn))) continue;
              seen.add(key);
              const f = this.makeFinding(rule, file, lang, m.node);
              if (entryKey) (facts.entryRequires ??= []).push({ ruleId: rule.id, fingerprint: f.fingerprint, line: f.startLine, key: entryKey });
              findings.push(f);
            }
          }
        }
        if (!rule.taint) continue;
        // One driver for the rule's intraprocedural findings AND its
        // interprocedural facts: the two used to walk every unit separately
        // with identical inputs (see collectRuleFacts). A rule that also
        // carries a `pattern` reported through that branch above, so its taint
        // findings are not emitted — the facts still are, as before.
        if (!ctx) ctx = prepareFileScan(file, lang, tree.rootNode, nodeIndex());
        const out = await collectRuleFacts(this, rule, extraSources, ctx, !rule.pattern, warn, wantFacts);
        findings.push(...out.findings);
        if (!wantFacts) continue;
        facts.seeds.push(...out.seeds);
        facts.summaries.push(...out.summaries);
        if (out.conditional.length > 0) (facts.conditional ??= []).push(...out.conditional);
      }
      if (ctx && wantFacts) facts.importSpecifiers = ctx.importSpecifiers;
      // FP tuning: the linker narrows a call by its receiver's class hierarchy.
      if (ctx && wantFacts && support?.receiverTypes) facts.classes ??= support.classTable?.(tree.rootNode);
      // FP tuning R4a / R5: call summaries, for the conditions other files' taint depends on.
      if (ctx && wantFacts) { const c = fileCallables(this, ctx); if (c) facts.callables = c; }
      // Controller -> view linking: which views this file renders, with request data or not.
      if (wantFacts && support?.viewRenders && wantsViewModels(extraSources)) {
        const sites = support.viewRenders(tree.rootNode, file);
        if (sites.length > 0) {
          ctx ??= prepareFileScan(file, lang, tree.rootNode, nodeIndex());
          facts.viewRenders = await collectViewRenders(this, extraSources, ctx, sites, warn);
        }
      }
      return { findings, facts };
    } finally {
      // Per-file CST: parsed fresh above, never cached, never referenced by any
      // Finding (TraceStep and makeFinding copy text/line eagerly). Must be
      // freed here or its WASM memory lives for the process lifetime. This is
      // distinct from CompiledPattern.root/holdTree in `compiled()`, which is
      // cached across the whole engine lifetime and must NOT be deleted here.
      tree.delete();
    }
  }

  /**
   * A view file (a language whose executor declares `view`): its virtual host
   * code is analysed with the host's rules (not those marked `views: false`),
   * reported against the view file and line. A view whose code could not be
   * balanced is warned about and gets no code pass. Views export no functions,
   * so they contribute no cross-file facts.
   */
  private async analyzeView(rules: Rule[], extraSources: Map<LanguageId, PatternClause[]>,
                            file: string, lang: LanguageId, view: NonNullable<LanguageSupport["view"]>,
                            source: string, warn: (msg: string) => void, opts: AnalyzeOptions): Promise<FileAnalysis> {
    const facts = emptyFacts(file, lang);
    const path = file.replace(/\\/g, "/");
    const fileOk = (rule: Rule) => rule["file-matches"] === undefined || new RegExp(rule["file-matches"], "i").test(path);
    const codeRules = rules.filter((r) => r.views !== false && r.languages.includes(view.host));
    const spanRules = rules.filter((r) => r.view && r.languages.includes(lang) && fileOk(r));
    const embedRules = rules.filter((r) => r.views !== false && (view.embeds ?? []).some((l) => r.languages.includes(l)));
    if (codeRules.length === 0 && spanRules.length === 0 && embedRules.length === 0) return { findings: [], facts };
    const vv = opts.view ?? view.toVirtual(source);
    for (const p of vv.problems) warn(`${lang}: could not parse ${file} (${p})`);
    const findings: Finding[] = viewFindings(spanRules, file, vv.spans);
    if (vv.problems.length === 0 && codeRules.length > 0) {
      // The view's own sources (its model, view data) join the host's.
      const sources = new Map(extraSources);
      // A view whose every render passes a clean model drops its model sources (view-links.ts).
      const own = (extraSources.get(lang) ?? []).filter((c) => opts.modelSources !== false || c["view-model"] !== true);
      sources.set(view.host, [...(extraSources.get(view.host) ?? []), ...own]);
      findings.push(...(await this.analyzeFile(codeRules, sources, file, view.host, vv.code, warn, { facts: false })).findings);
    }
    // Embedded code (inline scripts): that language's rules, reported at the view line.
    for (const e of vv.embedded ?? []) {
      const own = embedRules.filter((r) => r.languages.includes(e.lang));
      if (own.length > 0) findings.push(...(await this.analyzeFile(own, extraSources, file, e.lang, e.code, warn, { facts: false })).findings);
    }
    return { findings, facts };
  }

  /**
   * Pre-processes a view file once, so a caller can link it with the project's
   * other views (view-links.ts) before analysing it (`analyzeFile(..., { view })`).
   * Null for a file of a non-view language.
   */
  prepareView(lang: LanguageId, source: string): VirtualView | null {
    return getLanguageSupport(lang)?.view?.toVirtual(source) ?? null;
  }

  /** Back-compatible findings-only entry point; see {@link analyzeFile}. */
  async runRules(rules: Rule[], extraSources: Map<LanguageId, PatternClause[]>,
                 file: string, lang: LanguageId, source: string,
                 warn: (msg: string) => void): Promise<Finding[]> {
    return (await this.analyzeFile(rules, extraSources, file, lang, source, warn)).findings;
  }
}

/**
 * The project-level veto (Rule `unless-project-contains`): drops every finding
 * of a rule some file marked in its facts. Applied once, after every file (and
 * the cross-file pass) has reported.
 */
/**
 * Both project conditions, applied once after every file (and the cross-file
 * pass) has reported: a rule with `unless-project-contains` loses its findings
 * when some file marked it; a rule with `if-project-contains` keeps them only
 * when some file satisfied its precondition.
 */
export function applyProjectConditions<T extends { ruleId: string; fingerprint?: string; startLine?: number }>(
  findings: T[], facts: readonly FileFacts[], rules: readonly Rule[],
): T[] {
  const needs = new Set(rules.filter((r) => r["if-project-contains"]).map((r) => r.id));
  const met = new Set<string>();
  for (const f of facts) for (const id of f.projectRequires ?? []) met.add(id);
  let kept = needs.size === 0 ? findings : findings.filter((f) => !needs.has(f.ruleId) || met.has(f.ruleId));
  // FP tuning C1: a pattern-either entry's own precondition, per finding.
  const entryNeeds = new Map<string, string>();
  // Keyed by the finding's own identity, line included: a same-fingerprint finding of an
  // ungated entry elsewhere in the file is not the gated one (review M6).
  const findingKey = (ruleId: string, fingerprint: string, line: number) => `${ruleId}\u0000${fingerprint}\u0000${line}`;
  for (const f of facts) for (const e of f.entryRequires ?? []) entryNeeds.set(findingKey(e.ruleId, e.fingerprint, e.line), e.key);
  if (entryNeeds.size > 0)
    kept = kept.filter((f) => {
      const key = f.fingerprint === undefined ? undefined : entryNeeds.get(findingKey(f.ruleId, f.fingerprint, f.startLine ?? 0));
      return key === undefined || met.has(key);
    });
  return suppressByProject(suppressInheritedGuards(kept, facts, rules), facts);
}

/**
 * Drops a route finding whose handler class inherits, from a base declared in
 * another file, a class-level decoration the rule's `requires-guard` accepts
 * (Plan 13). Conservative: every class of that name must supply the guard
 * (itself or through its own bases), so an unrelated same-named base keeps the finding.
 */
function suppressInheritedGuards<T extends { ruleId: string; fingerprint?: string }>(
  findings: T[], facts: readonly FileFacts[], rules: readonly Rule[],
): T[] {
  const pending = new Map<string, { base: string; lang: string }>();
  for (const f of facts) for (const p of f.inheritedGuards ?? []) pending.set(`${p.ruleId}\u0000${p.fingerprint}`, { base: p.base, lang: f.lang });
  if (pending.size === 0) return findings;
  const classes = new Map<string, ClassFact[]>();
  for (const f of facts) {
    for (const c of f.classes ?? []) {
      const key = `${f.lang}\u0000${c.name}`;
      classes.set(key, [...(classes.get(key) ?? []), c]);
    }
  }
  const guardRe = new Map(rules.flatMap((r) => (r.route?.["requires-guard"] !== undefined ? [[r.id, new RegExp(r.route["requires-guard"], "i")] as const] : [])));
  const guarded = (lang: string, name: string, re: RegExp, seen: Set<string>): boolean => {
    const found = classes.get(`${lang}\u0000${name}`) ?? [];
    if (found.length === 0 || seen.has(name)) return false;
    const next = new Set(seen).add(name);
    return found.every((c) => c.decorations.some((d) => re.test(d)) || c.bases.some((b) => guarded(lang, b, re, next)));
  };
  return findings.filter((f) => {
    const p = f.fingerprint === undefined ? undefined : pending.get(`${f.ruleId}\u0000${f.fingerprint}`);
    const re = guardRe.get(f.ruleId);
    return !(p && re && guarded(p.lang, p.base, re, new Set()));
  });
}

export function suppressByProject<T extends { ruleId: string }>(findings: T[], facts: readonly FileFacts[]): T[] {
  const vetoed = new Set<string>();
  for (const f of facts) for (const id of f.projectMarks ?? []) vetoed.add(id);
  return vetoed.size === 0 ? findings : findings.filter((f) => !vetoed.has(f.ruleId));
}

/**
 * Whether `rule` could report anything on `file` of language `lang`: it speaks
 * the language, its rule-level `file-matches` admits the path, and (keypath-either)
 * some entry applies to that language and path. Lets a caller skip reading a file
 * no rule can look at (Plan 13: large XML data files next to web.config).
 */
export function ruleMayApply(rule: Rule, file: string, lang: LanguageId): boolean {
  if (!ruleSpeaks(rule, lang)) return false;
  const path = file.replace(/\\/g, "/");
  const admits = (re: string | undefined) => {
    if (re === undefined) return true;
    try { return new RegExp(re, "i").test(path); } catch { return true; }
  };
  if (!admits(rule["file-matches"])) return false;
  const either = rule["keypath-either"];
  if (either) return either.some((c) => (c.languages === undefined || c.languages.includes(lang)) && admits(c["file-matches"]));
  return true;
}

/**
 * Whether `rule` runs on files of `lang`: it names the language, or `lang` is a
 * view language whose host (or an embedded language) the rule names and the rule does not opt out of views.
 */
export function ruleSpeaks(rule: Rule, lang: LanguageId): boolean {
  if (rule.languages.includes(lang)) return true;
  const view = getLanguageSupport(lang)?.view;
  if (view === undefined || rule.views === false) return false;
  return rule.languages.includes(view.host) || (view.embeds ?? []).some((l) => rule.languages.includes(l));
}
